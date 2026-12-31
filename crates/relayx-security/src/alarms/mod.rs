//! System Alarms & Structured Security/Admin Audit Log mirroring `emqx_alarm` & `emqx_audit`,
//! with non-blocking Enterprise SIEM export (RFC 5424 Syslog UDP/TCP + Batched HTTP Webhook).
//!
//! Both managers hydrate from and persist mutations to [`StorageBackend`] when configured,
//! while keeping bounded in-memory collections safe under heavy load.

pub mod exporter;
mod syslog;

#[cfg(test)]
mod tests;

pub use exporter::{
    AuditExportConfig, AuditExportStatusView, AuditExportTestResult, AuditExporter,
};
pub use syslog::format_rfc5424;

use parking_lot::{Mutex, RwLock};
use relayx_common::time::now_epoch_ms;
use relayx_storage::{StorageBackend, StoredAlarm, StoredAuditEntry, WalOp};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

const DEFAULT_MAX_ACTIVE_ALARMS: usize = 5_000;
const MAX_ALARM_NAME: usize = 512;
const MAX_DETAILS: usize = 4096;
const DEFAULT_MAX_ALARM_HISTORY: usize = 5_000;
const DEFAULT_MAX_AUDIT_ENTRIES: usize = 20_000;

fn prefix(value: &str, limit: usize) -> &str {
    let mut end = limit.min(value.len());
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

fn bounded(value: String, limit: usize) -> String {
    if value.len() <= limit {
        value
    } else {
        prefix(&value, limit).to_owned()
    }
}

fn bounded_details(details: serde_json::Value) -> serde_json::Value {
    // Serialize into a fixed-size slice to stop on overflow without duplicating
    // a large payload. Keep small records structured and mark oversized ones.
    let mut buf = [0; MAX_DETAILS];
    if serde_json::to_writer(&mut buf[..], &details).is_ok() {
        details
    } else {
        serde_json::json!({"truncated": true})
    }
}

struct ActiveAlarms {
    alarms: HashMap<String, StoredAlarm>,
    oldest_first: VecDeque<String>,
}

// ============================================================================
// 1. Alarm Manager (`emqx_alarm`)
// ============================================================================

/// Active and historical broker alarm registry mirroring `emqx_alarm`.
pub struct AlarmManager {
    node_name: String,
    active: RwLock<ActiveAlarms>,
    history: RwLock<VecDeque<StoredAlarm>>,
    max_history: usize,
    storage: Option<Arc<dyn StorageBackend>>,
}

impl AlarmManager {
    /// Construct an [`AlarmManager`] hydrated from persisted active and historical alarms.
    pub fn new(
        node_name: impl Into<String>,
        mut initial_active: HashMap<String, StoredAlarm>,
        initial_history: Vec<StoredAlarm>,
        storage: Option<Arc<dyn StorageBackend>>,
    ) -> Self {
        let mut hist = VecDeque::from(initial_history);
        while hist.len() > DEFAULT_MAX_ALARM_HISTORY {
            hist.pop_front();
        }
        let mut order: Vec<_> = initial_active.keys().cloned().collect();
        order.sort_unstable_by_key(|name| initial_active[name].activated_at_ms);
        let mut oldest_first = VecDeque::from(order);
        while oldest_first.len() > DEFAULT_MAX_ACTIVE_ALARMS {
            let name = oldest_first.pop_front().expect("excess alarm");
            initial_active.remove(&name);
            if let Some(st) = &storage {
                let _ = st.append(&WalOp::DeactivateAlarm {
                    name,
                    deactivated_at_ms: now_ms(),
                });
            }
        }
        Self {
            node_name: bounded(node_name.into(), 256),
            active: RwLock::new(ActiveAlarms {
                alarms: initial_active,
                oldest_first,
            }),
            history: RwLock::new(hist),
            max_history: DEFAULT_MAX_ALARM_HISTORY,
            storage,
        }
    }

    /// Activate (or update details of) a named alarm.
    pub fn activate(
        &self,
        name: impl Into<String>,
        message: impl Into<String>,
        details: serde_json::Value,
    ) -> StoredAlarm {
        let name = bounded(name.into(), MAX_ALARM_NAME);
        let message = bounded(message.into(), 1024);
        let details = bounded_details(details);
        let mut active = self.active.write();
        let alarm = if let Some(existing) = active.alarms.get_mut(&name) {
            existing.message = message;
            existing.details = details;
            existing.clone()
        } else {
            if active.alarms.len() == DEFAULT_MAX_ACTIVE_ALARMS {
                let oldest = active
                    .oldest_first
                    .pop_front()
                    .expect("full alarm registry");
                let evicted = active.alarms.remove(&oldest).expect("active alarm");
                self.archive(evicted);
            }
            let rec = StoredAlarm {
                name: name.clone(),
                node: self.node_name.clone(),
                message,
                details,
                activated_at_ms: now_ms(),
                deactivated_at_ms: None,
                active: true,
            };
            active.oldest_first.push_back(name.clone());
            active.alarms.insert(name, rec.clone());
            rec
        };
        if let Some(st) = &self.storage {
            let _ = st.append(&WalOp::PutAlarm(alarm.clone()));
        }
        alarm
    }

    /// Deactivate an active alarm, moving it into alarm history.
    pub fn deactivate(&self, name: &str) -> Option<StoredAlarm> {
        let name = prefix(name, MAX_ALARM_NAME);
        let mut active = self.active.write();
        let alarm = active.alarms.remove(name)?;
        active.oldest_first.retain(|item| item != name);
        Some(self.archive(alarm))
    }

    fn archive(&self, mut alarm: StoredAlarm) -> StoredAlarm {
        let now = now_ms();
        alarm.active = false;
        alarm.deactivated_at_ms = Some(now);
        {
            let mut hist = self.history.write();
            hist.push_back(alarm.clone());
            if hist.len() > self.max_history {
                hist.pop_front();
            }
        }
        if let Some(st) = &self.storage {
            let _ = st.append(&WalOp::DeactivateAlarm {
                name: alarm.name.clone(),
                deactivated_at_ms: now,
            });
        }
        alarm
    }

    /// Return all currently active alarms sorted newest-first.
    pub fn list_active(&self) -> Vec<StoredAlarm> {
        let mut out: Vec<_> = self.active.read().alarms.values().cloned().collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.activated_at_ms));
        out
    }

    /// Return deactivated historical alarms sorted newest-first.
    pub fn list_history(&self) -> Vec<StoredAlarm> {
        let hist = self.history.read();
        let mut out: Vec<_> = hist.iter().cloned().collect();
        out.reverse(); // newest first
        out
    }

    /// Clear all deactivated historical alarms and persist the clear to WAL storage.
    pub fn clear_history(&self) {
        self.history.write().clear();
        if let Some(st) = &self.storage {
            let _ = st.append(&WalOp::ClearAlarmHistory);
        }
    }

    /// Return the current number of active alarms.
    pub fn active_count(&self) -> usize {
        self.active.read().alarms.len()
    }
}

// ============================================================================
// 2. Audit Logger (`emqx_audit`) + Non-Blocking SIEM Export
// ============================================================================

/// Filter criteria for querying [`AuditLogger`] entries.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditFilter {
    /// Optional exact actor filter.
    pub actor: Option<String>,
    /// Optional exact action filter.
    pub action: Option<String>,
    /// Optional case-insensitive outcome filter (`"success"` / `"failure"` / `"deny"`).
    pub result: Option<String>,
    /// Optional inclusive start timestamp in epoch milliseconds.
    pub since_ms: Option<u64>,
    /// Optional inclusive end timestamp in epoch milliseconds.
    pub until_ms: Option<u64>,
    /// Maximum number of entries to return (default `200`).
    pub limit: Option<usize>,
}

/// Bounded administrative and security audit trail logger mirroring `emqx_audit`
/// with optional non-blocking RFC 5424 Syslog & HTTP Webhook SIEM export.
pub struct AuditLogger {
    next_id: AtomicU64,
    entries: RwLock<VecDeque<StoredAuditEntry>>,
    max_entries: usize,
    storage: Option<Arc<dyn StorageBackend>>,
    hostname: String,
    config_lock: Mutex<()>,
    exporter: RwLock<Arc<AuditExporter>>,
    export_active: AtomicBool,
}

impl AuditLogger {
    /// Construct an [`AuditLogger`] hydrated from persisted entries.
    pub fn new(
        initial_entries: Vec<StoredAuditEntry>,
        storage: Option<Arc<dyn StorageBackend>>,
    ) -> Self {
        Self::with_hostname("relayx", initial_entries, storage)
    }

    /// Construct an [`AuditLogger`] with an explicit Syslog `HOSTNAME` identifier.
    pub fn with_hostname(
        hostname: impl Into<String>,
        initial_entries: Vec<StoredAuditEntry>,
        storage: Option<Arc<dyn StorageBackend>>,
    ) -> Self {
        let max_id = initial_entries.iter().map(|e| e.id).max().unwrap_or(0);
        let mut q = VecDeque::from(initial_entries);
        while q.len() > DEFAULT_MAX_AUDIT_ENTRIES {
            q.pop_front();
        }
        let host = hostname.into();
        let exporter = Arc::new(AuditExporter::disabled(host.clone()));
        Self {
            next_id: AtomicU64::new(max_id + 1),
            entries: RwLock::new(q),
            max_entries: DEFAULT_MAX_AUDIT_ENTRIES,
            storage,
            hostname: host,
            config_lock: Mutex::new(()),
            exporter: RwLock::new(exporter),
            export_active: AtomicBool::new(false),
        }
    }

    /// Validate and apply SIEM audit export settings (`PUT /api/v5/audit/export`).
    ///
    /// For an unchanged webhook origin, preserves the stored `webhook_auth_header` when omitted or blank in `config`.
    pub fn configure_export(
        &self,
        config: AuditExportConfig,
    ) -> Result<AuditExportStatusView, String> {
        let _guard = self.config_lock.lock();
        let previous = Arc::clone(&self.exporter.read());
        let next_exporter = Arc::new(AuditExporter::from_config(
            config,
            Some(previous.config()),
            self.hostname.clone(),
        )?);
        let active = next_exporter.is_active();
        let status = next_exporter.status_view();
        let mut exporter = self.exporter.write();
        *exporter = next_exporter;
        self.export_active.store(active, Ordering::Release);
        Ok(status)
    }

    /// Return secret-redacted SIEM audit export configuration and live counters (`GET /api/v5/audit/export`).
    pub fn export_status(&self) -> AuditExportStatusView {
        self.exporter.read().status_view()
    }

    /// Send a synthetic test audit event directly to every configured SIEM destination (`POST /api/v5/audit/export/test`).
    pub async fn test_export(&self) -> AuditExportTestResult {
        let exporter = Arc::clone(&self.exporter.read());
        exporter.test_export().await
    }

    /// Record a structured security or administrative audit event.
    ///
    /// Enqueues the entry to the active [`AuditExporter`] via a non-blocking bounded channel
    /// so SIEM I/O never stalls the MQTT hot path.
    pub fn record(
        &self,
        actor: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        result: impl Into<String>,
        source_ip: Option<String>,
        details: serde_json::Value,
    ) -> StoredAuditEntry {
        let entry = StoredAuditEntry {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: now_ms(),
            actor: bounded(actor.into(), 256),
            action: bounded(action.into(), 256),
            resource: bounded(resource.into(), 512),
            result: bounded(result.into(), 64),
            source_ip: source_ip.map(|ip| bounded(ip, 64)),
            details: bounded_details(details),
        };

        {
            let mut q = self.entries.write();
            q.push_back(entry.clone());
            while q.len() > self.max_entries {
                q.pop_front();
            }
        }

        if let Some(st) = &self.storage {
            let _ = st.append(&WalOp::AppendAudit(entry.clone()));
        }
        if self.export_active.load(Ordering::Acquire) {
            let exporter = Arc::clone(&self.exporter.read());
            exporter.try_enqueue(entry.clone());
        }
        entry
    }

    /// Query audit entries newest-first with optional filtering.
    pub fn query(&self, filter: &AuditFilter) -> Vec<StoredAuditEntry> {
        let limit = filter.limit.unwrap_or(200);
        let q = self.entries.read();
        let mut out = Vec::new();
        for e in q.iter().rev() {
            if let Some(actor) = &filter.actor {
                if e.actor != *actor {
                    continue;
                }
            }
            if let Some(action) = &filter.action {
                if e.action != *action {
                    continue;
                }
            }
            if let Some(res) = &filter.result {
                if !e.result.eq_ignore_ascii_case(res) {
                    continue;
                }
            }
            if let Some(since) = filter.since_ms {
                if e.timestamp_ms < since {
                    continue;
                }
            }
            if let Some(until) = filter.until_ms {
                if e.timestamp_ms > until {
                    continue;
                }
            }
            out.push(e.clone());
            if out.len() >= limit {
                break;
            }
        }
        out
    }

    /// Return the most recent `limit` audit entries newest-first.
    pub fn recent(&self, limit: usize) -> Vec<StoredAuditEntry> {
        self.query(&AuditFilter {
            limit: Some(limit),
            ..Default::default()
        })
    }

    /// Return the total number of retained audit entries.
    pub fn len(&self) -> usize {
        self.entries.read().len()
    }

    /// Return `true` when no audit entries are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.read().is_empty()
    }
}

fn now_ms() -> u64 {
    now_epoch_ms()
}
