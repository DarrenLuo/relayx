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
const DEFAULT_MAX_AUDIT_BYTES: usize = 32 * 1024 * 1024;
const MAX_TRANSIENT_ALARMS: usize = 500;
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
    expires: HashMap<String, u64>,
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
    storage_errors: AtomicU64,
}

fn append(storage: &dyn StorageBackend, op: &WalOp, errors: &AtomicU64) {
    if let Err(error) = storage.append(op) {
        errors.fetch_add(1, Ordering::Relaxed);
        tracing::error!(%error, "cannot persist alarm or audit event");
    }
}

impl AlarmManager {
    /// Number of alarm mutations that failed to reach persistent storage.
    pub fn storage_errors(&self) -> u64 {
        self.storage_errors.load(Ordering::Relaxed)
    }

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
        let mut expires = HashMap::new();
        let storage_errors = AtomicU64::new(0);
        let now = now_ms();
        let mut permanent = 0;
        order.reverse();
        order.retain(|name| {
            let alarm = &initial_active[name];
            let expiry = alarm
                .details
                .get("expires_at_ms")
                .and_then(serde_json::Value::as_u64);
            if let Some(end) = expiry {
                if end > now && expires.len() < MAX_TRANSIENT_ALARMS {
                    expires.insert(name.clone(), end);
                    return true;
                }
            } else if !name.starts_with("flapping_detected:")
                && permanent < DEFAULT_MAX_ACTIVE_ALARMS
            {
                permanent += 1;
                return true;
            }
            initial_active.remove(name);
            if let Some(st) = &storage {
                append(
                    st.as_ref(),
                    &WalOp::DeactivateAlarm {
                        name: name.clone(),
                        deactivated_at_ms: now,
                    },
                    &storage_errors,
                );
            }
            false
        });
        order.reverse();
        Self {
            node_name: bounded(node_name.into(), 256),
            active: RwLock::new(ActiveAlarms {
                alarms: initial_active,
                oldest_first: order.into(),
                expires,
            }),
            history: RwLock::new(hist),
            max_history: DEFAULT_MAX_ALARM_HISTORY,
            storage_errors,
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
        self.activate_inner(name.into(), message.into(), details, None)
    }

    /// Activate a transient alarm until an absolute Unix millisecond deadline.
    pub fn activate_with_ttl(
        &self,
        name: impl Into<String>,
        message: impl Into<String>,
        details: serde_json::Value,
        expires_at_ms: u64,
    ) -> StoredAlarm {
        self.activate_inner(name.into(), message.into(), details, Some(expires_at_ms))
    }

    fn activate_inner(
        &self,
        name: String,
        message: String,
        details: serde_json::Value,
        expiry: Option<u64>,
    ) -> StoredAlarm {
        let mut name = bounded(name, MAX_ALARM_NAME);
        let mut message = bounded(message, 1024);
        let mut details = bounded_details(details);
        let mut active = self.active.write();
        self.prune(&mut active);
        if let Some(mut end) = expiry {
            if active.expires.len() >= MAX_TRANSIENT_ALARMS - 1
                && !active.alarms.contains_key(&name)
            {
                name = "flapping_detected".into();
                message = "Additional flapping clients".into();
                let count = active
                    .alarms
                    .get(&name)
                    .and_then(|a| a.details["count"].as_u64())
                    .unwrap_or(0);
                details = serde_json::json!({"count":count.saturating_add(1)});
                if let Some(prev) = active.expires.get(&name) {
                    end = end.max(*prev);
                }
            }
            if !details.is_object() {
                details = serde_json::json!({"details":details});
            }
            details["expires_at_ms"] = end.into();
            active.expires.insert(name.clone(), end);
        } else {
            let permanent_count = active.alarms.len() - active.expires.len();
            let was_transient = active.expires.remove(&name).is_some();
            if (!active.alarms.contains_key(&name) || was_transient)
                && permanent_count >= DEFAULT_MAX_ACTIVE_ALARMS
            {
                let index = active
                    .oldest_first
                    .iter()
                    .position(|key| !active.expires.contains_key(key) && *key != name)
                    .expect("full permanent alarm registry");
                let oldest = active.oldest_first.remove(index).expect("oldest alarm");
                self.archive(active.alarms.remove(&oldest).expect("active alarm"));
            }
        }
        let alarm = if let Some(existing) = active.alarms.get_mut(&name) {
            existing.message = message;
            existing.details = details;
            existing.clone()
        } else {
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
            append(
                st.as_ref(),
                &WalOp::PutAlarm(alarm.clone()),
                &self.storage_errors,
            );
        }
        alarm
    }

    /// Deactivate an active alarm, moving it into alarm history.
    pub fn deactivate(&self, name: &str) -> Option<StoredAlarm> {
        let name = prefix(name, MAX_ALARM_NAME);
        let mut active = self.active.write();
        let alarm = active.alarms.remove(name)?;
        active.oldest_first.retain(|item| item != name);
        active.expires.remove(name);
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
            append(
                st.as_ref(),
                &WalOp::DeactivateAlarm {
                    name: alarm.name.clone(),
                    deactivated_at_ms: now,
                },
                &self.storage_errors,
            );
        }
        alarm
    }

    fn prune(&self, active: &mut ActiveAlarms) {
        if active.expires.is_empty() {
            return;
        }
        let now = now_ms();
        let before = active.expires.len();
        active.expires.retain(|name, end| {
            if *end > now {
                return true;
            }
            self.archive(active.alarms.remove(name).expect("active transient alarm"));
            false
        });
        if before != active.expires.len() {
            active
                .oldest_first
                .retain(|name| active.alarms.contains_key(name));
        }
    }

    /// Return active alarms first, then history, newest first within each group, and the full matching count.
    pub fn list_page(
        &self,
        activated: Option<bool>,
        offset: usize,
        limit: usize,
    ) -> (Vec<StoredAlarm>, usize) {
        self.prune(&mut self.active.write());
        let active = self.active.read();
        let history = self.history.read();
        let current = if activated == Some(false) {
            0
        } else {
            active.alarms.len()
        };
        let archived = if activated == Some(true) {
            0
        } else {
            history.len()
        };
        let page = active
            .oldest_first
            .iter()
            .rev()
            .take(current)
            .map(|name| &active.alarms[name])
            .chain(history.iter().rev().take(archived))
            .skip(offset)
            .take(limit)
            .cloned()
            .collect();
        (page, current + archived)
    }

    /// Return all currently active alarms sorted newest-first.
    pub fn list_active(&self) -> Vec<StoredAlarm> {
        self.list_page(Some(true), 0, usize::MAX).0
    }

    /// Return deactivated historical alarms sorted newest-first.
    pub fn list_history(&self) -> Vec<StoredAlarm> {
        self.list_page(Some(false), 0, usize::MAX).0
    }

    /// Clear all deactivated historical alarms and persist the clear to WAL storage.
    pub fn clear_history(&self) {
        self.history.write().clear();
        if let Some(st) = &self.storage {
            append(st.as_ref(), &WalOp::ClearAlarmHistory, &self.storage_errors);
        }
    }

    /// Return the current number of active alarms.
    pub fn active_count(&self) -> usize {
        let mut active = self.active.write();
        self.prune(&mut active);
        active.alarms.len()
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

#[derive(Default)]
struct AuditRing {
    entries: VecDeque<(StoredAuditEntry, usize)>,
    bytes: usize,
}

fn details_bytes(value: &serde_json::Value) -> usize {
    use serde_json::Value;
    std::mem::size_of::<Value>()
        + match value {
            Value::String(s) => s.capacity(),
            Value::Array(a) => a.iter().map(details_bytes).sum(),
            Value::Object(m) => m
                .iter()
                .map(|(k, v)| std::mem::size_of::<String>() + k.capacity() + details_bytes(v))
                .sum(),
            _ => 0,
        }
}

impl AuditRing {
    fn push(&mut self, entry: StoredAuditEntry) {
        let size = std::mem::size_of::<StoredAuditEntry>()
            + entry.actor.capacity()
            + entry.action.capacity()
            + entry.resource.capacity()
            + entry.result.capacity()
            + entry.source_ip.as_ref().map_or(0, String::capacity)
            + details_bytes(&entry.details);
        self.bytes += size;
        self.entries.push_back((entry, size));
        while self.entries.len() > DEFAULT_MAX_AUDIT_ENTRIES || self.bytes > DEFAULT_MAX_AUDIT_BYTES
        {
            let (_, cost) = self.entries.pop_front().expect("audit ring over budget");
            self.bytes -= cost;
        }
    }
}

/// Bounded administrative and security audit trail logger mirroring `emqx_audit`
/// with optional non-blocking RFC 5424 Syslog & HTTP Webhook SIEM export.
pub struct AuditLogger {
    next_id: AtomicU64,
    entries: RwLock<AuditRing>,
    storage_errors: AtomicU64,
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
        let mut q = AuditRing::default();
        for entry in initial_entries {
            q.push(entry);
        }
        let host = hostname.into();
        let exporter = Arc::new(AuditExporter::disabled(host.clone()));
        Self {
            next_id: AtomicU64::new(max_id + 1),
            entries: RwLock::new(q),
            storage_errors: AtomicU64::new(0),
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

        self.entries.write().push(entry.clone());

        if let Some(st) = &self.storage {
            append(
                st.as_ref(),
                &WalOp::AppendAudit(entry.clone()),
                &self.storage_errors,
            );
        }
        if self.export_active.load(Ordering::Acquire) {
            let exporter = Arc::clone(&self.exporter.read());
            exporter.try_enqueue(entry.clone());
        }
        entry
    }

    /// Query audit entries newest-first with optional filtering.
    pub fn query(&self, filter: &AuditFilter) -> Vec<StoredAuditEntry> {
        self.entries
            .read()
            .entries
            .iter()
            .rev()
            .map(|(e, _)| e)
            .filter(|e| filter.matches(e))
            .take(filter.limit.unwrap_or(200))
            .cloned()
            .collect()
    }

    /// Return the matching page newest-first and the total count before pagination.
    pub fn query_page(
        &self,
        filter: &AuditFilter,
        offset: usize,
        limit: usize,
    ) -> (Vec<StoredAuditEntry>, usize) {
        let q = self.entries.read();
        let mut page = Vec::new();
        let mut total = 0;
        for (entry, _) in q.entries.iter().rev() {
            if filter.matches(entry) {
                if total >= offset && page.len() < limit {
                    page.push(entry.clone());
                }
                total += 1;
            }
        }
        (page, total)
    }

    /// Number of audit records that failed to reach persistent storage.
    pub fn storage_errors(&self) -> u64 {
        self.storage_errors.load(Ordering::Relaxed)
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
        self.entries.read().entries.len()
    }

    /// Return `true` when no audit entries are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.read().entries.is_empty()
    }
}

fn now_ms() -> u64 {
    now_epoch_ms()
}

impl AuditFilter {
    fn matches(&self, e: &StoredAuditEntry) -> bool {
        self.actor.as_ref().is_none_or(|a| a == &e.actor)
            && self.action.as_ref().is_none_or(|a| a == &e.action)
            && self
                .result
                .as_ref()
                .is_none_or(|r| e.result.eq_ignore_ascii_case(r))
            && self.since_ms.is_none_or(|t| e.timestamp_ms >= t)
            && self.until_ms.is_none_or(|t| e.timestamp_ms <= t)
    }
}
