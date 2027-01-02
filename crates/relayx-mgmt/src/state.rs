//! Shared Management API state holding `Arc<Broker>`, Dashboard Auth Manager,
//! readiness drain flag, and live 1-second monitor rate tracker.

use crate::auth::{MgmtAuthConfig, MgmtAuthManager};
use crate::rbac::RbacPolicy;
use crate::sso::{
    LdapSsoConfig, LdapSsoManager, OidcSsoConfig, OidcSsoManager, SamlSsoConfig, SamlSsoManager,
};
use parking_lot::Mutex;
use relayx_common::time::now_epoch_ms;
use relayx_core::Broker;
use relayx_exhook::ExHookManager;
use serde::Serialize;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Maximum buffered 5-second telemetry samples (24 hours = 17,280 points).
pub const MAX_METRICS_HISTORY_POINTS: usize = 17_280;

/// Single historical telemetry sample recorded for `GET /api/v5/metrics/history`.
#[derive(Debug, Clone, Serialize)]
pub struct MetricsHistoryPoint {
    /// Sample timestamp in Unix epoch milliseconds.
    pub ts: u64,
    /// Inbound publish rate (messages per second).
    pub in_rate: u64,
    /// Outbound delivery rate (messages per second).
    pub out_rate: u64,
    /// Active MQTT client connection count at sample time.
    pub connections: u64,
    /// Inbound payload throughput (bytes per second).
    pub bytes_in_rate: u64,
    /// Outbound payload throughput (bytes per second).
    pub bytes_out_rate: u64,
}

/// Rolling 1-second message and byte throughput rates reported by `/api/v5/monitor_current`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MonitorRates {
    /// Incoming messages per second.
    pub received_msg_rate: u64,
    /// Outgoing messages per second.
    pub sent_msg_rate: u64,
    /// Dropped messages per second.
    pub dropped_msg_rate: u64,
    /// Incoming payload bytes per second.
    pub bytes_received_rate: u64,
    /// Outgoing payload bytes per second.
    pub bytes_sent_rate: u64,
}

struct MonitorSample {
    at: Instant,
    msgs_in: u64,
    msgs_out: u64,
    msgs_dropped: u64,
    bytes_in: u64,
    bytes_out: u64,
    last_rates: MonitorRates,
}

pub(crate) struct AuditContext {
    pub(crate) actor: String,
    pub(crate) source_ip: Option<String>,
}

tokio::task_local! {
    pub(crate) static CURRENT_AUDIT_CTX: AuditContext;
}

/// Shared Axum router state wiring the MQTT broker with auth, RBAC, SSO, ExHook, and monitoring.
pub struct MgmtState {
    /// Underlying MQTT broker instance.
    pub broker: Arc<Broker>,
    /// Dashboard JWT and scoped API Key manager.
    pub auth: Arc<MgmtAuthManager>,
    /// Fine-grained Role-Based Access Control policy evaluator.
    pub rbac: RbacPolicy,
    /// Enterprise OIDC Single Sign-On manager.
    pub sso: OidcSsoManager,
    /// Enterprise SAML 2.0 Service Provider SSO manager.
    pub saml: SamlSsoManager,
    /// Enterprise Direct LDAP v3 Dashboard SSO manager.
    pub ldap_sso: LdapSsoManager,
    /// Shared ExHook extension manager.
    pub exhook: Arc<ExHookManager>,
    /// Concurrent CSV imports admitted for password hashing and persistence.
    pub csv_import_sem: Arc<tokio::sync::Semaphore>,
    draining: AtomicBool,
    monitor: Mutex<MonitorSample>,
    history: Mutex<VecDeque<MetricsHistoryPoint>>,
}

impl MgmtState {
    /// Construct a new shared [`MgmtState`] for `broker` and `auth_cfg`.
    pub fn new(broker: Arc<Broker>, auth_cfg: MgmtAuthConfig) -> Arc<Self> {
        let auth = MgmtAuthManager::for_broker(&broker, auth_cfg);
        let exhook = Arc::clone(&broker.exhook);
        let snap = broker.metrics.snapshot();
        let mut history = VecDeque::with_capacity(256);
        history.push_back(MetricsHistoryPoint {
            ts: now_epoch_ms(),
            in_rate: 0,
            out_rate: 0,
            connections: snap.connections_active,
            bytes_in_rate: 0,
            bytes_out_rate: 0,
        });
        Arc::new(Self {
            broker,
            rbac: RbacPolicy::new(),
            sso: OidcSsoManager::with_auth(OidcSsoConfig::default(), Arc::clone(&auth)),
            saml: SamlSsoManager::with_auth(SamlSsoConfig::default(), Arc::clone(&auth)),
            auth,
            ldap_sso: LdapSsoManager::new(LdapSsoConfig::default()),
            exhook,
            csv_import_sem: Arc::new(tokio::sync::Semaphore::new(4)),
            draining: AtomicBool::new(false),
            monitor: Mutex::new(MonitorSample {
                at: Instant::now(),
                msgs_in: snap.messages_received,
                msgs_out: snap.messages_sent,
                msgs_dropped: snap.messages_dropped,
                bytes_in: snap.bytes_received,
                bytes_out: snap.bytes_sent,
                last_rates: MonitorRates::default(),
            }),
            history: Mutex::new(history),
        })
    }

    /// Return `true` when the broker is draining connections during graceful shutdown.
    #[inline]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    /// Update the graceful shutdown draining flag read by `/readyz`.
    pub fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::Release);
    }

    /// Compute live 1-second message & byte rates using rolling delta snapshots.
    pub fn sample_rates(&self) -> MonitorRates {
        let snap = self.broker.metrics.snapshot();
        let now = Instant::now();
        let mut guard = self.monitor.lock();
        let dt = now.duration_since(guard.at).as_secs_f64();
        if dt >= 0.25 {
            let rate = |cur: u64, prev: u64| -> u64 {
                ((cur.saturating_sub(prev)) as f64 / dt).round() as u64
            };
            guard.last_rates = MonitorRates {
                received_msg_rate: rate(snap.messages_received, guard.msgs_in),
                sent_msg_rate: rate(snap.messages_sent, guard.msgs_out),
                dropped_msg_rate: rate(snap.messages_dropped, guard.msgs_dropped),
                bytes_received_rate: rate(snap.bytes_received, guard.bytes_in),
                bytes_sent_rate: rate(snap.bytes_sent, guard.bytes_out),
            };
            guard.at = now;
            guard.msgs_in = snap.messages_received;
            guard.msgs_out = snap.messages_sent;
            guard.msgs_dropped = snap.messages_dropped;
            guard.bytes_in = snap.bytes_received;
            guard.bytes_out = snap.bytes_sent;
        }
        guard.last_rates.clone()
    }

    /// Record a live throughput and connection sample into the bounded telemetry ring buffer.
    pub fn record_history_sample(&self) {
        let rates = self.sample_rates();
        let connections = self
            .broker
            .metrics
            .connections_active
            .load(Ordering::Relaxed);
        let point = MetricsHistoryPoint {
            ts: now_epoch_ms(),
            in_rate: rates.received_msg_rate,
            out_rate: rates.sent_msg_rate,
            connections,
            bytes_in_rate: rates.bytes_received_rate,
            bytes_out_rate: rates.bytes_sent_rate,
        };
        let mut ring = self.history.lock();
        if ring.len() >= MAX_METRICS_HISTORY_POINTS {
            let _ = ring.pop_front();
        }
        ring.push_back(point);
    }

    /// Return buffered telemetry samples covering the last `window_secs` seconds (downsampled to <= 360 points).
    pub fn metrics_history(&self, window_secs: u64) -> Vec<MetricsHistoryPoint> {
        const MAX_RETURNED_POINTS: usize = 360;
        let cutoff = now_epoch_ms().saturating_sub(window_secs.saturating_mul(1_000));
        let ring = self.history.lock();
        let filtered: Vec<MetricsHistoryPoint> =
            ring.iter().filter(|pt| pt.ts >= cutoff).cloned().collect();
        let selected = if filtered.is_empty() {
            ring.back().cloned().into_iter().collect()
        } else {
            filtered
        };
        drop(ring);

        if selected.len() <= MAX_RETURNED_POINTS {
            return selected;
        }
        let step = selected.len().div_ceil(MAX_RETURNED_POINTS);
        let mut out: Vec<MetricsHistoryPoint> = selected.iter().step_by(step).cloned().collect();
        if let Some(last) = selected.last() {
            if out.last().is_none_or(|tail| tail.ts != last.ts) {
                out.push(last.clone());
            }
        }
        out
    }

    /// Append an administrative audit event to the broker's security audit log.
    pub fn record_audit(
        &self,
        action: impl Into<String>,
        target: impl Into<String>,
        result: impl Into<String>,
        detail: Value,
    ) {
        let actor = CURRENT_AUDIT_CTX
            .try_with(|ctx| ctx.actor.clone())
            .unwrap_or_else(|_| "mgmt_api".into());
        self.record_audit_as(actor, action, target, result, detail);
    }

    /// Record a login or other event whose actor is established within the handler.
    pub fn record_audit_as(
        &self,
        actor: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        result: impl Into<String>,
        detail: Value,
    ) {
        let source_ip = CURRENT_AUDIT_CTX
            .try_with(|ctx| ctx.source_ip.clone())
            .ok()
            .flatten();
        self.broker
            .security
            .audit
            .record(actor, action, target, result, source_ip, detail);
    }
}
