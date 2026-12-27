//! Per-namespace configuration, atomic session quotas, and token-bucket rate limiters.
//!
//! Designed so hot-path session acquisition and unlimited publishing require zero locks:
//! - Session quota enforcement uses a lock-free CAS loop on [`AtomicU64`].
//! - Message and byte rate limits bypass the bucket mutex via an atomic `has_rate_limit`
//!   guard whenever both limits are `0` (unlimited).

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;
use thiserror::Error;

/// Errors returned by multi-tenant namespace management and quota enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NamespaceError {
    /// Namespace name is empty, too long, or contains forbidden characters (`/`, `\`, `+`, `#`, `:`, whitespace).
    #[error("invalid namespace name '{0}'")]
    InvalidName(String),
    /// Referenced namespace does not exist.
    #[error("namespace '{0}' not found")]
    NotFound(String),
    /// Referenced namespace exists but is currently disabled.
    #[error("namespace '{0}' is disabled")]
    Disabled(String),
    /// Active session count reached the configured `max_sessions` ceiling.
    #[error("namespace '{namespace}' session quota exceeded (max={max_sessions})")]
    SessionQuotaExceeded {
        /// Namespace name.
        namespace: String,
        /// Configured hard session ceiling.
        max_sessions: u64,
    },
    /// Inbound publish rate exceeded the configured message/s or byte/s budget.
    #[error("namespace '{namespace}' rate limited ({reason})")]
    RateLimited {
        /// Namespace name.
        namespace: String,
        /// Which limiter tripped (`"max_messages_per_sec"` or `"max_bytes_per_sec"`).
        reason: &'static str,
    },
}

/// Hard isolation configuration for a single multi-tenant namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NamespaceConfig {
    /// Unique tenant namespace identifier (e.g. `"tenant-a"`).
    pub name: String,
    /// Whether clients may connect and publish under this namespace.
    pub enabled: bool,
    /// Topic mountpoint prefix prepended to client topics (defaults to `"{name}/"` when empty).
    pub mountpoint_prefix: String,
    /// Hard concurrent session cap (`0` = unlimited).
    pub max_sessions: u64,
    /// Inbound publish message rate limit per second (`0` = unlimited).
    pub max_messages_per_sec: u64,
    /// Inbound publish payload byte rate limit per second (`0` = unlimited).
    pub max_bytes_per_sec: u64,
    /// Whether anonymous clients belonging to this namespace are allowed to connect.
    pub allow_anonymous: bool,
}

impl Default for NamespaceConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            mountpoint_prefix: String::new(),
            max_sessions: 0,
            max_messages_per_sec: 0,
            max_bytes_per_sec: 0,
            allow_anonymous: true,
        }
    }
}

impl NamespaceConfig {
    /// Return the effective topic mountpoint prefix (always ending with `/` when non-empty).
    pub fn effective_mountpoint(&self) -> String {
        let raw = if !self.mountpoint_prefix.is_empty() {
            self.mountpoint_prefix.as_str()
        } else {
            self.name.as_str()
        };
        if raw.is_empty() {
            return String::new();
        }
        if raw.ends_with('/') {
            raw.to_string()
        } else {
            format!("{raw}/")
        }
    }
}

/// Point-in-time snapshot of a namespace's isolation quota and traffic counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceMetricsView {
    /// Namespace identifier.
    pub name: String,
    /// Whether the namespace is currently enabled.
    pub enabled: bool,
    /// Effective mountpoint prefix applied to topics in this namespace.
    pub mountpoint_prefix: String,
    /// Current active session count.
    pub active_sessions: u64,
    /// Configured maximum concurrent sessions (`0` = unlimited).
    pub max_sessions: u64,
    /// Total inbound publish messages accepted for this namespace.
    pub messages_in: u64,
    /// Total outbound messages delivered within this namespace.
    pub messages_out: u64,
    /// Total session connection attempts rejected by `max_sessions` or disabled state.
    pub quota_rejected: u64,
    /// Total inbound publishes rejected by message or byte rate limits.
    pub rate_limited: u64,
}

#[derive(Debug, Clone)]
struct Bucket {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate_per_sec: u64) -> Self {
        let cap = (rate_per_sec as f64).max(1.0);
        Self {
            capacity: cap,
            tokens: cap,
            refill_per_sec: cap,
            last: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let dt = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        if dt > 0.0 {
            self.tokens = (self.tokens + dt * self.refill_per_sec).min(self.capacity);
        }
    }
}

#[derive(Debug)]
struct QuotaBuckets {
    msg_bucket: Option<Bucket>,
    byte_bucket: Option<Bucket>,
}

impl QuotaBuckets {
    fn from_config(cfg: &NamespaceConfig) -> Self {
        Self {
            msg_bucket: (cfg.max_messages_per_sec > 0)
                .then(|| Bucket::new(cfg.max_messages_per_sec)),
            byte_bucket: (cfg.max_bytes_per_sec > 0).then(|| Bucket::new(cfg.max_bytes_per_sec)),
        }
    }

    /// Atomically check and debit both message and byte buckets.
    ///
    /// Neither bucket is debited if the other would reject the publish.
    fn try_consume(&mut self, payload_bytes: usize) -> Result<(), &'static str> {
        let now = Instant::now();
        if let Some(mb) = self.msg_bucket.as_mut() {
            mb.refill(now);
            if mb.tokens < 1.0 {
                return Err("max_messages_per_sec");
            }
        }
        let byte_cost = (payload_bytes as f64).max(1.0);
        if let Some(bb) = self.byte_bucket.as_mut() {
            bb.refill(now);
            if bb.tokens < byte_cost {
                return Err("max_bytes_per_sec");
            }
        }
        if let Some(mb) = self.msg_bucket.as_mut() {
            mb.tokens -= 1.0;
        }
        if let Some(bb) = self.byte_bucket.as_mut() {
            bb.tokens -= byte_cost;
        }
        Ok(())
    }
}

/// Live runtime state for one namespace, combining lock-free quota atomics with rate buckets.
pub(crate) struct NamespaceSlot {
    name: String,
    config: RwLock<NamespaceConfig>,
    enabled: AtomicBool,
    allow_anonymous: AtomicBool,
    max_sessions: AtomicU64,
    has_rate_limit: AtomicBool,
    buckets: Mutex<QuotaBuckets>,
    active_sessions: AtomicU64,
    messages_in: AtomicU64,
    messages_out: AtomicU64,
    quota_rejected: AtomicU64,
    rate_limited: AtomicU64,
}

impl NamespaceSlot {
    pub(crate) fn new(cfg: NamespaceConfig) -> Self {
        let enabled = cfg.enabled;
        let allow_anonymous = cfg.allow_anonymous;
        let max_sessions = cfg.max_sessions;
        let has_rate_limit = cfg.max_messages_per_sec > 0 || cfg.max_bytes_per_sec > 0;
        let buckets = QuotaBuckets::from_config(&cfg);
        let name = cfg.name.clone();
        Self {
            name,
            config: RwLock::new(cfg),
            enabled: AtomicBool::new(enabled),
            allow_anonymous: AtomicBool::new(allow_anonymous),
            max_sessions: AtomicU64::new(max_sessions),
            has_rate_limit: AtomicBool::new(has_rate_limit),
            buckets: Mutex::new(buckets),
            active_sessions: AtomicU64::new(0),
            messages_in: AtomicU64::new(0),
            messages_out: AtomicU64::new(0),
            quota_rejected: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
        }
    }

    pub(crate) fn update_config(&self, cfg: NamespaceConfig) {
        self.enabled.store(cfg.enabled, Ordering::Release);
        self.allow_anonymous
            .store(cfg.allow_anonymous, Ordering::Release);
        self.max_sessions.store(cfg.max_sessions, Ordering::Release);
        self.has_rate_limit.store(
            cfg.max_messages_per_sec > 0 || cfg.max_bytes_per_sec > 0,
            Ordering::Release,
        );
        *self.buckets.lock() = QuotaBuckets::from_config(&cfg);
        *self.config.write() = cfg;
    }

    #[inline]
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn allow_anonymous(&self) -> bool {
        self.allow_anonymous.load(Ordering::Acquire)
    }

    pub(crate) fn config_clone(&self) -> NamespaceConfig {
        self.config.read().clone()
    }

    pub(crate) fn effective_mountpoint(&self) -> String {
        self.config.read().effective_mountpoint()
    }

    /// Atomically acquire one session slot using a lock-free CAS loop.
    pub(crate) fn try_acquire_session(&self) -> Result<u64, NamespaceError> {
        if !self.is_enabled() {
            self.quota_rejected.fetch_add(1, Ordering::Relaxed);
            return Err(NamespaceError::Disabled(self.name.clone()));
        }
        let max = self.max_sessions.load(Ordering::Acquire);
        let mut current = self.active_sessions.load(Ordering::Acquire);
        loop {
            if max > 0 && current >= max {
                self.quota_rejected.fetch_add(1, Ordering::Relaxed);
                return Err(NamespaceError::SessionQuotaExceeded {
                    namespace: self.name.clone(),
                    max_sessions: max,
                });
            }
            let next = current.saturating_add(1);
            match self.active_sessions.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next),
                Err(observed) => current = observed,
            }
        }
    }

    /// Atomically release one session slot without ever underflowing below zero.
    pub(crate) fn release_session(&self) -> u64 {
        let mut current = self.active_sessions.load(Ordering::Acquire);
        loop {
            if current == 0 {
                return 0;
            }
            let next = current - 1;
            match self.active_sessions.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    }

    /// Enforce inbound publish message/byte token buckets and update traffic counters.
    pub(crate) fn check_publish_rate(&self, payload_bytes: usize) -> Result<(), NamespaceError> {
        if !self.is_enabled() {
            self.rate_limited.fetch_add(1, Ordering::Relaxed);
            return Err(NamespaceError::Disabled(self.name.clone()));
        }
        if self.has_rate_limit.load(Ordering::Acquire) {
            if let Err(reason) = self.buckets.lock().try_consume(payload_bytes) {
                self.rate_limited.fetch_add(1, Ordering::Relaxed);
                return Err(NamespaceError::RateLimited {
                    namespace: self.name.clone(),
                    reason,
                });
            }
        }
        self.messages_in.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    #[inline]
    pub(crate) fn record_message_out(&self) {
        self.messages_out.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn metrics_view(&self) -> NamespaceMetricsView {
        let cfg = self.config.read();
        NamespaceMetricsView {
            name: self.name.clone(),
            enabled: self.is_enabled(),
            mountpoint_prefix: cfg.effective_mountpoint(),
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
            max_sessions: self.max_sessions.load(Ordering::Relaxed),
            messages_in: self.messages_in.load(Ordering::Relaxed),
            messages_out: self.messages_out.load(Ordering::Relaxed),
            quota_rejected: self.quota_rejected.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
        }
    }
}
