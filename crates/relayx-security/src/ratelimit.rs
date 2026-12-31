//! Production Token-Bucket Rate Limiter mirroring EMQX's `emqx_limiter`.
//!
//! Features:
//! - [`ListenerLimiter`]: global/listener connection rate (`max_conn_rate` + `burst`).
//! - [`ClientLimiter`]: per-client publish rate (`max_msg_rate` + `msg_burst` AND
//!   `max_byte_rate` + `byte_burst`), sharded via `DashMap` with automatic disconnect cleanup
//!   and bounded client tracking to prevent memory exhaustion.
//! - ~1ns atomic fast-path (`is_enabled()`) when rate limiting is disabled.

use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Listener-level connection rate-limiter configuration.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ListenerLimiterConfig {
    /// Enable listener-level connection rate limiting.
    pub enabled: bool,
    /// Maximum accepted connections per second (0 = unlimited).
    pub max_conn_rate: u64,
    /// Maximum burst connections allowed before throttling (0 = defaults to `max_conn_rate`).
    pub burst: u64,
}

/// Per-client message and payload byte rate-limiter configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientLimiterConfig {
    /// Enable per-client message/byte rate limiting.
    pub enabled: bool,
    /// Maximum inbound messages per second per client (0 = unlimited).
    pub max_msg_rate: u64,
    /// Maximum message burst per client (0 = defaults to `max_msg_rate`).
    pub msg_burst: u64,
    /// Maximum inbound payload bytes per second per client (0 = unlimited).
    pub max_byte_rate: u64,
    /// Maximum byte burst per client (0 = defaults to `max_byte_rate`).
    pub byte_burst: u64,
    /// Upper bound on concurrently tracked per-client buckets.
    pub max_tracked_clients: usize,
}

impl Default for ClientLimiterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_msg_rate: 0,
            msg_burst: 0,
            max_byte_rate: 0,
            byte_burst: 0,
            max_tracked_clients: 200_000,
        }
    }
}

/// Combined listener and per-client token-bucket rate limiter configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    /// Listener-wide connection accept rate limit settings.
    pub listener: ListenerLimiterConfig,
    /// Per-client publish message and byte rate limit settings.
    pub client: ClientLimiterConfig,
}

/// Decision returned by [`ListenerLimiter`] and [`ClientLimiter`] checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Request is within budget and permitted.
    Allowed,
    /// Request exceeded the token bucket budget.
    Throttled {
        /// Suggested retry backoff in milliseconds.
        retry_after_ms: u64,
    },
}

impl RateLimitDecision {
    /// Return `true` when this decision permits the operation.
    #[inline]
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }
}

/// Point-in-time operational telemetry for [`RateLimiter`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RateLimiterStats {
    /// Whether the listener connection rate limiter is enabled.
    pub listener_enabled: bool,
    /// Whether the per-client publish rate limiter is enabled.
    pub client_enabled: bool,
    /// Number of clients currently tracked in the per-client bucket table.
    pub tracked_clients: usize,
    /// Cumulative connections rejected by the listener limiter.
    pub listener_throttled_total: u64,
    /// Cumulative publishes rejected due to message-rate exhaustion.
    pub client_msg_throttled_total: u64,
    /// Cumulative publishes rejected due to byte-rate exhaustion.
    pub client_byte_throttled_total: u64,
}

#[derive(Debug, Clone)]
struct Bucket {
    rate_per_sec: f64,
    capacity: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate_per_sec: u64, burst: u64) -> Self {
        let rate = rate_per_sec as f64;
        let cap = if burst > 0 {
            burst as f64
        } else {
            rate.max(1.0)
        };
        Self {
            rate_per_sec: rate,
            capacity: cap,
            tokens: cap,
            last: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let dt = now.duration_since(self.last).as_secs_f64();
        if dt > 0.0 {
            self.tokens = (self.tokens + dt * self.rate_per_sec).min(self.capacity);
            self.last = now;
        }
    }

    fn retry_after_ms_for(&self, cost: f64) -> u64 {
        if self.rate_per_sec <= 0.0 {
            return 1000;
        }
        let deficit = (cost - self.tokens).max(0.0);
        let secs = deficit / self.rate_per_sec;
        ((secs * 1000.0).ceil() as u64).max(1)
    }

    fn try_take(&mut self, cost: f64, now: Instant) -> RateLimitDecision {
        self.refill(now);
        if self.tokens >= cost {
            self.tokens -= cost;
            RateLimitDecision::Allowed
        } else {
            RateLimitDecision::Throttled {
                retry_after_ms: self.retry_after_ms_for(cost),
            }
        }
    }
}

/// Listener-level connection accept rate limiter (`connections/sec + burst`).
pub struct ListenerLimiter {
    enabled: AtomicBool,
    bucket: Mutex<Bucket>,
    /// Cumulative connections rejected by this limiter.
    pub throttled_total: AtomicU64,
}

impl ListenerLimiter {
    /// Create a new [`ListenerLimiter`] from `config`.
    pub fn new(config: ListenerLimiterConfig) -> Self {
        let active = config.enabled && config.max_conn_rate > 0;
        Self {
            enabled: AtomicBool::new(active),
            bucket: Mutex::new(Bucket::new(config.max_conn_rate, config.burst)),
            throttled_total: AtomicU64::new(0),
        }
    }

    /// Return `true` when listener connection throttling is active.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Replace the listener limiter configuration and reset the token bucket.
    pub fn update_config(&self, config: ListenerLimiterConfig) {
        let active = config.enabled && config.max_conn_rate > 0;
        *self.bucket.lock() = Bucket::new(config.max_conn_rate, config.burst);
        self.enabled.store(active, Ordering::Release);
    }

    /// Check whether a new incoming connection is allowed (~1ns fast-path when disabled).
    #[inline]
    pub fn check_connection(&self) -> RateLimitDecision {
        if !self.is_enabled() {
            return RateLimitDecision::Allowed;
        }
        let dec = self.bucket.lock().try_take(1.0, Instant::now());
        if !dec.is_allowed() {
            self.throttled_total.fetch_add(1, Ordering::Relaxed);
        }
        dec
    }

    /// Convenience boolean wrapper around [`Self::check_connection`].
    #[inline]
    pub fn allow(&self) -> bool {
        self.check_connection().is_allowed()
    }
}

struct ClientBucketState {
    msg_bucket: Option<Bucket>,
    byte_bucket: Option<Bucket>,
    last_seen: Instant,
}

/// Per-client sharded message & byte rate limiter (`messages/sec + bytes/sec + burst`).
pub struct ClientLimiter {
    enabled: AtomicBool,
    config: parking_lot::RwLock<ClientLimiterConfig>,
    clients: DashMap<String, Mutex<ClientBucketState>>,
    /// Cumulative publishes rejected by the per-client message-rate limit.
    pub throttled_msgs_total: AtomicU64,
    /// Cumulative publishes rejected by the per-client byte-rate limit.
    pub throttled_bytes_total: AtomicU64,
}

impl ClientLimiter {
    /// Create a new [`ClientLimiter`] from `config`.
    pub fn new(config: ClientLimiterConfig) -> Self {
        let active = config.enabled && (config.max_msg_rate > 0 || config.max_byte_rate > 0);
        Self {
            enabled: AtomicBool::new(active),
            config: parking_lot::RwLock::new(config),
            clients: DashMap::new(),
            throttled_msgs_total: AtomicU64::new(0),
            throttled_bytes_total: AtomicU64::new(0),
        }
    }

    /// Return `true` when per-client publish rate limiting is active.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Replace the per-client limiter configuration and clear cached buckets.
    pub fn update_config(&self, config: ClientLimiterConfig) {
        let active = config.enabled && (config.max_msg_rate > 0 || config.max_byte_rate > 0);
        *self.config.write() = config;
        self.clients.clear();
        self.enabled.store(active, Ordering::Release);
    }

    /// Check and consume `msg_count` messages and `payload_bytes` bytes for `client_id`.
    /// Atomic across both buckets: if either bucket rejects, neither bucket is charged.
    #[inline]
    pub fn check_publish(
        &self,
        client_id: &str,
        msg_count: u64,
        payload_bytes: u64,
    ) -> RateLimitDecision {
        if !self.is_enabled() {
            return RateLimitDecision::Allowed;
        }
        self.check_publish_slow(client_id, msg_count, payload_bytes)
    }

    #[cold]
    fn check_publish_slow(
        &self,
        client_id: &str,
        msg_count: u64,
        payload_bytes: u64,
    ) -> RateLimitDecision {
        let now = Instant::now();
        if let Some(entry) = self.clients.get(client_id) {
            return self.charge_client(&entry, msg_count, payload_bytes, now);
        }

        let cfg = self.config.read().clone();
        let max_tracked = cfg.max_tracked_clients.max(1);
        if self.clients.len() >= max_tracked {
            let victim = self.clients.iter().next().map(|e| e.key().clone());
            if let Some(victim) = victim {
                self.clients.remove(&victim);
            }
        }

        let state = ClientBucketState {
            msg_bucket: if cfg.max_msg_rate > 0 {
                Some(Bucket::new(cfg.max_msg_rate, cfg.msg_burst))
            } else {
                None
            },
            byte_bucket: if cfg.max_byte_rate > 0 {
                Some(Bucket::new(cfg.max_byte_rate, cfg.byte_burst))
            } else {
                None
            },
            last_seen: now,
        };
        let entry = self
            .clients
            .entry(client_id.to_string())
            .or_insert_with(|| Mutex::new(state));
        self.charge_client(entry.value(), msg_count, payload_bytes, now)
    }

    fn charge_client(
        &self,
        cell: &Mutex<ClientBucketState>,
        msg_count: u64,
        payload_bytes: u64,
        now: Instant,
    ) -> RateLimitDecision {
        let mut st = cell.lock();
        st.last_seen = now;

        let msg_cost = msg_count as f64;
        let byte_cost = payload_bytes as f64;

        let mut retry_ms: Option<u64> = None;
        let mut msg_failed = false;
        let mut byte_failed = false;

        if let Some(mb) = st.msg_bucket.as_mut() {
            mb.refill(now);
            if msg_cost > 0.0 && mb.tokens < msg_cost {
                msg_failed = true;
                retry_ms = Some(mb.retry_after_ms_for(msg_cost));
            }
        }
        if let Some(bb) = st.byte_bucket.as_mut() {
            bb.refill(now);
            if byte_cost > 0.0 && bb.tokens < byte_cost {
                byte_failed = true;
                let r = bb.retry_after_ms_for(byte_cost);
                retry_ms = Some(retry_ms.map_or(r, |cur| cur.max(r)));
            }
        }

        if let Some(ms) = retry_ms {
            if msg_failed {
                self.throttled_msgs_total.fetch_add(1, Ordering::Relaxed);
            }
            if byte_failed {
                self.throttled_bytes_total.fetch_add(1, Ordering::Relaxed);
            }
            return RateLimitDecision::Throttled { retry_after_ms: ms };
        }

        if let Some(mb) = st.msg_bucket.as_mut() {
            mb.tokens = (mb.tokens - msg_cost).max(0.0);
        }
        if let Some(bb) = st.byte_bucket.as_mut() {
            bb.tokens = (bb.tokens - byte_cost).max(0.0);
        }
        RateLimitDecision::Allowed
    }

    /// Remove a disconnected client's bucket immediately to prevent unbounded memory growth.
    #[inline]
    pub fn remove_client(&self, client_id: &str) {
        if !self.is_enabled() {
            return;
        }
        self.clients.remove(client_id);
    }

    /// Prune idle client entries older than `idle_secs`.
    pub fn prune_idle(&self, idle_secs: u64) -> usize {
        let Some(cutoff) = Instant::now().checked_sub(Duration::from_secs(idle_secs)) else {
            return 0;
        };
        let mut stale = Vec::new();
        for entry in self.clients.iter() {
            if entry.value().lock().last_seen < cutoff {
                stale.push(entry.key().clone());
            }
        }
        let n = stale.len();
        for k in stale {
            self.clients.remove(&k);
        }
        n
    }

    /// Return the current number of tracked client rate-limit buckets.
    pub fn tracked_clients(&self) -> usize {
        self.clients.len()
    }
}

/// Unified EMQX-style rate limiter combining [`ListenerLimiter`] and [`ClientLimiter`].
pub struct RateLimiter {
    /// Listener-wide connection accept rate limiter.
    pub listener: ListenerLimiter,
    /// Per-client sharded message and payload byte limiter.
    pub client: ClientLimiter,
}

impl RateLimiter {
    /// Construct a new [`RateLimiter`] from `config`.
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            listener: ListenerLimiter::new(config.listener),
            client: ClientLimiter::new(config.client),
        }
    }

    /// ~1ns atomic fast-path check indicating whether any rate limiter is active.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.listener.is_enabled() || self.client.is_enabled()
    }

    /// Return a snapshot of current listener and client rate-limiter telemetry.
    pub fn stats(&self) -> RateLimiterStats {
        RateLimiterStats {
            listener_enabled: self.listener.is_enabled(),
            client_enabled: self.client.is_enabled(),
            tracked_clients: self.client.tracked_clients(),
            listener_throttled_total: self.listener.throttled_total.load(Ordering::Relaxed),
            client_msg_throttled_total: self.client.throttled_msgs_total.load(Ordering::Relaxed),
            client_byte_throttled_total: self.client.throttled_bytes_total.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn capacity_evicts_prior_client() {
        let limiter = ClientLimiter::new(ClientLimiterConfig {
            enabled: true,
            max_msg_rate: 1,
            msg_burst: 1,
            max_tracked_clients: 1,
            ..Default::default()
        });
        assert!(limiter.check_publish("a", 1, 1).is_allowed());
        assert!(limiter.check_publish("b", 1, 1).is_allowed());
        assert_eq!(limiter.tracked_clients(), 1);
        assert!(limiter.clients.contains_key("b"));
    }

    use super::*;
    use std::thread;

    #[test]
    fn test_listener_and_client_token_bucket_burst_refill_throttle() {
        let limiter = RateLimiter::new(RateLimitConfig {
            listener: ListenerLimiterConfig {
                enabled: true,
                max_conn_rate: 20, // 20/s => 1 token every 50ms
                burst: 3,
            },
            client: ClientLimiterConfig {
                enabled: true,
                max_msg_rate: 20,
                msg_burst: 2,
                max_byte_rate: 2_000,
                byte_burst: 200,
                max_tracked_clients: 100,
            },
        });

        assert!(limiter.is_enabled());

        // Listener burst of 3 passes immediately, 4th throttles
        assert!(limiter.listener.allow());
        assert!(limiter.listener.allow());
        assert!(limiter.listener.allow());
        assert!(matches!(
            limiter.listener.check_connection(),
            RateLimitDecision::Throttled { retry_after_ms } if retry_after_ms > 0
        ));
        assert_eq!(limiter.stats().listener_throttled_total, 1);

        // Wait for listener refill (> 50ms) -> 1 connection allowed again
        thread::sleep(Duration::from_millis(75));
        assert!(limiter.listener.allow());

        // Client byte limit rejects oversized 250B publish WITHOUT draining message tokens!
        assert!(matches!(
            limiter.client.check_publish("dev1", 1, 250),
            RateLimitDecision::Throttled { .. }
        ));
        assert_eq!(limiter.stats().client_byte_throttled_total, 1);
        assert_eq!(limiter.stats().client_msg_throttled_total, 0);

        // Because rejected byte publish did not consume msg tokens, full burst of 2x100B still passes
        assert!(limiter.client.check_publish("dev1", 1, 100).is_allowed());
        assert!(limiter.client.check_publish("dev1", 1, 100).is_allowed());
        // 3rd publish throttles on both msg & byte buckets
        assert!(matches!(
            limiter.client.check_publish("dev1", 1, 50),
            RateLimitDecision::Throttled { .. }
        ));
        assert_eq!(limiter.client.tracked_clients(), 1);

        // Cleanup on disconnect frees per-client state
        limiter.client.remove_client("dev1");
        assert_eq!(limiter.client.tracked_clients(), 0);
    }
}
