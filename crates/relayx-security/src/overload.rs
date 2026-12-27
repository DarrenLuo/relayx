//! Overload Protection (OLP) mirroring EMQX's `emqx_olp`.
//!
//! Tracks lock-free gauges for active connections, global inflight messages, and global
//! message queue depth with high/low watermark hysteresis to drive connection shedding
//! and publish backpressure without oscillation.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

/// Configuration for [`OverloadProtection`] (`emqx_olp`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OverloadConfig {
    /// Enable overload protection (default `false` for zero-overhead single-node defaults).
    pub enabled: bool,
    /// Maximum concurrent connections before shedding (0 = unlimited).
    pub max_connections: usize,
    /// Maximum global inflight QoS 1/2 messages across all sessions (0 = unlimited).
    pub max_inflight_global: usize,
    /// Maximum global queued messages across all sessions (0 = unlimited).
    pub max_mqueue_global: usize,
    /// Utilization percentage (1..=100) to enter overloaded state.
    pub high_watermark_pct: u8,
    /// Utilization percentage (0..100) below which overloaded state clears (hysteresis).
    pub low_watermark_pct: u8,
    /// Reject new incoming connections when overloaded.
    pub shed_new_connections: bool,
    /// Backpressure publish delay in milliseconds when overloaded (0 = no delay).
    pub delay_publish_ms: u64,
}

impl Default for OverloadConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_connections: 0,
            max_inflight_global: 0,
            max_mqueue_global: 0,
            high_watermark_pct: 85,
            low_watermark_pct: 70,
            shed_new_connections: true,
            delay_publish_ms: 10,
        }
    }
}

/// Admission or backpressure action produced by [`OverloadProtection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverloadDecision {
    /// Proceed normally without delay.
    Allow,
    /// Apply cooperative publish backpressure for the given duration.
    Delay(Duration),
    /// Reject the incoming connection to protect broker stability.
    Shed {
        /// Machine-readable reason string.
        reason: &'static str,
    },
}

/// Point-in-time snapshot of [`OverloadProtection`] gauges and counters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverloadStatus {
    /// Whether overload protection is enabled.
    pub enabled: bool,
    /// Whether the broker is currently in the overloaded state.
    pub overloaded: bool,
    /// Current active connection count.
    pub active_connections: usize,
    /// Configured maximum connection threshold (`0` = unlimited).
    pub max_connections: usize,
    /// Current global inflight QoS 1/2 message gauge.
    pub global_inflight: usize,
    /// Configured maximum global inflight threshold (`0` = unlimited).
    pub max_inflight_global: usize,
    /// Current global queued message gauge.
    pub global_mqueue: usize,
    /// Configured maximum global message queue threshold (`0` = unlimited).
    pub max_mqueue_global: usize,
    /// Peak utilization percentage across all configured gauges (`0`..=`100`).
    pub utilization_pct: u8,
    /// Total connections shed due to overload or `max_connections`.
    pub shed_total: u64,
    /// Total publishes delayed by backpressure.
    pub backpressure_total: u64,
}

/// Lock-free overload protection monitor with high/low watermark hysteresis.
pub struct OverloadProtection {
    config: OverloadConfig,
    enabled: AtomicBool,
    overloaded: AtomicBool,
    active_connections: AtomicUsize,
    global_inflight: AtomicUsize,
    global_mqueue: AtomicUsize,
    /// Cumulative number of connections shed due to overload.
    pub shed_total: AtomicU64,
    /// Cumulative number of publishes delayed by overload backpressure.
    pub backpressure_total: AtomicU64,
}

impl OverloadProtection {
    /// Construct a new [`OverloadProtection`] instance from `config`.
    pub fn new(config: OverloadConfig) -> Self {
        let enabled = config.enabled;
        Self {
            config,
            enabled: AtomicBool::new(enabled),
            overloaded: AtomicBool::new(false),
            active_connections: AtomicUsize::new(0),
            global_inflight: AtomicUsize::new(0),
            global_mqueue: AtomicUsize::new(0),
            shed_total: AtomicU64::new(0),
            backpressure_total: AtomicU64::new(0),
        }
    }

    /// Return `true` when overload protection is enabled.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Dynamically enable or disable overload protection.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
        if !enabled {
            self.overloaded.store(false, Ordering::Release);
        }
    }

    /// Return `true` when overload protection is enabled and currently overloaded.
    #[inline]
    pub fn is_overloaded(&self) -> bool {
        self.enabled.load(Ordering::Acquire) && self.overloaded.load(Ordering::Acquire)
    }

    /// Increment active connection gauge and re-evaluate overload hysteresis.
    #[inline]
    pub fn inc_connections(&self) -> usize {
        let v = self.active_connections.fetch_add(1, Ordering::Relaxed) + 1;
        if self.is_enabled() {
            self.evaluate_hysteresis();
        }
        v
    }

    /// Decrement active connection gauge (saturating at 0) and re-evaluate hysteresis.
    #[inline]
    pub fn dec_connections(&self) -> usize {
        let mut cur = self.active_connections.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(1);
            match self.active_connections.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    if self.is_enabled() {
                        self.evaluate_hysteresis();
                    }
                    return next;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Update global inflight message gauge.
    #[inline]
    pub fn set_global_inflight(&self, val: usize) {
        self.global_inflight.store(val, Ordering::Relaxed);
        if self.is_enabled() {
            self.evaluate_hysteresis();
        }
    }

    /// Update global queued message gauge.
    #[inline]
    pub fn set_global_mqueue(&self, val: usize) {
        self.global_mqueue.store(val, Ordering::Relaxed);
        if self.is_enabled() {
            self.evaluate_hysteresis();
        }
    }

    /// Fast-path (~1ns) check for accepting a new incoming client connection.
    #[inline]
    pub fn check_new_connection(&self) -> OverloadDecision {
        if !self.is_enabled() {
            return OverloadDecision::Allow;
        }
        let active = self.active_connections.load(Ordering::Relaxed);
        if self.config.max_connections > 0 && active >= self.config.max_connections {
            self.shed_total.fetch_add(1, Ordering::Relaxed);
            return OverloadDecision::Shed {
                reason: "max_connections_exceeded",
            };
        }
        if self.config.shed_new_connections && self.overloaded.load(Ordering::Acquire) {
            self.shed_total.fetch_add(1, Ordering::Relaxed);
            return OverloadDecision::Shed {
                reason: "broker_overloaded",
            };
        }
        OverloadDecision::Allow
    }

    /// Fast-path (~1ns) backpressure check for inbound PUBLISH handling.
    #[inline]
    pub fn check_publish_backpressure(&self) -> OverloadDecision {
        if !self.is_enabled() {
            return OverloadDecision::Allow;
        }
        if !self.overloaded.load(Ordering::Acquire) {
            return OverloadDecision::Allow;
        }
        self.backpressure_total.fetch_add(1, Ordering::Relaxed);
        if self.config.delay_publish_ms > 0 {
            OverloadDecision::Delay(Duration::from_millis(self.config.delay_publish_ms))
        } else {
            OverloadDecision::Allow
        }
    }

    /// Compute peak utilization percentage across all configured gauges.
    pub fn utilization_pct(&self) -> u8 {
        let mut peak = 0u8;
        let conn = self.active_connections.load(Ordering::Relaxed);
        if self.config.max_connections > 0 {
            peak = peak.max(pct(conn, self.config.max_connections));
        }
        let inflight = self.global_inflight.load(Ordering::Relaxed);
        if self.config.max_inflight_global > 0 {
            peak = peak.max(pct(inflight, self.config.max_inflight_global));
        }
        let mq = self.global_mqueue.load(Ordering::Relaxed);
        if self.config.max_mqueue_global > 0 {
            peak = peak.max(pct(mq, self.config.max_mqueue_global));
        }
        peak
    }

    fn evaluate_hysteresis(&self) {
        let util = self.utilization_pct();
        let currently = self.overloaded.load(Ordering::Acquire);
        if !currently && util >= self.config.high_watermark_pct {
            self.overloaded.store(true, Ordering::Release);
        } else if currently && util <= self.config.low_watermark_pct {
            self.overloaded.store(false, Ordering::Release);
        }
    }

    /// Return a full snapshot of overload gauges, thresholds, and shedding counters.
    pub fn status(&self) -> OverloadStatus {
        OverloadStatus {
            enabled: self.is_enabled(),
            overloaded: self.is_overloaded(),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            max_connections: self.config.max_connections,
            global_inflight: self.global_inflight.load(Ordering::Relaxed),
            max_inflight_global: self.config.max_inflight_global,
            global_mqueue: self.global_mqueue.load(Ordering::Relaxed),
            max_mqueue_global: self.config.max_mqueue_global,
            utilization_pct: self.utilization_pct(),
            shed_total: self.shed_total.load(Ordering::Relaxed),
            backpressure_total: self.backpressure_total.load(Ordering::Relaxed),
        }
    }
}

#[inline]
fn pct(val: usize, max: usize) -> u8 {
    if max == 0 {
        return 0;
    }
    ((val.saturating_mul(100)) / max).min(100) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_overload_hysteresis_and_shedding() {
        let olp = OverloadProtection::new(OverloadConfig {
            enabled: true,
            max_connections: 100,
            max_inflight_global: 1000,
            max_mqueue_global: 0,
            high_watermark_pct: 80,
            low_watermark_pct: 60,
            shed_new_connections: true,
            delay_publish_ms: 15,
        });

        assert_eq!(olp.check_new_connection(), OverloadDecision::Allow);
        olp.set_global_inflight(750); // 75% < 80%
        assert!(!olp.is_overloaded());

        olp.set_global_inflight(850); // 85% >= 80% -> enters overload
        assert!(olp.is_overloaded());
        assert_eq!(
            olp.check_new_connection(),
            OverloadDecision::Shed {
                reason: "broker_overloaded"
            }
        );
        assert_eq!(
            olp.check_publish_backpressure(),
            OverloadDecision::Delay(Duration::from_millis(15))
        );

        // Hysteresis: dropping to 70% stays overloaded because 70% > 60% low watermark
        olp.set_global_inflight(700);
        assert!(olp.is_overloaded());

        // Dropping to 55% <= 60% clears overload
        olp.set_global_inflight(550);
        assert!(!olp.is_overloaded());
        assert_eq!(olp.check_new_connection(), OverloadDecision::Allow);
    }
}
