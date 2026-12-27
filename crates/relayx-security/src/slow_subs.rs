//! Slow Subscriber Monitor mirroring EMQX's `emqx_slow_subs`.
//!
//! Tracks the top-K slowest subscribers whose delivery latency exceeds `threshold_ms`,
//! guarded by an atomic fast-path (`enabled` + `threshold_ms`) costing ~1ns when idle
//! or when deliveries are faster than the threshold.

use dashmap::DashMap;
use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// Latency phase tracked by [`SlowSubsMonitor`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlowSubStatsType {
    /// End-to-end delivery latency from publish receipt to client flush.
    #[default]
    Whole,
    /// Internal broker routing and queueing latency.
    Internal,
    /// Client socket write and acknowledgment response latency.
    Response,
}

/// Configuration for [`SlowSubsMonitor`] (`emqx_slow_subs`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SlowSubsConfig {
    /// Enable slow subscriber tracking (default `false`).
    pub enabled: bool,
    /// Latency threshold in milliseconds above which a delivery is recorded (EMQX default: 500ms).
    pub threshold_ms: u64,
    /// Number of slowest records returned in top-K queries (EMQX default: 1000).
    pub top_k: usize,
    /// Expiration interval in seconds for stale records (EMQX default: 300s).
    pub expire_interval_secs: u64,
    /// Latency measurement phase (`whole`, `internal`, `response`).
    pub stats_type: SlowSubStatsType,
}

impl Default for SlowSubsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold_ms: 500,
            top_k: 1000,
            expire_interval_secs: 300,
            stats_type: SlowSubStatsType::Whole,
        }
    }
}

/// Slow subscriber delivery latency record returned by [`SlowSubsMonitor::top_k`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlowSubRecord {
    /// Subscriber MQTT client identifier.
    pub clientid: String,
    /// Topic experiencing slow delivery.
    pub topic: String,
    /// Most recent observed latency in milliseconds.
    pub timespan_ms: u64,
    /// Maximum observed latency in milliseconds.
    pub max_timespan_ms: u64,
    /// Average observed latency in milliseconds across recorded samples.
    pub avg_timespan_ms: f64,
    /// Total number of slow deliveries recorded for this `(clientid, topic)` pair.
    pub count: u64,
    /// Broker node name reporting this record.
    pub node: String,
    /// Unix epoch timestamp in milliseconds of the last slow delivery.
    pub last_update_time: u64,
}

struct InternalRecord {
    clientid: String,
    topic: String,
    last_timespan_ms: u64,
    max_timespan_ms: u64,
    total_timespan_ms: u64,
    count: u64,
    last_update_time_ms: u64,
}

/// Bounded top-K slow subscriber monitor mirroring EMQX's `emqx_slow_subs`.
pub struct SlowSubsMonitor {
    enabled: AtomicBool,
    threshold_ms: AtomicU64,
    top_k: AtomicUsize,
    expire_interval_ms: AtomicU64,
    node_name: String,
    records: DashMap<(String, String), InternalRecord>,
}

impl SlowSubsMonitor {
    /// Construct a new [`SlowSubsMonitor`] for `node_name`.
    pub fn new(config: SlowSubsConfig, node_name: impl Into<String>) -> Self {
        Self {
            enabled: AtomicBool::new(config.enabled),
            threshold_ms: AtomicU64::new(config.threshold_ms),
            top_k: AtomicUsize::new(config.top_k.max(1)),
            expire_interval_ms: AtomicU64::new(config.expire_interval_secs.saturating_mul(1000)),
            node_name: node_name.into(),
            records: DashMap::new(),
        }
    }

    /// Return `true` when slow subscriber tracking is enabled.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Update live slow-subscriber tracking thresholds atomically.
    pub fn update_config(&self, config: &SlowSubsConfig) {
        self.enabled.store(config.enabled, Ordering::Release);
        self.threshold_ms
            .store(config.threshold_ms, Ordering::Release);
        self.top_k.store(config.top_k.max(1), Ordering::Release);
        self.expire_interval_ms.store(
            config.expire_interval_secs.saturating_mul(1000),
            Ordering::Release,
        );
    }

    /// Return a snapshot of the active [`SlowSubsConfig`].
    pub fn config_snapshot(&self) -> SlowSubsConfig {
        SlowSubsConfig {
            enabled: self.is_enabled(),
            threshold_ms: self.threshold_ms.load(Ordering::Relaxed),
            top_k: self.top_k.load(Ordering::Relaxed),
            expire_interval_secs: self.expire_interval_ms.load(Ordering::Relaxed) / 1000,
            stats_type: SlowSubStatsType::Whole,
        }
    }

    /// Record a message delivery latency. Zero-lock ~1ns fast-path when disabled or below threshold.
    #[inline]
    pub fn record_delivery(&self, client_id: &str, topic: &str, latency_ms: u64) {
        if !self.enabled.load(Ordering::Acquire) {
            return;
        }
        if latency_ms < self.threshold_ms.load(Ordering::Relaxed) {
            return;
        }
        self.record_slow_cold(client_id, topic, latency_ms);
    }

    #[cold]
    fn record_slow_cold(&self, client_id: &str, topic: &str, latency_ms: u64) {
        let now = now_ms();
        let key = (client_id.to_string(), topic.to_string());

        let max_entries = self.top_k.load(Ordering::Relaxed).saturating_mul(4).max(64);
        if self.records.len() >= max_entries && !self.records.contains_key(&key) {
            self.prune_to_capacity(max_entries / 2);
        }

        self.records
            .entry(key)
            .and_modify(|r| {
                r.last_timespan_ms = latency_ms;
                r.max_timespan_ms = r.max_timespan_ms.max(latency_ms);
                r.total_timespan_ms = r.total_timespan_ms.saturating_add(latency_ms);
                r.count = r.count.saturating_add(1);
                r.last_update_time_ms = now;
            })
            .or_insert_with(|| InternalRecord {
                clientid: client_id.to_string(),
                topic: topic.to_string(),
                last_timespan_ms: latency_ms,
                max_timespan_ms: latency_ms,
                total_timespan_ms: latency_ms,
                count: 1,
                last_update_time_ms: now,
            });
    }

    /// Return the top-K slowest subscriber records sorted descending by `max_timespan_ms`.
    pub fn top_k(&self, limit: Option<usize>) -> Vec<SlowSubRecord> {
        let now = now_ms();
        let expire_ms = self.expire_interval_ms.load(Ordering::Relaxed);
        let k = limit
            .unwrap_or_else(|| self.top_k.load(Ordering::Relaxed))
            .min(self.top_k.load(Ordering::Relaxed));

        let mut expired = Vec::new();
        let mut results = Vec::new();

        for entry in self.records.iter() {
            let r = entry.value();
            if expire_ms > 0 && now.saturating_sub(r.last_update_time_ms) > expire_ms {
                expired.push(entry.key().clone());
                continue;
            }
            let avg = if r.count > 0 {
                r.total_timespan_ms as f64 / r.count as f64
            } else {
                0.0
            };
            results.push(SlowSubRecord {
                clientid: r.clientid.clone(),
                topic: r.topic.clone(),
                timespan_ms: r.last_timespan_ms,
                max_timespan_ms: r.max_timespan_ms,
                avg_timespan_ms: avg,
                count: r.count,
                node: self.node_name.clone(),
                last_update_time: r.last_update_time_ms,
            });
        }

        for key in expired {
            self.records.remove(&key);
        }

        results.sort_by(|a, b| {
            b.max_timespan_ms
                .cmp(&a.max_timespan_ms)
                .then_with(|| b.timespan_ms.cmp(&a.timespan_ms))
        });
        results.truncate(k);
        results
    }

    /// Clear all recorded slow subscriber entries.
    pub fn clear(&self) {
        self.records.clear();
    }

    fn prune_to_capacity(&self, target: usize) {
        let mut scored: Vec<((String, String), u64)> = self
            .records
            .iter()
            .map(|e| (e.key().clone(), e.value().max_timespan_ms))
            .collect();
        if scored.len() <= target {
            return;
        }
        // Sort ascending by max_timespan_ms so fastest entries are pruned first
        scored.sort_by_key(|(_, ms)| *ms);
        let drop_count = scored.len() - target;
        for (k, _) in scored.into_iter().take(drop_count) {
            self.records.remove(&k);
        }
    }
}

fn now_ms() -> u64 {
    now_epoch_ms()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_slow_subs_top_k_ordering() {
        let mon = SlowSubsMonitor::new(
            SlowSubsConfig {
                enabled: true,
                threshold_ms: 100,
                top_k: 2,
                expire_interval_secs: 60,
                ..Default::default()
            },
            "node1",
        );

        mon.record_delivery("fast", "t/1", 20); // below threshold -> ignored
        mon.record_delivery("c1", "t/1", 150);
        mon.record_delivery("c2", "t/2", 900);
        mon.record_delivery("c3", "t/3", 400);
        mon.record_delivery("c1", "t/1", 250);

        let top = mon.top_k(None);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].clientid, "c2");
        assert_eq!(top[0].max_timespan_ms, 900);
        assert_eq!(top[1].clientid, "c3");
        assert_eq!(top[1].max_timespan_ms, 400);
    }
}
