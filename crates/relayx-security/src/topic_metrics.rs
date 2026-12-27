//! Per-Topic Metrics Registry mirroring EMQX's `emqx_topic_metrics`.
//!
//! Tracks `messages.in`, `messages.out`, `messages.dropped`, and per-QoS counters for
//! registered topics. Guarded by an `AtomicBool` fast path (~1ns overhead when empty).

use dashmap::DashMap;
use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

struct TopicCounters {
    messages_in: AtomicU64,
    messages_out: AtomicU64,
    messages_dropped: AtomicU64,
    messages_qos0_in: AtomicU64,
    messages_qos0_out: AtomicU64,
    messages_qos1_in: AtomicU64,
    messages_qos1_out: AtomicU64,
    messages_qos2_in: AtomicU64,
    messages_qos2_out: AtomicU64,
    reset_time_ms: AtomicU64,
}

impl TopicCounters {
    fn new() -> Self {
        Self {
            messages_in: AtomicU64::new(0),
            messages_out: AtomicU64::new(0),
            messages_dropped: AtomicU64::new(0),
            messages_qos0_in: AtomicU64::new(0),
            messages_qos0_out: AtomicU64::new(0),
            messages_qos1_in: AtomicU64::new(0),
            messages_qos1_out: AtomicU64::new(0),
            messages_qos2_in: AtomicU64::new(0),
            messages_qos2_out: AtomicU64::new(0),
            reset_time_ms: AtomicU64::new(now_ms()),
        }
    }

    fn reset(&self) {
        self.messages_in.store(0, Ordering::Relaxed);
        self.messages_out.store(0, Ordering::Relaxed);
        self.messages_dropped.store(0, Ordering::Relaxed);
        self.messages_qos0_in.store(0, Ordering::Relaxed);
        self.messages_qos0_out.store(0, Ordering::Relaxed);
        self.messages_qos1_in.store(0, Ordering::Relaxed);
        self.messages_qos1_out.store(0, Ordering::Relaxed);
        self.messages_qos2_in.store(0, Ordering::Relaxed);
        self.messages_qos2_out.store(0, Ordering::Relaxed);
        self.reset_time_ms.store(now_ms(), Ordering::Relaxed);
    }

    fn snapshot(&self, topic: &str) -> TopicMetricsSnapshot {
        TopicMetricsSnapshot {
            topic: topic.to_string(),
            messages_in: self.messages_in.load(Ordering::Relaxed),
            messages_out: self.messages_out.load(Ordering::Relaxed),
            messages_dropped: self.messages_dropped.load(Ordering::Relaxed),
            messages_qos0_in: self.messages_qos0_in.load(Ordering::Relaxed),
            messages_qos0_out: self.messages_qos0_out.load(Ordering::Relaxed),
            messages_qos1_in: self.messages_qos1_in.load(Ordering::Relaxed),
            messages_qos1_out: self.messages_qos1_out.load(Ordering::Relaxed),
            messages_qos2_in: self.messages_qos2_in.load(Ordering::Relaxed),
            messages_qos2_out: self.messages_qos2_out.load(Ordering::Relaxed),
            reset_time_ms: self.reset_time_ms.load(Ordering::Relaxed),
        }
    }
}

/// Point-in-time per-topic message counters matching EMQX `/api/v5/mqtt/topic_metrics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopicMetricsSnapshot {
    /// Registered concrete topic name.
    pub topic: String,
    /// Total inbound messages received on this topic.
    #[serde(rename = "messages.in.count")]
    pub messages_in: u64,
    /// Total outbound messages delivered for this topic.
    #[serde(rename = "messages.out.count")]
    pub messages_out: u64,
    /// Total messages dropped on this topic.
    #[serde(rename = "messages.dropped.count")]
    pub messages_dropped: u64,
    /// Inbound QoS 0 message count.
    #[serde(rename = "messages.qos0.in.count")]
    pub messages_qos0_in: u64,
    /// Outbound QoS 0 message count.
    #[serde(rename = "messages.qos0.out.count")]
    pub messages_qos0_out: u64,
    /// Inbound QoS 1 message count.
    #[serde(rename = "messages.qos1.in.count")]
    pub messages_qos1_in: u64,
    /// Outbound QoS 1 message count.
    #[serde(rename = "messages.qos1.out.count")]
    pub messages_qos1_out: u64,
    /// Inbound QoS 2 message count.
    #[serde(rename = "messages.qos2.in.count")]
    pub messages_qos2_in: u64,
    /// Outbound QoS 2 message count.
    #[serde(rename = "messages.qos2.out.count")]
    pub messages_qos2_out: u64,
    /// Unix epoch timestamp in milliseconds of the last counter reset.
    pub reset_time_ms: u64,
}

/// Lock-free per-topic message metrics registry mirroring `emqx_topic_metrics`.
pub struct TopicMetricsRegistry {
    has_topics: AtomicBool,
    topics: DashMap<String, Arc<TopicCounters>>,
}

impl Default for TopicMetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl TopicMetricsRegistry {
    /// Create an empty [`TopicMetricsRegistry`].
    pub fn new() -> Self {
        Self {
            has_topics: AtomicBool::new(false),
            topics: DashMap::new(),
        }
    }

    /// Lock-free ~1ns fast-path guard returning `true` when at least one topic is registered.
    #[inline]
    pub fn has_registered_topics(&self) -> bool {
        self.has_topics.load(Ordering::Acquire)
    }

    /// Register a topic for per-topic metrics collection. Returns `true` if newly added.
    pub fn register(&self, topic: String) -> bool {
        if self.topics.contains_key(&topic) {
            return false;
        }
        self.topics.insert(topic, Arc::new(TopicCounters::new()));
        self.has_topics.store(true, Ordering::Release);
        true
    }

    /// Unregister a topic from metrics collection. Returns `true` if it existed.
    pub fn unregister(&self, topic: &str) -> bool {
        let removed = self.topics.remove(topic).is_some();
        self.has_topics
            .store(!self.topics.is_empty(), Ordering::Release);
        removed
    }

    /// Record an inbound message on `topic` with `qos` (`0`, `1`, or `2`).
    #[inline]
    pub fn record_in(&self, topic: &str, qos: u8) {
        if !self.has_topics.load(Ordering::Acquire) {
            return;
        }
        if let Some(c) = self.topics.get(topic) {
            c.messages_in.fetch_add(1, Ordering::Relaxed);
            match qos {
                0 => {
                    c.messages_qos0_in.fetch_add(1, Ordering::Relaxed);
                }
                1 => {
                    c.messages_qos1_in.fetch_add(1, Ordering::Relaxed);
                }
                2 => {
                    c.messages_qos2_in.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    }

    /// Record `count` outbound deliveries on `topic` with `qos`.
    #[inline]
    pub fn record_out(&self, topic: &str, qos: u8, count: u64) {
        if count == 0 || !self.has_topics.load(Ordering::Acquire) {
            return;
        }
        if let Some(c) = self.topics.get(topic) {
            c.messages_out.fetch_add(count, Ordering::Relaxed);
            match qos {
                0 => {
                    c.messages_qos0_out.fetch_add(count, Ordering::Relaxed);
                }
                1 => {
                    c.messages_qos1_out.fetch_add(count, Ordering::Relaxed);
                }
                2 => {
                    c.messages_qos2_out.fetch_add(count, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    }

    /// Record `count` dropped messages on `topic`.
    #[inline]
    pub fn record_dropped(&self, topic: &str, count: u64) {
        if count == 0 || !self.has_topics.load(Ordering::Acquire) {
            return;
        }
        if let Some(c) = self.topics.get(topic) {
            c.messages_dropped.fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Snapshot counters for a single registered topic.
    pub fn get(&self, topic: &str) -> Option<TopicMetricsSnapshot> {
        self.topics.get(topic).map(|e| e.value().snapshot(topic))
    }

    /// Snapshot counters for all registered topics sorted alphabetically.
    pub fn list(&self) -> Vec<TopicMetricsSnapshot> {
        let mut out: Vec<_> = self
            .topics
            .iter()
            .map(|e| e.value().snapshot(e.key()))
            .collect();
        out.sort_by(|a, b| a.topic.cmp(&b.topic));
        out
    }

    /// Reset counters for a specific topic, or for all registered topics when `topic` is `None`.
    pub fn reset(&self, topic: Option<&str>) {
        match topic {
            Some(t) => {
                if let Some(c) = self.topics.get(t) {
                    c.reset();
                }
            }
            None => {
                for entry in self.topics.iter() {
                    entry.value().reset();
                }
            }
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
    fn test_topic_metrics_counters_and_reset() {
        let reg = TopicMetricsRegistry::new();
        assert!(!reg.has_registered_topics());
        assert!(reg.register("factory/temp".into()));
        assert!(!reg.register("factory/temp".into()));
        assert!(reg.has_registered_topics());

        reg.record_in("factory/temp", 1);
        reg.record_in("factory/temp", 2);
        reg.record_out("factory/temp", 1, 3);
        reg.record_dropped("factory/temp", 1);
        reg.record_in("untracked/topic", 0);

        let snap = reg.get("factory/temp").unwrap();
        assert_eq!(snap.messages_in, 2);
        assert_eq!(snap.messages_qos1_in, 1);
        assert_eq!(snap.messages_qos2_in, 1);
        assert_eq!(snap.messages_out, 3);
        assert_eq!(snap.messages_qos1_out, 3);
        assert_eq!(snap.messages_dropped, 1);

        reg.reset(Some("factory/temp"));
        assert_eq!(reg.get("factory/temp").unwrap().messages_in, 0);
        assert!(reg.unregister("factory/temp"));
        assert!(!reg.has_registered_topics());
    }
}
