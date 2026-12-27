//! Per-queue in-memory ready/inflight state machine (`QueueBucket`) for MQTT Queues (`$q/`).

use super::types::{
    queue_ds_stream_id, QueueConfig, QueueDispatchStrategy, QueueLease, QueueMessage, QueueMetrics,
    QueueView, ReclaimReport,
};
use crate::replicated_ds::ds_shard_for_stream;
use std::collections::{BTreeMap, VecDeque};

pub(super) struct ActiveLease {
    pub(super) lease: QueueLease,
}

#[derive(Default)]
pub(super) struct QueueCounters {
    pub(super) enqueued_total: u64,
    pub(super) delivered_total: u64,
    pub(super) acked_total: u64,
    pub(super) nacked_total: u64,
    pub(super) redelivered_total: u64,
    pub(super) expired_total: u64,
    pub(super) dropped_total: u64,
    pub(super) dlq_count: u64,
    pub(super) rr_cursor: usize,
}

pub(super) struct QueueBucket {
    pub(super) config: QueueConfig,
    pub(super) ready: VecDeque<QueueMessage>,
    pub(super) inflight: BTreeMap<u64, ActiveLease>,
    pub(super) consumer_inflight: BTreeMap<String, usize>,
    pub(super) counters: QueueCounters,
}

impl QueueBucket {
    pub(super) fn new(config: QueueConfig) -> Self {
        Self {
            config,
            ready: VecDeque::new(),
            inflight: BTreeMap::new(),
            consumer_inflight: BTreeMap::new(),
            counters: QueueCounters::default(),
        }
    }

    pub(super) fn metrics(&self, shard_count: u16) -> QueueMetrics {
        let ds_id = queue_ds_stream_id(&self.config.name);
        QueueMetrics {
            name: self.config.name.clone(),
            shard_id: ds_shard_for_stream(&ds_id, shard_count),
            pending: self.ready.len(),
            inflight: self.inflight.len(),
            enqueued_total: self.counters.enqueued_total,
            delivered_total: self.counters.delivered_total,
            acked_total: self.counters.acked_total,
            nacked_total: self.counters.nacked_total,
            redelivered_total: self.counters.redelivered_total,
            expired_total: self.counters.expired_total,
            dropped_total: self.counters.dropped_total,
            dlq_count: self.counters.dlq_count,
            active_consumers: self.consumer_inflight.len(),
        }
    }

    pub(super) fn view(&self, shard_count: u16) -> QueueView {
        QueueView {
            config: self.config.clone(),
            metrics: self.metrics(shard_count),
        }
    }

    pub(super) fn is_expired(&self, msg: &QueueMessage, now_ms: u64) -> bool {
        if self.config.ttl_secs == 0 {
            return false;
        }
        let ttl_ms = self.config.ttl_secs.saturating_mul(1_000);
        now_ms.saturating_sub(msg.enqueued_at_ms) >= ttl_ms
    }

    pub(super) fn evict_expired_ready(&mut self, now_ms: u64) -> usize {
        if self.config.ttl_secs == 0 || self.ready.is_empty() {
            return 0;
        }
        let before = self.ready.len();
        let ttl_ms = self.config.ttl_secs.saturating_mul(1_000);
        self.ready
            .retain(|m| now_ms.saturating_sub(m.enqueued_at_ms) < ttl_ms);
        let removed = before.saturating_sub(self.ready.len());
        self.counters.expired_total = self.counters.expired_total.saturating_add(removed as u64);
        removed
    }

    pub(super) fn enforce_max_len(&mut self) -> usize {
        let mut dropped = 0usize;
        while self.ready.len().saturating_add(self.inflight.len()) > self.config.max_len {
            if self.ready.pop_front().is_some() {
                dropped += 1;
            } else {
                break;
            }
        }
        self.counters.dropped_total = self.counters.dropped_total.saturating_add(dropped as u64);
        dropped
    }

    pub(super) fn decrement_consumer(&mut self, consumer_id: &str) {
        if let Some(cnt) = self.consumer_inflight.get_mut(consumer_id) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.consumer_inflight.remove(consumer_id);
            }
        }
    }

    pub(super) fn select_consumer(&mut self, candidates: &[String]) -> Option<String> {
        if candidates.is_empty() {
            return None;
        }
        let chosen = match self.config.dispatch_strategy {
            QueueDispatchStrategy::RoundRobin => {
                let idx = self.counters.rr_cursor % candidates.len();
                self.counters.rr_cursor = self.counters.rr_cursor.wrapping_add(1);
                candidates[idx].clone()
            }
            QueueDispatchStrategy::LeastInflight => {
                let start = self.counters.rr_cursor % candidates.len();
                let mut best_idx = start;
                let mut best_load = usize::MAX;
                for offset in 0..candidates.len() {
                    let idx = (start + offset) % candidates.len();
                    let load = self
                        .consumer_inflight
                        .get(&candidates[idx])
                        .copied()
                        .unwrap_or(0);
                    if load < best_load {
                        best_load = load;
                        best_idx = idx;
                    }
                }
                self.counters.rr_cursor = (best_idx + 1) % candidates.len();
                candidates[best_idx].clone()
            }
        };
        Some(chosen)
    }

    pub(super) fn lowest_active_msg_id(&self) -> Option<u64> {
        let min_ready = self.ready.iter().map(|m| m.msg_id).min();
        let min_inflight = self.inflight.keys().next().copied();
        match (min_ready, min_inflight) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    pub(super) fn reclaim_expired(
        &mut self,
        now_ms: u64,
        report: &mut ReclaimReport,
        dlq_events: &mut Vec<(String, QueueMessage)>,
    ) -> (Vec<QueueMessage>, bool) {
        let mut dlq_msgs = Vec::new();
        let mut touched_watermark = false;

        let ttl_removed = self.evict_expired_ready(now_ms);
        report.expired_ttl = report.expired_ttl.saturating_add(ttl_removed);
        if ttl_removed > 0 {
            touched_watermark = true;
        }

        let expired_ids: Vec<u64> = self
            .inflight
            .iter()
            .filter(|(_, a)| a.lease.lease_expires_at_ms <= now_ms)
            .map(|(&id, _)| id)
            .collect();

        for id in expired_ids {
            let Some(active) = self.inflight.remove(&id) else {
                continue;
            };
            self.decrement_consumer(&active.lease.consumer_id);
            let mut msg = active.lease.message;
            if self.is_expired(&msg, now_ms) {
                self.counters.expired_total = self.counters.expired_total.saturating_add(1);
                report.expired_ttl = report.expired_ttl.saturating_add(1);
                touched_watermark = true;
                continue;
            }
            msg.retries = msg.retries.saturating_add(1);
            if msg.retries <= self.config.max_retries {
                self.ready.push_front(msg);
                self.counters.redelivered_total = self.counters.redelivered_total.saturating_add(1);
                report.requeued = report.requeued.saturating_add(1);
            } else {
                self.counters.dlq_count = self.counters.dlq_count.saturating_add(1);
                report.dead_lettered = report.dead_lettered.saturating_add(1);
                touched_watermark = true;
                if let Some(ref topic) = self.config.dlq_topic {
                    dlq_events.push((topic.clone(), msg.clone()));
                }
                dlq_msgs.push(msg);
            }
        }
        (dlq_msgs, touched_watermark)
    }
}
