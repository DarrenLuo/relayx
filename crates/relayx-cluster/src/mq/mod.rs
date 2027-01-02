//! MQTT Queues (`$q/`) built atop sharded [`DsState`] (`ReplicatedDs`) and OpenRaft metadata.
//!
//! Provides durable point-to-point message queuing with:
//! - ~1ns atomic [`MessageQueueManager::has_queues`] fast-path guard on the broker publish path.
//! - MQTT wildcard `topic_filter` matching (`+`, `#`, exact) plus direct `$q/{name}` routing.
//! - Visibility-timeout consumer leases (`poll_lease`, `ack`, `nack`, `reclaim_expired_leases`).
//! - `RoundRobin` and `LeastInflight` consumer dispatch strategies (`select_consumer`, `dispatch_next_lease`).
//! - Bounded `max_len`, per-queue `ttl_secs`, retry ceilings (`max_retries`), and Dead-Letter Queue
//!   routing (`dlq_topic` + `dlq_count` + optional [`DlqCallback`]).
//! - Automatic OpenRaft metadata & sharded DS replication when attached to a clustered [`ClusterEngine`].

mod bucket;
mod sync;
#[cfg(test)]
mod tests;
pub mod types;

pub use types::{
    parse_queue_topic, queue_dlq_stream_id, queue_ds_stream_id, DlqCallback, NackOutcome,
    QueueConfig, QueueDispatchStrategy, QueueLease, QueueMessage, QueueMetrics, QueueView,
    ReclaimReport, DEFAULT_QUEUE_LEASE_MS, DEFAULT_QUEUE_MAX_LEN, DEFAULT_QUEUE_MAX_RETRIES,
    DEFAULT_QUEUE_TTL_SECS, QUEUE_DLQ_DS_PREFIX, QUEUE_DS_PREFIX, QUEUE_TOPIC_PREFIX,
};

use crate::engine::ClusterEngine;
use crate::error::ClusterError;
use crate::protocol::RlogEntry;
use crate::replicated_ds::{
    DsInputRecord, DsState, DEFAULT_DS_MAX_READ_LIMIT, DEFAULT_DS_MAX_RECORDS_PER_STREAM,
};
use bucket::{ActiveLease, QueueBucket};
use parking_lot::RwLock;
use relayx_common::time::now_epoch_ms;
use relayx_proto::topic_matches;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

pub(crate) const MQ_WATERMARK_CONSUMER: &str = "$mq_watermark";

#[derive(Default)]
struct MqState {
    queues: BTreeMap<String, QueueBucket>,
    ds: DsState,
}

/// Manager for durable MQTT Queues (`$q/`) backed by sharded [`DsState`] and OpenRaft metadata.
pub struct MessageQueueManager {
    state: RwLock<MqState>,
    queue_count: AtomicUsize,
    dlq_callback: RwLock<Option<DlqCallback>>,
    cluster: Option<Weak<ClusterEngine>>,
}

impl MessageQueueManager {
    /// Construct a standalone [`MessageQueueManager`] backed by an embedded 16-shard [`DsState`].
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(MqState::default()),
            queue_count: AtomicUsize::new(0),
            dlq_callback: RwLock::new(None),
            cluster: None,
        })
    }

    pub(crate) fn with_cluster(cluster: Weak<ClusterEngine>) -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(MqState::default()),
            queue_count: AtomicUsize::new(0),
            dlq_callback: RwLock::new(None),
            cluster: Some(cluster),
        })
    }

    /// ~1ns atomic fast-path guard returning `true` only when at least one queue is configured.
    #[inline]
    pub fn has_queues(&self) -> bool {
        self.queue_count.load(Ordering::Relaxed) > 0
    }

    /// Whether a queue accepts this topic by filter or direct `$q/{name}` routing.
    pub fn has_matching_queue(&self, topic: &str) -> bool {
        if !self.has_queues() {
            return false;
        }
        let direct_name = topic.strip_prefix(QUEUE_TOPIC_PREFIX);
        self.state.read().queues.iter().any(|(name, b)| {
            direct_name == Some(name.as_str()) || topic_matches(topic, &b.config.topic_filter)
        })
    }

    /// Return the current number of registered MQTT queues.
    #[inline]
    pub fn queue_count(&self) -> usize {
        self.queue_count.load(Ordering::Relaxed)
    }

    /// Register or replace the callback invoked outside all locks when a message is dead-lettered.
    pub fn set_dlq_callback(&self, cb: DlqCallback) {
        *self.dlq_callback.write() = Some(cb);
    }

    /// Create a new durable MQTT Queue (`$q/{name}`) and replicate its metadata cluster-wide.
    pub fn create_queue(&self, config: QueueConfig) -> Result<QueueConfig, ClusterError> {
        config.validate()?;
        {
            let mut guard = self.state.write();
            if guard.queues.contains_key(&config.name) {
                return Err(ClusterError::QueueAlreadyExists(config.name));
            }
            guard
                .queues
                .insert(config.name.clone(), QueueBucket::new(config.clone()));
            self.queue_count
                .store(guard.queues.len(), Ordering::Release);
        }
        self.replicate_meta(RlogEntry::QueuePut(config.clone()));
        Ok(config)
    }

    /// Update an existing MQTT Queue configuration while preserving buffered/in-flight messages.
    pub fn update_queue(
        &self,
        name: &str,
        mut config: QueueConfig,
    ) -> Result<QueueConfig, ClusterError> {
        if config.name.is_empty() {
            config.name = name.to_string();
        } else if config.name != name {
            return Err(ClusterError::InvalidConfig(format!(
                "queue path name '{name}' does not match payload name '{}'",
                config.name
            )));
        }
        config.validate()?;
        let updated = {
            let mut guard = self.state.write();
            let Some(bucket) = guard.queues.get_mut(name) else {
                return Err(ClusterError::QueueNotFound(name.to_string()));
            };
            bucket.config = config.clone();
            bucket.enforce_max_len();
            config
        };
        if let Some(cluster) = self.cluster_engine() {
            cluster.replicate_ds_prune_retention(
                queue_ds_stream_id(name),
                None,
                Some(updated.max_len),
                None,
            );
        }
        self.replicate_meta(RlogEntry::QueuePut(updated.clone()));
        Ok(updated)
    }

    /// Delete an MQTT Queue and purge its local sharded DS log, replicating removal cluster-wide.
    pub fn delete_queue(&self, name: &str) -> Result<bool, ClusterError> {
        let removed = {
            let mut guard = self.state.write();
            let existed = guard.queues.remove(name).is_some();
            if existed {
                guard.ds.delete_stream(&queue_ds_stream_id(name));
                guard.ds.delete_stream(&queue_dlq_stream_id(name));
                self.queue_count
                    .store(guard.queues.len(), Ordering::Release);
            }
            existed
        };
        if removed {
            if let Some(cluster) = self.cluster_engine() {
                cluster.replicate_ds_delete_stream(queue_ds_stream_id(name));
                cluster.replicate_ds_delete_stream(queue_dlq_stream_id(name));
            }
            self.replicate_meta(RlogEntry::QueueDel(name.to_string()));
        }
        Ok(removed)
    }

    /// Return all registered queues (sorted by name) together with live metrics.
    pub fn list_queues(&self) -> Vec<QueueView> {
        let guard = self.state.read();
        let shards = self.effective_shard_count(guard.ds.shard_count());
        guard.queues.values().map(|b| b.view(shards)).collect()
    }

    /// Look up a single queue configuration and live metrics by name.
    pub fn get_queue(&self, name: &str) -> Option<QueueView> {
        let guard = self.state.read();
        let shards = self.effective_shard_count(guard.ds.shard_count());
        guard.queues.get(name).map(|b| b.view(shards))
    }

    /// Return live metrics for a single queue by name.
    pub fn queue_metrics(&self, name: &str) -> Option<QueueMetrics> {
        let guard = self.state.read();
        let shards = self.effective_shard_count(guard.ds.shard_count());
        guard.queues.get(name).map(|b| b.metrics(shards))
    }

    /// Match `topic` against active queues (by `topic_filter` or direct `$q/{name}`), persisting
    /// durably into sharded DS and returning `(queue_name, msg_id)` for every matched queue.
    pub fn enqueue_for_topic(
        &self,
        topic: &str,
        payload: Vec<u8>,
        qos: u8,
        props: BTreeMap<String, String>,
    ) -> Vec<(String, u64)> {
        self.enqueue_for_topic_at(topic, payload, qos, props, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::enqueue_for_topic`] for testing and replay.
    pub fn enqueue_for_topic_at(
        &self,
        topic: &str,
        payload: Vec<u8>,
        qos: u8,
        props: BTreeMap<String, String>,
        now_ms: u64,
    ) -> Vec<(String, u64)> {
        if !self.has_queues() {
            return Vec::new();
        }
        let direct_name = parse_queue_topic(topic);
        let mut results = Vec::new();
        let mut repl_ops: Vec<(String, DsInputRecord, usize)> = Vec::new();

        {
            let mut guard = self.state.write();
            let matched: Vec<String> = guard
                .queues
                .iter()
                .filter(|(name, b)| {
                    direct_name == Some(name.as_str())
                        || topic_matches(topic, &b.config.topic_filter)
                })
                .map(|(name, _)| name.clone())
                .collect();

            for qname in matched {
                if let Some((seq, ds_id, input, max_len)) = Self::enqueue_into_bucket(
                    &mut guard, &qname, topic, &payload, qos, &props, now_ms,
                ) {
                    results.push((qname, seq));
                    repl_ops.push((ds_id, input, max_len));
                }
            }
        }

        if let Some(cluster) = self.cluster_engine() {
            for (ds_id, input, max_len) in repl_ops {
                cluster.replicate_ds_append(ds_id, vec![input], Some(max_len));
            }
        }
        results
    }

    /// Select the next consumer from `candidates` using the queue's configured [`QueueDispatchStrategy`].
    pub fn select_consumer(
        &self,
        queue: &str,
        candidates: &[String],
    ) -> Result<Option<String>, ClusterError> {
        let mut guard = self.state.write();
        let Some(bucket) = guard.queues.get_mut(queue) else {
            return Err(ClusterError::QueueNotFound(queue.to_string()));
        };
        Ok(bucket.select_consumer(candidates))
    }

    /// Select the best consumer from `candidates` via `dispatch_strategy` and atomically lease
    /// the next available message to it.
    pub fn dispatch_next_lease(
        &self,
        queue: &str,
        candidates: &[String],
        lease_ms: u64,
    ) -> Result<Option<QueueLease>, ClusterError> {
        let Some(consumer_id) = self.select_consumer(queue, candidates)? else {
            return Ok(None);
        };
        self.poll_lease(queue, &consumer_id, lease_ms)
    }

    /// Whether the queue contains messages available for leasing.
    pub fn has_ready_messages(&self, queue: &str) -> bool {
        self.state
            .read()
            .queues
            .get(queue)
            .is_some_and(|b| !b.ready.is_empty())
    }

    /// Lease the next ready message from `queue` to `consumer_id` for `lease_ms` milliseconds.
    pub fn poll_lease(
        &self,
        queue: &str,
        consumer_id: &str,
        lease_ms: u64,
    ) -> Result<Option<QueueLease>, ClusterError> {
        self.poll_lease_at(queue, consumer_id, lease_ms, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::poll_lease`].
    pub fn poll_lease_at(
        &self,
        queue: &str,
        consumer_id: &str,
        lease_ms: u64,
        now_ms: u64,
    ) -> Result<Option<QueueLease>, ClusterError> {
        if consumer_id.trim().is_empty() {
            return Err(ClusterError::InvalidConfig(
                "consumer_id cannot be empty".into(),
            ));
        }
        let effective_lease = lease_ms.max(1);
        let mut guard = self.state.write();
        let Some(bucket) = guard.queues.get_mut(queue) else {
            return Err(ClusterError::QueueNotFound(queue.to_string()));
        };
        bucket.evict_expired_ready(now_ms);
        let Some(msg) = bucket.ready.pop_front() else {
            return Ok(None);
        };
        let lease = QueueLease {
            msg_id: msg.msg_id,
            queue: queue.to_string(),
            consumer_id: consumer_id.to_string(),
            delivery_count: msg.retries.saturating_add(1),
            leased_at_ms: now_ms,
            lease_expires_at_ms: now_ms.saturating_add(effective_lease),
            message: msg,
        };
        bucket.inflight.insert(
            lease.msg_id,
            ActiveLease {
                lease: lease.clone(),
            },
        );
        *bucket
            .consumer_inflight
            .entry(consumer_id.to_string())
            .or_insert(0) += 1;
        bucket.counters.delivered_total = bucket.counters.delivered_total.saturating_add(1);
        Ok(Some(lease))
    }

    /// Acknowledge processing of leased message `msg_id`, advancing the durable DS pruning watermark.
    pub fn ack(&self, queue: &str, msg_id: u64) -> Result<bool, ClusterError> {
        self.ack_inner(queue, msg_id, None)
    }

    /// Settle only a lease currently held by this consumer.
    pub fn ack_for_consumer(
        &self,
        queue: &str,
        msg_id: u64,
        consumer_id: &str,
    ) -> Result<bool, ClusterError> {
        self.ack_inner(queue, msg_id, Some(consumer_id))
    }

    fn ack_inner(
        &self,
        queue: &str,
        msg_id: u64,
        consumer_id: Option<&str>,
    ) -> Result<bool, ClusterError> {
        let (acked, watermark_update) = {
            let mut guard = self.state.write();
            let Some(bucket) = guard.queues.get_mut(queue) else {
                return Err(ClusterError::QueueNotFound(queue.to_string()));
            };
            if let Some(id) = consumer_id {
                if bucket
                    .inflight
                    .get(&msg_id)
                    .is_some_and(|active| active.lease.consumer_id != id)
                {
                    return Ok(false);
                }
            }
            let Some(active) = bucket.inflight.remove(&msg_id) else {
                return Ok(false);
            };
            bucket.decrement_consumer(&active.lease.consumer_id);
            bucket.counters.acked_total = bucket.counters.acked_total.saturating_add(1);
            let ds_id = queue_ds_stream_id(queue);
            let wm = Self::advance_ds_watermark(&mut guard, queue, &ds_id);
            (true, wm.map(|seq| (ds_id, seq)))
        };
        if let Some((ds_id, seq)) = watermark_update {
            if let Some(cluster) = self.cluster_engine() {
                cluster.replicate_ds_ack(ds_id, MQ_WATERMARK_CONSUMER.to_string(), seq, true);
            }
        }
        Ok(acked)
    }

    /// Negatively acknowledge `msg_id`: requeues up to `max_retries`, then routes to `dlq_topic`
    /// and increments `dlq_count`.
    pub fn nack(&self, queue: &str, msg_id: u64) -> Result<NackOutcome, ClusterError> {
        self.nack_inner(queue, msg_id, None)
    }

    /// Settle only a lease currently held by this consumer.
    pub fn nack_for_consumer(
        &self,
        queue: &str,
        msg_id: u64,
        consumer_id: &str,
    ) -> Result<NackOutcome, ClusterError> {
        self.nack_inner(queue, msg_id, Some(consumer_id))
    }

    fn nack_inner(
        &self,
        queue: &str,
        msg_id: u64,
        consumer_id: Option<&str>,
    ) -> Result<NackOutcome, ClusterError> {
        let (outcome, dlq_event, dlq_repl, watermark_update) = {
            let mut guard = self.state.write();
            let Some(bucket) = guard.queues.get_mut(queue) else {
                return Err(ClusterError::QueueNotFound(queue.to_string()));
            };
            if let Some(id) = consumer_id {
                if bucket
                    .inflight
                    .get(&msg_id)
                    .is_some_and(|active| active.lease.consumer_id != id)
                {
                    return Ok(NackOutcome::NotFound);
                }
            }
            let Some(active) = bucket.inflight.remove(&msg_id) else {
                return Ok(NackOutcome::NotInflight { msg_id });
            };
            bucket.decrement_consumer(&active.lease.consumer_id);
            bucket.counters.nacked_total = bucket.counters.nacked_total.saturating_add(1);

            let mut msg = active.lease.message;
            msg.retries = msg.retries.saturating_add(1);
            if msg.retries <= bucket.config.max_retries {
                let retries = msg.retries;
                bucket.ready.push_front(msg);
                bucket.counters.redelivered_total =
                    bucket.counters.redelivered_total.saturating_add(1);
                (NackOutcome::Requeued { msg_id, retries }, None, None, None)
            } else {
                let dlq_topic = bucket.config.dlq_topic.clone();
                bucket.counters.dlq_count = bucket.counters.dlq_count.saturating_add(1);
                let ds_id = queue_ds_stream_id(queue);
                let dlq_input = Self::record_dlq_in_ds(&mut guard.ds, queue, &msg);
                let wm = Self::advance_ds_watermark(&mut guard, queue, &ds_id);
                let ev = dlq_topic.clone().map(|t| (t, msg.clone()));
                (
                    NackOutcome::DeadLettered {
                        msg_id,
                        dlq_topic,
                        message: msg,
                    },
                    ev,
                    Some((queue_dlq_stream_id(queue), dlq_input)),
                    wm.map(|seq| (ds_id, seq)),
                )
            }
        };

        if let Some((dlq_topic, msg)) = dlq_event {
            self.fire_dlq_callback(&dlq_topic, &msg);
        }
        if let Some(cluster) = self.cluster_engine() {
            if let Some((dlq_id, dlq_input)) = dlq_repl {
                cluster.replicate_ds_append(
                    dlq_id,
                    vec![dlq_input],
                    Some(DEFAULT_DS_MAX_RECORDS_PER_STREAM),
                );
            }
            if let Some((ds_id, seq)) = watermark_update {
                cluster.replicate_ds_ack(ds_id, MQ_WATERMARK_CONSUMER.to_string(), seq, true);
            }
        }
        Ok(outcome)
    }

    /// Reclaim all in-flight leases expired at or before `now_ms`, requeuing or dead-lettering
    /// them according to `max_retries` and sweeping TTL-expired ready messages.
    pub fn reclaim_expired_leases(&self, now_ms: u64) -> ReclaimReport {
        if !self.has_queues() {
            return ReclaimReport::default();
        }
        let mut report = ReclaimReport::default();
        let mut dlq_events: Vec<(String, QueueMessage)> = Vec::new();
        let mut dlq_repl: Vec<(String, DsInputRecord)> = Vec::new();
        let mut watermarks: Vec<(String, u64)> = Vec::new();

        {
            let mut guard = self.state.write();
            let names: Vec<String> = guard.queues.keys().cloned().collect();
            for qname in names {
                let (dlq_msgs, touched_wm) = match guard.queues.get_mut(&qname) {
                    Some(b) => b.reclaim_expired(now_ms, &mut report, &mut dlq_events),
                    None => continue,
                };
                for msg in dlq_msgs {
                    let dlq_input = Self::record_dlq_in_ds(&mut guard.ds, &qname, &msg);
                    dlq_repl.push((queue_dlq_stream_id(&qname), dlq_input));
                }
                if touched_wm {
                    let ds_id = queue_ds_stream_id(&qname);
                    if let Some(wm) = Self::advance_ds_watermark(&mut guard, &qname, &ds_id) {
                        watermarks.push((ds_id, wm));
                    }
                }
            }
        }

        for (topic, msg) in dlq_events {
            self.fire_dlq_callback(&topic, &msg);
        }
        if let Some(cluster) = self.cluster_engine() {
            for (dlq_id, dlq_input) in dlq_repl {
                cluster.replicate_ds_append(
                    dlq_id,
                    vec![dlq_input],
                    Some(DEFAULT_DS_MAX_RECORDS_PER_STREAM),
                );
            }
            for (ds_id, wm) in watermarks {
                cluster.replicate_ds_ack(ds_id, MQ_WATERMARK_CONSUMER.to_string(), wm, true);
            }
        }
        report
    }

    /// Inspect up to `limit` dead-lettered messages recorded for `queue`.
    pub fn list_dlq(&self, queue: &str, limit: usize) -> Result<Vec<QueueMessage>, ClusterError> {
        let guard = self.state.read();
        if !guard.queues.contains_key(queue) {
            return Err(ClusterError::QueueNotFound(queue.to_string()));
        }
        let dlq_id = queue_dlq_stream_id(queue);
        let bounded = limit.min(DEFAULT_DS_MAX_READ_LIMIT);
        let recs = guard.ds.read_after(&dlq_id, 0, bounded);
        Ok(recs
            .into_iter()
            .map(|r| QueueMessage {
                msg_id: r.seq,
                queue: queue.to_string(),
                topic: r.topic,
                payload: r.payload,
                qos: r.qos,
                props: BTreeMap::new(),
                enqueued_at_ms: r.timestamp_ms,
                retries: 0,
            })
            .collect())
    }

    /// Async variant of [`Self::list_dlq`] querying the owning Multi-Raft DS shard when active.
    pub async fn list_dlq_async(
        &self,
        queue: &str,
        limit: usize,
    ) -> Result<Vec<QueueMessage>, ClusterError> {
        let Some(cluster) = self
            .cluster_engine()
            .filter(|c| c.is_multi_raft_ds_active())
        else {
            return self.list_dlq(queue, limit);
        };
        if !self.state.read().queues.contains_key(queue) {
            return Err(ClusterError::QueueNotFound(queue.to_string()));
        }
        let dlq_id = queue_dlq_stream_id(queue);
        let bounded = limit.min(DEFAULT_DS_MAX_READ_LIMIT);
        let recs = cluster
            .replicated_ds()
            .read_after(&dlq_id, 0, bounded)
            .await?;
        Ok(recs
            .into_iter()
            .map(|r| QueueMessage {
                msg_id: r.seq,
                queue: queue.to_string(),
                topic: r.topic,
                payload: r.payload,
                qos: r.qos,
                props: BTreeMap::new(),
                enqueued_at_ms: r.timestamp_ms,
                retries: 0,
            })
            .collect())
    }

    fn effective_shard_count(&self, fallback: u16) -> u16 {
        self.cluster_engine()
            .map(|c| c.effective_ds_shard_count())
            .unwrap_or(fallback)
    }

    fn fire_dlq_callback(&self, dlq_topic: &str, msg: &QueueMessage) {
        let cb = self.dlq_callback.read().clone();
        if let Some(callback) = cb {
            callback(dlq_topic, msg);
        }
    }

    fn cluster_engine(&self) -> Option<Arc<ClusterEngine>> {
        self.cluster
            .as_ref()
            .and_then(Weak::upgrade)
            .filter(|c| c.config.enabled)
    }

    fn replicate_meta(&self, entry: RlogEntry) {
        if let Some(cluster) = self.cluster_engine() {
            cluster.replicate_metadata_entry(entry);
        }
    }
}
