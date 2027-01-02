//! OpenRaft & sharded [`DsState`] synchronization and hydration helpers for [`MessageQueueManager`].

use super::bucket::QueueBucket;
use super::types::{queue_dlq_stream_id, queue_ds_stream_id, QueueConfig, QueueMessage};
use super::{MessageQueueManager, MqState, MQ_WATERMARK_CONSUMER};
use crate::replicated_ds::{DsInputRecord, DsRecord, DsState};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

impl MessageQueueManager {
    pub(crate) fn apply_replicated_upsert(&self, config: QueueConfig) {
        let mut guard = self.state.write();
        if let Some(bucket) = guard.queues.get_mut(&config.name) {
            bucket.config = config;
            bucket.enforce_max_len();
        } else {
            guard
                .queues
                .insert(config.name.clone(), QueueBucket::new(config));
        }
        self.queue_count
            .store(guard.queues.len(), Ordering::Release);
    }

    pub(crate) fn apply_replicated_delete(&self, name: &str) {
        let mut guard = self.state.write();
        if guard.queues.remove(name).is_some() {
            guard.ds.delete_stream(&queue_ds_stream_id(name));
            guard.ds.delete_stream(&queue_dlq_stream_id(name));
            self.queue_count
                .store(guard.queues.len(), Ordering::Release);
        }
    }

    pub(crate) fn sync_from_ds_records(&self, queue: &str, records: &[DsRecord]) {
        if records.is_empty() {
            return;
        }
        let mut guard = self.state.write();
        let Some(max_len) = guard.queues.get(queue).map(|b| b.config.max_len) else {
            return;
        };
        let ds_id = queue_ds_stream_id(queue);
        let added = guard.ds.ingest_replicated(&ds_id, records, max_len);
        if added.is_empty() {
            return;
        }
        if let Some(bucket) = guard.queues.get_mut(queue) {
            for rec in added {
                bucket.ready.push_back(QueueMessage {
                    msg_id: rec.seq,
                    queue: queue.to_string(),
                    topic: rec.topic,
                    payload: rec.payload,
                    qos: rec.qos,
                    props: BTreeMap::new(),
                    enqueued_at_ms: rec.timestamp_ms,
                    retries: 0,
                });
                bucket.counters.enqueued_total = bucket.counters.enqueued_total.saturating_add(1);
            }
            bucket.enforce_max_len();
        }
    }

    pub(crate) fn sync_from_ds_watermark(&self, queue: &str, ack_seq: u64) {
        let mut guard = self.state.write();
        let ds_id = queue_ds_stream_id(queue);
        guard
            .ds
            .ack_cursor(&ds_id, MQ_WATERMARK_CONSUMER, ack_seq, true);
        if let Some(bucket) = guard.queues.get_mut(queue) {
            bucket.ready.retain(|m| m.msg_id > ack_seq);
            let expired_inflight: Vec<(u64, String)> = bucket
                .inflight
                .iter()
                .filter(|(&id, _)| id <= ack_seq)
                .map(|(&id, a)| (id, a.lease.consumer_id.clone()))
                .collect();
            for (id, cid) in expired_inflight {
                bucket.inflight.remove(&id);
                bucket.decrement_consumer(&cid);
            }
        }
    }

    pub(crate) fn hydrate_from_state(&self, configs: &BTreeMap<String, QueueConfig>, ds: &DsState) {
        let multi_raft = self
            .cluster_engine()
            .is_some_and(|c| c.is_multi_raft_ds_active());
        let mut guard = self.state.write();
        let MqState { queues, ds: mirror } = &mut *guard;
        queues.retain(|name, _| configs.contains_key(name));
        if multi_raft {
            // In Multi-Raft DS mode, metadata Raft's CoreStateMachine.ds is intentionally empty.
            // Reconcile only queue definitions here so live ready/inflight leases are never wiped
            // by a metadata Raft InstallSnapshot; disk recovery runs via hydrate_from_multi_raft_ds.
            for (name, cfg) in configs {
                let bucket = queues
                    .entry(name.clone())
                    .or_insert_with(|| QueueBucket::new(cfg.clone()));
                bucket.config = cfg.clone();
                bucket.enforce_max_len();
            }
            self.queue_count
                .store(guard.queues.len(), Ordering::Release);
            return;
        }
        *mirror = DsState {
            retention: ds.retention,
            ..Default::default()
        };
        for (name, cfg) in configs {
            let bucket = queues
                .entry(name.clone())
                .or_insert_with(|| QueueBucket::new(cfg.clone()));
            bucket.config = cfg.clone();
            let id = queue_ds_stream_id(name);
            let watermark = ds.cursor(&id, MQ_WATERMARK_CONSUMER);
            mirror.hydrate_stream(ds, &id, watermark, cfg.max_len);
            let dlq_id = queue_dlq_stream_id(name);
            mirror.hydrate_stream(ds, &dlq_id, 0, ds.retention.max_records_per_stream);
            bucket.counters.dlq_count = mirror.next_seq(&dlq_id).saturating_sub(1);
            bucket.ready.clear();
            // An installed snapshot may have pruned or recreated this queue.
            // Retain leases only while the underlying message is still present.
            bucket.consumer_inflight.clear();
            bucket.inflight.retain(|seq, active| {
                let msg = &active.lease.message;
                let present = mirror
                    .get_stream(&id)
                    .and_then(|s| s.record_by_seq(*seq))
                    .is_some_and(|r| {
                        r.topic == msg.topic
                            && r.timestamp_ms == msg.enqueued_at_ms
                            && r.payload == msg.payload
                    });
                if present {
                    *bucket
                        .consumer_inflight
                        .entry(active.lease.consumer_id.clone())
                        .or_default() += 1;
                }
                present
            });
            if let Some(stream) = mirror.get_stream(&id) {
                for rec in &stream.records {
                    if bucket.inflight.contains_key(&rec.seq) {
                        continue;
                    }
                    bucket.ready.push_back(QueueMessage {
                        msg_id: rec.seq,
                        queue: name.clone(),
                        topic: rec.topic.clone(),
                        payload: rec.payload.clone(),
                        qos: rec.qos,
                        props: BTreeMap::new(),
                        enqueued_at_ms: rec.timestamp_ms,
                        retries: 0,
                    });
                }
            }
            bucket.enforce_max_len();
        }
        self.queue_count
            .store(guard.queues.len(), Ordering::Release);
    }

    pub(super) fn enqueue_into_bucket(
        guard: &mut MqState,
        qname: &str,
        topic: &str,
        payload: &[u8],
        qos: u8,
        props: &BTreeMap<String, String>,
        now_ms: u64,
    ) -> Option<(u64, String, DsInputRecord, usize)> {
        let (max_len, ttl_secs) = guard
            .queues
            .get(qname)
            .map(|b| (b.config.max_len, b.config.ttl_secs))?;
        let ds_id = queue_ds_stream_id(qname);
        let input = DsInputRecord {
            topic: topic.to_string(),
            payload: payload.to_vec(),
            qos,
            retain: false,
            timestamp_ms: now_ms,
            expiry_interval_secs: u32::try_from(ttl_secs).ok().filter(|&v| v > 0),
        };
        let (_, seq) = guard
            .ds
            .append_batch(&ds_id, std::slice::from_ref(&input), Some(max_len));
        let bucket = guard.queues.get_mut(qname)?;
        bucket.evict_expired_ready(now_ms);
        if bucket.ready.is_empty() && bucket.inflight.len() >= bucket.config.max_len {
            bucket.counters.dropped_total = bucket.counters.dropped_total.saturating_add(1);
            return None;
        }
        bucket.ready.push_back(QueueMessage {
            msg_id: seq,
            queue: qname.to_string(),
            topic: topic.to_string(),
            payload: payload.to_vec(),
            qos,
            props: props.clone(),
            enqueued_at_ms: now_ms,
            retries: 0,
        });
        bucket.counters.enqueued_total = bucket.counters.enqueued_total.saturating_add(1);
        bucket.enforce_max_len();
        Some((seq, ds_id, input, max_len))
    }

    #[cfg(feature = "multi-raft-ds")]
    pub(crate) async fn hydrate_from_multi_raft_ds(
        &self,
        ds: &crate::replicated_ds::MultiRaftDsEngine,
    ) {
        let names: Vec<(String, usize)> = self
            .state
            .read()
            .queues
            .iter()
            .map(|(n, b)| (n.clone(), b.config.max_len))
            .collect();
        for (name, max_len) in names {
            let ds_id = queue_ds_stream_id(&name);
            let dlq_id = queue_dlq_stream_id(&name);
            let Ok((watermark, recs, dlq_count)) = ds
                .hydrate_queue_snapshot(ds_id.clone(), dlq_id, MQ_WATERMARK_CONSUMER, max_len)
                .await
            else {
                continue;
            };
            let mut guard = self.state.write();
            if !guard.queues.contains_key(&name) {
                continue;
            }
            let added = guard.ds.ingest_replicated(&ds_id, &recs, max_len);
            if watermark > 0 {
                guard
                    .ds
                    .ack_cursor(&ds_id, MQ_WATERMARK_CONSUMER, watermark, true);
            }
            if let Some(bucket) = guard.queues.get_mut(&name) {
                bucket.counters.dlq_count = bucket.counters.dlq_count.max(dlq_count);
                for rec in added {
                    if bucket.inflight.contains_key(&rec.seq) {
                        continue;
                    }
                    bucket.ready.push_back(QueueMessage {
                        msg_id: rec.seq,
                        queue: name.clone(),
                        topic: rec.topic,
                        payload: rec.payload,
                        qos: rec.qos,
                        props: BTreeMap::new(),
                        enqueued_at_ms: rec.timestamp_ms,
                        retries: 0,
                    });
                }
                bucket.enforce_max_len();
            }
        }
    }

    pub(super) fn record_dlq_in_ds(
        ds: &mut DsState,
        queue: &str,
        msg: &QueueMessage,
    ) -> DsInputRecord {
        let dlq_id = queue_dlq_stream_id(queue);
        let input = DsInputRecord {
            topic: msg.topic.clone(),
            payload: msg.payload.clone(),
            qos: msg.qos,
            retain: false,
            timestamp_ms: msg.enqueued_at_ms,
            expiry_interval_secs: None,
        };
        ds.append_batch(&dlq_id, std::slice::from_ref(&input), None);
        input
    }

    pub(super) fn advance_ds_watermark(
        guard: &mut MqState,
        queue: &str,
        ds_id: &str,
    ) -> Option<u64> {
        let highest_seq = guard.ds.next_seq(ds_id).saturating_sub(1);
        let lowest_active = guard
            .queues
            .get(queue)
            .and_then(QueueBucket::lowest_active_msg_id);
        let target_wm = match lowest_active {
            Some(min_id) => min_id.saturating_sub(1),
            None => highest_seq,
        };
        let prev = guard.ds.cursor(ds_id, MQ_WATERMARK_CONSUMER);
        if target_wm > prev {
            Some(
                guard
                    .ds
                    .ack_cursor(ds_id, MQ_WATERMARK_CONSUMER, target_wm, true),
            )
        } else {
            None
        }
    }
}
