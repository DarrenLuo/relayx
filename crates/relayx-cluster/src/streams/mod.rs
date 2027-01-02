//! MQTT Streams (`$s/`) built atop sharded [`DsState`] (`ReplicatedDs`) `O(log N + K)`
//! time-range & offset indexing and OpenRaft metadata replication.
//!
//! Provides append-only durable event streams with:
//! - ~1ns atomic [`StreamManager::has_streams`] fast-path guard on the broker publish path.
//! - MQTT wildcard `topic_filter` matching (`+`, `#`, exact) plus direct `$s/{name}` appends.
//! - Monotonic 1-based offsets and secondary `(timestamp_ms, seq)` index for `O(log N + K)`
//!   replay via [`ReplayCursor`] (`Earliest`, `Latest`, `Offset(u64)`, `TimestampMs(u64)`).
//! - Persistent per-consumer-group offset tracking (`commit_group_offset`, `get_group_offset`).
//! - Time (`retention_secs`), count (`max_records`), and byte (`max_bytes`) retention enforcement.
//! - Automatic OpenRaft metadata & sharded DS replication when attached to a clustered [`ClusterEngine`].

#[cfg(test)]
mod tests;
pub mod types;

pub use types::{
    parse_stream_topic, stream_ds_stream_id, ReplayCursor, StreamConfig, StreamMetrics,
    StreamRecord, StreamView, DEFAULT_STREAM_MAX_BYTES, DEFAULT_STREAM_MAX_RECORDS,
    DEFAULT_STREAM_RETENTION_SECS, STREAM_DS_PREFIX, STREAM_TOPIC_PREFIX,
};

use crate::engine::ClusterEngine;
use crate::error::ClusterError;
use crate::protocol::RlogEntry;
use crate::replicated_ds::{
    ds_shard_for_stream, DsInputRecord, DsRecord, DsState, ReplicatedDsStore,
};
use parking_lot::RwLock;
use relayx_common::time::now_epoch_ms;
use relayx_proto::topic_matches;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

#[derive(Default)]
struct StreamCounters {
    appended_total: u64,
    replayed_total: u64,
    evicted_total: u64,
}

struct StreamEntry {
    config: StreamConfig,
    counters: StreamCounters,
}

impl StreamEntry {
    fn new(config: StreamConfig) -> Self {
        Self {
            config,
            counters: StreamCounters::default(),
        }
    }

    fn metrics(&self, ds: &DsState, shard_count: u16) -> StreamMetrics {
        let ds_id = stream_ds_stream_id(&self.config.name);
        let (record_count, retained_bytes, first_offset, last_offset, consumer_groups) =
            ds.stream_summary(&ds_id);
        StreamMetrics {
            name: self.config.name.clone(),
            shard_id: ds_shard_for_stream(&ds_id, shard_count),
            record_count,
            retained_bytes,
            first_offset,
            last_offset,
            appended_total: self.counters.appended_total,
            replayed_total: self.counters.replayed_total,
            evicted_total: self.counters.evicted_total,
            consumer_groups,
        }
    }

    fn view(&self, ds: &DsState, shard_count: u16) -> StreamView {
        StreamView {
            config: self.config.clone(),
            metrics: self.metrics(ds, shard_count),
        }
    }
}

#[derive(Default)]
struct StreamsState {
    streams: BTreeMap<String, StreamEntry>,
    ds: DsState,
}

/// Manager for durable append-only MQTT Streams (`$s/`) backed by sharded [`DsState`] and OpenRaft.
pub struct StreamManager {
    state: RwLock<StreamsState>,
    stream_count: AtomicUsize,
    cluster: Option<Weak<ClusterEngine>>,
}

impl StreamManager {
    /// Construct a standalone [`StreamManager`] backed by an embedded 16-shard [`DsState`].
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(StreamsState::default()),
            stream_count: AtomicUsize::new(0),
            cluster: None,
        })
    }

    pub(crate) fn with_cluster(cluster: Weak<ClusterEngine>) -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(StreamsState::default()),
            stream_count: AtomicUsize::new(0),
            cluster: Some(cluster),
        })
    }

    /// ~1ns atomic fast-path guard returning `true` only when at least one stream is configured.
    #[inline]
    pub fn has_streams(&self) -> bool {
        self.stream_count.load(Ordering::Relaxed) > 0
    }

    /// Whether a stream accepts this topic by filter or direct `$s/{name}` routing.
    pub fn has_matching_stream(&self, topic: &str) -> bool {
        if !self.has_streams() {
            return false;
        }
        let direct_name = topic.strip_prefix(STREAM_TOPIC_PREFIX);
        self.state.read().streams.iter().any(|(name, e)| {
            direct_name == Some(name.as_str()) || topic_matches(topic, &e.config.topic_filter)
        })
    }

    /// Return the current number of registered MQTT streams.
    #[inline]
    pub fn stream_count(&self) -> usize {
        self.stream_count.load(Ordering::Relaxed)
    }

    /// Create a new durable MQTT Stream (`$s/{name}`) and replicate its metadata cluster-wide.
    pub fn create_stream(&self, config: StreamConfig) -> Result<StreamConfig, ClusterError> {
        config.validate()?;
        {
            let mut guard = self.state.write();
            if guard.streams.contains_key(&config.name) {
                return Err(ClusterError::StreamAlreadyExists(config.name));
            }
            guard
                .streams
                .insert(config.name.clone(), StreamEntry::new(config.clone()));
            self.stream_count
                .store(guard.streams.len(), Ordering::Release);
        }
        self.replicate_meta(RlogEntry::StreamPut(config.clone()));
        Ok(config)
    }

    /// Update an existing MQTT Stream configuration, enforcing tightened retention caps immediately.
    pub fn update_stream(
        &self,
        name: &str,
        mut config: StreamConfig,
    ) -> Result<StreamConfig, ClusterError> {
        if config.name.is_empty() {
            config.name = name.to_string();
        } else if config.name != name {
            return Err(ClusterError::InvalidConfig(format!(
                "stream path name '{name}' does not match payload name '{}'",
                config.name
            )));
        }
        config.validate()?;
        let updated = {
            let mut guard = self.state.write();
            if !guard.streams.contains_key(name) {
                return Err(ClusterError::StreamNotFound(name.to_string()));
            }
            let max_records = Some(config.max_records);
            let max_bytes = (config.max_bytes > 0).then_some(config.max_bytes);
            let ds_id = stream_ds_stream_id(name);
            let evicted = guard.ds.prune_stream(&ds_id, None, max_records, max_bytes);
            if let Some(entry) = guard.streams.get_mut(name) {
                entry.config = config.clone();
                entry.counters.evicted_total =
                    entry.counters.evicted_total.saturating_add(evicted as u64);
            }
            config
        };
        if let Some(cluster) = self.cluster_engine() {
            cluster.replicate_ds_prune_retention(
                stream_ds_stream_id(name),
                None,
                Some(updated.max_records),
                (updated.max_bytes > 0).then_some(updated.max_bytes),
            );
        }
        self.replicate_meta(RlogEntry::StreamPut(updated.clone()));
        Ok(updated)
    }

    /// Delete an MQTT Stream and purge its local sharded DS records and consumer offsets.
    pub fn delete_stream(&self, name: &str) -> Result<bool, ClusterError> {
        let removed = {
            let mut guard = self.state.write();
            let existed = guard.streams.remove(name).is_some();
            if existed {
                guard.ds.delete_stream(&stream_ds_stream_id(name));
                self.stream_count
                    .store(guard.streams.len(), Ordering::Release);
            }
            existed
        };
        if removed {
            if let Some(cluster) = self.cluster_engine() {
                cluster.replicate_ds_delete_stream(stream_ds_stream_id(name));
            }
            self.replicate_meta(RlogEntry::StreamDel(name.to_string()));
        }
        Ok(removed)
    }

    /// Async variant of [`Self::delete_stream`] that awaits Multi-Raft shard deletion when active.
    pub async fn delete_stream_async(&self, name: &str) -> Result<bool, ClusterError> {
        if !self.state.read().streams.contains_key(name) {
            return Ok(false);
        }
        if let Some(store) = self.multi_raft_store() {
            store.delete_stream(&stream_ds_stream_id(name)).await?;
        }
        let removed = {
            let mut guard = self.state.write();
            let existed = guard.streams.remove(name).is_some();
            if existed {
                guard.ds.delete_stream(&stream_ds_stream_id(name));
                self.stream_count
                    .store(guard.streams.len(), Ordering::Release);
            }
            existed
        };
        if removed {
            self.replicate_meta(RlogEntry::StreamDel(name.to_string()));
        }
        Ok(removed)
    }

    /// Return all registered streams (sorted by name) together with live metrics.
    pub fn list_streams(&self) -> Vec<StreamView> {
        let guard = self.state.read();
        let shards = self.effective_shard_count(guard.ds.shard_count());
        guard
            .streams
            .values()
            .map(|e| e.view(&guard.ds, shards))
            .collect()
    }

    /// Async variant of [`Self::list_streams`] reading live shard summaries in Multi-Raft mode.
    pub async fn list_streams_async(&self) -> Vec<StreamView> {
        let Some(store) = self.multi_raft_store() else {
            return self.list_streams();
        };
        let names: Vec<String> = self.state.read().streams.keys().cloned().collect();
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            if let Some(view) = self.get_stream_with_store(&name, &store).await {
                out.push(view);
            }
        }
        out
    }

    /// Look up a single stream configuration and live metrics by name.
    pub fn get_stream(&self, name: &str) -> Option<StreamView> {
        let guard = self.state.read();
        let shards = self.effective_shard_count(guard.ds.shard_count());
        guard.streams.get(name).map(|e| e.view(&guard.ds, shards))
    }

    /// Async variant of [`Self::get_stream`] reading live shard summaries in Multi-Raft mode.
    pub async fn get_stream_async(&self, name: &str) -> Option<StreamView> {
        let Some(store) = self.multi_raft_store() else {
            return self.get_stream(name);
        };
        self.get_stream_with_store(name, &store).await
    }

    /// Return live metrics for a single stream by name.
    pub fn stream_metrics(&self, name: &str) -> Option<StreamMetrics> {
        let guard = self.state.read();
        let shards = self.effective_shard_count(guard.ds.shard_count());
        guard
            .streams
            .get(name)
            .map(|e| e.metrics(&guard.ds, shards))
    }

    async fn get_stream_with_store(
        &self,
        name: &str,
        store: &ReplicatedDsStore,
    ) -> Option<StreamView> {
        let (config, counters) = {
            let guard = self.state.read();
            let entry = guard.streams.get(name)?;
            (
                entry.config.clone(),
                (
                    entry.counters.appended_total,
                    entry.counters.replayed_total,
                    entry.counters.evicted_total,
                ),
            )
        };
        let ds_id = stream_ds_stream_id(name);
        let summary = store.stream_summary(&ds_id).await.unwrap_or_default();
        let shard_id = store.shard_for_stream(&ds_id);
        Some(StreamView {
            config,
            metrics: StreamMetrics {
                name: name.to_string(),
                shard_id,
                record_count: summary.record_count,
                retained_bytes: summary.retained_bytes,
                first_offset: summary.first_offset,
                last_offset: summary.last_offset,
                appended_total: counters.0,
                replayed_total: counters.1,
                evicted_total: counters.2,
                consumer_groups: summary.consumer_groups,
            },
        })
    }

    /// Match `topic` against active streams (by `topic_filter` or direct `$s/{name}`), appending
    /// durably into sharded DS and returning `(stream_name, offset)` for every matched stream.
    pub fn append_for_topic(&self, topic: &str, payload: Vec<u8>, qos: u8) -> Vec<(String, u64)> {
        self.append_for_topic_at(topic, payload, qos, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::append_for_topic`] for testing and replay.
    pub fn append_for_topic_at(
        &self,
        topic: &str,
        payload: Vec<u8>,
        qos: u8,
        now_ms: u64,
    ) -> Vec<(String, u64)> {
        if !self.has_streams() {
            return Vec::new();
        }
        let multi_raft = self.is_multi_raft_active();
        let direct_name = parse_stream_topic(topic);
        let mut appended = Vec::new();
        let mut repl_ops: Vec<(String, DsInputRecord, usize, Option<usize>)> = Vec::new();

        {
            let mut guard = self.state.write();
            let matched_names: Vec<String> = guard
                .streams
                .iter()
                .filter(|(name, entry)| {
                    direct_name == Some(name.as_str())
                        || topic_matches(topic, &entry.config.topic_filter)
                })
                .map(|(name, _)| name.clone())
                .collect();

            for sname in matched_names {
                let Some((max_records, max_bytes)) = guard
                    .streams
                    .get(&sname)
                    .map(|e| (e.config.max_records, e.config.max_bytes))
                else {
                    continue;
                };
                let ds_id = stream_ds_stream_id(&sname);
                let input = DsInputRecord {
                    topic: topic.to_string(),
                    payload: payload.clone(),
                    qos,
                    retain: false,
                    timestamp_ms: now_ms,
                    expiry_interval_secs: None,
                };
                let seq = if multi_raft {
                    // Mode 2 zero-RAM cutover: skip local StreamsState.ds mirroring and route
                    // directly to the owning Multi-Raft DS shard writer.
                    if let Some(entry) = guard.streams.get_mut(&sname) {
                        entry.counters.appended_total =
                            entry.counters.appended_total.saturating_add(1);
                        entry.counters.appended_total
                    } else {
                        continue;
                    }
                } else {
                    let (_, seq) = guard.ds.append_batch(
                        &ds_id,
                        std::slice::from_ref(&input),
                        Some(max_records),
                    );
                    let byte_evicted = if max_bytes > 0 {
                        guard
                            .ds
                            .prune_stream(&ds_id, None, Some(max_records), Some(max_bytes))
                    } else {
                        0
                    };
                    if let Some(entry) = guard.streams.get_mut(&sname) {
                        entry.counters.appended_total =
                            entry.counters.appended_total.saturating_add(1);
                        entry.counters.evicted_total = entry
                            .counters
                            .evicted_total
                            .saturating_add(byte_evicted as u64);
                    }
                    seq
                };
                appended.push((sname, seq));
                repl_ops.push((
                    ds_id,
                    input,
                    max_records,
                    (max_bytes > 0).then_some(max_bytes),
                ));
            }
        }

        if let Some(cluster) = self.cluster_engine() {
            for (ds_id, input, max_records, max_bytes) in repl_ops {
                cluster.replicate_ds_append_with_bytes(
                    ds_id,
                    vec![input],
                    Some(max_records),
                    max_bytes,
                );
            }
        }
        appended
    }

    /// Quorum-synchronous append returning authoritative Multi-Raft shard offsets when active.
    pub async fn append_for_topic_async(
        &self,
        topic: &str,
        payload: Vec<u8>,
        qos: u8,
        now_ms: u64,
    ) -> Result<Vec<(String, u64)>, ClusterError> {
        let Some(store) = self.multi_raft_store() else {
            return Ok(self.append_for_topic_at(topic, payload, qos, now_ms));
        };
        if !self.has_streams() {
            return Ok(Vec::new());
        }
        let direct_name = parse_stream_topic(topic);
        let matched: Vec<(String, usize, Option<usize>)> = {
            let guard = self.state.read();
            guard
                .streams
                .iter()
                .filter(|(name, entry)| {
                    direct_name == Some(name.as_str())
                        || topic_matches(topic, &entry.config.topic_filter)
                })
                .map(|(name, e)| {
                    (
                        name.clone(),
                        e.config.max_records,
                        (e.config.max_bytes > 0).then_some(e.config.max_bytes),
                    )
                })
                .collect()
        };
        let mut out = Vec::with_capacity(matched.len());
        for (sname, max_records, max_bytes) in matched {
            let ds_id = stream_ds_stream_id(&sname);
            let input = DsInputRecord {
                topic: topic.to_string(),
                payload: payload.clone(),
                qos,
                retain: false,
                timestamp_ms: now_ms,
                expiry_interval_secs: None,
            };
            let (_, last) = store
                .append_batch_with_bytes(ds_id, vec![input], Some(max_records), max_bytes)
                .await?;
            if let Some(entry) = self.state.write().streams.get_mut(&sname) {
                entry.counters.appended_total = entry.counters.appended_total.saturating_add(1);
            }
            out.push((sname, last));
        }
        Ok(out)
    }

    /// Replay up to `limit` records from `stream` starting at `cursor`.
    ///
    /// - [`ReplayCursor::Earliest`]: oldest retained records in ascending offset order.
    /// - [`ReplayCursor::Latest`]: newest `limit` retained records in ascending offset order.
    /// - [`ReplayCursor::Offset`]: records with `offset >= value` (inclusive).
    /// - [`ReplayCursor::TimestampMs`]: records with `timestamp_ms >= value` via `O(log N + K)`
    ///   [`DsState::query_by_time_range`] secondary time index.
    pub fn replay(
        &self,
        stream: &str,
        cursor: ReplayCursor,
        limit: usize,
    ) -> Result<Vec<StreamRecord>, ClusterError> {
        let mut guard = self.state.write();
        if !guard.streams.contains_key(stream) {
            return Err(ClusterError::StreamNotFound(stream.to_string()));
        }
        let ds_id = stream_ds_stream_id(stream);
        let raw = match cursor {
            ReplayCursor::Earliest => guard.ds.read_after(&ds_id, 0, limit),
            ReplayCursor::Latest => guard.ds.latest_records(&ds_id, limit),
            ReplayCursor::Offset(off) => guard.ds.read_after(&ds_id, off.saturating_sub(1), limit),
            ReplayCursor::TimestampMs(ts_ms) => {
                guard.ds.query_by_time_range(&ds_id, ts_ms, u64::MAX, limit)
            }
        };
        let records: Vec<StreamRecord> = raw.into_iter().map(StreamRecord::from).collect();
        if let Some(entry) = guard.streams.get_mut(stream) {
            entry.counters.replayed_total = entry
                .counters
                .replayed_total
                .saturating_add(records.len() as u64);
        }
        Ok(records)
    }

    /// Async replay delegating linearly to the owning Multi-Raft DS shard leader when active.
    pub async fn replay_async(
        &self,
        stream: &str,
        cursor: ReplayCursor,
        limit: usize,
    ) -> Result<Vec<StreamRecord>, ClusterError> {
        let Some(store) = self.multi_raft_store() else {
            return self.replay(stream, cursor, limit);
        };
        if !self.state.read().streams.contains_key(stream) {
            return Err(ClusterError::StreamNotFound(stream.to_string()));
        }
        let ds_id = stream_ds_stream_id(stream);
        let raw = match cursor {
            ReplayCursor::Earliest => store.read_after(&ds_id, 0, limit).await?,
            ReplayCursor::Latest => store.latest_records(&ds_id, limit).await?,
            ReplayCursor::Offset(off) => {
                store
                    .read_after(&ds_id, off.saturating_sub(1), limit)
                    .await?
            }
            ReplayCursor::TimestampMs(ts_ms) => {
                store
                    .query_by_time_range(&ds_id, ts_ms, u64::MAX, limit)
                    .await?
            }
        };
        let records: Vec<StreamRecord> = raw.into_iter().map(StreamRecord::from).collect();
        if let Some(entry) = self.state.write().streams.get_mut(stream) {
            entry.counters.replayed_total = entry
                .counters
                .replayed_total
                .saturating_add(records.len() as u64);
        }
        Ok(records)
    }

    /// Return the highest committed offset for `stream` (`0` when empty).
    pub fn latest_offset(&self, stream: &str) -> Result<u64, ClusterError> {
        let guard = self.state.read();
        if !guard.streams.contains_key(stream) {
            return Err(ClusterError::StreamNotFound(stream.to_string()));
        }
        let ds_id = stream_ds_stream_id(stream);
        Ok(guard.ds.next_seq(&ds_id).saturating_sub(1))
    }

    /// Async variant of [`Self::latest_offset`] querying the Multi-Raft shard leader when active.
    pub async fn latest_offset_async(&self, stream: &str) -> Result<u64, ClusterError> {
        let Some(store) = self.multi_raft_store() else {
            return self.latest_offset(stream);
        };
        if !self.state.read().streams.contains_key(stream) {
            return Err(ClusterError::StreamNotFound(stream.to_string()));
        }
        let summary = store.stream_summary(&stream_ds_stream_id(stream)).await?;
        Ok(summary.next_seq.saturating_sub(1))
    }

    /// Durably commit a monotonic consumer-group offset on `stream` (never prunes stream records).
    pub fn commit_group_offset(
        &self,
        stream: &str,
        group: &str,
        offset: u64,
    ) -> Result<u64, ClusterError> {
        if group.trim().is_empty() {
            return Err(ClusterError::InvalidConfig(
                "consumer group name cannot be empty".into(),
            ));
        }
        let ds_id = stream_ds_stream_id(stream);
        let committed = {
            let mut guard = self.state.write();
            if !guard.streams.contains_key(stream) {
                return Err(ClusterError::StreamNotFound(stream.to_string()));
            }
            if self.is_multi_raft_active() {
                offset
            } else {
                guard.ds.ack_cursor(&ds_id, group, offset, false)
            }
        };
        if let Some(cluster) = self.cluster_engine() {
            cluster.replicate_ds_ack(ds_id, group.to_string(), committed, false);
        }
        Ok(committed)
    }

    /// Async quorum-committed variant of [`Self::commit_group_offset`].
    pub async fn commit_group_offset_async(
        &self,
        stream: &str,
        group: &str,
        offset: u64,
    ) -> Result<u64, ClusterError> {
        if group.trim().is_empty() {
            return Err(ClusterError::InvalidConfig(
                "consumer group name cannot be empty".into(),
            ));
        }
        let Some(store) = self.multi_raft_store() else {
            return self.commit_group_offset(stream, group, offset);
        };
        if !self.state.read().streams.contains_key(stream) {
            return Err(ClusterError::StreamNotFound(stream.to_string()));
        }
        store
            .ack_cursor(
                stream_ds_stream_id(stream),
                group.to_string(),
                offset,
                false,
            )
            .await
    }

    /// Read the committed offset for consumer `group` on `stream` (`None` if never committed).
    pub fn get_group_offset(&self, stream: &str, group: &str) -> Result<Option<u64>, ClusterError> {
        let guard = self.state.read();
        if !guard.streams.contains_key(stream) {
            return Err(ClusterError::StreamNotFound(stream.to_string()));
        }
        let ds_id = stream_ds_stream_id(stream);
        Ok(guard.ds.cursor_opt(&ds_id, group))
    }

    /// Async linearizable variant of [`Self::get_group_offset`].
    pub async fn get_group_offset_async(
        &self,
        stream: &str,
        group: &str,
    ) -> Result<Option<u64>, ClusterError> {
        let Some(store) = self.multi_raft_store() else {
            return self.get_group_offset(stream, group);
        };
        if !self.state.read().streams.contains_key(stream) {
            return Err(ClusterError::StreamNotFound(stream.to_string()));
        }
        store.cursor_opt(&stream_ds_stream_id(stream), group).await
    }

    /// List all committed consumer group offsets on `stream`.
    pub fn list_group_offsets(&self, stream: &str) -> Result<BTreeMap<String, u64>, ClusterError> {
        let guard = self.state.read();
        if !guard.streams.contains_key(stream) {
            return Err(ClusterError::StreamNotFound(stream.to_string()));
        }
        let ds_id = stream_ds_stream_id(stream);
        Ok(guard.ds.list_cursors(&ds_id))
    }

    /// Async linearizable variant of [`Self::list_group_offsets`].
    pub async fn list_group_offsets_async(
        &self,
        stream: &str,
    ) -> Result<BTreeMap<String, u64>, ClusterError> {
        let Some(store) = self.multi_raft_store() else {
            return self.list_group_offsets(stream);
        };
        if !self.state.read().streams.contains_key(stream) {
            return Err(ClusterError::StreamNotFound(stream.to_string()));
        }
        store.list_cursors(&stream_ds_stream_id(stream)).await
    }

    /// Enforce `retention_secs`, `max_records`, and `max_bytes` across all streams at `now_ms`.
    ///
    /// Returns the total number of evicted records across all streams.
    pub fn enforce_retention(&self, now_ms: u64) -> usize {
        if !self.has_streams() {
            return 0;
        }
        let mut repl_prunes = Vec::new();
        let mut total_evicted = 0usize;
        {
            let mut guard = self.state.write();
            let specs: Vec<(String, u64, usize, usize)> = guard
                .streams
                .iter()
                .map(|(name, e)| {
                    (
                        name.clone(),
                        e.config.retention_secs,
                        e.config.max_records,
                        e.config.max_bytes,
                    )
                })
                .collect();

            for (name, retention_secs, max_records, max_bytes) in specs {
                let cutoff_ms = if retention_secs > 0 {
                    now_ms.checked_sub(retention_secs.saturating_mul(1_000))
                } else {
                    None
                };
                let byte_cap = (max_bytes > 0).then_some(max_bytes);
                let ds_id = stream_ds_stream_id(&name);
                let evicted = guard
                    .ds
                    .prune_stream(&ds_id, cutoff_ms, Some(max_records), byte_cap);
                if evicted > 0 {
                    total_evicted = total_evicted.saturating_add(evicted);
                    if let Some(entry) = guard.streams.get_mut(&name) {
                        entry.counters.evicted_total =
                            entry.counters.evicted_total.saturating_add(evicted as u64);
                    }
                }
                repl_prunes.push((ds_id, cutoff_ms, Some(max_records), byte_cap));
            }
        }
        if let Some(cluster) = self.cluster_engine() {
            for (ds_id, cutoff_ms, max_records, byte_cap) in repl_prunes {
                // Only the owning shard leader Core performs periodic time-retention pruning
                // (max_records/max_bytes are already enforced atomically on append/update),
                // preventing N*S idle Raft commits/sec across Replicants and followers.
                if cutoff_ms.is_some() && cluster.is_local_shard_leader(&ds_id) {
                    cluster.replicate_ds_prune_retention(ds_id, cutoff_ms, max_records, byte_cap);
                }
            }
        }
        total_evicted
    }

    /// Async quorum-committed retention enforcement returning exact shard eviction totals.
    pub async fn enforce_retention_async(&self, now_ms: u64) -> Result<usize, ClusterError> {
        let Some(store) = self.multi_raft_store() else {
            return Ok(self.enforce_retention(now_ms));
        };
        if !self.has_streams() {
            return Ok(0);
        }
        let specs: Vec<(String, u64, usize, usize)> = self
            .state
            .read()
            .streams
            .iter()
            .map(|(name, e)| {
                (
                    name.clone(),
                    e.config.retention_secs,
                    e.config.max_records,
                    e.config.max_bytes,
                )
            })
            .collect();
        let mut total_evicted = 0usize;
        for (name, retention_secs, max_records, max_bytes) in specs {
            let cutoff_ms = if retention_secs > 0 {
                now_ms.checked_sub(retention_secs.saturating_mul(1_000))
            } else {
                None
            };
            let byte_cap = (max_bytes > 0).then_some(max_bytes);
            let evicted = store
                .prune_retention(
                    &stream_ds_stream_id(&name),
                    cutoff_ms,
                    Some(max_records),
                    byte_cap,
                )
                .await?;
            if evicted > 0 {
                total_evicted = total_evicted.saturating_add(evicted);
                if let Some(entry) = self.state.write().streams.get_mut(&name) {
                    entry.counters.evicted_total =
                        entry.counters.evicted_total.saturating_add(evicted as u64);
                }
            }
        }
        Ok(total_evicted)
    }

    // -----------------------------------------------------------------------
    // Internal OpenRaft / ReplicatedDs synchronization hooks
    // -----------------------------------------------------------------------

    pub(crate) fn apply_replicated_upsert(&self, config: StreamConfig) {
        let mut guard = self.state.write();
        if let Some(entry) = guard.streams.get_mut(&config.name) {
            entry.config = config;
        } else {
            guard
                .streams
                .insert(config.name.clone(), StreamEntry::new(config));
        }
        self.stream_count
            .store(guard.streams.len(), Ordering::Release);
    }

    pub(crate) fn apply_replicated_delete(&self, name: &str) {
        let mut guard = self.state.write();
        if guard.streams.remove(name).is_some() {
            guard.ds.delete_stream(&stream_ds_stream_id(name));
            self.stream_count
                .store(guard.streams.len(), Ordering::Release);
        }
    }

    pub(crate) fn sync_from_ds_records(&self, stream: &str, records: &[DsRecord]) {
        if records.is_empty() {
            return;
        }
        let mut guard = self.state.write();
        let Some((max_records, max_bytes)) = guard
            .streams
            .get(stream)
            .map(|e| (e.config.max_records, e.config.max_bytes))
        else {
            return;
        };
        let ds_id = stream_ds_stream_id(stream);
        let added = guard.ds.ingest_replicated(&ds_id, records, max_records);
        if added.is_empty() {
            return;
        }
        let byte_evicted = if max_bytes > 0 {
            guard
                .ds
                .prune_stream(&ds_id, None, Some(max_records), Some(max_bytes))
        } else {
            0
        };
        if let Some(entry) = guard.streams.get_mut(stream) {
            entry.counters.appended_total = entry
                .counters
                .appended_total
                .saturating_add(added.len() as u64);
            entry.counters.evicted_total = entry
                .counters
                .evicted_total
                .saturating_add(byte_evicted as u64);
        }
    }

    pub(crate) fn sync_from_ds_cursor(&self, stream: &str, group: &str, offset: u64) {
        let mut guard = self.state.write();
        if !guard.streams.contains_key(stream) {
            return;
        }
        let ds_id = stream_ds_stream_id(stream);
        guard.ds.ack_cursor(&ds_id, group, offset, false);
    }

    pub(crate) fn hydrate_from_state(
        &self,
        configs: &BTreeMap<String, StreamConfig>,
        ds: &DsState,
    ) {
        let mut guard = self.state.write();
        guard.streams.retain(|name, _| configs.contains_key(name));
        guard.ds = DsState {
            retention: ds.retention,
            ..Default::default()
        };
        for (name, cfg) in configs {
            let entry = guard
                .streams
                .entry(name.clone())
                .or_insert_with(|| StreamEntry::new(cfg.clone()));
            entry.config = cfg.clone();
        }
        if !self.is_multi_raft_active() {
            for (name, cfg) in configs {
                let ds_id = stream_ds_stream_id(name);
                guard.ds.hydrate_stream(ds, &ds_id, 0, cfg.max_records);
                if cfg.max_bytes > 0 {
                    guard
                        .ds
                        .prune_stream(&ds_id, None, Some(cfg.max_records), Some(cfg.max_bytes));
                }
            }
        }
        self.stream_count
            .store(guard.streams.len(), Ordering::Release);
    }

    fn is_multi_raft_active(&self) -> bool {
        self.cluster_engine()
            .is_some_and(|c| c.is_multi_raft_ds_active())
    }

    fn multi_raft_store(&self) -> Option<ReplicatedDsStore> {
        self.cluster_engine()
            .filter(|c| c.is_multi_raft_ds_active())
            .map(|c| c.replicated_ds())
    }

    fn effective_shard_count(&self, fallback: u16) -> u16 {
        self.cluster_engine()
            .map(|c| c.effective_ds_shard_count())
            .unwrap_or(fallback)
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
