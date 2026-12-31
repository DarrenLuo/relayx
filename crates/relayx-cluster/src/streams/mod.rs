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
use crate::replicated_ds::{ds_shard_for_stream, DsInputRecord, DsRecord, DsState};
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

    fn metrics(&self, ds: &DsState) -> StreamMetrics {
        let ds_id = stream_ds_stream_id(&self.config.name);
        let (record_count, retained_bytes, first_offset, last_offset, consumer_groups) =
            ds.stream_summary(&ds_id);
        StreamMetrics {
            name: self.config.name.clone(),
            shard_id: ds_shard_for_stream(&ds_id, ds.shard_count()),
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

    fn view(&self, ds: &DsState) -> StreamView {
        StreamView {
            config: self.config.clone(),
            metrics: self.metrics(ds),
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
            self.replicate_meta(RlogEntry::StreamDel(name.to_string()));
        }
        Ok(removed)
    }

    /// Return all registered streams (sorted by name) together with live metrics.
    pub fn list_streams(&self) -> Vec<StreamView> {
        let guard = self.state.read();
        guard.streams.values().map(|e| e.view(&guard.ds)).collect()
    }

    /// Look up a single stream configuration and live metrics by name.
    pub fn get_stream(&self, name: &str) -> Option<StreamView> {
        let guard = self.state.read();
        guard.streams.get(name).map(|e| e.view(&guard.ds))
    }

    /// Return live metrics for a single stream by name.
    pub fn stream_metrics(&self, name: &str) -> Option<StreamMetrics> {
        let guard = self.state.read();
        guard.streams.get(name).map(|e| e.metrics(&guard.ds))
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
        let direct_name = parse_stream_topic(topic);
        let mut appended = Vec::new();
        let mut repl_ops: Vec<(String, DsInputRecord, usize)> = Vec::new();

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
                let (_, seq) =
                    guard
                        .ds
                        .append_batch(&ds_id, std::slice::from_ref(&input), Some(max_records));
                let byte_evicted = if max_bytes > 0 {
                    guard
                        .ds
                        .prune_stream(&ds_id, None, Some(max_records), Some(max_bytes))
                } else {
                    0
                };
                if let Some(entry) = guard.streams.get_mut(&sname) {
                    entry.counters.appended_total = entry.counters.appended_total.saturating_add(1);
                    entry.counters.evicted_total = entry
                        .counters
                        .evicted_total
                        .saturating_add(byte_evicted as u64);
                }
                appended.push((sname, seq));
                repl_ops.push((ds_id, input, max_records));
            }
        }

        if let Some(cluster) = self.cluster_engine() {
            for (ds_id, input, max_records) in repl_ops {
                cluster.replicate_ds_append(ds_id, vec![input], Some(max_records));
            }
        }
        appended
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

    /// Return the highest committed offset for `stream` (`0` when empty).
    pub fn latest_offset(&self, stream: &str) -> Result<u64, ClusterError> {
        let guard = self.state.read();
        if !guard.streams.contains_key(stream) {
            return Err(ClusterError::StreamNotFound(stream.to_string()));
        }
        let ds_id = stream_ds_stream_id(stream);
        Ok(guard.ds.next_seq(&ds_id).saturating_sub(1))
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
            guard.ds.ack_cursor(&ds_id, group, offset, false)
        };
        if let Some(cluster) = self.cluster_engine() {
            cluster.replicate_ds_ack(ds_id, group.to_string(), committed, false);
        }
        Ok(committed)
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

    /// List all committed consumer group offsets on `stream`.
    pub fn list_group_offsets(&self, stream: &str) -> Result<BTreeMap<String, u64>, ClusterError> {
        let guard = self.state.read();
        if !guard.streams.contains_key(stream) {
            return Err(ClusterError::StreamNotFound(stream.to_string()));
        }
        let ds_id = stream_ds_stream_id(stream);
        Ok(guard.ds.list_cursors(&ds_id))
    }

    /// Enforce `retention_secs`, `max_records`, and `max_bytes` across all streams at `now_ms`.
    ///
    /// Returns the total number of evicted records across all streams.
    pub fn enforce_retention(&self, now_ms: u64) -> usize {
        if !self.has_streams() {
            return 0;
        }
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

        let mut total_evicted = 0usize;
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
        }
        total_evicted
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
        for (name, cfg) in configs {
            let ds_id = stream_ds_stream_id(name);
            guard.ds.hydrate_stream(ds, &ds_id, 0, cfg.max_records);
            if cfg.max_bytes > 0 {
                guard
                    .ds
                    .prune_stream(&ds_id, None, Some(cfg.max_records), Some(cfg.max_bytes));
            }
        }
        self.stream_count
            .store(guard.streams.len(), Ordering::Release);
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
