//! Deterministic multi-shard Raft-replicated Durable Storage (DS) state machine.
//!
//! Mirrors EMQX Durable Storage (`emqx_ds`) semantics inside the Core Raft state machine:
//! - Streams are partitioned deterministically across `num_shards` logical shards (default `16`)
//!   using FNV-1a hashing on `stream_id`.
//! - Every record batch committed through Raft receives strictly monotonic per-stream sequence
//!   numbers deterministically across all Core replicas and is indexed by `(timestamp_ms, seq)`
//!   for `O(log N + K)` time-range replay queries ([`DsState::query_by_time_range`]).
//! - Bounded FIFO retention, stream cardinality, consumer cursor, batch size, and read caps
//!   prevent unbounded Core memory or snapshot growth.

pub use super::types::{
    ds_shard_for_stream, offline_session_stream_id, DsInputRecord, DsRecord, DsRetentionPolicy,
    DsShardStatsView, DsStatsView, DEFAULT_DS_MAX_BATCH_RECORDS,
    DEFAULT_DS_MAX_CONSUMERS_PER_STREAM, DEFAULT_DS_MAX_READ_LIMIT,
    DEFAULT_DS_MAX_RECORDS_PER_STREAM, DEFAULT_DS_MAX_STREAMS, DEFAULT_DS_SHARDS,
    OFFLINE_SESSION_STREAM_PREFIX,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Replicated state of a single durable message stream or offline session queue.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsStreamState {
    /// Next sequence number to assign on append (starts at `1`).
    pub next_seq: u64,
    /// Retained records ordered strictly ascending by `seq`.
    pub records: VecDeque<DsRecord>,
    /// Ordered `(timestamp_ms, seq)` secondary index enabling `O(log N + K)` time-range queries.
    #[serde(default)]
    pub time_index: BTreeSet<(u64, u64)>,
    /// Durable per-consumer ACK cursors (`consumer_id -> highest_acked_seq`).
    pub cursors: BTreeMap<String, u64>,
    #[serde(skip)]
    total_bytes_cached: usize,
    #[serde(skip)]
    bytes_indexed: bool,
}

impl PartialEq for DsStreamState {
    fn eq(&self, other: &Self) -> bool {
        self.next_seq == other.next_seq
            && self.records == other.records
            && self.time_index == other.time_index
            && self.cursors == other.cursors
    }
}

impl Eq for DsStreamState {}

impl Default for DsStreamState {
    fn default() -> Self {
        Self {
            next_seq: 1,
            records: VecDeque::new(),
            time_index: BTreeSet::new(),
            cursors: BTreeMap::new(),
            bytes_indexed: true,
            total_bytes_cached: 0,
        }
    }
}

impl DsStreamState {
    fn ensure_indexes(&mut self) {
        if !self.bytes_indexed {
            self.rebuild_time_index();
        }
    }

    fn push_record(&mut self, rec: DsRecord) {
        self.total_bytes_cached += Self::record_byte_size(&rec);
        self.time_index.insert((rec.timestamp_ms, rec.seq));
        self.records.push_back(rec);
    }

    fn evict_first(&mut self) {
        let rec = self.records.pop_front().unwrap();
        self.total_bytes_cached -= Self::record_byte_size(&rec);
        self.time_index.remove(&(rec.timestamp_ms, rec.seq));
    }

    /// Append a batch of input records with bounded FIFO retention, returning `(first_seq, last_seq)`.
    pub fn append_batch(&mut self, inputs: &[DsInputRecord], max_records: usize) -> (u64, u64) {
        if inputs.is_empty() {
            let last = self.next_seq.saturating_sub(1);
            return (last, last);
        }

        self.ensure_indexes();
        let cap = max_records.max(1);
        let first_seq = self.next_seq;
        for input in inputs {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.push_record(DsRecord {
                seq,
                topic: input.topic.clone(),
                payload: input.payload.clone(),
                qos: input.qos,
                retain: input.retain,
                timestamp_ms: input.timestamp_ms,
                expiry_interval_secs: input.expiry_interval_secs,
            });
        }
        let last_seq = self.next_seq.saturating_sub(1);

        while self.records.len() > cap {
            self.evict_first();
        }
        (first_seq, last_seq)
    }

    /// Advance a consumer cursor monotonically and optionally prune records acknowledged by all consumers.
    pub fn ack_cursor(&mut self, consumer_id: &str, ack_seq: u64, prune_acked: bool) -> u64 {
        self.ensure_indexes();
        if !self.cursors.contains_key(consumer_id)
            && self.cursors.len() >= DEFAULT_DS_MAX_CONSUMERS_PER_STREAM
        {
            if let Some(evict_id) = self
                .cursors
                .iter()
                .min_by_key(|(id, seq)| (**seq, id.as_str()))
                .map(|(id, _)| id.clone())
            {
                self.cursors.remove(&evict_id);
            }
        }
        let entry = self.cursors.entry(consumer_id.to_string()).or_insert(0);
        if ack_seq > *entry {
            *entry = ack_seq;
        }
        let updated = *entry;

        if prune_acked {
            if let Some(&min_cursor) = self.cursors.values().min() {
                while self
                    .records
                    .front()
                    .is_some_and(|rec| rec.seq <= min_cursor)
                {
                    self.evict_first();
                }
            }
        }
        updated
    }

    /// Read up to `limit` (clamped to [`DEFAULT_DS_MAX_READ_LIMIT`]) retained records with `seq > after_seq`.
    pub fn read_after(&self, after_seq: u64, limit: usize) -> Vec<DsRecord> {
        self.read_after_bounded_bytes(after_seq, limit, usize::MAX)
    }

    /// Read a contiguous page within the fixed-width bincode record budget.
    pub fn read_after_bounded_bytes(
        &self,
        after_seq: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Vec<DsRecord> {
        let start = self.records.partition_point(|rec| rec.seq <= after_seq);
        Self::page(self.records.range(start..), limit, max_bytes)
    }

    fn page<'a>(
        records: impl Iterator<Item = &'a DsRecord>,
        limit: usize,
        mut remaining: usize,
    ) -> Vec<DsRecord> {
        records
            .take(limit.min(DEFAULT_DS_MAX_READ_LIMIT))
            .take_while(|rec| {
                // Sequence, topic and payload lengths, timestamp, QoS, retain and Option tag.
                let size = 4 * 8
                    + 3
                    + Self::record_byte_size(rec)
                    + rec.expiry_interval_secs.map_or(0, |_| 4);
                if size > remaining {
                    return false;
                }
                remaining -= size;
                true
            })
            .cloned()
            .collect()
    }

    /// Rebuild the secondary `(timestamp_ms, seq)` time index from retained records when empty
    /// (e.g. after upgrading from a pre-Phase-5 Raft snapshot).
    pub fn rebuild_time_index(&mut self) {
        self.total_bytes_cached = self.records.iter().map(Self::record_byte_size).sum();
        self.bytes_indexed = true;
        if self.time_index.is_empty() && !self.records.is_empty() {
            for rec in &self.records {
                self.time_index.insert((rec.timestamp_ms, rec.seq));
            }
        }
    }

    /// Query up to `limit` retained records whose `timestamp_ms` falls within `[from_ms, to_ms]`
    /// inclusive, returned in `(timestamp_ms, seq)` order via the secondary time index.
    pub fn query_by_time_range(&self, from_ms: u64, to_ms: u64, limit: usize) -> Vec<DsRecord> {
        self.query_by_time_range_bounded_bytes(from_ms, to_ms, limit, usize::MAX)
    }

    /// Query in timestamp order, stopping before cloning a record that exceeds the budget.
    pub fn query_by_time_range_bounded_bytes(
        &self,
        from_ms: u64,
        to_ms: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Vec<DsRecord> {
        let bounded_limit = limit.min(DEFAULT_DS_MAX_READ_LIMIT);
        if bounded_limit == 0 || from_ms > to_ms || self.records.is_empty() {
            return Vec::new();
        }
        if self.time_index.is_empty() {
            let mut fallback: Vec<&DsRecord> = self
                .records
                .iter()
                .filter(|r| r.timestamp_ms >= from_ms && r.timestamp_ms <= to_ms)
                .collect();
            fallback.sort_by_key(|r| (r.timestamp_ms, r.seq));
            return Self::page(fallback.into_iter(), bounded_limit, max_bytes);
        }
        let ordered = self
            .time_index
            .range((from_ms, 0)..=(to_ms, u64::MAX))
            .filter_map(|&(_, seq)| self.record_by_seq(seq));
        Self::page(ordered, bounded_limit, max_bytes)
    }

    pub(crate) fn record_by_seq(&self, seq: u64) -> Option<&DsRecord> {
        let first = self.records.front()?;
        if seq < first.seq {
            return None;
        }
        let offset = (seq - first.seq) as usize;
        if let Some(rec) = self.records.get(offset) {
            if rec.seq == seq {
                return Some(rec);
            }
        }
        // Fallback binary search if non-contiguous sequences ever occur
        let (left, right) = self.records.as_slices();
        if let Ok(idx) = left.binary_search_by_key(&seq, |r| r.seq) {
            return left.get(idx);
        }
        if let Ok(idx) = right.binary_search_by_key(&seq, |r| r.seq) {
            return right.get(idx);
        }
        None
    }

    /// Return the approximate serialized payload + topic byte size of a single record.
    #[inline]
    pub fn record_byte_size(rec: &DsRecord) -> usize {
        rec.topic.len().saturating_add(rec.payload.len())
    }

    /// Return the total retained payload + topic byte size across all records in this stream.
    pub fn total_bytes(&self) -> usize {
        if self.bytes_indexed {
            self.total_bytes_cached
        } else {
            self.records.iter().map(Self::record_byte_size).sum()
        }
    }

    /// Return up to `limit` most recent retained records in ascending `seq` order.
    pub fn latest_records(&self, limit: usize) -> Vec<DsRecord> {
        let bounded = limit.min(DEFAULT_DS_MAX_READ_LIMIT);
        if bounded == 0 || self.records.is_empty() {
            return Vec::new();
        }
        let skip = self.records.len().saturating_sub(bounded);
        self.records.iter().skip(skip).cloned().collect()
    }

    /// Prune oldest records violating optional timestamp cutoff, record count, or byte ceiling.
    ///
    /// Returns the number of evicted records while keeping `time_index` strictly consistent.
    pub fn prune_retention(
        &mut self,
        min_timestamp_ms: Option<u64>,
        max_records: Option<usize>,
        max_bytes: Option<usize>,
    ) -> usize {
        self.ensure_indexes();
        let before = self.records.len();
        if let Some(cutoff) = min_timestamp_ms {
            while self
                .records
                .front()
                .is_some_and(|rec| rec.timestamp_ms <= cutoff)
            {
                self.evict_first();
            }
        }
        while max_records.is_some_and(|limit| self.records.len() > limit)
            || max_bytes.is_some_and(|cap| self.total_bytes_cached > cap)
        {
            self.evict_first();
        }
        before - self.records.len()
    }

    /// Ingest already-sequenced replicated records strictly above `self.next_seq - 1`.
    ///
    /// Used when hydrating follower or restarted mirrors from committed Raft [`DsState`].
    pub fn ingest_replicated(&mut self, records: &[DsRecord], max_records: usize) -> Vec<DsRecord> {
        self.ensure_indexes();
        let mut added = Vec::new();
        for rec in records {
            if rec.seq < self.next_seq {
                continue;
            }
            self.next_seq = rec.seq.saturating_add(1);
            self.push_record(rec.clone());
            added.push(rec.clone());
        }
        let cap = max_records.max(1);
        while self.records.len() > cap {
            self.evict_first();
        }
        added
    }
}

/// Deterministic multi-shard durable storage state embedded inside `CoreStateMachine` and `CoreSnapshot`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsState {
    /// Default retention and shard count bounds enforced on all Core replicas.
    pub retention: DsRetentionPolicy,
    /// Sharded stream maps keyed by `shard_id -> stream_id -> DsStreamState`.
    pub shards: BTreeMap<u16, BTreeMap<String, DsStreamState>>,
}

impl DsState {
    /// Return the configured logical shard count (`>= 1`).
    #[inline]
    pub fn shard_count(&self) -> u16 {
        self.retention.num_shards.max(1)
    }

    /// Return the total number of distinct streams currently tracked across all shards.
    pub fn stream_count(&self) -> usize {
        self.shards.values().map(BTreeMap::len).sum()
    }

    /// Deterministically append a record batch to `stream_id`, enforcing stream and policy retention ceilings.
    pub fn append_batch(
        &mut self,
        stream_id: &str,
        records: &[DsInputRecord],
        max_retention_override: Option<usize>,
    ) -> (u64, u64) {
        let shard_id = ds_shard_for_stream(stream_id, self.shard_count());
        self.ensure_stream_capacity(shard_id, stream_id);
        let policy_ceiling = self.retention.max_records_per_stream.max(1);
        let cap = max_retention_override
            .map(|v| v.clamp(1, policy_ceiling))
            .unwrap_or(policy_ceiling);
        let bounded = if records.len() > DEFAULT_DS_MAX_BATCH_RECORDS {
            &records[..DEFAULT_DS_MAX_BATCH_RECORDS]
        } else {
            records
        };
        self.shards
            .entry(shard_id)
            .or_default()
            .entry(stream_id.to_string())
            .or_default()
            .append_batch(bounded, cap)
    }

    /// Deterministically advance `consumer_id`'s ACK cursor on `stream_id` while enforcing `max_streams`.
    pub fn ack_cursor(
        &mut self,
        stream_id: &str,
        consumer_id: &str,
        ack_seq: u64,
        prune_acked: bool,
    ) -> u64 {
        let shard_id = ds_shard_for_stream(stream_id, self.shard_count());
        self.ensure_stream_capacity(shard_id, stream_id);
        self.shards
            .entry(shard_id)
            .or_default()
            .entry(stream_id.to_string())
            .or_default()
            .ack_cursor(consumer_id, ack_seq, prune_acked)
    }

    /// Read up to `limit` records from `stream_id` strictly after `after_seq`.
    pub fn read_after(&self, stream_id: &str, after_seq: u64, limit: usize) -> Vec<DsRecord> {
        self.get_stream(stream_id)
            .map(|s| s.read_after(after_seq, limit))
            .unwrap_or_default()
    }

    /// Query up to `limit` records from `stream_id` with `from_ms <= timestamp_ms <= to_ms`.
    pub fn query_by_time_range(
        &self,
        stream_id: &str,
        from_ms: u64,
        to_ms: u64,
        limit: usize,
    ) -> Vec<DsRecord> {
        self.get_stream(stream_id)
            .map(|s| s.query_by_time_range(from_ms, to_ms, limit))
            .unwrap_or_default()
    }

    /// Query the persisted ACK cursor for `(stream_id, consumer_id)` (`0` if never acknowledged).
    pub fn cursor(&self, stream_id: &str, consumer_id: &str) -> u64 {
        self.cursor_opt(stream_id, consumer_id).unwrap_or(0)
    }

    /// Read a sequence page bounded by serialized record bytes.
    pub fn read_after_bounded_bytes(
        &self,
        stream_id: &str,
        after_seq: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Vec<DsRecord> {
        self.get_stream(stream_id)
            .map(|s| s.read_after_bounded_bytes(after_seq, limit, max_bytes))
            .unwrap_or_default()
    }

    /// Read a time page bounded by serialized record bytes.
    pub fn query_by_time_range_bounded_bytes(
        &self,
        stream_id: &str,
        from_ms: u64,
        to_ms: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Vec<DsRecord> {
        self.get_stream(stream_id)
            .map(|s| s.query_by_time_range_bounded_bytes(from_ms, to_ms, limit, max_bytes))
            .unwrap_or_default()
    }

    /// Query the persisted ACK cursor for `(stream_id, consumer_id)`, returning `None` if absent.
    pub fn cursor_opt(&self, stream_id: &str, consumer_id: &str) -> Option<u64> {
        self.get_stream(stream_id)
            .and_then(|s| s.cursors.get(consumer_id).copied())
    }

    /// List all persisted consumer cursors for `stream_id`.
    pub fn list_cursors(&self, stream_id: &str) -> BTreeMap<String, u64> {
        self.get_stream(stream_id)
            .map(|s| s.cursors.clone())
            .unwrap_or_default()
    }

    /// Read up to `limit` most recent retained records from `stream_id` in ascending `seq` order.
    pub fn latest_records(&self, stream_id: &str, limit: usize) -> Vec<DsRecord> {
        self.get_stream(stream_id)
            .map(|s| s.latest_records(limit))
            .unwrap_or_default()
    }

    /// Return the next sequence number that will be assigned to `stream_id` (`1` when absent).
    pub fn next_seq(&self, stream_id: &str) -> u64 {
        self.get_stream(stream_id).map(|s| s.next_seq).unwrap_or(1)
    }

    /// Return `(record_count, total_bytes, first_seq, last_seq, cursor_count)` for `stream_id`.
    pub fn stream_summary(
        &self,
        stream_id: &str,
    ) -> (usize, usize, Option<u64>, Option<u64>, usize) {
        self.get_stream(stream_id)
            .map(|s| {
                (
                    s.records.len(),
                    s.total_bytes(),
                    s.records.front().map(|r| r.seq),
                    s.records.back().map(|r| r.seq),
                    s.cursors.len(),
                )
            })
            .unwrap_or((0, 0, None, None, 0))
    }

    /// Prune records from `stream_id` violating optional timestamp, record-count, or byte caps.
    pub fn prune_stream(
        &mut self,
        stream_id: &str,
        min_timestamp_ms: Option<u64>,
        max_records: Option<usize>,
        max_bytes: Option<usize>,
    ) -> usize {
        let shard_id = ds_shard_for_stream(stream_id, self.shard_count());
        self.shards
            .get_mut(&shard_id)
            .and_then(|m| m.get_mut(stream_id))
            .map(|s| s.prune_retention(min_timestamp_ms, max_records, max_bytes))
            .unwrap_or(0)
    }

    /// Restore an entire stream from a committed snapshot, including its
    /// sequence high-water mark when retention has removed every record.
    pub(crate) fn hydrate_stream(&mut self, source: &Self, id: &str, mut cursor: u64, cap: usize) {
        let Some(original) = source.get_stream(id) else {
            self.delete_stream(id);
            return;
        };
        let mut stream = DsStreamState::default();
        loop {
            let page = source.read_after(id, cursor, DEFAULT_DS_MAX_READ_LIMIT);
            let Some(last) = page.last() else { break };
            cursor = last.seq;
            let done = page.len() < DEFAULT_DS_MAX_READ_LIMIT;
            stream.records.extend(page);
            if done {
                break;
            }
        }
        let excess = stream.records.len().saturating_sub(cap.max(1));
        stream.records.drain(..excess);
        stream.rebuild_time_index();
        stream.next_seq = original.next_seq;
        stream.cursors.clone_from(&original.cursors);
        let shard = ds_shard_for_stream(id, self.shard_count());
        self.ensure_stream_capacity(shard, id);
        self.shards
            .entry(shard)
            .or_default()
            .insert(id.to_owned(), stream);
    }

    /// Delete all retained records and cursors belonging to `stream_id`.
    pub fn delete_stream(&mut self, stream_id: &str) -> bool {
        let shard_id = ds_shard_for_stream(stream_id, self.shard_count());
        self.shards
            .get_mut(&shard_id)
            .and_then(|m| m.remove(stream_id))
            .is_some()
    }

    /// Ingest already-sequenced replicated records into `stream_id` strictly above `next_seq - 1`.
    pub fn ingest_replicated(
        &mut self,
        stream_id: &str,
        records: &[DsRecord],
        max_records: usize,
    ) -> Vec<DsRecord> {
        let shard_id = ds_shard_for_stream(stream_id, self.shard_count());
        self.ensure_stream_capacity(shard_id, stream_id);
        self.shards
            .entry(shard_id)
            .or_default()
            .entry(stream_id.to_string())
            .or_default()
            .ingest_replicated(records, max_records)
    }

    /// Compute a summary metrics view across all replicated durable storage shards.
    pub fn stats(&self) -> DsStatsView {
        let mut stream_count = 0usize;
        let mut total_records = 0usize;
        let mut total_cursors = 0usize;
        let mut active_shards = 0usize;
        for shard in self.shards.values() {
            if !shard.is_empty() {
                active_shards += 1;
            }
            stream_count += shard.len();
            for stream in shard.values() {
                total_records += stream.records.len();
                total_cursors += stream.cursors.len();
            }
        }
        DsStatsView {
            stream_count,
            total_records,
            total_cursors,
            max_records_per_stream: self.retention.max_records_per_stream,
            num_shards: self.shard_count(),
            active_shards,
        }
    }

    /// Rebuild secondary time indexes for any streams loaded from pre-Phase-5 snapshots.
    pub fn rebuild_time_indexes(&mut self) {
        for shard in self.shards.values_mut() {
            for stream in shard.values_mut() {
                stream.rebuild_time_index();
            }
        }
    }

    /// Compute per-shard distribution counters across all non-empty shards.
    pub fn shard_stats(&self) -> Vec<DsShardStatsView> {
        self.shards
            .iter()
            .filter(|(_, streams)| !streams.is_empty())
            .map(|(&shard_id, streams)| DsShardStatsView {
                shard_id,
                stream_count: streams.len(),
                record_count: streams.values().map(|s| s.records.len()).sum(),
            })
            .collect()
    }

    pub(crate) fn get_stream(&self, stream_id: &str) -> Option<&DsStreamState> {
        let shard_id = ds_shard_for_stream(stream_id, self.shard_count());
        self.shards.get(&shard_id)?.get(stream_id)
    }

    fn ensure_stream_capacity(&mut self, shard_id: u16, stream_id: &str) {
        let exists = self
            .shards
            .get(&shard_id)
            .is_some_and(|s| s.contains_key(stream_id));
        if !exists && self.stream_count() >= self.retention.max_streams.max(1) {
            self.evict_emptiest_stream();
        }
    }

    fn evict_emptiest_stream(&mut self) {
        let victim = self
            .shards
            .iter()
            .flat_map(|(&sid, streams)| {
                streams
                    .iter()
                    .map(move |(id, st)| (st.records.len(), sid, id.as_str()))
            })
            .min()
            .map(|(_, sid, id)| (sid, id.to_string()));
        if let Some((sid, key)) = victim {
            if let Some(shard) = self.shards.get_mut(&sid) {
                shard.remove(&key);
            }
        }
    }
}

#[test]
fn byte_cache_matches_retention_and_legacy_wire_layout() {
    let input = DsInputRecord {
        topic: "abc".into(),
        payload: vec![1, 2],
        qos: 1,
        retain: false,
        timestamp_ms: 42,
        expiry_interval_secs: Some(1),
    };
    let mut stream = DsStreamState::default();
    stream.append_batch(&vec![input; 4], 3);
    assert_eq!(stream.total_bytes(), 15);
    let wire = bincode::serialize(&stream).unwrap();
    assert_eq!(
        wire,
        bincode::serialize(&(
            stream.next_seq,
            &stream.records,
            &stream.time_index,
            &stream.cursors
        ))
        .unwrap()
    );
    let mut decoded: DsStreamState = bincode::deserialize(&wire).unwrap();
    assert_eq!(stream, decoded);
    assert_eq!(decoded.total_bytes(), 15);
    decoded.ack_cursor("c", 2, true);
    assert!(decoded.bytes_indexed);
    assert_eq!(decoded.total_bytes(), 10);
    decoded.prune_retention(None, None, Some(6));
    assert_eq!(decoded.total_bytes(), 5);
    let mut mirror = DsStreamState::default();
    mirror.ingest_replicated(&stream.read_after(0, 10), 2);
    assert_eq!(mirror.total_bytes(), 10);
    let bytes = bincode::serialized_size(&mirror.records[0]).unwrap() as usize;
    assert_eq!(mirror.read_after_bounded_bytes(0, 2, bytes).len(), 1);
    assert!(mirror
        .query_by_time_range_bounded_bytes(0, 42, 2, bytes - 1)
        .is_empty());
}
