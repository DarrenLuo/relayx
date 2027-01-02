//! OpenRaft v2 [`RaftStateMachine`] & [`RaftSnapshotBuilder`] backed by `fjall` LSM partitions.
//!
//! Hardened for production multi-Core operation:
//! - Every blocking disk read, batch commit, and fsync runs via `tokio::task::spawn_blocking`.
//! - `build_snapshot` captures an atomic MVCC cut (`keyspace.instant()`) so concurrent `apply()`
//!   calls never tear `last_applied` vs partition contents.
//! - Single-buffer streaming snapshot encoding (`RXDSSNP1`) + split `raft_meta` keys + bounded
//!   [`SnapshotCursor`] (`MAX_SNAPSHOT_BYTES = 256 MiB`) eliminate 4x RAM spikes and OOM hazards.

use super::{
    decode_stream_prefix, decode_trailing_u64, decode_u64_key, encode_bytes_key, encode_count_key,
    encode_cursor_key, encode_cursor_prefix, encode_record_key, encode_seq_key,
    encode_time_index_key, read_bincode, read_snapshot_bincode, read_snapshot_u64_be, read_u64_be,
    record_byte_size, run_blocking, sm_io_err, snap_io_err, BoxStorageError, ShardLsmPartitions,
    ShardRaftTypeConfig, META_KEY_LAST_APPLIED, META_KEY_LAST_MEMBERSHIP, META_KEY_RECORD_COUNT,
    META_KEY_SNAPSHOT, META_KEY_SNAPSHOT_DATA, META_KEY_SNAPSHOT_META,
};
use crate::raft::types::SnapshotCursor;
use crate::raft::EmqxRaftNode;
use crate::raft_storage::MAX_SNAPSHOT_BYTES;
use crate::replicated_ds::shard_rpc::{ShardDsCommand, ShardDsOutcome};
use crate::replicated_ds::types::{DsInputRecord, DsRecord, DEFAULT_DS_MAX_CONSUMERS_PER_STREAM};
use bincode::Options;
use openraft::storage::RaftStateMachine;
use openraft::{
    Entry, EntryPayload, ErrorSubject, ErrorVerb, LogId, OptionalSend, RaftSnapshotBuilder,
    Snapshot, SnapshotMeta, StorageError, StoredMembership,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;

const SNAP_MAGIC: &[u8; 8] = b"RXDSSNP1";
const TAG_EOF: u8 = 0;
const TAG_RECORD: u8 = 1;
const TAG_STREAM_META: u8 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacyStoredShardSnapshot {
    meta: SnapshotMeta<u64, EmqxRaftNode>,
    data: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LegacyShardSnapshotPayload {
    records: Vec<(Vec<u8>, Vec<u8>)>,
    stream_meta: Vec<(Vec<u8>, Vec<u8>)>,
    record_count: u64,
}

struct StagedRec {
    ts: u64,
    bytes: u64,
    encoded: Vec<u8>,
}

// fjall reads do not see a pending Batch. Resolve command ordering here,
// then emit each disk key at most once.
#[derive(Default)]
struct StagedStream {
    deleted_stream: bool,
    disk_cleared_count: u64,
    live_counts: Option<(u64, u64)>,
    next_seq: Option<u64>,
    appended: BTreeMap<u64, StagedRec>,
    deleted_disk: BTreeMap<u64, u64>,
    cursors: BTreeMap<String, u64>,
    dirty_cursors: BTreeSet<String>,
    cursors_loaded: bool,
    evicted_cursors: BTreeSet<String>,
}

impl StagedStream {
    fn ensure_counts(
        &mut self,
        parts: &ShardLsmPartitions,
        stream_id: &str,
    ) -> Result<(u64, u64), BoxStorageError> {
        if let Some(pair) = self.live_counts {
            return Ok(pair);
        }
        if self.deleted_stream {
            self.live_counts = Some((0, 0));
            return Ok((0, 0));
        }
        let disk_cnt =
            read_u64_be(&parts.stream_meta, &encode_count_key(stream_id)).map_err(read_error)?;
        let disk_bytes =
            read_u64_be(&parts.stream_meta, &encode_bytes_key(stream_id)).map_err(read_error)?;
        let pair = match (disk_cnt, disk_bytes) {
            (Some(c), Some(b)) => (c, b),
            _ => scan_disk_stream_counts(parts, stream_id)?,
        };
        self.live_counts = Some(pair);
        Ok(pair)
    }

    fn ensure_cursors(
        &mut self,
        parts: &ShardLsmPartitions,
        stream_id: &str,
    ) -> Result<(), BoxStorageError> {
        if self.cursors_loaded || self.deleted_stream {
            self.cursors_loaded = true;
            return Ok(());
        }
        let prefix = encode_cursor_prefix(stream_id);
        for item in parts.stream_meta.prefix(&prefix) {
            let (k, v) = item.map_err(|e| sm_io_err(ErrorVerb::Read, e))?;
            if let (Ok(cid), Some(seq)) =
                (std::str::from_utf8(&k[prefix.len()..]), decode_u64_key(&v))
            {
                if !self.evicted_cursors.contains(cid) {
                    self.cursors.entry(cid.to_string()).or_insert(seq);
                }
            }
        }
        self.cursors_loaded = true;
        Ok(())
    }

    fn sub_live(&mut self, count: u64, bytes: u64) {
        if let Some((c, b)) = self.live_counts.as_mut() {
            *c = c.saturating_sub(count);
            *b = b.saturating_sub(bytes);
        }
    }

    fn add_live(&mut self, count: u64, bytes: u64) {
        if let Some((c, b)) = self.live_counts.as_mut() {
            *c = c.saturating_add(count);
            *b = b.saturating_add(bytes);
        }
    }

    fn prune_staged_by_time(&mut self, cutoff_ms: u64, inclusive: bool) -> usize {
        let mut to_remove = Vec::new();
        for (&seq, rec) in &self.appended {
            let hit = if inclusive {
                rec.ts <= cutoff_ms
            } else {
                rec.ts < cutoff_ms
            };
            if hit {
                to_remove.push(seq);
            }
        }
        for seq in &to_remove {
            if let Some(rec) = self.appended.remove(seq) {
                self.sub_live(1, rec.bytes);
            }
        }
        to_remove.len()
    }

    fn prune_staged_upto_seq(&mut self, max_seq: u64) -> usize {
        let mut removed = 0usize;
        while let Some((&seq, _)) = self.appended.first_key_value() {
            if seq > max_seq {
                break;
            }
            if let Some(rec) = self.appended.remove(&seq) {
                self.sub_live(1, rec.bytes);
                removed += 1;
            }
        }
        removed
    }

    fn write(
        self,
        id: &str,
        parts: &ShardLsmPartitions,
        batch: &mut fjall::Batch,
    ) -> Result<i64, BoxStorageError> {
        let delta = if self.deleted_stream {
            clear_single_stream_disk(parts, id, batch)?;
            self.appended.len() as i64 - self.disk_cleared_count as i64
        } else {
            for (seq, ts) in &self.deleted_disk {
                batch.remove(&parts.records, encode_record_key(id, *seq));
                batch.remove(&parts.time_index, encode_time_index_key(id, *ts, *seq));
            }
            for cid in &self.evicted_cursors {
                batch.remove(&parts.stream_meta, encode_cursor_key(id, cid));
            }
            self.appended.len() as i64 - self.deleted_disk.len() as i64
        };
        for (seq, rec) in self.appended {
            batch.insert(&parts.records, encode_record_key(id, seq), rec.encoded);
            batch.insert(
                &parts.time_index,
                encode_time_index_key(id, rec.ts, seq),
                [],
            );
        }
        if let Some(next) = self.next_seq {
            batch.insert(&parts.stream_meta, encode_seq_key(id), next.to_be_bytes());
        }
        for consumer in self.dirty_cursors {
            if let Some(&ack) = self.cursors.get(&consumer) {
                batch.insert(
                    &parts.stream_meta,
                    encode_cursor_key(id, &consumer),
                    ack.to_be_bytes(),
                );
            }
        }
        if let Some((cnt, bytes)) = self.live_counts {
            if self.deleted_stream && cnt == 0 && self.next_seq.is_none() {
                batch.remove(&parts.stream_meta, encode_count_key(id));
                batch.remove(&parts.stream_meta, encode_bytes_key(id));
            } else {
                batch.insert(&parts.stream_meta, encode_count_key(id), cnt.to_be_bytes());
                batch.insert(
                    &parts.stream_meta,
                    encode_bytes_key(id),
                    bytes.to_be_bytes(),
                );
            }
        }
        Ok(delta)
    }
}

fn scan_disk_stream_counts(
    parts: &ShardLsmPartitions,
    stream_id: &str,
) -> Result<(u64, u64), BoxStorageError> {
    let lo = encode_record_key(stream_id, 0);
    let hi = encode_record_key(stream_id, u64::MAX);
    let mut cnt = 0u64;
    let mut bytes = 0u64;
    for item in parts.records.range(lo..=hi) {
        let (_k, v) = item.map_err(|e| sm_io_err(ErrorVerb::Read, e))?;
        let rec: DsRecord = bincode::deserialize(&v).map_err(|e| sm_io_err(ErrorVerb::Read, e))?;
        cnt = cnt.saturating_add(1);
        bytes = bytes.saturating_add(record_byte_size(rec.topic.len(), rec.payload.len()));
    }
    Ok((cnt, bytes))
}

fn clear_single_stream_disk(
    parts: &ShardLsmPartitions,
    stream_id: &str,
    batch: &mut fjall::Batch,
) -> Result<(), BoxStorageError> {
    let rlo = encode_record_key(stream_id, 0);
    let rhi = encode_record_key(stream_id, u64::MAX);
    for item in parts.records.range(rlo..=rhi) {
        let (k, _) = item.map_err(|e| sm_io_err(ErrorVerb::Delete, e))?;
        batch.remove(&parts.records, k);
    }
    let tlo = encode_time_index_key(stream_id, 0, 0);
    let thi = encode_time_index_key(stream_id, u64::MAX, u64::MAX);
    for item in parts.time_index.range(tlo..=thi) {
        let (k, _) = item.map_err(|e| sm_io_err(ErrorVerb::Delete, e))?;
        batch.remove(&parts.time_index, k);
    }
    let cprefix = encode_cursor_prefix(stream_id);
    for item in parts.stream_meta.prefix(&cprefix) {
        let (k, _) = item.map_err(|e| sm_io_err(ErrorVerb::Delete, e))?;
        batch.remove(&parts.stream_meta, k);
    }
    batch.remove(&parts.stream_meta, encode_seq_key(stream_id));
    batch.remove(&parts.stream_meta, encode_count_key(stream_id));
    batch.remove(&parts.stream_meta, encode_bytes_key(stream_id));
    Ok(())
}

fn read_error(e: std::io::Error) -> BoxStorageError {
    Box::new(StorageError::from_io_error(
        ErrorSubject::StateMachine,
        ErrorVerb::Read,
        e,
    ))
}

/// OpenRaft v2 [`RaftStateMachine`] applying shard commands atomically into `fjall` LSM partitions.
#[derive(Clone)]
pub struct ShardLsmStateMachine {
    parts: ShardLsmPartitions,
}

impl ShardLsmStateMachine {
    /// Wrap a shard's [`ShardLsmPartitions`] as an OpenRaft v2 state machine.
    pub fn new(parts: ShardLsmPartitions) -> Self {
        Self { parts }
    }
}

fn apply_normal_command(
    parts: &ShardLsmPartitions,
    cmd: &ShardDsCommand,
    streams: &mut BTreeMap<String, StagedStream>,
) -> Result<ShardDsOutcome, BoxStorageError> {
    let id = cmd.stream_id();
    let stream = streams.entry(id.to_string()).or_default();
    match cmd {
        ShardDsCommand::Append {
            record,
            max_records,
            max_bytes,
            ..
        } => apply_records(
            parts,
            id,
            std::slice::from_ref(record),
            *max_records,
            *max_bytes,
            stream,
        ),
        ShardDsCommand::AppendBatch {
            records,
            max_records,
            max_bytes,
            ..
        } => apply_records(parts, id, records, *max_records, *max_bytes, stream),
        ShardDsCommand::PruneBefore { cutoff_ms, .. } => {
            apply_prune_time(parts, id, *cutoff_ms, false, stream)
                .map(|removed| ShardDsOutcome::Pruned { removed })
        }
        ShardDsCommand::AckCursor {
            consumer_id,
            ack_seq,
            prune_acked,
            ..
        } => apply_ack_cursor(parts, id, consumer_id, *ack_seq, *prune_acked, stream),
        ShardDsCommand::PruneRetention {
            cutoff_ms,
            max_records,
            max_bytes,
            ..
        } => apply_prune_retention(parts, id, *cutoff_ms, *max_records, *max_bytes, stream),
        ShardDsCommand::DeleteStream { .. } => apply_delete_stream(parts, id, stream),
    }
}

fn apply_records(
    parts: &ShardLsmPartitions,
    stream_id: &str,
    records: &[DsInputRecord],
    max_records: Option<usize>,
    max_bytes: Option<usize>,
    stream: &mut StagedStream,
) -> Result<ShardDsOutcome, BoxStorageError> {
    if records.is_empty() {
        return Ok(ShardDsOutcome::NoOp);
    }
    stream.ensure_counts(parts, stream_id)?;
    let mut next_seq = match stream.next_seq {
        Some(v) => v,
        None if stream.deleted_stream => 1,
        None => read_u64_be(&parts.stream_meta, &encode_seq_key(stream_id))
            .map_err(read_error)?
            .unwrap_or(1),
    };
    let first_offset = next_seq;
    for input in records {
        let offset = next_seq;
        next_seq = next_seq
            .checked_add(1)
            .filter(|_| offset != 0)
            .ok_or_else(|| sm_io_err(ErrorVerb::Write, "invalid or exhausted stream sequence"))?;
        let bytes = record_byte_size(input.topic.len(), input.payload.len());
        let rec = DsRecord {
            seq: offset,
            topic: input.topic.clone(),
            payload: input.payload.clone(),
            qos: input.qos,
            retain: input.retain,
            timestamp_ms: input.timestamp_ms,
            expiry_interval_secs: input.expiry_interval_secs,
        };
        let encoded = bincode::serialize(&rec).map_err(|e| sm_io_err(ErrorVerb::Write, e))?;
        stream.appended.insert(
            offset,
            StagedRec {
                ts: input.timestamp_ms,
                bytes,
                encoded,
            },
        );
        stream.add_live(1, bytes);
    }
    stream.next_seq = Some(next_seq);
    if max_records.is_some() || max_bytes.is_some() {
        let clamped_records = max_records.map(|v| v.max(1));
        let _ = apply_prune_limits(parts, stream_id, clamped_records, max_bytes, stream)?;
    }
    Ok(ShardDsOutcome::Appended {
        first_offset,
        last_offset: next_seq - 1,
    })
}

fn read_disk_record_bytes(
    parts: &ShardLsmPartitions,
    stream_id: &str,
    seq: u64,
) -> Result<u64, BoxStorageError> {
    let Some(raw) = parts
        .records
        .get(encode_record_key(stream_id, seq))
        .map_err(|e| sm_io_err(ErrorVerb::Read, e))?
    else {
        return Ok(0);
    };
    let rec: DsRecord = bincode::deserialize(&raw).map_err(|e| sm_io_err(ErrorVerb::Read, e))?;
    Ok(record_byte_size(rec.topic.len(), rec.payload.len()))
}

fn apply_prune_time(
    parts: &ShardLsmPartitions,
    stream_id: &str,
    cutoff_ms: u64,
    inclusive: bool,
    stream: &mut StagedStream,
) -> Result<usize, BoxStorageError> {
    stream.ensure_counts(parts, stream_id)?;
    let mut removed = stream.prune_staged_by_time(cutoff_ms, inclusive);
    if stream.deleted_stream {
        return Ok(removed);
    }
    let lo = encode_time_index_key(stream_id, 0, 0);
    let hi = if inclusive {
        std::ops::Bound::Included(encode_time_index_key(stream_id, cutoff_ms, u64::MAX))
    } else {
        std::ops::Bound::Excluded(encode_time_index_key(stream_id, cutoff_ms, 0))
    };
    for item in parts.time_index.range((std::ops::Bound::Included(lo), hi)) {
        let (key, _) = item.map_err(|e| sm_io_err(ErrorVerb::Read, e))?;
        if key.len() != stream_id.len() + 17 {
            return Err(sm_io_err(ErrorVerb::Read, "invalid time index key"));
        }
        let ts = decode_trailing_u64(&key[..key.len() - 8]).expect("validated timestamp length");
        let seq = decode_trailing_u64(&key).expect("validated offset length");
        if stream.deleted_disk.contains_key(&seq) {
            continue;
        }
        let bytes = read_disk_record_bytes(parts, stream_id, seq)?;
        stream.deleted_disk.insert(seq, ts);
        stream.sub_live(1, bytes);
        removed += 1;
    }
    Ok(removed)
}

fn apply_prune_limits(
    parts: &ShardLsmPartitions,
    stream_id: &str,
    max_records: Option<usize>,
    max_bytes: Option<usize>,
    stream: &mut StagedStream,
) -> Result<usize, BoxStorageError> {
    let cap_rec = max_records.map(|v| v as u64);
    let cap_bytes = max_bytes.filter(|&v| v > 0).map(|v| v as u64);
    if cap_rec.is_none() && cap_bytes.is_none() {
        return Ok(0);
    }
    stream.ensure_counts(parts, stream_id)?;
    let needs_evict = |s: &StagedStream| {
        let (c, b) = s.live_counts.unwrap_or((0, 0));
        cap_rec.is_some_and(|m| c > m) || cap_bytes.is_some_and(|m| b > m)
    };
    let mut removed = 0usize;
    if !needs_evict(stream) {
        return Ok(0);
    }
    if !stream.deleted_stream {
        let lo = encode_record_key(stream_id, 0);
        let hi = encode_record_key(stream_id, u64::MAX);
        for item in parts.records.range(lo..=hi) {
            if !needs_evict(stream) {
                break;
            }
            let (k, v) = item.map_err(|e| sm_io_err(ErrorVerb::Read, e))?;
            let Some(seq) = decode_trailing_u64(&k) else {
                return Err(sm_io_err(ErrorVerb::Read, "invalid record key"));
            };
            if stream.deleted_disk.contains_key(&seq) {
                continue;
            }
            let rec: DsRecord =
                bincode::deserialize(&v).map_err(|e| sm_io_err(ErrorVerb::Read, e))?;
            let bytes = record_byte_size(rec.topic.len(), rec.payload.len());
            stream.deleted_disk.insert(seq, rec.timestamp_ms);
            stream.sub_live(1, bytes);
            removed += 1;
        }
    }
    while needs_evict(stream) {
        let Some((&seq, _)) = stream.appended.first_key_value() else {
            break;
        };
        if let Some(rec) = stream.appended.remove(&seq) {
            stream.sub_live(1, rec.bytes);
            removed += 1;
        }
    }
    Ok(removed)
}

fn apply_prune_retention(
    parts: &ShardLsmPartitions,
    stream_id: &str,
    cutoff_ms: Option<u64>,
    max_records: Option<usize>,
    max_bytes: Option<usize>,
    stream: &mut StagedStream,
) -> Result<ShardDsOutcome, BoxStorageError> {
    let mut removed = 0usize;
    if let Some(cutoff) = cutoff_ms {
        removed += apply_prune_time(parts, stream_id, cutoff, true, stream)?;
    }
    removed += apply_prune_limits(parts, stream_id, max_records, max_bytes, stream)?;
    Ok(ShardDsOutcome::Pruned { removed })
}

fn apply_ack_cursor(
    parts: &ShardLsmPartitions,
    stream_id: &str,
    consumer_id: &str,
    ack_seq: u64,
    prune_acked: bool,
    stream: &mut StagedStream,
) -> Result<ShardDsOutcome, BoxStorageError> {
    stream.ensure_cursors(parts, stream_id)?;
    if !stream.cursors.contains_key(consumer_id)
        && stream.cursors.len() >= DEFAULT_DS_MAX_CONSUMERS_PER_STREAM
    {
        if let Some(evict_id) = stream
            .cursors
            .iter()
            .min_by_key(|(id, seq)| (**seq, id.as_str()))
            .map(|(id, _)| id.clone())
        {
            stream.cursors.remove(&evict_id);
            stream.evicted_cursors.insert(evict_id);
        }
    }
    let prev = stream.cursors.get(consumer_id).copied().unwrap_or(0);
    let updated = prev.max(ack_seq);
    stream.cursors.insert(consumer_id.to_string(), updated);
    stream.dirty_cursors.insert(consumer_id.to_string());
    stream.evicted_cursors.remove(consumer_id);

    if prune_acked {
        if let Some(&min_cursor) = stream.cursors.values().min() {
            stream.ensure_counts(parts, stream_id)?;
            if !stream.deleted_stream {
                let lo = encode_record_key(stream_id, 0);
                let hi = encode_record_key(stream_id, min_cursor);
                for item in parts.records.range(lo..=hi) {
                    let (k, v) = item.map_err(|e| sm_io_err(ErrorVerb::Read, e))?;
                    let Some(seq) = decode_trailing_u64(&k) else {
                        return Err(sm_io_err(ErrorVerb::Read, "invalid record key"));
                    };
                    if stream.deleted_disk.contains_key(&seq) {
                        continue;
                    }
                    let rec: DsRecord =
                        bincode::deserialize(&v).map_err(|e| sm_io_err(ErrorVerb::Read, e))?;
                    let bytes = record_byte_size(rec.topic.len(), rec.payload.len());
                    stream.deleted_disk.insert(seq, rec.timestamp_ms);
                    stream.sub_live(1, bytes);
                }
            }
            let _ = stream.prune_staged_upto_seq(min_cursor);
        }
    }
    Ok(ShardDsOutcome::CursorAcked { ack_seq: updated })
}

fn apply_delete_stream(
    parts: &ShardLsmPartitions,
    stream_id: &str,
    stream: &mut StagedStream,
) -> Result<ShardDsOutcome, BoxStorageError> {
    let (live_cnt, _) = stream.ensure_counts(parts, stream_id)?;
    let removed = live_cnt as usize;
    if !stream.deleted_stream {
        let staged_len = stream.appended.len() as u64;
        let deleted_len = stream.deleted_disk.len() as u64;
        stream.disk_cleared_count = live_cnt
            .saturating_sub(staged_len)
            .saturating_add(deleted_len);
        stream.deleted_stream = true;
    }
    stream.appended.clear();
    stream.deleted_disk.clear();
    stream.cursors.clear();
    stream.dirty_cursors.clear();
    stream.evicted_cursors.clear();
    stream.cursors_loaded = true;
    stream.next_seq = None;
    stream.live_counts = Some((0, 0));
    Ok(ShardDsOutcome::StreamDeleted { removed })
}

fn apply_entries_sync(
    parts: &ShardLsmPartitions,
    entries: Vec<Entry<ShardRaftTypeConfig>>,
) -> Result<Vec<ShardDsOutcome>, BoxStorageError> {
    let mut batch = parts.keyspace.batch();
    let mut outcomes = Vec::with_capacity(entries.len());
    let mut last_applied: Option<LogId<u64>> = None;
    let mut last_membership: Option<StoredMembership<u64, EmqxRaftNode>> = None;
    let mut streams = BTreeMap::new();

    for entry in entries {
        last_applied = Some(entry.log_id);
        let outcome = match entry.payload {
            EntryPayload::Blank => ShardDsOutcome::NoOp,
            EntryPayload::Normal(ref cmd) => apply_normal_command(parts, cmd, &mut streams)?,
            EntryPayload::Membership(mem) => {
                last_membership = Some(StoredMembership::new(Some(entry.log_id), mem));
                ShardDsOutcome::NoOp
            }
        };
        outcomes.push(outcome);
    }

    if let Some(la) = last_applied {
        let bytes = bincode::serialize(&la).map_err(|e| sm_io_err(ErrorVerb::Write, e))?;
        batch.insert(&parts.raft_meta, META_KEY_LAST_APPLIED, bytes);
    }
    if let Some(lm) = last_membership {
        let bytes = bincode::serialize(&lm).map_err(|e| sm_io_err(ErrorVerb::Write, e))?;
        batch.insert(&parts.raft_meta, META_KEY_LAST_MEMBERSHIP, bytes);
    }

    let mut record_delta: i64 = 0;
    for (id, stream) in streams {
        record_delta += stream.write(&id, parts, &mut batch)?;
    }
    let new_count = parts
        .record_count()
        .checked_add_signed(record_delta)
        .ok_or_else(|| sm_io_err(ErrorVerb::Write, "inconsistent shard record count"))?;
    batch.insert(
        &parts.raft_meta,
        META_KEY_RECORD_COUNT,
        new_count.to_be_bytes(),
    );
    // Data and last_applied commit atomically. Startup replays any missing
    // suffix from the already synced Raft log and committed watermark.
    batch.commit().map_err(|e| sm_io_err(ErrorVerb::Write, e))?;
    parts.record_count.store(new_count, Ordering::Release);
    Ok(outcomes)
}

fn push_kv_entry(buf: &mut Vec<u8>, tag: u8, k: &[u8], v: &[u8]) -> Result<(), BoxStorageError> {
    let klen = u32::try_from(k.len())
        .map_err(|_| snap_io_err(ErrorVerb::Write, "snapshot key exceeds u32"))?;
    let vlen = u32::try_from(v.len())
        .map_err(|_| snap_io_err(ErrorVerb::Write, "snapshot value exceeds u32"))?;
    let needed = 1usize
        .saturating_add(4)
        .saturating_add(k.len())
        .saturating_add(4)
        .saturating_add(v.len());
    if buf.len().saturating_add(needed).saturating_add(1) > MAX_SNAPSHOT_BYTES {
        return Err(snap_io_err(
            ErrorVerb::Write,
            "shard snapshot exceeds MAX_SNAPSHOT_BYTES",
        ));
    }
    buf.push(tag);
    buf.extend_from_slice(&klen.to_le_bytes());
    buf.extend_from_slice(k);
    buf.extend_from_slice(&vlen.to_le_bytes());
    buf.extend_from_slice(v);
    Ok(())
}

fn build_snapshot_sync(
    parts: &ShardLsmPartitions,
) -> Result<Snapshot<ShardRaftTypeConfig>, BoxStorageError> {
    // Capture a single MVCC instant so last_applied, record_count, records, and
    // stream_meta reflect the exact same atomic apply batch.
    let instant = parts.keyspace.instant();
    let meta_snap = parts.raft_meta.snapshot_at(instant);
    let records_snap = parts.records.snapshot_at(instant);
    let stream_meta_snap = parts.stream_meta.snapshot_at(instant);

    let last_applied = read_snapshot_bincode::<LogId<u64>>(&meta_snap, META_KEY_LAST_APPLIED)
        .map_err(|e| snap_io_err(ErrorVerb::Read, e))?;
    let last_membership = read_snapshot_bincode::<StoredMembership<u64, EmqxRaftNode>>(
        &meta_snap,
        META_KEY_LAST_MEMBERSHIP,
    )
    .map_err(|e| snap_io_err(ErrorVerb::Read, e))?
    .unwrap_or_default();
    let record_count = read_snapshot_u64_be(&meta_snap, META_KEY_RECORD_COUNT)
        .map_err(|e| snap_io_err(ErrorVerb::Read, e))?
        .unwrap_or(0);

    let mut buf = Vec::with_capacity(4096);
    buf.extend_from_slice(SNAP_MAGIC);
    buf.extend_from_slice(&record_count.to_le_bytes());

    for item in records_snap.iter() {
        let (k, v) = item.map_err(|e| snap_io_err(ErrorVerb::Read, e))?;
        push_kv_entry(&mut buf, TAG_RECORD, &k, &v)?;
    }
    for item in stream_meta_snap.iter() {
        let (k, v) = item.map_err(|e| snap_io_err(ErrorVerb::Read, e))?;
        push_kv_entry(&mut buf, TAG_STREAM_META, &k, &v)?;
    }
    buf.push(TAG_EOF);

    let seq = parts
        .snapshot_counter
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    let idx = last_applied.map(|id| id.index).unwrap_or(0);
    let meta = SnapshotMeta {
        last_log_id: last_applied,
        last_membership,
        snapshot_id: format!("shard-{}-{idx}-{seq}", parts.shard_id),
    };
    let meta_bytes = bincode::serialize(&meta).map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
    let data = Arc::new(buf);

    let mut batch = parts.keyspace.batch();
    batch.insert(&parts.raft_meta, META_KEY_SNAPSHOT_META, meta_bytes);
    batch.insert(&parts.raft_meta, META_KEY_SNAPSHOT_DATA, data.as_slice());
    batch.remove(&parts.raft_meta, META_KEY_SNAPSHOT);
    batch
        .commit()
        .map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
    parts.persist_if_enabled().map_err(|e| {
        Box::new(StorageError::from_io_error(
            ErrorSubject::Snapshot(None),
            ErrorVerb::Write,
            e,
        ))
    })?;

    Ok(Snapshot {
        meta,
        snapshot: Box::new(SnapshotCursor::shared(data)),
    })
}

fn clear_data_partitions(
    parts: &ShardLsmPartitions,
    batch: &mut fjall::Batch,
) -> Result<(), BoxStorageError> {
    for item in parts.records.keys() {
        let k = item.map_err(|e| snap_io_err(ErrorVerb::Delete, e))?;
        batch.remove(&parts.records, k);
    }
    for item in parts.time_index.keys() {
        let k = item.map_err(|e| snap_io_err(ErrorVerb::Delete, e))?;
        batch.remove(&parts.time_index, k);
    }
    for item in parts.stream_meta.keys() {
        let k = item.map_err(|e| snap_io_err(ErrorVerb::Delete, e))?;
        batch.remove(&parts.stream_meta, k);
    }
    Ok(())
}

fn insert_snapshot_record(
    parts: &ShardLsmPartitions,
    batch: &mut fjall::Batch,
    stream_counts: &mut BTreeMap<String, (u64, u64)>,
    k: &[u8],
    v: &[u8],
) -> Result<(), BoxStorageError> {
    let stream_id = decode_stream_prefix(k)
        .ok_or_else(|| snap_io_err(ErrorVerb::Read, "invalid snapshot record key"))?;
    let rec: DsRecord = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_SNAPSHOT_BYTES as u64)
        .deserialize(v)
        .map_err(|e| snap_io_err(ErrorVerb::Read, e))?;
    let entry = stream_counts.entry(stream_id.to_string()).or_insert((0, 0));
    entry.0 = entry.0.saturating_add(1);
    entry.1 = entry
        .1
        .saturating_add(record_byte_size(rec.topic.len(), rec.payload.len()));
    batch.insert(&parts.records, k, v);
    batch.insert(
        &parts.time_index,
        encode_time_index_key(stream_id, rec.timestamp_ms, rec.seq),
        [],
    );
    Ok(())
}

fn read_u32_le(data: &[u8], pos: &mut usize) -> Result<usize, BoxStorageError> {
    let end = pos
        .checked_add(4)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| snap_io_err(ErrorVerb::Read, "truncated snapshot length"))?;
    let val = u32::from_le_bytes(data[*pos..end].try_into().expect("4 bytes"));
    *pos = end;
    Ok(val as usize)
}

fn read_slice<'a>(
    data: &'a [u8],
    pos: &mut usize,
    len: usize,
) -> Result<&'a [u8], BoxStorageError> {
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| snap_io_err(ErrorVerb::Read, "truncated snapshot slice"))?;
    let slice = &data[*pos..end];
    *pos = end;
    Ok(slice)
}

fn decode_streaming_snapshot(
    parts: &ShardLsmPartitions,
    batch: &mut fjall::Batch,
    stream_counts: &mut BTreeMap<String, (u64, u64)>,
    data: &[u8],
) -> Result<u64, BoxStorageError> {
    if data.len() < SNAP_MAGIC.len() + 8 + 1 {
        return Err(snap_io_err(ErrorVerb::Read, "truncated snapshot header"));
    }
    let record_count = u64::from_le_bytes(
        data[SNAP_MAGIC.len()..SNAP_MAGIC.len() + 8]
            .try_into()
            .expect("8 bytes"),
    );
    let mut pos = SNAP_MAGIC.len() + 8;
    let mut actual_records = 0u64;
    let mut saw_eof = false;
    while pos < data.len() {
        let tag = data[pos];
        pos += 1;
        match tag {
            TAG_EOF => {
                saw_eof = true;
                break;
            }
            TAG_RECORD | TAG_STREAM_META => {
                let klen = read_u32_le(data, &mut pos)?;
                let k = read_slice(data, &mut pos, klen)?;
                let vlen = read_u32_le(data, &mut pos)?;
                let v = read_slice(data, &mut pos, vlen)?;
                if tag == TAG_RECORD {
                    insert_snapshot_record(parts, batch, stream_counts, k, v)?;
                    actual_records = actual_records.saturating_add(1);
                } else if !k.starts_with(b"cnt\0") && !k.starts_with(b"bytes\0") {
                    batch.insert(&parts.stream_meta, k, v);
                }
            }
            other => {
                return Err(snap_io_err(
                    ErrorVerb::Read,
                    format!("unknown snapshot entry tag {other}"),
                ));
            }
        }
    }
    if !saw_eof || pos != data.len() {
        return Err(snap_io_err(
            ErrorVerb::Read,
            "snapshot missing EOF marker or has trailing bytes",
        ));
    }
    if actual_records != record_count {
        return Err(snap_io_err(
            ErrorVerb::Read,
            format!(
                "snapshot record_count mismatch: header={record_count} actual={actual_records}"
            ),
        ));
    }
    Ok(actual_records)
}

fn install_snapshot_sync(
    parts: &ShardLsmPartitions,
    meta: SnapshotMeta<u64, EmqxRaftNode>,
    data: Arc<Vec<u8>>,
) -> Result<(), BoxStorageError> {
    if data.len() > MAX_SNAPSHOT_BYTES {
        return Err(snap_io_err(
            ErrorVerb::Read,
            "incoming shard snapshot exceeds MAX_SNAPSHOT_BYTES",
        ));
    }
    let mut batch = parts.keyspace.batch();
    clear_data_partitions(parts, &mut batch)?;
    let mut stream_counts = BTreeMap::new();

    let record_count = if data.starts_with(SNAP_MAGIC) {
        decode_streaming_snapshot(parts, &mut batch, &mut stream_counts, &data)?
    } else {
        let decoded: LegacyShardSnapshotPayload = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(MAX_SNAPSHOT_BYTES as u64)
            .deserialize(&data)
            .map_err(|e| snap_io_err(ErrorVerb::Read, e))?;
        if decoded.records.len() as u64 != decoded.record_count {
            return Err(snap_io_err(
                ErrorVerb::Read,
                format!(
                    "legacy snapshot record_count mismatch: header={} actual={}",
                    decoded.record_count,
                    decoded.records.len()
                ),
            ));
        }
        for (k, v) in &decoded.records {
            insert_snapshot_record(parts, &mut batch, &mut stream_counts, k, v)?;
        }
        for (k, v) in &decoded.stream_meta {
            if !k.starts_with(b"cnt\0") && !k.starts_with(b"bytes\0") {
                batch.insert(&parts.stream_meta, k.as_slice(), v.as_slice());
            }
        }
        decoded.record_count
    };
    for (stream_id, (cnt, bytes)) in stream_counts {
        batch.insert(
            &parts.stream_meta,
            encode_count_key(&stream_id),
            cnt.to_be_bytes(),
        );
        batch.insert(
            &parts.stream_meta,
            encode_bytes_key(&stream_id),
            bytes.to_be_bytes(),
        );
    }

    if let Some(la) = meta.last_log_id {
        let bytes = bincode::serialize(&la).map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
        batch.insert(&parts.raft_meta, META_KEY_LAST_APPLIED, bytes);
    } else {
        batch.remove(&parts.raft_meta, META_KEY_LAST_APPLIED);
    }
    let mem_bytes =
        bincode::serialize(&meta.last_membership).map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
    batch.insert(&parts.raft_meta, META_KEY_LAST_MEMBERSHIP, mem_bytes);
    batch.insert(
        &parts.raft_meta,
        META_KEY_RECORD_COUNT,
        record_count.to_be_bytes(),
    );
    let meta_bytes = bincode::serialize(&meta).map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
    batch.insert(&parts.raft_meta, META_KEY_SNAPSHOT_META, meta_bytes);
    batch.insert(&parts.raft_meta, META_KEY_SNAPSHOT_DATA, data.as_slice());
    batch.remove(&parts.raft_meta, META_KEY_SNAPSHOT);

    batch
        .commit()
        .map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
    parts.persist_if_enabled().map_err(|e| {
        Box::new(StorageError::from_io_error(
            ErrorSubject::Snapshot(None),
            ErrorVerb::Write,
            e,
        ))
    })?;
    parts.record_count.store(record_count, Ordering::Release);
    Ok(())
}

fn current_snapshot_sync(
    parts: &ShardLsmPartitions,
) -> Result<Option<Snapshot<ShardRaftTypeConfig>>, BoxStorageError> {
    // Capture a single MVCC snapshot so SNAPSHOT_META and SNAPSHOT_DATA never tear across builds.
    let meta_snap = parts.raft_meta.snapshot();
    if let Some(meta) =
        read_snapshot_bincode::<SnapshotMeta<u64, EmqxRaftNode>>(&meta_snap, META_KEY_SNAPSHOT_META)
            .map_err(|e| snap_io_err(ErrorVerb::Read, e))?
    {
        let raw = meta_snap
            .get(META_KEY_SNAPSHOT_DATA)
            .map_err(|e| snap_io_err(ErrorVerb::Read, e))?
            .ok_or_else(|| snap_io_err(ErrorVerb::Read, "snapshot metadata missing payload"))?;
        return Ok(Some(Snapshot {
            meta,
            snapshot: Box::new(SnapshotCursor::shared(Arc::new(raw.to_vec()))),
        }));
    }
    let Some(legacy) =
        read_snapshot_bincode::<LegacyStoredShardSnapshot>(&meta_snap, META_KEY_SNAPSHOT)
            .map_err(|e| snap_io_err(ErrorVerb::Read, e))?
    else {
        return Ok(None);
    };
    Ok(Some(Snapshot {
        meta: legacy.meta,
        snapshot: Box::new(SnapshotCursor::shared(Arc::new(legacy.data))),
    }))
}

impl RaftSnapshotBuilder<ShardRaftTypeConfig> for ShardLsmStateMachine {
    async fn build_snapshot(&mut self) -> Result<Snapshot<ShardRaftTypeConfig>, StorageError<u64>> {
        let parts = self.parts.clone();
        run_blocking(ErrorSubject::Snapshot(None), ErrorVerb::Write, move || {
            build_snapshot_sync(&parts)
        })
        .await
        .map_err(|e| *e)
    }
}

impl RaftStateMachine<ShardRaftTypeConfig> for ShardLsmStateMachine {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, EmqxRaftNode>), StorageError<u64>> {
        let parts = self.parts.clone();
        run_blocking(ErrorSubject::StateMachine, ErrorVerb::Read, move || {
            let last_applied = read_bincode::<LogId<u64>>(&parts.raft_meta, META_KEY_LAST_APPLIED)
                .map_err(|e| sm_io_err(ErrorVerb::Read, e))?;
            let last_membership = read_bincode::<StoredMembership<u64, EmqxRaftNode>>(
                &parts.raft_meta,
                META_KEY_LAST_MEMBERSHIP,
            )
            .map_err(|e| sm_io_err(ErrorVerb::Read, e))?
            .unwrap_or_default();
            Ok((last_applied, last_membership))
        })
        .await
        .map_err(|e| *e)
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<ShardDsOutcome>, StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<ShardRaftTypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let collected: Vec<Entry<ShardRaftTypeConfig>> = entries.into_iter().collect();
        let parts = self.parts.clone();
        run_blocking(ErrorSubject::StateMachine, ErrorVerb::Write, move || {
            apply_entries_sync(&parts, collected)
        })
        .await
        .map_err(|e| *e)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(&mut self) -> Result<Box<SnapshotCursor>, StorageError<u64>> {
        Ok(Box::new(SnapshotCursor::receive()))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, EmqxRaftNode>,
        snapshot: Box<SnapshotCursor>,
    ) -> Result<(), StorageError<u64>> {
        let parts = self.parts.clone();
        let meta = meta.clone();
        let data = snapshot.into_inner();
        run_blocking(ErrorSubject::Snapshot(None), ErrorVerb::Write, move || {
            install_snapshot_sync(&parts, meta, data)
        })
        .await
        .map_err(|e| *e)
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<ShardRaftTypeConfig>>, StorageError<u64>> {
        let parts = self.parts.clone();
        run_blocking(ErrorSubject::Snapshot(None), ErrorVerb::Read, move || {
            current_snapshot_sync(&parts)
        })
        .await
        .map_err(|e| *e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openraft::Membership;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use tokio::io::AsyncWriteExt;

    fn fresh_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("relayx-lsm-sm-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[tokio::test]
    async fn snapshot_cursor_rejects_oversized_incoming_snapshot() {
        let dir = fresh_dir("oversized");
        let parts = ShardLsmPartitions::open(0, &dir, false).unwrap();
        let mut sm = ShardLsmStateMachine::new(parts);
        let mut cursor = sm.begin_receiving_snapshot().await.unwrap();
        let chunk = vec![0xAB; 1024 * 1024];
        for _ in 0..(MAX_SNAPSHOT_BYTES / chunk.len()) {
            cursor.write_all(&chunk).await.unwrap();
        }
        let err = cursor.write_all(&[1]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        drop(sm);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_input(topic: &str, payload: &[u8], ts: u64) -> DsInputRecord {
        DsInputRecord {
            topic: topic.into(),
            payload: payload.to_vec(),
            qos: 1,
            retain: false,
            timestamp_ms: ts,
            expiry_interval_secs: None,
        }
    }

    #[tokio::test]
    async fn streaming_and_legacy_snapshot_round_trip() {
        let dir_src = fresh_dir("snap-src");
        let dir_dst = fresh_dir("snap-dst");
        let src_parts = ShardLsmPartitions::open(0, &dir_src, false).unwrap();
        let mut src_sm = ShardLsmStateMachine::new(src_parts.clone());

        let log_id = LogId::new(openraft::CommittedLeaderId::new(1, 1), 1);
        src_sm
            .apply([Entry {
                log_id,
                payload: EntryPayload::Normal(ShardDsCommand::Append {
                    stream_id: "orders".into(),
                    record: test_input("orders/1", b"hello", 42_000),
                    max_records: None,
                    max_bytes: None,
                }),
            }])
            .await
            .unwrap();
        let snap = src_sm.build_snapshot().await.unwrap();
        let raw_bytes = snap.snapshot.into_inner();
        assert!(raw_bytes.starts_with(SNAP_MAGIC));
        assert!(src_parts
            .raft_meta
            .get(META_KEY_SNAPSHOT)
            .unwrap()
            .is_none());

        // Install streaming RXDSSNP1 snapshot into a fresh shard.
        let dst_parts = ShardLsmPartitions::open(0, &dir_dst, false).unwrap();
        let mut dst_sm = ShardLsmStateMachine::new(dst_parts.clone());
        dst_sm
            .install_snapshot(&snap.meta, Box::new(SnapshotCursor::shared(raw_bytes)))
            .await
            .unwrap();
        assert_eq!(dst_parts.record_count(), 1);
        assert_eq!(
            dst_parts
                .query_time_range("orders", 42_000, 42_000, 10)
                .unwrap()
                .len(),
            1
        );

        // Verify legacy META_KEY_SNAPSHOT + bincode payload fallback still works.
        let legacy_payload = LegacyShardSnapshotPayload {
            records: src_parts
                .records
                .iter()
                .map(|r| {
                    let (k, v) = r.unwrap();
                    (k.to_vec(), v.to_vec())
                })
                .collect(),
            stream_meta: src_parts
                .stream_meta
                .iter()
                .map(|r| {
                    let (k, v) = r.unwrap();
                    (k.to_vec(), v.to_vec())
                })
                .collect(),
            record_count: 1,
        };
        let legacy_data = bincode::serialize(&legacy_payload).unwrap();
        let legacy_meta = SnapshotMeta {
            last_log_id: Some(log_id),
            last_membership: StoredMembership::new(
                Some(log_id),
                Membership::new(vec![BTreeSet::from([1])], ()),
            ),
            snapshot_id: "legacy-1".into(),
        };
        let legacy_stored = LegacyStoredShardSnapshot {
            meta: legacy_meta.clone(),
            data: legacy_data.clone(),
        };
        dst_parts.raft_meta.remove(META_KEY_SNAPSHOT_META).unwrap();
        dst_parts.raft_meta.remove(META_KEY_SNAPSHOT_DATA).unwrap();
        dst_parts
            .raft_meta
            .insert(
                META_KEY_SNAPSHOT,
                bincode::serialize(&legacy_stored).unwrap(),
            )
            .unwrap();
        let current = dst_sm.get_current_snapshot().await.unwrap().unwrap();
        assert_eq!(current.meta.snapshot_id, "legacy-1");
        dst_sm
            .install_snapshot(&legacy_meta, current.snapshot)
            .await
            .unwrap();
        assert_eq!(dst_parts.record_count(), 1);
        assert_eq!(
            dst_parts.query_offset_range("orders", 1, 10).unwrap().len(),
            1
        );
        drop((src_sm, src_parts, dst_sm, dst_parts));
        let _ = std::fs::remove_dir_all(&dir_src);
        let _ = std::fs::remove_dir_all(&dir_dst);
    }

    #[tokio::test]
    async fn concurrent_apply_and_build_snapshot_mvcc_cut_is_consistent() {
        let dir = fresh_dir("mvcc-cut");
        let parts = ShardLsmPartitions::open(0, &dir, false).unwrap();
        let mut writer = ShardLsmStateMachine::new(parts.clone());
        let mut builder = ShardLsmStateMachine::new(parts.clone());

        let write_task = tokio::spawn(async move {
            for idx in 1..=60u64 {
                let log_id = LogId::new(openraft::CommittedLeaderId::new(1, 1), idx);
                writer
                    .apply([Entry {
                        log_id,
                        payload: EntryPayload::Normal(ShardDsCommand::Append {
                            stream_id: "mvcc".into(),
                            record: DsInputRecord {
                                topic: "mvcc/t".into(),
                                payload: vec![idx as u8; 32],
                                qos: 1,
                                retain: false,
                                timestamp_ms: 1_000 + idx,
                                expiry_interval_secs: None,
                            },
                            max_records: None,
                            max_bytes: None,
                        }),
                    }])
                    .await
                    .unwrap();
            }
        });

        let mut snapshots = Vec::new();
        for _ in 0..15 {
            snapshots.push(builder.build_snapshot().await.unwrap());
            tokio::task::yield_now().await;
        }
        write_task.await.unwrap();

        // Every captured MVCC snapshot MUST have exact equality between
        // last_log_id.index, header record_count, and actual restored record count!
        for (i, snap) in snapshots.into_iter().enumerate() {
            let expected = snap.meta.last_log_id.map_or(0, |id| id.index);
            let check_dir = fresh_dir(&format!("mvcc-check-{i}"));
            let check_parts = ShardLsmPartitions::open(0, &check_dir, false).unwrap();
            let mut check_sm = ShardLsmStateMachine::new(check_parts.clone());
            check_sm
                .install_snapshot(&snap.meta, snap.snapshot)
                .await
                .unwrap();
            assert_eq!(check_parts.record_count(), expected);
            let recs = check_parts.query_offset_range("mvcc", 1, 100).unwrap();
            assert_eq!(recs.len() as u64, expected);
            drop((check_sm, check_parts));
            let _ = std::fs::remove_dir_all(&check_dir);
        }
        drop((builder, parts));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn corrupt_or_mismatched_snapshot_is_rejected() {
        let dir = fresh_dir("corrupt-snap");
        let parts = ShardLsmPartitions::open(0, &dir, false).unwrap();
        let mut sm = ShardLsmStateMachine::new(parts.clone());
        let log_id = LogId::new(openraft::CommittedLeaderId::new(1, 1), 1);
        let meta = SnapshotMeta {
            last_log_id: Some(log_id),
            last_membership: StoredMembership::default(),
            snapshot_id: "bad-1".into(),
        };

        // 1. Streaming snapshot declaring record_count=1 with 0 actual TAG_RECORD entries.
        let mut bad_count = Vec::new();
        bad_count.extend_from_slice(SNAP_MAGIC);
        bad_count.extend_from_slice(&1u64.to_le_bytes());
        bad_count.push(TAG_EOF);
        assert!(sm
            .install_snapshot(&meta, Box::new(SnapshotCursor::shared(Arc::new(bad_count))))
            .await
            .is_err());

        // 2. Streaming snapshot containing corrupt DsRecord bytes must fail instead of skipping index.
        let mut bad_rec = Vec::new();
        bad_rec.extend_from_slice(SNAP_MAGIC);
        bad_rec.extend_from_slice(&1u64.to_le_bytes());
        push_kv_entry(
            &mut bad_rec,
            TAG_RECORD,
            &encode_record_key("s", 1),
            &[0xFF],
        )
        .unwrap();
        bad_rec.push(TAG_EOF);
        assert!(sm
            .install_snapshot(&meta, Box::new(SnapshotCursor::shared(Arc::new(bad_rec))))
            .await
            .is_err());

        // 3. Metadata present without snapshot payload must return an error rather than None.
        parts
            .raft_meta
            .insert(META_KEY_SNAPSHOT_META, bincode::serialize(&meta).unwrap())
            .unwrap();
        assert!(sm.get_current_snapshot().await.is_err());

        drop((sm, parts));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn append_batch_retention_and_ack_prune_acked_work() {
        let dir = fresh_dir("p22-ack-prune");
        let parts = ShardLsmPartitions::open(0, &dir, false).unwrap();
        let mut sm = ShardLsmStateMachine::new(parts.clone());
        let lid = |i| LogId::new(openraft::CommittedLeaderId::new(1, 1), i);

        let out = sm
            .apply([Entry {
                log_id: lid(1),
                payload: EntryPayload::Normal(ShardDsCommand::AppendBatch {
                    stream_id: "s1".into(),
                    records: vec![
                        test_input("t", b"aaaa", 100),
                        test_input("t", b"bbbb", 200),
                        test_input("t", b"cccc", 300),
                        test_input("t", b"dddd", 400),
                    ],
                    max_records: Some(3),
                    max_bytes: None,
                }),
            }])
            .await
            .unwrap();
        assert_eq!(
            out,
            vec![ShardDsOutcome::Appended {
                first_offset: 1,
                last_offset: 4
            }]
        );
        let sum = parts.stream_summary("s1").unwrap();
        assert_eq!(
            (
                sum.record_count,
                sum.retained_bytes,
                sum.first_offset,
                sum.last_offset
            ),
            (3, 15, Some(2), Some(4))
        );

        sm.apply([
            Entry {
                log_id: lid(2),
                payload: EntryPayload::Normal(ShardDsCommand::AckCursor {
                    stream_id: "s1".into(),
                    consumer_id: "c1".into(),
                    ack_seq: 3,
                    prune_acked: true,
                }),
            },
            Entry {
                log_id: lid(3),
                payload: EntryPayload::Normal(ShardDsCommand::AckCursor {
                    stream_id: "s1".into(),
                    consumer_id: "c2".into(),
                    ack_seq: 2,
                    prune_acked: true,
                }),
            },
        ])
        .await
        .unwrap();
        let seqs: Vec<u64> = parts
            .query_offset_range("s1", 1, 10)
            .unwrap()
            .into_iter()
            .map(|r| r.seq)
            .collect();
        assert_eq!(seqs, vec![4]);
        assert_eq!(parts.list_cursors("s1").unwrap().len(), 2);

        drop((sm, parts));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn same_batch_delete_recreate_and_prune_retention_work() {
        let dir = fresh_dir("p22-del-prune");
        let parts = ShardLsmPartitions::open(0, &dir, false).unwrap();
        let mut sm = ShardLsmStateMachine::new(parts.clone());
        let lid = |i| LogId::new(openraft::CommittedLeaderId::new(1, 1), i);

        sm.apply([Entry {
            log_id: lid(1),
            payload: EntryPayload::Normal(ShardDsCommand::Append {
                stream_id: "s1".into(),
                record: test_input("t", b"old", 10),
                max_records: None,
                max_bytes: None,
            }),
        }])
        .await
        .unwrap();

        sm.apply([
            Entry {
                log_id: lid(2),
                payload: EntryPayload::Normal(ShardDsCommand::DeleteStream {
                    stream_id: "s1".into(),
                }),
            },
            Entry {
                log_id: lid(3),
                payload: EntryPayload::Normal(ShardDsCommand::Append {
                    stream_id: "s1".into(),
                    record: test_input("t", b"1234567890", 500),
                    max_records: None,
                    max_bytes: None,
                }),
            },
            Entry {
                log_id: lid(4),
                payload: EntryPayload::Normal(ShardDsCommand::Append {
                    stream_id: "s1".into(),
                    record: test_input("t", b"abcdefghij", 600),
                    max_records: None,
                    max_bytes: Some(12),
                }),
            },
        ])
        .await
        .unwrap();
        let recs = parts.query_offset_range("s1", 1, 10).unwrap();
        assert_eq!(
            (recs.len(), recs[0].seq, recs[0].payload.as_slice()),
            (1, 2, b"abcdefghij".as_slice())
        );
        assert!(parts.list_cursors("s1").unwrap().is_empty());
        assert_eq!(
            (
                parts.record_count(),
                parts.stream_summary("s1").unwrap().retained_bytes
            ),
            (1, 11)
        );

        let pruned = sm
            .apply([Entry {
                log_id: lid(5),
                payload: EntryPayload::Normal(ShardDsCommand::PruneRetention {
                    stream_id: "s1".into(),
                    cutoff_ms: Some(600),
                    max_records: None,
                    max_bytes: None,
                }),
            }])
            .await
            .unwrap();
        assert_eq!(pruned, vec![ShardDsOutcome::Pruned { removed: 1 }]);
        assert_eq!(
            (
                parts.record_count(),
                parts.stream_summary("s1").unwrap().first_offset
            ),
            (0, None)
        );

        drop((sm, parts));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stage3_snapshot_stale_counters_oversize_read_and_paginated_all() {
        let dir1 = fresh_dir("p22-s3-src");
        let dir2 = fresh_dir("p22-s3-dst");
        let parts1 = ShardLsmPartitions::open(0, &dir1, false).unwrap();
        let mut sm1 = ShardLsmStateMachine::new(parts1.clone());
        let lid = |i| LogId::new(openraft::CommittedLeaderId::new(1, 1), i);

        // Inject stale counter keys for an empty stream (B6) + write 1,050 records to another (B1-B).
        parts1
            .stream_meta
            .insert(encode_count_key("ghost"), 99u64.to_be_bytes())
            .unwrap();
        parts1
            .stream_meta
            .insert(encode_bytes_key("ghost"), 9999u64.to_be_bytes())
            .unwrap();
        let batch_recs: Vec<DsInputRecord> = (0..1_050)
            .map(|i| test_input("t", format!("m{i}").as_bytes(), 1_000 + i as u64))
            .collect();
        sm1.apply([Entry {
            log_id: lid(1),
            payload: EntryPayload::Normal(ShardDsCommand::AppendBatch {
                stream_id: "bulk".into(),
                records: batch_recs,
                max_records: None,
                max_bytes: None,
            }),
        }])
        .await
        .unwrap();
        assert_eq!(
            parts1
                .query_offset_range_all("bulk", 1, 5_000)
                .unwrap()
                .len(),
            1_050
        );

        // Snapshot install must ignore stale cnt/bytes keys and rebuild exact counts (B6).
        let snap = sm1
            .get_snapshot_builder()
            .await
            .build_snapshot()
            .await
            .unwrap();
        let parts2 = ShardLsmPartitions::open(0, &dir2, false).unwrap();
        let mut sm2 = ShardLsmStateMachine::new(parts2.clone());
        sm2.install_snapshot(&snap.meta, snap.snapshot)
            .await
            .unwrap();
        let ghost = parts2.stream_summary("ghost").unwrap();
        assert_eq!(
            (ghost.record_count, ghost.retained_bytes, ghost.first_offset),
            (0, 0, None)
        );
        assert_eq!(
            parts2
                .query_offset_range_all("bulk", 1, 5_000)
                .unwrap()
                .len(),
            1_050
        );

        // Single record exceeding max_bytes must return Err instead of unencodable frame (B4).
        sm2.apply([Entry {
            log_id: lid(2),
            payload: EntryPayload::Normal(ShardDsCommand::Append {
                stream_id: "big".into(),
                record: test_input("t", &vec![b'x'; 256], 2_000),
                max_records: None,
                max_bytes: None,
            }),
        }])
        .await
        .unwrap();
        assert!(parts2
            .query_offset_range_bounded("big", 1, 10, 100)
            .is_err());
        assert!(parts2.query_latest_bounded("big", 10, 100).is_err());

        drop((sm1, sm2, parts1, parts2));
        let _ = std::fs::remove_dir_all(&dir1);
        let _ = std::fs::remove_dir_all(&dir2);
    }
}
