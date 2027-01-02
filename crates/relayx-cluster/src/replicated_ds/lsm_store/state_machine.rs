//! OpenRaft v2 [`RaftStateMachine`] & [`RaftSnapshotBuilder`] backed by `fjall` LSM partitions.
//!
//! Hardened for production multi-Core operation:
//! - Every blocking disk read, batch commit, and fsync runs via `tokio::task::spawn_blocking`.
//! - `build_snapshot` captures an atomic MVCC cut (`keyspace.instant()`) so concurrent `apply()`
//!   calls never tear `last_applied` vs partition contents.
//! - Single-buffer streaming snapshot encoding (`RXDSSNP1`) + split `raft_meta` keys + bounded
//!   [`SnapshotCursor`] (`MAX_SNAPSHOT_BYTES = 256 MiB`) eliminate 4x RAM spikes and OOM hazards.

use super::{
    decode_stream_prefix, decode_trailing_u64, encode_cursor_key, encode_record_key,
    encode_seq_key, encode_time_index_key, read_bincode, read_snapshot_bincode,
    read_snapshot_u64_be, read_u64_be, run_blocking, sm_io_err, snap_io_err, BoxStorageError,
    ShardDsCommand, ShardDsOutcome, ShardLsmPartitions, ShardRaftTypeConfig, META_KEY_LAST_APPLIED,
    META_KEY_LAST_MEMBERSHIP, META_KEY_RECORD_COUNT, META_KEY_SNAPSHOT, META_KEY_SNAPSHOT_DATA,
    META_KEY_SNAPSHOT_META,
};
use crate::raft::types::SnapshotCursor;
use crate::raft::EmqxRaftNode;
use crate::raft_storage::MAX_SNAPSHOT_BYTES;
use crate::replicated_ds::types::{DsInputRecord, DsRecord};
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

// fjall reads do not see a pending Batch. Resolve command ordering here,
// then emit each disk key at most once.
#[derive(Default)]
struct StagedStream {
    next_seq: Option<u64>,
    // Sorted by time so the first and last keys are the current timestamp bounds.
    appended: BTreeMap<(u64, u64), Vec<u8>>,
    deleted: BTreeSet<(u64, u64)>,
    cursors: BTreeMap<String, u64>,
}

impl StagedStream {
    fn prune_appends(&mut self, cutoff: u64) -> usize {
        let Some((&(min_ts, _), _)) = self.appended.first_key_value() else {
            return 0;
        };
        if min_ts >= cutoff {
            return 0;
        }
        let before = self.appended.len();
        if self
            .appended
            .last_key_value()
            .is_some_and(|(&(max_ts, _), _)| max_ts < cutoff)
        {
            self.appended.clear();
        } else {
            self.appended = self.appended.split_off(&(cutoff, 0));
        }
        before - self.appended.len()
    }

    fn write(self, id: &str, parts: &ShardLsmPartitions, batch: &mut fjall::Batch) -> i64 {
        let delta = self.appended.len() as i64 - self.deleted.len() as i64;
        for ((ts, seq), value) in self.appended {
            batch.insert(&parts.records, encode_record_key(id, seq), value);
            batch.insert(&parts.time_index, encode_time_index_key(id, ts, seq), []);
        }
        for (ts, seq) in self.deleted {
            batch.remove(&parts.records, encode_record_key(id, seq));
            batch.remove(&parts.time_index, encode_time_index_key(id, ts, seq));
        }
        if let Some(next) = self.next_seq {
            batch.insert(&parts.stream_meta, encode_seq_key(id), next.to_be_bytes());
        }
        for (consumer, ack) in self.cursors {
            batch.insert(
                &parts.stream_meta,
                encode_cursor_key(id, &consumer),
                ack.to_be_bytes(),
            );
        }
        delta
    }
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
    let id = match cmd {
        ShardDsCommand::Append { stream_id, .. }
        | ShardDsCommand::AppendBatch { stream_id, .. }
        | ShardDsCommand::PruneBefore { stream_id, .. }
        | ShardDsCommand::AckCursor { stream_id, .. } => stream_id,
    };
    let stream = streams.entry(id.clone()).or_default();
    match cmd {
        ShardDsCommand::Append { record, .. } => {
            apply_records(parts, id, std::slice::from_ref(record), stream)
        }
        ShardDsCommand::AppendBatch { records, .. } => apply_records(parts, id, records, stream),
        ShardDsCommand::PruneBefore { cutoff_ms, .. } => {
            apply_prune_before(parts, id, *cutoff_ms, stream)
        }
        ShardDsCommand::AckCursor {
            consumer_id,
            ack_seq,
            ..
        } => {
            let prev = match stream.cursors.get(consumer_id) {
                Some(&ack) => ack,
                None => read_u64_be(&parts.stream_meta, &encode_cursor_key(id, consumer_id))
                    .map_err(read_error)?
                    .unwrap_or(0),
            };
            let updated = prev.max(*ack_seq);
            stream.cursors.insert(consumer_id.clone(), updated);
            Ok(ShardDsOutcome::CursorAcked { ack_seq: updated })
        }
    }
}

fn apply_records(
    parts: &ShardLsmPartitions,
    stream_id: &str,
    records: &[DsInputRecord],
    stream: &mut StagedStream,
) -> Result<ShardDsOutcome, BoxStorageError> {
    if records.is_empty() {
        return Ok(ShardDsOutcome::NoOp);
    }
    let mut next_seq = match stream.next_seq {
        Some(v) => v,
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
        let rec = DsRecord {
            seq: offset,
            topic: input.topic.clone(),
            payload: input.payload.clone(),
            qos: input.qos,
            retain: input.retain,
            timestamp_ms: input.timestamp_ms,
            expiry_interval_secs: input.expiry_interval_secs,
        };
        let val = bincode::serialize(&rec).map_err(|e| sm_io_err(ErrorVerb::Write, e))?;
        stream.appended.insert((input.timestamp_ms, offset), val);
    }
    stream.next_seq = Some(next_seq);
    Ok(ShardDsOutcome::Appended {
        first_offset,
        last_offset: next_seq - 1,
    })
}

fn apply_prune_before(
    parts: &ShardLsmPartitions,
    stream_id: &str,
    cutoff_ms: u64,
    stream: &mut StagedStream,
) -> Result<ShardDsOutcome, BoxStorageError> {
    let lo = encode_time_index_key(stream_id, 0, 0);
    let hi = encode_time_index_key(stream_id, cutoff_ms, 0);
    let mut removed = stream.prune_appends(cutoff_ms);
    for item in parts.time_index.range(lo..hi) {
        let (key, _) = item.map_err(|e| sm_io_err(ErrorVerb::Read, e))?;
        if key.len() != stream_id.len() + 17 {
            return Err(sm_io_err(ErrorVerb::Read, "invalid time index key"));
        }
        let ts = decode_trailing_u64(&key[..key.len() - 8]).expect("validated timestamp length");
        let seq = decode_trailing_u64(&key).expect("validated offset length");
        removed += usize::from(stream.deleted.insert((ts, seq)));
    }
    Ok(ShardDsOutcome::Pruned { removed })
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

    let record_delta: i64 = streams
        .into_iter()
        .map(|(id, stream)| stream.write(&id, parts, &mut batch))
        .sum();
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
                    insert_snapshot_record(parts, batch, k, v)?;
                    actual_records = actual_records.saturating_add(1);
                } else {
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

    let record_count = if data.starts_with(SNAP_MAGIC) {
        decode_streaming_snapshot(parts, &mut batch, &data)?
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
            insert_snapshot_record(parts, &mut batch, k, v)?;
        }
        for (k, v) in &decoded.stream_meta {
            batch.insert(&parts.stream_meta, k.as_slice(), v.as_slice());
        }
        decoded.record_count
    };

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
                    record: DsInputRecord {
                        topic: "orders/1".into(),
                        payload: b"hello".to_vec(),
                        qos: 1,
                        retain: false,
                        timestamp_ms: 42_000,
                        expiry_interval_secs: None,
                    },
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
}
