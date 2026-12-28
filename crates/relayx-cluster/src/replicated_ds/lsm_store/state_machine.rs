//! OpenRaft v2 [`RaftStateMachine`] & [`RaftSnapshotBuilder`] backed by `fjall` LSM partitions.

use super::{
    decode_stream_prefix, decode_trailing_u64, encode_cursor_key, encode_record_key,
    encode_seq_key, encode_time_index_key, read_bincode, read_u64_be, sm_io_err, snap_io_err,
    ShardDsCommand, ShardDsOutcome, ShardLsmPartitions, ShardRaftTypeConfig, META_KEY_LAST_APPLIED,
    META_KEY_LAST_MEMBERSHIP, META_KEY_RECORD_COUNT, META_KEY_SNAPSHOT,
};
use crate::raft::EmqxRaftNode;
use crate::replicated_ds::types::{DsInputRecord, DsRecord};
use openraft::storage::RaftStateMachine;
use openraft::{
    Entry, EntryPayload, ErrorSubject, ErrorVerb, LogId, OptionalSend, RaftSnapshotBuilder,
    Snapshot, SnapshotMeta, StorageError, StoredMembership,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::sync::atomic::Ordering;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredShardSnapshot {
    meta: SnapshotMeta<u64, EmqxRaftNode>,
    data: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ShardSnapshotPayload {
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

fn read_error(e: std::io::Error) -> Box<StorageError<u64>> {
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

    fn apply_normal_command(
        &self,
        cmd: &ShardDsCommand,
        streams: &mut BTreeMap<String, StagedStream>,
    ) -> Result<ShardDsOutcome, Box<StorageError<u64>>> {
        let id = match cmd {
            ShardDsCommand::Append { stream_id, .. }
            | ShardDsCommand::AppendBatch { stream_id, .. }
            | ShardDsCommand::PruneBefore { stream_id, .. }
            | ShardDsCommand::AckCursor { stream_id, .. } => stream_id,
        };
        let stream = streams.entry(id.clone()).or_default();
        match cmd {
            ShardDsCommand::Append { record, .. } => {
                self.apply_records(id, std::slice::from_ref(record), stream)
            }
            ShardDsCommand::AppendBatch { records, .. } => self.apply_records(id, records, stream),
            ShardDsCommand::PruneBefore { cutoff_ms, .. } => {
                self.apply_prune_before(id, *cutoff_ms, stream)
            }
            ShardDsCommand::AckCursor {
                consumer_id,
                ack_seq,
                ..
            } => {
                let prev = match stream.cursors.get(consumer_id) {
                    Some(&ack) => ack,
                    None => {
                        read_u64_be(&self.parts.stream_meta, &encode_cursor_key(id, consumer_id))
                            .map_err(read_error)?
                            .unwrap_or(0)
                    }
                };
                let updated = prev.max(*ack_seq);
                stream.cursors.insert(consumer_id.clone(), updated);
                Ok(ShardDsOutcome::CursorAcked { ack_seq: updated })
            }
        }
    }

    fn apply_records(
        &self,
        stream_id: &str,
        records: &[DsInputRecord],
        stream: &mut StagedStream,
    ) -> Result<ShardDsOutcome, Box<StorageError<u64>>> {
        if records.is_empty() {
            return Ok(ShardDsOutcome::NoOp);
        }
        let mut next_seq = match stream.next_seq {
            Some(v) => v,
            None => read_u64_be(&self.parts.stream_meta, &encode_seq_key(stream_id))
                .map_err(read_error)?
                .unwrap_or(1),
        };
        let first_offset = next_seq;
        for input in records {
            let offset = next_seq;
            next_seq = next_seq
                .checked_add(1)
                .filter(|_| offset != 0)
                .ok_or_else(|| {
                    Box::new(sm_io_err(
                        ErrorVerb::Write,
                        "invalid or exhausted stream sequence",
                    ))
                })?;
            let rec = DsRecord {
                seq: offset,
                topic: input.topic.clone(),
                payload: input.payload.clone(),
                qos: input.qos,
                retain: input.retain,
                timestamp_ms: input.timestamp_ms,
                expiry_interval_secs: input.expiry_interval_secs,
            };
            let val =
                bincode::serialize(&rec).map_err(|e| Box::new(sm_io_err(ErrorVerb::Write, e)))?;
            stream.appended.insert((input.timestamp_ms, offset), val);
        }
        stream.next_seq = Some(next_seq);
        Ok(ShardDsOutcome::Appended {
            first_offset,
            last_offset: next_seq - 1,
        })
    }

    fn apply_prune_before(
        &self,
        stream_id: &str,
        cutoff_ms: u64,
        stream: &mut StagedStream,
    ) -> Result<ShardDsOutcome, Box<StorageError<u64>>> {
        let lo = encode_time_index_key(stream_id, 0, 0);
        let hi = encode_time_index_key(stream_id, cutoff_ms, 0);
        let mut removed = stream.prune_appends(cutoff_ms);
        for item in self.parts.time_index.range(lo..hi) {
            let (key, _) = item.map_err(|e| Box::new(sm_io_err(ErrorVerb::Read, e)))?;
            if key.len() != stream_id.len() + 17 {
                return Err(Box::new(sm_io_err(
                    ErrorVerb::Read,
                    "invalid time index key",
                )));
            }
            let ts =
                decode_trailing_u64(&key[..key.len() - 8]).expect("validated timestamp length");
            let seq = decode_trailing_u64(&key).expect("validated offset length");
            removed += usize::from(stream.deleted.insert((ts, seq)));
        }
        Ok(ShardDsOutcome::Pruned { removed })
    }

    fn clear_data_partitions(
        &self,
        batch: &mut fjall::Batch,
    ) -> Result<(), Box<StorageError<u64>>> {
        for item in self.parts.records.iter() {
            let (k, _) = item.map_err(|e| Box::new(snap_io_err(ErrorVerb::Delete, e)))?;
            batch.remove(&self.parts.records, k);
        }
        for item in self.parts.time_index.iter() {
            let (k, _) = item.map_err(|e| Box::new(snap_io_err(ErrorVerb::Delete, e)))?;
            batch.remove(&self.parts.time_index, k);
        }
        for item in self.parts.stream_meta.iter() {
            let (k, _) = item.map_err(|e| Box::new(snap_io_err(ErrorVerb::Delete, e)))?;
            batch.remove(&self.parts.stream_meta, k);
        }
        Ok(())
    }
}

impl RaftSnapshotBuilder<ShardRaftTypeConfig> for ShardLsmStateMachine {
    async fn build_snapshot(&mut self) -> Result<Snapshot<ShardRaftTypeConfig>, StorageError<u64>> {
        let last_applied = read_bincode::<LogId<u64>>(&self.parts.raft_meta, META_KEY_LAST_APPLIED)
            .map_err(|e| snap_io_err(ErrorVerb::Read, e))?;
        let last_membership = read_bincode::<StoredMembership<u64, EmqxRaftNode>>(
            &self.parts.raft_meta,
            META_KEY_LAST_MEMBERSHIP,
        )
        .map_err(|e| snap_io_err(ErrorVerb::Read, e))?
        .unwrap_or_default();

        let mut payload = ShardSnapshotPayload {
            record_count: self.parts.record_count(),
            ..Default::default()
        };
        for item in self.parts.records.iter() {
            let (k, v) = item.map_err(|e| snap_io_err(ErrorVerb::Read, e))?;
            payload.records.push((k.to_vec(), v.to_vec()));
        }
        for item in self.parts.stream_meta.iter() {
            let (k, v) = item.map_err(|e| snap_io_err(ErrorVerb::Read, e))?;
            payload.stream_meta.push((k.to_vec(), v.to_vec()));
        }

        let seq = self
            .parts
            .snapshot_counter
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let idx = last_applied.map(|id| id.index).unwrap_or(0);
        let meta = SnapshotMeta {
            last_log_id: last_applied,
            last_membership,
            snapshot_id: format!("shard-{}-{idx}-{seq}", self.parts.shard_id),
        };
        let data = bincode::serialize(&payload).map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
        let stored = StoredShardSnapshot {
            meta: meta.clone(),
            data: data.clone(),
        };
        let stored_bytes =
            bincode::serialize(&stored).map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
        self.parts
            .raft_meta
            .insert(META_KEY_SNAPSHOT, stored_bytes)
            .map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
        self.parts.persist_if_enabled().map_err(|e| {
            StorageError::from_io_error(ErrorSubject::Snapshot(None), ErrorVerb::Write, e)
        })?;

        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(data)),
        })
    }
}

impl RaftStateMachine<ShardRaftTypeConfig> for ShardLsmStateMachine {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, EmqxRaftNode>), StorageError<u64>> {
        let last_applied = read_bincode::<LogId<u64>>(&self.parts.raft_meta, META_KEY_LAST_APPLIED)
            .map_err(|e| sm_io_err(ErrorVerb::Read, e))?;
        let last_membership = read_bincode::<StoredMembership<u64, EmqxRaftNode>>(
            &self.parts.raft_meta,
            META_KEY_LAST_MEMBERSHIP,
        )
        .map_err(|e| sm_io_err(ErrorVerb::Read, e))?
        .unwrap_or_default();
        Ok((last_applied, last_membership))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<ShardDsOutcome>, StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<ShardRaftTypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut batch = self.parts.keyspace.batch();
        let mut outcomes = Vec::new();
        let mut last_applied: Option<LogId<u64>> = None;
        let mut last_membership: Option<StoredMembership<u64, EmqxRaftNode>> = None;
        let mut streams = BTreeMap::new();

        for entry in entries {
            last_applied = Some(entry.log_id);
            let outcome = match entry.payload {
                EntryPayload::Blank => ShardDsOutcome::NoOp,
                EntryPayload::Normal(ref cmd) => self
                    .apply_normal_command(cmd, &mut streams)
                    .map_err(|e| *e)?,
                EntryPayload::Membership(mem) => {
                    last_membership = Some(StoredMembership::new(Some(entry.log_id), mem));
                    ShardDsOutcome::NoOp
                }
            };
            outcomes.push(outcome);
        }

        if let Some(la) = last_applied {
            let bytes = bincode::serialize(&la).map_err(|e| sm_io_err(ErrorVerb::Write, e))?;
            batch.insert(&self.parts.raft_meta, META_KEY_LAST_APPLIED, bytes);
        }
        if let Some(lm) = last_membership {
            let bytes = bincode::serialize(&lm).map_err(|e| sm_io_err(ErrorVerb::Write, e))?;
            batch.insert(&self.parts.raft_meta, META_KEY_LAST_MEMBERSHIP, bytes);
        }

        let record_delta: i64 = streams
            .into_iter()
            .map(|(id, stream)| stream.write(&id, &self.parts, &mut batch))
            .sum();
        let new_count = self
            .parts
            .record_count()
            .checked_add_signed(record_delta)
            .ok_or_else(|| sm_io_err(ErrorVerb::Write, "inconsistent shard record count"))?;
        batch.insert(
            &self.parts.raft_meta,
            META_KEY_RECORD_COUNT,
            new_count.to_be_bytes(),
        );
        // Data and last_applied commit atomically. Startup replays any missing
        // suffix from the already synced Raft log and committed watermark.
        batch.commit().map_err(|e| sm_io_err(ErrorVerb::Write, e))?;
        self.parts.record_count.store(new_count, Ordering::Release);
        Ok(outcomes)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<u64>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, EmqxRaftNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<u64>> {
        let data = snapshot.into_inner();
        let decoded: ShardSnapshotPayload =
            bincode::deserialize(&data).map_err(|e| snap_io_err(ErrorVerb::Read, e))?;
        let mut batch = self.parts.keyspace.batch();
        self.clear_data_partitions(&mut batch).map_err(|e| *e)?;
        for (k, v) in &decoded.records {
            batch.insert(&self.parts.records, k.as_slice(), v.as_slice());
            if let (Some(stream_id), Ok(rec)) =
                (decode_stream_prefix(k), bincode::deserialize::<DsRecord>(v))
            {
                batch.insert(
                    &self.parts.time_index,
                    encode_time_index_key(stream_id, rec.timestamp_ms, rec.seq),
                    [],
                );
            }
        }
        for (k, v) in &decoded.stream_meta {
            batch.insert(&self.parts.stream_meta, k.as_slice(), v.as_slice());
        }
        if let Some(la) = meta.last_log_id {
            let bytes = bincode::serialize(&la).map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
            batch.insert(&self.parts.raft_meta, META_KEY_LAST_APPLIED, bytes);
        } else {
            batch.remove(&self.parts.raft_meta, META_KEY_LAST_APPLIED);
        }
        let mem_bytes = bincode::serialize(&meta.last_membership)
            .map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
        batch.insert(&self.parts.raft_meta, META_KEY_LAST_MEMBERSHIP, mem_bytes);
        batch.insert(
            &self.parts.raft_meta,
            META_KEY_RECORD_COUNT,
            decoded.record_count.to_be_bytes(),
        );
        let stored = StoredShardSnapshot {
            meta: meta.clone(),
            data,
        };
        let stored_bytes =
            bincode::serialize(&stored).map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
        batch.insert(&self.parts.raft_meta, META_KEY_SNAPSHOT, stored_bytes);
        batch
            .commit()
            .map_err(|e| snap_io_err(ErrorVerb::Write, e))?;
        self.parts.persist_if_enabled().map_err(|e| {
            StorageError::from_io_error(ErrorSubject::Snapshot(None), ErrorVerb::Write, e)
        })?;
        self.parts
            .record_count
            .store(decoded.record_count, Ordering::Release);
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<ShardRaftTypeConfig>>, StorageError<u64>> {
        let Some(stored) =
            read_bincode::<StoredShardSnapshot>(&self.parts.raft_meta, META_KEY_SNAPSHOT)
                .map_err(|e| snap_io_err(ErrorVerb::Read, e))?
        else {
            return Ok(None);
        };
        Ok(Some(Snapshot {
            meta: stored.meta,
            snapshot: Box::new(Cursor::new(stored.data)),
        }))
    }
}
