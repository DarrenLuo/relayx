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
use std::collections::BTreeMap;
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
        batch: &mut fjall::Batch,
        next_seqs: &mut BTreeMap<String, u64>,
        record_delta: &mut i64,
    ) -> Result<ShardDsOutcome, Box<StorageError<u64>>> {
        match cmd {
            ShardDsCommand::Append { stream_id, record } => self.apply_records(
                stream_id,
                std::slice::from_ref(record),
                batch,
                next_seqs,
                record_delta,
            ),
            ShardDsCommand::AppendBatch { stream_id, records } => {
                self.apply_records(stream_id, records, batch, next_seqs, record_delta)
            }
            ShardDsCommand::PruneBefore {
                stream_id,
                cutoff_ms,
            } => self.apply_prune_before(stream_id, *cutoff_ms, batch, record_delta),
            ShardDsCommand::AckCursor {
                stream_id,
                consumer_id,
                ack_seq,
            } => {
                let key = encode_cursor_key(stream_id, consumer_id);
                let prev = read_u64_be(&self.parts.stream_meta, &key).unwrap_or(0);
                let updated = prev.max(*ack_seq);
                batch.insert(&self.parts.stream_meta, key, updated.to_be_bytes());
                Ok(ShardDsOutcome::CursorAcked { ack_seq: updated })
            }
        }
    }

    fn apply_records(
        &self,
        stream_id: &str,
        records: &[DsInputRecord],
        batch: &mut fjall::Batch,
        next_seqs: &mut BTreeMap<String, u64>,
        record_delta: &mut i64,
    ) -> Result<ShardDsOutcome, Box<StorageError<u64>>> {
        if records.is_empty() {
            return Ok(ShardDsOutcome::NoOp);
        }
        let seq_key = encode_seq_key(stream_id);
        let mut next_seq = match next_seqs.get(stream_id).copied() {
            Some(v) => v,
            None => read_u64_be(&self.parts.stream_meta, &seq_key)
                .unwrap_or(1)
                .max(1),
        };
        let first_offset = next_seq;
        for input in records {
            let offset = next_seq;
            next_seq = next_seq.saturating_add(1);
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
            batch.insert(
                &self.parts.records,
                encode_record_key(stream_id, offset),
                val,
            );
            batch.insert(
                &self.parts.time_index,
                encode_time_index_key(stream_id, input.timestamp_ms, offset),
                [],
            );
            *record_delta += 1;
        }
        let last_offset = next_seq.saturating_sub(1);
        next_seqs.insert(stream_id.to_string(), next_seq);
        batch.insert(&self.parts.stream_meta, seq_key, next_seq.to_be_bytes());
        Ok(ShardDsOutcome::Appended {
            first_offset,
            last_offset,
        })
    }

    fn apply_prune_before(
        &self,
        stream_id: &str,
        cutoff_ms: u64,
        batch: &mut fjall::Batch,
        record_delta: &mut i64,
    ) -> Result<ShardDsOutcome, Box<StorageError<u64>>> {
        if cutoff_ms == 0 {
            return Ok(ShardDsOutcome::Pruned { removed: 0 });
        }
        let lo = encode_time_index_key(stream_id, 0, 0);
        let hi = encode_time_index_key(stream_id, cutoff_ms.saturating_sub(1), u64::MAX);
        let mut removed = 0usize;
        for item in self.parts.time_index.range(lo..=hi) {
            let (idx_key, _) = item.map_err(|e| Box::new(sm_io_err(ErrorVerb::Read, e)))?;
            if let Some(offset) = decode_trailing_u64(&idx_key) {
                batch.remove(&self.parts.records, encode_record_key(stream_id, offset));
                batch.remove(&self.parts.time_index, idx_key);
                removed += 1;
                *record_delta -= 1;
            }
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
        let mut next_seqs = BTreeMap::new();
        let mut record_delta: i64 = 0;

        for entry in entries {
            last_applied = Some(entry.log_id);
            let outcome = match entry.payload {
                EntryPayload::Blank => ShardDsOutcome::NoOp,
                EntryPayload::Normal(ref cmd) => self
                    .apply_normal_command(cmd, &mut batch, &mut next_seqs, &mut record_delta)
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

        let current_count = self.parts.record_count();
        let new_count = if record_delta >= 0 {
            current_count.saturating_add(record_delta as u64)
        } else {
            current_count.saturating_sub(record_delta.unsigned_abs())
        };
        if record_delta != 0 {
            batch.insert(
                &self.parts.raft_meta,
                META_KEY_RECORD_COUNT,
                new_count.to_be_bytes(),
            );
        }

        batch.commit().map_err(|e| sm_io_err(ErrorVerb::Write, e))?;
        if record_delta != 0 {
            self.parts.record_count.store(new_count, Ordering::Release);
        }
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
