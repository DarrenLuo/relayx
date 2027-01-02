//! Per-shard pure-Rust `fjall 2.11` LSM-Tree storage implementing OpenRaft v2
//! [`openraft::storage::RaftLogStorage`] and [`openraft::storage::RaftStateMachine`] with
//! zero-RAM `O(log N + K)` disk indexing.
//!
//! Each shard owns an independent [`fjall::Keyspace`] containing 5 isolated partitions:
//! - `raft_log`: big-endian `u64` index -> `Entry<ShardRaftTypeConfig>`
//! - `raft_meta`: vote, committed, purged, last_applied, last_membership, snapshot, record_count
//! - `records`: `stream_id\0 || offset_be8` -> [`DsRecord`]
//! - `time_index`: `stream_id\0 || timestamp_ms_be8 || offset_be8` -> empty marker
//! - `stream_meta`: `seq\0 || stream_id` -> `u64` next offset; `cur\0 || stream_id\0 || consumer` -> `u64`

mod log_store;
mod state_machine;

pub use log_store::ShardLsmLogStore;
pub use state_machine::ShardLsmStateMachine;

use super::types::{DsInputRecord, DsRecord, DEFAULT_DS_MAX_READ_LIMIT};
use crate::error::ClusterError;
use crate::raft::types::SnapshotCursor;
use crate::raft::EmqxRaftNode;
use fjall::{
    Config as FjallConfig, Keyspace, PartitionCreateOptions, PartitionHandle, PersistMode,
    Snapshot as FjallSnapshot,
};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{ErrorSubject, ErrorVerb, LogId, StorageError};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub(super) const META_KEY_VOTE: &[u8] = b"vote";
pub(super) const META_KEY_COMMITTED: &[u8] = b"committed";
pub(super) const META_KEY_PURGED: &[u8] = b"purged";
pub(super) const META_KEY_LAST_APPLIED: &[u8] = b"last_applied";
pub(super) const META_KEY_LAST_MEMBERSHIP: &[u8] = b"last_membership";
pub(super) const META_KEY_SNAPSHOT: &[u8] = b"snapshot";
pub(super) const META_KEY_SNAPSHOT_META: &[u8] = b"snapshot_meta";
pub(super) const META_KEY_SNAPSHOT_DATA: &[u8] = b"snapshot_data";
pub(super) const META_KEY_RECORD_COUNT: &[u8] = b"record_count";

/// Command committed through a single shard's independent OpenRaft consensus group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShardDsCommand {
    /// Append a single durable record to `stream_id` within this shard.
    Append {
        /// Canonical stream identifier hashed onto this shard.
        stream_id: String,
        /// Input record payload and metadata.
        record: DsInputRecord,
    },
    /// Atomically append a batch of durable records to `stream_id` within this shard.
    AppendBatch {
        /// Canonical stream identifier hashed onto this shard.
        stream_id: String,
        /// Ordered batch of input records.
        records: Vec<DsInputRecord>,
    },
    /// Remove all records in `stream_id` with `timestamp_ms < cutoff_ms` from records & time index.
    PruneBefore {
        /// Canonical stream identifier.
        stream_id: String,
        /// Exclusive Unix epoch millisecond cutoff (`timestamp_ms < cutoff_ms` pruned).
        cutoff_ms: u64,
    },
    /// Monotonically advance `consumer_id`'s durable offset cursor on `stream_id`.
    AckCursor {
        /// Canonical stream identifier.
        stream_id: String,
        /// Consumer or consumer-group identifier.
        consumer_id: String,
        /// Highest acknowledged offset.
        ack_seq: u64,
    },
}

/// Deterministic apply result returned by a shard's OpenRaft state machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShardDsOutcome {
    /// No-op or membership-only entry applied.
    #[default]
    NoOp,
    /// One or more records appended with inclusive offset range `[first_offset..=last_offset]`.
    Appended {
        /// First assigned monotonic offset (`>= 1`).
        first_offset: u64,
        /// Last assigned monotonic offset (`>= first_offset`).
        last_offset: u64,
    },
    /// Records strictly older than `cutoff_ms` pruned from disk.
    Pruned {
        /// Number of records deleted from both `records` and `time_index`.
        removed: usize,
    },
    /// Consumer cursor updated monotonically.
    CursorAcked {
        /// Resulting durable cursor value.
        ack_seq: u64,
    },
}

openraft::declare_raft_types!(
    /// OpenRaft v0.9 type configuration dedicated to sharded Multi-Raft DS consensus groups.
    pub ShardRaftTypeConfig:
        D = ShardDsCommand,
        R = ShardDsOutcome,
        NodeId = u64,
        Node = EmqxRaftNode,
        Entry = openraft::Entry<ShardRaftTypeConfig>,
        SnapshotData = SnapshotCursor,
);

/// Serializable error returned by a remote shard's `InstallSnapshot` RPC handler.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum ShardInstallSnapshotErr {
    /// Remote follower rejected an out-of-order chunk; lets OpenRaft reset immediately to offset 0.
    SnapshotMismatch(openraft::error::SnapshotMismatch),
    /// Generic remote error string.
    Other(String),
}

/// Wire RPC request payload for a single Multi-Raft DS shard consensus group.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum ShardRaftRpcReqPayload {
    /// OpenRaft `AppendEntries` RPC.
    AppendEntries(AppendEntriesRequest<ShardRaftTypeConfig>),
    /// OpenRaft `Vote` RPC.
    Vote(VoteRequest<u64>),
    /// OpenRaft `InstallSnapshot` RPC.
    InstallSnapshot(InstallSnapshotRequest<ShardRaftTypeConfig>),
    /// Authenticated Core-to-Core request asking an evicted shard leader to remove itself.
    SyncRemoveVoter {
        target_raft_id: u64,
        meta_applied_term: u64,
        meta_applied_index: u64,
    },
}

/// Wire RPC response payload matching [`ShardRaftRpcReqPayload`].
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum ShardRaftRpcRespPayload {
    /// Reply to `AppendEntries`.
    AppendEntries(Result<AppendEntriesResponse<u64>, String>),
    /// Reply to `Vote`.
    Vote(Result<VoteResponse<u64>, String>),
    /// Reply to `InstallSnapshot`.
    InstallSnapshot(Result<InstallSnapshotResponse<u64>, ShardInstallSnapshotErr>),
    /// Reply to `SyncRemoveVoter`.
    SyncRemoveVoter(Result<(), String>),
}

/// Shared handle to one shard's isolated `fjall` LSM-Tree keyspace and its 5 partitions.
#[derive(Clone)]
pub struct ShardLsmPartitions {
    pub(super) shard_id: u16,
    pub(super) keyspace: Keyspace,
    pub(super) raft_log: PartitionHandle,
    pub(super) raft_meta: PartitionHandle,
    pub(super) records: PartitionHandle,
    pub(super) time_index: PartitionHandle,
    pub(super) stream_meta: PartitionHandle,
    sync_writes: bool,
    pub(super) record_count: Arc<AtomicU64>,
    pub(super) snapshot_counter: Arc<AtomicU64>,
}

impl ShardLsmPartitions {
    /// Open or recover an isolated `fjall` LSM keyspace for `shard_id` under `shard_dir`.
    pub fn open(shard_id: u16, shard_dir: &Path, sync_writes: bool) -> Result<Self, ClusterError> {
        std::fs::create_dir_all(shard_dir)?;
        let keyspace = FjallConfig::new(shard_dir)
            .max_write_buffer_size(4 * 1024 * 1024)
            .open()
            .map_err(|e| ClusterError::Storage(format!("fjall open shard {shard_id}: {e}")))?;

        let opts = PartitionCreateOptions::default;
        let raft_log = keyspace
            .open_partition("raft_log", opts())
            .map_err(|e| ClusterError::Storage(format!("open raft_log: {e}")))?;
        let raft_meta = keyspace
            .open_partition("raft_meta", opts())
            .map_err(|e| ClusterError::Storage(format!("open raft_meta: {e}")))?;
        let records = keyspace
            .open_partition("records", opts())
            .map_err(|e| ClusterError::Storage(format!("open records: {e}")))?;
        let time_index = keyspace
            .open_partition("time_index", opts())
            .map_err(|e| ClusterError::Storage(format!("open time_index: {e}")))?;
        let stream_meta = keyspace
            .open_partition("stream_meta", opts())
            .map_err(|e| ClusterError::Storage(format!("open stream_meta: {e}")))?;

        let initial_records = read_u64_be(&raft_meta, META_KEY_RECORD_COUNT)?.unwrap_or(0);
        Ok(Self {
            shard_id,
            keyspace,
            raft_log,
            raft_meta,
            records,
            time_index,
            stream_meta,
            sync_writes,
            record_count: Arc::new(AtomicU64::new(initial_records)),
            snapshot_counter: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Return the logical shard index owned by these LSM partitions.
    #[inline]
    pub fn shard_id(&self) -> u16 {
        self.shard_id
    }

    /// Return the live persisted record count stored in this shard.
    #[inline]
    pub fn record_count(&self) -> u64 {
        self.record_count.load(Ordering::Acquire)
    }

    /// Return total disk bytes currently occupied by this shard's `fjall` keyspace.
    #[inline]
    pub fn disk_bytes(&self) -> u64 {
        self.keyspace.disk_space()
    }

    /// Flush this shard's `fjall` journal & memtables to disk.
    pub fn flush(&self) -> Result<(), ClusterError> {
        self.keyspace.persist(PersistMode::SyncAll).map_err(|e| {
            ClusterError::Storage(format!("fjall persist shard {}: {e}", self.shard_id))
        })
    }

    /// Direct zero-RAM `O(log N + K)` disk range scan starting at `offset >= start_offset`.
    pub fn query_offset_range(
        &self,
        stream_id: &str,
        start_offset: u64,
        limit: usize,
    ) -> Result<Vec<DsRecord>, ClusterError> {
        validate_stream_id(stream_id)?;
        let bounded = limit.min(DEFAULT_DS_MAX_READ_LIMIT);
        if bounded == 0 {
            return Ok(Vec::new());
        }
        let lo = encode_record_key(stream_id, start_offset);
        let hi = encode_record_key(stream_id, u64::MAX);
        let mut out = Vec::new();
        for item in self.records.range(lo..=hi).take(bounded) {
            let (_k, v) = item.map_err(|e| ClusterError::Storage(format!("records range: {e}")))?;
            let rec: DsRecord =
                bincode::deserialize(&v).map_err(|e| ClusterError::Serialization(e.to_string()))?;
            out.push(rec);
        }
        Ok(out)
    }

    /// Direct zero-RAM `O(log N + K)` disk time-range scan for `start_ms <= timestamp_ms <= end_ms`.
    pub fn query_time_range(
        &self,
        stream_id: &str,
        start_ms: u64,
        end_ms: u64,
        limit: usize,
    ) -> Result<Vec<DsRecord>, ClusterError> {
        validate_stream_id(stream_id)?;
        let bounded = limit.min(DEFAULT_DS_MAX_READ_LIMIT);
        if bounded == 0 || start_ms > end_ms {
            return Ok(Vec::new());
        }
        let lo = encode_time_index_key(stream_id, start_ms, 0);
        let hi = encode_time_index_key(stream_id, end_ms, u64::MAX);
        // Capture one MVCC instant so time_index and records never tear across concurrent applies/snapshots.
        let instant = self.keyspace.instant();
        let time_snap = self.time_index.snapshot_at(instant);
        let records_snap = self.records.snapshot_at(instant);
        let mut out = Vec::new();
        for item in time_snap.range(lo..=hi).take(bounded) {
            let (k, _) =
                item.map_err(|e| ClusterError::Storage(format!("time_index range: {e}")))?;
            if let Some(offset) = decode_trailing_u64(&k) {
                let rec_key = encode_record_key(stream_id, offset);
                if let Some(raw) = records_snap
                    .get(rec_key)
                    .map_err(|e| ClusterError::Storage(format!("records get: {e}")))?
                {
                    let rec: DsRecord = bincode::deserialize(&raw)
                        .map_err(|e| ClusterError::Serialization(e.to_string()))?;
                    out.push(rec);
                }
            }
        }
        Ok(out)
    }

    /// Read the durable consumer offset cursor for `(stream_id, consumer_id)`.
    pub fn read_cursor(&self, stream_id: &str, consumer_id: &str) -> Result<u64, ClusterError> {
        validate_stream_id(stream_id)?;
        let key = encode_cursor_key(stream_id, consumer_id);
        Ok(read_u64_be(&self.stream_meta, &key)?.unwrap_or(0))
    }

    /// Return the highest locally persisted committed log index available for startup WAL replay.
    pub(crate) fn persisted_replay_target(&self) -> io::Result<u64> {
        let committed = read_bincode::<LogId<u64>>(&self.raft_meta, META_KEY_COMMITTED)?
            .map_or(0, |id| id.index);
        let last_log = match self.raft_log.last_key_value().map_err(io::Error::other)? {
            Some((key, _)) => decode_u64_key(&key).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Raft log index")
            })?,
            None => read_bincode::<LogId<u64>>(&self.raft_meta, META_KEY_PURGED)?
                .map_or(0, |id| id.index),
        };
        Ok(committed.min(last_log))
    }

    pub(super) fn persist_if_enabled(&self) -> io::Result<()> {
        if self.sync_writes {
            self.keyspace
                .persist(PersistMode::SyncData)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        Ok(())
    }
}

pub(crate) fn validate_stream_id(stream_id: &str) -> Result<(), ClusterError> {
    if stream_id.trim().is_empty() || stream_id.contains('\0') {
        return Err(ClusterError::InvalidConfig(
            "stream_id must be non-empty and cannot contain NUL bytes".into(),
        ));
    }
    Ok(())
}

pub(super) fn encode_record_key(stream_id: &str, offset: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(stream_id.len() + 9);
    key.extend_from_slice(stream_id.as_bytes());
    key.push(0);
    key.extend_from_slice(&offset.to_be_bytes());
    key
}

pub(super) fn encode_time_index_key(stream_id: &str, timestamp_ms: u64, offset: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(stream_id.len() + 17);
    key.extend_from_slice(stream_id.as_bytes());
    key.push(0);
    key.extend_from_slice(&timestamp_ms.to_be_bytes());
    key.extend_from_slice(&offset.to_be_bytes());
    key
}

pub(super) fn encode_seq_key(stream_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(4 + stream_id.len());
    key.extend_from_slice(b"seq\0");
    key.extend_from_slice(stream_id.as_bytes());
    key
}

pub(super) fn encode_cursor_key(stream_id: &str, consumer_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(5 + stream_id.len() + consumer_id.len());
    key.extend_from_slice(b"cur\0");
    key.extend_from_slice(stream_id.as_bytes());
    key.push(0);
    key.extend_from_slice(consumer_id.as_bytes());
    key
}

pub(super) fn decode_u64_key(bytes: &[u8]) -> Option<u64> {
    let arr: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

pub(super) fn decode_trailing_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < 8 {
        return None;
    }
    let arr: [u8; 8] = bytes[bytes.len() - 8..].try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

pub(super) fn decode_stream_prefix(record_key: &[u8]) -> Option<&str> {
    let nul = record_key.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&record_key[..nul]).ok()
}

pub(super) fn read_u64_be(part: &PartitionHandle, key: &[u8]) -> io::Result<Option<u64>> {
    part.get(key)
        .map_err(io::Error::other)?
        .map(|raw| {
            decode_u64_key(&raw).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("expected 8-byte shard integer, found {} bytes", raw.len()),
                )
            })
        })
        .transpose()
}

pub(super) fn read_bincode<T: serde::de::DeserializeOwned>(
    part: &PartitionHandle,
    key: &[u8],
) -> io::Result<Option<T>> {
    let Some(raw) = part.get(key).map_err(|e| io::Error::other(e.to_string()))? else {
        return Ok(None);
    };
    let val =
        bincode::deserialize(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(val))
}

pub(super) fn read_snapshot_u64_be(snap: &FjallSnapshot, key: &[u8]) -> io::Result<Option<u64>> {
    snap.get(key)
        .map_err(io::Error::other)?
        .map(|raw| {
            decode_u64_key(&raw).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("expected 8-byte shard integer, found {} bytes", raw.len()),
                )
            })
        })
        .transpose()
}

pub(super) fn read_snapshot_bincode<T: serde::de::DeserializeOwned>(
    snap: &FjallSnapshot,
    key: &[u8],
) -> io::Result<Option<T>> {
    let Some(raw) = snap.get(key).map_err(|e| io::Error::other(e.to_string()))? else {
        return Ok(None);
    };
    let val =
        bincode::deserialize(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(val))
}

pub(super) type BoxStorageError = Box<StorageError<u64>>;

pub(super) async fn run_blocking<F, T>(
    subject: ErrorSubject<u64>,
    verb: ErrorVerb,
    f: F,
) -> Result<T, BoxStorageError>
where
    F: FnOnce() -> Result<T, BoxStorageError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|err| {
        Box::new(StorageError::from_io_error(
            subject,
            verb,
            io::Error::other(err.to_string()),
        ))
    })?
}

pub(super) fn log_io_err(verb: ErrorVerb, err: impl std::fmt::Display) -> BoxStorageError {
    Box::new(StorageError::from_io_error(
        ErrorSubject::Logs,
        verb,
        io::Error::other(err.to_string()),
    ))
}

pub(super) fn vote_io_err(verb: ErrorVerb, err: impl std::fmt::Display) -> BoxStorageError {
    Box::new(StorageError::from_io_error(
        ErrorSubject::Vote,
        verb,
        io::Error::other(err.to_string()),
    ))
}

pub(super) fn sm_io_err(verb: ErrorVerb, err: impl std::fmt::Display) -> BoxStorageError {
    Box::new(StorageError::from_io_error(
        ErrorSubject::StateMachine,
        verb,
        io::Error::other(err.to_string()),
    ))
}

pub(super) fn snap_io_err(verb: ErrorVerb, err: impl std::fmt::Display) -> BoxStorageError {
    Box::new(StorageError::from_io_error(
        ErrorSubject::Snapshot(None),
        verb,
        io::Error::other(err.to_string()),
    ))
}
