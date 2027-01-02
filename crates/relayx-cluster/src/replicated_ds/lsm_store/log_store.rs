//! OpenRaft v2 [`RaftLogStorage`] implementation backed by `fjall` `raft_log` & `raft_meta`.
//!
//! Every blocking disk read, batch commit, and fsync runs on `tokio::task::spawn_blocking`
//! so shard consensus never stalls Tokio async worker threads.

use super::{
    log_io_err, read_bincode, run_blocking, vote_io_err, ShardLsmPartitions, ShardRaftTypeConfig,
    META_KEY_COMMITTED, META_KEY_PURGED, META_KEY_VOTE,
};
use openraft::storage::{LogFlushed, RaftLogStorage};
use openraft::{
    Entry, ErrorSubject, ErrorVerb, LogId, LogState, OptionalSend, RaftLogReader, StorageError,
    Vote,
};
use std::fmt::Debug;
use std::io;
use std::ops::{Bound, RangeBounds};

/// OpenRaft v2 [`RaftLogStorage`] backed by a shard's `fjall` `raft_log` & `raft_meta` partitions.
#[derive(Clone)]
pub struct ShardLsmLogStore {
    parts: ShardLsmPartitions,
}

impl ShardLsmLogStore {
    /// Wrap a shard's [`ShardLsmPartitions`] as an OpenRaft v2 log store.
    pub fn new(parts: ShardLsmPartitions) -> Self {
        Self { parts }
    }
}

impl RaftLogReader<ShardRaftTypeConfig> for ShardLsmLogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<ShardRaftTypeConfig>>, StorageError<u64>> {
        let lo = match range.start_bound() {
            Bound::Included(&v) => Bound::Included(v.to_be_bytes()),
            Bound::Excluded(&v) => Bound::Excluded(v.to_be_bytes()),
            Bound::Unbounded => Bound::Unbounded,
        };
        let hi = match range.end_bound() {
            Bound::Included(&v) => Bound::Included(v.to_be_bytes()),
            Bound::Excluded(&v) => Bound::Excluded(v.to_be_bytes()),
            Bound::Unbounded => Bound::Unbounded,
        };
        let parts = self.parts.clone();
        run_blocking(ErrorSubject::Logs, ErrorVerb::Read, move || {
            let mut out = Vec::new();
            for item in parts.raft_log.range((lo, hi)) {
                let (_k, v) = item.map_err(|e| log_io_err(ErrorVerb::Read, e))?;
                let entry: Entry<ShardRaftTypeConfig> =
                    bincode::deserialize(&v).map_err(|e| log_io_err(ErrorVerb::Read, e))?;
                out.push(entry);
            }
            Ok(out)
        })
        .await
        .map_err(|e| *e)
    }
}

impl RaftLogStorage<ShardRaftTypeConfig> for ShardLsmLogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<ShardRaftTypeConfig>, StorageError<u64>> {
        let parts = self.parts.clone();
        run_blocking(ErrorSubject::Logs, ErrorVerb::Read, move || {
            let last_purged_log_id = read_bincode::<LogId<u64>>(&parts.raft_meta, META_KEY_PURGED)
                .map_err(|e| vote_io_err(ErrorVerb::Read, e))?;
            let last_entry_id = match parts
                .raft_log
                .last_key_value()
                .map_err(|e| log_io_err(ErrorVerb::Read, e))?
            {
                Some((_k, v)) => {
                    let entry: Entry<ShardRaftTypeConfig> =
                        bincode::deserialize(&v).map_err(|e| log_io_err(ErrorVerb::Read, e))?;
                    Some(entry.log_id)
                }
                None => None,
            };
            Ok(LogState {
                last_purged_log_id,
                last_log_id: last_entry_id.or(last_purged_log_id),
            })
        })
        .await
        .map_err(|e| *e)
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), StorageError<u64>> {
        let bytes = bincode::serialize(vote).map_err(|e| *vote_io_err(ErrorVerb::Write, e))?;
        let parts = self.parts.clone();
        run_blocking(ErrorSubject::Vote, ErrorVerb::Write, move || {
            parts
                .raft_meta
                .insert(META_KEY_VOTE, bytes)
                .map_err(|e| vote_io_err(ErrorVerb::Write, e))?;
            parts.persist_if_enabled().map_err(|e| {
                Box::new(StorageError::from_io_error(
                    ErrorSubject::Vote,
                    ErrorVerb::Write,
                    e,
                ))
            })?;
            Ok(())
        })
        .await
        .map_err(|e| *e)
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StorageError<u64>> {
        let parts = self.parts.clone();
        run_blocking(ErrorSubject::Vote, ErrorVerb::Read, move || {
            read_bincode::<Vote<u64>>(&parts.raft_meta, META_KEY_VOTE)
                .map_err(|e| vote_io_err(ErrorVerb::Read, e))
        })
        .await
        .map_err(|e| *e)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<u64>>,
    ) -> Result<(), StorageError<u64>> {
        let encoded = committed
            .map(|id| bincode::serialize(&id))
            .transpose()
            .map_err(|e| *vote_io_err(ErrorVerb::Write, e))?;
        let parts = self.parts.clone();
        run_blocking(ErrorSubject::Vote, ErrorVerb::Write, move || {
            match encoded {
                Some(bytes) => parts
                    .raft_meta
                    .insert(META_KEY_COMMITTED, bytes)
                    .map_err(|e| vote_io_err(ErrorVerb::Write, e))?,
                None => parts
                    .raft_meta
                    .remove(META_KEY_COMMITTED)
                    .map_err(|e| vote_io_err(ErrorVerb::Delete, e))?,
            }
            parts.persist_if_enabled().map_err(|e| {
                Box::new(StorageError::from_io_error(
                    ErrorSubject::Vote,
                    ErrorVerb::Write,
                    e,
                ))
            })?;
            Ok(())
        })
        .await
        .map_err(|e| *e)
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        let parts = self.parts.clone();
        run_blocking(ErrorSubject::Vote, ErrorVerb::Read, move || {
            read_bincode::<LogId<u64>>(&parts.raft_meta, META_KEY_COMMITTED)
                .map_err(|e| vote_io_err(ErrorVerb::Read, e))
        })
        .await
        .map_err(|e| *e)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<ShardRaftTypeConfig>,
    ) -> Result<(), StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<ShardRaftTypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let collected: Vec<Entry<ShardRaftTypeConfig>> = entries.into_iter().collect();
        let parts = self.parts.clone();
        let result = tokio::task::spawn_blocking(move || append_entries_sync(&parts, &collected))
            .await
            .unwrap_or_else(|err| Err(io::Error::other(err.to_string())));

        match result {
            Ok(()) => {
                callback.log_io_completed(Ok(()));
                Ok(())
            }
            Err(err) => {
                let kind = err.kind();
                let msg = err.to_string();
                callback.log_io_completed(Err(io::Error::new(kind, msg.clone())));
                Err(StorageError::from_io_error(
                    ErrorSubject::Logs,
                    ErrorVerb::Write,
                    io::Error::new(kind, msg),
                ))
            }
        }
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let start = log_id.index.to_be_bytes();
        let parts = self.parts.clone();
        run_blocking(ErrorSubject::Logs, ErrorVerb::Delete, move || {
            let mut batch = parts.keyspace.batch();
            for item in parts.raft_log.range(start..) {
                let (k, _) = item.map_err(|e| log_io_err(ErrorVerb::Delete, e))?;
                batch.remove(&parts.raft_log, k);
            }
            batch
                .commit()
                .map_err(|e| log_io_err(ErrorVerb::Delete, e))?;
            parts.persist_if_enabled().map_err(|e| {
                Box::new(StorageError::from_io_error(
                    ErrorSubject::Logs,
                    ErrorVerb::Delete,
                    e,
                ))
            })?;
            Ok(())
        })
        .await
        .map_err(|e| *e)
    }

    async fn purge(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let purged_bytes =
            bincode::serialize(&log_id).map_err(|e| *vote_io_err(ErrorVerb::Write, e))?;
        let end = log_id.index.to_be_bytes();
        let parts = self.parts.clone();
        run_blocking(ErrorSubject::Logs, ErrorVerb::Delete, move || {
            let mut batch = parts.keyspace.batch();
            batch.insert(&parts.raft_meta, META_KEY_PURGED, purged_bytes);
            for item in parts.raft_log.range(..=end) {
                let (k, _) = item.map_err(|e| log_io_err(ErrorVerb::Delete, e))?;
                batch.remove(&parts.raft_log, k);
            }
            batch
                .commit()
                .map_err(|e| log_io_err(ErrorVerb::Delete, e))?;
            parts.persist_if_enabled().map_err(|e| {
                Box::new(StorageError::from_io_error(
                    ErrorSubject::Logs,
                    ErrorVerb::Delete,
                    e,
                ))
            })?;
            Ok(())
        })
        .await
        .map_err(|e| *e)
    }
}

fn append_entries_sync(
    parts: &ShardLsmPartitions,
    entries: &[Entry<ShardRaftTypeConfig>],
) -> io::Result<()> {
    let mut batch = parts.keyspace.batch();
    for entry in entries {
        let key = entry.log_id.index.to_be_bytes();
        let val =
            bincode::serialize(entry).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        batch.insert(&parts.raft_log, key, val);
    }
    batch
        .commit()
        .map_err(|e| io::Error::other(e.to_string()))?;
    parts.persist_if_enabled()
}
