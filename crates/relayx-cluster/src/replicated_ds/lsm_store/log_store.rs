//! OpenRaft v2 [`RaftLogStorage`] implementation backed by `fjall` `raft_log` & `raft_meta`.

use super::{
    log_io_err, read_bincode, vote_io_err, ShardLsmPartitions, ShardRaftTypeConfig,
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
        let mut out = Vec::new();
        for item in self.parts.raft_log.range((lo, hi)) {
            let (_k, v) = item.map_err(|e| log_io_err(ErrorVerb::Read, e))?;
            let entry: Entry<ShardRaftTypeConfig> =
                bincode::deserialize(&v).map_err(|e| log_io_err(ErrorVerb::Read, e))?;
            out.push(entry);
        }
        Ok(out)
    }
}

impl RaftLogStorage<ShardRaftTypeConfig> for ShardLsmLogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<ShardRaftTypeConfig>, StorageError<u64>> {
        let last_purged_log_id = read_bincode::<LogId<u64>>(&self.parts.raft_meta, META_KEY_PURGED)
            .map_err(|e| vote_io_err(ErrorVerb::Read, e))?;
        let last_entry_id = match self
            .parts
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
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), StorageError<u64>> {
        let bytes = bincode::serialize(vote).map_err(|e| vote_io_err(ErrorVerb::Write, e))?;
        self.parts
            .raft_meta
            .insert(META_KEY_VOTE, bytes)
            .map_err(|e| vote_io_err(ErrorVerb::Write, e))?;
        self.parts
            .persist_if_enabled()
            .map_err(|e| StorageError::from_io_error(ErrorSubject::Vote, ErrorVerb::Write, e))?;
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StorageError<u64>> {
        read_bincode::<Vote<u64>>(&self.parts.raft_meta, META_KEY_VOTE)
            .map_err(|e| vote_io_err(ErrorVerb::Read, e))
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<u64>>,
    ) -> Result<(), StorageError<u64>> {
        match committed {
            Some(id) => {
                let bytes =
                    bincode::serialize(&id).map_err(|e| vote_io_err(ErrorVerb::Write, e))?;
                self.parts
                    .raft_meta
                    .insert(META_KEY_COMMITTED, bytes)
                    .map_err(|e| vote_io_err(ErrorVerb::Write, e))?;
            }
            None => {
                self.parts
                    .raft_meta
                    .remove(META_KEY_COMMITTED)
                    .map_err(|e| vote_io_err(ErrorVerb::Delete, e))?;
            }
        }
        self.parts
            .persist_if_enabled()
            .map_err(|e| StorageError::from_io_error(ErrorSubject::Vote, ErrorVerb::Write, e))?;
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        read_bincode::<LogId<u64>>(&self.parts.raft_meta, META_KEY_COMMITTED)
            .map_err(|e| vote_io_err(ErrorVerb::Read, e))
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
        let mut batch = self.parts.keyspace.batch();
        for entry in entries {
            let key = entry.log_id.index.to_be_bytes();
            let val = match bincode::serialize(&entry) {
                Ok(v) => v,
                Err(e) => {
                    let msg = e.to_string();
                    callback.log_io_completed(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        msg.clone(),
                    )));
                    return Err(log_io_err(ErrorVerb::Write, msg));
                }
            };
            batch.insert(&self.parts.raft_log, key, val);
        }
        if let Err(err) = batch.commit() {
            let msg = err.to_string();
            callback.log_io_completed(Err(io::Error::other(msg.clone())));
            return Err(log_io_err(ErrorVerb::Write, msg));
        }
        if let Err(err) = self.parts.persist_if_enabled() {
            callback.log_io_completed(Err(io::Error::new(err.kind(), err.to_string())));
            return Err(StorageError::from_io_error(
                ErrorSubject::Logs,
                ErrorVerb::Write,
                err,
            ));
        }
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let start = log_id.index.to_be_bytes();
        let mut batch = self.parts.keyspace.batch();
        for item in self.parts.raft_log.range(start..) {
            let (k, _) = item.map_err(|e| log_io_err(ErrorVerb::Delete, e))?;
            batch.remove(&self.parts.raft_log, k);
        }
        batch
            .commit()
            .map_err(|e| log_io_err(ErrorVerb::Delete, e))?;
        self.parts
            .persist_if_enabled()
            .map_err(|e| StorageError::from_io_error(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let purged_bytes =
            bincode::serialize(&log_id).map_err(|e| vote_io_err(ErrorVerb::Write, e))?;
        let end = log_id.index.to_be_bytes();
        let mut batch = self.parts.keyspace.batch();
        batch.insert(&self.parts.raft_meta, META_KEY_PURGED, purged_bytes);
        for item in self.parts.raft_log.range(..=end) {
            let (k, _) = item.map_err(|e| log_io_err(ErrorVerb::Delete, e))?;
            batch.remove(&self.parts.raft_log, k);
        }
        batch
            .commit()
            .map_err(|e| log_io_err(ErrorVerb::Delete, e))?;
        self.parts
            .persist_if_enabled()
            .map_err(|e| StorageError::from_io_error(ErrorSubject::Logs, ErrorVerb::Delete, e))?;
        Ok(())
    }
}
