//! OpenRaft v2 [`RaftLogStorage`] and [`RaftStateMachine`] implementations backed by [`RaftStorage`].
//!
//! - [`EmqxLogStore`] stores votes, committed log IDs, and 0-based Raft entries with synchronous
//!   crash-safe durability via [`RaftStorage`] BEFORE acknowledging `LogFlushed` or vote writes.
//! - [`EmqxStateMachine`] applies committed [`RaftCommand`](super::RaftCommand) entries into [`CoreStateMachine`],
//!   notifies [`ClusterEngine`](crate::engine::ClusterEngine) hooks outside all locks, and builds
//!   or installs CRC32-verified snapshots (`raft.snap`).

use super::state_machine::CoreStateMachine;
use super::types::{ApplyOutcome, CoreSnapshot, EmqxRaftNode, EmqxTypeConfig};
use crate::protocol::SharedDispatchStrategy;
use crate::raft_storage::{
    RaftHardState, RaftStorage, RecoveredRaftState, StoredSnapshot, MAX_SNAPSHOT_BYTES,
};
use openraft::storage::{LogFlushed, RaftLogStorage, RaftStateMachine};
use openraft::{
    Entry, EntryPayload, ErrorSubject, ErrorVerb, LogId, LogState, OptionalSend, RaftLogReader,
    RaftSnapshotBuilder, Snapshot, SnapshotMeta, StorageError, StoredMembership, Vote,
};
use parking_lot::{Mutex, RwLock};
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::io::{self, Cursor};
use std::ops::RangeBounds;
use std::sync::Arc;

/// Callback invoked outside locks whenever an OpenRaft entry commits and applies to [`CoreStateMachine`].
pub type ApplyCallback = Arc<dyn Fn(u64, ApplyOutcome) + Send + Sync>;

/// Callback invoked outside locks whenever an OpenRaft snapshot replaces [`CoreStateMachine`].
pub type SnapshotCallback = Arc<dyn Fn(&CoreStateMachine) + Send + Sync>;

struct LogStoreInner {
    vote: Option<Vote<u64>>,
    committed: Option<LogId<u64>>,
    last_purged_log_id: Option<LogId<u64>>,
    logs: BTreeMap<u64, Entry<EmqxTypeConfig>>,
    storage: Option<Arc<RaftStorage>>,
}

impl LogStoreInner {
    fn hard_state(&self) -> RaftHardState {
        RaftHardState {
            vote: self.vote,
            committed: self.committed,
            last_purged_log_id: self.last_purged_log_id,
        }
    }

    fn persist_hard_state(&self, hs: &RaftHardState) -> io::Result<()> {
        if let Some(ref storage) = self.storage {
            storage.save_hard_state(hs)?;
        }
        Ok(())
    }
}

/// Crash-safe OpenRaft v2 log store backed by in-memory `BTreeMap` and optional [`RaftStorage`] WAL.
#[derive(Clone)]
pub struct EmqxLogStore {
    inner: Arc<Mutex<LogStoreInner>>,
}

impl EmqxLogStore {
    /// Create a fresh in-memory [`EmqxLogStore`] with no disk backing.
    pub fn new_in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(LogStoreInner {
                vote: None,
                committed: None,
                last_purged_log_id: None,
                logs: BTreeMap::new(),
                storage: None,
            })),
        }
    }

    /// Hydrate an [`EmqxLogStore`] from previously recovered on-disk [`RecoveredRaftState`].
    pub fn from_recovered(storage: Arc<RaftStorage>, recovered: RecoveredRaftState) -> Self {
        let vote = recovered.hard_state.as_ref().and_then(|h| h.vote);
        let committed = recovered.hard_state.as_ref().and_then(|h| h.committed);
        Self {
            inner: Arc::new(Mutex::new(LogStoreInner {
                vote,
                committed,
                last_purged_log_id: recovered.last_purged_log_id,
                logs: recovered.entries,
                storage: Some(storage),
            })),
        }
    }

    /// Return the highest locally persisted committed log index available for startup WAL replay.
    pub(crate) fn persisted_replay_target(&self) -> u64 {
        let guard = self.inner.lock();
        let committed = guard.committed.map(|id| id.index).unwrap_or(0);
        let last_log = guard
            .logs
            .iter()
            .next_back()
            .map(|(idx, _)| *idx)
            .or_else(|| guard.last_purged_log_id.map(|id| id.index))
            .unwrap_or(0);
        committed.min(last_log)
    }
}

impl RaftLogReader<EmqxTypeConfig> for EmqxLogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<EmqxTypeConfig>>, StorageError<u64>> {
        let guard = self.inner.lock();
        let entries = guard.logs.range(range).map(|(_, e)| e.clone()).collect();
        Ok(entries)
    }
}

impl RaftLogStorage<EmqxTypeConfig> for EmqxLogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<EmqxTypeConfig>, StorageError<u64>> {
        let guard = self.inner.lock();
        let last_log_id = guard
            .logs
            .iter()
            .next_back()
            .map(|(_, e)| e.log_id)
            .or(guard.last_purged_log_id);
        Ok(LogState {
            last_purged_log_id: guard.last_purged_log_id,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), StorageError<u64>> {
        let mut guard = self.inner.lock();
        let mut next_hs = guard.hard_state();
        next_hs.vote = Some(*vote);
        guard
            .persist_hard_state(&next_hs)
            .map_err(|e| StorageError::from_io_error(ErrorSubject::Vote, ErrorVerb::Write, e))?;
        guard.vote = Some(*vote);
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StorageError<u64>> {
        Ok(self.inner.lock().vote)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<u64>>,
    ) -> Result<(), StorageError<u64>> {
        let mut guard = self.inner.lock();
        let mut next_hs = guard.hard_state();
        next_hs.committed = committed;
        guard
            .persist_hard_state(&next_hs)
            .map_err(|e| StorageError::from_io_error(ErrorSubject::Vote, ErrorVerb::Write, e))?;
        guard.committed = committed;
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        Ok(self.inner.lock().committed)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<EmqxTypeConfig>,
    ) -> Result<(), StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<EmqxTypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let batch: Vec<Entry<EmqxTypeConfig>> = entries.into_iter().collect();
        let mut guard = self.inner.lock();
        if let Some(ref storage) = guard.storage {
            if let Err(err) = storage.append_wal(&batch) {
                let err_msg = err.to_string();
                callback.log_io_completed(Err(io::Error::new(err.kind(), err_msg.clone())));
                return Err(StorageError::from_io_error(
                    ErrorSubject::Logs,
                    ErrorVerb::Write,
                    io::Error::new(err.kind(), err_msg),
                ));
            }
        }
        for entry in batch {
            guard.logs.insert(entry.log_id.index, entry);
        }
        drop(guard);
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let mut guard = self.inner.lock();
        if let Some(ref storage) = guard.storage {
            storage.truncate_wal(log_id.index).map_err(|e| {
                StorageError::from_io_error(ErrorSubject::Logs, ErrorVerb::Delete, e)
            })?;
        }
        guard.logs.split_off(&log_id.index);
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let mut guard = self.inner.lock();
        let mut next_hs = guard.hard_state();
        next_hs.last_purged_log_id = Some(log_id);
        // The WAL marker is recoverable on its own. Never advance hard state
        // before the entire retained log has passed the frame size checks.
        if let Some(ref storage) = guard.storage {
            storage
                .purge_wal(log_id, guard.logs.values())
                .map_err(|e| {
                    StorageError::from_io_error(ErrorSubject::Logs, ErrorVerb::Delete, e)
                })?;
        }
        guard
            .persist_hard_state(&next_hs)
            .map_err(|e| StorageError::from_io_error(ErrorSubject::Vote, ErrorVerb::Write, e))?;
        guard.last_purged_log_id = Some(log_id);
        guard.logs.retain(|&idx, _| idx > log_id.index);
        Ok(())
    }
}

struct SmInner {
    last_applied: Option<LogId<u64>>,
    last_membership: StoredMembership<u64, EmqxRaftNode>,
    state: CoreStateMachine,
    current_snapshot: Option<StoredSnapshot>,
    snapshot_counter: u64,
}

/// Thread-safe read/write handle to the live replicated [`CoreStateMachine`] shared between
/// [`EmqxStateMachine`] and [`ClusterEngine`](crate::engine::ClusterEngine).
pub struct SharedCoreState {
    inner: RwLock<SmInner>,
}

impl SharedCoreState {
    /// Construct a fresh [`SharedCoreState`] seeded with an initial shared dispatch strategy.
    pub fn new(initial_strategy: SharedDispatchStrategy) -> Arc<Self> {
        let state = CoreStateMachine {
            shared_strategy: initial_strategy,
            ..Default::default()
        };
        Arc::new(Self {
            inner: RwLock::new(SmInner {
                last_applied: None,
                last_membership: StoredMembership::default(),
                state,
                current_snapshot: None,
                snapshot_counter: 0,
            }),
        })
    }

    /// Hydrate [`SharedCoreState`] from an optional persisted [`StoredSnapshot`].
    pub fn from_snapshot(
        initial_strategy: SharedDispatchStrategy,
        snapshot: Option<StoredSnapshot>,
    ) -> io::Result<Arc<Self>> {
        let Some(stored) = snapshot else {
            return Ok(Self::new(initial_strategy));
        };
        let mut decoded: CoreSnapshot = bincode::deserialize(&stored.data)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        sync_snapshot_state(&mut decoded);
        Ok(Arc::new(Self {
            inner: RwLock::new(SmInner {
                last_applied: stored.meta.last_log_id,
                last_membership: stored.meta.last_membership.clone(),
                state: decoded.state,
                current_snapshot: Some(stored),
                snapshot_counter: 1,
            }),
        }))
    }

    /// Execute a read-only closure against the live replicated [`CoreStateMachine`].
    pub fn with_state<R>(&self, f: impl FnOnce(&CoreStateMachine) -> R) -> R {
        f(&self.inner.read().state)
    }

    /// Mutate the initial [`CoreStateMachine`] before OpenRaft starts (e.g. seeding self member).
    pub fn with_state_mut<R>(&self, f: impl FnOnce(&mut CoreStateMachine) -> R) -> R {
        f(&mut self.inner.write().state)
    }

    /// Return the highest applied OpenRaft log index (`0` if none applied yet).
    pub fn last_applied_index(&self) -> u64 {
        self.inner
            .read()
            .last_applied
            .map(|id| id.index)
            .unwrap_or(0)
    }

    /// Return the highest compacted snapshot log index (`0` if no snapshot exists yet).
    pub fn snapshot_index(&self) -> u64 {
        self.inner
            .read()
            .current_snapshot
            .as_ref()
            .and_then(|s| s.meta.last_log_id.map(|id| id.index))
            .unwrap_or(0)
    }
}

/// OpenRaft v2 state machine wrapping [`SharedCoreState`] with optional [`RaftStorage`] snapshot
/// persistence and lock-free post-apply notification hooks.
pub struct EmqxStateMachine {
    shared: Arc<SharedCoreState>,
    storage: Option<Arc<RaftStorage>>,
    apply_hook: Option<ApplyCallback>,
    snapshot_hook: Option<SnapshotCallback>,
}

impl EmqxStateMachine {
    /// Construct an [`EmqxStateMachine`] sharing `shared` and optionally persisting snapshots to `storage`.
    pub fn new(
        shared: Arc<SharedCoreState>,
        storage: Option<Arc<RaftStorage>>,
        apply_hook: Option<ApplyCallback>,
        snapshot_hook: Option<SnapshotCallback>,
    ) -> Self {
        Self {
            shared,
            storage,
            apply_hook,
            snapshot_hook,
        }
    }
}

/// OpenRaft snapshot builder that serializes [`CoreStateMachine`] and persists `raft.snap`.
pub struct EmqxSnapshotBuilder {
    shared: Arc<SharedCoreState>,
    storage: Option<Arc<RaftStorage>>,
}

impl RaftSnapshotBuilder<EmqxTypeConfig> for EmqxSnapshotBuilder {
    async fn build_snapshot(&mut self) -> Result<Snapshot<EmqxTypeConfig>, StorageError<u64>> {
        let (meta, core_snap) = {
            let mut guard = self.shared.inner.write();
            guard.snapshot_counter = guard.snapshot_counter.saturating_add(1);
            let last_log_id = guard.last_applied;
            let snapshot_id = match last_log_id {
                Some(id) => format!(
                    "{}-{}-{}",
                    id.leader_id.term, id.index, guard.snapshot_counter
                ),
                None => format!("0-0-{}", guard.snapshot_counter),
            };
            let meta = SnapshotMeta {
                last_log_id,
                last_membership: guard.last_membership.clone(),
                snapshot_id,
            };
            let core_snap = CoreSnapshot {
                cluster_config: guard.state.cluster_config.clone(),
                state: guard.state.clone(),
            };
            (meta, core_snap)
        };

        let data = bincode::serialize(&core_snap).map_err(|e| {
            StorageError::from_io_error(
                ErrorSubject::Snapshot(Some(meta.signature())),
                ErrorVerb::Write,
                io::Error::new(io::ErrorKind::InvalidData, e),
            )
        })?;
        let stored = StoredSnapshot {
            meta: meta.clone(),
            data: data.clone(),
        };
        if let Some(ref storage) = self.storage {
            storage.save_snapshot(&stored).map_err(|e| {
                StorageError::from_io_error(
                    ErrorSubject::Snapshot(Some(meta.signature())),
                    ErrorVerb::Write,
                    e,
                )
            })?;
        }
        self.shared.inner.write().current_snapshot = Some(stored);
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(data)),
        })
    }
}

impl RaftStateMachine<EmqxTypeConfig> for EmqxStateMachine {
    type SnapshotBuilder = EmqxSnapshotBuilder;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, EmqxRaftNode>), StorageError<u64>> {
        let guard = self.shared.inner.read();
        Ok((guard.last_applied, guard.last_membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<ApplyOutcome>, StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<EmqxTypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut outcomes = Vec::new();
        let mut hook_events = Vec::new();
        {
            let mut guard = self.shared.inner.write();
            for entry in entries {
                guard.last_applied = Some(entry.log_id);
                let outcome = match entry.payload {
                    EntryPayload::Blank => ApplyOutcome::None,
                    EntryPayload::Normal(cmd) => guard.state.apply(&cmd),
                    EntryPayload::Membership(mem) => {
                        guard.last_membership = StoredMembership::new(Some(entry.log_id), mem);
                        ApplyOutcome::None
                    }
                };
                if !matches!(outcome, ApplyOutcome::None) {
                    hook_events.push((entry.log_id.index, outcome.clone()));
                }
                outcomes.push(outcome);
            }
        }
        if let Some(ref hook) = self.apply_hook {
            for (idx, outcome) in hook_events {
                hook(idx, outcome);
            }
        }
        Ok(outcomes)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        EmqxSnapshotBuilder {
            shared: Arc::clone(&self.shared),
            storage: self.storage.clone(),
        }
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
        if data.len() > MAX_SNAPSHOT_BYTES {
            return Err(StorageError::from_io_error(
                ErrorSubject::Snapshot(Some(meta.signature())),
                ErrorVerb::Read,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Raft snapshot exceeds size limit",
                ),
            ));
        }
        let mut decoded: CoreSnapshot = bincode::deserialize(&data).map_err(|e| {
            StorageError::from_io_error(
                ErrorSubject::Snapshot(Some(meta.signature())),
                ErrorVerb::Read,
                io::Error::new(io::ErrorKind::InvalidData, e),
            )
        })?;
        sync_snapshot_state(&mut decoded);

        let stored = StoredSnapshot {
            meta: meta.clone(),
            data,
        };
        if let Some(ref storage) = self.storage {
            storage.save_snapshot(&stored).map_err(|e| {
                StorageError::from_io_error(
                    ErrorSubject::Snapshot(Some(meta.signature())),
                    ErrorVerb::Write,
                    e,
                )
            })?;
        }
        let installed_state = decoded.state.clone();
        {
            let mut guard = self.shared.inner.write();
            guard.last_applied = meta.last_log_id;
            guard.last_membership = meta.last_membership.clone();
            guard.state = decoded.state;
            guard.current_snapshot = Some(stored);
        }
        if let Some(ref hook) = self.snapshot_hook {
            hook(&installed_state);
        }
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<EmqxTypeConfig>>, StorageError<u64>> {
        let guard = self.shared.inner.read();
        Ok(guard.current_snapshot.as_ref().map(|s| Snapshot {
            meta: s.meta.clone(),
            snapshot: Box::new(Cursor::new(s.data.clone())),
        }))
    }
}

fn sync_snapshot_state(snap: &mut CoreSnapshot) {
    for (k, v) in &snap.cluster_config {
        snap.state
            .cluster_config
            .entry(k.clone())
            .or_insert_with(|| v.clone());
    }
    snap.state.ds.rebuild_time_indexes();
}
