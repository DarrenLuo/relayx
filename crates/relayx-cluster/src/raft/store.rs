//! OpenRaft v2 [`RaftLogStorage`] and [`RaftStateMachine`] implementations backed by [`RaftStorage`].
//!
//! - [`EmqxLogStore`] stores votes, committed log IDs, and 0-based Raft entries with synchronous
//!   crash-safe durability via [`RaftStorage`] BEFORE acknowledging `LogFlushed` or vote writes.
//! - [`EmqxStateMachine`] applies committed [`RaftCommand`](super::RaftCommand) entries into [`CoreStateMachine`],
//!   notifies [`ClusterEngine`](crate::engine::ClusterEngine) hooks outside all locks, and builds
//!   or installs CRC32-verified snapshots (`raft.snap`).

use super::state_machine::CoreStateMachine;
use super::types::{ApplyOutcome, CoreSnapshot, EmqxRaftNode, EmqxTypeConfig, SnapshotCursor};
use crate::protocol::SharedDispatchStrategy;
use crate::raft_storage::{
    RaftHardState, RaftStorage, RecoveredRaftState, StoredSnapshot, MAX_SNAPSHOT_BYTES,
};
use bincode::Options;
use openraft::storage::{LogFlushed, RaftLogStorage, RaftStateMachine};
use openraft::{
    Entry, EntryPayload, ErrorSubject, ErrorVerb, LogId, LogState, OptionalSend, RaftLogReader,
    RaftSnapshotBuilder, Snapshot, SnapshotMeta, StorageError, StoredMembership, Vote,
};
use parking_lot::{Mutex, RwLock};
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::io;
use std::ops::{Bound, RangeBounds};
use std::sync::mpsc;
use std::sync::Arc;
use tokio::sync::oneshot;

/// Callback invoked outside locks whenever an OpenRaft entry commits and applies to [`CoreStateMachine`].
pub type ApplyCallback = Arc<dyn Fn(u64, ApplyOutcome) + Send + Sync>;

/// Callback invoked outside locks whenever an OpenRaft snapshot replaces [`CoreStateMachine`].
pub type SnapshotCallback = Arc<dyn Fn(&CoreStateMachine) + Send + Sync>;

struct LogStoreInner {
    vote: Option<Vote<u64>>,
    committed: Option<LogId<u64>>,
    last_purged_log_id: Option<LogId<u64>>,
    logs: BTreeMap<u64, Entry<EmqxTypeConfig>>,
}

impl LogStoreInner {
    fn hard_state(&self) -> RaftHardState {
        RaftHardState {
            vote: self.vote,
            committed: self.committed,
            last_purged_log_id: self.last_purged_log_id,
        }
    }
}

type DiskJob = Box<dyn FnOnce(&RaftStorage) + Send>;

struct LogIoWorker {
    sender: Option<mpsc::Sender<DiskJob>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LogIoWorker {
    fn start(storage: Arc<RaftStorage>) -> Self {
        let (tx, rx) = mpsc::channel::<DiskJob>();
        let thread = std::thread::Builder::new()
            .name("relayx-raft-io".into())
            .spawn(move || {
                for job in rx {
                    job(&storage);
                }
            })
            .expect("start Raft storage thread");
        Self {
            sender: Some(tx),
            thread: Some(thread),
        }
    }

    async fn run<T: Send + 'static>(
        &self,
        op: impl FnOnce(&RaftStorage) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let (tx, rx) = oneshot::channel();
        self.sender
            .as_ref()
            .unwrap()
            .send(Box::new(move |storage| {
                let _ = tx.send(op(storage));
            }))
            .map_err(|_| io::Error::other("Raft storage thread stopped"))?;
        rx.await
            .map_err(|_| io::Error::other("Raft storage job cancelled"))?
    }
}

impl Drop for LogIoWorker {
    fn drop(&mut self) {
        drop(self.sender.take());
        if self.thread.take().unwrap().join().is_err() {
            tracing::error!("Raft storage thread panicked");
        }
    }
}

/// Crash-safe OpenRaft v2 log store backed by in-memory `BTreeMap` and optional [`RaftStorage`] WAL.
#[derive(Clone)]
pub struct EmqxLogStore {
    inner: Arc<Mutex<LogStoreInner>>,
    worker: Option<Arc<LogIoWorker>>,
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
            })),
            worker: None,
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
            })),
            worker: Some(Arc::new(LogIoWorker::start(storage))),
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
        if let Some(worker) = &self.worker {
            let mut hs = self.inner.lock().hard_state();
            hs.vote = Some(*vote);
            worker
                .run(move |storage| storage.save_hard_state(&hs))
                .await
                .map_err(|e| {
                    StorageError::from_io_error(ErrorSubject::Vote, ErrorVerb::Write, e)
                })?;
        }
        self.inner.lock().vote = Some(*vote);
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StorageError<u64>> {
        Ok(self.inner.lock().vote)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<u64>>,
    ) -> Result<(), StorageError<u64>> {
        if let Some(worker) = &self.worker {
            let mut hs = self.inner.lock().hard_state();
            hs.committed = committed;
            worker
                .run(move |storage| storage.save_hard_state(&hs))
                .await
                .map_err(|e| {
                    StorageError::from_io_error(ErrorSubject::Vote, ErrorVerb::Write, e)
                })?;
        }
        self.inner.lock().committed = committed;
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
        let batch = if let Some(worker) = &self.worker {
            match worker
                .run(move |storage| {
                    storage.append_wal(&batch)?;
                    Ok(batch)
                })
                .await
            {
                Ok(batch) => batch,
                Err(err) => {
                    callback.log_io_completed(Err(io::Error::new(err.kind(), err.to_string())));
                    return Err(StorageError::from_io_error(
                        ErrorSubject::Logs,
                        ErrorVerb::Write,
                        err,
                    ));
                }
            }
        } else {
            batch
        };
        let mut guard = self.inner.lock();
        for entry in batch {
            guard.logs.insert(entry.log_id.index, entry);
        }
        drop(guard);
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        if let Some(worker) = &self.worker {
            worker
                .run(move |storage| storage.truncate_wal(log_id.index))
                .await
                .map_err(|e| {
                    StorageError::from_io_error(ErrorSubject::Logs, ErrorVerb::Delete, e)
                })?;
        }
        let removed = self.inner.lock().logs.split_off(&log_id.index);
        drop(removed);
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        if let Some(worker) = &self.worker {
            let (mut hs, tail) = {
                let guard = self.inner.lock();
                let tail: Vec<_> = guard
                    .logs
                    .range((Bound::Excluded(log_id.index), Bound::Unbounded))
                    .map(|(_, e)| e.clone())
                    .collect();
                (guard.hard_state(), tail)
            };
            hs.last_purged_log_id = Some(log_id);
            worker
                .run(move |storage| {
                    storage.purge_wal(log_id, &tail)?;
                    storage.save_hard_state(&hs)
                })
                .await
                .map_err(|e| {
                    StorageError::from_io_error(ErrorSubject::Logs, ErrorVerb::Delete, e)
                })?;
        }
        let mut guard = self.inner.lock();
        guard.last_purged_log_id = Some(log_id);
        let mut tail = guard.logs.split_off(&log_id.index);
        tail.remove(&log_id.index);
        let removed = std::mem::replace(&mut guard.logs, tail);
        drop(guard);
        drop(removed);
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
        let mut decoded = decode_core_snapshot(&stored.data)?;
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

async fn persist_snapshot(
    storage: Option<&Arc<RaftStorage>>,
    stored: &StoredSnapshot,
) -> io::Result<()> {
    if let Some(storage) = storage {
        let storage = Arc::clone(storage);
        let snapshot = stored.clone();
        tokio::task::spawn_blocking(move || storage.save_snapshot(&snapshot))
            .await
            .map_err(io::Error::other)??;
    }
    Ok(())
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

        let data = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(MAX_SNAPSHOT_BYTES as u64)
            .serialize(&core_snap)
            .map(Arc::new)
            .map_err(|e| {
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
        persist_snapshot(self.storage.as_ref(), &stored)
            .await
            .map_err(|e| {
                StorageError::from_io_error(
                    ErrorSubject::Snapshot(Some(meta.signature())),
                    ErrorVerb::Write,
                    e,
                )
            })?;
        self.shared.inner.write().current_snapshot = Some(stored);
        Ok(Snapshot {
            meta,
            snapshot: Box::new(SnapshotCursor::shared(data)),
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

    async fn begin_receiving_snapshot(&mut self) -> Result<Box<SnapshotCursor>, StorageError<u64>> {
        Ok(Box::new(SnapshotCursor::receive()))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, EmqxRaftNode>,
        snapshot: Box<SnapshotCursor>,
    ) -> Result<(), StorageError<u64>> {
        let data = snapshot.into_inner();
        let mut decoded = decode_core_snapshot(&data).map_err(|e| {
            StorageError::from_io_error(
                ErrorSubject::Snapshot(Some(meta.signature())),
                ErrorVerb::Read,
                e,
            )
        })?;
        sync_snapshot_state(&mut decoded);

        let stored = StoredSnapshot {
            meta: meta.clone(),
            data,
        };
        persist_snapshot(self.storage.as_ref(), &stored)
            .await
            .map_err(|e| {
                StorageError::from_io_error(
                    ErrorSubject::Snapshot(Some(meta.signature())),
                    ErrorVerb::Write,
                    e,
                )
            })?;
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
            snapshot: Box::new(SnapshotCursor::shared(Arc::clone(&s.data))),
        }))
    }
}

fn decode_core_snapshot(bytes: &[u8]) -> io::Result<CoreSnapshot> {
    #[derive(serde::Deserialize)]
    struct LegacySnapshot {
        #[serde(with = "super::state_machine::LegacyState")]
        state: CoreStateMachine,
        cluster_config: BTreeMap<String, String>,
    }

    let codec = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_SNAPSHOT_BYTES.min(bytes.len()) as u64);
    codec.deserialize(bytes).or_else(|err| {
        let old: LegacySnapshot = codec
            .deserialize(bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, err))?;
        Ok(CoreSnapshot {
            state: old.state,
            cluster_config: old.cluster_config,
        })
    })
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

#[tokio::test]
async fn durable_worker_is_fifo_and_joins_on_last_drop() {
    let dir = std::env::temp_dir().join(format!("relayx-raft-io-{}", std::process::id()));
    let disk = Arc::new(RaftStorage::open(&dir, false).unwrap());
    let recovered = disk.recover().unwrap();
    let mut store = EmqxLogStore::from_recovered(disk.clone(), recovered);
    assert!(EmqxLogStore::new_in_memory().worker.is_none());
    store
        .worker
        .as_ref()
        .unwrap()
        .run(|_| {
            assert_eq!(std::thread::current().name(), Some("relayx-raft-io"));
            Ok(())
        })
        .await
        .unwrap();
    let vote = Vote::new(2, 7);
    store.save_vote(&vote).await.unwrap();
    disk.set_fail_writes(true);
    assert!(store.save_vote(&Vote::new(3, 7)).await.is_err());
    assert_eq!(store.read_vote().await.unwrap(), Some(vote));
    drop(store);
    assert_eq!(Arc::strong_count(&disk), 1);
    drop(disk);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn restores_raft_snapshot_written_before_management_auth() {
    let mut state = CoreStateMachine::default();
    state.cluster_config.insert("limit".into(), "3".into());
    state.clients.insert("client".into(), "peer".into());
    // Each of the three new empty maps encodes as one fixed-width length.
    let mut old = bincode::serialize(&state).unwrap();
    old.truncate(old.len() - 3 * size_of::<u64>());
    old.extend(bincode::serialize(&state.cluster_config).unwrap());
    let restored = decode_core_snapshot(&old).unwrap();
    assert_eq!(restored.cluster_config, state.cluster_config);
    assert_eq!(restored.state, state);
    old.pop();
    assert!(decode_core_snapshot(&old).is_err());
}
