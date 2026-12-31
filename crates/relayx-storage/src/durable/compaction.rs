//! Session and timer snapshots. A bounded wakeup channel coalesces requests
//! without making a publisher wait for the compactor or its filesystem writes.

use super::{now_ms, wal, SyncMode, WalWriteState};
use parking_lot::{Mutex, MutexGuard};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};

struct SnapshotState<T> {
    dir: PathBuf,
    prefix: &'static str,
    name: &'static str,
    mode: SyncMode,
    threshold: u64,
    records: Box<dyn Fn() -> Vec<T> + Send + Sync>,
    wal: Mutex<WalWriteState>,
    ops_since_compact: AtomicU64,
    compaction_failures: AtomicU64,
    compact_lock: Mutex<()>,
    completed: AtomicU64,
    last_sync_ms: AtomicU64,
}

impl<T: serde::Serialize> SnapshotState<T> {
    fn compact(&self, automatic: bool) -> io::Result<()> {
        let _guard = self.compact_lock.lock();
        if automatic && self.ops_since_compact.load(Ordering::Relaxed) < self.threshold {
            return Ok(());
        }
        wal::compact_wal(
            &self.dir,
            self.prefix,
            self.name,
            self.mode,
            &self.wal,
            &self.ops_since_compact,
            &self.last_sync_ms,
            &self.records,
        )
        .inspect_err(|_| {
            self.compaction_failures.fetch_add(1, Ordering::Relaxed);
        })?;
        self.completed.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

pub(crate) struct StoreWal<T> {
    state: Arc<SnapshotState<T>>,
    wake: Option<mpsc::SyncSender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl<T: serde::Serialize + 'static> StoreWal<T> {
    pub(crate) fn new(
        dir: &Path,
        prefix: &'static str,
        name: &'static str,
        writer: WalWriteState,
        mode: SyncMode,
        threshold: u64,
        records: impl Fn() -> Vec<T> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let state = Arc::new(SnapshotState {
            dir: dir.to_owned(),
            prefix,
            name,
            mode,
            threshold,
            records: Box::new(records),
            wal: Mutex::new(writer),
            ops_since_compact: AtomicU64::new(0),
            compaction_failures: AtomicU64::new(0),
            compact_lock: Mutex::new(()),
            completed: AtomicU64::new(0),
            last_sync_ms: AtomicU64::new(now_ms()),
        });
        let mut store = Self {
            state,
            wake: None,
            worker: None,
        };
        if threshold > 0 {
            let (tx, rx) = mpsc::sync_channel(1);
            let state = store.state.clone();
            store.worker = Some(
                thread::Builder::new()
                    .name(format!("relayx-{prefix}compact"))
                    .spawn(move || {
                        while rx.recv().is_ok() {
                            if let Err(err) = state.compact(true) {
                                tracing::warn!(%err, name, "Background snapshot failed");
                            }
                        }
                    })?,
            );
            store.wake = Some(tx);
        }
        Ok(store)
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, WalWriteState> {
        self.state.wal.lock()
    }

    // The caller keeps the WAL guard until it has applied the mutation
    // in memory, so a woken compactor always sees a consistent prefix.
    pub(crate) fn append(
        &self,
        wal: &mut WalWriteState,
        op: &impl serde::Serialize,
        limit: u64,
    ) -> io::Result<()> {
        let raw =
            serde_json::to_vec(op).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let frame = wal::encode_frame(wal::KIND_WAL_OP, &raw)?;
        wal.append(
            &self.state.dir,
            self.state.prefix,
            &frame,
            limit.max(1024),
            self.state.mode,
            &self.state.last_sync_ms,
        )?;
        let count = self.state.ops_since_compact.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(wake) = &self.wake {
            // A failed snapshot should retry at the next threshold, never
            // on every single append while the filesystem is unhealthy.
            if count.is_multiple_of(self.state.threshold) {
                let _ = wake.try_send(());
            }
        }
        Ok(())
    }

    pub(crate) fn compact(&self) -> io::Result<()> {
        self.state.compact(false)
    }

    pub(crate) fn compaction_failures(&self) -> u64 {
        self.state.compaction_failures.load(Ordering::Relaxed)
    }

    pub(crate) fn completed(&self) -> u64 {
        self.state.completed.load(Ordering::Relaxed)
    }
}

impl<T> Drop for StoreWal<T> {
    fn drop(&mut self) {
        self.wake.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        if matches!(self.state.mode, SyncMode::PeriodicMs(_)) {
            if let Err(err) = self.state.wal.lock().active.file.sync_data() {
                tracing::warn!(%err, "Failed to sync final WAL segment");
            }
        }
    }
}
