//! Session and timer snapshots. A bounded wakeup channel coalesces requests
//! without making a publisher wait for the compactor or its filesystem writes.

use super::{now_ms, wal, SyncMode, WalWriteState};
use parking_lot::{Mutex, MutexGuard};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};

pub(crate) struct StoreWriter {
    pub(crate) writer: WalWriteState,
    ops_since_compact: u64,
}

struct SnapshotState<T> {
    dir: PathBuf,
    prefix: &'static str,
    name: &'static str,
    mode: SyncMode,
    threshold: u64,
    records: Box<dyn Fn() -> Vec<T> + Send + Sync>,
    wal: Mutex<StoreWriter>,
    compact_lock: Mutex<()>,
    completed: AtomicU64,
    last_sync_ms: AtomicU64,
}

impl<T: serde::Serialize> SnapshotState<T> {
    fn compact(&self, automatic: bool) -> io::Result<()> {
        let _guard = self.compact_lock.lock();
        if automatic && self.wal.lock().ops_since_compact < self.threshold {
            return Ok(());
        }
        let tmp = self.dir.join(format!("{}.tmp", self.name));
        let file = File::create(&tmp)?;
        let (cut, records, count) = {
            let mut wal = self.wal.lock();
            let records = (self.records)();
            let cut = wal.writer.active.segment_id;
            // Seal the cut before releasing the writer. A crash or failed
            // install leaves the old snapshot and its full WAL chain intact.
            wal.writer
                .active
                .rotate(&self.dir, self.prefix, self.mode, &self.last_sync_ms)?;
            wal.writer.closed_segment_ids.push(cut);
            (cut, records, wal.ops_since_compact)
        };
        wal::write_snapshot(file, &records, cut, self.mode)?;
        fs::rename(tmp, self.dir.join(self.name))?;
        let obsolete: Vec<_> = {
            let mut wal = self.wal.lock();
            wal.ops_since_compact -= count;
            let closed = &mut wal.writer.closed_segment_ids;
            let end = closed.partition_point(|id| *id <= cut);
            closed.drain(..end).collect()
        };
        for id in obsolete {
            let _ = fs::remove_file(wal::segment_path(&self.dir, self.prefix, id));
        }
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
            wal: Mutex::new(StoreWriter {
                writer,
                ops_since_compact: 0,
            }),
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

    pub(crate) fn lock(&self) -> MutexGuard<'_, StoreWriter> {
        self.state.wal.lock()
    }

    // The caller keeps the WAL guard until it has applied the mutation
    // in memory, so a woken compactor always sees a consistent prefix.
    pub(crate) fn append(
        &self,
        wal: &mut StoreWriter,
        op: &impl serde::Serialize,
        limit: u64,
    ) -> io::Result<()> {
        let raw =
            serde_json::to_vec(op).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let frame = wal::encode_frame(wal::KIND_WAL_OP, &raw)?;
        wal.writer.append(
            &self.state.dir,
            self.state.prefix,
            &frame,
            limit.max(1024),
            self.state.mode,
            &self.state.last_sync_ms,
        )?;
        wal.ops_since_compact += 1;
        if let Some(wake) = &self.wake {
            // A failed snapshot should retry at the next threshold, never
            // on every single append while the filesystem is unhealthy.
            if wal.ops_since_compact.is_multiple_of(self.state.threshold) {
                let _ = wake.try_send(());
            }
        }
        Ok(())
    }

    pub(crate) fn compact(&self) -> io::Result<()> {
        self.state.compact(false)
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
            if let Err(err) = self.state.wal.lock().writer.active.file.sync_data() {
                tracing::warn!(%err, "Failed to sync final WAL segment");
            }
        }
    }
}
