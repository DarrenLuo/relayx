//! Production Segmented Durable Storage Engine mirroring EMQX's `emqx_ds_builtin_local`.
//!
//! Architecture:
//! - **CRC32-checksummed binary log segments** (`wal-XXXXXXXX.seg` for state ops,
//!   `stream-XXXXXXXX.seg` for durable message streams) with automatic torn-tail recovery.
//! - **Live in-memory index**:
//!   - `RwLock<StorageSnapshot>` for instant state reads & snapshot persistence.
//!   - Topic-interned `StreamIndex` mapping `(topic_id, seq, timestamp_ms) -> (segment_id, offset, len)`
//!     for fast wildcard replay (`replay_stream`, `replay_stream_from_seq`, `replay_for_session`).
//! - **Group Commit**: coalesces concurrent writers into a single write+flush+fsync batch.
//! - **Automatic Background Compaction**: writes CRC32-verified atomic state snapshots, removes
//!   obsolete WAL segments, and enforces stream segment retention policies & disk quotas.

mod backup;
pub(crate) mod compaction;
mod recovery;
mod streams;
pub(crate) mod wal;

#[cfg(test)]
mod tests;

pub use backup::StorageBackup;

use crate::{StorageBackend, StorageSnapshot, StreamCursor, StreamMessage, WalOp};
use parking_lot::{Condvar, Mutex, RwLock};
use recovery::{
    maybe_trigger_compaction, recover_storage_dir, spawn_background_workers, CommitPayload,
    CommitTicket, PendingCommit,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use streams::{prune_stream_segments, read_stream_entries, write_stream_messages, StreamIndex};
use wal::{compact_inner, compute_dir_disk_bytes, encode_frame, write_wal_frames, KIND_WAL_OP};

/// Disk fsync durability mode for WAL and stream commits.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// Call `sync_data()` on every committed WAL/stream batch (strictest durability).
    #[default]
    Always,
    /// Flush to OS page cache immediately and issue `sync_data()` at most once every `N` ms.
    PeriodicMs(u64),
    /// Rely on OS page cache writeback (highest throughput, no explicit per-batch fsync).
    OsBuffered,
}

/// Configuration for [`SegmentedDurableStorage`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DurableStorageConfig {
    /// Maximum size of a single WAL or stream segment file before rotating (bytes).
    pub segment_max_bytes: u64,
    /// Number of WAL ops before triggering background compaction (0 = threshold disabled).
    pub compact_ops_threshold: usize,
    /// Periodic background compaction check interval in milliseconds (0 = timer disabled).
    pub compact_interval_ms: u64,
    /// Group commit coalescing window in milliseconds (0 = immediate synchronous commit).
    pub group_commit_interval_ms: u64,
    /// Maximum number of queued operations coalesced in a single group commit batch.
    pub group_commit_max_batch: usize,
    /// Legacy boolean fsync flag (kept for backward compatibility; overridden by `sync_mode` when non-default).
    pub sync_on_commit: bool,
    /// Explicit disk fsync policy (`Always`, `PeriodicMs(ms)`, `OsBuffered`).
    pub sync_mode: SyncMode,
    /// Maximum total bytes on disk across snapshot, WAL, and stream segments (default 1 GiB; 0 = unlimited).
    pub max_disk_bytes: u64,
    /// Stream retention TTL in milliseconds for sealed stream segments (0 = unlimited).
    pub stream_retention_ms: u64,
    /// Maximum number of retained closed stream segments (0 = unlimited).
    pub stream_retention_max_segments: usize,
    /// Legacy alias for `stream_retention_ms` (0 = unlimited).
    pub stream_retention_max_age_ms: u64,
    /// Spawn background compaction thread automatically on `open`.
    pub enable_background_compaction: bool,
}

impl Default for DurableStorageConfig {
    fn default() -> Self {
        Self {
            segment_max_bytes: 16 * 1024 * 1024,
            compact_ops_threshold: 10_000,
            compact_interval_ms: 30_000,
            group_commit_interval_ms: 2,
            group_commit_max_batch: 256,
            sync_on_commit: true,
            sync_mode: SyncMode::Always,
            max_disk_bytes: 1024 * 1024 * 1024,
            stream_retention_ms: 0,
            stream_retention_max_segments: 64,
            stream_retention_max_age_ms: 0,
            enable_background_compaction: true,
        }
    }
}

impl DurableStorageConfig {
    /// Resolve effective [`SyncMode`] preserving backward compatibility with `sync_on_commit = false`.
    pub fn effective_sync_mode(&self) -> SyncMode {
        if !self.sync_on_commit && self.sync_mode == SyncMode::Always {
            SyncMode::OsBuffered
        } else {
            self.sync_mode
        }
    }

    /// Resolve effective stream retention TTL in milliseconds.
    pub fn effective_stream_retention_ms(&self) -> u64 {
        if self.stream_retention_ms > 0 {
            self.stream_retention_ms
        } else {
            self.stream_retention_max_age_ms
        }
    }
}

/// Point-in-time diagnostics for [`SegmentedDurableStorage`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DurableStorageStats {
    /// Number of currently retained WAL segments (active + closed).
    pub wal_segment_count: usize,
    /// Sequence identifier of the active WAL segment file.
    pub wal_active_segment_id: u64,
    /// Number of WAL mutations written since the last snapshot compaction.
    pub wal_ops_since_compact: u64,
    /// Number of currently retained stream segments (active + closed).
    pub stream_segment_count: usize,
    /// Sequence identifier of the active stream segment file.
    pub stream_active_segment_id: u64,
    /// Total indexed durable stream messages currently available for replay.
    pub stream_message_count: usize,
    /// Next sequence number to be assigned on stream append.
    pub stream_next_seq: u64,
    /// Cumulative number of completed snapshot compactions.
    pub compactions_completed: u64,
    /// Cumulative number of committed WAL/stream batches.
    pub group_commit_batches: u64,
    /// Number of corrupted or torn-tail frames recovered and truncated on open.
    pub corrupted_frames_skipped: u64,
    /// Number of sealed stream segments evicted by retention or disk quota.
    pub evicted_segments: u64,
    /// Current disk usage in bytes across the storage directory.
    pub disk_used_bytes: u64,
    /// Configured hard disk quota ceiling in bytes (`0` = unlimited).
    pub max_disk_bytes: u64,
    /// Effective active disk fsync policy.
    pub sync_mode: SyncMode,
}

pub(crate) struct ActiveSegment {
    pub(crate) segment_id: u64,
    pub(crate) path: PathBuf,
    pub(crate) file: File,
    pub(crate) size_bytes: u64,
    pub(crate) poisoned: bool,
}

pub(crate) struct WalWriteState {
    pub(crate) active: ActiveSegment,
    pub(crate) closed_segment_ids: Vec<u64>,
}

struct StreamWriteState {
    active: ActiveSegment,
}

struct Inner {
    dir: PathBuf,
    config: DurableStorageConfig,
    snapshot: RwLock<StorageSnapshot>,
    wal_writer: Mutex<WalWriteState>,
    stream_writer: Mutex<StreamWriteState>,
    stream_index: RwLock<StreamIndex>,
    stream_next_seq: AtomicU64,
    wal_ops_since_compact: AtomicU64,
    compactions_completed: AtomicU64,
    compaction_failures: AtomicU64,
    group_commit_batches: AtomicU64,
    corrupted_frames_skipped: AtomicU64,
    evicted_segments: AtomicU64,
    last_wal_sync_ms: AtomicU64,
    last_stream_sync_ms: AtomicU64,
    shutdown: AtomicBool,
    commit_queue: Mutex<Vec<PendingCommit>>,
    commit_cvar: Condvar,
    compact_lock: Mutex<()>,
    compact_cvar: Condvar,
    compact_requested: AtomicBool,
    compact_exec_lock: Mutex<()>,
}

/// Production segmented durable storage engine (`emqx_ds_builtin_local` equivalent).
pub struct SegmentedDurableStorage {
    inner: Arc<Inner>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl SegmentedDurableStorage {
    /// Open (or initialize) a segmented durable storage directory with default configuration.
    pub fn open<P: AsRef<Path>>(dir: P) -> io::Result<Self> {
        Self::open_with_config(dir, DurableStorageConfig::default())
    }

    /// Open (or initialize) a segmented durable storage directory with custom configuration.
    pub fn open_with_config<P: AsRef<Path>>(
        dir: P,
        config: DurableStorageConfig,
    ) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let recovered = recover_storage_dir(&dir)?;
        let now = now_ms();
        let inner = Arc::new(Inner {
            dir,
            config: config.clone(),
            snapshot: RwLock::new(recovered.snapshot),
            wal_writer: Mutex::new(WalWriteState {
                active: recovered.active_wal,
                closed_segment_ids: recovered.closed_wal_ids,
            }),
            stream_writer: Mutex::new(StreamWriteState {
                active: recovered.active_stream,
            }),
            stream_index: RwLock::new(recovered.stream_index),
            stream_next_seq: AtomicU64::new(recovered.max_stream_seq + 1),
            wal_ops_since_compact: AtomicU64::new(recovered.wal_ops_replayed),
            compactions_completed: AtomicU64::new(0),
            compaction_failures: AtomicU64::new(0),
            group_commit_batches: AtomicU64::new(0),
            corrupted_frames_skipped: AtomicU64::new(recovered.corrupted_skipped),
            evicted_segments: AtomicU64::new(0),
            last_wal_sync_ms: AtomicU64::new(now),
            last_stream_sync_ms: AtomicU64::new(now),
            shutdown: AtomicBool::new(false),
            commit_queue: Mutex::new(Vec::new()),
            commit_cvar: Condvar::new(),
            compact_lock: Mutex::new(()),
            compact_cvar: Condvar::new(),
            compact_requested: AtomicBool::new(false),
            compact_exec_lock: Mutex::new(()),
        });

        let workers = spawn_background_workers(&inner, &config)?;
        Ok(Self {
            inner,
            workers: Mutex::new(workers),
        })
    }

    /// Return the root directory backing this storage engine.
    pub fn dir(&self) -> &Path {
        &self.inner.dir
    }

    /// Return the active [`DurableStorageConfig`].
    pub fn config(&self) -> &DurableStorageConfig {
        &self.inner.config
    }

    /// Return storage diagnostics (segment counts, message counts, compactions, group commits).
    pub fn stats(&self) -> DurableStorageStats {
        let wal = self.inner.wal_writer.lock();
        let wal_segment_count = wal.closed_segment_ids.len() + 1;
        let wal_active_segment_id = wal.active.segment_id;
        drop(wal);

        let stream_active_segment_id = self.inner.stream_writer.lock().active.segment_id;
        let sidx = self.inner.stream_index.read();
        let stream_segment_count = sidx.segments.len().max(1);
        let stream_message_count = sidx.entries.len();
        drop(sidx);

        DurableStorageStats {
            wal_segment_count,
            wal_active_segment_id,
            wal_ops_since_compact: self.inner.wal_ops_since_compact.load(Ordering::Relaxed),
            stream_segment_count,
            stream_active_segment_id,
            stream_message_count,
            stream_next_seq: self.inner.stream_next_seq.load(Ordering::Relaxed),
            compactions_completed: self.inner.compactions_completed.load(Ordering::Relaxed),
            group_commit_batches: self.inner.group_commit_batches.load(Ordering::Relaxed),
            corrupted_frames_skipped: self.inner.corrupted_frames_skipped.load(Ordering::Relaxed),
            evicted_segments: self.inner.evicted_segments.load(Ordering::Relaxed),
            disk_used_bytes: compute_dir_disk_bytes(&self.inner.dir),
            max_disk_bytes: self.inner.config.max_disk_bytes,
            sync_mode: self.inner.config.effective_sync_mode(),
        }
    }

    /// Number of failed automatic and manual compactions since opening this store.
    pub fn compaction_failures(&self) -> u64 {
        self.inner.compaction_failures.load(Ordering::Relaxed)
    }

    /// Return current total bytes used on disk by this storage directory.
    pub fn disk_used_bytes(&self) -> u64 {
        compute_dir_disk_bytes(&self.inner.dir)
    }

    /// Enforce stream TTL retention, max-segment cap, and `max_disk_bytes` quota immediately.
    /// Returns the number of sealed stream segments evicted.
    pub fn enforce_retention_and_quota(&self) -> u64 {
        prune_stream_segments(&self.inner)
    }

    /// Export a CRC32-verified online JSON backup of the full durable state.
    pub fn export_backup_json(&self) -> io::Result<String> {
        let snap = self.inner.snapshot.read().clone();
        StorageBackup::from_snapshot(snap).to_json()
    }

    /// Atomically import & persist a JSON backup produced by [`Self::export_backup_json`].
    pub fn import_backup_json(&self, json: &str) -> io::Result<StorageSnapshot> {
        StorageBackend::import_backup_json(self, json)
    }

    /// Atomically write a CRC32-verified backup snapshot file to `dest`, returning bytes written.
    pub fn export_snapshot_file<P: AsRef<Path>>(&self, dest: P) -> io::Result<u64> {
        let dest = dest.as_ref();
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let json = self.export_backup_json()?;
        let bytes = json.as_bytes();
        let tmp = PathBuf::from(format!("{}.tmp", dest.display()));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(bytes)?;
            f.flush()?;
            let _ = f.sync_all();
        }
        fs::rename(&tmp, dest)?;
        Ok(bytes.len() as u64)
    }

    /// Restore durable state atomically from a backup snapshot file written by [`Self::export_snapshot_file`].
    pub fn import_snapshot_file<P: AsRef<Path>>(&self, src: P) -> io::Result<StorageSnapshot> {
        let content = fs::read_to_string(src)?;
        self.import_backup_json(&content)
    }

    /// Trigger immediate synchronous compaction of state WAL segments and stream retention pruning.
    pub fn compact_now(&self) -> io::Result<()> {
        compact_inner(&self.inner, None)
    }

    /// Batch-append multiple messages into the durable stream with a single flush/sync.
    pub fn append_stream_batch(&self, msgs: Vec<StreamMessage>) -> io::Result<Vec<u64>> {
        if msgs.is_empty() {
            return Ok(Vec::new());
        }
        let seqs = write_stream_messages(&self.inner, msgs)?;
        self.inner
            .group_commit_batches
            .fetch_add(1, Ordering::Relaxed);
        Ok(seqs)
    }

    /// List all durable stream cursors belonging to `session_id`.
    pub fn list_stream_cursors(&self, session_id: &str) -> Vec<StreamCursor> {
        let snap = self.inner.snapshot.read();
        snap.stream_cursors
            .values()
            .filter(|c| c.session_id == session_id)
            .cloned()
            .collect()
    }

    /// Delete a durable stream cursor for a session + topic filter.
    pub fn delete_stream_cursor(&self, session_id: &str, topic_filter: &str) -> io::Result<()> {
        self.append(&WalOp::DelStreamCursor(StreamCursor::key(
            session_id,
            topic_filter,
        )))
    }

    /// Replay unread durable stream messages for `session_id` on `topic_filter` starting
    /// strictly after its last checkpointed cursor sequence (or from seq 0 if no cursor exists).
    pub fn replay_for_session(
        &self,
        session_id: &str,
        topic_filter: &str,
        limit: usize,
    ) -> io::Result<Vec<StreamMessage>> {
        let after_seq = self
            .get_stream_cursor(session_id, topic_filter)?
            .map(|c| c.last_seq)
            .unwrap_or(0);
        self.replay_stream_from_seq(topic_filter, after_seq, limit)
    }

    fn submit_commit(&self, payload: CommitPayload) -> io::Result<u64> {
        if self.inner.config.group_commit_interval_ms == 0 {
            let res = match payload {
                CommitPayload::Wal { op, frame } => {
                    write_wal_frames(&self.inner, vec![(op, frame)])?;
                    0
                }
                CommitPayload::Stream { msg } => {
                    let seqs = write_stream_messages(&self.inner, vec![msg])?;
                    seqs.first().copied().unwrap_or(0)
                }
            };
            self.inner
                .group_commit_batches
                .fetch_add(1, Ordering::Relaxed);
            maybe_trigger_compaction(&self.inner);
            return Ok(res);
        }

        let ticket = CommitTicket::new();
        {
            let mut q = self.inner.commit_queue.lock();
            q.push(PendingCommit {
                payload,
                ticket: Arc::clone(&ticket),
            });
            self.inner.commit_cvar.notify_one();
        }
        ticket.wait()
    }
}

impl Drop for SegmentedDurableStorage {
    fn drop(&mut self) {
        self.inner.shutdown.store(true, Ordering::Release);
        {
            let _g = self.inner.commit_queue.lock();
            self.inner.commit_cvar.notify_all();
        }
        {
            let _g = self.inner.compact_lock.lock();
            self.inner.compact_cvar.notify_all();
        }
        let handles: Vec<_> = self.workers.lock().drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
        if self.inner.config.effective_sync_mode() != SyncMode::OsBuffered {
            let _ = self.inner.wal_writer.lock().active.file.sync_data();
            let _ = self.inner.stream_writer.lock().active.file.sync_data();
        }
    }
}

impl StorageBackend for SegmentedDurableStorage {
    fn load_snapshot(&self) -> io::Result<StorageSnapshot> {
        Ok(self.inner.snapshot.read().clone())
    }

    fn append(&self, op: &WalOp) -> io::Result<()> {
        let payload =
            serde_json::to_vec(op).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let frame = encode_frame(KIND_WAL_OP, &payload)?;
        self.submit_commit(CommitPayload::Wal {
            op: op.clone(),
            frame,
        })?;
        Ok(())
    }

    fn compact(&self, snap: &StorageSnapshot) -> io::Result<()> {
        compact_inner(&self.inner, Some(snap))
    }

    fn append_stream_msg(&self, msg: StreamMessage) -> io::Result<u64> {
        self.submit_commit(CommitPayload::Stream { msg })
    }

    fn replay_stream(
        &self,
        topic_filter: &str,
        since_ts_ms: u64,
        limit: usize,
    ) -> io::Result<Vec<StreamMessage>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let to_read: Vec<(u64, u64, u32)> = {
            let idx = self.inner.stream_index.read();
            let topic_ids = idx.matching_topic_ids(topic_filter);
            if topic_ids.is_empty() {
                return Ok(Vec::new());
            }
            let mut matched = Vec::with_capacity(limit.min(1024));
            for entry in &idx.entries {
                if entry.timestamp_ms >= since_ts_ms && topic_ids.contains(&entry.topic_id) {
                    matched.push((entry.segment_id, entry.offset, entry.payload_len));
                    if matched.len() >= limit {
                        break;
                    }
                }
            }
            matched
        };

        read_stream_entries(&self.inner.dir, &to_read)
    }

    fn replay_stream_from_seq(
        &self,
        topic_filter: &str,
        after_seq: u64,
        limit: usize,
    ) -> io::Result<Vec<StreamMessage>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let to_read: Vec<(u64, u64, u32)> = {
            let idx = self.inner.stream_index.read();
            let topic_ids = idx.matching_topic_ids(topic_filter);
            if topic_ids.is_empty() {
                return Ok(Vec::new());
            }
            let start = idx.entries.partition_point(|e| e.seq <= after_seq);
            let mut matched = Vec::with_capacity(limit.min(1024));
            for entry in &idx.entries[start..] {
                if topic_ids.contains(&entry.topic_id) {
                    matched.push((entry.segment_id, entry.offset, entry.payload_len));
                    if matched.len() >= limit {
                        break;
                    }
                }
            }
            matched
        };

        read_stream_entries(&self.inner.dir, &to_read)
    }

    fn get_stream_cursor(
        &self,
        session_id: &str,
        topic_filter: &str,
    ) -> io::Result<Option<StreamCursor>> {
        let snap = self.inner.snapshot.read();
        Ok(snap
            .stream_cursors
            .get(&StreamCursor::key(session_id, topic_filter))
            .cloned())
    }
}

pub(super) fn now_ms() -> u64 {
    relayx_common::time::now_epoch_ms()
}
