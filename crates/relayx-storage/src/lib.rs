//! Crash-safe Durable Storage Engine for `relayx`.
//!
//! Provides two production backends sharing a common [`StorageBackend`] trait:
//! - [`WalStorage`]: lightweight single-file JSON-lines WAL + atomic Snapshot (Phase 1 compatibility)
//! - [`SegmentedDurableStorage`]: EMQX Enterprise `emqx_ds_builtin_local`-style CRC32-checksummed
//!   segmented log engine with live in-memory index, group commit, automatic background compaction,
//!   and Durable Streams (persistent message queue with topic replay & per-session cursor checkpoints).
//!
//! Persists Retained Messages, Persistent Offline Sessions, Built-in Auth Users, ACL Rules,
//! Banned Entries, SQL Rules, Delayed Messages, Alarms, Audit Logs, Auto-Subscribe Rules,
//! Topic Rewrite Rules, Bridges, Gateways, and Durable Stream Cursors across restarts.

pub mod durable;
pub mod durable_timer;
pub mod file_transfer;
#[cfg(feature = "lsm")]
pub mod lsm;
pub mod session_store;
pub mod types;

pub use durable::{
    DurableStorageConfig, DurableStorageStats, SegmentedDurableStorage, StorageBackup, SyncMode,
};
pub use durable_timer::{
    DurableTimerConfig, DurableTimerStats, DurableTimerStore, TimerProperties, TimerRecord,
};
pub use file_transfer::{
    validate_file_id, CompletedFileInfo, FileTransferCompletedHook, FileTransferConfig,
    FileTransferError, FileTransferManager, FileTransferMeta, FileTransferStats,
};
#[cfg(feature = "lsm")]
pub use lsm::{
    LsmConfig, LsmDurableStore, LsmStats, LsmStreamInput, LsmStreamMeta, LsmStreamRecord,
};
pub use session_store::{
    ClientSessionMeta, DurableSessionConfig, DurableSessionStats, DurableSessionStore,
    SessionSpillMessage, StoredInflightPacket, StoredInflightPhase,
};
pub use types::*;

use parking_lot::Mutex;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

/// Pluggable durable storage backend trait supporting state WAL/Snapshot and Durable Streams.
pub trait StorageBackend: Send + Sync + 'static {
    /// Load a consistent point-in-time [`StorageSnapshot`] of all persisted broker state.
    fn load_snapshot(&self) -> io::Result<StorageSnapshot>;

    /// Append a single state mutation [`WalOp`] to durable storage.
    fn append(&self, op: &WalOp) -> io::Result<()>;

    /// Atomically replace persisted state with `snap` and compact obsolete WAL data.
    fn compact(&self, snap: &StorageSnapshot) -> io::Result<()>;

    /// Append a message into the durable message stream log, returning its assigned monotonic sequence number.
    fn append_stream_msg(&self, _msg: StreamMessage) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "durable streams require SegmentedDurableStorage",
        ))
    }

    /// Replay durable stream messages matching `topic_filter` with `timestamp_ms >= since_ts_ms`.
    fn replay_stream(
        &self,
        _topic_filter: &str,
        _since_ts_ms: u64,
        _limit: usize,
    ) -> io::Result<Vec<StreamMessage>> {
        Ok(Vec::new())
    }

    /// Replay durable stream messages matching `topic_filter` with `seq > after_seq`.
    fn replay_stream_from_seq(
        &self,
        _topic_filter: &str,
        _after_seq: u64,
        _limit: usize,
    ) -> io::Result<Vec<StreamMessage>> {
        Ok(Vec::new())
    }

    /// Persist a durable stream cursor checkpoint for a persistent session.
    fn checkpoint_stream_cursor(&self, cursor: StreamCursor) -> io::Result<()> {
        self.append(&WalOp::PutStreamCursor(cursor))
    }

    /// Lookup a persisted durable stream cursor for a session and topic filter.
    fn get_stream_cursor(
        &self,
        session_id: &str,
        topic_filter: &str,
    ) -> io::Result<Option<StreamCursor>> {
        let snap = self.load_snapshot()?;
        Ok(snap
            .stream_cursors
            .get(&StreamCursor::key(session_id, topic_filter))
            .cloned())
    }

    /// Export a CRC32-checksummed JSON backup of the current durable state (EMQX `/api/v5/backup` parity).
    fn export_backup_json(&self) -> io::Result<String> {
        let snap = self.load_snapshot()?;
        StorageBackup::from_snapshot(snap).to_json()
    }

    /// Restore durable state atomically from a JSON backup exported by [`Self::export_backup_json`].
    fn import_backup_json(&self, json: &str) -> io::Result<StorageSnapshot> {
        let mut snap = StorageBackup::parse_and_verify(json)?;
        snap.normalize_stream_cursors();
        self.compact(&snap)?;
        Ok(snap)
    }
}

/// Pure-Rust crash-safe JSON-lines WAL + atomic rename Snapshot storage engine (legacy compatible).
pub struct WalStorage {
    dir: PathBuf,
    wal_path: PathBuf,
    snap_path: PathBuf,
    state: Mutex<WalWriterState>,
}

struct WalWriterState {
    file: File,
    ops_since_compact: usize,
}

impl WalStorage {
    /// Open or initialize a JSON-lines WAL + snapshot directory at `dir`.
    pub fn open<P: AsRef<Path>>(dir: P) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let wal_path = dir.join("state.wal");
        let snap_path = dir.join("state.snap.json");
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&wal_path)?;
        Ok(Self {
            dir,
            wal_path,
            snap_path,
            state: Mutex::new(WalWriterState {
                file,
                ops_since_compact: 0,
            }),
        })
    }

    /// Return the root directory backing this WAL storage instance.
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl StorageBackend for WalStorage {
    fn load_snapshot(&self) -> io::Result<StorageSnapshot> {
        let mut snap = if self.snap_path.exists() {
            let data = fs::read(&self.snap_path)?;
            serde_json::from_slice(&data).unwrap_or_default()
        } else {
            StorageSnapshot::default()
        };

        snap.normalize_stream_cursors();
        if self.wal_path.exists() {
            let file = File::open(&self.wal_path)?;
            let reader = BufReader::new(file);
            for line in reader.lines() {
                let Ok(line) = line else { break };
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(op) = serde_json::from_str::<WalOp>(&line) {
                    apply_wal_op(&mut snap, op);
                }
            }
        }
        Ok(snap)
    }

    fn append(&self, op: &WalOp) -> io::Result<()> {
        let mut line =
            serde_json::to_string(op).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        line.push('\n');
        let mut guard = self.state.lock();
        guard.file.write_all(line.as_bytes())?;
        guard.file.flush()?;
        guard.ops_since_compact += 1;
        Ok(())
    }

    fn compact(&self, snap: &StorageSnapshot) -> io::Result<()> {
        let mut guard = self.state.lock();
        let tmp = self.dir.join("state.snap.json.tmp");
        let bytes =
            serde_json::to_vec(snap).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp, &bytes)?;
        fs::rename(&tmp, &self.snap_path)?;
        // Truncate WAL after atomic snapshot replacement
        guard.file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.wal_path)?;
        guard.ops_since_compact = 0;
        Ok(())
    }
}

/// Optional capabilities compiled into this crate.
pub fn compiled_features() -> &'static [&'static str] {
    &[
        #[cfg(feature = "lsm")]
        "lsm",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wal_persistence_and_compact() {
        let dir = std::env::temp_dir().join(format!("relayx-wal-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = WalStorage::open(&dir).unwrap();
        store
            .append(&WalOp::PutRetained(StoredRetained {
                topic: "a/b".into(),
                payload: b"hello".to_vec(),
                qos: 1,
                message_expiry_interval: None,
                content_type: None,
                stored_at_ms: 1000,
            }))
            .unwrap();
        store
            .append(&WalOp::PutDelayed(StoredDelayed {
                id: "d1".into(),
                topic: "delayed/test".into(),
                payload: b"later".to_vec(),
                qos: 1,
                retain: false,
                publish_at_ms: 5000,
                created_at_ms: 1000,
                username: None,
                from_client_id: Some("c1".into()),
            }))
            .unwrap();
        let snap = store.load_snapshot().unwrap();
        assert_eq!(snap.retained.len(), 1);
        assert_eq!(snap.delayed.len(), 1);
        store.compact(&snap).unwrap();

        let store2 = WalStorage::open(&dir).unwrap();
        let snap2 = store2.load_snapshot().unwrap();
        assert_eq!(snap2.retained["a/b"].payload, b"hello");
        assert_eq!(snap2.delayed["d1"].topic, "delayed/test");
        let _ = fs::remove_dir_all(&dir);
    }
}
