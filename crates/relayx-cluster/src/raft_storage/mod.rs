//! Crash-safe OpenRaft WAL, HardState, and Snapshot persistence (`src/raft_storage/`).
//!
//! Guarantees Raft §5.2 crash safety on disk for `openraft 0.9`:
//! - HardState (`vote`, `committed`, `last_purged_log_id`): CRC32-framed atomic `.tmp` + `sync_all` + rename
//!   persisted BEFORE acknowledging votes or purges.
//! - Raft Log WAL (`raft.wal`): append-only CRC32-checksummed framed records (`Append`, `Truncate`, `Purge`)
//!   handling OpenRaft's 0-based log indices with automatic torn-tail detection & truncation on recovery.
//! - Raft Snapshot (`raft.snap`): CRC32-framed atomic `.tmp` + `sync_all` + rename, serialized by
//!   `compact_lock`, followed by atomic WAL rewrite on log purge so disk usage stays bounded.

use crate::raft::{EmqxRaftNode, EmqxTypeConfig};
use openraft::{Entry, LogId, SnapshotMeta, Vote};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const HARDSTATE_MAGIC: [u8; 4] = *b"ORHS";
const WAL_MAGIC: [u8; 4] = *b"ORWL";
const SNAP_MAGIC: [u8; 4] = *b"ORSN";
const FORMAT_VERSION: u8 = 2;
const MAX_WAL_RECORD_BYTES: usize = 64 * 1024 * 1024;
const MAX_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;

/// Durable OpenRaft hard state written atomically to `raft.hardstate`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaftHardState {
    /// Highest OpenRaft vote accepted by this node (`term`, `node_id`, `committed`).
    pub vote: Option<Vote<u64>>,
    /// Highest committed OpenRaft log ID durably recorded.
    pub committed: Option<LogId<u64>>,
    /// Highest purged OpenRaft log ID durably recorded.
    pub last_purged_log_id: Option<LogId<u64>>,
}

/// Persisted OpenRaft snapshot envelope written atomically to `raft.snap`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSnapshot {
    /// OpenRaft snapshot metadata (`last_log_id`, `last_membership`, `snapshot_id`).
    pub meta: SnapshotMeta<u64, EmqxRaftNode>,
    /// Bincode-serialized [`crate::raft::CoreSnapshot`] bytes.
    pub data: Vec<u8>,
}

/// Framed WAL record capturing OpenRaft log appends, conflict truncations, and log purges.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum WalRecord {
    Append(Vec<Entry<EmqxTypeConfig>>),
    Truncate { from_index: u64 },
    Purge { upto: LogId<u64> },
}

/// Complete OpenRaft storage state recovered from disk on node restart.
#[derive(Debug, Clone, Default)]
pub struct RecoveredRaftState {
    /// Recovered durable hard state (`raft.hardstate`), if present.
    pub hard_state: Option<RaftHardState>,
    /// Recovered OpenRaft snapshot (`raft.snap`), if present.
    pub snapshot: Option<StoredSnapshot>,
    /// Highest purged log ID recovered across hard state and WAL records.
    pub last_purged_log_id: Option<LogId<u64>>,
    /// Live log entries strictly after `last_purged_log_id`, ordered by ascending index.
    pub entries: BTreeMap<u64, Entry<EmqxTypeConfig>>,
    /// Number of corrupt/partial trailing WAL bytes truncated during crash recovery.
    pub truncated_tail_bytes: u64,
}

struct WalWriterState {
    file: Option<File>,
}

struct RecoveredWal {
    entries: BTreeMap<u64, Entry<EmqxTypeConfig>>,
    last_purged_log_id: Option<LogId<u64>>,
    valid_len: u64,
    truncated_tail_bytes: u64,
}

/// Crash-safe durable persistence backend for an OpenRaft Core node.
pub struct RaftStorage {
    dir: PathBuf,
    hardstate_path: PathBuf,
    wal_path: PathBuf,
    snap_path: PathBuf,
    fsync: bool,
    hardstate_lock: Mutex<()>,
    wal_lock: Mutex<WalWriterState>,
    compact_lock: Mutex<()>,
    persisted_term: AtomicU64,
    snapshot_index: AtomicU64,
    wal_bytes: AtomicU64,
    #[cfg(test)]
    fail_writes: std::sync::atomic::AtomicBool,
}

impl RaftStorage {
    /// Open or initialize a Raft persistence directory, reconciling any crashed `.tmp` files.
    pub fn open<P: AsRef<Path>>(dir: P, fsync: bool) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let hardstate_path = dir.join("raft.hardstate");
        let wal_path = dir.join("raft.wal");
        let snap_path = dir.join("raft.snap");

        reconcile_versioned_tmp::<RaftHardState>(
            &dir.join("raft.hardstate.tmp"),
            &hardstate_path,
            HARDSTATE_MAGIC,
            MAX_WAL_RECORD_BYTES,
        )?;
        reconcile_versioned_tmp::<StoredSnapshot>(
            &dir.join("raft.snap.tmp"),
            &snap_path,
            SNAP_MAGIC,
            MAX_SNAPSHOT_BYTES,
        )?;
        reconcile_wal_tmp(&dir.join("raft.wal.tmp"), &wal_path)?;

        Ok(Self {
            dir,
            hardstate_path,
            wal_path,
            snap_path,
            fsync,
            hardstate_lock: Mutex::new(()),
            wal_lock: Mutex::new(WalWriterState { file: None }),
            compact_lock: Mutex::new(()),
            persisted_term: AtomicU64::new(0),
            snapshot_index: AtomicU64::new(0),
            wal_bytes: AtomicU64::new(0),
            #[cfg(test)]
            fail_writes: std::sync::atomic::AtomicBool::new(false),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_fail_writes(&self, fail: bool) {
        self.fail_writes.store(fail, Ordering::SeqCst);
    }

    fn check_write_fault(&self) -> io::Result<()> {
        #[cfg(test)]
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "injected Raft storage write failure (simulated ENOSPC)",
            ));
        }
        Ok(())
    }

    /// Directory path backing this persistent Raft storage instance.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Last durably persisted Raft term written to `raft.hardstate`.
    pub fn persisted_term(&self) -> u64 {
        self.persisted_term.load(Ordering::Acquire)
    }

    /// Last log index durably compacted into `raft.snap` (`0` if none yet).
    pub fn snapshot_index(&self) -> u64 {
        self.snapshot_index.load(Ordering::Acquire)
    }

    /// Current byte size of the on-disk Raft write-ahead log (`raft.wal`).
    pub fn wal_bytes(&self) -> u64 {
        self.wal_bytes.load(Ordering::Acquire)
    }

    /// Recover hardstate, snapshot, and CRC32-verified WAL entries (truncating any torn tail).
    pub fn recover(&self) -> io::Result<RecoveredRaftState> {
        let hard_state = self.load_hard_state()?;
        if let Some(ref hs) = hard_state {
            if let Some(v) = hs.vote {
                self.persisted_term
                    .store(v.leader_id.term, Ordering::Release);
            }
        }

        let snapshot = self.load_snapshot()?;
        let snap_idx = snapshot
            .as_ref()
            .and_then(|s| s.meta.last_log_id.map(|id| id.index))
            .unwrap_or(0);
        self.snapshot_index.store(snap_idx, Ordering::Release);

        let initial_purged = hard_state.as_ref().and_then(|h| h.last_purged_log_id);
        let mut wal_guard = self.wal_lock.lock();
        let wal = self.recover_wal_entries(initial_purged)?;

        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.wal_path)?;
        if wal.truncated_tail_bytes > 0 {
            tracing::warn!(
                "Raft WAL torn tail detected at {} (truncated {} corrupt trailing bytes)",
                self.wal_path.display(),
                wal.truncated_tail_bytes
            );
            file.set_len(wal.valid_len)?;
            if self.fsync {
                file.sync_all()?;
            }
        }
        file.seek(SeekFrom::End(0))?;
        self.wal_bytes.store(wal.valid_len, Ordering::Release);
        wal_guard.file = Some(file);

        Ok(RecoveredRaftState {
            hard_state,
            snapshot,
            last_purged_log_id: wal.last_purged_log_id,
            entries: wal.entries,
            truncated_tail_bytes: wal.truncated_tail_bytes,
        })
    }

    /// Atomically persist OpenRaft hard state (`vote`, `committed`, `last_purged_log_id`).
    pub fn save_hard_state(&self, hs: &RaftHardState) -> io::Result<()> {
        self.check_write_fault()?;
        let _guard = self.hardstate_lock.lock();
        let payload =
            bincode::serialize(hs).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let framed = encode_versioned_frame(HARDSTATE_MAGIC, &payload);
        let tmp = self.dir.join("raft.hardstate.tmp");
        write_atomic_file(&tmp, &self.hardstate_path, &framed, self.fsync)?;
        if let Some(v) = hs.vote {
            self.persisted_term
                .store(v.leader_id.term, Ordering::Release);
        }
        Ok(())
    }

    /// Append a batch of OpenRaft log entries durably to `raft.wal`.
    pub fn append_wal(&self, entries: &[Entry<EmqxTypeConfig>]) -> io::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        self.write_wal_record(&WalRecord::Append(entries.to_vec()))
    }

    /// Record a conflict truncation deleting all log entries with `index >= from_index`.
    pub fn truncate_wal(&self, from_index: u64) -> io::Result<()> {
        self.write_wal_record(&WalRecord::Truncate { from_index })
    }

    /// Atomically persist an OpenRaft snapshot to `raft.snap`.
    pub fn save_snapshot(&self, snapshot: &StoredSnapshot) -> io::Result<()> {
        self.check_write_fault()?;
        let _compact_guard = self.compact_lock.lock();
        let payload = bincode::serialize(snapshot)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let framed = encode_versioned_frame(SNAP_MAGIC, &payload);
        let tmp = self.dir.join("raft.snap.tmp");
        write_atomic_file(&tmp, &self.snap_path, &framed, self.fsync)?;
        let idx = snapshot.meta.last_log_id.map(|id| id.index).unwrap_or(0);
        self.snapshot_index.store(idx, Ordering::Release);
        Ok(())
    }

    /// Atomically rewrite `raft.wal` after an OpenRaft log purge, keeping only `remaining_entries`
    /// strictly after `upto.index` plus a durable `Purge` marker.
    pub fn purge_wal(
        &self,
        upto: LogId<u64>,
        remaining_entries: &[Entry<EmqxTypeConfig>],
    ) -> io::Result<()> {
        self.check_write_fault()?;
        let _compact_guard = self.compact_lock.lock();

        let mut new_wal_bytes = Vec::new();
        let purge_payload = bincode::serialize(&WalRecord::Purge { upto })
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        new_wal_bytes.extend_from_slice(&encode_wal_frame(&purge_payload));

        let tail: Vec<Entry<EmqxTypeConfig>> = remaining_entries
            .iter()
            .filter(|e| e.log_id.index > upto.index)
            .cloned()
            .collect();
        if !tail.is_empty() {
            let payload = bincode::serialize(&WalRecord::Append(tail))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            new_wal_bytes.extend_from_slice(&encode_wal_frame(&payload));
        }

        let mut wal_guard = self.wal_lock.lock();
        wal_guard.file = None;
        let wal_tmp = self.dir.join("raft.wal.tmp");
        write_atomic_file(&wal_tmp, &self.wal_path, &new_wal_bytes, self.fsync)?;

        let mut reopened = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)?;
        reopened.seek(SeekFrom::End(0))?;
        self.wal_bytes
            .store(new_wal_bytes.len() as u64, Ordering::Release);
        wal_guard.file = Some(reopened);
        Ok(())
    }

    fn write_wal_record(&self, rec: &WalRecord) -> io::Result<()> {
        self.check_write_fault()?;
        let payload =
            bincode::serialize(rec).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let encoded = encode_wal_frame(&payload);

        let mut wal_guard = self.wal_lock.lock();
        if wal_guard.file.is_none() {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.wal_path)?;
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            self.wal_bytes.store(len, Ordering::Release);
            f.seek(SeekFrom::End(0))?;
            wal_guard.file = Some(f);
        }
        let Some(file) = wal_guard.file.as_mut() else {
            return Err(io::Error::other("WAL handle missing after open"));
        };
        file.write_all(&encoded)?;
        if self.fsync {
            file.sync_all()?;
        } else {
            file.flush()?;
        }
        self.wal_bytes
            .fetch_add(encoded.len() as u64, Ordering::Release);
        Ok(())
    }

    fn load_hard_state(&self) -> io::Result<Option<RaftHardState>> {
        if !self.hardstate_path.exists() {
            return Ok(None);
        }
        let data = fs::read(&self.hardstate_path)?;
        if data.is_empty() {
            return Ok(None);
        }
        let payload = decode_versioned_frame(&data, HARDSTATE_MAGIC, MAX_WAL_RECORD_BYTES)?;
        let hs = bincode::deserialize(payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Some(hs))
    }

    fn load_snapshot(&self) -> io::Result<Option<StoredSnapshot>> {
        if !self.snap_path.exists() {
            return Ok(None);
        }
        let data = fs::read(&self.snap_path)?;
        if data.is_empty() {
            return Ok(None);
        }
        let payload = decode_versioned_frame(&data, SNAP_MAGIC, MAX_SNAPSHOT_BYTES)?;
        let snap = bincode::deserialize(payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Some(snap))
    }

    fn recover_wal_entries(&self, initial_purged: Option<LogId<u64>>) -> io::Result<RecoveredWal> {
        if !self.wal_path.exists() {
            return Ok(RecoveredWal {
                entries: BTreeMap::new(),
                last_purged_log_id: initial_purged,
                valid_len: 0,
                truncated_tail_bytes: 0,
            });
        }
        let mut f = File::open(&self.wal_path)?;
        let mut data = Vec::new();
        f.read_to_end(&mut data)?;

        let total_len = data.len();
        let mut offset = 0usize;
        let mut purged = initial_purged;
        let mut entries: BTreeMap<u64, Entry<EmqxTypeConfig>> = BTreeMap::new();

        while let Some((rec, next_offset)) = decode_next_wal_record(&data, offset) {
            match rec {
                WalRecord::Truncate { from_index } => {
                    entries.split_off(&from_index);
                }
                WalRecord::Purge { upto } => {
                    if purged.is_none_or(|p| upto.index >= p.index) {
                        purged = Some(upto);
                    }
                    entries.retain(|&idx, _| idx > upto.index);
                }
                WalRecord::Append(batch) => {
                    for e in batch {
                        if purged.is_some_and(|p| e.log_id.index <= p.index) {
                            continue;
                        }
                        entries.insert(e.log_id.index, e);
                    }
                }
            }
            offset = next_offset;
        }

        Ok(RecoveredWal {
            entries,
            last_purged_log_id: purged,
            valid_len: offset as u64,
            truncated_tail_bytes: (total_len - offset) as u64,
        })
    }
}

fn decode_next_wal_record(data: &[u8], offset: usize) -> Option<(WalRecord, usize)> {
    let total_len = data.len();
    if total_len.saturating_sub(offset) < 12 || data[offset..offset + 4] != WAL_MAGIC {
        return None;
    }
    let len = u32::from_be_bytes([
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ]) as usize;
    let expected_crc = u32::from_be_bytes([
        data[offset + 8],
        data[offset + 9],
        data[offset + 10],
        data[offset + 11],
    ]);
    if len == 0 || len > MAX_WAL_RECORD_BYTES {
        return None;
    }
    let payload_end = offset.checked_add(12)?.checked_add(len)?;
    if payload_end > total_len {
        return None;
    }
    let payload = &data[offset + 12..payload_end];
    if crc32fast::hash(payload) != expected_crc {
        return None;
    }
    let rec = bincode::deserialize::<WalRecord>(payload).ok()?;
    Some((rec, payload_end))
}

fn encode_versioned_frame(magic: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let crc = crc32fast::hash(payload);
    let len = payload.len() as u32;
    let mut out = Vec::with_capacity(13 + payload.len());
    out.extend_from_slice(&magic);
    out.push(FORMAT_VERSION);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_versioned_frame(
    data: &[u8],
    expected_magic: [u8; 4],
    max_bytes: usize,
) -> io::Result<&[u8]> {
    if data.len() < 13 || data[0..4] != expected_magic || data[4] != FORMAT_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt Raft frame header or version mismatch",
        ));
    }
    let len = u32::from_be_bytes([data[5], data[6], data[7], data[8]]) as usize;
    let expected_crc = u32::from_be_bytes([data[9], data[10], data[11], data[12]]);
    if len == 0 || len > max_bytes || 13 + len != data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("corrupt Raft frame length {}", len),
        ));
    }
    let payload = &data[13..];
    if crc32fast::hash(payload) != expected_crc {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt Raft frame: CRC32 mismatch",
        ));
    }
    Ok(payload)
}

fn encode_wal_frame(payload: &[u8]) -> Vec<u8> {
    let crc = crc32fast::hash(payload);
    let len = payload.len() as u32;
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(&WAL_MAGIC);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn reconcile_versioned_tmp<T: for<'de> Deserialize<'de>>(
    tmp_path: &Path,
    final_path: &Path,
    expected_magic: [u8; 4],
    max_bytes: usize,
) -> io::Result<()> {
    if !tmp_path.exists() {
        return Ok(());
    }
    if final_path.exists() {
        let _ = fs::remove_file(tmp_path);
        return Ok(());
    }
    if let Ok(bytes) = fs::read(tmp_path) {
        if let Ok(payload) = decode_versioned_frame(&bytes, expected_magic, max_bytes) {
            if bincode::deserialize::<T>(payload).is_ok() {
                tracing::info!(
                    "Promoting CRC32-verified {} -> {} during Raft crash recovery",
                    tmp_path.display(),
                    final_path.display()
                );
                fs::rename(tmp_path, final_path)?;
                return Ok(());
            }
        }
    }
    let _ = fs::remove_file(tmp_path);
    Ok(())
}

fn reconcile_wal_tmp(wal_tmp: &Path, wal_path: &Path) -> io::Result<()> {
    if !wal_tmp.exists() {
        return Ok(());
    }
    if !wal_path.exists() {
        fs::rename(wal_tmp, wal_path)?;
    } else {
        let _ = fs::remove_file(wal_tmp);
    }
    Ok(())
}

fn write_atomic_file(
    tmp_path: &Path,
    final_path: &Path,
    bytes: &[u8],
    fsync: bool,
) -> io::Result<()> {
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(tmp_path)?;
        f.write_all(bytes)?;
        if fsync {
            f.sync_all()?;
        } else {
            f.flush()?;
        }
    }
    if let Err(e) = fs::rename(tmp_path, final_path) {
        if final_path.exists() {
            let _ = fs::remove_file(final_path);
            fs::rename(tmp_path, final_path).map_err(|_| e)?;
        } else {
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
