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
use bincode::Options;
use openraft::{Entry, LogId, SnapshotMeta, Vote};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

mod arc_vec_u8 {
    use super::*;
    pub fn serialize<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Arc<Vec<u8>>, D::Error> {
        Vec::deserialize(de).map(Arc::new)
    }
}

const HARDSTATE_MAGIC: [u8; 4] = *b"ORHS";
const WAL_MAGIC: [u8; 4] = *b"ORWL";
const SNAP_MAGIC: [u8; 4] = *b"ORSN";
const FORMAT_VERSION: u8 = 2;
const MAX_WAL_RECORD_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;
const WAL_HEADER_BYTES: u64 = 12;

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
    #[serde(with = "arc_vec_u8")]
    pub data: Arc<Vec<u8>>,
}

/// Framed WAL record capturing OpenRaft log appends, conflict truncations, and log purges.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum WalRecord<'a> {
    // Borrow the caller's batch so even rejected appends need no deep copy.
    Append(Cow<'a, [Entry<EmqxTypeConfig>]>),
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
            fsync,
        )?;
        reconcile_versioned_tmp::<StoredSnapshot>(
            &dir.join("raft.snap.tmp"),
            &snap_path,
            SNAP_MAGIC,
            MAX_SNAPSHOT_BYTES,
            fsync,
        )?;
        reconcile_wal_tmp(&dir.join("raft.wal.tmp"), &wal_path, fsync)?;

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
        // Never truncate if the damaged suffix could contain a committed entry
        // that is not already covered by the snapshot or the retained log.
        if wal.truncated_tail_bytes > 0 {
            let covered = snapshot.as_ref().and_then(|s| s.meta.last_log_id);
            if let Some(id) = hard_state.as_ref().and_then(|hs| hs.committed) {
                if covered.is_none_or(|snap| snap.index < id.index)
                    && wal.entries.get(&id.index).is_none_or(|e| e.log_id != id)
                {
                    return Err(invalid_data("damaged Raft WAL contains committed entries"));
                }
            }
        }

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
        let payload = serialize_bounded(hs, MAX_WAL_RECORD_BYTES)?;
        let framed = encode_versioned_frame(HARDSTATE_MAGIC, &payload, MAX_WAL_RECORD_BYTES)?;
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
        self.write_wal_record(&WalRecord::Append(Cow::Borrowed(entries)))
    }

    /// Record a conflict truncation deleting all log entries with `index >= from_index`.
    pub fn truncate_wal(&self, from_index: u64) -> io::Result<()> {
        self.write_wal_record(&WalRecord::Truncate { from_index })
    }

    /// Atomically persist an OpenRaft snapshot to `raft.snap`.
    pub fn save_snapshot(&self, snapshot: &StoredSnapshot) -> io::Result<()> {
        self.check_write_fault()?;
        let _compact_guard = self.compact_lock.lock();
        if snapshot.data.len() > MAX_SNAPSHOT_BYTES {
            return Err(invalid_data("Raft snapshot exceeds size limit"));
        }
        let tmp = self.dir.join("raft.snap.tmp");
        if let Err(err) = write_snapshot(&tmp, snapshot, self.fsync)
            .and_then(|()| rename_atomic(&tmp, &self.snap_path, self.fsync))
        {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        let idx = snapshot.meta.last_log_id.map(|id| id.index).unwrap_or(0);
        self.snapshot_index.store(idx, Ordering::Release);
        Ok(())
    }

    /// Atomically rewrite `raft.wal` after an OpenRaft log purge, keeping only `remaining_entries`
    /// strictly after `upto.index` plus a durable `Purge` marker.
    pub fn purge_wal<'a>(
        &self,
        upto: LogId<u64>,
        remaining_entries: impl IntoIterator<Item = &'a Entry<EmqxTypeConfig>>,
    ) -> io::Result<()> {
        self.purge_wal_with_limit(upto, remaining_entries, MAX_WAL_RECORD_BYTES)
    }

    fn purge_wal_with_limit<'a>(
        &self,
        upto: LogId<u64>,
        remaining_entries: impl IntoIterator<Item = &'a Entry<EmqxTypeConfig>>,
        max_record_bytes: usize,
    ) -> io::Result<()> {
        self.check_write_fault()?;
        let _compact_guard = self.compact_lock.lock();

        let purge_payload = serialize_bounded(&WalRecord::Purge { upto }, max_record_bytes)?;
        let tmp = self.dir.join("raft.wal.tmp");
        let write_tmp = || -> io::Result<()> {
            let mut out = BufWriter::new(File::create(&tmp)?);
            out.write_all(&encode_wal_frame(&purge_payload)?)?;
            let tail = remaining_entries
                .into_iter()
                .filter(|e| e.log_id.index > upto.index);
            encode_chunked_append_frames(tail, max_record_bytes, &mut out)?;
            out.flush()?;
            if self.fsync {
                out.get_ref().sync_all()?;
            }
            Ok(())
        };
        if let Err(error) = write_tmp() {
            let _ = fs::remove_file(&tmp);
            return Err(error);
        }

        let mut wal_guard = self.wal_lock.lock();
        drop(wal_guard.file.take());
        let result = rename_atomic(&tmp, &self.wal_path, self.fsync);
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        let reopened = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)?;
        self.wal_bytes
            .store(reopened.metadata()?.len(), Ordering::Release);
        wal_guard.file = Some(reopened);
        result
    }

    fn write_wal_record(&self, rec: &WalRecord<'_>) -> io::Result<()> {
        self.check_write_fault()?;
        let payload = serialize_bounded(rec, MAX_WAL_RECORD_BYTES)?;
        let encoded = encode_wal_frame(&payload)?;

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
        let data = read_versioned_file(&self.hardstate_path, MAX_WAL_RECORD_BYTES)?;
        if data.is_empty() {
            return Ok(None);
        }
        let payload = decode_versioned_frame(&data, HARDSTATE_MAGIC, MAX_WAL_RECORD_BYTES)?;
        let hs = deserialize_bounded(payload, MAX_WAL_RECORD_BYTES)?;
        Ok(Some(hs))
    }

    fn load_snapshot(&self) -> io::Result<Option<StoredSnapshot>> {
        if !self.snap_path.exists() {
            return Ok(None);
        }
        let data = read_versioned_file(&self.snap_path, MAX_SNAPSHOT_BYTES)?;
        if data.is_empty() {
            return Ok(None);
        }
        let payload = decode_versioned_frame(&data, SNAP_MAGIC, MAX_SNAPSHOT_BYTES)?;
        let snap = deserialize_bounded(payload, MAX_SNAPSHOT_BYTES)?;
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
        let file = File::open(&self.wal_path)?;
        let total_len = file.metadata()?.len();
        let mut reader = BufReader::new(file);
        let mut offset = 0;
        let mut purged = initial_purged;
        let mut entries: BTreeMap<u64, Entry<EmqxTypeConfig>> = BTreeMap::new();

        while let WalDecodeStep::Record(rec, next_offset) =
            decode_next_wal_record(&mut reader, offset, total_len)?
        {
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
                    for e in batch.into_owned() {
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
            valid_len: offset,
            truncated_tail_bytes: total_len - offset,
        })
    }
}

fn invalid_data(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

pub(crate) fn deserialize_bounded<T: serde::de::DeserializeOwned>(
    payload: &[u8],
    max_bytes: usize,
) -> io::Result<T> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .with_limit(max_bytes.min(payload.len()) as u64)
        .deserialize_from(payload)
        .map_err(invalid_data)
}

struct CrcCountingWriter<'a> {
    out: &'a mut BufWriter<File>,
    crc: crc32fast::Hasher,
    len: u32,
}

impl Write for CrcCountingWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.out.write(bytes)?;
        self.crc.update(&bytes[..n]);
        self.len += n as u32;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

fn write_snapshot(tmp: &Path, snapshot: &StoredSnapshot, fsync: bool) -> io::Result<()> {
    let mut out = BufWriter::new(File::create(tmp)?);
    out.write_all(&[0; 13])?;
    let mut writer = CrcCountingWriter {
        out: &mut out,
        crc: crc32fast::Hasher::new(),
        len: 0,
    };
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_SNAPSHOT_BYTES as u64)
        .serialize_into(&mut writer, snapshot)
        .map_err(invalid_data)?;
    let len = writer.len;
    let crc = writer.crc.finalize();
    out.seek(SeekFrom::Start(0))?;
    out.write_all(&SNAP_MAGIC)?;
    out.write_all(&[FORMAT_VERSION])?;
    out.write_all(&len.to_be_bytes())?;
    out.write_all(&crc.to_be_bytes())?;
    out.flush()?;
    if fsync {
        out.get_ref().sync_all()?;
    }
    Ok(())
}

fn serialize_bounded(value: &impl Serialize, max_bytes: usize) -> io::Result<Vec<u8>> {
    // Preserve bincode::serialize's fixed-width format and check size before allocating.
    bincode::options()
        .with_fixint_encoding()
        .with_limit(max_bytes as u64)
        .serialize(value)
        .map_err(invalid_data)
}

fn encode_chunked_append_frames<'a>(
    entries: impl Iterator<Item = &'a Entry<EmqxTypeConfig>>,
    max_record_bytes: usize,
    output: &mut impl Write,
) -> io::Result<()> {
    // With fixed-width bincode the discriminant and vector count have constant size.
    let overhead =
        bincode::serialized_size(&WalRecord::Append(Cow::Borrowed(&[]))).map_err(invalid_data)?;
    let capacity = (max_record_bytes as u64)
        .checked_sub(overhead)
        .ok_or_else(|| invalid_data("WAL limit smaller than Append header"))?;
    let mut batch = Vec::new();
    let mut remaining = capacity;
    let mut flush = |batch| -> io::Result<()> {
        let payload = serialize_bounded(&WalRecord::Append(Cow::Owned(batch)), max_record_bytes)?;
        let len = checked_payload_len(&payload, MAX_WAL_RECORD_BYTES)?;
        output.write_all(&WAL_MAGIC)?;
        output.write_all(&len.to_be_bytes())?;
        output.write_all(&crc32fast::hash(&payload).to_be_bytes())?;
        output.write_all(&payload)?;
        Ok(())
    };
    for entry in entries {
        let size = bincode::serialized_size(entry).map_err(invalid_data)?;
        if size > capacity {
            return Err(invalid_data("single Raft entry exceeds WAL record limit"));
        }
        if size > remaining {
            flush(std::mem::take(&mut batch))?;
            remaining = capacity;
        }
        batch.push(entry.clone());
        remaining -= size;
    }
    if !batch.is_empty() {
        flush(batch)?;
    }
    Ok(())
}

enum WalDecodeStep {
    Record(WalRecord<'static>, u64),
    TornTail,
}

// A torn header gives us no trustworthy length. Look for a subsequent frame
// before discarding the suffix. Scan only on damage, with bounded memory.
fn damaged_wal_header(reader: &mut impl Read, mut remaining: u64) -> io::Result<WalDecodeStep> {
    let mut buf = [0; 8192];
    let header = WAL_HEADER_BYTES as usize;
    let mut pending = 0;
    while remaining >= WAL_HEADER_BYTES {
        let n = reader.read(&mut buf[pending..])?;
        if n == 0 {
            break;
        }
        let end = pending + n;
        for (offset, candidate) in buf[..end].windows(header).enumerate() {
            if !candidate.starts_with(&WAL_MAGIC) {
                continue;
            }
            let len = u32::from_be_bytes(candidate[4..8].try_into().unwrap()) as usize;
            if (1..=MAX_WAL_RECORD_BYTES).contains(&len)
                && (offset + header + len) as u64 <= remaining
            {
                return Err(invalid_data("invalid Raft WAL header before end of log"));
            }
        }
        pending = end.min(header - 1);
        remaining -= (end - pending) as u64;
        buf.copy_within(end - pending..end, 0);
    }
    Ok(WalDecodeStep::TornTail)
}

// Fatal errors propagate to recover() without opening the WAL for truncation.
fn decode_next_wal_record(
    reader: &mut impl Read,
    offset: u64,
    total_len: u64,
) -> io::Result<WalDecodeStep> {
    if total_len.saturating_sub(offset) < WAL_HEADER_BYTES {
        return Ok(WalDecodeStep::TornTail);
    }
    let (mut magic, mut len, mut crc) = ([0; 4], [0; 4], [0; 4]);
    reader.read_exact(&mut magic)?;
    reader.read_exact(&mut len)?;
    reader.read_exact(&mut crc)?;
    let len = u32::from_be_bytes(len);
    if magic != WAL_MAGIC || len == 0 {
        return damaged_wal_header(reader, total_len - offset - WAL_HEADER_BYTES);
    }
    let Some(end) = offset
        .checked_add(WAL_HEADER_BYTES)
        .and_then(|start| start.checked_add(u64::from(len)))
        .filter(|&end| end <= total_len)
    else {
        return Ok(WalDecodeStep::TornTail);
    };
    if len as usize > MAX_WAL_RECORD_BYTES {
        return Err(invalid_data(format!(
            "invalid Raft WAL record length {len} at {offset}"
        )));
    }
    let mut payload = vec![0; len as usize];
    reader.read_exact(&mut payload)?;
    if crc32fast::hash(&payload) != u32::from_be_bytes(crc) {
        if total_len - end < WAL_HEADER_BYTES {
            return Ok(WalDecodeStep::TornTail);
        }
        return Err(invalid_data("Raft WAL CRC32 mismatch before end of log"));
    }
    let rec = deserialize_bounded(&payload, MAX_WAL_RECORD_BYTES)?;
    Ok(WalDecodeStep::Record(rec, end))
}

fn checked_payload_len(payload: &[u8], max_bytes: usize) -> io::Result<u32> {
    if payload.is_empty() || payload.len() > max_bytes {
        return Err(invalid_data(format!(
            "invalid Raft payload length {}",
            payload.len()
        )));
    }
    u32::try_from(payload.len()).map_err(invalid_data)
}

fn encode_versioned_frame(magic: [u8; 4], payload: &[u8], max_bytes: usize) -> io::Result<Vec<u8>> {
    let len = checked_payload_len(payload, max_bytes)?;
    let crc = crc32fast::hash(payload);
    let mut out = Vec::with_capacity(13 + payload.len());
    out.extend_from_slice(&magic);
    out.push(FORMAT_VERSION);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn read_versioned_file(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len > max_bytes as u64 + 13 {
        return Err(invalid_data("Raft frame exceeds size limit"));
    }
    let mut data = vec![0; len as usize];
    file.read_exact(&mut data)?;
    Ok(data)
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

fn encode_wal_frame(payload: &[u8]) -> io::Result<Vec<u8>> {
    let len = checked_payload_len(payload, MAX_WAL_RECORD_BYTES)?;
    let crc = crc32fast::hash(payload);
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(&WAL_MAGIC);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn reconcile_versioned_tmp<T: for<'de> Deserialize<'de>>(
    tmp_path: &Path,
    final_path: &Path,
    expected_magic: [u8; 4],
    max_bytes: usize,
    fsync: bool,
) -> io::Result<()> {
    if !tmp_path.exists() {
        return Ok(());
    }
    if final_path.exists() {
        let _ = fs::remove_file(tmp_path);
        return Ok(());
    }
    if let Ok(bytes) = read_versioned_file(tmp_path, max_bytes) {
        if let Ok(payload) = decode_versioned_frame(&bytes, expected_magic, max_bytes) {
            if deserialize_bounded::<T>(payload, max_bytes).is_ok() {
                tracing::info!(
                    "Promoting CRC32-verified {} -> {} during Raft crash recovery",
                    tmp_path.display(),
                    final_path.display()
                );
                return rename_atomic(tmp_path, final_path, fsync);
            }
        }
    }
    let _ = fs::remove_file(tmp_path);
    Ok(())
}

fn reconcile_wal_tmp(wal_tmp: &Path, wal_path: &Path, fsync: bool) -> io::Result<()> {
    if !wal_tmp.exists() {
        return Ok(());
    }
    if !wal_path.exists() {
        rename_atomic(wal_tmp, wal_path, fsync)?;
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
    rename_atomic(tmp_path, final_path, fsync)
}

fn rename_atomic(tmp_path: &Path, final_path: &Path, fsync: bool) -> io::Result<()> {
    fs::rename(tmp_path, final_path)?;
    #[cfg(unix)]
    if fsync {
        File::open(final_path.parent().unwrap())?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = fsync;
    Ok(())
}

#[cfg(test)]
mod tests;
