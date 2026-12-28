//! CRC32-checksummed binary segment framing, WAL writes, compaction, and crash recovery.

use super::streams::prune_stream_segments;
use super::{now_ms, ActiveSegment, Inner, SyncMode, WalWriteState};
use crate::{apply_wal_op, StorageSnapshot, WalOp};
use crc32fast::Hasher as Crc32Hasher;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) const FRAME_MAGIC: [u8; 4] = *b"EMQX";
pub(super) const FRAME_HEADER_LEN: usize = 14; // magic(4) + kind(1) + flags(1) + len(4) + crc32(4)
pub(super) const MAX_FRAME_PAYLOAD_LEN: usize = 64 * 1024 * 1024; // 64 MiB safety cap

pub(crate) const KIND_WAL_OP: u8 = 1;
pub(super) const KIND_STREAM_MSG: u8 = 2;
pub(crate) const KIND_SNAPSHOT: u8 = 3;

pub(super) fn write_wal_frames(inner: &Inner, batch: Vec<(WalOp, Vec<u8>)>) -> io::Result<()> {
    let count = batch.len() as u64;
    let mut ops = Vec::with_capacity(batch.len());
    let mut wal = inner.wal_writer.lock();
    let mut combined = Vec::new();
    for (op, frame) in batch {
        ops.push(op);
        combined.extend_from_slice(&frame);
    }

    wal.append(
        &inner.dir,
        "wal-",
        &combined,
        inner.config.segment_max_bytes,
        inner.config.effective_sync_mode(),
        &inner.last_wal_sync_ms,
    )?;

    // Lock order is strictly wal_writer -> snapshot so compaction gets a linearizable cut
    {
        let mut snap = inner.snapshot.write();
        for op in ops {
            apply_wal_op(&mut snap, op);
        }
    }
    inner
        .wal_ops_since_compact
        .fetch_add(count, Ordering::Relaxed);
    Ok(())
}

pub(super) fn compact_inner(
    inner: &Inner,
    override_snap: Option<&StorageSnapshot>,
) -> io::Result<()> {
    // Serialize all compactions (background loop vs manual `compact_now`/`compact`) so
    // `state.snap.bin.tmp` and `fs::rename` never race and older snapshots never overwrite newer ones.
    let _compact_guard = inner.compact_exec_lock.lock();

    // Hold the writer lock through installation. No write can land between the
    // snapshot cut and the new WAL, even when replacing state during import.
    let mut wal = inner.wal_writer.lock();
    let snap = override_snap
        .cloned()
        .unwrap_or_else(|| inner.snapshot.read().clone());
    wal.install_snapshot(
        &inner.dir,
        "wal-",
        "state.snap.bin",
        &snap,
        inner.config.effective_sync_mode(),
    )?;
    if override_snap.is_some() {
        *inner.snapshot.write() = snap;
    }
    let _ = fs::remove_file(inner.dir.join("state.wal"));
    inner.wal_ops_since_compact.store(0, Ordering::Relaxed);
    drop(wal);
    prune_stream_segments(inner);
    inner.compactions_completed.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

impl ActiveSegment {
    pub(crate) fn append_frame(
        &mut self,
        bytes: &[u8],
        mode: SyncMode,
        last_sync: &AtomicU64,
    ) -> io::Result<()> {
        self.append_with(bytes.len(), |file| {
            file.write_all(bytes)?;
            file.flush()?;
            maybe_sync_file(file, mode, last_sync)
        })
    }

    pub(super) fn append_with(
        &mut self,
        len: usize,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::other("segment rollback failed, reopen storage"));
        }
        let prev_offset = self.size_bytes;
        let result = write(&mut self.file);
        if let Err(err) = result {
            // If even rollback fails, refuse subsequent writes at an unknown offset.
            self.poisoned = true;
            self.file.set_len(prev_offset)?;
            self.file.seek(SeekFrom::End(0))?;
            self.poisoned = false;
            return Err(err);
        }
        self.size_bytes += len as u64;
        Ok(())
    }

    pub(crate) fn rotate(
        &mut self,
        dir: &Path,
        prefix: &str,
        mode: SyncMode,
        last_sync: &AtomicU64,
    ) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::other("segment rollback failed, reopen storage"));
        }
        self.file.flush()?;
        if mode != SyncMode::OsBuffered {
            self.file.sync_data()?;
            last_sync.store(now_ms(), Ordering::Relaxed);
        }
        *self = new_segment(dir, prefix, self.segment_id)?;
        Ok(())
    }
}

fn new_segment(dir: &Path, prefix: &str, previous: u64) -> io::Result<ActiveSegment> {
    let segment_id = previous
        .checked_add(1)
        .ok_or_else(|| io::Error::other("segment ID exhausted"))?;
    let path = segment_path(dir, prefix, segment_id);
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)?;
    Ok(ActiveSegment {
        segment_id,
        path,
        file,
        size_bytes: 0,
        poisoned: false,
    })
}

impl WalWriteState {
    pub(crate) fn append(
        &mut self,
        dir: &Path,
        prefix: &str,
        bytes: &[u8],
        limit: u64,
        mode: SyncMode,
        last_sync: &AtomicU64,
    ) -> io::Result<()> {
        if self.active.size_bytes > 0 && self.active.size_bytes + bytes.len() as u64 > limit {
            let old_id = self.active.segment_id;
            self.active.rotate(dir, prefix, mode, last_sync)?;
            self.closed_segment_ids.push(old_id);
        }
        self.active.append_frame(bytes, mode, last_sync)
    }

    pub(crate) fn install_snapshot<T: serde::Serialize>(
        &mut self,
        dir: &Path,
        prefix: &str,
        name: &str,
        snapshot: &T,
        mode: SyncMode,
    ) -> io::Result<()> {
        let cut = self.active.segment_id;
        let tmp = dir.join(format!("{name}.tmp"));
        let snap = dir.join(name);
        write_snapshot(File::create(&tmp)?, snapshot, cut, mode)?;
        let next = new_segment(dir, prefix, cut)?;
        if let Err(err) = fs::rename(tmp, snap) {
            let path = next.path;
            drop(next.file);
            fs::remove_file(path)?;
            return Err(err);
        }
        self.active = next;
        for id in self.closed_segment_ids.drain(..).chain([cut]) {
            let _ = fs::remove_file(segment_path(dir, prefix, id));
        }
        Ok(())
    }
}

pub(super) fn write_snapshot(
    mut file: File,
    snapshot: &impl serde::Serialize,
    cut: u64,
    mode: SyncMode,
) -> io::Result<()> {
    let mut payload = cut.to_le_bytes().to_vec();
    serde_json::to_writer(&mut payload, snapshot).map_err(invalid)?;
    let frame = encode_frame(KIND_SNAPSHOT, &payload)?;
    file.write_all(&frame)?;
    file.flush()?;
    if mode != SyncMode::OsBuffered {
        file.sync_all()?;
    }
    Ok(())
}

fn invalid(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

pub(crate) fn maybe_sync_file(
    file: &File,
    mode: SyncMode,
    last_sync_ms: &AtomicU64,
) -> io::Result<()> {
    match mode {
        SyncMode::Always => {
            file.sync_data()?;
            last_sync_ms.store(now_ms(), Ordering::Relaxed);
        }
        SyncMode::PeriodicMs(interval_ms) => {
            let now = now_ms();
            let prev = last_sync_ms.load(Ordering::Relaxed);
            if now.saturating_sub(prev) >= interval_ms.max(1) {
                file.sync_data()?;
                last_sync_ms.store(now, Ordering::Relaxed);
            }
        }
        SyncMode::OsBuffered => {}
    }
    Ok(())
}

pub(super) fn compute_dir_disk_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn compute_crc(kind: u8, flags: u8, len_bytes: [u8; 4], payload: &[u8]) -> u32 {
    let mut h = Crc32Hasher::new();
    h.update(&[kind, flags]);
    h.update(&len_bytes);
    h.update(payload);
    h.finalize()
}

pub(crate) fn encode_frame(kind: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() > MAX_FRAME_PAYLOAD_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "storage frame exceeds max payload limit",
        ));
    }
    let len_u32 = payload.len() as u32;
    let len_bytes = len_u32.to_le_bytes();
    let crc = compute_crc(kind, 0, len_bytes, payload);

    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&FRAME_MAGIC);
    out.push(kind);
    out.push(0u8);
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub(crate) fn decode_single_frame(bytes: &[u8]) -> Option<(u8, &[u8])> {
    if bytes.len() < FRAME_HEADER_LEN {
        return None;
    }
    if bytes[0..4] != FRAME_MAGIC {
        return None;
    }
    let kind = bytes[4];
    let flags = bytes[5];
    let len_bytes: [u8; 4] = bytes[6..10].try_into().ok()?;
    let payload_len = u32::from_le_bytes(len_bytes) as usize;
    if payload_len > MAX_FRAME_PAYLOAD_LEN {
        return None;
    }
    let expected_crc = u32::from_le_bytes(bytes[10..14].try_into().ok()?);
    let end = FRAME_HEADER_LEN.checked_add(payload_len)?;
    if bytes.len() != end {
        return None;
    }
    let payload = &bytes[FRAME_HEADER_LEN..end];
    if compute_crc(kind, flags, len_bytes, payload) != expected_crc {
        return None;
    }
    Some((kind, payload))
}

enum ScanOutcome {
    Clean,
    TornTail(u64),
}

// Search after the damaged header (or after the payload on a CRC error).
// A partial header alone is common in torn batches. Require a complete
// CRC-valid successor before reporting interior corruption.
fn damaged_tail(file: &mut File, offset: u64, expected: u8) -> io::Result<ScanOutcome> {
    let mut bytes = Vec::new();
    let max_frame = MAX_FRAME_PAYLOAD_LEN + FRAME_HEADER_LEN;
    file.take((2 * max_frame) as u64).read_to_end(&mut bytes)?;
    for (pos, header) in bytes.windows(FRAME_HEADER_LEN).enumerate() {
        if header[..4] != FRAME_MAGIC || header[4] != expected || header[5] != 0 {
            continue;
        }
        let len = u32::from_le_bytes([header[6], header[7], header[8], header[9]]) as usize;
        if len <= MAX_FRAME_PAYLOAD_LEN
            && bytes
                .get(pos..pos + FRAME_HEADER_LEN + len)
                .and_then(decode_single_frame)
                .is_some()
        {
            return Err(invalid("damaged frame before another frame"));
        }
    }
    Ok(ScanOutcome::TornTail(offset))
}

fn scan_segment_file(
    file: &mut File,
    expected: u8,
    mut on_frame: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> io::Result<ScanOutcome> {
    let file_len = file.metadata()?.len();
    let mut offset = 0;
    let mut header = [0u8; FRAME_HEADER_LEN];
    while offset < file_len {
        let remaining = file_len - offset;
        if let Err(err) = file.read_exact(&mut header) {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                return Ok(ScanOutcome::TornTail(offset));
            }
            return Err(err);
        }
        // A zero-filled page can split an uncommitted group write even
        // if subsequent pages made it to disk.
        if header == [0; FRAME_HEADER_LEN] {
            return Ok(ScanOutcome::TornTail(offset));
        }
        let len_bytes = [header[6], header[7], header[8], header[9]];
        let len = u32::from_le_bytes(len_bytes) as usize;
        let frame_size = FRAME_HEADER_LEN as u64 + len as u64;
        if header[..4] != FRAME_MAGIC || len > MAX_FRAME_PAYLOAD_LEN || frame_size > remaining {
            return damaged_tail(file, offset, expected);
        }
        let crc = u32::from_le_bytes([header[10], header[11], header[12], header[13]]);
        let mut payload = vec![0; len];
        if let Err(err) = file.read_exact(&mut payload) {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                return Ok(ScanOutcome::TornTail(offset));
            }
            return Err(err);
        }
        if compute_crc(header[4], header[5], len_bytes, &payload) != crc {
            return damaged_tail(file, offset, expected);
        }
        if header[4] != expected || header[5] != 0 {
            return Err(invalid("unexpected storage frame kind or flags"));
        }
        on_frame(offset, &payload)?;
        offset += frame_size;
    }
    Ok(ScanOutcome::Clean)
}

pub(super) fn recover_segment(
    path: &Path,
    active: bool,
    expected: u8,
    skipped: &mut u64,
    on_frame: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    match scan_segment_file(&mut File::open(path)?, expected, on_frame)? {
        ScanOutcome::Clean => Ok(()),
        ScanOutcome::TornTail(offset) if active => {
            truncate_torn_tail(path, offset)?;
            *skipped += 1;
            Ok(())
        }
        ScanOutcome::TornTail(offset) => Err(invalid(format!(
            "corrupt sealed segment {} at {offset}",
            path.display()
        ))),
    }
}

pub(crate) fn recover_wal<T: serde::de::DeserializeOwned>(
    dir: &Path,
    prefix: &str,
    cut: u64,
    skipped: &mut u64,
    mut apply: impl FnMut(T),
) -> io::Result<WalWriteState> {
    let segments = discover_segments(dir, prefix)?;
    let mut closed_segment_ids = Vec::new();
    let mut active = cut
        .checked_add(1)
        .ok_or_else(|| invalid("invalid snapshot cut"))?;
    for (i, (id, path)) in segments.iter().enumerate() {
        if *id <= cut {
            let _ = fs::remove_file(path);
            continue;
        }
        if *id != active {
            return Err(invalid(format!("missing WAL segment {prefix}{active}")));
        }
        let last = i + 1 == segments.len();
        recover_segment(path, last, KIND_WAL_OP, skipped, |_, payload| {
            apply(serde_json::from_slice(payload).map_err(invalid)?);
            Ok(())
        })?;
        if !last {
            closed_segment_ids.push(*id);
            active = active
                .checked_add(1)
                .ok_or_else(|| invalid("WAL segment ID exhausted"))?;
        }
    }
    Ok(WalWriteState {
        active: open_active_segment(dir, prefix, active)?,
        closed_segment_ids,
    })
}

pub(crate) fn truncate_torn_tail(path: &Path, valid_offset: u64) -> io::Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(valid_offset)?;
    file.sync_data()?;
    Ok(())
}

fn decode_snapshot<T: serde::de::DeserializeOwned>(bytes: &[u8], legacy: bool) -> Option<(T, u64)> {
    let (KIND_SNAPSHOT, payload) = decode_single_frame(bytes)? else {
        return None;
    };
    if let Some((id, json)) = payload.split_at_checked(8) {
        if let Ok(snapshot) = serde_json::from_slice(json) {
            return Some((snapshot, u64::from_le_bytes(id.try_into().ok()?)));
        }
    }
    if legacy {
        return serde_json::from_slice(payload).ok().map(|s| (s, 0));
    }
    None
}

pub(crate) fn load_snapshot<T: serde::de::DeserializeOwned + Default>(
    dir: &Path,
    name: &str,
    prefix: &str,
    skipped: &mut u64,
) -> io::Result<(T, u64)> {
    let path = dir.join(name);
    let legacy = name == "state.snap.bin";
    let prev = dir.join(format!("{name}.prev"));
    if path.try_exists()? {
        if let Some(snapshot) = decode_snapshot(&fs::read(&path)?, legacy) {
            return Ok(snapshot);
        }
    } else if !prev.try_exists()? {
        let json = dir.join("state.snap.json");
        if legacy && json.try_exists()? {
            return Ok((
                serde_json::from_slice(&fs::read(json)?).map_err(invalid)?,
                0,
            ));
        }
        return Ok((T::default(), 0));
    }

    let corrupt = || {
        invalid(format!(
            "invalid {name} and no recoverable previous snapshot"
        ))
    };
    if !prev.try_exists()? {
        return Err(corrupt());
    }
    let (snapshot, cut) = decode_snapshot(&fs::read(prev)?, legacy).ok_or_else(corrupt)?;
    let segments = discover_segments(dir, prefix)?;
    // recover_wal checks every subsequent ID as well. Never synthesize an
    // empty active segment when recovering from the previous generation.
    if !segments
        .iter()
        .any(|(id, _)| cut.checked_add(1) == Some(*id))
    {
        return Err(corrupt());
    }
    *skipped += 1;
    Ok((snapshot, cut))
}

pub(crate) fn segment_path(dir: &Path, prefix: &str, segment_id: u64) -> PathBuf {
    dir.join(format!("{}{:08}.seg", prefix, segment_id))
}

pub(crate) fn open_active_segment(
    dir: &Path,
    prefix: &str,
    segment_id: u64,
) -> io::Result<ActiveSegment> {
    let path = segment_path(dir, prefix, segment_id);
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .read(true)
        .open(&path)?;
    let size_bytes = file.seek(SeekFrom::End(0))?;
    Ok(ActiveSegment {
        segment_id,
        path,
        file,
        size_bytes,
        poisoned: false,
    })
}

pub(crate) fn discover_segments(dir: &Path, prefix: &str) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(rest) = name_str.strip_prefix(prefix) {
            if let Some(num_str) = rest.strip_suffix(".seg") {
                if let Ok(id) = num_str.parse::<u64>() {
                    found.push((id, entry.path()));
                }
            }
        }
    }
    found.sort_by_key(|(id, _)| *id);
    Ok(found)
}
