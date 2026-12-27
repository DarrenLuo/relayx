//! CRC32-checksummed binary segment framing, WAL writes, compaction, and crash recovery.

use super::streams::prune_stream_segments;
use super::{now_ms, ActiveSegment, Inner, SyncMode};
use crate::{apply_wal_op, StorageSnapshot, WalOp};
use crc32fast::Hasher as Crc32Hasher;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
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

    if wal.active.size_bytes > 0
        && wal.active.size_bytes + combined.len() as u64 > inner.config.segment_max_bytes
    {
        let old_id = wal.active.segment_id;
        let new_id = old_id + 1;
        let _ = wal.active.file.flush();
        if inner.config.effective_sync_mode() != SyncMode::OsBuffered {
            let _ = wal.active.file.sync_data();
            inner.last_wal_sync_ms.store(now_ms(), Ordering::Relaxed);
        }
        wal.closed_segment_ids.push(old_id);
        wal.active = open_active_segment(&inner.dir, "wal-", new_id)?;
    }

    wal.active.file.write_all(&combined)?;
    wal.active.file.flush()?;
    maybe_sync_file(
        &wal.active.file,
        inner.config.effective_sync_mode(),
        &inner.last_wal_sync_ms,
    )?;
    wal.active.size_bytes += combined.len() as u64;

    // Lock order is strictly wal_writer -> snapshot so compaction gets a linearizable cut
    {
        let mut snap = inner.snapshot.write();
        for op in ops {
            apply_wal_op(&mut snap, op);
        }
    }
    drop(wal);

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

    // 1. Atomically rotate WAL segment & take a linearizable snapshot cut
    //    (lock order: compact_exec_lock -> wal_writer -> snapshot)
    let (snap, cut_wal_seg_id, to_remove): (StorageSnapshot, u64, Vec<PathBuf>) = {
        let mut wal = inner.wal_writer.lock();
        let snap = match override_snap {
            Some(s) => {
                *inner.snapshot.write() = s.clone();
                s.clone()
            }
            None => inner.snapshot.read().clone(),
        };
        let mut paths = Vec::new();
        for old_id in wal.closed_segment_ids.drain(..) {
            paths.push(segment_path(&inner.dir, "wal-", old_id));
        }
        let prev_active_id = wal.active.segment_id;
        let next_id = prev_active_id + 1;
        // Open next WAL segment BEFORE releasing lock so new writes go strictly into `next_id`
        wal.active = open_active_segment(&inner.dir, "wal-", next_id)?;
        paths.push(segment_path(&inner.dir, "wal-", prev_active_id));
        (snap, prev_active_id, paths)
    };

    // 2. Write CRC32-framed snapshot (prefixed with 8-byte `cut_wal_seg_id`) without blocking writers
    let json_bytes =
        serde_json::to_vec(&snap).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut payload = Vec::with_capacity(8 + json_bytes.len());
    payload.extend_from_slice(&cut_wal_seg_id.to_le_bytes());
    payload.extend_from_slice(&json_bytes);
    let frame = encode_frame(KIND_SNAPSHOT, &payload)?;

    let snap_path = inner.dir.join("state.snap.bin");
    let tmp_path = inner.dir.join("state.snap.bin.tmp");
    {
        let mut tmp_file = File::create(&tmp_path)?;
        tmp_file.write_all(&frame)?;
        tmp_file.flush()?;
        if inner.config.effective_sync_mode() != SyncMode::OsBuffered {
            tmp_file.sync_all()?;
        }
    }
    fs::rename(&tmp_path, &snap_path)?;

    // 3. Remove obsolete WAL segments <= cut_wal_seg_id
    for path in to_remove {
        let _ = fs::remove_file(path);
    }
    let _ = fs::remove_file(inner.dir.join("state.wal"));

    inner.wal_ops_since_compact.store(0, Ordering::Relaxed);

    // 4. Enforce stream segment retention policy on closed segments
    prune_stream_segments(inner);

    inner.compactions_completed.fetch_add(1, Ordering::Relaxed);
    Ok(())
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
    if bytes.len() < end {
        return None;
    }
    let payload = &bytes[FRAME_HEADER_LEN..end];
    if compute_crc(kind, flags, len_bytes, payload) != expected_crc {
        return None;
    }
    Some((kind, payload))
}

pub(crate) fn scan_segment_file<F>(
    path: &Path,
    mut on_frame: F,
    had_corruption: &mut bool,
) -> io::Result<()>
where
    F: FnMut(u8, u64, &[u8], usize) -> io::Result<bool>,
{
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut offset: u64 = 0;
    let mut header = [0u8; FRAME_HEADER_LEN];

    while offset < file_len {
        let remaining = file_len - offset;
        if remaining < FRAME_HEADER_LEN as u64 {
            *had_corruption = true;
            break;
        }
        if file.read_exact(&mut header).is_err() {
            *had_corruption = true;
            break;
        }
        if header[0..4] != FRAME_MAGIC {
            *had_corruption = true;
            break;
        }
        let kind = header[4];
        let flags = header[5];
        let len_bytes: [u8; 4] = [header[6], header[7], header[8], header[9]];
        let payload_len = u32::from_le_bytes(len_bytes) as usize;
        let expected_crc = u32::from_le_bytes([header[10], header[11], header[12], header[13]]);

        if payload_len > MAX_FRAME_PAYLOAD_LEN
            || (FRAME_HEADER_LEN + payload_len) as u64 > remaining
        {
            *had_corruption = true;
            break;
        }

        let mut payload = vec![0u8; payload_len];
        if file.read_exact(&mut payload).is_err() {
            *had_corruption = true;
            break;
        }
        if compute_crc(kind, flags, len_bytes, &payload) != expected_crc {
            *had_corruption = true;
            break;
        }

        let frame_len = FRAME_HEADER_LEN + payload_len;
        if !on_frame(kind, offset, &payload, frame_len)? {
            *had_corruption = true;
            break;
        }
        offset += frame_len as u64;
    }
    Ok(())
}

pub(crate) fn truncate_torn_tail(path: &Path, valid_offset: u64) -> io::Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(valid_offset)?;
    file.sync_data()?;
    Ok(())
}

pub(super) fn load_persisted_snapshot(
    dir: &Path,
    corrupted_skipped: &mut u64,
) -> io::Result<(StorageSnapshot, u64)> {
    let bin_path = dir.join("state.snap.bin");
    if bin_path.exists() {
        let bytes = fs::read(&bin_path)?;
        if let Some((KIND_SNAPSHOT, payload)) = decode_single_frame(&bytes) {
            if payload.len() >= 8 {
                if let Ok(seg_bytes) = payload[0..8].try_into() {
                    let cut_seg_id = u64::from_le_bytes(seg_bytes);
                    if let Ok(snap) = serde_json::from_slice::<StorageSnapshot>(&payload[8..]) {
                        return Ok((snap, cut_seg_id));
                    }
                }
            }
            if let Ok(snap) = serde_json::from_slice::<StorageSnapshot>(payload) {
                return Ok((snap, 0));
            }
        }
        *corrupted_skipped += 1;
        tracing::warn!(
            "Corrupted CRC32 snapshot at {:?}; falling back to WAL replay",
            bin_path
        );
    }

    let legacy_path = dir.join("state.snap.json");
    if legacy_path.exists() {
        let bytes = fs::read(&legacy_path)?;
        if let Ok(snap) = serde_json::from_slice::<StorageSnapshot>(&bytes) {
            return Ok((snap, 0));
        }
    }
    Ok((StorageSnapshot::default(), 0))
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
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .open(&path)?;
    let size_bytes = file.metadata()?.len();
    Ok(ActiveSegment {
        segment_id,
        path,
        file,
        size_bytes,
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
