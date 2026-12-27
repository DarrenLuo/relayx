//! Crash recovery, legacy WAL migration, and background worker loops for [`SegmentedDurableStorage`](super::SegmentedDurableStorage).

use super::streams::{write_stream_messages, StreamIndex, StreamRecordMeta};
use super::wal::{
    compact_inner, discover_segments, load_persisted_snapshot, open_active_segment,
    scan_segment_file, truncate_torn_tail, write_wal_frames, KIND_STREAM_MSG, KIND_WAL_OP,
};
use super::{ActiveSegment, DurableStorageConfig, Inner};
use crate::{apply_wal_op, StorageSnapshot, StreamMessage, WalOp};
use parking_lot::{Condvar, Mutex};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub(super) enum CommitPayload {
    Wal { op: WalOp, frame: Vec<u8> },
    Stream { msg: StreamMessage },
}

pub(super) struct CommitTicket {
    done: Mutex<Option<io::Result<u64>>>,
    cvar: Condvar,
}

impl CommitTicket {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            done: Mutex::new(None),
            cvar: Condvar::new(),
        })
    }

    pub(super) fn complete(&self, res: io::Result<u64>) {
        let mut g = self.done.lock();
        *g = Some(res);
        self.cvar.notify_all();
    }

    pub(super) fn wait(&self) -> io::Result<u64> {
        let mut g = self.done.lock();
        while g.is_none() {
            self.cvar.wait(&mut g);
        }
        g.take().unwrap_or(Ok(0))
    }
}

pub(super) struct PendingCommit {
    pub(super) payload: CommitPayload,
    pub(super) ticket: Arc<CommitTicket>,
}

pub(super) struct RecoveredState {
    pub(super) snapshot: StorageSnapshot,
    pub(super) active_wal: ActiveSegment,
    pub(super) closed_wal_ids: Vec<u64>,
    pub(super) wal_ops_replayed: u64,
    pub(super) active_stream: ActiveSegment,
    pub(super) stream_index: StreamIndex,
    pub(super) max_stream_seq: u64,
    pub(super) corrupted_skipped: u64,
}

pub(super) fn recover_storage_dir(dir: &Path) -> io::Result<RecoveredState> {
    let mut corrupted_skipped = 0u64;
    let (mut snapshot, snap_max_wal_seg_id) = load_persisted_snapshot(dir, &mut corrupted_skipped)?;

    if snap_max_wal_seg_id == 0 {
        replay_legacy_wal_if_present(dir, &mut snapshot);
    }

    let (active_wal, closed_wal_ids, wal_ops_replayed) = recover_wal_segments(
        dir,
        snap_max_wal_seg_id,
        &mut snapshot,
        &mut corrupted_skipped,
    )?;

    let (active_stream, stream_index, max_stream_seq) =
        recover_stream_segments(dir, &mut corrupted_skipped)?;

    Ok(RecoveredState {
        snapshot,
        active_wal,
        closed_wal_ids,
        wal_ops_replayed,
        active_stream,
        stream_index,
        max_stream_seq,
        corrupted_skipped,
    })
}

fn replay_legacy_wal_if_present(dir: &Path, snap: &mut StorageSnapshot) {
    let legacy_wal = dir.join("state.wal");
    let Ok(file) = File::open(&legacy_wal) else {
        return;
    };
    for line in BufReader::new(file).lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(op) = serde_json::from_str::<WalOp>(&line) {
            apply_wal_op(snap, op);
        }
    }
}

fn recover_wal_segments(
    dir: &Path,
    snap_max_wal_seg_id: u64,
    snap: &mut StorageSnapshot,
    corrupted_skipped: &mut u64,
) -> io::Result<(ActiveSegment, Vec<u64>, u64)> {
    let wal_segments = discover_segments(dir, "wal-")?;
    let mut active_candidates = Vec::new();
    for (seg_id, path) in wal_segments {
        if seg_id <= snap_max_wal_seg_id {
            let _ = fs::remove_file(&path);
            continue;
        }
        active_candidates.push((seg_id, path));
    }

    let mut wal_ops_replayed = 0u64;
    let mut last_wal_id = snap_max_wal_seg_id;
    let mut closed_wal_ids = Vec::new();

    for (idx, (seg_id, path)) in active_candidates.iter().enumerate() {
        last_wal_id = *seg_id;
        let (valid_offset, had_corruption) =
            replay_single_wal_segment(path, snap, &mut wal_ops_replayed)?;
        if had_corruption {
            *corrupted_skipped += 1;
            truncate_torn_tail(path, valid_offset)?;
        }
        if idx + 1 < active_candidates.len() {
            closed_wal_ids.push(*seg_id);
        }
    }

    let active_wal_id = if active_candidates.is_empty() {
        snap_max_wal_seg_id + 1
    } else {
        last_wal_id
    };
    let active_wal = open_active_segment(dir, "wal-", active_wal_id)?;
    Ok((active_wal, closed_wal_ids, wal_ops_replayed))
}

fn replay_single_wal_segment(
    path: &Path,
    snap: &mut StorageSnapshot,
    wal_ops_replayed: &mut u64,
) -> io::Result<(u64, bool)> {
    let mut valid_offset = 0u64;
    let mut had_corruption = false;
    scan_segment_file(
        path,
        |kind, _offset, payload, frame_len| {
            if kind != KIND_WAL_OP {
                valid_offset += frame_len as u64;
                return Ok(true);
            }
            match serde_json::from_slice::<WalOp>(payload) {
                Ok(op) => {
                    apply_wal_op(snap, op);
                    *wal_ops_replayed += 1;
                    valid_offset += frame_len as u64;
                    Ok(true)
                }
                Err(_) => Ok(false),
            }
        },
        &mut had_corruption,
    )?;
    Ok((valid_offset, had_corruption))
}

fn recover_stream_segments(
    dir: &Path,
    corrupted_skipped: &mut u64,
) -> io::Result<(ActiveSegment, StreamIndex, u64)> {
    let stream_segments = discover_segments(dir, "stream-")?;
    let mut stream_index = StreamIndex::default();
    let mut max_seq = 0u64;
    let mut last_stream_id = 0u64;

    for (seg_id, path) in &stream_segments {
        last_stream_id = *seg_id;
        let (valid_offset, had_corruption) =
            index_single_stream_segment(*seg_id, path, &mut stream_index, &mut max_seq)?;
        if had_corruption {
            *corrupted_skipped += 1;
            truncate_torn_tail(path, valid_offset)?;
        }
    }

    let active_stream_id = last_stream_id.max(1);
    let active_stream = open_active_segment(dir, "stream-", active_stream_id)?;
    Ok((active_stream, stream_index, max_seq))
}

fn index_single_stream_segment(
    seg_id: u64,
    path: &Path,
    stream_index: &mut StreamIndex,
    max_seq: &mut u64,
) -> io::Result<(u64, bool)> {
    let mut valid_offset = 0u64;
    let mut had_corruption = false;
    scan_segment_file(
        path,
        |kind, offset, payload, frame_len| {
            if kind != KIND_STREAM_MSG {
                valid_offset = offset + frame_len as u64;
                return Ok(true);
            }
            match serde_json::from_slice::<StreamMessage>(payload) {
                Ok(msg) => {
                    *max_seq = (*max_seq).max(msg.seq);
                    stream_index.insert(StreamRecordMeta {
                        seq: msg.seq,
                        timestamp_ms: msg.timestamp_ms,
                        segment_id: seg_id,
                        path,
                        offset,
                        payload_len: payload.len() as u32,
                        frame_bytes: frame_len as u64,
                        topic: &msg.topic,
                    });
                    valid_offset = offset + frame_len as u64;
                    Ok(true)
                }
                Err(_) => Ok(false),
            }
        },
        &mut had_corruption,
    )?;
    Ok((valid_offset, had_corruption))
}

pub(super) fn spawn_background_workers(
    inner: &Arc<Inner>,
    config: &DurableStorageConfig,
) -> io::Result<Vec<JoinHandle<()>>> {
    let mut workers = Vec::new();
    if config.group_commit_interval_ms > 0 {
        let inner_c = Arc::clone(inner);
        workers.push(
            thread::Builder::new()
                .name("relayx-group-commit".into())
                .spawn(move || group_commit_loop(inner_c))?,
        );
    }
    if config.enable_background_compaction {
        let inner_c = Arc::clone(inner);
        workers.push(
            thread::Builder::new()
                .name("relayx-compactor".into())
                .spawn(move || compaction_loop(inner_c))?,
        );
    }
    Ok(workers)
}

fn group_commit_loop(inner: Arc<Inner>) {
    let window = Duration::from_millis(inner.config.group_commit_interval_ms.max(1));
    let max_batch = inner.config.group_commit_max_batch.max(1);

    loop {
        let Some(batch) = drain_commit_batch(&inner, window, max_batch) else {
            return;
        };
        if !batch.is_empty() {
            flush_commit_batch(&inner, batch);
            inner.group_commit_batches.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn drain_commit_batch(
    inner: &Inner,
    window: Duration,
    max_batch: usize,
) -> Option<Vec<PendingCommit>> {
    let mut q = inner.commit_queue.lock();
    while q.is_empty() {
        if inner.shutdown.load(Ordering::Acquire) {
            return None;
        }
        inner.commit_cvar.wait(&mut q);
    }
    if q.len() < max_batch && !inner.shutdown.load(Ordering::Acquire) {
        let _ = inner.commit_cvar.wait_for(&mut q, window);
    }
    let take = q.len().min(max_batch);
    Some(q.drain(0..take).collect())
}

fn flush_commit_batch(inner: &Inner, batch: Vec<PendingCommit>) {
    let mut wal_batch = Vec::new();
    let mut wal_tickets = Vec::new();
    let mut stream_batch = Vec::new();
    let mut stream_tickets = Vec::new();

    for item in batch {
        match item.payload {
            CommitPayload::Wal { op, frame } => {
                wal_batch.push((op, frame));
                wal_tickets.push(item.ticket);
            }
            CommitPayload::Stream { msg } => {
                stream_batch.push(msg);
                stream_tickets.push(item.ticket);
            }
        }
    }

    if !wal_batch.is_empty() {
        let err_msg = write_wal_frames(inner, wal_batch)
            .err()
            .map(|e| (e.kind(), e.to_string()));
        for t in wal_tickets {
            match &err_msg {
                None => t.complete(Ok(0)),
                Some((k, m)) => t.complete(Err(io::Error::new(*k, m.clone()))),
            }
        }
        maybe_trigger_compaction(inner);
    }

    if !stream_batch.is_empty() {
        match write_stream_messages(inner, stream_batch) {
            Ok(seqs) => {
                for (t, seq) in stream_tickets.into_iter().zip(seqs) {
                    t.complete(Ok(seq));
                }
            }
            Err(e) => {
                let kind = e.kind();
                let msg = e.to_string();
                for t in stream_tickets {
                    t.complete(Err(io::Error::new(kind, msg.clone())));
                }
            }
        }
    }
}

fn compaction_loop(inner: Arc<Inner>) {
    let interval = (inner.config.compact_interval_ms > 0)
        .then(|| Duration::from_millis(inner.config.compact_interval_ms));

    loop {
        if !wait_for_compaction_signal(&inner, interval) {
            return;
        }
        let requested = inner.compact_requested.swap(false, Ordering::AcqRel);
        let ops = inner.wal_ops_since_compact.load(Ordering::Relaxed);
        let threshold = inner.config.compact_ops_threshold as u64;
        let should_compact =
            requested || (threshold > 0 && ops >= threshold) || (interval.is_some() && ops > 0);

        if should_compact {
            if let Err(e) = compact_inner(&inner, None) {
                tracing::warn!("Background storage compaction failed: {}", e);
            }
        }
    }
}

fn wait_for_compaction_signal(inner: &Inner, interval: Option<Duration>) -> bool {
    let mut g = inner.compact_lock.lock();
    if inner.shutdown.load(Ordering::Acquire) {
        return false;
    }
    if !inner.compact_requested.load(Ordering::Acquire) {
        match interval {
            Some(dur) => {
                let _ = inner.compact_cvar.wait_for(&mut g, dur);
            }
            None => {
                inner.compact_cvar.wait(&mut g);
            }
        }
    }
    !inner.shutdown.load(Ordering::Acquire)
}

pub(super) fn maybe_trigger_compaction(inner: &Inner) {
    let threshold = inner.config.compact_ops_threshold as u64;
    if threshold > 0
        && inner.wal_ops_since_compact.load(Ordering::Relaxed) >= threshold
        && !inner.compact_requested.swap(true, Ordering::AcqRel)
    {
        let _g = inner.compact_lock.lock();
        inner.compact_cvar.notify_one();
    }
}
