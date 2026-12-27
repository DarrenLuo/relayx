//! Topic-interned Durable Stream index, segmented writes, wildcard replay, and quota/TTL pruning.

use super::wal::{
    compute_dir_disk_bytes, decode_single_frame, encode_frame, maybe_sync_file,
    open_active_segment, segment_path, FRAME_HEADER_LEN, KIND_STREAM_MSG,
};
use super::{now_ms, Inner, SyncMode};
use crate::StreamMessage;
use relayx_proto::topic_matches;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

#[derive(Debug, Clone, Copy)]
pub(super) struct StreamIndexEntry {
    pub(super) seq: u64,
    pub(super) timestamp_ms: u64,
    pub(super) segment_id: u64,
    pub(super) offset: u64,
    pub(super) payload_len: u32,
    pub(super) topic_id: u32,
}

#[derive(Debug, Clone)]
pub(super) struct StreamSegmentMeta {
    pub(super) segment_id: u64,
    pub(super) path: PathBuf,
    pub(super) min_seq: u64,
    pub(super) max_seq: u64,
    pub(super) min_ts_ms: u64,
    pub(super) max_ts_ms: u64,
    pub(super) msg_count: usize,
    pub(super) size_bytes: u64,
}

/// Bundled metadata for indexing a persisted stream record into [`StreamIndex`].
pub(super) struct StreamRecordMeta<'a> {
    pub(super) seq: u64,
    pub(super) timestamp_ms: u64,
    pub(super) segment_id: u64,
    pub(super) path: &'a Path,
    pub(super) offset: u64,
    pub(super) payload_len: u32,
    pub(super) frame_bytes: u64,
    pub(super) topic: &'a str,
}

#[derive(Default)]
pub(super) struct StreamIndex {
    pub(super) entries: Vec<StreamIndexEntry>,
    topic_to_id: HashMap<String, u32>,
    id_to_topic: Vec<String>,
    pub(super) segments: HashMap<u64, StreamSegmentMeta>,
}

impl StreamIndex {
    fn intern_topic(&mut self, topic: &str) -> u32 {
        if let Some(&id) = self.topic_to_id.get(topic) {
            return id;
        }
        let id = self.id_to_topic.len() as u32;
        self.id_to_topic.push(topic.to_string());
        self.topic_to_id.insert(topic.to_string(), id);
        id
    }

    pub(super) fn insert(&mut self, rec: StreamRecordMeta<'_>) {
        let topic_id = self.intern_topic(rec.topic);
        let entry = StreamIndexEntry {
            seq: rec.seq,
            timestamp_ms: rec.timestamp_ms,
            segment_id: rec.segment_id,
            offset: rec.offset,
            payload_len: rec.payload_len,
            topic_id,
        };
        // Maintain strictly sorted `seq` order so `partition_point` in `replay_stream_from_seq` is always exact.
        if self.entries.last().is_none_or(|last| entry.seq >= last.seq) {
            self.entries.push(entry);
        } else {
            let pos = self.entries.partition_point(|e| e.seq <= entry.seq);
            self.entries.insert(pos, entry);
        }
        let meta = self
            .segments
            .entry(rec.segment_id)
            .or_insert_with(|| StreamSegmentMeta {
                segment_id: rec.segment_id,
                path: rec.path.to_path_buf(),
                min_seq: rec.seq,
                max_seq: rec.seq,
                min_ts_ms: rec.timestamp_ms,
                max_ts_ms: rec.timestamp_ms,
                msg_count: 0,
                size_bytes: 0,
            });
        meta.min_seq = meta.min_seq.min(rec.seq);
        meta.max_seq = meta.max_seq.max(rec.seq);
        meta.min_ts_ms = meta.min_ts_ms.min(rec.timestamp_ms);
        meta.max_ts_ms = meta.max_ts_ms.max(rec.timestamp_ms);
        meta.msg_count += 1;
        meta.size_bytes = meta.size_bytes.max(rec.offset + rec.frame_bytes);
    }

    pub(super) fn matching_topic_ids(&self, topic_filter: &str) -> HashSet<u32> {
        let mut set = HashSet::new();
        for (idx, topic) in self.id_to_topic.iter().enumerate() {
            if topic_matches(topic, topic_filter) {
                set.insert(idx as u32);
            }
        }
        set
    }

    pub(super) fn remove_segments(&mut self, removed_ids: &HashSet<u64>) {
        if removed_ids.is_empty() {
            return;
        }
        self.entries
            .retain(|e| !removed_ids.contains(&e.segment_id));
        self.segments.retain(|id, _| !removed_ids.contains(id));
    }
}

pub(super) fn write_stream_messages(
    inner: &Inner,
    msgs: Vec<StreamMessage>,
) -> io::Result<Vec<u64>> {
    let now = now_ms();
    let mut sw = inner.stream_writer.lock();

    // Assign monotonic `seq` under `stream_writer` lock so concurrent writers always hit disk
    // and `StreamIndex` in strict monotonic order.
    let mut seqs = Vec::with_capacity(msgs.len());
    let mut prepared = Vec::with_capacity(msgs.len());
    let mut total_len: usize = 0;

    for mut msg in msgs {
        let seq = if msg.seq == 0 {
            inner.stream_next_seq.fetch_add(1, Ordering::Relaxed)
        } else {
            inner
                .stream_next_seq
                .fetch_max(msg.seq + 1, Ordering::Relaxed);
            msg.seq
        };
        msg.seq = seq;
        if msg.timestamp_ms == 0 {
            msg.timestamp_ms = now;
        }
        let payload =
            serde_json::to_vec(&msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let frame = encode_frame(KIND_STREAM_MSG, &payload)?;
        total_len += frame.len();
        seqs.push(seq);
        prepared.push((msg, frame));
    }

    let mut rotated = false;
    if sw.active.size_bytes > 0
        && sw.active.size_bytes + total_len as u64 > inner.config.segment_max_bytes
    {
        let new_id = sw.active.segment_id + 1;
        let _ = sw.active.file.flush();
        if inner.config.effective_sync_mode() != SyncMode::OsBuffered {
            let _ = sw.active.file.sync_data();
            inner.last_stream_sync_ms.store(now, Ordering::Relaxed);
        }
        sw.active = open_active_segment(&inner.dir, "stream-", new_id)?;
        rotated = true;
    }

    let seg_id = sw.active.segment_id;
    let seg_path = sw.active.path.clone();
    let mut offset = sw.active.size_bytes;
    let mut combined = Vec::with_capacity(total_len);
    let mut indexed = Vec::with_capacity(prepared.len());

    for (msg, frame) in prepared {
        let flen = frame.len() as u64;
        let payload_len = (frame.len() - FRAME_HEADER_LEN) as u32;
        indexed.push((
            msg.seq,
            msg.timestamp_ms,
            seg_id,
            seg_path.clone(),
            offset,
            payload_len,
            flen,
            msg.topic,
        ));
        offset += flen;
        combined.extend_from_slice(&frame);
    }

    sw.active.file.write_all(&combined)?;
    sw.active.file.flush()?;
    maybe_sync_file(
        &sw.active.file,
        inner.config.effective_sync_mode(),
        &inner.last_stream_sync_ms,
    )?;
    sw.active.size_bytes = offset;

    // Lock order: stream_writer -> stream_index (ensures disk & index ordering match atomically)
    {
        let mut idx = inner.stream_index.write();
        for (seq, ts, seg_id, path, offset, payload_len, flen, topic) in indexed {
            idx.insert(StreamRecordMeta {
                seq,
                timestamp_ms: ts,
                segment_id: seg_id,
                path: &path,
                offset,
                payload_len,
                frame_bytes: flen,
                topic: &topic,
            });
        }
    }
    drop(sw);

    // Automatically enforce TTL & disk quota whenever a stream segment rotates
    if rotated
        && (inner.config.max_disk_bytes > 0
            || inner.config.effective_stream_retention_ms() > 0
            || inner.config.stream_retention_max_segments > 0)
    {
        prune_stream_segments(inner);
    }

    Ok(seqs)
}

pub(super) fn prune_stream_segments(inner: &Inner) -> u64 {
    let max_segs = inner.config.stream_retention_max_segments;
    let max_age_ms = inner.config.effective_stream_retention_ms();
    let max_disk_bytes = inner.config.max_disk_bytes;
    if max_segs == 0 && max_age_ms == 0 && max_disk_bytes == 0 {
        return 0;
    }

    let active_id = inner.stream_writer.lock().active.segment_id;
    let now = now_ms();
    let mut current_disk = if max_disk_bytes > 0 {
        compute_dir_disk_bytes(&inner.dir)
    } else {
        0
    };

    let (remove_ids, remove_paths): (HashSet<u64>, Vec<PathBuf>) = {
        let idx = inner.stream_index.read();
        let mut closed: Vec<&StreamSegmentMeta> = idx
            .segments
            .values()
            .filter(|m| m.segment_id < active_id)
            .collect();
        closed.sort_by_key(|m| m.segment_id);

        let mut ids = HashSet::new();
        let mut paths = Vec::new();

        // 1. Stream TTL expiry (`stream_retention_ms`)
        if max_age_ms > 0 {
            for m in &closed {
                if now.saturating_sub(m.max_ts_ms) > max_age_ms && ids.insert(m.segment_id) {
                    paths.push(m.path.clone());
                    current_disk = current_disk.saturating_sub(m.size_bytes);
                }
            }
        }

        // 2. Max sealed segment count (`stream_retention_max_segments`)
        if max_segs > 0 {
            let remaining: Vec<&&StreamSegmentMeta> = closed
                .iter()
                .filter(|m| !ids.contains(&m.segment_id))
                .collect();
            if remaining.len() > max_segs {
                let excess = remaining.len() - max_segs;
                for m in remaining.into_iter().take(excess) {
                    if ids.insert(m.segment_id) {
                        paths.push(m.path.clone());
                        current_disk = current_disk.saturating_sub(m.size_bytes);
                    }
                }
            }
        }

        // 3. Disk quota enforcement (`max_disk_bytes`) — evict oldest sealed segments until within quota
        if max_disk_bytes > 0 && current_disk > max_disk_bytes {
            for m in &closed {
                if current_disk <= max_disk_bytes {
                    break;
                }
                if ids.insert(m.segment_id) {
                    paths.push(m.path.clone());
                    current_disk = current_disk.saturating_sub(m.size_bytes);
                }
            }
        }

        (ids, paths)
    };

    let evicted = remove_ids.len() as u64;
    if evicted > 0 {
        inner.stream_index.write().remove_segments(&remove_ids);
        for p in remove_paths {
            let _ = fs::remove_file(p);
        }
        inner.evicted_segments.fetch_add(evicted, Ordering::Relaxed);
    }
    evicted
}

pub(super) fn read_stream_entries(
    dir: &Path,
    entries: &[(u64, u64, u32)],
) -> io::Result<Vec<StreamMessage>> {
    let mut out = Vec::with_capacity(entries.len());
    let mut opened_seg: Option<(u64, File)> = None;

    for &(seg_id, offset, payload_len) in entries {
        let file = match &mut opened_seg {
            Some((id, f)) if *id == seg_id => f,
            _ => {
                let path = segment_path(dir, "stream-", seg_id);
                let f = match File::open(&path) {
                    Ok(f) => f,
                    // Sealed segment may have been concurrently evicted by TTL or disk quota
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                &mut opened_seg.insert((seg_id, f)).1
            }
        };

        let frame_len = FRAME_HEADER_LEN + payload_len as usize;
        let mut buf = vec![0u8; frame_len];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut buf)?;

        if let Some((KIND_STREAM_MSG, payload)) = decode_single_frame(&buf) {
            if let Ok(msg) = serde_json::from_slice::<StreamMessage>(payload) {
                out.push(msg);
            }
        }
    }
    Ok(out)
}
