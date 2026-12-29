//! Topic-interned Durable Stream index, segmented writes, wildcard replay, and quota/TTL pruning.

use super::wal::{
    compute_dir_disk_bytes, decode_single_frame, encode_frame, segment_path, FRAME_HEADER_LEN,
    KIND_STREAM_MSG,
};
use super::{now_ms, Inner};
use crate::StreamMessage;
use relayx_proto::topic_matches;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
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
    pub(super) topic_to_id: HashMap<String, u32>,
    pub(super) id_to_topic: Vec<String>,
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
        // Compact the dictionary in one pass over entries, moving each live topic once.
        let mut remap = vec![None; self.id_to_topic.len()];
        let mut topics = Vec::new();
        self.entries.retain_mut(|entry| {
            if removed_ids.contains(&entry.segment_id) {
                return false;
            }
            let old = entry.topic_id as usize;
            entry.topic_id = *remap[old].get_or_insert_with(|| {
                let id = topics.len() as u32;
                topics.push(std::mem::take(&mut self.id_to_topic[old]));
                id
            });
            true
        });
        self.topic_to_id = topics
            .iter()
            .enumerate()
            .map(|(id, topic)| (topic.clone(), id as u32))
            .collect();
        self.id_to_topic = topics;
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

    let mut next = inner.stream_next_seq.load(Ordering::Relaxed);
    for mut msg in msgs {
        let seq = if msg.seq == 0 { next } else { msg.seq };
        next = next.max(
            seq.checked_add(1)
                .ok_or_else(|| io::Error::other("stream sequence exhausted"))?,
        );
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
        sw.active.rotate(
            &inner.dir,
            "stream-",
            inner.config.effective_sync_mode(),
            &inner.last_stream_sync_ms,
        )?;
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

    sw.active.append_frame(
        &combined,
        inner.config.effective_sync_mode(),
        &inner.last_stream_sync_ms,
    )?;
    inner.stream_next_seq.store(next, Ordering::Relaxed);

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

    let candidates = {
        let idx = inner.stream_index.read();
        let mut paths = Vec::new();
        let mut closed = Vec::new();
        for m in idx.segments.values().filter(|m| m.segment_id < active_id) {
            if max_age_ms > 0 && now.saturating_sub(m.max_ts_ms) > max_age_ms {
                paths.push((m.segment_id, m.path.clone()));
                current_disk = current_disk.saturating_sub(m.size_bytes);
            } else {
                closed.push(m);
            }
        }

        // After TTL expiry, evict oldest sealed segments until both limits are met.
        closed.sort_by_key(|m| m.segment_id);
        let excess = if max_segs > 0 {
            closed.len().saturating_sub(max_segs)
        } else {
            0
        };
        for (i, m) in closed.into_iter().enumerate() {
            if i >= excess && (max_disk_bytes == 0 || current_disk <= max_disk_bytes) {
                break;
            }
            paths.push((m.segment_id, m.path.clone()));
            current_disk = current_disk.saturating_sub(m.size_bytes);
        }
        paths
    };

    let mut unlinked_ids = HashSet::new();
    for (seg_id, path) in candidates {
        if let Err(err) = fs::remove_file(&path) {
            if err.kind() != io::ErrorKind::NotFound {
                tracing::warn!(seg_id, path = %path.display(), %err, "Failed to unlink stream segment, will retry");
                continue;
            }
        }
        unlinked_ids.insert(seg_id);
    }
    if unlinked_ids.is_empty() {
        return 0;
    }
    let mut idx = inner.stream_index.write();
    // A concurrent prune may already have accounted for the same sealed segments.
    unlinked_ids.retain(|id| idx.segments.contains_key(id));
    idx.remove_segments(&unlinked_ids);
    let evicted = unlinked_ids.len() as u64;
    inner.evicted_segments.fetch_add(evicted, Ordering::Relaxed);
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
