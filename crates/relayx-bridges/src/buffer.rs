//! Bounded memory and disk spillover queue with a lease-based async sink worker.

use crate::circuit_breaker::CircuitBreaker;
use crate::types::{
    BridgeError, BridgeHealth, BridgeMessage, BridgeMetrics, BufferConfig, OverflowPolicy, Sink,
};
use parking_lot::Mutex;
use std::collections::{HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Notify};

const MAX_SEGMENT_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB per spillover segment file

/// Outcome of pushing a message into [`HybridBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushResult {
    /// Enqueued directly into the in-memory ring buffer.
    QueuedMemory,
    /// Appended to a disk spillover segment file.
    SpilledToDisk,
    /// Evicted an older message to admit the new one under `DropOldest`.
    DroppedOldest,
    /// Rejected the new message under `DropNewest`.
    DroppedNewest,
}

/// The serialized payload and its four-byte length prefix must fit in the disk budget.
const MAX_SPILL_RECORD_BYTES: u64 = 32 * 1024 * 1024;

struct DiskSpillState {
    dir: PathBuf,
    max_disk_bytes: u64,
    total_disk_bytes: u64,
    disk_item_count: usize,
    segments: VecDeque<SegmentMeta>,
    next_seg_id: u64,
}

#[derive(Debug, Clone)]
struct SegmentMeta {
    id: u64,
    path: PathBuf,
    size_bytes: u64,
    offset: u64,
    remaining: usize,
}

impl SegmentMeta {
    fn copy_live(&self, target: &mut File) -> Result<(), BridgeError> {
        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(self.offset))?;
        if std::io::copy(&mut file, target)? != self.size_bytes - self.offset {
            return Err(BridgeError::Io(std::io::ErrorKind::UnexpectedEof.into()));
        }
        Ok(())
    }
}

#[derive(Default)]
struct DiskRead {
    count: usize,
    end_offset: u64,
}

fn record_limit(max_disk_bytes: u64) -> u64 {
    MAX_SPILL_RECORD_BYTES.min(max_disk_bytes.saturating_sub(4))
}

fn encode_record(msg: &BridgeMessage, budget: u64) -> Result<Vec<u8>, BridgeError> {
    let mut record = vec![0; 4];
    serde_json::to_writer(&mut record, msg)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let size = record.len() - 4;
    if size as u64 > record_limit(budget) {
        return Err(BridgeError::Serialization(format!(
            "spill record of {size} bytes exceeds limit {}",
            record_limit(budget)
        )));
    }
    record[..4].copy_from_slice(&(size as u32).to_be_bytes());
    Ok(record)
}

// EOF is clean only at the known segment boundary. Ordinary I/O failures
// propagate unchanged so a temporary access error cannot discard records.
fn read_record(
    file: &mut File,
    offset: u64,
    size: u64,
    budget: u64,
) -> Result<(BridgeMessage, u64), BridgeError> {
    let mut header = [0; 4];
    file.read_exact(&mut header)?;
    let len = u64::from(u32::from_be_bytes(header));
    if len > record_limit(budget) || len + 4 > size.saturating_sub(offset) {
        return Err(BridgeError::Serialization(format!(
            "invalid spill length {len} at {offset}"
        )));
    }
    let mut bytes = vec![0; len as usize];
    file.read_exact(&mut bytes)?;
    let msg = serde_json::from_slice(&bytes)
        .map_err(|e| BridgeError::Serialization(format!("bad spill record at {offset}: {e}")))?;
    Ok((msg, offset + 4 + len))
}

fn corrupt(err: &BridgeError) -> bool {
    matches!(err, BridgeError::Serialization(_))
        || matches!(err, BridgeError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof)
}

impl DiskSpillState {
    fn open(dir: PathBuf, max_disk_bytes: u64) -> Result<Self, BridgeError> {
        fs::create_dir_all(&dir)?;
        let mut ids = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let name = entry?.file_name();
            if let Some(id) = name
                .to_str()
                .and_then(|s| s.strip_prefix("seg_"))
                .and_then(|s| s.strip_suffix(".bin"))
                .and_then(|s| s.parse::<u64>().ok())
            {
                ids.push(id);
            }
        }
        ids.sort_unstable();
        let next_seg_id = ids.last().copied().unwrap_or(0).saturating_add(1);
        let cursor: Vec<(u64, u64)> = match fs::read(dir.join("cursor.meta")) {
            Ok(data) => serde_json::from_slice(&data)
                .map_err(|e| BridgeError::Serialization(format!("invalid spill cursor: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                ids.iter().map(|id| (*id, 0)).collect()
            }
            Err(e) => return Err(e.into()),
        };
        let mut disk = Self {
            dir,
            max_disk_bytes,
            total_disk_bytes: 0,
            disk_item_count: 0,
            segments: VecDeque::new(),
            next_seg_id,
        };
        let mut segments = VecDeque::new();
        for (id, offset) in cursor {
            if let Some(seg) = disk.recover_segment(id, offset)? {
                segments.push_back(seg);
            }
        }
        disk.install(segments)?;
        // A crash between publishing the cursor and unlinking retired files
        // must never resurrect an acknowledged prefix.
        let active: HashSet<_> = disk.segments.iter().map(|s| s.id).collect();
        for id in ids {
            if !active.contains(&id) {
                disk.unlink(&disk.path(id));
            }
        }
        Ok(disk)
    }

    fn path(&self, id: u64) -> PathBuf {
        self.dir.join(format!("seg_{id:012}.bin"))
    }

    fn recover_segment(&self, id: u64, offset: u64) -> Result<Option<SegmentMeta>, BridgeError> {
        let path = self.path(id);
        let mut file = File::open(&path)?;
        let mut size_bytes = file.metadata()?.len();
        if offset > size_bytes {
            return Err(BridgeError::Serialization(format!(
                "cursor beyond spill segment {id}"
            )));
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut pos = offset;
        let mut remaining = 0;
        while pos < size_bytes {
            match read_record(&mut file, pos, size_bytes, self.max_disk_bytes) {
                Ok((_, end)) => {
                    remaining += 1;
                    pos = end;
                }
                Err(e) if corrupt(&e) => {
                    drop(file);
                    self.quarantine(&path, &e)?;
                    // Keep the complete unacknowledged prefix of a torn append.
                    OpenOptions::new().write(true).open(&path)?.set_len(pos)?;
                    size_bytes = pos;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok((remaining > 0).then_some(SegmentMeta {
            id,
            path,
            size_bytes,
            offset,
            remaining,
        }))
    }

    fn quarantine(&self, path: &Path, err: &BridgeError) -> Result<(), BridgeError> {
        let backup = path.with_extension(format!("{}.corrupt", crate::types::now_ms()));
        fs::copy(path, &backup)?;
        tracing::error!(?path, ?backup, error = %err, "quarantined damaged spill segment");
        Ok(())
    }

    fn unlink(&self, path: &Path) {
        if let Err(e) = fs::remove_file(path) {
            tracing::warn!(?path, error = %e, "could not remove retired spill segment");
        }
    }

    // Segment membership and read positions form one atomic commit. Appends to
    // an existing tail are recovered by scanning past the committed position.
    fn install(&mut self, next: VecDeque<SegmentMeta>) -> Result<(), BridgeError> {
        let cursor: Vec<_> = next.iter().map(|s| (s.id, s.offset)).collect();
        let tmp = self.dir.join("cursor.tmp");
        let mut file = File::create(&tmp)?;
        serde_json::to_writer(&mut file, &cursor)
            .map_err(|e| BridgeError::Serialization(e.to_string()))?;
        file.sync_all()?;
        drop(file);
        fs::rename(tmp, self.dir.join("cursor.meta"))?;
        #[cfg(unix)]
        if let Err(e) = File::open(&self.dir).and_then(|dir| dir.sync_all()) {
            tracing::warn!(error = %e, "spill directory sync failed");
        }
        self.total_disk_bytes = next.iter().map(|s| s.size_bytes).sum();
        self.disk_item_count = next.iter().map(|s| s.remaining).sum();
        let old = std::mem::replace(&mut self.segments, next);
        let active: HashSet<_> = self.segments.iter().map(|s| s.id).collect();
        for seg in old {
            if !active.contains(&seg.id) {
                self.unlink(&seg.path);
            }
        }
        Ok(())
    }

    // Failed staging/rename must not leak unaccounted files until the next restart.
    fn transaction(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<(), BridgeError>,
    ) -> Result<(), BridgeError> {
        let first = self.next_seg_id;
        let result = op(self);
        if result.is_err() {
            for id in first..self.next_seg_id {
                let path = self.path(id);
                if path.is_file() {
                    self.unlink(&path);
                }
            }
        }
        result
    }

    fn stage(
        &mut self,
        remaining: usize,
        write: impl FnOnce(&mut File) -> Result<(), BridgeError>,
    ) -> Result<SegmentMeta, BridgeError> {
        let id = self.next_seg_id;
        let next = id.checked_add(1).ok_or(BridgeError::BufferFull)?;
        let path = self.path(id);
        let mut file = File::create_new(&path)?;
        self.next_seg_id = next;
        write(&mut file)?;
        file.sync_all()?;
        let size_bytes = file.metadata()?.len();
        Ok(SegmentMeta {
            id,
            path,
            offset: 0,
            remaining,
            size_bytes,
        })
    }

    fn append(&mut self, msg: &BridgeMessage, leased: bool) -> Result<(), BridgeError> {
        let data = encode_record(msg, self.max_disk_bytes)?;
        let bytes = data.len() as u64;
        if self.total_disk_bytes.saturating_add(bytes) > self.max_disk_bytes {
            // A partial commit may have freed enough space in the head. A lease
            // pins byte offsets, so defer physical compaction while it is active.
            let reclaim = self.segments.front().map_or(0, |s| s.offset);
            if leased || self.total_disk_bytes - reclaim + bytes > self.max_disk_bytes {
                return Err(BridgeError::BufferFull);
            }
            return self.append_compacted(self.segments.clone(), &data);
        }
        if let Some(seg) = self
            .segments
            .back_mut()
            .filter(|s| s.size_bytes < MAX_SEGMENT_BYTES)
        {
            let mut file = OpenOptions::new().append(true).open(&seg.path)?;
            if let Err(e) = file.write_all(&data).and_then(|()| file.sync_data()) {
                file.set_len(seg.size_bytes)?;
                return Err(e.into());
            }
            seg.size_bytes += bytes;
            seg.remaining += 1;
            self.total_disk_bytes += bytes;
            self.disk_item_count += 1;
            return Ok(());
        }
        let mut next = self.segments.clone();
        next.push_back(self.stage(1, |f| Ok(f.write_all(&data)?))?);
        self.install(next)
    }

    fn peek(
        &mut self,
        count: usize,
        out: &mut Vec<BridgeMessage>,
    ) -> Result<DiskRead, BridgeError> {
        let mut read = DiskRead::default();
        for (index, seg) in self.segments.iter().enumerate() {
            if read.count == count {
                break;
            }
            let mut file = File::open(&seg.path)?;
            file.seek(SeekFrom::Start(seg.offset))?;
            let mut pos = seg.offset;
            while read.count < count && pos < seg.size_bytes {
                match read_record(&mut file, pos, seg.size_bytes, self.max_disk_bytes) {
                    Ok((msg, end)) => {
                        out.push(msg);
                        read.count += 1;
                        read.end_offset = end;
                        pos = end;
                    }
                    Err(e) if corrupt(&e) => {
                        drop(file);
                        let mut next = self.segments.clone();
                        match self.recover_segment(seg.id, seg.offset)? {
                            Some(valid) => next[index] = valid,
                            None => {
                                next.remove(index);
                            }
                        }
                        self.install(next)?;
                        return Err(e);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(read)
    }

    fn advanced(&self, read: &DiskRead) -> VecDeque<SegmentMeta> {
        let mut next = self.segments.clone();
        let mut left = read.count;
        while let Some(head) = next.front_mut() {
            if left == 0 {
                break;
            }
            if left < head.remaining {
                head.remaining -= left;
                head.offset = read.end_offset;
                break;
            }
            left -= head.remaining;
            next.pop_front();
        }
        next
    }

    // Reclaim consumed space without overwriting the live head. The next cursor
    // publishes the compacted segment and its replacement tail together.
    fn compact_head(&mut self, next: &mut VecDeque<SegmentMeta>) -> Result<(), BridgeError> {
        if let Some(head) = next.front_mut().filter(|s| s.offset > 0) {
            *head = self.stage(head.remaining, |file| head.copy_live(file))?;
        }
        Ok(())
    }

    fn replace_oldest(&mut self, msg: &BridgeMessage) -> Result<(), BridgeError> {
        let data = encode_record(msg, self.max_disk_bytes)?;
        let first = self.peek(1, &mut Vec::new())?;
        let next = self.advanced(&first);
        let live: u64 = next.iter().map(|s| s.size_bytes - s.offset).sum();
        if live + data.len() as u64 > self.max_disk_bytes {
            return Err(BridgeError::BufferFull);
        }
        self.append_compacted(next, &data)
    }

    fn append_compacted(
        &mut self,
        mut next: VecDeque<SegmentMeta>,
        data: &[u8],
    ) -> Result<(), BridgeError> {
        // Bound the number of files even during sustained DropOldest overflow.
        // Only the partially consumed head and a short tail need rewriting.
        let tail = if next
            .back()
            .is_some_and(|s| s.size_bytes - s.offset < MAX_SEGMENT_BYTES)
        {
            next.pop_back()
        } else {
            None
        };
        self.compact_head(&mut next)?;
        let remaining = tail.as_ref().map_or(1, |s| s.remaining + 1);
        next.push_back(self.stage(remaining, |file| {
            if let Some(tail) = tail {
                tail.copy_live(file)?;
            }
            Ok(file.write_all(data)?)
        })?);
        self.install(next)
    }

    fn prepend(
        &mut self,
        messages: &VecDeque<BridgeMessage>,
        start: usize,
    ) -> Result<(), BridgeError> {
        let mut next = self.segments.clone();
        self.compact_head(&mut next)?;
        let mut available = self
            .max_disk_bytes
            .saturating_sub(next.iter().map(|s| s.size_bytes).sum());
        let budget = self.max_disk_bytes;
        let prefix = self.stage(messages.len() - start, |file| {
            for msg in messages.iter().skip(start) {
                let data = encode_record(msg, budget)?;
                available = available
                    .checked_sub(data.len() as u64)
                    .ok_or(BridgeError::BufferFull)?;
                file.write_all(&data)?;
            }
            Ok(())
        })?;
        next.push_front(prefix);
        self.install(next)
    }
}

#[derive(Default)]
struct BufferInner {
    // Logical order is memory -> disk -> tail. A full disk can leave a free
    // memory slot after DropOldest, but newer records cannot jump the backlog.
    memory: VecDeque<BridgeMessage>,
    disk: Option<DiskSpillState>,
    tail: VecDeque<BridgeMessage>,
    leased: bool,
}

impl BufferInner {
    fn disk_len(&self) -> usize {
        self.disk.as_ref().map_or(0, |disk| disk.disk_item_count)
    }

    fn len(&self) -> usize {
        self.memory.len() + self.disk_len() + self.tail.len()
    }

    fn push(
        &mut self,
        msg: BridgeMessage,
        config: &BufferConfig,
    ) -> Result<PushResult, BridgeError> {
        let cap = config.max_memory_items.max(1);
        if self.disk_len() == 0 && self.tail.is_empty() && self.memory.len() < cap {
            self.memory.push_back(msg);
            return Ok(PushResult::QueuedMemory);
        }

        if self.leased && !self.tail.is_empty() {
            return Ok(PushResult::DroppedNewest);
        }
        if let Some(disk) = &mut self.disk {
            let oldest_tail = self.tail.front().unwrap_or(&msg);
            match disk.transaction(|d| d.append(oldest_tail, self.leased)) {
                Ok(()) => {
                    if self.tail.pop_front().is_some() {
                        self.tail.push_back(msg);
                    }
                    return Ok(PushResult::SpilledToDisk);
                }
                Err(BridgeError::BufferFull) => {}
                Err(e) => return Err(e),
            }
        }

        // Never steal the in-flight head. Eviction is only successful when the
        // new message is admitted and exactly one previous item is retired.
        if self.leased || config.overflow_policy == OverflowPolicy::DropNewest {
            return Ok(PushResult::DroppedNewest);
        }
        if self.memory.pop_front().is_some() {
            if self.disk_len() == 0 && self.tail.is_empty() {
                self.memory.push_back(msg);
            } else {
                self.tail.push_back(msg);
            }
        } else if self.disk_len() > 0 {
            let disk = self.disk.as_mut().ok_or(BridgeError::BufferFull)?;
            disk.transaction(|d| d.replace_oldest(self.tail.front().unwrap_or(&msg)))?;
            if self.tail.pop_front().is_some() {
                self.tail.push_back(msg);
            }
        } else if self.tail.pop_front().is_some() {
            self.tail.push_back(msg);
        } else {
            return Ok(PushResult::DroppedNewest);
        }
        Ok(PushResult::DroppedOldest)
    }
}

/// Thread-safe bounded memory queue with optional disk spillover.
pub struct HybridBuffer {
    config: BufferConfig,
    inner: Mutex<BufferInner>,
    notify: Notify,
}

/// A single outstanding FIFO reservation. Dropping it aborts the delivery,
/// including when the worker future is cancelled.
pub struct BatchLease<'a> {
    buffer: &'a HybridBuffer,
    messages: Vec<BridgeMessage>,
    memory_count: usize,
    disk_read: DiskRead,
    settled: bool,
}

impl BatchLease<'_> {
    /// Borrow the reserved messages in delivery order.
    pub fn messages(&self) -> &[BridgeMessage] {
        &self.messages
    }

    /// Durably acknowledge this batch before releasing its queue slots.
    pub fn commit_lease(self) -> Result<(), BridgeError> {
        self.commit().map(drop)
    }

    fn commit(mut self) -> Result<Vec<BridgeMessage>, BridgeError> {
        let mut inner = self.buffer.inner.lock();
        if self.disk_read.count > 0 {
            let disk = inner.disk.as_mut().ok_or(BridgeError::Stopped)?;
            disk.install(disk.advanced(&self.disk_read))?;
        }
        inner.memory.drain(..self.memory_count);
        inner
            .tail
            .drain(..self.messages.len() - self.memory_count - self.disk_read.count);
        if inner.disk_len() == 0 {
            let mut tail = std::mem::take(&mut inner.tail);
            inner.memory.append(&mut tail);
        }
        inner.leased = false;
        self.settled = true;
        Ok(std::mem::take(&mut self.messages))
    }

    /// Release the reservation without changing either tier or the durable cursor.
    pub fn abort_lease(self) {
        drop(self);
    }
}

impl Drop for BatchLease<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.buffer.inner.lock().leased = false;
            self.buffer.notify.notify_one();
        }
    }
}

impl HybridBuffer {
    /// Create a new buffer and recover any configured spillover directory.
    pub fn new(config: BufferConfig) -> Result<Self, BridgeError> {
        let disk = config
            .disk_dir
            .clone()
            .map(|dir| DiskSpillState::open(dir, config.max_disk_bytes))
            .transpose()?;
        Ok(Self {
            config,
            inner: Mutex::new(BufferInner {
                disk,
                ..Default::default()
            }),
            notify: Notify::new(),
        })
    }

    /// Reuse the stopped worker's queue, including both memory tiers. Open a new
    /// spill directory only after the previous worker has released its lease.
    pub(crate) fn replace(
        old: &Self,
        config: BufferConfig,
        prepared: Option<Self>,
    ) -> Result<Self, BridgeError> {
        let mut inner = old.inner.lock();
        if inner.leased {
            return Err(BridgeError::Stopped);
        }
        if let Some(new) = prepared {
            debug_assert_eq!(inner.disk_len(), 0);
            new.inner.lock().memory = std::mem::take(&mut inner.memory);
            return Ok(new);
        }
        if let Some(disk) = &mut inner.disk {
            disk.max_disk_bytes = config.max_disk_bytes;
        }
        Ok(Self {
            config,
            inner: Mutex::new(std::mem::take(&mut *inner)),
            notify: Notify::new(),
        })
    }

    /// Push a message with explicit spill encoding and I/O errors.
    pub fn try_push(&self, msg: BridgeMessage) -> Result<PushResult, BridgeError> {
        let result = self.inner.lock().push(msg, &self.config)?;
        if result != PushResult::DroppedNewest {
            self.notify.notify_one();
        }
        Ok(result)
    }

    /// Push a message, reporting any failed admission as DroppedNewest.
    pub fn push(&self, msg: BridgeMessage) -> PushResult {
        self.try_push(msg).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "bridge spill admission failed");
            PushResult::DroppedNewest
        })
    }

    /// Reserve a FIFO batch without moving its acknowledged cursor.
    pub fn pop_leased_batch(
        &self,
        max_items: usize,
    ) -> Result<Option<BatchLease<'_>>, BridgeError> {
        let mut inner = self.inner.lock();
        if inner.leased || max_items == 0 || inner.len() == 0 {
            return Ok(None);
        }
        let mut messages: Vec<_> = inner.memory.iter().take(max_items).cloned().collect();
        let memory_count = messages.len();
        let disk_read = match &mut inner.disk {
            Some(disk) => disk.peek(max_items - memory_count, &mut messages)?,
            None => DiskRead::default(),
        };
        messages.extend(inner.tail.iter().take(max_items - messages.len()).cloned());
        inner.leased = true;
        Ok(Some(BatchLease {
            buffer: self,
            messages,
            memory_count,
            disk_read,
            settled: false,
        }))
    }

    /// Immediately acknowledge and return a FIFO batch for non-worker callers.
    pub fn pop_batch(&self, max_items: usize) -> Vec<BridgeMessage> {
        match self.pop_leased_batch(max_items) {
            Ok(Some(lease)) => lease.commit().unwrap_or_else(|e| {
                tracing::error!(error = %e, "spill cursor commit failed");
                Vec::new()
            }),
            Ok(None) => Vec::new(),
            Err(e) => {
                tracing::error!(error = %e, "spill read failed");
                Vec::new()
            }
        }
    }

    /// Restore an explicitly popped prefix. Worker retries use lease abort instead.
    pub fn requeue_front(&self, batch: Vec<BridgeMessage>) -> usize {
        let mut inner = self.inner.lock();
        if inner.leased {
            return batch.len();
        }
        for msg in batch.into_iter().rev() {
            inner.memory.push_front(msg);
        }
        let cap = self
            .config
            .max_memory_items
            .max(1)
            .saturating_sub(inner.tail.len());
        let BufferInner { memory, disk, .. } = &mut *inner;
        if memory.len() > cap {
            if let Some(disk) = disk {
                match disk.transaction(|d| d.prepend(memory, cap)) {
                    Ok(()) => memory.truncate(cap),
                    Err(e) => tracing::warn!(error = %e, "keeping retry prefix in memory"),
                }
            }
        }
        drop(inner);
        self.notify.notify_one();
        0
    }

    /// Total unacknowledged messages across both tiers, including any lease.
    pub fn len(&self) -> usize {
        self.inner.lock().len()
    }

    /// Return true when no unacknowledged messages remain.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Current total bytes occupied by active disk segments.
    pub fn disk_bytes(&self) -> u64 {
        self.inner
            .lock()
            .disk
            .as_ref()
            .map_or(0, |d| d.total_disk_bytes)
    }

    /// Configured disk spillover directory path, if enabled.
    pub fn disk_dir(&self) -> Option<&Path> {
        self.config.disk_dir.as_deref()
    }

    /// Await until at least one message is queued in the buffer.
    pub async fn wait_for_data(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.is_empty() {
                return;
            }
            notified.await;
        }
    }
}

async fn retry_delivery(
    sink: &dyn Sink,
    batch: &[BridgeMessage],
    config: &BufferConfig,
    metrics: &BridgeMetrics,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), BridgeError> {
    for attempt in 0..=config.max_retries {
        if attempt > 0 {
            let backoff = config
                .retry_backoff_ms
                .saturating_mul(1u64 << attempt.min(6));
            tokio::select! {
                biased;
                _ = shutdown.changed() => return Err(BridgeError::Stopped),
                _ = tokio::time::sleep(Duration::from_millis(backoff.min(10_000))) => {}
            }
            metrics
                .retried
                .fetch_add(batch.len() as u64, Ordering::Relaxed);
        }
        let result = tokio::select! {
            biased;
            _ = shutdown.changed() => return Err(BridgeError::Stopped),
            result = sink.send_batch(batch) => result,
        };
        if result.is_ok() || attempt == config.max_retries {
            return result;
        }
    }
    unreachable!("at least one delivery attempt")
}

async fn batch_ready(
    buffer: &HybridBuffer,
    config: &BufferConfig,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    if *shutdown.borrow() || shutdown.has_changed().is_err() {
        return false;
    }
    tokio::select! {
        biased;
        _ = shutdown.changed() => false,
        _ = async {
            buffer.wait_for_data().await;
            if buffer.len() < config.batch_size.max(1) {
                tokio::time::sleep(Duration::from_millis(config.batch_time_ms.max(1))).await;
            }
        } => true,
    }
}

/// Async batching worker driving a sink with durable delivery leases and cancellable retries.
pub async fn run_sink_worker(
    sink: Arc<dyn Sink>,
    buffer: Arc<HybridBuffer>,
    breaker: Arc<CircuitBreaker>,
    metrics: Arc<BridgeMetrics>,
    health: Arc<parking_lot::RwLock<BridgeHealth>>,
    buffer_cfg: BufferConfig,
    mut shutdown: watch::Receiver<bool>,
) {
    *health.write() = BridgeHealth::Connecting;
    let connected = tokio::select! {
        biased;
        _ = shutdown.changed() => Err(BridgeError::Stopped),
        result = sink.connect() => result,
    };
    *health.write() = match connected {
        Ok(()) => BridgeHealth::Connected,
        Err(e) => BridgeHealth::Disconnected {
            reason: e.to_string(),
        },
    };
    let batch_size = buffer_cfg.batch_size.max(1);
    while batch_ready(&buffer, &buffer_cfg, &mut shutdown).await {
        let Some(permit) = breaker.try_acquire() else {
            *health.write() = BridgeHealth::Disconnected {
                reason: "circuit breaker open".into(),
            };
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(Duration::from_millis(200)) => continue,
            }
        };
        let lease = match buffer.pop_leased_batch(batch_size) {
            Ok(Some(lease)) => lease,
            Ok(None) => continue,
            Err(e) => {
                metrics.record_error(e.to_string());
                *health.write() = BridgeHealth::Disconnected {
                    reason: e.to_string(),
                };
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(200)) => continue,
                }
            }
        };
        let count = lease.messages().len() as u64;
        metrics.inflight.fetch_add(count, Ordering::Relaxed);
        metrics.buffered.store(
            (buffer.len() as u64).saturating_sub(count),
            Ordering::Relaxed,
        );
        let delivery = retry_delivery(
            &*sink,
            lease.messages(),
            &buffer_cfg,
            &metrics,
            &mut shutdown,
        )
        .await;
        metrics.inflight.fetch_sub(count, Ordering::Relaxed);
        let result = match delivery {
            Ok(()) => lease.commit_lease(),
            Err(e) => {
                lease.abort_lease();
                Err(e)
            }
        };
        metrics
            .buffered
            .store(buffer.len() as u64, Ordering::Relaxed);
        match result {
            Ok(()) => {
                permit.record_success();
                metrics.record_sent(count);
                *health.write() = BridgeHealth::Connected;
            }
            Err(BridgeError::Stopped) if *shutdown.borrow() || shutdown.has_changed().is_err() => {
                break
            }
            Err(e) => {
                permit.record_failure();
                metrics.record_error(e.to_string());
                *health.write() = BridgeHealth::Disconnected {
                    reason: e.to_string(),
                };
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(buffer_cfg.retry_backoff_ms.clamp(1, 10_000))) => {}
                }
            }
        }
    }
    let _ = sink.disconnect().await;
    *health.write() = BridgeHealth::Stopped;
}
