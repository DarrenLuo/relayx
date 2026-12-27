//! Bounded memory + disk spillover queue (`HybridBuffer`) and async batch runner (`BridgeRunner`).

use crate::circuit_breaker::CircuitBreaker;
use crate::types::{
    BridgeError, BridgeHealth, BridgeMessage, BridgeMetrics, BufferConfig, OverflowPolicy, Sink,
};
use parking_lot::Mutex;
use std::collections::VecDeque;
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

struct DiskSpillState {
    dir: PathBuf,
    max_disk_bytes: u64,
    total_disk_bytes: u64,
    disk_item_count: usize,
    segments: VecDeque<SegmentMeta>,
    next_seg_id: u64,
    read_offset: u64,
}

#[derive(Debug, Clone)]
struct SegmentMeta {
    id: u64,
    path: PathBuf,
    size_bytes: u64,
}

impl DiskSpillState {
    fn open(dir: PathBuf, max_disk_bytes: u64) -> std::io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut existing = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
                if let Some(rest) = fname
                    .strip_prefix("seg_")
                    .and_then(|s| s.strip_suffix(".bin"))
                {
                    if let Ok(id) = rest.parse::<u64>() {
                        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        existing.push(SegmentMeta {
                            id,
                            path,
                            size_bytes,
                        });
                    }
                }
            }
        }
        existing.sort_by_key(|s| s.id);
        let next_seg_id = existing.last().map(|s| s.id + 1).unwrap_or(1);
        let total_disk_bytes: u64 = existing.iter().map(|s| s.size_bytes).sum();
        let disk_item_count = count_records_in_segments(&existing);

        Ok(Self {
            dir,
            max_disk_bytes,
            total_disk_bytes,
            disk_item_count,
            segments: VecDeque::from(existing),
            next_seg_id,
            read_offset: 0,
        })
    }

    fn append(&mut self, msg: &BridgeMessage) -> Result<(), BridgeError> {
        let payload =
            serde_json::to_vec(msg).map_err(|e| BridgeError::Serialization(e.to_string()))?;
        let record_len = 4u64 + payload.len() as u64;
        if self.total_disk_bytes.saturating_add(record_len) > self.max_disk_bytes {
            return Err(BridgeError::BufferFull);
        }

        let need_new_seg = self
            .segments
            .back()
            .map(|s| s.size_bytes >= MAX_SEGMENT_BYTES)
            .unwrap_or(true);

        if need_new_seg {
            let id = self.next_seg_id;
            self.next_seg_id += 1;
            let path = self.dir.join(format!("seg_{:012}.bin", id));
            self.segments.push_back(SegmentMeta {
                id,
                path,
                size_bytes: 0,
            });
        }

        let back = self.segments.back_mut().ok_or(BridgeError::BufferFull)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&back.path)?;
        let len_u32 = payload.len() as u32;
        f.write_all(&len_u32.to_be_bytes())?;
        f.write_all(&payload)?;
        f.flush()?;

        back.size_bytes += record_len;
        self.total_disk_bytes += record_len;
        self.disk_item_count += 1;
        Ok(())
    }

    fn pop_up_to(&mut self, max_items: usize) -> Vec<BridgeMessage> {
        let mut out = Vec::new();
        while out.len() < max_items {
            let Some(front) = self.segments.front().cloned() else {
                break;
            };
            let Ok(mut f) = File::open(&front.path) else {
                self.remove_front_segment();
                continue;
            };
            if f.seek(SeekFrom::Start(self.read_offset)).is_err() {
                self.remove_front_segment();
                continue;
            }

            let mut seg_exhausted = false;
            while out.len() < max_items {
                let mut len_buf = [0u8; 4];
                match f.read_exact(&mut len_buf) {
                    Ok(()) => {}
                    Err(_) => {
                        seg_exhausted = true;
                        break;
                    }
                }
                let rec_len = u32::from_be_bytes(len_buf) as usize;
                if rec_len > 32 * 1024 * 1024 {
                    seg_exhausted = true;
                    break;
                }
                let mut data = vec![0u8; rec_len];
                if f.read_exact(&mut data).is_err() {
                    seg_exhausted = true;
                    break;
                }
                self.read_offset += 4 + rec_len as u64;
                self.disk_item_count = self.disk_item_count.saturating_sub(1);
                if let Ok(msg) = serde_json::from_slice::<BridgeMessage>(&data) {
                    out.push(msg);
                }
            }

            if seg_exhausted || self.read_offset >= front.size_bytes {
                self.remove_front_segment();
            } else {
                break;
            }
        }
        out
    }

    fn remove_front_segment(&mut self) {
        if let Some(front) = self.segments.pop_front() {
            self.total_disk_bytes = self.total_disk_bytes.saturating_sub(front.size_bytes);
            let _ = fs::remove_file(&front.path);
            self.read_offset = 0;
        }
    }
}

fn count_records_in_segments(segs: &[SegmentMeta]) -> usize {
    let mut count = 0usize;
    for s in segs {
        if let Ok(mut f) = File::open(&s.path) {
            let mut len_buf = [0u8; 4];
            while f.read_exact(&mut len_buf).is_ok() {
                let rec_len = u32::from_be_bytes(len_buf) as i64;
                if f.seek(SeekFrom::Current(rec_len)).is_err() {
                    break;
                }
                count += 1;
            }
        }
    }
    count
}

struct BufferInner {
    memory: VecDeque<BridgeMessage>,
    disk: Option<DiskSpillState>,
}

/// Thread-safe bounded memory queue with optional disk spillover.
pub struct HybridBuffer {
    config: BufferConfig,
    inner: Mutex<BufferInner>,
    notify: Notify,
}

impl HybridBuffer {
    /// Create a new [`HybridBuffer`] and open/recover any configured disk spillover directory.
    pub fn new(config: BufferConfig) -> Result<Self, BridgeError> {
        let disk = match &config.disk_dir {
            Some(dir) => Some(DiskSpillState::open(dir.clone(), config.max_disk_bytes)?),
            None => None,
        };
        Ok(Self {
            config,
            inner: Mutex::new(BufferInner {
                memory: VecDeque::new(),
                disk,
            }),
            notify: Notify::new(),
        })
    }

    /// Push a message into memory or disk spillover according to configured bounds and overflow policy.
    pub fn push(&self, msg: BridgeMessage) -> PushResult {
        let mut guard = self.inner.lock();
        let cap = self.config.max_memory_items.max(1);

        // Preserve FIFO ordering: if disk already holds spilled messages, keep appending to disk
        let has_disk_backlog = guard
            .disk
            .as_ref()
            .map(|d| d.disk_item_count > 0)
            .unwrap_or(false);

        if guard.memory.len() < cap && !has_disk_backlog {
            guard.memory.push_back(msg);
            drop(guard);
            self.notify.notify_one();
            return PushResult::QueuedMemory;
        }

        if let Some(disk) = guard.disk.as_mut() {
            if disk.append(&msg).is_ok() {
                drop(guard);
                self.notify.notify_one();
                return PushResult::SpilledToDisk;
            }
        }

        match self.config.overflow_policy {
            OverflowPolicy::DropOldest => {
                if !guard.memory.is_empty() {
                    guard.memory.pop_front();
                    guard.memory.push_back(msg);
                } else if let Some(disk) = guard.disk.as_mut() {
                    disk.remove_front_segment();
                    let _ = disk.append(&msg);
                }
                drop(guard);
                self.notify.notify_one();
                PushResult::DroppedOldest
            }
            OverflowPolicy::DropNewest => PushResult::DroppedNewest,
        }
    }

    /// Pop up to `max_items` messages in FIFO order from memory first, then disk spillover segments.
    pub fn pop_batch(&self, max_items: usize) -> Vec<BridgeMessage> {
        let mut guard = self.inner.lock();
        let mut batch = Vec::with_capacity(max_items.min(1024));

        while batch.len() < max_items {
            if let Some(m) = guard.memory.pop_front() {
                batch.push(m);
            } else {
                break;
            }
        }

        if batch.len() < max_items {
            if let Some(disk) = guard.disk.as_mut() {
                let remaining = max_items - batch.len();
                let spilled = disk.pop_up_to(remaining);
                batch.extend(spilled);
            }
        }

        batch
    }

    /// Requeue a failed batch at the front of memory queue so retries preserve ordering.
    pub fn requeue_front(&self, batch: Vec<BridgeMessage>) -> usize {
        let mut guard = self.inner.lock();
        let cap = self.config.max_memory_items.max(1);
        let mut requeued = 0usize;
        let mut dropped = 0usize;
        for msg in batch.into_iter().rev() {
            if guard.memory.len() < cap {
                guard.memory.push_front(msg);
                requeued += 1;
            } else {
                dropped += 1;
            }
        }
        drop(guard);
        if requeued > 0 {
            self.notify.notify_one();
        }
        dropped
    }

    /// Total number of buffered messages across memory and disk spillover.
    pub fn len(&self) -> usize {
        let guard = self.inner.lock();
        guard.memory.len() + guard.disk.as_ref().map(|d| d.disk_item_count).unwrap_or(0)
    }

    /// Return `true` when neither memory nor disk holds any buffered messages.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Current total bytes occupied by disk spillover segments.
    pub fn disk_bytes(&self) -> u64 {
        self.inner
            .lock()
            .disk
            .as_ref()
            .map(|d| d.total_disk_bytes)
            .unwrap_or(0)
    }

    /// Configured disk spillover directory path, if enabled.
    pub fn disk_dir(&self) -> Option<&Path> {
        self.config.disk_dir.as_deref()
    }

    /// Await until at least one message is queued in the buffer.
    pub async fn wait_for_data(&self) {
        if !self.is_empty() {
            return;
        }
        self.notify.notified().await;
    }
}

/// Async batching worker driving a `Sink` with `HybridBuffer`, `CircuitBreaker`, retries, and health tracking.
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
    match sink.connect().await {
        Ok(()) => {
            *health.write() = BridgeHealth::Connected;
        }
        Err(e) => {
            *health.write() = BridgeHealth::Disconnected {
                reason: e.to_string(),
            };
        }
    }

    let batch_size = buffer_cfg.batch_size.max(1);
    let batch_wait = Duration::from_millis(buffer_cfg.batch_time_ms.max(1));

    loop {
        if *shutdown.borrow() {
            break;
        }

        if buffer.is_empty() {
            tokio::select! {
                _ = buffer.wait_for_data() => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }

        // Wait briefly to accumulate a batch if fewer than batch_size items are queued
        if buffer.len() < batch_size && !*shutdown.borrow() {
            tokio::select! {
                _ = tokio::time::sleep(batch_wait) => {}
                _ = shutdown.changed() => {}
            }
        }

        if !breaker.allow_request() {
            *health.write() = BridgeHealth::Disconnected {
                reason: "circuit breaker open".into(),
            };
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                _ = shutdown.changed() => {}
            }
            continue;
        }

        let batch = buffer.pop_batch(batch_size);
        metrics
            .buffered
            .store(buffer.len() as u64, Ordering::Relaxed);
        if batch.is_empty() {
            continue;
        }

        let batch_len = batch.len() as u64;
        metrics.inflight.fetch_add(batch_len, Ordering::Relaxed);

        let mut delivered = false;
        let mut last_err = String::new();
        for attempt in 0..=buffer_cfg.max_retries {
            if attempt > 0 {
                metrics.retried.fetch_add(batch_len, Ordering::Relaxed);
                let backoff = buffer_cfg
                    .retry_backoff_ms
                    .saturating_mul(1u64 << attempt.min(6));
                tokio::time::sleep(Duration::from_millis(backoff.min(10_000))).await;
            }

            match sink.send_batch(&batch).await {
                Ok(()) => {
                    breaker.record_success();
                    metrics.record_sent(batch_len);
                    *health.write() = BridgeHealth::Connected;
                    delivered = true;
                    break;
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }

        metrics.inflight.fetch_sub(batch_len, Ordering::Relaxed);

        if !delivered {
            breaker.record_failure();
            metrics.record_error(last_err.clone());
            *health.write() = BridgeHealth::Disconnected { reason: last_err };
            let dropped = buffer.requeue_front(batch);
            if dropped > 0 {
                metrics.dropped.fetch_add(dropped as u64, Ordering::Relaxed);
            }
            metrics
                .buffered
                .store(buffer.len() as u64, Ordering::Relaxed);
        }
    }

    let _ = sink.disconnect().await;
    *health.write() = BridgeHealth::Stopped;
}
