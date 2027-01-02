//! Bounded memory and disk spillover queue with a lease-based async sink worker.

use crate::circuit_breaker::CircuitBreaker;
use crate::types::{
    BridgeError, BridgeHealth, BridgeMessage, BridgeMetrics, BufferConfig, OverflowPolicy, Sink,
};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::path::Path;
mod spill;
use spill::{encode_record, Command, DiskRead, PeekResult, Reply};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::time::Duration;
use tokio::sync::{oneshot, watch, Notify};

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

// Logical message bytes charged while resident in memory. Include envelope
// strings and metadata so a small payload cannot hide large headers.
fn message_memory_bytes(msg: &BridgeMessage) -> usize {
    msg.id.len()
        + msg.topic.len()
        + msg.payload.len()
        + msg.client_id.len()
        + msg.username.as_ref().map_or(0, String::len)
        + msg
            .headers
            .iter()
            .map(|(k, v)| k.len() + v.len())
            .sum::<usize>()
        + if msg.metadata.is_null() {
            0
        } else {
            msg.metadata.to_string().len()
        }
}

// Compute potentially large metadata and header sizes outside the queue lock.
struct Resident {
    msg: BridgeMessage,
    bytes: usize,
}

impl Resident {
    fn new(msg: BridgeMessage) -> Arc<Self> {
        let bytes = message_memory_bytes(&msg);
        Arc::new(Self { msg, bytes })
    }
}

#[derive(Default)]
struct BufferInner {
    // Logical order: memory -> disk -> tail. The size index includes writes
    // already admitted but still in the worker's FIFO.
    memory: VecDeque<Arc<Resident>>,
    tail: VecDeque<Arc<Resident>>,
    disk_sizes: VecDeque<u32>,
    disk_bytes: u64,
    memory_bytes: usize,
    pending_bytes: usize,
    pending: usize,
    error: Option<BridgeError>,
    prepending: bool,
    stopped: bool,
    leased_memory: usize,
    leased_disk: usize,
    leased_tail: usize,
    leased_bytes: usize,
}

impl BufferInner {
    fn leased(&self) -> bool {
        self.leased_memory + self.leased_disk + self.leased_tail != 0
    }

    fn release(&mut self) {
        self.leased_memory = 0;
        self.leased_disk = 0;
        self.leased_tail = 0;
        self.leased_bytes = 0;
    }

    fn commit(&mut self, committed_disk: usize) {
        self.memory.drain(..self.leased_memory);
        self.tail.drain(..self.leased_tail);
        self.memory_bytes -= self.leased_bytes;
        for size in self
            .disk_sizes
            .drain(..committed_disk.min(self.disk_sizes.len()))
        {
            self.disk_bytes -= u64::from(size);
        }
        if self.disk_sizes.is_empty() {
            self.memory.append(&mut self.tail);
        }
        self.release();
    }

    fn len(&self) -> usize {
        self.memory.len() + self.disk_sizes.len() + self.tail.len()
    }

    fn check_push(&mut self) -> Result<(), BridgeError> {
        if self.stopped {
            return Err(BridgeError::Stopped);
        }
        if self.prepending {
            return Err(BridgeError::BufferFull);
        }
        self.check_error()
    }

    fn fits(&self, bytes: usize, config: &BufferConfig) -> bool {
        self.memory.len() + self.tail.len() < config.max_memory_items.max(1)
            && self.memory_bytes + bytes <= config.max_memory_bytes
    }

    fn rotate(&mut self, msg: Arc<Resident>, config: &BufferConfig) -> PushResult {
        let bytes = msg.bytes;
        if config.overflow_policy != OverflowPolicy::DropOldest
            || self.leased_bytes + self.pending_bytes + bytes > config.max_memory_bytes
            || self.leased_memory + self.leased_tail >= config.max_memory_items.max(1)
        {
            return PushResult::DroppedNewest;
        }
        loop {
            let Some(old) = self
                .memory
                .remove(self.leased_memory)
                .or_else(|| self.tail.remove(self.leased_tail))
            else {
                return PushResult::DroppedNewest;
            };
            self.memory_bytes -= old.bytes;
            if self.fits(bytes, config) {
                break;
            }
        }
        self.memory_bytes += bytes;
        if self.disk_sizes.is_empty() && self.tail.is_empty() {
            self.memory.push_back(msg);
        } else {
            self.tail.push_back(msg);
        }
        PushResult::DroppedOldest
    }

    fn spill(
        &mut self,
        worker: &mpsc::Sender<Command>,
        data: Vec<u8>,
        msg: Arc<Resident>,
        config: &BufferConfig,
    ) -> Result<PushResult, BridgeError> {
        let size = data.len() as u64;
        let bytes = msg.bytes;
        let evict = self.disk_bytes + size > config.max_disk_bytes;
        let can_evict = config.overflow_policy == OverflowPolicy::DropOldest
            && self.memory.len() == self.leased_memory
            && self.leased_disk == 0
            && self.disk_sizes.front().is_some_and(|&head| {
                self.disk_bytes - u64::from(head) + size <= config.max_disk_bytes
            });
        let charge = self.tail.front().map_or(bytes, |old| old.bytes);
        if (evict && !can_evict) || self.memory_bytes + bytes > config.max_memory_bytes {
            return Ok(self.rotate(msg, config));
        }
        worker
            .send(Command::Append {
                data,
                evict,
                charge,
            })
            .map_err(|_| BridgeError::Stopped)?;
        if evict {
            self.disk_bytes -= u64::from(self.disk_sizes.pop_front().unwrap());
        }
        self.disk_sizes.push_back(size as u32);
        self.disk_bytes += size;
        self.memory_bytes += bytes;
        self.pending_bytes += charge;
        self.pending += 1;
        if self.tail.pop_front().is_some() {
            self.tail.push_back(msg);
        }
        Ok(if evict {
            PushResult::DroppedOldest
        } else {
            PushResult::SpilledToDisk
        })
    }
}

/// Thread-safe bounded memory queue with optional disk spillover.
pub struct HybridBuffer {
    config: BufferConfig,
    inner: Arc<Mutex<BufferInner>>,
    // Dropping the last sender requests a flush on the spill thread without waiting for I/O.
    worker: Option<mpsc::Sender<Command>>,
    notify: Notify,
}

/// A single outstanding FIFO reservation. Dropping it aborts the delivery,
/// including when the worker future is cancelled.
pub struct BatchLease<'a> {
    buffer: &'a HybridBuffer,
    messages: Vec<BridgeMessage>,
    disk_read: DiskRead,
    settled: bool,
}

impl BatchLease<'_> {
    /// Borrow the reserved messages in delivery order.
    pub fn messages(&self) -> &[BridgeMessage] {
        &self.messages
    }

    // The I/O thread takes responsibility for settling a submitted commit,
    // even if its caller is cancelled while awaiting the acknowledgement.
    fn submit(&mut self, reply: Reply<()>) -> Result<bool, BridgeError> {
        let mut state = self.buffer.inner.lock();
        if state.stopped {
            return Err(BridgeError::Stopped);
        }
        let disk = self.disk_read.count > 0;
        if disk {
            self.buffer
                .send(Command::Commit(std::mem::take(&mut self.disk_read), reply))?;
        } else {
            state.commit(0);
        }
        self.settled = true;
        Ok(disk)
    }

    /// Durably acknowledge this batch before releasing its queue slots.
    pub fn commit_lease(self) -> Result<(), BridgeError> {
        self.commit().map(drop)
    }

    fn commit(mut self) -> Result<Vec<BridgeMessage>, BridgeError> {
        let (tx, rx) = mpsc::channel();
        if self.submit(Reply::Sync(tx))? {
            rx.recv().map_err(|_| BridgeError::Stopped)??;
        }
        Ok(std::mem::take(&mut self.messages))
    }

    /// Acknowledge without blocking an executor thread on disk I/O.
    pub async fn commit_lease_async(mut self) -> Result<(), BridgeError> {
        let (tx, rx) = oneshot::channel();
        if self.submit(Reply::Async(tx))? {
            rx.await.map_err(|_| BridgeError::Stopped)??;
        }
        Ok(())
    }

    /// Release the reservation without changing either tier or the durable cursor.
    pub fn abort_lease(self) {
        drop(self);
    }
}

impl Drop for BatchLease<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.buffer.inner.lock().release();
            self.buffer.notify.notify_one();
        }
    }
}

impl HybridBuffer {
    /// Create a new buffer and recover any configured spillover directory.
    pub fn new(config: BufferConfig) -> Result<Self, BridgeError> {
        let inner = Arc::new(Mutex::new(BufferInner::default()));
        let worker = config
            .disk_dir
            .clone()
            .map(|dir| spill::spawn(dir, config.max_disk_bytes, inner.clone()))
            .transpose()?;
        Ok(Self {
            config,
            inner,
            worker,
            notify: Notify::new(),
        })
    }

    /// Transfer the stopped queue without letting a late worker commit to it.
    pub(crate) fn replace(
        old: &Self,
        config: BufferConfig,
        prepared: Option<Self>,
    ) -> Result<Self, BridgeError> {
        old.stop();
        let new = match prepared {
            Some(buf) => buf,
            None => Self::new(config)?,
        };
        {
            let mut state = old.inner.lock();
            let mut next = new.inner.lock();
            next.memory = std::mem::take(&mut state.memory);
            next.tail = std::mem::take(&mut state.tail);
            next.memory_bytes = std::mem::take(&mut state.memory_bytes);
            if next.disk_sizes.is_empty() {
                let mut tail = std::mem::take(&mut next.tail);
                next.memory.append(&mut tail);
            }
        }
        Ok(new)
    }

    fn send(&self, cmd: Command) -> Result<(), BridgeError> {
        self.worker
            .as_ref()
            .expect("disk enabled")
            .send(cmd)
            .map_err(|_| BridgeError::Stopped)
    }

    /// Push a message with synchronous spill encoding and projected accounting.
    pub fn try_push(&self, msg: BridgeMessage) -> Result<PushResult, BridgeError> {
        let msg = Resident::new(msg);
        let bytes = msg.bytes;
        let result = loop {
            let mut state = self.inner.lock();
            state.check_push()?;
            if state.disk_sizes.is_empty()
                && state.tail.is_empty()
                && state.fits(bytes, &self.config)
            {
                state.memory.push_back(msg);
                state.memory_bytes += bytes;
                break PushResult::QueuedMemory;
            }
            let Some(worker) = &self.worker else {
                break state.rotate(msg, &self.config);
            };
            if state.leased_tail > 0 {
                break state.rotate(msg, &self.config);
            }
            // Encoding can be expensive. Only publish the result if the
            // candidate is still at the head when we regain the lock.
            let candidate = state.tail.front().unwrap_or(&msg).clone();
            drop(state);
            let data = encode_record(&candidate.msg, self.config.max_disk_bytes)?;
            let mut state = self.inner.lock();
            state.check_push()?;
            if state.leased_tail > 0 || !Arc::ptr_eq(&candidate, state.tail.front().unwrap_or(&msg))
            {
                continue;
            }
            break state.spill(worker, data, msg, &self.config)?;
        };
        if result != PushResult::DroppedNewest {
            self.notify.notify_one();
        }
        Ok(result)
    }

    /// Push a message, reporting any failed admission as DroppedNewest.
    pub fn push(&self, msg: BridgeMessage) -> PushResult {
        self.try_push(msg).unwrap_or_else(|e| {
            tracing::warn!(error=%e,"bridge spill admission failed");
            PushResult::DroppedNewest
        })
    }

    fn reserve(
        &self,
        max_items: usize,
        reply: Reply<PeekResult>,
    ) -> Result<Option<BatchLease<'_>>, BridgeError> {
        let mut state = self.inner.lock();
        if state.stopped || state.leased() || state.prepending || max_items == 0 || state.len() == 0
        {
            return Ok(None);
        }
        let memory = max_items.min(state.memory.len());
        let disk = (max_items - memory).min(state.disk_sizes.len());
        let tail = (max_items - memory - disk).min(state.tail.len());
        if disk > 0 {
            self.send(Command::Peek(disk, reply))?;
        }
        let resident: Vec<_> = state
            .memory
            .iter()
            .take(memory)
            .chain(state.tail.iter().take(tail))
            .cloned()
            .collect();
        state.leased_memory = memory;
        state.leased_disk = disk;
        state.leased_tail = tail;
        state.leased_bytes = resident.iter().map(|m| m.bytes).sum();
        drop(state);
        let messages = resident.into_iter().map(|m| m.msg.clone()).collect();
        Ok(Some(BatchLease {
            buffer: self,
            messages,
            disk_read: DiskRead {
                count: disk,
                end_offset: 0,
            },
            settled: false,
        }))
    }

    fn complete_peek(
        &self,
        lease: &mut BatchLease<'_>,
        (read, messages): PeekResult,
    ) -> Result<(), BridgeError> {
        let mut state = self.inner.lock();
        if state.stopped {
            return Err(BridgeError::Stopped);
        }
        // An earlier cancelled peek may have repaired a torn segment since reserve.
        state.leased_disk = read.count.min(state.disk_sizes.len());
        let offset = state.leased_memory;
        drop(state);
        lease.disk_read = read;
        lease.messages.splice(offset..offset, messages);
        Ok(())
    }

    /// Reserve a FIFO batch without moving its acknowledged cursor.
    pub fn pop_leased_batch(
        &self,
        max_items: usize,
    ) -> Result<Option<BatchLease<'_>>, BridgeError> {
        let (tx, rx) = mpsc::channel();
        let Some(mut lease) = self.reserve(max_items, Reply::Sync(tx))? else {
            return Ok(None);
        };
        if lease.disk_read.count > 0 {
            self.complete_peek(&mut lease, rx.recv().map_err(|_| BridgeError::Stopped)??)?;
        }
        Ok(Some(lease))
    }

    /// Reserve a FIFO batch without blocking the executor on disk reads.
    pub async fn pop_leased_batch_async(
        &self,
        max_items: usize,
    ) -> Result<Option<BatchLease<'_>>, BridgeError> {
        let (tx, rx) = oneshot::channel();
        let Some(mut lease) = self.reserve(max_items, Reply::Async(tx))? else {
            return Ok(None);
        };
        if lease.disk_read.count > 0 {
            self.complete_peek(&mut lease, rx.await.map_err(|_| BridgeError::Stopped)??)?;
        }
        Ok(Some(lease))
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
        let batch: Vec<_> = batch.into_iter().map(Resident::new).collect();
        let mut state = self.inner.lock();
        if state.leased() || state.stopped || state.prepending {
            return batch.len();
        }
        for msg in batch.into_iter().rev() {
            state.memory_bytes += msg.bytes;
            state.memory.push_front(msg);
        }
        let cap = self
            .config
            .max_memory_items
            .max(1)
            .saturating_sub(state.tail.len());
        let mut bytes = state.memory_bytes;
        let mut overflow = VecDeque::new();
        while state.memory.len() > cap || bytes > self.config.max_memory_bytes {
            let Some(msg) = state.memory.pop_back() else {
                break;
            };
            bytes -= msg.bytes;
            overflow.push_front(msg);
        }
        let count = overflow.len();
        self.notify.notify_one();
        if count == 0 {
            return 0;
        }
        if self.worker.is_none() {
            state.memory_bytes = bytes;
            return count;
        }
        let (tx, rx) = mpsc::channel();
        if let Err(e) = self.send(Command::Prepend(overflow, tx)) {
            state.memory_bytes = bytes;
            tracing::error!(%e,"retry spill worker stopped");
            return count;
        }
        state.prepending = true;
        drop(state);
        let result = rx.recv().map_err(|_| BridgeError::Stopped).and_then(|r| r);
        self.notify.notify_one();
        if let Err(e) = result {
            tracing::error!(%e,"retry prefix spill failed");
            return count;
        }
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

    /// Bytes in unacknowledged and pending disk records, excluding retired prefixes.
    pub fn disk_bytes(&self) -> u64 {
        self.inner.lock().disk_bytes
    }

    /// Resident message bytes, including queued writes until the worker completes them.
    pub fn memory_bytes(&self) -> usize {
        self.inner.lock().memory_bytes
    }

    /// Wait for prior spill commands and surface write or sync errors.
    pub fn flush_disk(&self) -> Result<(), BridgeError> {
        if self.worker.is_none() {
            return Ok(());
        }
        let (tx, rx) = mpsc::channel();
        {
            let state = self.inner.lock();
            if state.stopped {
                return Err(BridgeError::Stopped);
            }
            self.send(Command::Flush(tx))?;
        }
        rx.recv().map_err(|_| BridgeError::Stopped)?
    }

    fn request_stop(&self, reply: Reply<()>) -> bool {
        let mut state = self.inner.lock();
        if state.stopped {
            return false;
        }
        state.stopped = true;
        if self.worker.is_none() {
            state.release();
            return false;
        }
        if let Err(err) = self.send(Command::Stop(reply)) {
            tracing::error!(%err, "spill worker stopped before flushing");
            state.release();
            return false;
        }
        true
    }

    /// Fence new writes and wait for the spill worker to flush and close the files.
    pub fn stop(&self) {
        let (tx, rx) = mpsc::channel();
        if self.request_stop(Reply::Sync(tx)) {
            if let Err(err) = rx.recv().unwrap_or(Err(BridgeError::Stopped)) {
                tracing::error!(%err, "failed to flush spill queue on shutdown");
            }
        }
    }

    /// Flush and close the spill queue without blocking the async executor.
    pub async fn stop_async(&self) {
        let (tx, rx) = oneshot::channel();
        if self.request_stop(Reply::Async(tx)) {
            if let Err(err) = rx.await.unwrap_or(Err(BridgeError::Stopped)) {
                tracing::error!(%err, "failed to flush spill queue on shutdown");
            }
        }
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
        _ = shutdown.changed() => return false,
        _ = buffer.wait_for_data()=>{}
    }
    if buffer.len() >= config.batch_size {
        return true;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(config.batch_time_ms.max(1));
    loop {
        let notified = buffer.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if buffer.len() >= config.batch_size {
            return true;
        }
        tokio::select! {
            biased;
            _=shutdown.changed()=>return false,
            _=tokio::time::sleep_until(deadline)=>return true,
            _=notified=>{}
        }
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
        let lease = match buffer.pop_leased_batch_async(batch_size).await {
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
            Ok(()) => lease.commit_lease_async().await,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_does_not_wait_for_paused_spill_worker() {
        let dir = std::env::temp_dir().join(format!(
            "relayx-spill-drop-{}",
            BridgeMessage::new("x", vec![]).id
        ));
        let buffer = HybridBuffer::new(BufferConfig {
            disk_dir: Some(dir.clone()),
            ..Default::default()
        })
        .unwrap();
        let (entered, paused) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        buffer.send(Command::Pause(entered, wait)).unwrap();
        paused.recv().unwrap();
        let (finished, rx) = mpsc::channel();
        let dropper = std::thread::spawn(move || {
            drop(buffer);
            finished.send(()).unwrap();
        });
        let result = rx.recv_timeout(Duration::from_secs(2));
        resume.send(()).unwrap();
        dropper.join().unwrap();
        result.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pending_spill_is_accounted_and_publish_does_not_wait_for_io() {
        let msg = BridgeMessage::new("x", vec![1; 256]);
        let dir = std::env::temp_dir().join(format!("relayx-paused-spill-{}", msg.id));
        let size = message_memory_bytes(&msg);
        let buffer = Arc::new(
            HybridBuffer::new(BufferConfig {
                max_memory_items: 1,
                max_memory_bytes: 2 * size,
                overflow_policy: OverflowPolicy::DropNewest,
                disk_dir: Some(dir.clone()),
                ..Default::default()
            })
            .unwrap(),
        );
        assert_eq!(buffer.push(msg.clone()), PushResult::QueuedMemory);
        let (entered, paused) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        buffer.send(Command::Pause(entered, wait)).unwrap();
        paused.recv().unwrap();
        let (done, rx) = mpsc::channel();
        let publisher = buffer.clone();
        let join = std::thread::spawn(move || {
            let result = publisher.try_push(msg.clone()).unwrap();
            done.send((result, publisher.memory_bytes(), publisher.push(msg)))
                .unwrap();
        });
        let result = rx.recv_timeout(Duration::from_secs(2));
        resume.send(()).unwrap();
        join.join().unwrap();
        assert_eq!(
            result.unwrap(),
            (
                PushResult::SpilledToDisk,
                size * 2,
                PushResult::DroppedNewest
            )
        );
        buffer.flush_disk().unwrap();
        assert_eq!(buffer.memory_bytes(), size);
        assert_eq!(buffer.pop_batch(2).len(), 2);
        assert_eq!(buffer.memory_bytes(), 0);
        buffer.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn cancelled_corrupt_peek_shortens_the_next_disk_lease() {
        let msg = BridgeMessage::new("a", vec![1]);
        let dir = std::env::temp_dir().join(format!("relayx-corrupt-peek-{}", msg.id));
        let buffer = HybridBuffer::new(BufferConfig {
            disk_dir: Some(dir.clone()),
            max_memory_items: 1,
            ..Default::default()
        })
        .unwrap();
        buffer.push(msg.clone());
        for _ in 0..5 {
            assert_eq!(buffer.push(msg.clone()), PushResult::SpilledToDisk);
        }
        buffer.flush_disk().unwrap();
        let size = buffer.disk_bytes() / 5;
        std::fs::OpenOptions::new()
            .write(true)
            .open(dir.join("seg_000000000001.bin"))
            .unwrap()
            .set_len(2 * size + 1)
            .unwrap();

        // Reserve both reads before the first can repair the torn segment.
        let (entered, paused) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        buffer.send(Command::Pause(entered, wait)).unwrap();
        paused.recv().unwrap();
        {
            let first = buffer.pop_leased_batch_async(6);
            tokio::pin!(first);
            assert!(futures_util::poll!(&mut first).is_pending());
        }
        let lease = {
            let second = buffer.pop_leased_batch_async(6);
            tokio::pin!(second);
            assert!(futures_util::poll!(&mut second).is_pending());
            resume.send(()).unwrap();
            second.await.unwrap().unwrap()
        };
        assert_eq!(lease.messages().len(), 3);
        assert_eq!(buffer.inner.lock().leased_disk, 2);
        assert_eq!((buffer.len(), buffer.disk_bytes()), (3, 2 * size));
        assert_eq!(buffer.push(msg), PushResult::SpilledToDisk);
        lease.commit_lease().unwrap();
        assert_eq!((buffer.len(), buffer.disk_bytes()), (1, size));
        assert_eq!(buffer.pop_batch(1).len(), 1);
        assert_eq!(
            (buffer.len(), buffer.disk_bytes(), buffer.memory_bytes()),
            (0, 0, 0)
        );
        buffer.stop_async().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn replacement_handles_an_oversized_tail_and_merges_it_without_disk() {
        let msg = BridgeMessage::new("tail", vec![1]);
        let dir = std::env::temp_dir().join(format!("relayx-replace-tail-{}", msg.id));
        let mut cfg = BufferConfig {
            disk_dir: Some(dir.clone()),
            max_memory_items: 1,
            max_disk_bytes: encode_record(&msg, u64::MAX).unwrap().len() as u64,
            ..Default::default()
        };
        let old = HybridBuffer::new(cfg.clone()).unwrap();
        assert_eq!(old.push(msg.clone()), PushResult::QueuedMemory);
        assert_eq!(old.push(msg.clone()), PushResult::SpilledToDisk);
        assert_eq!(old.push(msg.clone()), PushResult::DroppedOldest);
        let size = message_memory_bytes(&msg);
        cfg.max_memory_bytes = size - 1;
        let smaller = HybridBuffer::replace(&old, cfg, None).unwrap();
        assert_eq!(smaller.requeue_front(vec![msg]), 1);
        assert_eq!((smaller.len(), smaller.memory_bytes()), (2, size));

        let memory_only = HybridBuffer::replace(&smaller, BufferConfig::default(), None).unwrap();
        assert!(memory_only.inner.lock().tail.is_empty());
        memory_only.push(BridgeMessage::new("next", vec![]));
        let batch = memory_only.pop_batch(2);
        assert_eq!(batch[0].topic, "tail");
        assert_eq!(batch[1].topic, "next");
        assert_eq!(memory_only.memory_bytes(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn cancelling_async_disk_read_and_commit_preserves_cursor_order() {
        let msg = BridgeMessage::new("a", vec![1]);
        let dir = std::env::temp_dir().join(format!("relayx-cancel-spill-{}", msg.id));
        let buffer = HybridBuffer::new(BufferConfig {
            disk_dir: Some(dir.clone()),
            max_memory_items: 1,
            ..Default::default()
        })
        .unwrap();
        buffer.push(msg);
        buffer.push(BridgeMessage::new("b", vec![2]));
        let (entered, paused) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        buffer.send(Command::Pause(entered, wait)).unwrap();
        paused.recv().unwrap();
        {
            let read = buffer.pop_leased_batch_async(2);
            tokio::pin!(read);
            assert!(futures_util::poll!(&mut read).is_pending());
        }
        resume.send(()).unwrap();
        let lease = buffer.pop_leased_batch_async(2).await.unwrap().unwrap();
        assert_eq!(lease.messages()[1].topic, "b");
        let (entered, paused) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        buffer.send(Command::Pause(entered, wait)).unwrap();
        paused.recv().unwrap();
        {
            let commit = lease.commit_lease_async();
            tokio::pin!(commit);
            assert!(futures_util::poll!(&mut commit).is_pending());
        }
        resume.send(()).unwrap();
        buffer.flush_disk().unwrap();
        assert!(buffer.is_empty());
        assert_eq!(buffer.memory_bytes(), 0);
        buffer.stop_async().await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn byte_cap_pins_lease_and_evicts_only_if_new_message_can_fit() {
        let mut msg = BridgeMessage::new("t", vec![1; 100]);
        msg.headers.push(("header".into(), "abc".into()));
        msg.metadata = serde_json::json!({"x":[1,2]});
        let size = message_memory_bytes(&msg);
        let cfg: BufferConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.max_memory_bytes, 64 * 1024 * 1024);
        let buffer = HybridBuffer::new(BufferConfig {
            max_memory_bytes: size * 3,
            ..cfg
        })
        .unwrap();
        assert!(buffer.worker.is_none());
        for _ in 0..3 {
            assert_eq!(buffer.push(msg.clone()), PushResult::QueuedMemory);
        }
        let lease = buffer.pop_leased_batch(1).unwrap().unwrap();
        msg.payload.resize(101 + size, 0);
        assert_eq!(buffer.push(msg.clone()), PushResult::DroppedNewest);
        assert_eq!((buffer.len(), buffer.memory_bytes()), (3, size * 3));
        msg.payload.pop();
        assert_eq!(buffer.push(msg), PushResult::DroppedOldest);
        assert_eq!((buffer.len(), buffer.memory_bytes()), (2, size * 3));
        lease.commit_lease().unwrap();
        assert_eq!(buffer.memory_bytes(), size * 2);
        assert_eq!(buffer.pop_batch(1)[0].payload.len(), 100 + size);
        assert_eq!(buffer.memory_bytes(), 0);
    }

    #[tokio::test]
    async fn full_batch_wakes_before_deadline() {
        let cfg = BufferConfig {
            batch_time_ms: 60000,
            batch_size: 2,
            ..Default::default()
        };
        let buffer = HybridBuffer::new(cfg.clone()).unwrap();
        let (_tx, mut rx) = watch::channel(false);
        buffer.push(BridgeMessage::new("a", vec![]));
        let ready = batch_ready(&buffer, &cfg, &mut rx);
        tokio::pin!(ready);
        assert!(futures_util::poll!(&mut ready).is_pending());
        buffer.push(BridgeMessage::new("b", vec![]));
        assert!(tokio::time::timeout(Duration::from_secs(1), ready)
            .await
            .unwrap());
    }
}
