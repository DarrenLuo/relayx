//! Sharded Multi-Channel Peer Pool & QoS 1/2 Backpressure Flow Control (`src/transport/`).
//!
//! Mirrors EMQX `gen_rpc` multi-channel TCP transport with:
//! - Configurable parallel TCP/mTLS data streams per remote peer (default: `4`)
//! - Deterministic topic-hashed sharding (`fnv1a_hash(topic) % num_channels`) guaranteeing
//!   strict per-topic FIFO ordering while eliminating cross-topic head-of-line blocking
//! - Split QoS 0 (best-effort) vs QoS 1/2 (reliable, credit-window flow-controlled) queues
//! - Cumulative `ForwardBatchAck` credit resumption & idempotent retransmission on stream drop
//! - Zero locks held across `.await`

#[cfg(test)]
mod tests;

use crate::protocol::{ClusterFrame, ForwardedMessage};
use crate::route_table::fnv1a_hash;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;

const MAX_FRAME_BYTES: usize = crate::engine::MAX_CLUSTER_FRAME_SIZE;
const MAX_BATCH_BYTES: usize = 16 * 1024 * 1024;
const MAX_SHARED_ITEMS: usize = 4096;
const MAX_SHARED_BYTES: usize = 32 * 1024 * 1024;
// bincode fixed-width discriminant and vector length, plus shard and sequence for reliable frames.
const QOS0_HEADER: usize = 4 + 8;
const RELIABLE_HEADER: usize = QOS0_HEADER + 2 + 8;

// Account for every serialized field without walking multi-MiB byte vectors on the hot path.
// The wire-size regression test compares this calculation to the actual bincode encoding.
pub(crate) fn message_bytes(msg: &ForwardedMessage) -> usize {
    let string = |s: &String| 8 + s.len();
    string(&msg.topic) + 8 + msg.payload.len() + 2 + string(&msg.sender_node)
        + 5 // Option tags
        + msg.sender_client_id.as_ref().map_or(0, string)
        + msg.message_expiry_interval.map_or(0, |_| 4)
        + msg.content_type.as_ref().map_or(0, string)
        + msg.response_topic.as_ref().map_or(0, string)
        + msg.correlation_data.as_ref().map_or(0, |b| 8 + b.len())
        + 8 + msg.user_properties.iter().map(|(k,v)| string(k) + string(v)).sum::<usize>()
}

fn batch_len<'a>(
    msgs: impl Iterator<Item = &'a ForwardedMessage>,
    limit: usize,
    header: usize,
) -> usize {
    let mut bytes = header;
    msgs.take(limit)
        .take_while(|m| {
            let first = bytes == header;
            bytes += message_bytes(m);
            bytes <= MAX_BATCH_BYTES || (first && bytes <= MAX_FRAME_BYTES)
        })
        .count()
}

/// Default number of parallel topic-hashed TCP/mTLS data channels per remote peer.
pub const DEFAULT_DATA_CHANNELS: usize = 4;

/// Default maximum messages coalesced into a single `ForwardBatch` or `ForwardReliableBatch`.
pub const DEFAULT_FORWARD_BATCH_MAX: usize = 256;

/// Transport pool & inter-node QoS 1/2 flow-control tuning options.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportConfig {
    /// Best-effort per-shard byte budget.
    pub qos0_max_bytes: usize,
    /// Byte watermark for async publishers, including unacknowledged batches.
    pub qos12_high_watermark_bytes: usize,
    /// Hard reliable burst budget for synchronous publishers.
    pub qos12_max_buffer_bytes: usize,
    /// Parallel TCP data channels per remote peer (default `4`, clamped `1..=16`).
    pub data_channels: usize,
    /// Per-shard QoS 0 queue capacity (best-effort shedding above limit).
    pub qos0_queue_capacity: usize,
    /// Per-shard QoS 1/2 async backpressure high watermark.
    pub qos12_high_watermark: usize,
    /// Per-shard QoS 1/2 maximum burst buffer for sync `forward_publish`.
    pub qos12_max_buffer: usize,
    /// Per-shard in-flight unacknowledged QoS 1/2 wire window (messages).
    pub qos12_window_messages: usize,
    /// Max messages coalesced into one `ForwardBatch` / `ForwardReliableBatch`.
    pub forward_batch_max: usize,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            data_channels: DEFAULT_DATA_CHANNELS,
            qos0_max_bytes: 64 * 1024 * 1024,
            qos12_high_watermark_bytes: 64 * 1024 * 1024,
            qos12_max_buffer_bytes: 128 * 1024 * 1024,
            qos0_queue_capacity: 8192,
            qos12_high_watermark: 4096,
            qos12_max_buffer: 65_536,
            qos12_window_messages: 2048,
            forward_batch_max: DEFAULT_FORWARD_BATCH_MAX,
        }
    }
}

/// Atomic transport observability counters shared across the cluster engine.
#[derive(Debug, Default)]
pub struct TransportMetrics {
    /// Shared forwards rejected by the bounded per-peer queue.
    pub shared_dropped: AtomicU64,
    /// Total QoS 0 messages enqueued for cross-node forwarding.
    pub qos0_enqueued: AtomicU64,
    /// Total QoS 0 messages shed due to per-shard queue saturation.
    pub qos0_dropped: AtomicU64,
    /// Total QoS 1/2 messages enqueued into reliable flow-controlled lanes.
    pub qos12_enqueued: AtomicU64,
    /// Total `ForwardReliableBatch` wire frames dispatched.
    pub qos12_sent_batches: AtomicU64,
    /// Total QoS 1/2 messages cumulatively acknowledged by remote peers.
    pub qos12_acked: AtomicU64,
    /// Number of times producers or writers paused on QoS 1/2 credit/watermark backpressure.
    pub qos12_backpressure_waits: AtomicU64,
    /// Total QoS 1/2 messages requeued for idempotent retransmission after a stream drop.
    pub qos12_retransmitted: AtomicU64,
    /// Total QoS 1/2 messages dropped after exceeding `qos12_max_buffer`.
    pub qos12_overflow_dropped: AtomicU64,
}

/// Serializable point-in-time snapshot of [`TransportMetrics`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransportMetricsView {
    /// Shared forwards rejected by the bounded per-peer queue.
    #[serde(default)]
    pub shared_dropped: u64,
    /// Total QoS 0 messages enqueued for forwarding.
    pub qos0_enqueued: u64,
    /// Total QoS 0 messages dropped on overflow.
    pub qos0_dropped: u64,
    /// Total QoS 1/2 messages enqueued.
    pub qos12_enqueued: u64,
    /// Total reliable batches dispatched.
    pub qos12_sent_batches: u64,
    /// Total QoS 1/2 messages acknowledged by receivers.
    pub qos12_acked: u64,
    /// Total backpressure wait events.
    pub qos12_backpressure_waits: u64,
    /// Total QoS 1/2 messages retransmitted after channel drops.
    pub qos12_retransmitted: u64,
    /// Total QoS 1/2 overflow drops.
    pub qos12_overflow_dropped: u64,
    /// Number of currently attached secondary data-channel TCP/mTLS streams.
    pub active_data_channels: usize,
}

impl TransportMetrics {
    /// Capture a point-in-time [`TransportMetricsView`] including `active_data_channels`.
    pub fn snapshot(&self, active_data_channels: usize) -> TransportMetricsView {
        TransportMetricsView {
            shared_dropped: self.shared_dropped.load(Ordering::Relaxed),
            qos0_enqueued: self.qos0_enqueued.load(Ordering::Relaxed),
            qos0_dropped: self.qos0_dropped.load(Ordering::Relaxed),
            qos12_enqueued: self.qos12_enqueued.load(Ordering::Relaxed),
            qos12_sent_batches: self.qos12_sent_batches.load(Ordering::Relaxed),
            qos12_acked: self.qos12_acked.load(Ordering::Relaxed),
            qos12_backpressure_waits: self.qos12_backpressure_waits.load(Ordering::Relaxed),
            qos12_retransmitted: self.qos12_retransmitted.load(Ordering::Relaxed),
            qos12_overflow_dropped: self.qos12_overflow_dropped.load(Ordering::Relaxed),
            active_data_channels,
        }
    }
}

/// Compute the deterministic data channel shard for a topic.
/// Guarantees every message on the same topic uses the same TCP stream (strict FIFO ordering).
#[inline]
pub fn topic_shard_index(topic: &str, num_channels: usize) -> usize {
    let n = num_channels.max(1);
    (fnv1a_hash(topic.as_bytes()) as usize) % n
}

/// An unacknowledged reliable QoS 1/2 batch retained for retransmission until ACKed.
#[derive(Debug, Clone)]
pub struct InFlightBatch {
    /// Monotonic per-channel sequence number.
    pub seq: u64,
    /// Ordered messages contained in this reliable batch.
    pub msgs: Arc<Vec<ForwardedMessage>>,
}

#[derive(Default)]
struct BestEffortState {
    queue: VecDeque<ForwardedMessage>,
    qos0_bytes: usize,
}

#[derive(Default)]
struct ReliableState {
    pending_bytes: usize,
    in_flight_bytes: usize,
    retransmit_bytes: usize,
    retransmit_msgs: usize,
    pending: VecDeque<ForwardedMessage>,
    retransmit: VecDeque<InFlightBatch>,
    in_flight: VecDeque<InFlightBatch>,
    in_flight_msgs: usize,
    next_seq: u64,
    last_acked_seq: u64,
}

impl ReliableState {
    fn new() -> Self {
        Self {
            next_seq: 1,
            ..Self::default()
        }
    }

    fn depth(&self) -> usize {
        self.pending.len() + self.in_flight_msgs + self.retransmit_msgs
    }

    fn bytes(&self) -> usize {
        self.pending_bytes + self.in_flight_bytes + self.retransmit_bytes
    }

    fn below_high(&self, cfg: &TransportConfig) -> bool {
        self.depth() < cfg.qos12_high_watermark.min(cfg.qos12_max_buffer).max(1)
            && self.bytes()
                < cfg
                    .qos12_high_watermark_bytes
                    .min(cfg.qos12_max_buffer_bytes)
                    .max(1)
    }

    fn has_space(&self, cfg: &TransportConfig, bytes: usize) -> bool {
        self.depth() == 0
            || (self.depth() < cfg.qos12_max_buffer
                && self.bytes() + bytes <= cfg.qos12_max_buffer_bytes)
    }
}

/// Result of attempting to enqueue a message into a shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// Message accepted normally below backpressure watermarks.
    Enqueued,
    /// Enqueued into reliable buffer above high-watermark (caller may apply upstream backpressure).
    EnqueuedBackpressured,
    /// Dropped because best-effort QoS 0 queue or hard max buffer was full (or shard closed).
    Dropped,
}

/// Per-channel sharded queue with QoS 0 best-effort lane and QoS 1/2 reliable flow-controlled lane.
pub struct DataChannelShard {
    /// Zero-based channel shard identifier.
    pub channel_id: u16,
    config: TransportConfig,
    metrics: Arc<TransportMetrics>,
    qos0: Mutex<BestEffortState>,
    reliable: Mutex<ReliableState>,
    work_notify: Notify,
    space_notify: Notify,
    credit_notify: Notify,
    writer_gen: AtomicU64,
    stream_attached: AtomicBool,
    last_recv_reliable_seq: Mutex<u64>,
    dispatched_reliable_seq: AtomicU64,
    writer_changed: Notify,
    closed: AtomicBool,
}

impl DataChannelShard {
    /// Create a new sharded channel queue with `channel_id`, `config`, and shared `metrics`.
    pub fn new(channel_id: u16, config: TransportConfig, metrics: Arc<TransportMetrics>) -> Self {
        Self {
            channel_id,
            config,
            metrics,
            qos0: Mutex::default(),
            reliable: Mutex::new(ReliableState::new()),
            work_notify: Notify::new(),
            space_notify: Notify::new(),
            credit_notify: Notify::new(),
            writer_gen: AtomicU64::new(0),
            stream_attached: AtomicBool::new(false),
            last_recv_reliable_seq: Mutex::new(0),
            dispatched_reliable_seq: AtomicU64::new(0),
            writer_changed: Notify::new(),
            closed: AtomicBool::new(false),
        }
    }

    /// Return `true` if a dedicated secondary TCP/mTLS data stream is currently attached.
    pub fn is_stream_attached(&self) -> bool {
        self.stream_attached.load(Ordering::Acquire)
    }

    /// Update whether a dedicated secondary data stream is attached to this shard.
    pub fn mark_stream_attached(&self, attached: bool) {
        self.stream_attached.store(attached, Ordering::Release);
    }

    /// Claim ownership of the writer loop for this shard, returning a new generation token.
    pub fn claim_writer_generation(&self) -> u64 {
        // Fence sequence reservation and popping together. The old socket need not exit first.
        let _inbound = self.last_recv_reliable_seq.lock();
        let mut st = self.reliable.lock();
        self.requeue_locked(&mut st);
        let gen = self.writer_gen.fetch_add(1, Ordering::AcqRel) + 1;
        self.mark_stream_attached(!self.closed.load(Ordering::Acquire));
        self.writer_changed.notify_waiters();
        self.work_notify.notify_waiters();
        self.credit_notify.notify_waiters();
        gen
    }

    pub(crate) async fn writer_cancelled(&self, gen: u64) {
        let changed = self.writer_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if self.is_current_writer(gen) {
            changed.await;
        }
    }

    pub(crate) fn release_writer(&self, gen: u64) {
        let mut st = self.reliable.lock();
        if self.is_current_writer(gen) {
            self.mark_stream_attached(false);
            self.requeue_locked(&mut st);
        }
    }

    /// Return `true` if `gen` still matches the active writer generation and the shard is open.
    #[inline]
    pub fn is_current_writer(&self, gen: u64) -> bool {
        !self.closed.load(Ordering::Acquire) && self.writer_gen.load(Ordering::Acquire) == gen
    }

    /// Permanently close this shard and wake all waiting producers and writers.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        // Discard pending work immediately, even if a writer still holds the shard.
        let queued = std::mem::take(&mut *self.qos0.lock());
        let reliable = std::mem::take(&mut *self.reliable.lock());
        drop((queued, reliable));
        self.writer_changed.notify_waiters();
        self.stream_attached.store(false, Ordering::Release);
        self.work_notify.notify_waiters();
        self.space_notify.notify_waiters();
        self.credit_notify.notify_waiters();
    }

    fn fits_frame(&self, msg: &ForwardedMessage, msg_bytes: usize) -> bool {
        let (header, drops) = if msg.qos == 0 {
            (QOS0_HEADER, &self.metrics.qos0_dropped)
        } else {
            (RELIABLE_HEADER, &self.metrics.qos12_overflow_dropped)
        };
        let bytes = header + msg_bytes;
        if bytes <= MAX_FRAME_BYTES {
            return true;
        }
        drops.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(bytes, qos = msg.qos, "Dropping oversized cluster publish");
        false
    }

    /// Synchronous enqueue used on the broker hot publish path.
    pub fn enqueue_sync(&self, msg: ForwardedMessage) -> EnqueueOutcome {
        let bytes = message_bytes(&msg);
        if !self.fits_frame(&msg, bytes) {
            return EnqueueOutcome::Dropped;
        }
        if msg.qos == 0 {
            return self.enqueue_qos0(msg, bytes);
        }
        let mut st = self.reliable.lock();
        if self.closed.load(Ordering::Acquire) {
            return EnqueueOutcome::Dropped;
        }
        if !st.has_space(&self.config, bytes) {
            self.metrics
                .qos12_overflow_dropped
                .fetch_add(1, Ordering::Relaxed);
            return EnqueueOutcome::Dropped;
        }
        st.pending.push_back(msg);
        st.pending_bytes += bytes;
        let below_high = st.below_high(&self.config);
        drop(st);
        self.metrics.qos12_enqueued.fetch_add(1, Ordering::Relaxed);
        self.work_notify.notify_one();
        if !below_high {
            EnqueueOutcome::EnqueuedBackpressured
        } else {
            EnqueueOutcome::Enqueued
        }
    }

    /// Async enqueue that applies genuine backpressure awaiting window/buffer drainage
    /// whenever outstanding messages or bytes reach their high watermark.
    pub async fn enqueue_async(&self, msg: ForwardedMessage) -> EnqueueOutcome {
        if msg.qos == 0 {
            return self.enqueue_sync(msg);
        }
        let bytes = message_bytes(&msg);
        if !self.fits_frame(&msg, bytes) {
            return EnqueueOutcome::Dropped;
        }
        loop {
            let notified = self.space_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut st = self.reliable.lock();
                if self.closed.load(Ordering::Acquire) {
                    return EnqueueOutcome::Dropped;
                }
                // A frame-sized singleton must be able to drain even with a smaller budget.
                if st.depth() == 0
                    || (st.below_high(&self.config)
                        && st.has_space(&self.config, bytes)
                        && st.bytes() + bytes <= self.config.qos12_high_watermark_bytes)
                {
                    st.pending_bytes += bytes;
                    st.pending.push_back(msg);
                    drop(st);
                    self.metrics.qos12_enqueued.fetch_add(1, Ordering::Relaxed);
                    self.work_notify.notify_one();
                    return EnqueueOutcome::Enqueued;
                }
            }
            self.metrics
                .qos12_backpressure_waits
                .fetch_add(1, Ordering::Relaxed);
            notified.await;
        }
    }

    /// Return `true` if this shard is above its QoS 1/2 backpressure watermark or wire window.
    pub fn is_backpressured(&self) -> bool {
        let st = self.reliable.lock();
        !st.below_high(&self.config)
            || st.in_flight_msgs >= self.config.qos12_window_messages.max(1)
    }

    /// Return current `(pending_qos12, in_flight_qos12)` message depth on this shard.
    pub fn reliable_depth(&self) -> (usize, usize) {
        let st = self.reliable.lock();
        (st.pending.len(), st.in_flight_msgs)
    }

    /// Record cumulative `ForwardBatchAck` from remote receiver, freeing wire window credits.
    pub fn on_reliable_ack(&self, ack_seq: u64) {
        self.ack_for_writer(None, ack_seq);
    }

    pub(crate) fn ack_for_writer(&self, gen: Option<u64>, ack_seq: u64) {
        let (freed_msgs, below_high) = {
            let mut st = self.reliable.lock();
            if gen.is_some_and(|g| !self.is_current_writer(g))
                || ack_seq <= st.last_acked_seq
                || st.in_flight.back().is_none_or(|last| ack_seq > last.seq)
            {
                return;
            }
            st.last_acked_seq = ack_seq;
            let mut freed = 0usize;
            while st.in_flight.front().is_some_and(|f| f.seq <= ack_seq) {
                if let Some(done) = st.in_flight.pop_front() {
                    freed += done.msgs.len();
                    st.in_flight_bytes -= done.msgs.iter().map(message_bytes).sum::<usize>();
                }
            }
            st.in_flight_msgs -= freed;
            let below = st.below_high(&self.config);
            (freed, below)
        };

        if freed_msgs > 0 {
            self.metrics
                .qos12_acked
                .fetch_add(freed_msgs as u64, Ordering::Relaxed);
            self.credit_notify.notify_waiters();
            self.work_notify.notify_one();
        }
        if below_high {
            self.space_notify.notify_waiters();
        }
    }

    /// Requeue all unacknowledged in-flight batches for idempotent retransmission after stream drop.
    pub fn requeue_inflight_for_retransmit(&self) {
        let mut st = self.reliable.lock();
        self.requeue_locked(&mut st);
    }

    fn requeue_locked(&self, st: &mut ReliableState) {
        // The in-flight prefix precedes all untransmitted retries. Move it back as a prefix.
        let mut requeued_msgs = 0u64;
        while let Some(batch) = st.in_flight.pop_back() {
            requeued_msgs += batch.msgs.len() as u64;
            st.retransmit.push_front(batch);
        }
        st.retransmit_msgs += st.in_flight_msgs;
        st.retransmit_bytes += std::mem::take(&mut st.in_flight_bytes);
        st.in_flight_msgs = 0;
        if requeued_msgs > 0 {
            self.metrics
                .qos12_retransmitted
                .fetch_add(requeued_msgs, Ordering::Relaxed);
            self.work_notify.notify_one();
            self.credit_notify.notify_waiters();
        }
    }

    /// Accept only the next contiguous sequence, rejecting duplicates and gaps.
    pub fn accept_inbound_reliable_seq(&self, seq: u64) -> bool {
        let mut accepted = false;
        self.deliver_reliable(None, seq, || accepted = true);
        accepted
    }

    /// Reserve a contiguous batch, then run broker code without a shard lock.
    pub(crate) fn deliver_reliable(
        &self,
        gen: Option<u64>,
        seq: u64,
        deliver: impl FnOnce(),
    ) -> Option<u64> {
        let mut last = self.last_recv_reliable_seq.lock();
        if gen.is_some_and(|g| !self.is_current_writer(g)) {
            return None;
        }
        // A replacement reader must not ACK or overtake a callback still in
        // progress on the old socket. It can replay from the completed prefix.
        let dispatched = self.dispatched_reliable_seq.load(Ordering::Acquire);
        if dispatched != *last || last.checked_add(1) != Some(seq) {
            return Some(dispatched);
        }
        *last = seq;
        drop(last);
        deliver();
        self.dispatched_reliable_seq.store(seq, Ordering::Release);
        Some(seq)
    }

    /// Pop the next ready outbound frame (`ForwardReliableBatch` prioritized when credits available,
    /// else `ForwardBatch` for QoS 0), or wait until work or credits arrive.
    pub async fn next_outbound_frame(&self, writer_gen: u64) -> Option<ClusterFrame> {
        let batch_max = self.config.forward_batch_max.max(1);
        let window_max = self.config.qos12_window_messages.max(1);

        loop {
            let work_notified = self.work_notify.notified();
            let credit_notified = self.credit_notify.notified();
            tokio::pin!(work_notified);
            tokio::pin!(credit_notified);
            work_notified.as_mut().enable();
            credit_notified.as_mut().enable();

            let (reliable, blocked_on_window) = {
                let mut st = self.reliable.lock();
                if !self.is_current_writer(writer_gen) {
                    return None;
                }
                self.try_pop_reliable_frame(&mut st, batch_max, window_max)
            };
            if reliable.is_some() {
                self.metrics
                    .qos12_sent_batches
                    .fetch_add(1, Ordering::Relaxed);
                return reliable;
            }
            if let Some(frame) = self.try_pop_qos0_frame(batch_max, writer_gen) {
                return Some(frame);
            }

            if blocked_on_window {
                self.metrics
                    .qos12_backpressure_waits
                    .fetch_add(1, Ordering::Relaxed);
                tokio::select! {
                    _ = credit_notified => {}
                    _ = work_notified => {}
                }
            } else {
                work_notified.await;
            }
        }
    }

    fn enqueue_qos0(&self, msg: ForwardedMessage, bytes: usize) -> EnqueueOutcome {
        let mut q = self.qos0.lock();
        if self.closed.load(Ordering::Acquire) {
            return EnqueueOutcome::Dropped;
        }
        if !q.queue.is_empty()
            && (q.queue.len() >= self.config.qos0_queue_capacity
                || q.qos0_bytes + bytes > self.config.qos0_max_bytes)
        {
            self.metrics.qos0_dropped.fetch_add(1, Ordering::Relaxed);
            return EnqueueOutcome::Dropped;
        }
        q.queue.push_back(msg);
        q.qos0_bytes += bytes;
        let should_notify = q.queue.len() == 1;
        drop(q);
        self.metrics.qos0_enqueued.fetch_add(1, Ordering::Relaxed);
        if should_notify {
            self.work_notify.notify_one();
        }
        EnqueueOutcome::Enqueued
    }

    // Normally the retained batch already fits. If an oversized batch could not have
    // been written, split it before retry and shift the unsent suffix as a unit.
    fn split_oversized_retry(&self, st: &mut ReliableState, batch_max: usize) {
        let Some(head) = st.retransmit.front_mut() else {
            return;
        };
        let take = batch_len(head.msgs.iter(), batch_max, RELIABLE_HEADER);
        if take < head.msgs.len() {
            let tail = InFlightBatch {
                seq: head.seq + 1,
                msgs: Arc::new(Arc::make_mut(&mut head.msgs).split_off(take)),
            };
            for batch in st.retransmit.iter_mut().skip(1) {
                batch.seq += 1;
            }
            st.next_seq += 1;
            st.retransmit.insert(1, tail);
        }
    }

    fn try_pop_reliable_frame(
        &self,
        st: &mut ReliableState,
        batch_max: usize,
        window_max: usize,
    ) -> (Option<ClusterFrame>, bool) {
        if st.retransmit.is_empty() && st.pending.is_empty() {
            return (None, false);
        }
        if st.in_flight_msgs >= window_max {
            return (None, true);
        }
        self.split_oversized_retry(st, batch_max);
        if st.in_flight_msgs != 0
            && st
                .retransmit
                .front()
                .is_some_and(|b| b.msgs.len() > window_max - st.in_flight_msgs)
        {
            return (None, true);
        }
        let batch = if let Some(batch) = st.retransmit.pop_front() {
            let bytes = batch.msgs.iter().map(message_bytes).sum::<usize>();
            st.retransmit_bytes -= bytes;
            st.retransmit_msgs -= batch.msgs.len();
            st.in_flight_bytes += bytes;
            batch
        } else {
            let allowance = (window_max - st.in_flight_msgs).min(batch_max);
            let take = batch_len(st.pending.iter(), allowance, RELIABLE_HEADER);
            let msgs: Vec<_> = st.pending.drain(..take).collect();
            let bytes = msgs.iter().map(message_bytes).sum::<usize>();
            st.pending_bytes -= bytes;
            st.in_flight_bytes += bytes;
            let seq = st.next_seq;
            st.next_seq += 1;
            InFlightBatch {
                seq,
                msgs: Arc::new(msgs),
            }
        };
        st.in_flight_msgs += batch.msgs.len();
        let frame = ClusterFrame::ForwardReliableBatch {
            channel_id: self.channel_id,
            seq: batch.seq,
            msgs: Arc::clone(&batch.msgs),
        };
        st.in_flight.push_back(batch);
        (Some(frame), false)
    }

    fn try_pop_qos0_frame(&self, batch_max: usize, writer_gen: u64) -> Option<ClusterFrame> {
        let mut q = self.qos0.lock();
        if q.queue.is_empty() || !self.is_current_writer(writer_gen) {
            return None;
        }
        let take = batch_len(q.queue.iter(), batch_max, QOS0_HEADER);
        let msgs: Vec<_> = q.queue.drain(..take).collect();
        q.qos0_bytes -= msgs.iter().map(message_bytes).sum::<usize>();
        Some(ClusterFrame::ForwardBatch(msgs))
    }
}

#[derive(Default)]
struct SharedQueue {
    frames: VecDeque<(ClusterFrame, usize)>,
    bytes: usize,
    closed: bool,
}

/// Sharded multi-channel pool for a single remote peer (default `4` topic-hashed shards).
pub struct ShardedPeerPool {
    shards: Vec<Arc<DataChannelShard>>,
    shared: Mutex<SharedQueue>,
    shared_ready: Notify,
    metrics: Arc<TransportMetrics>,
}

impl ShardedPeerPool {
    /// Allocate a sharded peer pool with `config.data_channels` (`1..=16`) independent lanes.
    pub fn new(config: &TransportConfig, metrics: Arc<TransportMetrics>) -> Self {
        let count = config.data_channels.clamp(1, 16);
        let mut shards = Vec::with_capacity(count);
        for ch in 0..count {
            shards.push(Arc::new(DataChannelShard::new(
                ch as u16,
                config.clone(),
                Arc::clone(&metrics),
            )));
        }
        Self {
            shards,
            shared: Mutex::default(),
            shared_ready: Notify::new(),
            metrics,
        }
    }

    /// Return the number of sharded data channels in this pool.
    #[inline]
    pub fn num_channels(&self) -> usize {
        self.shards.len()
    }

    /// Return a reference to shard `channel_id`, if in bounds.
    #[inline]
    pub fn shard(&self, channel_id: usize) -> Option<&Arc<DataChannelShard>> {
        self.shards.get(channel_id)
    }

    /// Return the deterministic shard assigned to `topic`.
    #[inline]
    pub fn shard_for_topic(&self, topic: &str) -> &Arc<DataChannelShard> {
        let idx = topic_shard_index(topic, self.shards.len());
        &self.shards[idx]
    }

    /// Enqueue `msg` synchronously on its topic-hashed shard.
    #[inline]
    pub fn enqueue_sync(&self, msg: ForwardedMessage) -> EnqueueOutcome {
        self.shard_for_topic(&msg.topic).enqueue_sync(msg)
    }

    /// Enqueue `msg` asynchronously with QoS 1/2 backpressure on its topic-hashed shard.
    pub async fn enqueue_async(&self, msg: ForwardedMessage) -> EnqueueOutcome {
        self.shard_for_topic(&msg.topic).enqueue_async(msg).await
    }

    /// Forward an inbound `ForwardBatchAck` to shard `channel_id`.
    pub fn on_reliable_ack(&self, channel_id: u16, ack_seq: u64) {
        if let Some(s) = self.shards.get(channel_id as usize) {
            s.on_reliable_ack(ack_seq);
        }
    }

    /// Enqueue all shared forwards on one bounded FIFO, including when control traffic is idle.
    pub fn enqueue_shared(&self, frame: ClusterFrame) -> EnqueueOutcome {
        let ClusterFrame::SharedForward { group, filter, msg } = &frame else {
            return EnqueueOutcome::Dropped;
        };
        let bytes = 4 + 8 + group.len() + 8 + filter.len() + message_bytes(msg);
        let mut q = self.shared.lock();
        if q.closed || q.frames.len() >= MAX_SHARED_ITEMS || bytes > MAX_SHARED_BYTES - q.bytes {
            self.metrics.shared_dropped.fetch_add(1, Ordering::Relaxed);
            return EnqueueOutcome::Dropped;
        }
        q.bytes += bytes;
        q.frames.push_back((frame, bytes));
        drop(q);
        self.shared_ready.notify_one();
        EnqueueOutcome::Enqueued
    }

    pub(crate) async fn next_shared(&self) -> Option<ClusterFrame> {
        loop {
            let ready = self.shared_ready.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            {
                let mut q = self.shared.lock();
                if q.closed {
                    return None;
                }
                if let Some((frame, bytes)) = q.frames.pop_front() {
                    q.bytes -= bytes;
                    return Some(frame);
                }
            }
            ready.await;
        }
    }

    /// Set stream attachment for a specific shard.
    pub fn mark_stream_state(&self, channel_id: u16, attached: bool) {
        if let Some(s) = self.shard(channel_id as usize) {
            s.mark_stream_attached(attached);
        }
    }

    /// Return the count of currently attached secondary data-channel streams.
    pub fn active_stream_count(&self) -> usize {
        self.shards
            .iter()
            .filter(|s| s.is_stream_attached())
            .count()
    }

    /// Return `true` if any shard in this pool is currently backpressured.
    pub fn is_any_backpressured(&self) -> bool {
        self.shards.iter().any(|s| s.is_backpressured())
    }

    /// Close all shards in this pool and reset the active stream counter.
    pub fn close_all(&self) {
        for s in &self.shards {
            s.close();
        }
        *self.shared.lock() = SharedQueue {
            closed: true,
            ..Default::default()
        };
        self.shared_ready.notify_waiters();
    }
}
