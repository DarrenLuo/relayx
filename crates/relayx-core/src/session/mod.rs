//! In-memory MQTT Session state machine mirroring `emqx_session_mem`, `emqx_inflight`, and `emqx_mqueue`.

mod persist;

use crate::metrics::BrokerMetrics;
use crate::router::{Delivery, SessionId};
use ahash::AHashMap;
use bytes::BytesMut;
use parking_lot::Mutex;
use persist::write_delivery_publish;
use relayx_proto::{
    encode_packet, MqttStr, Packet, ProtocolVersion, PubRelPacket, QoS, ReasonCode, SubOptions,
    WillMessage,
};
use relayx_security::SecurityEngine;
use relayx_storage::{DurableSessionStore, StoredInflightPhase as InflightPhase};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// RAII lease holding one active session slot in a multi-tenant namespace.
///
/// Automatically releases the namespace session quota when the owning [`Session`] is dropped
/// (on clean disconnect, takeover, eviction, or persistent session expiry).
pub struct NamespaceSessionLease {
    namespace: String,
    security: Arc<SecurityEngine>,
}

impl NamespaceSessionLease {
    /// Construct a lease for an already-acquired session slot in `namespace`.
    pub fn new(namespace: String, security: Arc<SecurityEngine>) -> Self {
        Self {
            namespace,
            security,
        }
    }

    /// Return the tenant namespace name bound to this session.
    #[inline]
    pub fn name(&self) -> &str {
        &self.namespace
    }
}

impl Drop for NamespaceSessionLease {
    fn drop(&mut self) {
        self.security.namespaces.release_session(&self.namespace);
    }
}

/// Private replay context. The router's wire-visible Delivery is unchanged.
#[derive(Clone)]
pub(crate) struct SessionDelivery {
    pub delivery: Delivery,
    pub replay: Option<Box<StreamOffset>>,
}

impl From<Delivery> for SessionDelivery {
    fn from(delivery: Delivery) -> Self {
        Self {
            delivery,
            replay: None,
        }
    }
}

#[derive(Clone)]
pub(crate) struct StreamOffset {
    pub group: (String, String),
    pub offset: u64,
}

struct StreamProgress {
    streams: Arc<relayx_cluster::StreamManager>,
    outstanding: AHashMap<(String, String), BTreeMap<u64, bool>>,
    encoded: VecDeque<(u64, StreamOffset)>,
    // A successful spill detaches the wire delivery but its session-local
    // replay receipt still belongs to this consumer until promotion.
    spilled: BTreeMap<u64, Box<StreamOffset>>,
}

impl StreamProgress {
    fn settle(&mut self, token: StreamOffset) {
        let Some(pending) = self.outstanding.get_mut(&token.group) else {
            return;
        };
        let Some(done) = pending.get_mut(&token.offset) else {
            return;
        };
        *done = true;
        self.commit_prefix(&token.group);
    }

    fn commit_prefix(&mut self, key: &(String, String)) {
        let Some(pending) = self.outstanding.get_mut(key) else {
            return;
        };
        let Some((&end, _)) = pending.iter().take_while(|(_, settled)| **settled).last() else {
            return;
        };
        let (stream, group) = key;
        if let Err(err) = self.streams.commit_group_offset(stream, group, end) {
            tracing::warn!(%err, stream, group, end, "Failed to commit stream replay");
            return;
        }
        while pending
            .first_key_value()
            .is_some_and(|(&offset, _)| offset <= end)
        {
            pending.pop_first();
        }
        if pending.is_empty() {
            self.outstanding.remove(key);
        }
    }
}

/// Shared with the connection transport. Partial flushes settle only complete frames.
#[derive(Default, Clone)]
pub(crate) struct StreamReceipts(Arc<ReceiptState>);

#[derive(Default)]
struct ReceiptState {
    conn_bytes_flushed: AtomicU64,
    progress: OnceLock<Mutex<StreamProgress>>,
}

impl StreamReceipts {
    pub(crate) fn flushed_up_to(&self, conn_bytes_flushed: u64) {
        self.0
            .conn_bytes_flushed
            .store(conn_bytes_flushed, Ordering::Relaxed);
        if let Some(progress) = self.0.progress.get() {
            let mut progress = progress.lock();
            let mut groups = ahash::AHashSet::new();
            while progress
                .encoded
                .front()
                .is_some_and(|(end, _)| *end <= conn_bytes_flushed)
            {
                let (_, token) = progress.encoded.pop_front().unwrap();
                if let Some(done) = progress
                    .outstanding
                    .get_mut(&token.group)
                    .and_then(|pending| pending.get_mut(&token.offset))
                {
                    *done = true;
                    groups.insert(token.group);
                }
            }
            for group in groups {
                progress.commit_prefix(&group);
            }
        }
    }

    fn clear_spilled(&self) {
        if let Some(progress) = self.0.progress.get() {
            progress.lock().spilled.clear();
        }
    }

    pub(crate) fn discard_unflushed(&self) {
        self.0.conn_bytes_flushed.store(0, Ordering::Relaxed);
        if let Some(progress) = self.0.progress.get() {
            progress.lock().encoded.clear();
        }
    }

    fn register(&self, streams: &Arc<relayx_cluster::StreamManager>, token: &StreamOffset) {
        let progress = self.0.progress.get_or_init(|| {
            Mutex::new(StreamProgress {
                streams: streams.clone(),
                outstanding: AHashMap::new(),
                encoded: VecDeque::new(),
                spilled: BTreeMap::new(),
            })
        });
        progress
            .lock()
            .outstanding
            .entry(token.group.clone())
            .or_default()
            .entry(token.offset)
            .or_insert(false);
    }
}

struct InflightEntry {
    phase: InflightPhase,
    item: SessionDelivery,
    // None while waiting for quota on the new connection.
    sent_at: Option<Instant>,
}

/// Per-client MQTT 3.1.1 / 5.0 session state (subscriptions, inflight window, mqueue, QoS 2 dedup).
pub struct Session {
    /// Unique broker-assigned session identifier.
    pub id: SessionId,
    /// MQTT client identifier owning this session.
    pub client_id: MqttStr,
    /// Principal that opened this session.
    pub owner_username: Option<String>,
    /// Active topic filter subscriptions and options.
    pub subscriptions: AHashMap<MqttStr, SubOptions>,
    /// Outbound delivery mailbox sender cloned into the topic router.
    pub tx: mpsc::Sender<Delivery>,
    /// Outbound delivery mailbox receiver polled by the connection loop.
    pub rx: mpsc::Receiver<Delivery>,
    /// Optional MQTT Last Will and Testament message.
    pub will: Option<WillMessage>,
    /// Privilege of the CONNECT that authorized the pending Will.
    pub(crate) will_superuser: bool,
    /// MQTT 5.0 session expiry interval in seconds (`0` = ephemeral).
    pub session_expiry_interval: u32,
    /// Maximum unacknowledged outbound QoS 1/2 packets in flight.
    pub max_inflight: u16,
    /// Maximum outbound message queue length while inflight is full or offline.
    pub max_mqueue_len: usize,
    /// Whether QoS 0 messages may be buffered in `mqueue`.
    pub mqueue_store_qos0: bool,
    /// Optional tenant/listener mountpoint prefix stripped on outbound PUBLISH.
    pub mountpoint: Option<String>,
    namespace_lease: Option<NamespaceSessionLease>,
    next_packet_id: u16,
    inflight_order: VecDeque<u16>,
    inflight: AHashMap<u16, InflightEntry>,
    pending_replay: VecDeque<u16>,
    mqueue: VecDeque<SessionDelivery>,
    pub(crate) stream_receipts: StreamReceipts,
    pub(crate) expires_at_ms: Option<u64>,
    durable: Option<Arc<DurableSessionStore>>,
    has_disk_backlog: bool,
    pub(crate) drain_byte_cap: usize,
    wal_retry_at: Option<Instant>,
    awaiting_rel: AHashMap<u16, Instant>,
}

impl Session {
    /// Construct a fresh MQTT session with bounded delivery channel and inflight/mqueue limits.
    pub fn new(
        id: SessionId,
        client_id: MqttStr,
        channel_capacity: usize,
        max_inflight: u16,
        max_mqueue_len: usize,
        session_expiry_interval: u32,
        will: Option<WillMessage>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(channel_capacity.max(64));
        Self {
            id,
            client_id,
            owner_username: None,
            subscriptions: AHashMap::new(),
            tx,
            rx,
            will,
            will_superuser: false,
            session_expiry_interval,
            max_inflight: max_inflight.max(1),
            max_mqueue_len,
            mqueue_store_qos0: true,
            mountpoint: None,
            namespace_lease: None,
            next_packet_id: 1,
            inflight_order: VecDeque::new(),
            inflight: AHashMap::new(),
            pending_replay: VecDeque::new(),
            mqueue: VecDeque::new(),
            stream_receipts: StreamReceipts::default(),
            expires_at_ms: None,
            durable: None,
            has_disk_backlog: false,
            drain_byte_cap: usize::MAX,
            wal_retry_at: None,
            awaiting_rel: AHashMap::new(),
        }
    }

    /// Tenant namespace bound to this session, if multi-tenant isolation is active.
    #[inline]
    pub fn namespace(&self) -> Option<&str> {
        self.namespace_lease
            .as_ref()
            .map(NamespaceSessionLease::name)
    }

    /// Transfer this session's quota slot without releasing it during takeover.
    pub fn take_namespace_lease(&mut self) -> Option<NamespaceSessionLease> {
        self.namespace_lease.take()
    }

    /// Attach or replace the RAII namespace session quota lease on this session.
    pub fn set_namespace_lease(&mut self, lease: Option<NamespaceSessionLease>) {
        self.namespace_lease = lease;
    }

    /// Return `true` when at least one outbound QoS 1/2 packet is awaiting acknowledgement.
    #[inline]
    pub fn has_inflight(&self) -> bool {
        !self.inflight.is_empty() || self.has_disk_backlog || !self.mqueue.is_empty()
    }

    /// Number of currently unacknowledged outbound QoS 1/2 packets in flight.
    #[inline]
    pub fn inflight_len(&self) -> usize {
        self.inflight.len()
    }

    /// Number of outbound messages queued in the per-session `mqueue`.
    #[inline]
    pub fn mqueue_len(&self) -> usize {
        self.mqueue.len()
    }

    /// Approximate number of pending deliveries waiting in the outbound channel mailbox.
    #[inline]
    pub fn mailbox_len(&self) -> usize {
        self.tx.max_capacity().saturating_sub(self.tx.capacity())
    }

    fn alloc_packet_id(&mut self) -> Option<u16> {
        for _ in 0..u16::MAX {
            let id = self.next_packet_id;
            self.next_packet_id = if id == u16::MAX { 1 } else { id + 1 };
            if !self.inflight.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    /// Encode a delivery directly into `dst` (QoS 0 immediately, QoS 1/2 via inflight window or mqueue).
    #[inline]
    pub fn deliver_to_buf(
        &mut self,
        delivery: Delivery,
        version: ProtocolVersion,
        client_max_packet_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) {
        self.send_or_queue(
            delivery.into(),
            version,
            client_max_packet_size,
            dst,
            metrics,
        );
    }

    pub(crate) fn send_subscription_delivery(
        &mut self,
        item: SessionDelivery,
        version: ProtocolVersion,
        max_size: usize,
        dst: &mut BytesMut,
        broker: &crate::broker::Broker,
    ) {
        if let Some(token) = &item.replay {
            self.stream_receipts
                .register(&broker.cluster.streams, token);
        }
        if let Err(item) = self.send_new(item, version, max_size, dst, &broker.metrics, None) {
            self.mqueue.push_front(item);
        }
    }

    fn send_or_queue(
        &mut self,
        item: SessionDelivery,
        version: ProtocolVersion,
        max_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) {
        let replaying = self.has_disk_backlog || !self.pending_replay.is_empty();
        let queue = if item.delivery.qos == QoS::AtMostOnce {
            replaying && self.mqueue_store_qos0
        } else {
            replaying || !self.mqueue.is_empty() || self.window_full()
        };
        if queue {
            self.enqueue(item, metrics);
        } else if let Err(item) = self.send_new(item, version, max_size, dst, metrics, None) {
            self.mqueue.push_front(item);
        }
    }

    pub(crate) fn can_send_replay(&self, qos: QoS) -> bool {
        !self.has_disk_backlog
            && self.pending_replay.is_empty()
            && self.mqueue.is_empty()
            && (qos == QoS::AtMostOnce || !self.window_full())
    }

    pub(crate) fn has_drainable_work(&self) -> bool {
        !self.window_full()
            && self.wal_retry_at.is_none()
            && (self.has_disk_backlog || !self.pending_replay.is_empty() || !self.mqueue.is_empty())
    }

    fn window_full(&self) -> bool {
        self.inflight_order.len() >= usize::from(self.max_inflight)
    }

    // Encode tentatively, then commit the WAL transition before the bytes can
    // reach a socket. On failure the caller retains ownership of the source.
    fn send_new(
        &mut self,
        item: SessionDelivery,
        version: ProtocolVersion,
        max_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
        spill_seq: Option<u64>,
    ) -> Result<(), SessionDelivery> {
        let start = dst.len();
        let packet_id = match item.delivery.qos {
            QoS::AtMostOnce => None,
            _ => match self.alloc_packet_id() {
                Some(id) => Some(id),
                None => return Err(item),
            },
        };
        let encoded = write_delivery_publish(
            &item.delivery,
            false,
            packet_id,
            version,
            max_size,
            self.mountpoint.as_deref(),
            dst,
        );
        let phase = if item.delivery.qos == QoS::ExactlyOnce {
            InflightPhase::PubRec
        } else {
            InflightPhase::PubAck
        };
        if let Some(store) = &self.durable {
            let packet = packet_id
                .filter(|_| encoded)
                .map(|id| persist::stored_packet(id, phase, &item.delivery, None));
            let cid = self.client_id.as_str();
            let result = match (spill_seq, packet) {
                (Some(seq), Some(packet)) => store
                    .promote_spilled_to_inflight(cid, seq, vec![packet])
                    .map(|_| ()),
                (Some(seq), None) => store.ack_cursor(cid, seq).map(|_| ()),
                (None, Some(packet)) => store.save_inflight(cid, packet),
                (None, None) => Ok(()),
            };
            if let Err(err) = result {
                tracing::warn!(%err, cid, "Failed to checkpoint outbound delivery");
                dst.truncate(start);
                self.wal_retry_at = Some(Instant::now() + Duration::from_secs(1));
                return Err(item);
            }
        }
        if !encoded {
            metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        if let Some(id) = packet_id {
            self.inflight.insert(
                id,
                InflightEntry {
                    phase,
                    item,
                    sent_at: Some(Instant::now()),
                },
            );
            self.inflight_order.push_back(id);
        } else if let Some(token) = item.replay {
            if let Some(progress) = self.stream_receipts.0.progress.get() {
                // The buffer includes every preceding packet, including control frames.
                let conn_bytes_encoded = self
                    .stream_receipts
                    .0
                    .conn_bytes_flushed
                    .load(Ordering::Relaxed)
                    + dst.len() as u64;
                progress
                    .lock()
                    .encoded
                    .push_back((conn_bytes_encoded, *token));
            }
        }
        metrics.messages_sent.fetch_add(1, Ordering::Relaxed);
        metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Enqueue a delivery into the bounded per-session `mqueue`, enforcing `mqueue_store_qos0`
    /// and `max_mqueue_len` (dropping oldest message on overflow).
    pub fn enqueue_mqueue(&mut self, delivery: Delivery, metrics: &BrokerMetrics) {
        self.enqueue(delivery.into(), metrics);
    }

    fn enqueue(&mut self, item: SessionDelivery, metrics: &BrokerMetrics) {
        if (item.delivery.qos == QoS::AtMostOnce && !self.mqueue_store_qos0)
            || self.max_mqueue_len == 0
        {
            metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
            metrics
                .messages_mqueue_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self.mqueue.len() >= self.max_mqueue_len {
            self.mqueue.pop_front();
            metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
            metrics
                .messages_mqueue_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
        self.mqueue.push_back(item);
    }

    /// Drain pending messages accumulated in `self.rx` (e.g. while offline/parked) into `mqueue`,
    /// strictly enforcing `mqueue_store_qos0` and `max_mqueue_len`.
    pub fn drain_offline_rx_to_mqueue(&mut self, metrics: &BrokerMetrics) {
        while let Ok(delivery) = self.rx.try_recv() {
            self.enqueue_mqueue(delivery, metrics);
        }
    }

    /// Drop all pending deliveries in `self.rx` and `self.mqueue` (used on `force_shutdown`
    /// to reclaim memory immediately) and account them in dropped metrics.
    pub fn drain_and_drop_backlog(&mut self, metrics: &BrokerMetrics) -> u64 {
        self.stream_receipts.clear_spilled();
        self.wal_retry_at = None;
        let mut dropped = self.mqueue.len() as u64;
        self.mqueue.clear();
        while self.rx.try_recv().is_ok() {
            dropped += 1;
        }
        if dropped > 0 {
            metrics
                .messages_dropped
                .fetch_add(dropped, Ordering::Relaxed);
            metrics
                .messages_mqueue_dropped
                .fetch_add(dropped, Ordering::Relaxed);
        }
        dropped
    }

    /// Drain queued messages while inflight window has space.
    pub fn drain_mqueue(
        &mut self,
        version: ProtocolVersion,
        client_max_packet_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) {
        if self.wal_retry_at.is_some_and(|at| Instant::now() < at) {
            return;
        }
        self.wal_retry_at = None;
        while !self.window_full() && dst.len() < self.drain_byte_cap {
            let Some(id) = self.pending_replay.pop_front() else {
                break;
            };
            if self.retransmit(id, version, client_max_packet_size, dst, metrics) {
                self.inflight_order.push_back(id);
            }
        }
        while self.has_disk_backlog && !self.window_full() {
            if dst.len() >= self.drain_byte_cap {
                return;
            }
            let Some(store) = self.durable.clone() else {
                return;
            };
            let limit = (usize::from(self.max_inflight) - self.inflight_order.len())
                .min(self.max_mqueue_len.clamp(1, 256));
            let cid = self.client_id.as_str();
            let page = store.drain_since(cid, store.cursor(cid), limit);
            let last_page = page.len() < limit;
            for msg in page {
                if dst.len() >= self.drain_byte_cap {
                    return;
                }
                let seq = msg.seq;
                let mut item = SessionDelivery::from(persist::spill_delivery(msg));
                if let Some(progress) = self.stream_receipts.0.progress.get() {
                    item.replay = progress.lock().spilled.get(&seq).cloned();
                }
                if self
                    .send_new(
                        item,
                        version,
                        client_max_packet_size,
                        dst,
                        metrics,
                        Some(seq),
                    )
                    .is_err()
                {
                    return;
                }
                if let Some(progress) = self.stream_receipts.0.progress.get() {
                    let mut progress = progress.lock();
                    while progress
                        .spilled
                        .first_key_value()
                        .is_some_and(|(&id, _)| id <= seq)
                    {
                        progress.spilled.pop_first();
                    }
                }
            }
            self.has_disk_backlog = !last_page;
        }
        while !self.window_full() && dst.len() < self.drain_byte_cap {
            let Some(item) = self.mqueue.pop_front() else {
                break;
            };
            if let Err(item) =
                self.send_new(item, version, client_max_packet_size, dst, metrics, None)
            {
                self.mqueue.push_front(item);
                break;
            }
        }
    }

    fn complete(
        &mut self,
        id: u16,
        expected: InflightPhase,
        settle_stream: bool,
    ) -> Option<Delivery> {
        let entry = self.inflight.get(&id)?;
        if entry.phase != expected || entry.sent_at.is_none() {
            return None;
        }
        let entry = self.remove_inflight(id)?;
        if let Some(pos) = self.inflight_order.iter().position(|&pid| pid == id) {
            self.inflight_order.remove(pos);
        }
        if settle_stream {
            if let (Some(token), Some(progress)) =
                (entry.item.replay, self.stream_receipts.0.progress.get())
            {
                progress.lock().settle(*token);
            }
        }
        Some(entry.item.delivery)
    }

    fn remove_inflight(&mut self, id: u16) -> Option<InflightEntry> {
        if let Some(store) = &self.durable {
            if let Err(err) = store.clear_inflight(self.client_id.as_str(), id) {
                tracing::warn!(%err, id, "Failed to clear durable inflight packet");
            }
        }
        self.inflight.remove(&id)
    }

    /// Complete a QoS 1 delivery and release its send quota.
    pub fn on_puback(
        &mut self,
        packet_id: u16,
        version: ProtocolVersion,
        client_max_packet_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) -> Option<Delivery> {
        let delivery = self.complete(packet_id, InflightPhase::PubAck, true)?;
        self.drain_mqueue(version, client_max_packet_size, dst, metrics);
        Some(delivery)
    }

    /// Return the lease exactly once, including for a negative PUBREC.
    pub fn on_pubrec(
        &mut self,
        packet_id: u16,
        reason_code: ReasonCode,
        version: ProtocolVersion,
        client_max_packet_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) -> Option<Delivery> {
        let Some(entry) = self
            .inflight
            .get_mut(&packet_id)
            .filter(|e| e.sent_at.is_some())
        else {
            if version.is_v5() && reason_code.as_u8() < 0x80 {
                encode_pubrel(
                    packet_id,
                    ReasonCode::PacketIdentifierNotFound,
                    version,
                    dst,
                    metrics,
                );
            }
            return None;
        };
        if entry.phase == InflightPhase::PubAck {
            return None;
        }
        if reason_code.as_u8() >= 0x80 {
            let delivery = self.complete(packet_id, InflightPhase::PubRec, false)?;
            self.drain_mqueue(version, client_max_packet_size, dst, metrics);
            return Some(delivery);
        }
        let first = entry.phase == InflightPhase::PubRec;
        if first {
            if let Some(store) = &self.durable {
                let packet = persist::stored_packet(
                    packet_id,
                    InflightPhase::PubComp,
                    &entry.item.delivery,
                    None,
                );
                if let Err(err) = store.save_inflight(self.client_id.as_str(), packet) {
                    tracing::warn!(%err, packet_id, "Failed to checkpoint PUBREL");
                    return None;
                }
            }
            entry.phase = InflightPhase::PubComp;
        }
        entry.sent_at = Some(Instant::now());
        encode_pubrel(packet_id, ReasonCode::Success, version, dst, metrics);
        first.then(|| entry.item.delivery.clone())
    }

    /// Complete only a QoS 2 PUBREL that was sent on this connection.
    pub fn on_pubcomp(
        &mut self,
        packet_id: u16,
        version: ProtocolVersion,
        client_max_packet_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) -> Option<Delivery> {
        let delivery = self.complete(packet_id, InflightPhase::PubComp, true)?;
        self.drain_mqueue(version, client_max_packet_size, dst, metrics);
        Some(delivery)
    }

    /// Whether the initial PUBLISH has already been processed for this QoS 2 exchange.
    pub fn is_awaiting_pubrel(&self, pid: u16) -> bool {
        self.awaiting_rel.contains_key(&pid)
    }

    /// Record inbound QoS 2 PUBLISH packet ID. Returns `true` if fresh (not duplicate).
    #[inline]
    pub fn on_inbound_qos2_publish(&mut self, packet_id: u16) -> bool {
        if self.is_awaiting_pubrel(packet_id) {
            false
        } else {
            self.awaiting_rel.insert(packet_id, Instant::now());
            true
        }
    }

    /// Checkpoint a fresh QoS 2 exchange before routing or sending a positive PUBREC.
    pub(crate) fn track_inbound_qos2(&mut self, pid: u16) -> Result<(), ReasonCode> {
        if let Some(store) = &self.durable {
            if let Err(err) = store.save_inbound_qos2(self.client_id.as_str(), pid) {
                tracing::warn!(%err, pid, "Cannot persist inbound QoS 2 packet");
                return Err(ReasonCode::ImplementationSpecificError);
            }
        }
        self.on_inbound_qos2_publish(pid);
        Ok(())
    }

    /// Complete inbound QoS 2 flow on PUBREL. Returns `true` if packet ID was awaiting PUBREL.
    #[inline]
    pub fn on_inbound_pubrel(&mut self, packet_id: u16) -> bool {
        if let Some(store) = &self.durable {
            let cid = self.client_id.as_str();
            if let Err(err) = store.clear_inbound_qos2(cid, packet_id) {
                tracing::warn!(%err, cid, packet_id, "Failed to clear durable inbound QoS 2 packet");
            }
        }
        self.awaiting_rel.remove(&packet_id).is_some()
    }

    /// Replay all unacknowledged inflight packets (with DUP=1) and queued messages on session resume.
    pub fn replay_on_resume(
        &mut self,
        version: ProtocolVersion,
        client_max_packet_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) {
        self.wal_retry_at = None;
        // Order contains only packets that have been admitted on this connection.
        // Keep unadmitted IDs reserved in the map, out of retry and ACK paths.
        self.inflight_order.append(&mut self.pending_replay);
        std::mem::swap(&mut self.pending_replay, &mut self.inflight_order);
        for entry in self.inflight.values_mut() {
            entry.sent_at = None;
        }
        self.drain_mqueue(version, client_max_packet_size, dst, metrics);
        self.drain_offline_rx_to_mqueue(metrics);
        self.drain_mqueue(version, client_max_packet_size, dst, metrics);
    }

    /// Next live retransmission or transient durable-store retry. PUBREC updates
    /// sent_at without changing send order, so the first ID need not be oldest.
    pub fn next_timer_deadline(
        &self,
        version: ProtocolVersion,
        retry_interval: Duration,
    ) -> Option<Instant> {
        if version.is_v5() {
            return self.wal_retry_at;
        }
        self.inflight_order
            .iter()
            .filter_map(|id| self.inflight[id].sent_at)
            .min()
            .and_then(|at| at.checked_add(retry_interval))
            .into_iter()
            .chain(self.wal_retry_at)
            .min()
    }

    /// MQTT 5 section 4.4 allows retransmission only on resume. Keep draining
    /// pending deliveries on every version, including after a transient WAL failure.
    pub fn retry_expired(
        &mut self,
        retry_interval: Duration,
        version: ProtocolVersion,
        client_max_packet_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) {
        if !version.is_v5() {
            let now = Instant::now();
            for _ in 0..self.inflight_order.len() {
                let Some(id) = self.inflight_order.pop_front() else {
                    break;
                };
                if self
                    .inflight
                    .get(&id)
                    .and_then(|e| e.sent_at)
                    .is_some_and(|at| now.duration_since(at) < retry_interval)
                    || self.retransmit(id, version, client_max_packet_size, dst, metrics)
                {
                    self.inflight_order.push_back(id);
                }
            }
        }
        self.drain_mqueue(version, client_max_packet_size, dst, metrics);
    }

    fn retransmit(
        &mut self,
        id: u16,
        version: ProtocolVersion,
        max_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) -> bool {
        let Some(entry) = self.inflight.get_mut(&id) else {
            return false;
        };
        let encoded = if entry.phase == InflightPhase::PubComp {
            let start = dst.len();
            encode_pubrel(id, ReasonCode::Success, version, dst, metrics);
            if dst.len() - start > max_size {
                dst.truncate(start);
                metrics.packets_sent.fetch_sub(1, Ordering::Relaxed);
                false
            } else {
                true
            }
        } else {
            let ok = write_delivery_publish(
                &entry.item.delivery,
                true,
                Some(id),
                version,
                max_size,
                self.mountpoint.as_deref(),
                dst,
            );
            if ok {
                metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
            }
            ok
        };
        if encoded {
            entry.sent_at = Some(Instant::now());
        } else {
            self.remove_inflight(id);
            metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
        }
        encoded
    }
}

fn encode_pubrel(
    packet_id: u16,
    reason_code: ReasonCode,
    version: ProtocolVersion,
    dst: &mut BytesMut,
    metrics: &BrokerMetrics,
) {
    encode_packet(
        &Packet::PubRel(PubRelPacket {
            packet_id,
            reason_code,
            properties: None,
        }),
        version,
        dst,
    );
    metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::{DeliverySubIds, Message};
    use bytes::Bytes;
    use relayx_proto::{decode_packet, DecodeOptions, PublishProperties};

    const V5: ProtocolVersion = ProtocolVersion::V5;
    fn session(window: u16) -> Session {
        Session::new(1, MqttStr::from("s"), 64, window, 10, 120, None)
    }

    fn delivery(qos: QoS, payload: &'static [u8]) -> Delivery {
        Delivery {
            queue_lease: None,
            msg: Arc::new(Message {
                topic: MqttStr::from("a"),
                payload: Bytes::from_static(payload),
                qos,
                retain: false,
                sender_session_id: 0,
                properties: None,
                created_at: Instant::now(),
            }),
            qos,
            retain: false,
            sub_ids: DeliverySubIds::One(23),
        }
    }

    fn publish(buf: &mut BytesMut) -> relayx_proto::PublishPacket {
        let opts = DecodeOptions {
            protocol_version: V5,
            max_packet_size: 1024,
        };
        let Ok(Some(Packet::Publish(packet))) = decode_packet(buf, opts) else {
            panic!("missing PUBLISH")
        };
        packet
    }

    #[test]
    fn qos0_stream_receipts_settle_at_exact_frame_ends() {
        let broker = crate::Broker::new(Default::default());
        let streams = &broker.cluster.streams;
        streams
            .create_stream(relayx_cluster::StreamConfig {
                name: "jobs".into(),
                topic_filter: "a".into(),
                ..Default::default()
            })
            .unwrap();
        let mut s = session(1);
        let receipts = s.stream_receipts.clone();
        receipts.flushed_up_to(17);
        let mut buf = BytesMut::from(&b"ack"[..]);
        let mut ends = Vec::new();
        for offset in 1..=3 {
            streams.append_for_topic("a", vec![offset as u8], 0);
            s.send_subscription_delivery(
                SessionDelivery {
                    delivery: delivery(QoS::AtMostOnce, b"p"),
                    replay: Some(Box::new(StreamOffset {
                        group: ("jobs".into(), "g".into()),
                        offset,
                    })),
                },
                V5,
                128,
                &mut buf,
                &broker,
            );
            ends.push(17 + buf.len() as u64);
        }
        let committed = || streams.get_group_offset("jobs", "g").unwrap();
        receipts.flushed_up_to(ends[0] - 1);
        assert_eq!(committed(), None);
        receipts.flushed_up_to(ends[0]);
        assert_eq!(committed(), Some(1));
        receipts.flushed_up_to(ends[2] - 1);
        assert_eq!(committed(), Some(2));
        receipts.discard_unflushed();
        receipts.flushed_up_to(ends[2]);
        assert_eq!(committed(), Some(2));
    }

    #[test]
    fn byte_cap_allows_one_oversized_message_then_resumes() {
        let mut s = session(4);
        s.drain_byte_cap = 256 * 1024;
        let metrics = BrokerMetrics::default();
        let mut buf = BytesMut::new();
        s.enqueue_mqueue(delivery(QoS::AtLeastOnce, &[7; 512 * 1024]), &metrics);
        s.enqueue_mqueue(delivery(QoS::AtLeastOnce, b"second"), &metrics);
        s.drain_mqueue(V5, usize::MAX, &mut buf, &metrics);
        assert!(buf.len() > s.drain_byte_cap);
        assert_eq!(s.mqueue_len(), 1);
        assert!(s.has_drainable_work());
        buf.clear();
        s.drain_mqueue(V5, usize::MAX, &mut buf, &metrics);
        assert_eq!(&publish(&mut buf).payload[..], b"second");
        assert!(!s.has_drainable_work());
    }

    #[test]
    fn retry_deadline_finds_oldest_after_pubrec_refresh() {
        let mut s = session(4);
        let metrics = BrokerMetrics::default();
        let mut buf = BytesMut::new();
        let version = ProtocolVersion::V311;
        for _ in 0..2 {
            s.deliver_to_buf(
                delivery(QoS::ExactlyOnce, b"p"),
                version,
                128,
                &mut buf,
                &metrics,
            );
        }
        let old = Instant::now() - Duration::from_secs(10);
        s.inflight.get_mut(&2).unwrap().sent_at = Some(old);
        s.on_pubrec(1, ReasonCode::Success, version, 128, &mut buf, &metrics);
        let delay = Duration::from_secs(5);
        assert_eq!(s.next_timer_deadline(version, delay), Some(old + delay));
        assert_eq!(s.next_timer_deadline(V5, delay), None);
        buf.clear();
        s.retry_expired(delay, version, 128, &mut buf, &metrics);
        let opts = DecodeOptions {
            protocol_version: version,
            max_packet_size: 128,
        };
        assert!(
            matches!(decode_packet(&mut buf, opts), Ok(Some(Packet::Publish(packet))) if packet.dup && packet.packet_id == Some(2))
        );
        s.wal_retry_at = Some(old);
        assert_eq!(s.next_timer_deadline(V5, delay), Some(old));
        s.retry_expired(delay, V5, 128, &mut buf, &metrics);
        assert_eq!(s.next_timer_deadline(V5, delay), None);
    }

    #[test]
    fn live_qos0_bypasses_replay_when_offline_storage_is_disabled() {
        let mut s = session(1);
        s.mqueue_store_qos0 = false;
        let metrics = BrokerMetrics::default();
        let mut buf = BytesMut::new();
        for disk in [true, false] {
            s.has_disk_backlog = disk;
            if !disk {
                s.pending_replay.push_back(1);
            }
            s.deliver_to_buf(
                delivery(QoS::AtMostOnce, b"live"),
                V5,
                128,
                &mut buf,
                &metrics,
            );
            assert_eq!(publish(&mut buf).payload.as_ref(), b"live");
        }
        assert_eq!(metrics.snapshot().messages_dropped, 0);
    }

    #[test]
    fn resume_admits_only_quota_skips_unencodable_and_drains_replay_first() {
        let mut s = session(4);
        let metrics = BrokerMetrics::default();
        let mut buf = BytesMut::new();
        for payload in [
            b"a".as_slice(),
            b"too many bytes to replay",
            b"b",
            b"expired",
            b"c",
        ] {
            s.deliver_to_buf(
                delivery(QoS::AtLeastOnce, payload),
                V5,
                128,
                &mut buf,
                &metrics,
            );
        }
        let d = &mut s.inflight.get_mut(&4).unwrap().item.delivery;
        Arc::get_mut(&mut d.msg).unwrap().properties = Some(Box::new(PublishProperties {
            message_expiry_interval: Some(0),
            ..Default::default()
        }));
        s.max_inflight = 1;
        buf.clear();
        s.replay_on_resume(V5, 20, &mut buf, &metrics);
        let first = publish(&mut buf);
        assert!(first.dup && first.packet_id == Some(1) && buf.is_empty());
        assert!(s.on_puback(3, V5, 20, &mut buf, &metrics).is_none());
        s.retry_expired(Duration::ZERO, V5, 20, &mut buf, &metrics);
        assert!(buf.is_empty());
        s.on_puback(1, V5, 20, &mut buf, &metrics);
        let next = publish(&mut buf);
        assert!(next.dup && next.packet_id == Some(3) && buf.is_empty());
        s.on_puback(3, V5, 20, &mut buf, &metrics);
        let queued = publish(&mut buf);
        assert!(!queued.dup && queued.payload.as_ref() == b"c" && buf.is_empty());
        assert_eq!(s.inflight_len(), 1);
        assert_eq!(metrics.snapshot().messages_dropped, 2);
    }

    #[test]
    fn only_legacy_connections_retry_live_but_both_versions_replay_and_drain() {
        for version in [ProtocolVersion::V311, V5] {
            let mut s = session(3);
            let metrics = BrokerMetrics::default();
            let mut buf = BytesMut::new();
            let opts = DecodeOptions {
                protocol_version: version,
                ..Default::default()
            };
            for qos in [QoS::AtLeastOnce, QoS::ExactlyOnce] {
                s.deliver_to_buf(delivery(qos, b"p"), version, 128, &mut buf, &metrics);
            }
            s.on_pubrec(2, ReasonCode::Success, version, 128, &mut buf, &metrics);
            buf.clear();
            let check_replay = |buf: &mut BytesMut| {
                assert!(
                    matches!(decode_packet(buf, opts).unwrap(), Some(Packet::Publish(p)) if p.dup && p.packet_id == Some(1))
                );
                assert!(
                    matches!(decode_packet(buf, opts).unwrap(), Some(Packet::PubRel(p)) if p.packet_id == 2)
                );
            };
            s.enqueue_mqueue(delivery(QoS::AtLeastOnce, b"queued"), &metrics);
            s.retry_expired(Duration::ZERO, version, 128, &mut buf, &metrics);
            if !version.is_v5() {
                check_replay(&mut buf);
            }
            assert!(
                matches!(decode_packet(&mut buf, opts).unwrap(), Some(Packet::Publish(p)) if !p.dup && p.packet_id == Some(3))
            );
            assert!(buf.is_empty());
            s.on_puback(3, version, 128, &mut buf, &metrics);
            s.replay_on_resume(version, 128, &mut buf, &metrics);
            check_replay(&mut buf);
            assert!(buf.is_empty());
        }
    }

    #[test]
    fn strict_ack_phases_and_exact_order_after_packet_id_reuse() {
        let mut s = session(3);
        let metrics = BrokerMetrics::default();
        let mut buf = BytesMut::new();
        for qos in [QoS::AtLeastOnce, QoS::ExactlyOnce, QoS::ExactlyOnce] {
            s.deliver_to_buf(delivery(qos, b"payload"), V5, 128, &mut buf, &metrics);
        }
        buf.clear();
        for pid in [1, 2] {
            assert!(s.on_pubcomp(pid, V5, 128, &mut buf, &metrics).is_none());
        }
        assert!(s
            .on_pubrec(1, ReasonCode::Success, V5, 128, &mut buf, &metrics)
            .is_none());
        assert!(s.on_puback(2, V5, 128, &mut buf, &metrics).is_none());
        assert!(buf.is_empty());
        assert!(s
            .on_pubrec(2, ReasonCode::Success, V5, 128, &mut buf, &metrics)
            .is_some());
        let rel = buf.split();
        assert!(!rel.is_empty());
        assert!(s
            .on_pubrec(2, ReasonCode::Success, V5, 128, &mut buf, &metrics)
            .is_none());
        assert_eq!(buf, rel);
        assert!(s.on_puback(2, V5, 128, &mut buf, &metrics).is_none());
        assert!(s.on_pubcomp(2, V5, 128, &mut buf, &metrics).is_some());
        assert!(s
            .on_pubrec(3, ReasonCode::NotAuthorized, V5, 128, &mut buf, &metrics)
            .is_some());
        for _ in 0..100 {
            s.next_packet_id = 2;
            s.deliver_to_buf(
                delivery(QoS::AtLeastOnce, b"new"),
                V5,
                128,
                &mut buf,
                &metrics,
            );
            assert_eq!(s.inflight_order, [1, 2]);
            s.on_puback(2, V5, 128, &mut buf, &metrics);
        }
        assert_eq!(s.inflight_order, [1]);
    }

    #[test]
    fn transfer_preserves_both_qos2_directions_and_delivery_properties() {
        let mut s = session(3);
        s.owner_username = Some("alice".into());
        let metrics = BrokerMetrics::default();
        let mut buf = BytesMut::new();
        s.next_packet_id = u16::MAX;
        for _ in 0..2 {
            let mut d = delivery(QoS::ExactlyOnce, b"test");
            let message = Arc::get_mut(&mut d.msg).unwrap();
            message.created_at = Instant::now() - Duration::from_secs(5);
            message.properties = Some(Box::new(PublishProperties {
                message_expiry_interval: Some(120),
                payload_format_indicator: Some(1),
                content_type: Some(MqttStr::from("text/plain")),
                ..Default::default()
            }));
            s.deliver_to_buf(d, V5, 128, &mut buf, &metrics);
        }
        s.on_pubrec(1, ReasonCode::Success, V5, 128, &mut buf, &metrics);
        s.on_inbound_qos2_publish(42);
        s.expires_at_ms = Some(123456);
        let mut receiver = session(1);
        receiver.import_transfer(s.export_transfer("node1"));
        assert_eq!(receiver.owner_username.as_deref(), Some("alice"));
        assert_eq!(receiver.next_packet_id, 2);
        assert_eq!(receiver.expires_at_ms, Some(123456));
        assert!(!receiver.on_inbound_qos2_publish(42));
        buf.clear();
        receiver.replay_on_resume(V5, 128, &mut buf, &metrics);
        let pkt = publish(&mut buf);
        assert!(pkt.dup && pkt.packet_id == Some(u16::MAX) && buf.is_empty());
        let props = pkt.properties.unwrap();
        assert!(props
            .message_expiry_interval
            .is_some_and(|x| x <= 115 && x > 0));
        assert_eq!(props.payload_format_indicator, Some(1));
        assert_eq!(props.subscription_identifiers, [23]);
        assert_eq!(props.content_type.unwrap(), "text/plain");
        receiver.on_pubrec(u16::MAX, ReasonCode::Success, V5, 128, &mut buf, &metrics);
        buf.clear();
        receiver.on_pubcomp(u16::MAX, V5, 128, &mut buf, &metrics);
        assert!(
            matches!(decode_packet(&mut buf, DecodeOptions { protocol_version: V5, max_packet_size: 128 }), Ok(Some(Packet::PubRel(p))) if p.packet_id == 1)
        );
    }

    #[test]
    fn unencodable_and_expired_deliveries_leave_buffer_and_quota_intact() {
        let mut s = session(1);
        let metrics = BrokerMetrics::default();
        let mut buf = BytesMut::from(&b"prefix"[..]);
        let mut bad = delivery(QoS::AtLeastOnce, b"bad");
        Arc::get_mut(&mut bad.msg).unwrap().topic = "a".repeat(65536).into();
        s.deliver_to_buf(bad, V5, usize::MAX, &mut buf, &metrics);
        let mut expired = persist::stored_packet(
            4,
            InflightPhase::PubAck,
            &delivery(QoS::AtLeastOnce, b"stale"),
            None,
        );
        expired.expiry_at_ms = Some(1);
        s.import_inflight_packets(vec![expired]);
        s.replay_on_resume(V5, 128, &mut buf, &metrics);
        assert_eq!(buf.as_ref(), b"prefix");
        assert_eq!(s.inflight_len(), 0);
        assert_eq!(metrics.snapshot().messages_dropped, 2);
    }

    #[test]
    fn ordinary_publish_with_forged_properties_cannot_settle_a_lease() {
        let broker = crate::Broker::new(Default::default());
        let mq = &broker.cluster.mq;
        mq.create_queue(relayx_cluster::QueueConfig {
            name: "jobs".into(),
            topic_filter: "jobs".into(),
            ..Default::default()
        })
        .unwrap();
        mq.enqueue_for_topic("jobs", vec![1], 1, Default::default());
        let lease = mq.poll_lease("jobs", "s", 30_000).unwrap().unwrap();
        let mut s = session(1);
        broker.router.subscribe(
            &"a".into(),
            s.id,
            SubOptions {
                qos: QoS::AtLeastOnce,
                ..Default::default()
            },
            s.tx.clone(),
        );
        let mut msg = delivery(QoS::AtLeastOnce, b"ordinary").msg;
        Arc::get_mut(&mut msg).unwrap().properties = Some(Box::new(PublishProperties {
            user_properties: vec![
                ("x-queue-name".into(), "jobs".into()),
                ("x-queue-msg-id".into(), lease.msg_id.to_string().into()),
            ],
            ..Default::default()
        }));
        broker.publish(msg);
        let ordinary = s.rx.try_recv().unwrap();
        for accepted in [true, false] {
            broker.on_queue_delivery_acked(&ordinary, "s", accepted);
        }
        let stats = mq.queue_metrics("jobs").unwrap();
        assert_eq!(
            (stats.inflight, stats.acked_total, stats.nacked_total),
            (1, 0, 0)
        );
    }

    #[test]
    fn queue_lease_acks_survive_spill_and_inflight_store_reopen() {
        let broker = crate::Broker::new(Default::default());
        let metrics = &broker.metrics;
        let mq = &broker.cluster.mq;
        mq.create_queue(relayx_cluster::QueueConfig {
            name: "jobs".into(),
            topic_filter: "jobs".into(),
            ..Default::default()
        })
        .unwrap();
        for i in 0..2 {
            mq.enqueue_for_topic(
                "jobs",
                vec![i],
                1,
                [
                    ("x-queue-name".into(), "spoof".into()),
                    ("x-queue-msg-id".into(), "0".into()),
                    ("x-queue-delivery-count".into(), "0".into()),
                    ("x-queue-origin-topic".into(), "spoof".into()),
                ]
                .into(),
            );
        }
        let mut original = session(1);
        let mut buf = BytesMut::new();
        broker
            .subscribe_client(
                &original.client_id,
                &"$q/jobs".into(),
                original.id,
                SubOptions {
                    qos: QoS::AtLeastOnce,
                    ..Default::default()
                },
                original.tx.clone(),
            )
            .unwrap();
        assert_eq!(mq.queue_metrics("jobs").unwrap().inflight, 2);
        let first = original.rx.try_recv().unwrap();
        assert_eq!(
            first.msg.properties.as_ref().unwrap().user_properties.len(),
            4
        );
        original.deliver_to_buf(first, V5, 1024, &mut buf, metrics);
        let dir = std::env::temp_dir().join(format!(
            "relayx-lease-{}-{}",
            std::process::id(),
            relayx_common::time::now_epoch_ms()
        ));
        {
            let store = DurableSessionStore::open(&dir).unwrap();
            store.upsert_session_meta("s", 60, None, vec![]).unwrap();
            store
                .replace_inflight("s", original.export_inflight_packets())
                .unwrap();
            original.spill_pending(&store, metrics).unwrap();
        }
        let store = Arc::new(DurableSessionStore::open(&dir).unwrap());
        let mut recovered = session(1);
        recovered.import_inflight_packets(store.load_inflight("s"));
        recovered.attach_store(&store);
        buf.clear();
        recovered.replay_on_resume(V5, 1024, &mut buf, metrics);
        for dup in [true, false] {
            let p = publish(&mut buf);
            assert_eq!(p.dup, dup);
            let delivery = recovered
                .on_puback(p.packet_id.unwrap(), V5, 1024, &mut buf, metrics)
                .unwrap();
            broker.on_queue_delivery_acked(&delivery, recovered.client_id.as_str(), dup);
        }
        let stats = mq.queue_metrics("jobs").unwrap();
        assert_eq!(
            (stats.inflight, stats.acked_total, stats.nacked_total),
            (1, 1, 1)
        );
        let retry = original.rx.try_recv().unwrap();
        broker.on_queue_delivery_acked(&retry, "s", true);
        let stats = mq.queue_metrics("jobs").unwrap();
        assert_eq!((stats.inflight, stats.acked_total), (0, 2));
        drop(recovered);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_spill_preserves_original_fifo_for_retry() {
        let dir = std::env::temp_dir().join(format!(
            "relayx-spill-fail-{}-{}",
            std::process::id(),
            relayx_common::time::now_epoch_ms()
        ));
        std::fs::create_dir(&dir).unwrap();
        let ds = DurableSessionStore::open_with_config(
            &dir,
            relayx_storage::DurableSessionConfig {
                segment_max_bytes: 1024,
                ..Default::default()
            },
        )
        .unwrap();
        ds.upsert_session_meta("s", 60, None, vec![]).unwrap();
        // Block the next segment rotation, then remove the fault and retry.
        let obstacle = dir.join("sess-00000002.seg");
        std::fs::create_dir(&obstacle).unwrap();
        let metrics = BrokerMetrics::default();
        let mut s = session(1);
        s.enqueue_mqueue(delivery(QoS::AtLeastOnce, &[1; 1024]), &metrics);
        s.tx.try_send(delivery(QoS::AtLeastOnce, b"second"))
            .unwrap();
        assert!(s.spill_pending(&ds, &metrics).is_err());
        assert_eq!(s.mqueue_len(), 1);
        assert_eq!(s.mailbox_len(), 1);
        std::fs::remove_dir(&obstacle).unwrap();
        s.spill_pending(&ds, &metrics).unwrap();
        let records = ds.drain_since("s", 0, 10);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].payload, [1; 1024]);
        assert_eq!(records[1].payload, b"second");
        drop(ds);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
