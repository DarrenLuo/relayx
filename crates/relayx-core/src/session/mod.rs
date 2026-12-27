//! In-memory MQTT Session state machine mirroring `emqx_session_mem`, `emqx_inflight`, and `emqx_mqueue`.

mod persist;

use crate::metrics::BrokerMetrics;
use crate::router::{Delivery, SessionId};
use ahash::AHashMap;
use bytes::BytesMut;
use persist::write_delivery_publish;
use relayx_proto::{
    encode_packet, MqttStr, Packet, ProtocolVersion, PubRelPacket, QoS, ReasonCode, SubOptions,
    WillMessage,
};
use relayx_security::SecurityEngine;
use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::Arc;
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

#[derive(Debug)]
enum InflightPhase {
    /// Outbound QoS 1 PUBLISH sent, awaiting PUBACK.
    Ack(Delivery),
    /// Outbound QoS 2 PUBLISH sent, awaiting PUBREC.
    Rec(Delivery),
    /// Outbound QoS 2 PUBREL sent, awaiting PUBCOMP.
    Comp,
}

#[derive(Debug)]
struct InflightEntry {
    phase: InflightPhase,
    sent_at: Instant,
}

/// Per-client MQTT 3.1.1 / 5.0 session state (subscriptions, inflight window, mqueue, QoS 2 dedup).
pub struct Session {
    /// Unique broker-assigned session identifier.
    pub id: SessionId,
    /// MQTT client identifier owning this session.
    pub client_id: MqttStr,
    /// Active topic filter subscriptions and options.
    pub subscriptions: AHashMap<MqttStr, SubOptions>,
    /// Outbound delivery mailbox sender cloned into the topic router.
    pub tx: mpsc::Sender<Delivery>,
    /// Outbound delivery mailbox receiver polled by the connection loop.
    pub rx: mpsc::Receiver<Delivery>,
    /// Optional MQTT Last Will and Testament message.
    pub will: Option<WillMessage>,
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
    mqueue: VecDeque<Delivery>,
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
            subscriptions: AHashMap::new(),
            tx,
            rx,
            will,
            session_expiry_interval,
            max_inflight: max_inflight.max(1),
            max_mqueue_len,
            mqueue_store_qos0: true,
            mountpoint: None,
            namespace_lease: None,
            next_packet_id: 1,
            inflight_order: VecDeque::new(),
            inflight: AHashMap::new(),
            mqueue: VecDeque::new(),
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

    /// Attach or replace the RAII namespace session quota lease on this session.
    pub fn set_namespace_lease(&mut self, lease: Option<NamespaceSessionLease>) {
        self.namespace_lease = lease;
    }

    /// Return `true` when at least one outbound QoS 1/2 packet is awaiting acknowledgement.
    #[inline]
    pub fn has_inflight(&self) -> bool {
        !self.inflight.is_empty()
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
        if let Some(exp_secs) = delivery
            .msg
            .properties
            .as_deref()
            .and_then(|p| p.message_expiry_interval)
        {
            if delivery.msg.created_at.elapsed().as_secs() >= exp_secs as u64 {
                metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }

        if delivery.qos == QoS::AtMostOnce {
            if write_delivery_publish(
                &delivery,
                false,
                None,
                version,
                client_max_packet_size,
                self.mountpoint.as_deref(),
                dst,
            ) {
                metrics.messages_sent.fetch_add(1, Ordering::Relaxed);
                metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
            } else {
                metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }

        if self.inflight.len() < self.max_inflight as usize {
            if let Some(pkt_id) = self.alloc_packet_id() {
                if write_delivery_publish(
                    &delivery,
                    false,
                    Some(pkt_id),
                    version,
                    client_max_packet_size,
                    self.mountpoint.as_deref(),
                    dst,
                ) {
                    let phase = match delivery.qos {
                        QoS::AtLeastOnce => InflightPhase::Ack(delivery),
                        QoS::ExactlyOnce => InflightPhase::Rec(delivery),
                        QoS::AtMostOnce => unreachable!(),
                    };
                    self.inflight.insert(
                        pkt_id,
                        InflightEntry {
                            phase,
                            sent_at: Instant::now(),
                        },
                    );
                    self.inflight_order.push_back(pkt_id);
                    metrics.messages_sent.fetch_add(1, Ordering::Relaxed);
                    metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
                } else {
                    metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
        }

        self.enqueue_mqueue(delivery, metrics);
    }

    /// Enqueue a delivery into the bounded per-session `mqueue`, enforcing `mqueue_store_qos0`
    /// and `max_mqueue_len` (dropping oldest message on overflow).
    pub fn enqueue_mqueue(&mut self, delivery: Delivery, metrics: &BrokerMetrics) {
        if (delivery.qos == QoS::AtMostOnce && !self.mqueue_store_qos0) || self.max_mqueue_len == 0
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
        self.mqueue.push_back(delivery);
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
        while self.inflight.len() < self.max_inflight as usize {
            let Some(delivery) = self.mqueue.pop_front() else {
                break;
            };
            self.deliver_to_buf(delivery, version, client_max_packet_size, dst, metrics);
        }
    }

    /// Handle inbound PUBACK (client acknowledging our outbound QoS 1 PUBLISH).
    /// Returns the acknowledged [`Delivery`] when the packet ID was found inflight.
    #[inline]
    pub fn on_puback(
        &mut self,
        packet_id: u16,
        version: ProtocolVersion,
        client_max_packet_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) -> Option<Delivery> {
        if let Some(entry) = self.inflight.remove(&packet_id) {
            self.compact_inflight_order();
            if !self.mqueue.is_empty() {
                self.drain_mqueue(version, client_max_packet_size, dst, metrics);
            }
            match entry.phase {
                InflightPhase::Ack(d) | InflightPhase::Rec(d) => Some(d),
                InflightPhase::Comp => None,
            }
        } else {
            None
        }
    }

    /// Handle inbound PUBREC (client acknowledging step 1 of outbound QoS 2 PUBLISH).
    /// Returns the acknowledged [`Delivery`] on non-error PUBREC so queue leases can be committed.
    pub fn on_pubrec(
        &mut self,
        packet_id: u16,
        reason_code: ReasonCode,
        version: ProtocolVersion,
        client_max_packet_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) -> Option<Delivery> {
        if reason_code.as_u8() >= 0x80 {
            self.inflight.remove(&packet_id);
            self.compact_inflight_order();
            if !self.mqueue.is_empty() {
                self.drain_mqueue(version, client_max_packet_size, dst, metrics);
            }
            return None;
        }

        if let Some(entry) = self.inflight.get_mut(&packet_id) {
            let prev = std::mem::replace(&mut entry.phase, InflightPhase::Comp);
            entry.sent_at = Instant::now();
            encode_pubrel(packet_id, ReasonCode::Success, version, dst, metrics);
            match prev {
                InflightPhase::Rec(d) | InflightPhase::Ack(d) => Some(d),
                InflightPhase::Comp => None,
            }
        } else {
            if version.is_v5() {
                encode_pubrel(
                    packet_id,
                    ReasonCode::PacketIdentifierNotFound,
                    version,
                    dst,
                    metrics,
                );
            }
            None
        }
    }

    /// Handle inbound PUBCOMP (client completing step 3 of outbound QoS 2 PUBLISH).
    pub fn on_pubcomp(
        &mut self,
        packet_id: u16,
        version: ProtocolVersion,
        client_max_packet_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) {
        if self.inflight.remove(&packet_id).is_some() {
            self.compact_inflight_order();
            if !self.mqueue.is_empty() {
                self.drain_mqueue(version, client_max_packet_size, dst, metrics);
            }
        }
    }

    /// Record inbound QoS 2 PUBLISH packet ID. Returns `true` if fresh (not duplicate).
    #[inline]
    pub fn on_inbound_qos2_publish(&mut self, packet_id: u16) -> bool {
        if self.awaiting_rel.contains_key(&packet_id) {
            false
        } else {
            self.awaiting_rel.insert(packet_id, Instant::now());
            true
        }
    }

    /// Complete inbound QoS 2 flow on PUBREL. Returns `true` if packet ID was awaiting PUBREL.
    #[inline]
    pub fn on_inbound_pubrel(&mut self, packet_id: u16) -> bool {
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
        self.drain_offline_rx_to_mqueue(metrics);
        let now = Instant::now();
        let ids: Vec<u16> = self.inflight_order.iter().copied().collect();
        for pkt_id in ids {
            if let Some(entry) = self.inflight.get_mut(&pkt_id) {
                entry.sent_at = now;
                retransmit_inflight_entry(
                    pkt_id,
                    &entry.phase,
                    version,
                    client_max_packet_size,
                    self.mountpoint.as_deref(),
                    dst,
                    metrics,
                );
            }
        }
        self.drain_mqueue(version, client_max_packet_size, dst, metrics);
    }

    /// Retransmit any inflight QoS 1/2 packets older than `retry_interval`.
    pub fn retry_expired(
        &mut self,
        retry_interval: Duration,
        version: ProtocolVersion,
        client_max_packet_size: usize,
        dst: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) {
        if self.inflight.is_empty() {
            return;
        }
        let now = Instant::now();
        self.compact_inflight_order();
        let len = self.inflight_order.len();
        for _ in 0..len {
            let Some(pkt_id) = self.inflight_order.front().copied() else {
                break;
            };
            let Some(entry) = self.inflight.get_mut(&pkt_id) else {
                self.inflight_order.pop_front();
                continue;
            };
            if now.duration_since(entry.sent_at) < retry_interval {
                break;
            }
            self.inflight_order.pop_front();
            entry.sent_at = now;
            retransmit_inflight_entry(
                pkt_id,
                &entry.phase,
                version,
                client_max_packet_size,
                self.mountpoint.as_deref(),
                dst,
                metrics,
            );
            self.inflight_order.push_back(pkt_id);
        }
    }

    #[inline]
    fn compact_inflight_order(&mut self) {
        while let Some(&front) = self.inflight_order.front() {
            if !self.inflight.contains_key(&front) {
                self.inflight_order.pop_front();
            } else {
                break;
            }
        }
        if self.inflight.is_empty() {
            self.inflight_order.clear();
        }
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

fn retransmit_inflight_entry(
    pkt_id: u16,
    phase: &InflightPhase,
    version: ProtocolVersion,
    client_max_packet_size: usize,
    mountpoint: Option<&str>,
    dst: &mut BytesMut,
    metrics: &BrokerMetrics,
) {
    match phase {
        InflightPhase::Ack(d) | InflightPhase::Rec(d) => {
            if write_delivery_publish(
                d,
                true,
                Some(pkt_id),
                version,
                client_max_packet_size,
                mountpoint,
                dst,
            ) {
                metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
            }
        }
        InflightPhase::Comp => {
            encode_pubrel(pkt_id, ReasonCode::Success, version, dst, metrics);
        }
    }
}
