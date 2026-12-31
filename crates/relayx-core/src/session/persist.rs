//! Session wire encoding, cross-node takeover transfer, and WAL crash-safe persistence helpers.

use super::{InflightEntry, InflightPhase, Session, SessionDelivery, StreamReceipts};
use crate::metrics::BrokerMetrics;
use crate::router::{Delivery, DeliverySubIds, Message};
use bytes::{Bytes, BytesMut};
use relayx_cluster::protocol::types::{InflightTransfer, InflightTransferPhase};
use relayx_common::time::now_epoch_ms;
use relayx_proto::PublishProperties;
use relayx_proto::{
    try_encode_publish_frame_with_overrides, MqttStr, ProtocolVersion, PublishFrame,
    PublishPropertyOverrides, QoS, SubOptions,
};
use relayx_storage::session_store::StoredPublishProperties;
use relayx_storage::DurableSessionStore;
use relayx_storage::{SessionSpillMessage, StoredInflightPacket, StoredSub};
use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

impl Session {
    /// Export subscriptions + pending outbound messages for cross-node Session Takeover.
    pub fn export_transfer(&mut self, node_id: &str) -> relayx_cluster::SessionTransfer {
        self.stream_receipts.clear_spilled();
        let subscriptions = self
            .subscriptions
            .iter()
            .map(|(f, o)| relayx_cluster::SubTransfer {
                filter: f.as_str().to_string(),
                qos: o.qos.as_u8(),
                no_local: o.no_local,
                retain_as_published: o.retain_as_published,
                retain_handling: o.retain_handling,
                sub_id: o.sub_id,
            })
            .collect();

        let mut delivery_options = Vec::new();
        let inflight = self
            .inflight_order
            .iter()
            .chain(&self.pending_replay)
            .map(|&packet_id| {
                let entry = &self.inflight[&packet_id];
                let d = &entry.item.delivery;
                delivery_options.push(delivery_opts(d));
                InflightTransfer {
                    packet_id,
                    phase: match entry.phase {
                        InflightPhase::PubAck => InflightTransferPhase::AwaitPubAck,
                        InflightPhase::PubRec => InflightTransferPhase::AwaitPubRec,
                        InflightPhase::PubComp => InflightTransferPhase::AwaitPubComp,
                    },
                    msg: delivery_to_forwarded(d, node_id),
                }
            })
            .collect();
        let mut queued_messages = Vec::new();
        while let Ok(d) = self.rx.try_recv() {
            self.mqueue.push_back(d.into());
        }
        for item in self.mqueue.drain(..) {
            let d = item.delivery;
            if d.qos == QoS::AtMostOnce && !self.mqueue_store_qos0 {
                continue;
            }
            delivery_options.push(delivery_opts(&d));
            queued_messages.push(delivery_to_forwarded(&d, node_id));
        }
        relayx_cluster::SessionTransfer {
            client_id: self.client_id.as_str().to_string(),
            owner_username: self.owner_username.clone(),
            subscriptions,
            queued_messages,
            inflight,
            awaiting_rel: self.awaiting_rel_ids(),
            session_expiry_interval: Some(self.session_expiry_interval),
            expires_at_ms: self.expires_at_ms,
            next_packet_id: self.next_packet_id,
            delivery_options,
            exported_at_ms: now_epoch_ms(),
        }
    }

    /// Import transferred subscriptions & queued messages from a remote node during Session Takeover.
    pub fn import_transfer(&mut self, transfer: relayx_cluster::SessionTransfer) {
        self.owner_username = transfer.owner_username;
        for sub in transfer.subscriptions {
            let filter = MqttStr::from(sub.filter);
            let opts = SubOptions {
                qos: QoS::from_u8(sub.qos).unwrap_or(QoS::AtMostOnce),
                no_local: sub.no_local,
                retain_as_published: sub.retain_as_published,
                retain_handling: sub.retain_handling,
                sub_id: sub.sub_id,
            };
            self.subscriptions.insert(filter, opts);
        }
        self.session_expiry_interval = transfer
            .session_expiry_interval
            .unwrap_or(self.session_expiry_interval);
        self.expires_at_ms = transfer.expires_at_ms;
        self.next_packet_id = transfer.next_packet_id.max(1);
        self.restore_awaiting_rel(transfer.awaiting_rel);
        let mut options = transfer.delivery_options.into_iter();
        let transit = if transfer.exported_at_ms == 0 {
            0
        } else {
            now_epoch_ms().saturating_sub(transfer.exported_at_ms)
        };
        for pkt in transfer.inflight {
            let item =
                forwarded_delivery(pkt.msg, options.next().unwrap_or_default(), transit).into();
            if pkt.packet_id == 0 || self.inflight.contains_key(&pkt.packet_id) {
                continue;
            }
            let phase = match pkt.phase {
                InflightTransferPhase::AwaitPubAck => InflightPhase::PubAck,
                InflightTransferPhase::AwaitPubRec => InflightPhase::PubRec,
                InflightTransferPhase::AwaitPubComp => InflightPhase::PubComp,
            };
            self.inflight.insert(
                pkt.packet_id,
                InflightEntry {
                    item,
                    phase,
                    sent_at: None,
                },
            );
            self.pending_replay.push_back(pkt.packet_id);
        }
        for fwd in transfer.queued_messages {
            let delivery = forwarded_delivery(fwd, options.next().unwrap_or_default(), transit);
            self.mqueue.push_back(delivery.into());
        }
    }

    pub(crate) fn awaiting_rel_ids(&self) -> Vec<u16> {
        let mut ids: Vec<_> = self.awaiting_rel.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    pub(crate) fn restore_awaiting_rel(&mut self, ids: Vec<u16>) {
        self.awaiting_rel
            .extend(ids.into_iter().map(|id| (id, Instant::now())));
    }

    pub(crate) fn attach_store(&mut self, store: &Arc<DurableSessionStore>) {
        let cid = self.client_id.as_str();
        self.has_disk_backlog = !store.drain_since(cid, store.cursor(cid), 1).is_empty();
        self.durable = Some(store.clone());
    }

    /// Export session state for WAL crash-safe persistence.
    pub fn export_stored(&mut self) -> relayx_storage::StoredSession {
        let subscriptions = self
            .subscriptions
            .iter()
            .map(|(f, o)| relayx_storage::StoredSub {
                filter: f.as_str().to_string(),
                qos: o.qos.as_u8(),
                no_local: o.no_local,
                retain_as_published: o.retain_as_published,
                retain_handling: o.retain_handling,
                sub_id: o.sub_id,
            })
            .collect();

        while let Ok(d) = self.rx.try_recv() {
            if (d.qos == QoS::AtMostOnce && !self.mqueue_store_qos0) || self.max_mqueue_len == 0 {
                continue;
            }
            if self.mqueue.len() >= self.max_mqueue_len {
                self.mqueue.pop_front();
            }
            self.mqueue.push_back(d.into());
        }
        let mut queued_messages = Vec::with_capacity(self.mqueue.len());
        for item in &self.mqueue {
            let d = &item.delivery;
            if d.qos == QoS::AtMostOnce && !self.mqueue_store_qos0 {
                continue;
            }
            queued_messages.push(relayx_storage::StoredMessage {
                topic: d.msg.topic.as_str().to_string(),
                payload: d.msg.payload.to_vec(),
                qos: d.qos.as_u8(),
                retain: d.retain,
            });
        }

        relayx_storage::StoredSession {
            owner_username: self.owner_username.clone(),
            client_id: self.client_id.as_str().to_string(),
            subscriptions,
            queued_messages,
            expiry_interval: self.session_expiry_interval,
            saved_at_ms: relayx_common::time::now_epoch_ms(),
        }
    }

    /// Restore a persisted session from WAL storage on reconnect.
    pub fn import_stored(&mut self, stored: relayx_storage::StoredSession) {
        self.owner_username = stored.owner_username;
        for sub in stored.subscriptions {
            let filter = MqttStr::from(sub.filter);
            let opts = SubOptions {
                qos: QoS::from_u8(sub.qos).unwrap_or(QoS::AtMostOnce),
                no_local: sub.no_local,
                retain_as_published: sub.retain_as_published,
                retain_handling: sub.retain_handling,
                sub_id: sub.sub_id,
            };
            self.subscriptions.insert(filter, opts);
        }
        for m in stored.queued_messages {
            let msg = Arc::new(Message {
                topic: MqttStr::from(m.topic),
                payload: Bytes::from(m.payload),
                qos: QoS::from_u8(m.qos).unwrap_or(QoS::AtMostOnce),
                retain: m.retain,
                sender_session_id: 0,
                properties: None,
                created_at: Instant::now(),
            });
            self.mqueue.push_back(
                Delivery {
                    queue_lease: None,
                    qos: msg.qos,
                    retain: msg.retain,
                    sub_ids: DeliverySubIds::None,
                    msg,
                }
                .into(),
            );
        }
    }

    /// Export active topic subscriptions in durable storage format.
    pub fn export_stored_subs(&self) -> Vec<StoredSub> {
        self.subscriptions
            .iter()
            .map(|(f, o)| StoredSub {
                filter: f.as_str().to_string(),
                qos: o.qos.as_u8(),
                no_local: o.no_local,
                retain_as_published: o.retain_as_published,
                retain_handling: o.retain_handling,
                sub_id: o.sub_id,
            })
            .collect()
    }

    /// Import durable subscriptions into this session without touching queued messages.
    pub fn import_stored_subs(&mut self, subs: Vec<StoredSub>) {
        for sub in subs {
            let filter = MqttStr::from(sub.filter);
            let opts = SubOptions {
                qos: QoS::from_u8(sub.qos).unwrap_or(QoS::AtMostOnce),
                no_local: sub.no_local,
                retain_as_published: sub.retain_as_published,
                retain_handling: sub.retain_handling,
                sub_id: sub.sub_id,
            };
            self.subscriptions.insert(filter, opts);
        }
    }

    /// Snapshot all unacknowledged outbound QoS 1/2 inflight packets for crash-safe persistence.
    pub fn export_inflight_packets(&self) -> Vec<StoredInflightPacket> {
        self.inflight_order
            .iter()
            .chain(&self.pending_replay)
            .map(|&id| {
                let e = &self.inflight[&id];
                stored_packet(id, e.phase, &e.item.delivery, e.sent_at)
            })
            .collect()
    }

    /// Restore persisted packets without consuming the new connection's send quota.
    pub fn import_inflight_packets(&mut self, packets: Vec<StoredInflightPacket>) {
        for pkt in packets {
            if pkt.packet_id == 0 || self.inflight.contains_key(&pkt.packet_id) {
                continue;
            }
            let qos = match pkt.phase {
                InflightPhase::PubAck => QoS::AtLeastOnce,
                _ => QoS::ExactlyOnce,
            };
            let packet_id = pkt.packet_id;
            let phase = pkt.phase;
            let item = stored_inflight_to_delivery(pkt, qos).into();
            self.inflight.insert(
                packet_id,
                InflightEntry {
                    phase,
                    item,
                    sent_at: None,
                },
            );
            self.pending_replay.push_back(packet_id);
            if packet_id >= self.next_packet_id {
                self.next_packet_id = packet_id.wrapping_add(1).max(1);
            }
        }
    }

    /// Drain in FIFO order. Keep the original (including private metadata)
    /// at the head on failure, ahead of the unattempted tail and mailbox.
    pub(crate) fn spill_pending(
        &mut self,
        store: &DurableSessionStore,
        metrics: &BrokerMetrics,
    ) -> std::io::Result<()> {
        while let Some(item) = self
            .mqueue
            .pop_front()
            .or_else(|| self.rx.try_recv().ok().map(Into::into))
        {
            let d = &item.delivery;
            if d.qos == QoS::AtMostOnce && !self.mqueue_store_qos0 {
                metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
                metrics
                    .messages_mqueue_dropped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if let Err(err) = self
                .stream_receipts
                .spill_one(store, &self.client_id, &item)
            {
                self.mqueue.push_front(item);
                return Err(err);
            }
        }
        Ok(())
    }

    pub(crate) fn take_spill_batch(
        &mut self,
        metrics: &BrokerMetrics,
    ) -> VecDeque<SessionDelivery> {
        let mut batch = std::mem::take(&mut self.mqueue);
        // Bound the time under the shard guard even if publishers keep refilling rx.
        for _ in 0..self.rx.len() {
            let Ok(delivery) = self.rx.try_recv() else {
                break;
            };
            batch.push_back(delivery.into());
        }
        if !self.mqueue_store_qos0 {
            let before = batch.len();
            batch.retain(|item| item.delivery.qos != QoS::AtMostOnce);
            let dropped = (before - batch.len()) as u64;
            metrics
                .messages_dropped
                .fetch_add(dropped, Ordering::Relaxed);
            metrics
                .messages_mqueue_dropped
                .fetch_add(dropped, Ordering::Relaxed);
        }
        batch
    }

    pub(crate) fn restore_spill_batch(&mut self, mut batch: VecDeque<SessionDelivery>) {
        batch.append(&mut self.mqueue);
        self.mqueue = batch;
    }

    /// Drain pending deliveries into records for callers that own the resulting snapshot.
    pub fn drain_for_durable_spill(&mut self, metrics: &BrokerMetrics) -> Vec<SessionSpillMessage> {
        self.drain_offline_rx_to_mqueue(metrics);
        let now = now_epoch_ms();
        self.mqueue
            .drain(..)
            .map(|item| delivery_to_spill_msg(&item.delivery, now))
            .collect()
    }

    /// Convert mailbox deliveries into spill records.
    pub fn drain_rx_for_durable_spill(
        &mut self,
        metrics: &BrokerMetrics,
    ) -> Vec<SessionSpillMessage> {
        let mut records = Vec::new();
        let now = now_epoch_ms();
        while let Ok(d) = self.rx.try_recv() {
            if d.qos == QoS::AtMostOnce && !self.mqueue_store_qos0 {
                metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
                metrics
                    .messages_mqueue_dropped
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                records.push(delivery_to_spill_msg(&d, now));
            }
        }
        records
    }

    /// Prepend all disk records when exporting an entire session to a peer.
    pub fn import_spilled_messages(
        &mut self,
        messages: Vec<SessionSpillMessage>,
        metrics: &BrokerMetrics,
    ) {
        let now = now_epoch_ms();
        for msg in messages.into_iter().rev() {
            if msg.expiry_at_ms.is_some_and(|at| at <= now) {
                metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            self.mqueue.push_front(spill_delivery(msg).into());
        }
    }
}

impl StreamReceipts {
    pub(crate) fn spill_one(
        &self,
        store: &DurableSessionStore,
        cid: &str,
        item: &SessionDelivery,
    ) -> std::io::Result<()> {
        let seq = store.enqueue(cid, delivery_to_spill_msg(&item.delivery, now_epoch_ms()))?;
        if let (Some(token), Some(progress)) = (&item.replay, self.0.progress.get()) {
            progress.lock().spilled.insert(seq, token.clone());
        }
        Ok(())
    }
}

fn stored_properties(msg: &Message, now_ms: u64) -> (Option<StoredPublishProperties>, Option<u64>) {
    let Some(props) = msg.properties.as_deref() else {
        return (None, None);
    };
    let expiry = props.message_expiry_interval.map(|secs| {
        let elapsed = msg.created_at.elapsed().as_millis() as u64;
        now_ms.saturating_add((u64::from(secs) * 1000).saturating_sub(elapsed))
    });
    let stored = StoredPublishProperties {
        payload_format_indicator: props.payload_format_indicator,
        content_type: props.content_type.as_deref().map(str::to_owned),
        response_topic: props.response_topic.as_deref().map(str::to_owned),
        correlation_data: props.correlation_data.as_ref().map(|b| b.to_vec()),
        user_properties: props
            .user_properties
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.as_str().to_owned()))
            .collect(),
    };
    (Some(stored), expiry)
}

fn restored_properties(
    stored: Option<StoredPublishProperties>,
    expiry: Option<u64>,
) -> (Option<Box<PublishProperties>>, Instant) {
    let now = Instant::now();
    if stored.is_none() && expiry.is_none() {
        return (None, now);
    }
    let p = stored.unwrap_or_default();
    let remaining = expiry.map(|at| at.saturating_sub(now_epoch_ms()));
    // Backdate the rounded-up interval so repeated spills cannot extend its deadline.
    let age_ms = remaining.map_or(0, |ms| (1000 - ms % 1000) % 1000);
    let props = PublishProperties {
        message_expiry_interval: remaining
            .map(|ms| ms.div_ceil(1000).min(u64::from(u32::MAX)) as u32),
        payload_format_indicator: p.payload_format_indicator,
        content_type: p.content_type.map(MqttStr::from),
        response_topic: p.response_topic.map(MqttStr::from),
        correlation_data: p.correlation_data.map(Bytes::from),
        user_properties: p
            .user_properties
            .into_iter()
            .map(|(k, v)| (MqttStr::from(k), MqttStr::from(v)))
            .collect(),
        ..Default::default()
    };
    (
        Some(Box::new(props)),
        now - std::time::Duration::from_millis(age_ms),
    )
}

impl DeliverySubIds {
    fn stored_ids(&self) -> Vec<u32> {
        match self {
            Self::Many(ids) => ids.to_vec(),
            _ => Vec::new(),
        }
    }

    fn from_stored(single: Option<u32>, ids: Vec<u32>) -> Self {
        match ids.as_slice() {
            [] => Self::from_option(single),
            [id] => Self::One(*id),
            _ => Self::Many(ids.into_boxed_slice()),
        }
    }
}

pub(super) fn stored_packet(
    packet_id: u16,
    phase: InflightPhase,
    d: &Delivery,
    sent: Option<Instant>,
) -> StoredInflightPacket {
    let now = now_epoch_ms();
    let (properties, expiry_at_ms) = stored_properties(&d.msg, now);
    StoredInflightPacket {
        queue_lease: d.queue_lease.as_deref().cloned(),
        properties,
        expiry_at_ms,
        packet_id,
        phase,
        topic: d.msg.topic.as_str().to_owned(),
        payload: d.msg.payload.to_vec(),
        qos: d.qos.as_u8(),
        retain: d.retain,
        sub_id: d.sub_ids.first(),
        sub_ids: d.sub_ids.stored_ids(),
        sent_at_ms: now.saturating_sub(sent.map_or(0, |t| t.elapsed().as_millis() as u64)),
    }
}

pub(super) fn spill_delivery(msg: SessionSpillMessage) -> Delivery {
    let qos = QoS::from_u8(msg.qos).unwrap_or(QoS::AtMostOnce);
    let (properties, created_at) = restored_properties(msg.properties, msg.expiry_at_ms);
    Delivery {
        queue_lease: msg.queue_lease.map(Box::new),
        qos,
        retain: msg.retain,
        sub_ids: DeliverySubIds::from_stored(msg.sub_id, msg.sub_ids),
        msg: Arc::new(Message {
            topic: MqttStr::from(msg.topic),
            payload: Bytes::from(msg.payload),
            qos,
            retain: msg.retain,
            sender_session_id: 0,
            properties,
            created_at,
        }),
    }
}

fn delivery_opts(d: &Delivery) -> (Option<u32>, Option<u8>) {
    (
        d.sub_ids.first(),
        d.msg
            .properties
            .as_deref()
            .and_then(|p| p.payload_format_indicator),
    )
}

fn forwarded_delivery(
    fwd: relayx_cluster::ForwardedMessage,
    (sub_id, payload_format_indicator): (Option<u32>, Option<u8>),
    transit: u64,
) -> Delivery {
    let qos = QoS::from_u8(fwd.qos).unwrap_or(QoS::AtMostOnce);
    let properties = PublishProperties {
        payload_format_indicator,
        message_expiry_interval: fwd.message_expiry_interval,
        response_topic: fwd.response_topic.map(MqttStr::from),
        correlation_data: fwd.correlation_data.map(Bytes::from),
        content_type: fwd.content_type.map(MqttStr::from),
        user_properties: fwd
            .user_properties
            .into_iter()
            .map(|(k, v)| (MqttStr::from(k), MqttStr::from(v)))
            .collect(),
        ..Default::default()
    };
    let now = Instant::now();
    Delivery {
        queue_lease: None,
        qos,
        retain: fwd.retain,
        sub_ids: DeliverySubIds::from_option(sub_id),
        msg: Arc::new(Message {
            topic: MqttStr::from(fwd.topic),
            payload: Bytes::from(fwd.payload),
            qos,
            retain: fwd.retain,
            sender_session_id: 0,
            properties: (!properties.is_empty()).then(|| Box::new(properties)),
            created_at: now
                .checked_sub(std::time::Duration::from_millis(transit))
                .unwrap_or(now),
        }),
    }
}

fn stored_inflight_to_delivery(pkt: StoredInflightPacket, fallback_qos: QoS) -> Delivery {
    let (properties, created_at) = restored_properties(pkt.properties, pkt.expiry_at_ms);
    let qos = QoS::from_u8(pkt.qos).unwrap_or(fallback_qos);
    let msg = Arc::new(Message {
        topic: MqttStr::from(pkt.topic),
        payload: Bytes::from(pkt.payload),
        qos,
        retain: pkt.retain,
        sender_session_id: 0,
        properties,
        created_at,
    });
    Delivery {
        queue_lease: pkt.queue_lease.map(Box::new),
        qos,
        retain: pkt.retain,
        sub_ids: DeliverySubIds::from_stored(pkt.sub_id, pkt.sub_ids),
        msg,
    }
}

fn delivery_to_spill_msg(d: &Delivery, now_ms: u64) -> SessionSpillMessage {
    let (properties, expiry_at_ms) = stored_properties(&d.msg, now_ms);
    SessionSpillMessage {
        queue_lease: d.queue_lease.as_deref().cloned(),
        properties,
        seq: 0,
        topic: d.msg.topic.as_str().to_string(),
        payload: d.msg.payload.to_vec(),
        qos: d.qos.as_u8(),
        retain: d.retain,
        sub_id: d.sub_ids.first(),
        sub_ids: d.sub_ids.stored_ids(),
        enqueued_at_ms: now_ms,
        expiry_at_ms,
    }
}

fn delivery_to_forwarded(d: &Delivery, node_id: &str) -> relayx_cluster::ForwardedMessage {
    let props = d.msg.properties.as_deref();
    relayx_cluster::ForwardedMessage {
        topic: d.msg.topic.as_str().to_string(),
        payload: d.msg.payload.to_vec(),
        qos: d.qos.as_u8(),
        retain: d.retain,
        sender_node: node_id.to_string(),
        sender_client_id: None,
        message_expiry_interval: props
            .and_then(|p| p.message_expiry_interval)
            .map(|exp| exp.saturating_sub(d.msg.created_at.elapsed().as_secs() as u32)),
        content_type: props
            .and_then(|p| p.content_type.as_ref())
            .map(|s| s.as_str().to_string()),
        response_topic: props
            .and_then(|p| p.response_topic.as_ref())
            .map(|s| s.as_str().to_string()),
        correlation_data: props
            .and_then(|p| p.correlation_data.as_ref())
            .map(|b| b.to_vec()),
        user_properties: props
            .map(|p| {
                p.user_properties
                    .iter()
                    .map(|(k, v)| (k.as_str().to_string(), v.as_str().to_string()))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

/// Fast-path PUBLISH serializer for outbound `Delivery`, enforcing client `MaximumPacketSize`
/// and MQTT 5.0 `MessageExpiryInterval` / `SubscriptionIdentifier`.
#[inline]
pub(super) fn write_delivery_publish(
    delivery: &Delivery,
    dup: bool,
    packet_id: Option<u16>,
    version: ProtocolVersion,
    client_max_packet_size: usize,
    mountpoint: Option<&str>,
    dst: &mut BytesMut,
) -> bool {
    let msg = &delivery.msg;
    let elapsed = msg.created_at.elapsed().as_secs();
    let expiry = msg
        .properties
        .as_deref()
        .and_then(|p| p.message_expiry_interval);
    if expiry.is_some_and(|exp| elapsed >= u64::from(exp)) {
        return false;
    }
    let wire_topic = match mountpoint {
        Some(prefix) => relayx_security::MountpointEngine::unmount(prefix, msg.topic.as_str()),
        None => msg.topic.as_str(),
    };

    try_encode_publish_frame_with_overrides(
        PublishFrame {
            dup,
            qos: delivery.qos,
            retain: delivery.retain,
            topic: wire_topic,
            packet_id,
            payload: &msg.payload,
            properties: msg.properties.as_deref(),
        },
        PublishPropertyOverrides {
            topic_alias: None,
            message_expiry_interval: expiry.map(|exp| exp - elapsed as u32),
            subscription_identifiers: delivery.sub_ids.as_slice(),
        },
        version,
        client_max_packet_size,
        dst,
    )
    .is_ok()
}
