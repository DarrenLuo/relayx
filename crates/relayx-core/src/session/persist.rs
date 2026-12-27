//! Session wire encoding, cross-node takeover transfer, and WAL crash-safe persistence helpers.

use super::{InflightEntry, InflightPhase, Session};
use crate::metrics::BrokerMetrics;
use crate::router::{Delivery, Message};
use bytes::{Bytes, BytesMut};
use relayx_proto::{encode_publish_frame, MqttStr, ProtocolVersion, PublishFrame, QoS, SubOptions};
use relayx_storage::{SessionSpillMessage, StoredInflightPacket, StoredInflightPhase, StoredSub};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

impl Session {
    /// Export subscriptions + pending outbound messages for cross-node Session Takeover.
    pub fn export_transfer(&mut self, node_id: &str) -> relayx_cluster::SessionTransfer {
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

        let mut queued_messages = Vec::new();
        while let Some(d) = self.mqueue.pop_front() {
            if d.qos == QoS::AtMostOnce && !self.mqueue_store_qos0 {
                continue;
            }
            queued_messages.push(delivery_to_forwarded(&d, node_id));
        }
        while let Ok(d) = self.rx.try_recv() {
            if d.qos == QoS::AtMostOnce && !self.mqueue_store_qos0 {
                continue;
            }
            if self.max_mqueue_len > 0 && queued_messages.len() >= self.max_mqueue_len {
                queued_messages.remove(0);
            }
            if self.max_mqueue_len > 0 {
                queued_messages.push(delivery_to_forwarded(&d, node_id));
            }
        }

        relayx_cluster::SessionTransfer {
            client_id: self.client_id.as_str().to_string(),
            subscriptions,
            queued_messages,
        }
    }

    /// Import transferred subscriptions & queued messages from a remote node during Session Takeover.
    pub fn import_transfer(&mut self, transfer: relayx_cluster::SessionTransfer) {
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
        for fwd in transfer.queued_messages {
            let msg = Arc::new(Message {
                topic: MqttStr::from(fwd.topic),
                payload: Bytes::from(fwd.payload),
                qos: QoS::from_u8(fwd.qos).unwrap_or(QoS::AtMostOnce),
                retain: fwd.retain,
                sender_session_id: 0,
                properties: None,
                created_at: Instant::now(),
            });
            self.mqueue.push_back(Delivery {
                qos: msg.qos,
                retain: msg.retain,
                sub_id: None,
                msg,
            });
        }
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
            self.mqueue.push_back(d);
        }
        let mut queued_messages = Vec::with_capacity(self.mqueue.len());
        for d in &self.mqueue {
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
            client_id: self.client_id.as_str().to_string(),
            subscriptions,
            queued_messages,
            expiry_interval: self.session_expiry_interval,
            saved_at_ms: relayx_common::time::now_epoch_ms(),
        }
    }

    /// Restore a persisted session from WAL storage on reconnect.
    pub fn import_stored(&mut self, stored: relayx_storage::StoredSession) {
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
            self.mqueue.push_back(Delivery {
                qos: msg.qos,
                retain: msg.retain,
                sub_id: None,
                msg,
            });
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
        let now_ms = relayx_common::time::now_epoch_ms();
        let mut out = Vec::with_capacity(self.inflight.len());
        for &pkt_id in &self.inflight_order {
            let Some(entry) = self.inflight.get(&pkt_id) else {
                continue;
            };
            let elapsed_ms = entry.sent_at.elapsed().as_millis() as u64;
            let sent_at_ms = now_ms.saturating_sub(elapsed_ms);
            match &entry.phase {
                InflightPhase::Ack(d) => out.push(StoredInflightPacket {
                    packet_id: pkt_id,
                    phase: StoredInflightPhase::PubAck,
                    topic: d.msg.topic.as_str().to_string(),
                    payload: d.msg.payload.to_vec(),
                    qos: d.qos.as_u8(),
                    retain: d.retain,
                    sub_id: d.sub_id,
                    sent_at_ms,
                }),
                InflightPhase::Rec(d) => out.push(StoredInflightPacket {
                    packet_id: pkt_id,
                    phase: StoredInflightPhase::PubRec,
                    topic: d.msg.topic.as_str().to_string(),
                    payload: d.msg.payload.to_vec(),
                    qos: d.qos.as_u8(),
                    retain: d.retain,
                    sub_id: d.sub_id,
                    sent_at_ms,
                }),
                InflightPhase::Comp => out.push(StoredInflightPacket {
                    packet_id: pkt_id,
                    phase: StoredInflightPhase::PubComp,
                    topic: String::new(),
                    payload: Vec::new(),
                    qos: QoS::ExactlyOnce.as_u8(),
                    retain: false,
                    sub_id: None,
                    sent_at_ms,
                }),
            }
        }
        out
    }

    /// Restore persisted QoS 1/2 inflight packets on broker restart recovery.
    pub fn import_inflight_packets(&mut self, packets: Vec<StoredInflightPacket>) {
        for pkt in packets {
            if self.inflight.contains_key(&pkt.packet_id) {
                continue;
            }
            let phase = match pkt.phase {
                StoredInflightPhase::PubAck => {
                    InflightPhase::Ack(stored_inflight_to_delivery(&pkt, QoS::AtLeastOnce))
                }
                StoredInflightPhase::PubRec => {
                    InflightPhase::Rec(stored_inflight_to_delivery(&pkt, QoS::ExactlyOnce))
                }
                StoredInflightPhase::PubComp => InflightPhase::Comp,
            };
            self.inflight.insert(
                pkt.packet_id,
                InflightEntry {
                    phase,
                    sent_at: Instant::now(),
                },
            );
            self.inflight_order.push_back(pkt.packet_id);
            if pkt.packet_id >= self.next_packet_id {
                self.next_packet_id = if pkt.packet_id == u16::MAX {
                    1
                } else {
                    pkt.packet_id + 1
                };
            }
        }
    }

    /// Drain pending `mqueue` and `rx` deliveries into [`SessionSpillMessage`] records for disk spill.
    pub fn drain_for_durable_spill(&mut self, metrics: &BrokerMetrics) -> Vec<SessionSpillMessage> {
        self.drain_offline_rx_to_mqueue(metrics);
        let now_ms = relayx_common::time::now_epoch_ms();
        let mut spilled = Vec::with_capacity(self.mqueue.len());
        while let Some(d) = self.mqueue.pop_front() {
            if d.qos == QoS::AtMostOnce && !self.mqueue_store_qos0 {
                metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
                metrics
                    .messages_mqueue_dropped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            spilled.push(delivery_to_spill_msg(&d, now_ms));
        }
        spilled
    }

    /// Drain newly arrived offline `rx` deliveries into [`SessionSpillMessage`] records.
    pub fn drain_rx_for_durable_spill(
        &mut self,
        metrics: &BrokerMetrics,
    ) -> Vec<SessionSpillMessage> {
        let now_ms = relayx_common::time::now_epoch_ms();
        let mut spilled = Vec::new();
        while let Ok(d) = self.rx.try_recv() {
            if (d.qos == QoS::AtMostOnce && !self.mqueue_store_qos0) || self.max_mqueue_len == 0 {
                metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
                metrics
                    .messages_mqueue_dropped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            spilled.push(delivery_to_spill_msg(&d, now_ms));
        }
        spilled
    }

    /// Prepend/append recovered disk-spilled messages into `self.mqueue` in FIFO order on resume.
    pub fn import_spilled_messages(
        &mut self,
        messages: Vec<SessionSpillMessage>,
        metrics: &BrokerMetrics,
    ) {
        let now_ms = relayx_common::time::now_epoch_ms();
        for m in messages {
            if let Some(exp_ms) = m.expiry_at_ms {
                if now_ms >= exp_ms {
                    metrics.messages_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
            let qos = QoS::from_u8(m.qos).unwrap_or(QoS::AtMostOnce);
            let msg = Arc::new(Message {
                topic: MqttStr::from(m.topic),
                payload: Bytes::from(m.payload),
                qos,
                retain: m.retain,
                sender_session_id: 0,
                properties: None,
                created_at: Instant::now(),
            });
            self.enqueue_mqueue(
                Delivery {
                    qos,
                    retain: m.retain,
                    sub_id: m.sub_id,
                    msg,
                },
                metrics,
            );
        }
    }
}

fn stored_inflight_to_delivery(pkt: &StoredInflightPacket, fallback_qos: QoS) -> Delivery {
    let qos = QoS::from_u8(pkt.qos).unwrap_or(fallback_qos);
    let msg = Arc::new(Message {
        topic: MqttStr::from(pkt.topic.clone()),
        payload: Bytes::from(pkt.payload.clone()),
        qos,
        retain: pkt.retain,
        sender_session_id: 0,
        properties: None,
        created_at: Instant::now(),
    });
    Delivery {
        qos,
        retain: pkt.retain,
        sub_id: pkt.sub_id,
        msg,
    }
}

fn delivery_to_spill_msg(d: &Delivery, now_ms: u64) -> SessionSpillMessage {
    let expiry_at_ms = d
        .msg
        .properties
        .as_deref()
        .and_then(|p| p.message_expiry_interval)
        .map(|exp_secs| {
            let elapsed = d.msg.created_at.elapsed().as_secs();
            let rem_secs = (exp_secs as u64).saturating_sub(elapsed);
            now_ms.saturating_add(rem_secs.saturating_mul(1000))
        });
    SessionSpillMessage {
        seq: 0,
        topic: d.msg.topic.as_str().to_string(),
        payload: d.msg.payload.to_vec(),
        qos: d.qos.as_u8(),
        retain: d.retain,
        sub_id: d.sub_id,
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
        message_expiry_interval: props.and_then(|p| p.message_expiry_interval),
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
    let start_len = dst.len();
    let is_v5 = version.is_v5();
    let msg = &delivery.msg;
    let wire_topic = match mountpoint {
        Some(prefix) => relayx_security::MountpointEngine::unmount(prefix, msg.topic.as_str()),
        None => msg.topic.as_str(),
    };

    if !is_v5 || (msg.properties.is_none() && delivery.sub_id.is_none()) {
        encode_publish_frame(
            PublishFrame {
                dup,
                qos: delivery.qos,
                retain: delivery.retain,
                topic: wire_topic,
                packet_id,
                payload: &msg.payload,
                properties: None,
            },
            version,
            dst,
        );
    } else {
        let mut props = msg.properties.as_deref().cloned().unwrap_or_default();
        props.topic_alias = None;
        if let Some(exp) = props.message_expiry_interval {
            let elapsed = msg.created_at.elapsed().as_secs();
            if elapsed >= exp as u64 {
                return false;
            }
            props.message_expiry_interval = Some(exp - elapsed as u32);
        }
        props.subscription_identifiers.clear();
        if let Some(sid) = delivery.sub_id {
            props.subscription_identifiers.push(sid);
        }
        encode_publish_frame(
            PublishFrame {
                dup,
                qos: delivery.qos,
                retain: delivery.retain,
                topic: wire_topic,
                packet_id,
                payload: &msg.payload,
                properties: Some(&props),
            },
            ProtocolVersion::V5,
            dst,
        );
    }

    if dst.len() - start_len > client_max_packet_size {
        dst.truncate(start_len);
        return false;
    }
    true
}
