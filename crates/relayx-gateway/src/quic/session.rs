//! Authenticated MQTT-over-QUIC session packet dispatch and bidirectional stream loops.

use super::{QuicGatewayShared, QUIC_CLIENT_SEQ};
use crate::bridge::{now_epoch_ms, GatewayBridge, GatewayClientInfo, GatewayError, GatewayMessage};
use crate::manager::GatewayStats;
use bytes::BytesMut;
use dashmap::DashMap;
use parking_lot::Mutex;
use relayx_proto::{
    decode_packet, encode_packet, is_valid_topic_filter, is_valid_topic_name, ConnAckPacket,
    DecodeOptions, MqttStr, Packet, ProtocolVersion, PubAckPacket, PubCompPacket, PubRecPacket,
    PubRelPacket, PublishPacket, QoS, ReasonCode, SubAckPacket, SubscribePacket, UnsubAckPacket,
    UnsubscribePacket,
};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

enum OutboundQos2Phase {
    AwaitingPubRec,
    AwaitingPubComp,
}

#[derive(Default)]
pub(super) struct Qos2State {
    inbound_qos2: HashSet<u16>,
    outbound_qos2: HashMap<u16, OutboundQos2Phase>,
    last_id: u16,
}

impl Qos2State {
    fn allocate_id(&mut self, qos: QoS) -> Option<u16> {
        for _ in 0..u16::MAX {
            self.last_id = self.last_id.wrapping_add(1).max(1);
            if !self.outbound_qos2.contains_key(&self.last_id) {
                if qos == QoS::ExactlyOnce {
                    self.outbound_qos2
                        .insert(self.last_id, OutboundQos2Phase::AwaitingPubRec);
                }
                return Some(self.last_id);
            }
        }
        None
    }

    fn release(&mut self, rec: PubRecPacket) -> Option<Packet> {
        if rec.reason_code.as_u8() >= 0x80 {
            self.outbound_qos2.remove(&rec.packet_id);
            return None;
        }
        let phase = self.outbound_qos2.get_mut(&rec.packet_id)?;
        *phase = OutboundQos2Phase::AwaitingPubComp;
        Some(Packet::PubRel(PubRelPacket {
            packet_id: rec.packet_id,
            reason_code: ReasonCode::Success,
            properties: None,
        }))
    }
}

#[derive(Clone)]
pub(super) struct QuicMqttSession {
    pub(super) qos2: Arc<Mutex<Qos2State>>,
    pub(super) proto_ver: ProtocolVersion,
    pub(super) client_id: String,
    pub(super) bridge: Arc<dyn GatewayBridge>,
    pub(super) tx: mpsc::Sender<GatewayMessage>,
    pub(super) stats: Arc<GatewayStats>,
    pub(super) handshake_confirmed: Arc<AtomicBool>,
    pub(super) zero_rtt_qos0_only: bool,
}

pub(super) struct AcceptedControlSession {
    pub(super) client_id: String,
    pub(super) proto_ver: ProtocolVersion,
    pub(super) decode_opts: DecodeOptions,
    pub(super) read_buf: BytesMut,
}

pub(super) async fn accept_control_connect(
    ctrl_send: &mut quinn::SendStream,
    ctrl_recv: &mut quinn::RecvStream,
    peer: SocketAddr,
    shared: &QuicGatewayShared,
    br: &Arc<dyn GatewayBridge>,
) -> Option<AcceptedControlSession> {
    let mut read_buf = BytesMut::with_capacity(4096);
    let mut decode_opts = DecodeOptions {
        protocol_version: ProtocolVersion::V311,
        max_packet_size: shared.config.max_packet_size,
    };

    let Packet::Connect(connect_pkt) =
        read_next_mqtt_packet(ctrl_recv, &mut read_buf, decode_opts, &shared.stats)
            .await
            .ok()??
    else {
        return None;
    };

    let proto_ver = connect_pkt.protocol_version;
    decode_opts.protocol_version = proto_ver;

    let client_id = if connect_pkt.client_id.is_empty() {
        format!("quic_{}", QUIC_CLIENT_SEQ.fetch_add(1, Ordering::Relaxed))
    } else {
        connect_pkt.client_id.as_str().to_string()
    };
    let username = connect_pkt
        .username
        .as_ref()
        .map(|u| u.as_str().to_string());
    let password = connect_pkt.password.as_ref().map(|p| p.as_ref());

    if !br.authenticate(&client_id, username.as_deref(), password, peer) {
        let connack = Packet::ConnAck(ConnAckPacket {
            session_present: false,
            reason_code: ReasonCode::NotAuthorized,
            properties: None,
        });
        let _ = write_mqtt_packet(ctrl_send, &connack, proto_ver, &shared.stats).await;
        let _ = ctrl_send.finish();
        return None;
    }

    let info = GatewayClientInfo {
        client_id: client_id.clone(),
        protocol: "quic".to_string(),
        peer_addr: peer,
        username,
        keepalive: connect_pkt.keep_alive,
        connected_at_ms: now_epoch_ms(),
    };
    if br.register_client(info.clone()).is_err() {
        return None;
    }
    shared.clients_registry.insert(client_id.clone(), info);
    shared.stats.on_connect();

    let connack = Packet::ConnAck(ConnAckPacket {
        session_present: false,
        reason_code: ReasonCode::Success,
        properties: None,
    });
    if write_mqtt_packet(ctrl_send, &connack, proto_ver, &shared.stats)
        .await
        .is_err()
    {
        cleanup_quic(&client_id, &shared.clients_registry, br, &shared.stats);
        return None;
    }

    Some(AcceptedControlSession {
        client_id,
        proto_ver,
        decode_opts,
        read_buf,
    })
}

pub(super) fn spawn_extra_streams_task(
    conn: quinn::Connection,
    session: QuicMqttSession,
    decode_opts: DecodeOptions,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok((mut s_send, mut s_recv)) = conn.accept_bi().await {
            let sess_s = session.clone();
            tokio::spawn(async move {
                let mut buf = BytesMut::with_capacity(2048);
                while let Ok(Some(pkt)) =
                    read_next_mqtt_packet(&mut s_recv, &mut buf, decode_opts, &sess_s.stats).await
                {
                    if !sess_s.handle_packet(pkt, &mut s_send).await {
                        break;
                    }
                }
                let _ = s_send.finish();
            });
        }
    })
}

pub(super) async fn run_control_stream_loop(
    session: &QuicMqttSession,
    ctrl_send: &mut quinn::SendStream,
    ctrl_recv: &mut quinn::RecvStream,
    mut read_buf: BytesMut,
    decode_opts: DecodeOptions,
    mut rx: mpsc::Receiver<GatewayMessage>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut chunk = vec![0u8; 8192];

    'ctrl: loop {
        loop {
            match decode_packet(&mut read_buf, decode_opts) {
                Ok(Some(pkt)) => {
                    if !session.handle_packet(pkt, ctrl_send).await {
                        break 'ctrl;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    session.stats.errors.fetch_add(1, Ordering::Relaxed);
                    break 'ctrl;
                }
            }
        }

        tokio::select! {
            res = ctrl_recv.read(&mut chunk) => {
                match res {
                    Ok(Some(n)) => {
                        session.stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                        read_buf.extend_from_slice(&chunk[..n]);
                    }
                    Ok(None) | Err(_) => break 'ctrl,
                }
            }
            Some(msg) = rx.recv() => {
                let packet_id = if msg.qos == QoS::AtMostOnce {
                    None
                } else {
                    let Some(id) = session.qos2.lock().allocate_id(msg.qos) else {
                        session.stats.errors.fetch_add(1, Ordering::Relaxed);
                        break 'ctrl;
                    };
                    Some(id)
                };
                let pub_pkt = Packet::Publish(PublishPacket {
                    dup: false,
                    qos: msg.qos,
                    retain: msg.retain,
                    topic: MqttStr::from(msg.topic),
                    packet_id,
                    payload: msg.payload,
                    properties: None,
                });
                if !session.write_packet(ctrl_send, &pub_pkt).await {
                    break 'ctrl;
                }
                session.stats.messages_out.fetch_add(1, Ordering::Relaxed);
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break 'ctrl;
                }
            }
        }
    }
}

impl QuicMqttSession {
    #[inline]
    fn is_0rtt_restricted(&self) -> bool {
        self.zero_rtt_qos0_only && !self.handshake_confirmed.load(Ordering::Acquire)
    }

    async fn write_packet(&self, send: &mut quinn::SendStream, pkt: &Packet) -> bool {
        write_mqtt_packet(send, pkt, self.proto_ver, &self.stats)
            .await
            .is_ok()
    }

    pub(super) async fn handle_packet(&self, pkt: Packet, send: &mut quinn::SendStream) -> bool {
        match pkt {
            Packet::Publish(p) => self.handle_publish(p, send).await,
            Packet::PubRel(pr) => {
                let rc = if self.is_0rtt_restricted() {
                    self.stats.errors.fetch_add(1, Ordering::Relaxed);
                    ReasonCode::NotAuthorized
                } else {
                    self.qos2.lock().inbound_qos2.remove(&pr.packet_id);
                    ReasonCode::Success
                };
                let comp = Packet::PubComp(PubCompPacket {
                    packet_id: pr.packet_id,
                    reason_code: rc,
                    properties: None,
                });
                self.write_packet(send, &comp).await
            }
            Packet::PubRec(rec) => {
                let release = self.qos2.lock().release(rec);
                if let Some(packet) = release {
                    return self.write_packet(send, &packet).await;
                }
                true
            }
            Packet::PubComp(comp) => {
                self.qos2.lock().outbound_qos2.remove(&comp.packet_id);
                true
            }
            Packet::Subscribe(sub) => self.handle_subscribe(sub, send).await,
            Packet::Unsubscribe(unsub) => self.handle_unsubscribe(unsub, send).await,
            Packet::PingReq => self.write_packet(send, &Packet::PingResp).await,
            Packet::Connect(_) | Packet::Disconnect(_) => false,
            _ => true,
        }
    }

    async fn handle_publish(&self, p: PublishPacket, send: &mut quinn::SendStream) -> bool {
        if !is_valid_topic_name(p.topic.as_str()) {
            return false;
        }
        if self.is_0rtt_restricted() && (p.qos != QoS::AtMostOnce || p.retain) {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            return self
                .send_publish_ack(send, p.qos, p.packet_id, ReasonCode::NotAuthorized)
                .await;
        }

        let (qos, packet_id) = (p.qos, p.packet_id);
        let rc = self.publish_once(p);
        self.send_publish_ack(send, qos, packet_id, rc).await
    }

    fn publish_once(&self, p: PublishPacket) -> ReasonCode {
        // Serialize the check, synchronous bridge call and insertion across streams.
        // No session lock is held during QUIC I/O.
        let mut pending = if p.qos == QoS::ExactlyOnce {
            let Some(pid) = p.packet_id.filter(|id| *id != 0) else {
                return ReasonCode::ImplementationSpecificError;
            };
            let state = self.qos2.lock();
            if state.inbound_qos2.contains(&pid) {
                return ReasonCode::Success;
            }
            Some((state, pid))
        } else {
            None
        };
        if self
            .bridge
            .publish(
                p.topic.as_str(),
                p.payload,
                p.qos,
                p.retain,
                &self.client_id,
            )
            .is_err()
        {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            return ReasonCode::ImplementationSpecificError;
        }
        if let Some((state, pid)) = &mut pending {
            state.inbound_qos2.insert(*pid);
        }
        self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
        ReasonCode::Success
    }

    async fn send_publish_ack(
        &self,
        send: &mut quinn::SendStream,
        qos: QoS,
        packet_id: Option<u16>,
        reason_code: ReasonCode,
    ) -> bool {
        // MQTT 3.1.1 cannot encode a negative publish acknowledgement.
        if reason_code.as_u8() >= 0x80 && self.proto_ver != ProtocolVersion::V5 {
            return false;
        }
        match (qos, packet_id) {
            (QoS::AtLeastOnce, Some(pid)) => {
                let ack = Packet::PubAck(PubAckPacket {
                    packet_id: pid,
                    reason_code,
                    properties: None,
                });
                self.write_packet(send, &ack).await
            }
            (QoS::ExactlyOnce, Some(pid)) => {
                let rec = Packet::PubRec(PubRecPacket {
                    packet_id: pid,
                    reason_code,
                    properties: None,
                });
                self.write_packet(send, &rec).await
            }
            _ => true,
        }
    }

    async fn handle_subscribe(&self, sub: SubscribePacket, send: &mut quinn::SendStream) -> bool {
        if self.is_0rtt_restricted() {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            let suback = Packet::SubAck(SubAckPacket {
                packet_id: sub.packet_id,
                return_codes: vec![ReasonCode::NotAuthorized; sub.filters.len()],
                properties: None,
            });
            return self.write_packet(send, &suback).await;
        }
        let mut codes = Vec::with_capacity(sub.filters.len());
        for (filter, opts) in &sub.filters {
            if !is_valid_topic_filter(filter.as_str()) {
                codes.push(ReasonCode::TopicFilterInvalid);
                continue;
            }
            match self
                .bridge
                .subscribe(filter.as_str(), opts.qos, &self.client_id, self.tx.clone())
            {
                Ok(()) => {
                    codes.push(ReasonCode::from_qos(opts.qos));
                    for ret in self.bridge.match_retained(filter.as_str()) {
                        let _ = self.tx.try_send(ret);
                    }
                }
                Err(_) => codes.push(ReasonCode::UnspecifiedError),
            }
        }
        let suback = Packet::SubAck(SubAckPacket {
            packet_id: sub.packet_id,
            return_codes: codes,
            properties: None,
        });
        self.write_packet(send, &suback).await
    }

    async fn handle_unsubscribe(
        &self,
        unsub: UnsubscribePacket,
        send: &mut quinn::SendStream,
    ) -> bool {
        if self.is_0rtt_restricted() {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            let unsuback = Packet::UnsubAck(UnsubAckPacket {
                packet_id: unsub.packet_id,
                reason_codes: vec![ReasonCode::NotAuthorized; unsub.filters.len()],
                properties: None,
            });
            return self.write_packet(send, &unsuback).await;
        }
        let mut codes = Vec::with_capacity(unsub.filters.len());
        for filter in &unsub.filters {
            match self.bridge.unsubscribe(filter.as_str(), &self.client_id) {
                Ok(()) => codes.push(ReasonCode::Success),
                Err(_) => codes.push(ReasonCode::NoSubscriptionExisted),
            }
        }
        let unsuback = Packet::UnsubAck(UnsubAckPacket {
            packet_id: unsub.packet_id,
            reason_codes: codes,
            properties: None,
        });
        self.write_packet(send, &unsuback).await
    }
}

pub(super) fn cleanup_quic(
    client_id: &str,
    clients_registry: &DashMap<String, GatewayClientInfo>,
    br: &Arc<dyn GatewayBridge>,
    stats: &GatewayStats,
) {
    clients_registry.remove(client_id);
    br.unregister_client(client_id);
    stats.on_disconnect();
}

async fn read_next_mqtt_packet(
    recv: &mut quinn::RecvStream,
    buf: &mut BytesMut,
    opts: DecodeOptions,
    stats: &GatewayStats,
) -> Result<Option<Packet>, GatewayError> {
    let mut chunk = [0u8; 4096];
    loop {
        match decode_packet(buf, opts) {
            Ok(Some(pkt)) => return Ok(Some(pkt)),
            Ok(None) => match recv.read(&mut chunk).await {
                Ok(Some(n)) => {
                    stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                    buf.extend_from_slice(&chunk[..n]);
                }
                Ok(None) => return Ok(None),
                Err(e) => return Err(GatewayError::Protocol(format!("QUIC stream read: {}", e))),
            },
            Err(e) => {
                stats.errors.fetch_add(1, Ordering::Relaxed);
                return Err(GatewayError::Protocol(format!("MQTT decode: {}", e)));
            }
        }
    }
}

async fn write_mqtt_packet(
    send: &mut quinn::SendStream,
    pkt: &Packet,
    ver: ProtocolVersion,
    stats: &GatewayStats,
) -> Result<(), GatewayError> {
    let mut out = BytesMut::new();
    encode_packet(pkt, ver, &mut out);
    send.write_all(&out)
        .await
        .map_err(|e| GatewayError::Protocol(format!("QUIC stream write: {}", e)))?;
    stats
        .bytes_out
        .fetch_add(out.len() as u64, Ordering::Relaxed);
    Ok(())
}
