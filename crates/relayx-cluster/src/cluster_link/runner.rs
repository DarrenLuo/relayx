//! Asynchronous MQTT 5.0 TCP/TLS transport runner for a single Multi-Cluster Link.
//!
//! Manages the connection lifecycle to one remote cluster:
//! - Connects over TCP or optional `tokio-rustls` TLS/mTLS ([`ClusterTlsContext`])
//! - Performs MQTT 5.0 `CONNECT`/`CONNACK` (honoring `clean_start` and `session_expiry_interval`)
//!   and `SUBSCRIBE` (`no_local = true`)
//! - Drains buffered and live outbound messages in strict FIFO order from [`LinkSpillBuffer`]
//!   with a bounded acknowledgment window and ordered spill commits
//! - Enforces inbound loop prevention before delivering remote messages to local callbacks
//! - Enforces WAN write and keepalive liveness timeouts with capped exponential backoff reconnect.

use super::buffer::LinkSpillBuffer;
use super::config::{
    next_backoff_ms, stamp_cluster_hop, ClusterLinkConfig, ClusterLinkMetrics, CLUSTER_HOPS_PROP,
    CLUSTER_HOP_COUNT_PROP, DEFAULT_MAX_CLUSTER_HOPS, ORIGIN_CLUSTER_PROP,
};
use super::ClusterLinkCallback;
use crate::protocol::ForwardedMessage;
use crate::tls::{ClusterStream, ClusterTlsContext};
use bytes::{Bytes, BytesMut};
use relayx_proto::{
    decode_packet, encode_packet, ConnAckPacket, ConnectPacket, ConnectProperties, DecodeOptions,
    DisconnectPacket, MqttStr, Packet, ProtocolVersion, PubAckPacket, PubCompPacket, PubRecPacket,
    PubRelPacket, PublishPacket, PublishProperties, QoS, ReasonCode, SubOptions, SubscribePacket,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

const LINK_KEEP_ALIVE_SECS: u16 = 30;
const LINK_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const LINK_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const LINK_LIVENESS_TIMEOUT: Duration = Duration::from_secs((LINK_KEEP_ALIVE_SECS as u64) * 2);
const LINK_MAX_PACKET_SIZE: usize = 4 * 1024 * 1024;
const MAX_INFLIGHT: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    Ack,
    Receipt,
    Completion,
}

struct InFlight {
    sequence: u64,
    awaiting: Awaiting,
    sent: bool,
}

// Retain this state across socket replacements. Each slot indexes the same
// message in the spill FIFO. None means settled behind an earlier pending ACK.
#[derive(Default)]
struct DeliveryState {
    inflight: HashMap<u16, InFlight>,
    slots: VecDeque<Option<u16>>,
    first_sequence: u64,
    inbound_qos2: HashSet<u16>,
    last_pid: u16,
    window: usize,
}

impl DeliveryState {
    fn next_pid(&mut self) -> u16 {
        loop {
            self.last_pid = self.last_pid.wrapping_add(1).max(1);
            if !self.inflight.contains_key(&self.last_pid) {
                return self.last_pid;
            }
        }
    }

    fn resume(&mut self, ack: &ConnAckPacket) {
        let receive_max = ack
            .properties
            .as_ref()
            .and_then(|p| p.receive_maximum)
            .unwrap_or(u16::MAX);
        self.window = usize::from(receive_max).clamp(1, MAX_INFLIGHT);
        if !ack.session_present {
            self.inbound_qos2.clear();
        }
        for entry in self.inflight.values_mut() {
            entry.sent = false;
            if !ack.session_present && entry.awaiting == Awaiting::Completion {
                entry.awaiting = Awaiting::Receipt;
            }
        }
    }

    fn next_offset(&self) -> Option<usize> {
        if self.inflight.values().filter(|e| e.sent).count() >= self.window {
            return None;
        }
        self.slots
            .iter()
            .position(|slot| slot.is_some_and(|pid| !self.inflight[&pid].sent))
            .or_else(|| (self.slots.len() < MAX_INFLIGHT).then_some(self.slots.len()))
    }

    fn track(&mut self, qos: u8) -> u16 {
        let pid = self.next_pid();
        self.inflight.insert(
            pid,
            InFlight {
                sequence: self.first_sequence + self.slots.len() as u64,
                awaiting: if qos == 2 {
                    Awaiting::Receipt
                } else {
                    Awaiting::Ack
                },
                sent: true,
            },
        );
        self.slots.push_back(Some(pid));
        pid
    }

    fn commit_prefix(&mut self, buffer: &LinkSpillBuffer) -> io::Result<()> {
        while self.slots.front() == Some(&None) {
            if !buffer.pop_committed() {
                return Err(io::Error::other("could not persist Cluster Link commit"));
            }
            self.slots.pop_front();
            self.first_sequence += 1;
        }
        Ok(())
    }

    fn settle(
        &mut self,
        ctx: &RunnerContext,
        pid: u16,
        phase: Awaiting,
        code: ReasonCode,
    ) -> io::Result<()> {
        if self.inflight.get(&pid).is_none_or(|e| e.awaiting != phase) {
            return Ok(());
        }
        let entry = self.inflight.remove(&pid).expect("checked inflight entry");
        self.slots[(entry.sequence - self.first_sequence) as usize] = None;
        if code.as_u8() >= 0x80 {
            tracing::warn!(link = %ctx.config.name, pid, ?code, "Remote rejected Cluster Link publish");
            ctx.metrics.dropped.fetch_add(1, Ordering::Relaxed);
        } else {
            ctx.metrics.sent.fetch_add(1, Ordering::Relaxed);
        }
        self.commit_prefix(&ctx.buffer)
    }
}

/// Control-flow directive returned after processing inbound MQTT packets.
enum InboundAction {
    Continue,
    Disconnect,
}

/// Shared immutable context passed into a spawned Cluster Link runner task.
pub(super) struct RunnerContext {
    pub local_cluster: String,
    pub config: ClusterLinkConfig,
    pub tls: Option<Arc<ClusterTlsContext>>,
    pub metrics: Arc<ClusterLinkMetrics>,
    pub buffer: Arc<LinkSpillBuffer>,
    pub callback_slot: Arc<parking_lot::RwLock<Option<Arc<dyn ClusterLinkCallback>>>>,
}

/// Run the reconnect loop for a single Cluster Link until `shutdown_rx` signals `true`.
pub(super) async fn run_link_loop(ctx: Arc<RunnerContext>, mut shutdown_rx: watch::Receiver<bool>) {
    let base_backoff = ctx.config.reconnect_ms.max(50);
    let mut backoff_ms = base_backoff;
    let mut state = DeliveryState::default();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let mut session_shutdown = shutdown_rx.clone();
        let session = tokio::select! {
            biased;
            result = run_single_session(&ctx, &mut state, &mut session_shutdown) => result,
            _ = shutdown_rx.changed() => break,
        };
        match session {
            Ok(SessionExit::Shutdown) => break,
            Ok(SessionExit::Disconnected) => {
                ctx.metrics.connected.store(false, Ordering::Release);
                backoff_ms = base_backoff;
            }
            Err(err) => {
                ctx.metrics.connected.store(false, Ordering::Release);
                tracing::debug!(
                    link = %ctx.config.name,
                    remote = %ctx.config.remote_addr,
                    backoff_ms,
                    "Cluster Link session error: {}",
                    err
                );
            }
        }

        if wait_backoff_or_shutdown(backoff_ms, &mut shutdown_rx).await {
            break;
        }
        backoff_ms = next_backoff_ms(backoff_ms, base_backoff);
    }
    ctx.metrics.connected.store(false, Ordering::Release);
}

enum SessionExit {
    Shutdown,
    Disconnected,
}

async fn wait_backoff_or_shutdown(
    backoff_ms: u64,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => *shutdown_rx.borrow(),
        res = shutdown_rx.changed() => res.is_err() || *shutdown_rx.borrow(),
    }
}

async fn run_single_session(
    ctx: &RunnerContext,
    state: &mut DeliveryState,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> io::Result<SessionExit> {
    let mut stream = connect_stream(&ctx.config.remote_addr, ctx.tls.as_deref()).await?;
    let mut read_buf = BytesMut::with_capacity(8192);
    let mut write_buf = BytesMut::with_capacity(4096);

    state.commit_prefix(&ctx.buffer)?;
    perform_mqtt_handshake(ctx, state, &mut stream, &mut read_buf, &mut write_buf).await?;
    // A read completing the handshake may already contain subsequent packets.
    if matches!(
        handle_inbound_buffer(ctx, state, &mut stream, &mut read_buf, &mut write_buf).await?,
        InboundAction::Disconnect
    ) {
        return Ok(SessionExit::Disconnected);
    }
    ctx.metrics.connected.store(true, Ordering::Release);

    let mut last_inbound_at = tokio::time::Instant::now();
    let mut ping_interval = tokio::time::interval(Duration::from_secs(
        u64::from(LINK_KEEP_ALIVE_SECS / 2).max(5),
    ));
    ping_interval.tick().await;

    let mut tmp = [0u8; 8192];
    loop {
        let offset = state.next_offset();
        tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    send_disconnect_best_effort(&mut stream, &mut write_buf).await;
                    return Ok(SessionExit::Shutdown);
                }
            }
            read_res = stream.read(&mut tmp) => {
                let n = read_res?;
                if n == 0 {
                    return Ok(SessionExit::Disconnected);
                }
                last_inbound_at = tokio::time::Instant::now();
                read_buf.extend_from_slice(&tmp[..n]);
                if matches!(
                    handle_inbound_buffer(ctx, state, &mut stream, &mut read_buf, &mut write_buf).await?,
                    InboundAction::Disconnect
                ) {
                    return Ok(SessionExit::Disconnected);
                }
            }
            _ = ctx.buffer.wait_for_offset(offset.unwrap_or_default()), if offset.is_some() => {
                drain_buffer_batch(ctx, state, &mut stream, &mut write_buf).await?;
            }
            _ = ping_interval.tick() => {
                if last_inbound_at.elapsed() >= LINK_LIVENESS_TIMEOUT {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Cluster Link peer keepalive timeout",
                    ));
                }
                write_packet(&mut stream, &Packet::PingReq, &mut write_buf).await?;
            }
        }
    }
}

async fn drain_buffer_batch(
    ctx: &RunnerContext,
    state: &mut DeliveryState,
    stream: &mut ClusterStream,
    write_buf: &mut BytesMut,
) -> io::Result<()> {
    for _ in 0..MAX_INFLIGHT {
        let Some(offset) = state.next_offset() else {
            break;
        };
        let Some(msg) = ctx.buffer.peek_at(offset) else {
            break;
        };
        if let Some(&Some(pid)) = state.slots.get(offset) {
            let entry = state.inflight.get_mut(&pid).expect("pending slot");
            entry.sent = true;
            if entry.awaiting == Awaiting::Completion {
                send_pubrel(stream, write_buf, pid).await?;
            } else {
                send_outbound_publish(stream, write_buf, msg, Some(pid), true).await?;
            }
        } else if msg.qos == 0 {
            send_outbound_publish(stream, write_buf, msg, None, false).await?;
            ctx.metrics.sent.fetch_add(1, Ordering::Relaxed);
            state.slots.push_back(None);
            state.commit_prefix(&ctx.buffer)?;
        } else {
            // Record the packet id before writing: even a failed flush may have reached the peer.
            let pid = state.track(msg.qos);
            send_outbound_publish(stream, write_buf, msg, Some(pid), false).await?;
        }
    }
    Ok(())
}

async fn connect_stream(
    remote_addr: &str,
    tls: Option<&ClusterTlsContext>,
) -> io::Result<ClusterStream> {
    let tcp = tokio::time::timeout(LINK_HANDSHAKE_TIMEOUT, TcpStream::connect(remote_addr))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "Cluster Link TCP connect timeout")
        })??;
    let _ = tcp.set_nodelay(true);
    match tls {
        Some(ctx) => tokio::time::timeout(LINK_HANDSHAKE_TIMEOUT, ctx.connect(remote_addr, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Cluster Link TLS timeout"))?,
        None => Ok(ClusterStream::Plain(tcp)),
    }
}

async fn perform_mqtt_handshake(
    ctx: &RunnerContext,
    state: &mut DeliveryState,
    stream: &mut ClusterStream,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
) -> io::Result<()> {
    let connect_props = ConnectProperties {
        session_expiry_interval: Some(ctx.config.session_expiry_interval),
        ..ConnectProperties::default()
    };
    let connect = Packet::Connect(ConnectPacket {
        protocol_version: ProtocolVersion::V5,
        clean_start: ctx.config.clean_start,
        keep_alive: LINK_KEEP_ALIVE_SECS,
        client_id: MqttStr::from(ctx.config.client_id.as_str()),
        username: ctx.config.username.as_deref().map(MqttStr::from),
        password: ctx
            .config
            .password
            .as_deref()
            .map(|p| Bytes::copy_from_slice(p.as_bytes())),
        will: None,
        properties: Some(Box::new(connect_props)),
    });
    write_packet(stream, &connect, write_buf).await?;

    let connack = read_next_packet_timeout(stream, read_buf, LINK_HANDSHAKE_TIMEOUT).await?;
    match connack {
        Packet::ConnAck(ack) if ack.reason_code == ReasonCode::Success => state.resume(&ack),
        Packet::ConnAck(ack) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("remote cluster rejected CONNECT: {:?}", ack.reason_code),
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected CONNACK, received {:?}", other),
            ));
        }
    }

    if !ctx.config.topics.is_empty() {
        let filters = ctx
            .config
            .topics
            .iter()
            .map(|t| {
                (
                    MqttStr::from(normalize_sub_filter(t).as_str()),
                    link_sub_options(),
                )
            })
            .collect();
        let packet_id = state.next_pid();
        let sub = Packet::Subscribe(SubscribePacket {
            packet_id,
            filters,
            properties: None,
        });
        write_packet(stream, &sub, write_buf).await?;
        tokio::time::timeout(LINK_HANDSHAKE_TIMEOUT, async {
            loop {
                let packet =
                    read_next_packet_timeout(stream, read_buf, LINK_HANDSHAKE_TIMEOUT).await?;
                if let Packet::SubAck(ack) = packet {
                    if ack.packet_id == packet_id
                        && ack.return_codes.len() == ctx.config.topics.len()
                        && ack.return_codes.iter().all(|c| c.as_u8() < 0x80)
                    {
                        return Ok(());
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "invalid or denied Cluster Link SUBACK",
                    ));
                }
                // MQTT permits queued session traffic before SUBACK.
                if matches!(
                    handle_inbound_packet(ctx, state, stream, write_buf, packet).await?,
                    InboundAction::Disconnect
                ) {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "disconnected before SUBACK",
                    ));
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Cluster Link SUBACK timeout"))??;
    }
    Ok(())
}

fn normalize_sub_filter(pattern: &str) -> String {
    if pattern.ends_with('/') {
        format!("{pattern}#")
    } else {
        pattern.to_string()
    }
}

fn link_sub_options() -> SubOptions {
    SubOptions {
        qos: QoS::ExactlyOnce,
        no_local: true,
        retain_as_published: true,
        retain_handling: 0,
        sub_id: None,
    }
}

async fn send_outbound_publish(
    stream: &mut ClusterStream,
    write_buf: &mut BytesMut,
    msg: ForwardedMessage,
    packet_id: Option<u16>,
    dup: bool,
) -> io::Result<()> {
    let qos = QoS::from_u8(msg.qos)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid Cluster Link QoS"))?;
    let props = PublishProperties {
        message_expiry_interval: msg.message_expiry_interval,
        content_type: msg.content_type.as_deref().map(MqttStr::from),
        response_topic: msg.response_topic.as_deref().map(MqttStr::from),
        correlation_data: msg.correlation_data.map(Bytes::from),
        user_properties: msg
            .user_properties
            .into_iter()
            .map(|(k, v)| (MqttStr::from(k), MqttStr::from(v)))
            .collect(),
        ..PublishProperties::default()
    };

    let pkt = Packet::Publish(PublishPacket {
        dup,
        qos,
        retain: msg.retain,
        topic: MqttStr::from(msg.topic),
        packet_id,
        payload: Bytes::from(msg.payload),
        properties: Some(Box::new(props)),
    });
    write_packet(stream, &pkt, write_buf).await
}

async fn send_pubrel(
    stream: &mut ClusterStream,
    write_buf: &mut BytesMut,
    pid: u16,
) -> io::Result<()> {
    let rel = Packet::PubRel(PubRelPacket {
        packet_id: pid,
        reason_code: ReasonCode::Success,
        properties: None,
    });
    write_packet(stream, &rel, write_buf).await
}

async fn handle_inbound_buffer(
    ctx: &RunnerContext,
    state: &mut DeliveryState,
    stream: &mut ClusterStream,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
) -> io::Result<InboundAction> {
    let opts = DecodeOptions {
        protocol_version: ProtocolVersion::V5,
        max_packet_size: LINK_MAX_PACKET_SIZE,
    };

    while let Some(pkt) = decode_packet(read_buf, opts)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
    {
        if matches!(
            handle_inbound_packet(ctx, state, stream, write_buf, pkt).await?,
            InboundAction::Disconnect
        ) {
            return Ok(InboundAction::Disconnect);
        }
    }
    Ok(InboundAction::Continue)
}

async fn handle_inbound_packet(
    ctx: &RunnerContext,
    state: &mut DeliveryState,
    stream: &mut ClusterStream,
    write_buf: &mut BytesMut,
    pkt: Packet,
) -> io::Result<InboundAction> {
    match pkt {
        Packet::Publish(pub_pkt) => {
            let (qos, pid) = (pub_pkt.qos, pub_pkt.packet_id);
            if qos != QoS::ExactlyOnce || pid.is_some_and(|id| state.inbound_qos2.insert(id)) {
                deliver_inbound_publish(ctx, pub_pkt);
            }
            ack_inbound_publish(stream, write_buf, qos, pid).await?;
        }
        Packet::PubAck(ack) => state.settle(ctx, ack.packet_id, Awaiting::Ack, ack.reason_code)?,
        Packet::PubComp(comp) => {
            state.settle(ctx, comp.packet_id, Awaiting::Completion, comp.reason_code)?
        }
        Packet::PubRec(rec) => {
            if rec.reason_code.as_u8() >= 0x80 {
                state.settle(ctx, rec.packet_id, Awaiting::Receipt, rec.reason_code)?;
            } else if let Some(entry) = state.inflight.get_mut(&rec.packet_id) {
                if matches!(entry.awaiting, Awaiting::Receipt | Awaiting::Completion) {
                    entry.awaiting = Awaiting::Completion;
                    entry.sent = true;
                    send_pubrel(stream, write_buf, rec.packet_id).await?;
                }
            }
        }
        Packet::PubRel(rel) => {
            state.inbound_qos2.remove(&rel.packet_id);
            let comp = Packet::PubComp(PubCompPacket {
                packet_id: rel.packet_id,
                reason_code: ReasonCode::Success,
                properties: None,
            });
            write_packet(stream, &comp, write_buf).await?;
        }
        Packet::Disconnect(_) => return Ok(InboundAction::Disconnect),
        _ => {}
    }
    Ok(InboundAction::Continue)
}

async fn ack_inbound_publish(
    stream: &mut ClusterStream,
    write_buf: &mut BytesMut,
    qos: QoS,
    packet_id: Option<u16>,
) -> io::Result<()> {
    let Some(pid) = packet_id else {
        return Ok(());
    };
    match qos {
        QoS::AtLeastOnce => {
            let ack = Packet::PubAck(PubAckPacket {
                packet_id: pid,
                reason_code: ReasonCode::Success,
                properties: None,
            });
            write_packet(stream, &ack, write_buf).await
        }
        QoS::ExactlyOnce => {
            let rec = Packet::PubRec(PubRecPacket {
                packet_id: pid,
                reason_code: ReasonCode::Success,
                properties: None,
            });
            write_packet(stream, &rec, write_buf).await
        }
        QoS::AtMostOnce => Ok(()),
    }
}

// The outbound limit rejects a further hop at the budget. Inbound delivery
// must still accept that final hop, while rejecting malformed counters and loops.
fn accept_inbound_hop(msg: &mut ForwardedMessage, local: &str, remote: &str) -> bool {
    let mut visited = 0;
    let mut stamped = false;
    for (key, value) in &msg.user_properties {
        match key.as_str() {
            ORIGIN_CLUSTER_PROP if value == local => return false,
            CLUSTER_HOPS_PROP => {
                for hop in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if hop == local {
                        return false;
                    }
                    stamped |= hop == remote;
                    visited += 1;
                }
            }
            CLUSTER_HOP_COUNT_PROP => {
                let Ok(count) = value.parse::<usize>() else {
                    return false;
                };
                if count > DEFAULT_MAX_CLUSTER_HOPS {
                    return false;
                }
                stamped |= count > 0;
            }
            _ => {}
        }
    }
    if visited > DEFAULT_MAX_CLUSTER_HOPS || (!stamped && visited == DEFAULT_MAX_CLUSTER_HOPS) {
        return false;
    }
    if !stamped {
        // A plain MQTT broker may send a publish without RelayX hop headers.
        stamp_cluster_hop(msg, remote);
    }
    true
}

fn deliver_inbound_publish(ctx: &RunnerContext, pub_pkt: PublishPacket) {
    let mut msg = publish_to_forwarded(&ctx.config.name, pub_pkt);
    if !accept_inbound_hop(&mut msg, &ctx.local_cluster, ctx.config.target_cluster()) {
        ctx.metrics.loop_prevented.fetch_add(1, Ordering::Relaxed);
        return;
    }
    ctx.metrics.received.fetch_add(1, Ordering::Relaxed);

    let cb = ctx.callback_slot.read().clone();
    if let Some(callback) = cb {
        callback.on_link_message(&ctx.config.name, msg);
    }
}

fn publish_to_forwarded(link_name: &str, pkt: PublishPacket) -> ForwardedMessage {
    let props = pkt.properties.map(|p| *p).unwrap_or_default();
    ForwardedMessage {
        topic: pkt.topic.as_str().to_string(),
        payload: pkt.payload.to_vec(),
        qos: pkt.qos.as_u8(),
        retain: pkt.retain,
        sender_node: format!("cluster-link:{link_name}"),
        sender_client_id: None,
        message_expiry_interval: props.message_expiry_interval,
        content_type: props.content_type.map(|s| s.as_str().to_string()),
        response_topic: props.response_topic.map(|s| s.as_str().to_string()),
        correlation_data: props.correlation_data.map(|b| b.to_vec()),
        user_properties: props
            .user_properties
            .into_iter()
            .map(|(k, v)| (k.as_str().to_string(), v.as_str().to_string()))
            .collect(),
    }
}

async fn read_next_packet_timeout(
    stream: &mut ClusterStream,
    read_buf: &mut BytesMut,
    timeout: Duration,
) -> io::Result<Packet> {
    let opts = DecodeOptions {
        protocol_version: ProtocolVersion::V5,
        max_packet_size: LINK_MAX_PACKET_SIZE,
    };
    let mut tmp = [0u8; 4096];
    tokio::time::timeout(timeout, async {
        loop {
            if let Some(pkt) = decode_packet(read_buf, opts)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
            {
                return Ok(pkt);
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF waiting for MQTT packet",
                ));
            }
            read_buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MQTT handshake timeout"))?
}

async fn write_packet(
    stream: &mut ClusterStream,
    pkt: &Packet,
    write_buf: &mut BytesMut,
) -> io::Result<()> {
    write_buf.clear();
    encode_packet(pkt, ProtocolVersion::V5, write_buf);
    tokio::time::timeout(LINK_WRITE_TIMEOUT, async {
        stream.write_all(write_buf).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Cluster Link write timeout"))?
}

async fn send_disconnect_best_effort(stream: &mut ClusterStream, write_buf: &mut BytesMut) {
    let pkt = Packet::Disconnect(DisconnectPacket {
        reason_code: ReasonCode::Success,
        properties: None,
    });
    let _ = write_packet(stream, &pkt, write_buf).await;
}

#[test]
fn packet_ids_wrap_without_reusing_inflight_and_window_limits_sends() {
    let mut state = DeliveryState {
        window: 2,
        ..Default::default()
    };
    assert_eq!(state.track(1), 1);
    state.last_pid = u16::MAX - 1;
    assert_eq!(state.track(2), u16::MAX);
    assert_eq!(state.next_pid(), 2);
    assert!(state.next_offset().is_none());
    state.resume(&ConnAckPacket {
        session_present: true,
        reason_code: ReasonCode::Success,
        properties: Some(Box::new(relayx_proto::ConnAckProperties {
            receive_maximum: Some(1),
            ..Default::default()
        })),
    });
    assert_eq!(state.next_offset(), Some(0));
    state.inflight.get_mut(&1).unwrap().sent = true;
    assert!(state.next_offset().is_none());
}
