//! Asynchronous MQTT 5.0 TCP/TLS transport runner for a single Multi-Cluster Link.
//!
//! Manages the connection lifecycle to one remote cluster:
//! - Connects over TCP or optional `tokio-rustls` TLS/mTLS ([`ClusterTlsContext`])
//! - Performs MQTT 5.0 `CONNECT`/`CONNACK` (honoring `clean_start` and `session_expiry_interval`)
//!   and `SUBSCRIBE` (`no_local = true`)
//! - Drains buffered and live outbound messages in strict FIFO order from [`LinkSpillBuffer`]
//!   with at-least-once pop-after-flush semantics so socket drops never lose queued messages
//! - Enforces inbound loop prevention before delivering remote messages to local callbacks
//! - Enforces WAN write and keepalive liveness timeouts with capped exponential backoff reconnect.

use super::buffer::LinkSpillBuffer;
use super::config::{
    is_inbound_loop, next_backoff_ms, stamp_cluster_hop, ClusterLinkConfig, ClusterLinkMetrics,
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
/// Packet ID `1` is reserved for the initial post-CONNACK `SUBSCRIBE` packet.
const INITIAL_PUBLISH_PACKET_ID: u16 = 2;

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

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        match run_single_session(&ctx, &mut shutdown_rx).await {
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
    shutdown_rx: &mut watch::Receiver<bool>,
) -> io::Result<SessionExit> {
    let mut stream = connect_stream(&ctx.config.remote_addr, ctx.tls.as_deref()).await?;
    let mut read_buf = BytesMut::with_capacity(8192);
    let mut write_buf = BytesMut::with_capacity(4096);

    perform_mqtt_handshake(ctx, &mut stream, &mut read_buf, &mut write_buf).await?;
    ctx.metrics.connected.store(true, Ordering::Release);

    let mut next_pid: u16 = INITIAL_PUBLISH_PACKET_ID;
    let mut last_inbound_at = tokio::time::Instant::now();
    let mut ping_interval = tokio::time::interval(Duration::from_secs(
        u64::from(LINK_KEEP_ALIVE_SECS / 2).max(5),
    ));
    ping_interval.tick().await;

    let mut tmp = [0u8; 8192];
    loop {
        tokio::select! {
            biased;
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
                    handle_inbound_buffer(ctx, &mut stream, &mut read_buf, &mut write_buf).await?,
                    InboundAction::Disconnect
                ) {
                    return Ok(SessionExit::Disconnected);
                }
            }
            _ = ctx.buffer.wait_for_item() => {
                drain_buffer_batch(ctx, &mut stream, &mut write_buf, &mut next_pid).await?;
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
    stream: &mut ClusterStream,
    write_buf: &mut BytesMut,
    next_pid: &mut u16,
) -> io::Result<()> {
    // Drain up to 64 messages per select iteration so inbound reads & shutdown stay responsive
    for _ in 0..64 {
        let Some(msg) = ctx.buffer.peek() else {
            break;
        };
        send_outbound_publish(ctx, stream, write_buf, msg, next_pid).await?;
        ctx.buffer.pop_committed();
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
        Packet::ConnAck(ConnAckPacket {
            reason_code: ReasonCode::Success,
            ..
        }) => {}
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
        let sub = Packet::Subscribe(SubscribePacket {
            packet_id: 1,
            filters,
            properties: None,
        });
        write_packet(stream, &sub, write_buf).await?;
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
        qos: QoS::AtLeastOnce,
        no_local: true,
        retain_as_published: true,
        retain_handling: 0,
        sub_id: None,
    }
}

async fn send_outbound_publish(
    ctx: &RunnerContext,
    stream: &mut ClusterStream,
    write_buf: &mut BytesMut,
    msg: ForwardedMessage,
    next_pid: &mut u16,
) -> io::Result<()> {
    let qos = QoS::from_u8(msg.qos).unwrap_or(QoS::AtMostOnce);
    let packet_id = if qos == QoS::AtMostOnce {
        None
    } else {
        let pid = *next_pid;
        *next_pid = if pid == u16::MAX { 1 } else { pid + 1 };
        Some(pid)
    };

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
        dup: false,
        qos,
        retain: msg.retain,
        topic: MqttStr::from(msg.topic),
        packet_id,
        payload: Bytes::from(msg.payload),
        properties: Some(Box::new(props)),
    });
    write_packet(stream, &pkt, write_buf).await?;
    ctx.metrics.sent.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

async fn handle_inbound_buffer(
    ctx: &RunnerContext,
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
            handle_inbound_packet(ctx, stream, write_buf, pkt).await?,
            InboundAction::Disconnect
        ) {
            return Ok(InboundAction::Disconnect);
        }
    }
    Ok(InboundAction::Continue)
}

async fn handle_inbound_packet(
    ctx: &RunnerContext,
    stream: &mut ClusterStream,
    write_buf: &mut BytesMut,
    pkt: Packet,
) -> io::Result<InboundAction> {
    match pkt {
        Packet::Publish(pub_pkt) => {
            ack_inbound_publish(stream, write_buf, pub_pkt.qos, pub_pkt.packet_id).await?;
            deliver_inbound_publish(ctx, pub_pkt);
        }
        Packet::PubRec(rec) => {
            let rel = Packet::PubRel(PubRelPacket {
                packet_id: rec.packet_id,
                reason_code: ReasonCode::Success,
                properties: None,
            });
            write_packet(stream, &rel, write_buf).await?;
        }
        Packet::PubRel(rel) => {
            let comp = Packet::PubComp(PubCompPacket {
                packet_id: rel.packet_id,
                reason_code: ReasonCode::Success,
                properties: None,
            });
            write_packet(stream, &comp, write_buf).await?;
        }
        Packet::Disconnect(_) => return Ok(InboundAction::Disconnect),
        Packet::PubAck(_) | Packet::PubComp(_) | Packet::SubAck(_) | Packet::PingResp => {}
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

fn deliver_inbound_publish(ctx: &RunnerContext, pub_pkt: PublishPacket) {
    let mut msg = publish_to_forwarded(&ctx.config.name, pub_pkt);
    if is_inbound_loop(&msg, &ctx.local_cluster) {
        ctx.metrics.loop_prevented.fetch_add(1, Ordering::Relaxed);
        return;
    }
    stamp_cluster_hop(&mut msg, &ctx.config.name);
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
