//! Shared MQTT CONNECT / Enhanced AUTH handshake and session establishment.

mod auth;
mod enhanced;

pub(super) use enhanced::{run_enhanced_auth_stream, run_enhanced_auth_ws};

use crate::broker::Broker;
use crate::cm::{now_epoch_ms, ClientInfoView, ControlSignal, OpenSessionRequest};
use crate::enhanced_auth::EnhancedAuthState;
use crate::session::{NamespaceSessionLease, Session};
use auth::{authenticate_client, AuthParams, AuthenticatedClient};
use bytes::{Bytes, BytesMut};
use relayx_exhook::{HookClientInfo, HookConnInfo, HookPoint};
use relayx_proto::{
    decode_packet, encode_packet, is_valid_topic_filter, is_valid_topic_name, AuthPacket,
    CodecError, ConnAckPacket, ConnAckProperties, ConnectPacket, DecodeOptions, MqttStr, Packet,
    ProtocolVersion, QoS, ReasonCode, WillMessage,
};
use relayx_security::{
    AclAction, ClientRateLimiter, ClientSecurityCtx, MountpointEngine, PendingClientSecurityState,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

static AUTO_CLIENT_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) type HandshakeErr = (ProtocolVersion, ReasonCode);

pub(super) struct EnhancedAuthResult {
    pub method: MqttStr,
    pub username: Option<MqttStr>,
    pub is_superuser: bool,
    pub final_data: Option<Bytes>,
    pub jwt_policy: Option<relayx_security::ClientJwtPolicy>,
}

pub(super) struct HandshakeInput {
    pub connect_pkt: ConnectPacket,
    pub client_id: MqttStr,
    pub assigned_client_id: Option<MqttStr>,
    pub enhanced_auth: Option<EnhancedAuthResult>,
    pub peer_cert_der: Option<Vec<u8>>,
    pub peer: SocketAddr,
    pub transport: &'static str,
}

pub(super) struct HandshakeSession {
    _task: Option<crate::cm::ConnectionTaskGuard>,
    pub conn_id: u64,
    pub session: Session,
    pub control_rx: tokio::sync::mpsc::Receiver<ControlSignal>,
    pub version: ProtocolVersion,
    pub decode_opts: DecodeOptions,
    pub client_max_packet_size: usize,
    pub keep_alive_timeout: Option<Duration>,
    pub sec_ctx: ClientSecurityCtx,
    pub msg_limiter: Option<ClientRateLimiter>,
    pub auth_method: Option<MqttStr>,
    pub reauth_state: Option<Box<EnhancedAuthState>>,
}

pub(super) fn resolve_client_id(
    connect_pkt: &ConnectPacket,
) -> Result<(MqttStr, Option<MqttStr>), HandshakeErr> {
    let version = connect_pkt.protocol_version;
    if connect_pkt.client_id.is_empty() {
        if !version.is_v5() && !connect_pkt.clean_start {
            return Err((version, ReasonCode::ClientIdentifierNotValid));
        }
        let seq = AUTO_CLIENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let seed = ahash::RandomState::new().hash_one((seq, now_epoch_ms()));
        // Generate before enhanced AUTH so authentication and CONNACK use
        // the same identity. Multiple broker nodes on one host have distinct PIDs.
        static NODE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        let node = NODE.get_or_init(|| {
            let host = std::env::var_os("COMPUTERNAME").or_else(|| std::env::var_os("HOSTNAME"));
            ahash::RandomState::new().hash_one((host, std::process::id()))
        });
        let generated = MqttStr::from(format!("relayx-auto-{node:016x}-{seed:016x}"));
        Ok((generated.clone(), Some(generated)))
    } else {
        Ok((connect_pkt.client_id.to_compact(), None))
    }
}

fn reserve_connection<'a>(
    broker: &'a Broker,
    input: &mut HandshakeInput,
) -> Result<
    (
        Option<crate::cm::ConnectionTaskGuard>,
        Option<crate::cm::AutoIdReservation<'a>>,
    ),
    HandshakeErr,
> {
    let version = input.connect_pkt.protocol_version;
    let task = (input.transport != "tcp").then(|| broker.cm.begin_connection_task());
    if broker.is_shutting_down() {
        return Err((version, ReasonCode::ServerUnavailable));
    }
    let reservation = if input.assigned_client_id.is_some() {
        let reservation = broker.cm.reserve_auto_id(broker, input.client_id.as_str());
        input.assigned_client_id = Some(reservation.id.clone());
        input.client_id = reservation.id.clone();
        Some(reservation)
    } else {
        None
    };
    Ok((task, reservation))
}

pub(super) async fn setup_handshake(
    broker: &Arc<Broker>,
    mut input: HandshakeInput,
    write_buf: &mut BytesMut,
) -> Result<HandshakeSession, HandshakeErr> {
    let connect_started = broker.otel.is_enabled().then(std::time::Instant::now);
    let version = input.connect_pkt.protocol_version;
    let (task, reservation) = reserve_connection(broker, &mut input)?;
    let peer_ip = input.peer.ip().to_string();

    notify_exhook_connect(
        broker,
        &input.connect_pkt,
        &input.client_id,
        &peer_ip,
        input.peer.port(),
    )
    .await;

    let AuthenticatedClient {
        pending,
        is_superuser,
        username: resolved_username,
        auth_method: conn_auth_method,
        final_data: conn_auth_final_data,
    } = authenticate_client(
        broker,
        AuthParams {
            connect_pkt: &input.connect_pkt,
            client_id: &input.client_id,
            enhanced_auth: input.enhanced_auth.take(),
            peer_cert_der: input.peer_cert_der.as_deref(),
            peer_ip: &peer_ip,
            peer_port: input.peer.port(),
            transport: input.transport,
        },
    )
    .await?;

    let sec_ctx = ClientSecurityCtx {
        client_id: input.client_id.as_str().to_string(),
        username: resolved_username,
        peer_ip,
        is_superuser,
    };

    let client_meta = client_info(broker, &input, &sec_ctx);
    let (resolved_namespace, mp) = resolve_client_namespace(broker, &sec_ctx, &pending, version)?;
    let limits = compute_session_limits(broker, &input.connect_pkt);
    let will = validate_and_mount_will(
        broker,
        &sec_ctx,
        &pending,
        &mp,
        input.connect_pkt.will,
        version,
    )
    .await?;

    let open = broker
        .cm
        .open_reserved_session(
            OpenSessionRequest {
                client_id: input.client_id,
                is_superuser,
                clean_start: input.connect_pkt.clean_start,
                session_expiry_interval: limits.session_expiry_interval,
                max_inflight: limits.client_receive_max,
                max_mqueue_len: broker.config.max_mqueue_len,
                channel_capacity: broker.config.channel_capacity,
                will,
                client_meta: client_meta.clone(),
            },
            broker,
            reservation,
        )
        .await
        .map_err(|reason| (version, reason))?;

    let open = acquire_namespace_quota(broker, open, resolved_namespace, version).await?;

    broker
        .security
        .commit_client_security_state(&sec_ctx.client_id, open.conn_id, pending);
    Ok(finalize_handshake_session(
        broker,
        open,
        HandshakeFinalizeCtx {
            task,
            client_meta,
            sec_ctx,
            peer_port: input.peer.port(),
            version,
            assigned_client_id: input.assigned_client_id,
            auth_method: conn_auth_method,
            auth_final_data: conn_auth_final_data,
            mountpoint: mp,
            limits,
            connect_started,
        },
        write_buf,
    )
    .await)
}

fn client_info(
    broker: &Broker,
    input: &HandshakeInput,
    sec_ctx: &ClientSecurityCtx,
) -> ClientInfoView {
    ClientInfoView {
        clientid: input.client_id.as_str().to_string(),
        username: sec_ctx.username.clone(),
        node: broker.cluster.config.node_id.clone(),
        ip_address: sec_ctx.peer_ip.clone(),
        proto_ver: input.connect_pkt.protocol_version as u8,
        clean_start: input.connect_pkt.clean_start,
        keepalive: input.connect_pkt.keep_alive,
        transport: input.transport,
        connected: true,
        connected_at: now_epoch_ms(),
    }
}

struct HandshakeFinalizeCtx {
    task: Option<crate::cm::ConnectionTaskGuard>,
    client_meta: ClientInfoView,
    sec_ctx: ClientSecurityCtx,
    peer_port: u16,
    version: ProtocolVersion,
    assigned_client_id: Option<MqttStr>,
    auth_method: Option<MqttStr>,
    auth_final_data: Option<Bytes>,
    mountpoint: String,
    limits: SessionLimits,
    connect_started: Option<std::time::Instant>,
}

async fn finalize_handshake_session(
    broker: &Broker,
    open: crate::cm::OpenSessionResult,
    ctx: HandshakeFinalizeCtx,
    write_buf: &mut BytesMut,
) -> HandshakeSession {
    broker.metrics.on_connect();
    broker.security.overload.inc_connections();
    broker
        .metrics
        .packets_received
        .fetch_add(1, Ordering::Relaxed);
    fire_post_connect_hooks(
        broker,
        &ctx.client_meta,
        &ctx.sec_ctx,
        ctx.peer_port,
        ctx.version,
        open.session_present,
    )
    .await;
    broker.emit_client_connected_with_duration(
        &ctx.client_meta,
        ctx.connect_started
            .map_or(Duration::ZERO, |started| started.elapsed()),
    );

    encode_connack_packet(
        broker,
        ConnAckEncodeCtx {
            version: ctx.version,
            session_present: open.session_present,
            assigned_client_id: ctx.assigned_client_id,
            auth_method: ctx.auth_method.clone(),
            auth_final_data: ctx.auth_final_data,
        },
        write_buf,
    );

    let mut session = open.session;
    session.drain_byte_cap =
        super::backpressure::BackpressureLimits::from_config(&broker.config.force_shutdown)
            .write_high_water;
    session.mountpoint = if ctx.mountpoint.is_empty() {
        None
    } else {
        Some(ctx.mountpoint)
    };
    apply_auto_subscriptions(broker, &mut session, &ctx.sec_ctx);
    if open.session_present {
        session.replay_on_resume(
            ctx.version,
            ctx.limits.client_max_packet_size,
            write_buf,
            &broker.metrics,
        );
    }

    HandshakeSession {
        _task: ctx.task,
        conn_id: open.conn_id,
        session,
        control_rx: open.control_rx,
        version: ctx.version,
        decode_opts: DecodeOptions {
            protocol_version: ctx.version,
            max_packet_size: broker.config.max_packet_size,
        },
        client_max_packet_size: ctx.limits.client_max_packet_size,
        keep_alive_timeout: ctx.limits.keep_alive_timeout,
        sec_ctx: ctx.sec_ctx,
        msg_limiter: broker.security.new_client_msg_limiter(),
        auth_method: ctx.auth_method,
        reauth_state: None,
    }
}

struct SessionLimits {
    session_expiry_interval: u32,
    client_receive_max: u16,
    client_max_packet_size: usize,
    keep_alive_timeout: Option<Duration>,
}

fn compute_session_limits(broker: &Broker, pkt: &ConnectPacket) -> SessionLimits {
    let props = pkt.properties.as_deref();
    let session_expiry_interval = if pkt.protocol_version.is_v5() {
        props.and_then(|p| p.session_expiry_interval).unwrap_or(0)
    } else if pkt.clean_start {
        0
    } else {
        7200
    };
    let client_receive_max = props
        .and_then(|p| p.receive_maximum)
        .unwrap_or(broker.config.max_inflight)
        .min(broker.config.max_inflight);
    let client_max_packet_size = props
        .and_then(|p| p.maximum_packet_size)
        .map(|v| v as usize)
        .unwrap_or(broker.config.max_packet_size)
        .min(broker.config.max_packet_size);
    let keep_alive_timeout = if pkt.keep_alive > 0 {
        Some(Duration::from_secs_f64(
            (pkt.keep_alive as f64) * broker.config.keepalive_multiplier,
        ))
    } else {
        None
    };
    SessionLimits {
        session_expiry_interval,
        client_receive_max,
        client_max_packet_size,
        keep_alive_timeout,
    }
}

async fn notify_exhook_connect(
    broker: &Broker,
    connect_pkt: &ConnectPacket,
    client_id: &MqttStr,
    peer_ip: &str,
    peer_port: u16,
) {
    if !broker.exhook.has_hook(HookPoint::ClientConnect) {
        return;
    }
    let conninfo = HookConnInfo {
        node: broker.cluster.config.node_id.clone(),
        clientid: client_id.as_str().to_string(),
        username: connect_pkt
            .username
            .as_ref()
            .map(|u| u.as_str().to_string())
            .unwrap_or_default(),
        peerhost: peer_ip.to_string(),
        sockport: peer_port,
        proto_name: "MQTT".to_string(),
        proto_ver: connect_pkt.protocol_version as u8,
        keepalive: connect_pkt.keep_alive,
    };
    let _ = broker
        .exhook
        .on_client_connect(conninfo, std::collections::HashMap::new())
        .await;
}

fn resolve_client_namespace(
    broker: &Broker,
    sec_ctx: &ClientSecurityCtx,
    pending: &PendingClientSecurityState,
    version: ProtocolVersion,
) -> Result<(Option<String>, String), HandshakeErr> {
    let cert = pending.cert_identity.as_ref();
    let ns = broker.security.namespaces.resolve_tenant(
        None,
        sec_ctx.username.as_deref(),
        &sec_ctx.client_id,
        cert,
    );
    if let Some(ref ns_name) = ns {
        if sec_ctx.username.is_none()
            && broker.security.namespaces.allow_anonymous(ns_name) == Some(false)
        {
            return Err((version, ReasonCode::NotAuthorized));
        }
    }
    let mp = ns
        .as_deref()
        .and_then(|name| broker.security.namespaces.mountpoint_for(name))
        .or_else(|| {
            broker
                .security
                .config
                .mountpoint
                .as_deref()
                .map(|template| {
                    MountpointEngine::resolve_prefix(
                        template,
                        &sec_ctx.client_id,
                        sec_ctx.username.as_deref(),
                        &sec_ctx.peer_ip,
                        cert.and_then(|c| c.common_name.as_deref()),
                    )
                })
        })
        .unwrap_or_default();
    Ok((ns, mp))
}

async fn validate_and_mount_will(
    broker: &Broker,
    sec_ctx: &ClientSecurityCtx,
    pending: &PendingClientSecurityState,
    mp: &str,
    raw_will: Option<Box<WillMessage>>,
    version: ProtocolVersion,
) -> Result<Option<WillMessage>, HandshakeErr> {
    let Some(mut will_msg) = raw_will.map(|b| *b) else {
        return Ok(None);
    };
    if !is_valid_topic_name(will_msg.topic.as_str()) {
        return Err((version, ReasonCode::TopicNameInvalid));
    }
    will_msg.topic =
        super::dispatch::prepare_publish_topic(broker, sec_ctx, mp, will_msg.topic, true)
            .map_err(|rc| (version, rc))?;
    let target = super::dispatch::authorization_topic(&will_msg.topic);
    if !broker
        .security
        .authorize_staged(sec_ctx, AclAction::Publish, target, pending)
        .await
        || super::dispatch::exhook_publish_decision(broker, sec_ctx, target).await == Some(false)
    {
        return Err((version, ReasonCode::NotAuthorized));
    }
    Ok(Some(will_msg))
}

async fn acquire_namespace_quota(
    broker: &Arc<Broker>,
    mut open: crate::cm::OpenSessionResult,
    resolved_namespace: Option<String>,
    version: ProtocolVersion,
) -> Result<crate::cm::OpenSessionResult, HandshakeErr> {
    let Some(ns_name) = resolved_namespace else {
        open.session.set_namespace_lease(None);
        return Ok(open);
    };
    if open.session.namespace() == Some(ns_name.as_str()) {
        return Ok(open);
    }
    if let Err(err) = broker.security.namespaces.try_acquire_session(&ns_name) {
        broker
            .security
            .discard_client_security_state(open.session.client_id.as_str(), open.conn_id);
        open.session.will = None;
        if !open.session_present {
            open.session.session_expiry_interval = 0;
        }
        broker
            .cm
            .close_after_loop(open.conn_id, open.session, false, open.control_rx, broker)
            .await;
        let rc = match err {
            relayx_security::NamespaceError::Disabled(_) => ReasonCode::NotAuthorized,
            _ => ReasonCode::QuotaExceeded,
        };
        return Err((version, rc));
    }
    open.session
        .set_namespace_lease(Some(NamespaceSessionLease::new(
            ns_name,
            Arc::clone(&broker.security),
        )));
    Ok(open)
}

struct ConnAckEncodeCtx {
    version: ProtocolVersion,
    session_present: bool,
    assigned_client_id: Option<MqttStr>,
    auth_method: Option<MqttStr>,
    auth_final_data: Option<Bytes>,
}

fn encode_connack_packet(broker: &Broker, ctx: ConnAckEncodeCtx, write_buf: &mut BytesMut) {
    let connack_props = if ctx.version.is_v5() {
        Some(Box::new(ConnAckProperties {
            receive_maximum: Some(broker.config.receive_maximum),
            // MQTT 5 §3.2.2.3.4 signals support for QoS 2 by omission.
            maximum_qos: None,
            retain_available: Some(true),
            maximum_packet_size: Some(broker.config.max_packet_size as u32),
            assigned_client_identifier: ctx.assigned_client_id,
            topic_alias_maximum: Some(broker.config.topic_alias_maximum),
            wildcard_subscription_available: Some(true),
            subscription_identifier_available: Some(true),
            shared_subscription_available: Some(true),
            authentication_method: ctx.auth_method,
            authentication_data: ctx.auth_final_data,
            ..Default::default()
        }))
    } else {
        None
    };
    encode_packet(
        &Packet::ConnAck(ConnAckPacket {
            session_present: ctx.session_present,
            reason_code: ReasonCode::Success,
            properties: connack_props,
        }),
        ctx.version,
        write_buf,
    );
    broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
}

async fn fire_post_connect_hooks(
    broker: &Broker,
    client_meta: &ClientInfoView,
    sec_ctx: &ClientSecurityCtx,
    peer_port: u16,
    version: ProtocolVersion,
    session_present: bool,
) {
    if !session_present && broker.exhook.has_hook(HookPoint::SessionCreated) {
        let ci = HookClientInfo {
            node: client_meta.node.clone(),
            clientid: client_meta.clientid.clone(),
            username: client_meta.username.clone().unwrap_or_default(),
            peerhost: client_meta.ip_address.clone(),
            protocol: client_meta.transport.to_string(),
            is_superuser: sec_ctx.is_superuser,
            anonymous: client_meta.username.is_none(),
            ..Default::default()
        };
        broker.exhook.on_session_created(ci).await;
    }
    if broker.exhook.has_hook(HookPoint::ClientConnack) {
        let conninfo = HookConnInfo {
            node: client_meta.node.clone(),
            clientid: client_meta.clientid.clone(),
            username: client_meta.username.clone().unwrap_or_default(),
            peerhost: client_meta.ip_address.clone(),
            sockport: peer_port,
            proto_name: "MQTT".to_string(),
            proto_ver: version as u8,
            keepalive: client_meta.keepalive,
        };
        let _ = broker
            .exhook
            .on_client_connack(conninfo, "success", std::collections::HashMap::new())
            .await;
    }
}

fn apply_auto_subscriptions(broker: &Broker, session: &mut Session, sec_ctx: &ClientSecurityCtx) {
    if !broker.security.auto_subscribe.has_rules() {
        return;
    }
    let cert_cn = broker
        .security
        .get_client_cert_identity(&sec_ctx.client_id)
        .and_then(|c| c.common_name);
    let auto_subs = broker.security.auto_subscribe.expand_for_client(
        &sec_ctx.client_id,
        sec_ctx.username.as_deref(),
        &sec_ctx.peer_ip,
        cert_cn.as_deref(),
    );
    for asub in auto_subs {
        let mounted = match session.mountpoint.as_deref() {
            Some(prefix) => MountpointEngine::mount(prefix, &asub.topic),
            None => asub.topic,
        };
        if is_valid_topic_filter(&mounted) {
            let f = MqttStr::from(mounted);
            let opts = relayx_proto::SubOptions {
                qos: QoS::from_u8(asub.qos).unwrap_or(QoS::AtMostOnce),
                no_local: asub.nl,
                retain_as_published: asub.rap,
                retain_handling: asub.rh,
                sub_id: None,
            };
            if broker
                .subscribe_client(&session.client_id, &f, session.id, opts, session.tx.clone())
                .is_ok()
            {
                session.subscriptions.insert(f, opts);
            }
        }
    }
}

pub(super) async fn read_connect_packet<R: AsyncRead + Unpin>(
    stream: &mut R,
    read_buf: &mut BytesMut,
    max_packet_size: usize,
) -> Result<ConnectPacket, CodecError> {
    let opts = DecodeOptions {
        protocol_version: ProtocolVersion::V311,
        max_packet_size,
    };
    loop {
        if let Some(pkt) = decode_packet(read_buf, opts)? {
            return match pkt {
                Packet::Connect(c) => Ok(c),
                _ => Err(CodecError::ProtocolError("first packet must be CONNECT")),
            };
        }
        let n = stream
            .read_buf(read_buf)
            .await
            .map_err(|_| CodecError::MalformedPacket("socket closed during handshake"))?;
        if n == 0 {
            return Err(CodecError::MalformedPacket("EOF during handshake"));
        }
    }
}

pub(super) async fn read_auth_packet<R: AsyncRead + Unpin>(
    stream: &mut R,
    read_buf: &mut BytesMut,
    opts: DecodeOptions,
) -> Result<AuthPacket, CodecError> {
    loop {
        if let Some(pkt) = decode_packet(read_buf, opts)? {
            return match pkt {
                Packet::Auth(a) => Ok(a),
                _ => Err(CodecError::ProtocolError("expected AUTH packet")),
            };
        }
        let n = stream
            .read_buf(read_buf)
            .await
            .map_err(|_| CodecError::MalformedPacket("socket closed during AUTH"))?;
        if n == 0 {
            return Err(CodecError::MalformedPacket("EOF during AUTH"));
        }
    }
}

pub(super) async fn send_connack_reject<W: AsyncWrite + Unpin>(
    broker: &Broker,
    stream: &mut W,
    version: ProtocolVersion,
    rc: ReasonCode,
) {
    let mut buf = BytesMut::with_capacity(16);
    encode_packet(
        &Packet::ConnAck(ConnAckPacket {
            session_present: false,
            reason_code: rc,
            properties: None,
        }),
        version,
        &mut buf,
    );
    let _ = super::backpressure::with_write_timeout(broker.config.write_timeout_secs, async {
        stream.write_all(&buf).await?;
        stream.flush().await
    })
    .await;
}
