//! Transport-agnostic MQTT packet dispatch, AuthZ, ExHook, and outbound delivery observation.

mod publish;
mod subscribe;
#[cfg(test)]
mod tests;

use super::loop_runner::LoopState;
pub(super) use publish::{
    authorization_topic, exhook_publish_decision, handle_publish_async_to_buf,
    prepare_publish_topic,
};
pub(super) use subscribe::{
    authorize_subscribe_async, handle_subscribe_async_to_buf, parse_filter_parts, pump_replays,
    pump_replays_async, PendingReplay,
};

use super::handshake::HandshakeSession;
use super::SHRINK_THRESHOLD;
use crate::broker::Broker;
use crate::cm::now_epoch_ms;
use crate::enhanced_auth::handle_in_session_auth;
use crate::router::Delivery;
use crate::session::Session;
use crate::trace::TraceRecord;
use ahash::AHashMap;
use bytes::BytesMut;
use publish::{
    check_publish_rate_limits, handle_publish, resolve_publish_topic, RateLimitDecision,
};
use relayx_exhook::{HookClientInfo, HookMessage, HookPoint};
use relayx_proto::{
    decode_packet, encode_packet, AuthPacket, DisconnectPacket, MqttStr, Packet, ProtocolVersion,
    PubAckPacket, PubCompPacket, PubRecPacket, PublishPacket, QoS, ReasonCode, SubscribePacket,
};
use relayx_security::{AclAction, ClientSecurityCtx, MountpointEngine};
use std::sync::atomic::Ordering;
use subscribe::{handle_subscribe_sync, handle_unsubscribe_sync};

/// Control-flow signal returned by [`process_read_buffer`] to the connection event loop.
pub(super) enum LoopControl {
    Continue,
    Close,
    Auth(AuthPacket),
    PublishAsync(PublishPacket),
    SubscribeAsync(SubscribePacket),
}

#[inline]
pub(super) fn process_read_buffer(
    broker: &Broker,
    hs: &mut HandshakeSession,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
) -> LoopControl {
    let version = hs.version;
    let is_v5 = version.is_v5();
    let mut packets_processed = 0u64;

    loop {
        match decode_packet(read_buf, hs.decode_opts) {
            Ok(Some(packet)) => {
                packets_processed += 1;
                let ctrl = dispatch_packet(broker, hs, packet, write_buf, state);
                if !matches!(ctrl, LoopControl::Continue) {
                    broker
                        .metrics
                        .packets_received
                        .fetch_add(packets_processed, Ordering::Relaxed);
                    return ctrl;
                }
            }
            Ok(None) => break,
            Err(err) => {
                if is_v5 {
                    encode_disconnect(err.reason_code(), version, write_buf);
                }
                broker
                    .metrics
                    .packets_received
                    .fetch_add(packets_processed, Ordering::Relaxed);
                return LoopControl::Close;
            }
        }
    }

    if packets_processed > 0 {
        broker
            .metrics
            .packets_received
            .fetch_add(packets_processed, Ordering::Relaxed);
    }
    if read_buf.is_empty() && read_buf.capacity() > SHRINK_THRESHOLD {
        *read_buf = BytesMut::with_capacity(4096);
    }
    LoopControl::Continue
}

#[inline]
fn dispatch_packet(
    broker: &Broker,
    hs: &mut HandshakeSession,
    packet: Packet,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
) -> LoopControl {
    let version = hs.version;
    match packet {
        Packet::Publish(pkt) => {
            dispatch_publish_packet(broker, hs, pkt, &mut state.inbound_topic_aliases, write_buf)
        }
        Packet::PubAck(ack) => {
            if let Some(acked) = hs.session.on_puback(
                ack.packet_id,
                version,
                hs.client_max_packet_size,
                write_buf,
                &broker.metrics,
            ) {
                if broker.cluster.mq.has_queues() {
                    broker.on_queue_delivery_acked(
                        &acked,
                        hs.session.client_id.as_str(),
                        ack.reason_code.as_u8() < 0x80,
                    );
                }
                if broker.exhook.has_hook(HookPoint::MessageAcked) {
                    spawn_exhook_acked(broker, &hs.sec_ctx, ack.packet_id, 1);
                }
            }
            LoopControl::Continue
        }
        Packet::PubRec(rec) => {
            if let Some(acked) = hs.session.on_pubrec(
                rec.packet_id,
                rec.reason_code,
                version,
                hs.client_max_packet_size,
                write_buf,
                &broker.metrics,
            ) {
                if broker.cluster.mq.has_queues() {
                    broker.on_queue_delivery_acked(
                        &acked,
                        hs.session.client_id.as_str(),
                        rec.reason_code.as_u8() < 0x80,
                    );
                }
            }
            LoopControl::Continue
        }
        Packet::PubRel(rel) => {
            handle_pubrel(broker, hs, rel.packet_id, write_buf);
            LoopControl::Continue
        }
        Packet::PubComp(comp) => {
            if hs
                .session
                .on_pubcomp(
                    comp.packet_id,
                    version,
                    hs.client_max_packet_size,
                    write_buf,
                    &broker.metrics,
                )
                .is_some()
                && broker.exhook.has_hook(HookPoint::MessageAcked)
            {
                spawn_exhook_acked(broker, &hs.sec_ctx, comp.packet_id, 2);
            }
            LoopControl::Continue
        }
        Packet::PingReq => {
            encode_packet(&Packet::PingResp, version, write_buf);
            broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
            LoopControl::Continue
        }
        Packet::Subscribe(sub) => dispatch_subscribe_packet(broker, hs, sub, write_buf, state),
        Packet::Unsubscribe(unsub) => {
            handle_unsubscribe_sync(broker, hs, unsub, write_buf);
            LoopControl::Continue
        }
        Packet::Disconnect(disc) => {
            handle_disconnect(hs, disc, write_buf, state);
            LoopControl::Close
        }
        Packet::Connect(_) => {
            if version.is_v5() {
                encode_disconnect(ReasonCode::ProtocolError, version, write_buf);
            }
            state.disconnect_reason = "protocol_error";
            LoopControl::Close
        }
        Packet::Auth(auth_pkt) => {
            if version.is_v5() {
                LoopControl::Auth(auth_pkt)
            } else {
                LoopControl::Close
            }
        }
        Packet::ConnAck(_) | Packet::SubAck(_) | Packet::UnsubAck(_) | Packet::PingResp => {
            LoopControl::Continue
        }
    }
}

#[inline]
fn dispatch_publish_packet(
    broker: &Broker,
    hs: &mut HandshakeSession,
    mut pkt: PublishPacket,
    inbound_topic_aliases: &mut AHashMap<u16, MqttStr>,
    write_buf: &mut BytesMut,
) -> LoopControl {
    let version = hs.version;
    let close = |rc, dst: &mut BytesMut| {
        if version.is_v5() {
            encode_disconnect(rc, version, dst);
        }
        LoopControl::Close
    };
    if pkt.qos != QoS::AtMostOnce {
        let Some(pid) = pkt.packet_id else {
            return close(ReasonCode::ProtocolError, write_buf);
        };
        if pkt.qos == QoS::ExactlyOnce && hs.session.is_awaiting_pubrel(pid) {
            encode_publish_ack(
                pkt.qos,
                Some(pid),
                ReasonCode::Success,
                hs.version,
                write_buf,
            );
            broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
            return LoopControl::Continue;
        }
    }
    let topic = match resolve_publish_topic(hs.topic_alias_maximum, &mut pkt, inbound_topic_aliases)
    {
        Ok(topic) => topic,
        Err(rc) => return close(rc, write_buf),
    };
    match check_publish_rate_limits(broker, hs, &pkt, write_buf) {
        RateLimitDecision::Allow => {}
        RateLimitDecision::Drop => return LoopControl::Continue,
        RateLimitDecision::Close => return LoopControl::Close,
    }
    pkt.topic = match prepare_publish_topic(
        broker,
        &hs.sec_ctx,
        hs.session.mountpoint.as_deref().unwrap_or_default(),
        topic,
        false,
    ) {
        Ok(topic) => topic,
        Err(ReasonCode::NotAuthorized) => {
            encode_publish_ack(
                pkt.qos,
                pkt.packet_id,
                ReasonCode::NotAuthorized,
                version,
                write_buf,
            );
            return LoopControl::Continue;
        }
        Err(rc) => return close(rc, write_buf),
    };
    if (broker.file_transfer.is_enabled()
        && crate::file_transfer::parse_file_topic(&pkt.topic).is_some())
        || broker.exhook.has_hook(HookPoint::MessagePublish)
        || broker.exhook.has_hook(HookPoint::ClientAuthorize)
        || broker.security.has_async_authz()
    {
        return LoopControl::PublishAsync(pkt);
    }
    if let Err(rc) = handle_publish(broker, hs, pkt, write_buf) {
        return close(rc, write_buf);
    }
    LoopControl::Continue
}

#[inline]
fn dispatch_subscribe_packet(
    broker: &Broker,
    hs: &mut HandshakeSession,
    sub: SubscribePacket,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
) -> LoopControl {
    if broker.exhook.has_hook(HookPoint::ClientAuthorize) || broker.security.has_async_authz() {
        return LoopControl::SubscribeAsync(sub);
    }
    if !handle_subscribe_sync(broker, hs, sub, write_buf, &mut state.pending_replays) {
        return LoopControl::Close;
    }
    LoopControl::Continue
}

fn handle_pubrel(
    broker: &Broker,
    hs: &mut HandshakeSession,
    packet_id: u16,
    write_buf: &mut BytesMut,
) {
    let existed = hs.session.on_inbound_pubrel(packet_id);
    let rc = if existed {
        ReasonCode::Success
    } else {
        ReasonCode::PacketIdentifierNotFound
    };
    encode_packet(
        &Packet::PubComp(PubCompPacket {
            packet_id,
            reason_code: rc,
            properties: None,
        }),
        hs.version,
        write_buf,
    );
    broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
}

fn handle_disconnect(
    hs: &mut HandshakeSession,
    disc: DisconnectPacket,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
) {
    if hs.version.is_v5() {
        if let Some(new_exp) = disc
            .properties
            .as_deref()
            .and_then(|p| p.session_expiry_interval)
        {
            if hs.session.session_expiry_interval == 0 && new_exp > 0 {
                encode_disconnect(ReasonCode::ProtocolError, hs.version, write_buf);
            } else {
                hs.session.session_expiry_interval = new_exp;
            }
        }
    }
    state.normal_disconnect = disc.reason_code.as_u8() == 0;
    state.disconnect_reason = if state.normal_disconnect {
        "normal"
    } else {
        "disconnect_with_will"
    };
}

pub(super) async fn handle_auth_step_to_buf(
    broker: &Broker,
    hs: &mut HandshakeSession,
    auth_pkt: AuthPacket,
    write_buf: &mut BytesMut,
) -> bool {
    if broker.trace.is_active() {
        let detail = format!("reason_code={:?}", auth_pkt.reason_code);
        broker.trace.record(TraceRecord {
            clientid: &hs.sec_ctx.client_id,
            peer_ip: Some(&hs.sec_ctx.peer_ip),
            topic: None,
            event: "packet.auth",
            qos: None,
            payload: None,
            detail: Some(&detail),
        });
    }
    let mut reauth_unboxed = hs.reauth_state.take().map(|b| *b);
    let auth_res = handle_in_session_auth(
        broker,
        hs.auth_method.as_ref(),
        &mut reauth_unboxed,
        auth_pkt,
        &mut hs.sec_ctx,
        hs.conn_id,
    )
    .await;
    hs.reauth_state = reauth_unboxed.map(Box::new);
    match auth_res {
        Ok(resp_pkt) => {
            if matches!(
                resp_pkt,
                Packet::Auth(AuthPacket {
                    reason_code: ReasonCode::Success,
                    ..
                })
            ) {
                hs.session.will_superuser = hs.sec_ctx.is_superuser;
            }
            encode_packet(&resp_pkt, hs.version, write_buf);
            broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
            true
        }
        Err(rc) => {
            if hs.version.is_v5() {
                encode_disconnect(rc, hs.version, write_buf);
                broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
            }
            false
        }
    }
}

#[inline]
pub(super) fn observe_outbound_delivery(
    broker: &Broker,
    sec_ctx: &ClientSecurityCtx,
    namespace: Option<&str>,
    delivery: &Delivery,
) {
    if let Some(ns) = namespace {
        broker.security.namespaces.record_message_out(ns);
    }
    if broker.security.slow_subs.is_enabled() {
        let latency_ms = delivery.msg.created_at.elapsed().as_millis() as u64;
        broker.security.slow_subs.record_delivery(
            &sec_ctx.client_id,
            delivery.msg.topic.as_str(),
            latency_ms,
        );
    }
    if broker.otel.is_enabled() {
        let user_props = delivery
            .msg
            .properties
            .as_deref()
            .map(|p| p.user_properties.as_slice());
        broker.otel.record_deliver(
            &sec_ctx.client_id,
            delivery.msg.topic.as_str(),
            delivery.qos.as_u8(),
            user_props,
            delivery.msg.created_at.elapsed(),
        );
    }
    if broker.exhook.has_hook(HookPoint::MessageDelivered) {
        spawn_exhook_delivered(broker, sec_ctx, delivery);
    }
}

#[cold]
fn spawn_exhook_delivered(broker: &Broker, sec_ctx: &ClientSecurityCtx, delivery: &Delivery) {
    broker.spawn_exhook_notification(|exhook| {
        let ci = hook_client_info(broker, sec_ctx);
        let hm = HookMessage {
            node: broker.cluster.config.node_id.clone(),
            qos: delivery.qos.as_u8(),
            topic: delivery.msg.topic.as_str().to_string(),
            payload: delivery.msg.payload.to_vec(),
            retain: delivery.retain,
            timestamp: now_epoch_ms(),
            ..Default::default()
        };
        async move {
            exhook.on_message_delivered(ci, hm).await;
        }
    });
}

#[inline]
pub(super) fn rewrite_and_mount_topic(
    broker: &Broker,
    session: &Session,
    sec_ctx: &ClientSecurityCtx,
    action: AclAction,
    topic: MqttStr,
) -> MqttStr {
    let rewritten = rewrite_topic(broker, sec_ctx, action, topic);
    match session.mountpoint.as_deref() {
        Some(prefix) => MqttStr::from(MountpointEngine::mount(prefix, rewritten.as_str())),
        None => rewritten,
    }
}

fn rewrite_topic(
    broker: &Broker,
    sec_ctx: &ClientSecurityCtx,
    action: AclAction,
    topic: MqttStr,
) -> MqttStr {
    if broker.security.topic_rewrite.has_rules() {
        broker
            .security
            .topic_rewrite
            .rewrite(
                action,
                topic.as_str(),
                &sec_ctx.client_id,
                sec_ctx.username.as_deref(),
            )
            .map(MqttStr::from)
            .unwrap_or(topic)
    } else {
        topic
    }
}

#[inline]
pub(super) fn encode_disconnect(
    reason_code: ReasonCode,
    version: ProtocolVersion,
    write_buf: &mut BytesMut,
) {
    encode_packet(
        &Packet::Disconnect(DisconnectPacket {
            reason_code,
            properties: None,
        }),
        version,
        write_buf,
    );
}

pub(super) fn encode_publish_ack(
    qos: QoS,
    packet_id: Option<u16>,
    reason_code: ReasonCode,
    version: ProtocolVersion,
    write_buf: &mut BytesMut,
) {
    let Some(pid) = packet_id else { return };
    match qos {
        QoS::AtMostOnce => {}
        QoS::AtLeastOnce => {
            encode_packet(
                &Packet::PubAck(PubAckPacket {
                    packet_id: pid,
                    reason_code,
                    properties: None,
                }),
                version,
                write_buf,
            );
        }
        QoS::ExactlyOnce => {
            encode_packet(
                &Packet::PubRec(PubRecPacket {
                    packet_id: pid,
                    reason_code,
                    properties: None,
                }),
                version,
                write_buf,
            );
        }
    }
}

pub(super) fn hook_client_info(broker: &Broker, sec_ctx: &ClientSecurityCtx) -> HookClientInfo {
    HookClientInfo {
        node: broker.cluster.config.node_id.clone(),
        clientid: sec_ctx.client_id.clone(),
        username: sec_ctx.username.clone().unwrap_or_default(),
        peerhost: sec_ctx.peer_ip.clone(),
        is_superuser: sec_ctx.is_superuser,
        ..Default::default()
    }
}

#[cold]
fn spawn_exhook_acked(broker: &Broker, sec_ctx: &ClientSecurityCtx, packet_id: u16, qos: u8) {
    broker.spawn_exhook_notification(|exhook| {
        let ci = hook_client_info(broker, sec_ctx);
        let hm = HookMessage {
            node: broker.cluster.config.node_id.clone(),
            id: packet_id.to_string(),
            qos,
            timestamp: now_epoch_ms(),
            ..Default::default()
        };
        async move {
            exhook.on_message_acked(ci, hm).await;
        }
    });
}
