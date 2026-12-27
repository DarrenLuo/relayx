//! Inbound MQTT `PUBLISH` rate limiting, topic alias resolution, AuthZ, ExHook, and routing.

use super::{encode_disconnect, encode_publish_ack, hook_client_info, rewrite_and_mount_topic};
use crate::broker::Broker;
use crate::cm::now_epoch_ms;
use crate::connection::handshake::HandshakeSession;
use crate::router::Message;
use ahash::AHashMap;
use bytes::{Bytes, BytesMut};
use relayx_exhook::{HookAuthzAction, HookMessage, HookPoint};
use relayx_proto::{
    encode_packet, is_valid_topic_name, MqttStr, Packet, PubAckPacket, PubRecPacket, PublishPacket,
    QoS, ReasonCode,
};
use relayx_security::AclAction;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

/// Check per-client, global limiter, and tenant namespace publish rate limits.
///
/// Returns `true` when the publish is permitted, or `false` after encoding any required
/// `QuotaExceeded` acknowledgement and incrementing `messages_dropped`.
#[inline]
pub(super) fn check_publish_rate_limits(
    broker: &Broker,
    hs: &mut HandshakeSession,
    pkt: &PublishPacket,
    write_buf: &mut BytesMut,
) -> bool {
    if let Some(lim) = hs.msg_limiter.as_mut() {
        if !lim.allow() {
            if pkt.qos == QoS::AtLeastOnce {
                encode_publish_ack(
                    pkt.qos,
                    pkt.packet_id,
                    ReasonCode::QuotaExceeded,
                    hs.version,
                    write_buf,
                );
            }
            broker
                .metrics
                .messages_dropped
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
    }
    if broker.security.rate_limiter.client.is_enabled()
        && !broker
            .security
            .rate_limiter
            .client
            .check_publish(&hs.sec_ctx.client_id, 1, pkt.payload.len() as u64)
            .is_allowed()
    {
        encode_publish_ack(
            pkt.qos,
            pkt.packet_id,
            ReasonCode::QuotaExceeded,
            hs.version,
            write_buf,
        );
        broker
            .metrics
            .messages_dropped
            .fetch_add(1, Ordering::Relaxed);
        return false;
    }
    if let Some(ns) = hs.session.namespace() {
        if broker
            .security
            .namespaces
            .check_publish_rate(ns, pkt.payload.len())
            .is_err()
        {
            encode_publish_ack(
                pkt.qos,
                pkt.packet_id,
                ReasonCode::QuotaExceeded,
                hs.version,
                write_buf,
            );
            broker
                .metrics
                .messages_dropped
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
    }
    true
}

#[inline]
pub(super) fn handle_publish(
    broker: &Broker,
    hs: &mut HandshakeSession,
    mut pkt: PublishPacket,
    inbound_topic_aliases: &mut AHashMap<u16, MqttStr>,
    write_buf: &mut BytesMut,
) -> Result<(), ReasonCode> {
    let topic = resolve_publish_topic(broker, &mut pkt, inbound_topic_aliases)?;
    pkt.topic =
        rewrite_and_mount_topic(broker, &hs.session, &hs.sec_ctx, AclAction::Publish, topic);

    if !broker
        .security
        .authorize(&hs.sec_ctx, AclAction::Publish, pkt.topic.as_str())
    {
        encode_publish_ack(
            pkt.qos,
            pkt.packet_id,
            ReasonCode::NotAuthorized,
            hs.version,
            write_buf,
        );
        return Ok(());
    }

    dispatch_authorized_publish(broker, hs, pkt, write_buf)
}

pub(in crate::connection) async fn handle_publish_async_to_buf(
    broker: &Broker,
    hs: &mut HandshakeSession,
    mut pkt: PublishPacket,
    inbound_topic_aliases: &mut AHashMap<u16, MqttStr>,
    write_buf: &mut BytesMut,
) -> bool {
    let resolved_topic = match resolve_publish_topic(broker, &mut pkt, inbound_topic_aliases) {
        Ok(t) => t,
        Err(rc) => {
            if hs.version.is_v5() {
                encode_disconnect(rc, hs.version, write_buf);
            }
            return false;
        }
    };
    pkt.topic = rewrite_and_mount_topic(
        broker,
        &hs.session,
        &hs.sec_ctx,
        AclAction::Publish,
        resolved_topic,
    );

    if !authorize_publish_async(broker, hs, pkt.topic.as_str()).await {
        encode_publish_ack(
            pkt.qos,
            pkt.packet_id,
            ReasonCode::NotAuthorized,
            hs.version,
            write_buf,
        );
        return true;
    }

    if broker.exhook.has_hook(HookPoint::MessagePublish)
        && !apply_exhook_message_publish(broker, hs, &mut pkt, write_buf).await
    {
        return true;
    }

    if let Err(rc) = dispatch_authorized_publish(broker, hs, pkt, write_buf) {
        if hs.version.is_v5() {
            encode_disconnect(rc, hs.version, write_buf);
        }
        return false;
    }
    true
}

async fn authorize_publish_async(broker: &Broker, hs: &HandshakeSession, topic: &str) -> bool {
    if broker.exhook.has_hook(HookPoint::ClientAuthorize) {
        let ci = hook_client_info(broker, &hs.sec_ctx);
        if let Some(allow) = broker
            .exhook
            .on_client_authorize(ci, HookAuthzAction::Publish, topic)
            .await
        {
            return allow;
        }
    }
    broker
        .security
        .authorize_async(&hs.sec_ctx, AclAction::Publish, topic)
        .await
}

async fn apply_exhook_message_publish(
    broker: &Broker,
    hs: &HandshakeSession,
    pkt: &mut PublishPacket,
    write_buf: &mut BytesMut,
) -> bool {
    let hm = HookMessage {
        node: broker.cluster.config.node_id.clone(),
        qos: pkt.qos.as_u8(),
        from: hs.sec_ctx.client_id.clone(),
        topic: pkt.topic.as_str().to_string(),
        payload: pkt.payload.to_vec(),
        retain: pkt.retain,
        timestamp: now_epoch_ms(),
        ..Default::default()
    };
    match broker.exhook.on_message_publish(hm).await {
        None => {
            encode_publish_ack(
                pkt.qos,
                pkt.packet_id,
                ReasonCode::Success,
                hs.version,
                write_buf,
            );
            broker
                .metrics
                .messages_dropped
                .fetch_add(1, Ordering::Relaxed);
            false
        }
        Some(modified) => {
            pkt.topic = MqttStr::from(modified.topic);
            pkt.payload = Bytes::from(modified.payload);
            pkt.qos = QoS::from_u8(modified.qos).unwrap_or(pkt.qos);
            pkt.retain = modified.retain;
            true
        }
    }
}

#[inline]
fn dispatch_authorized_publish(
    broker: &Broker,
    hs: &mut HandshakeSession,
    pkt: PublishPacket,
    write_buf: &mut BytesMut,
) -> Result<(), ReasonCode> {
    let mk_msg = |p: PublishPacket, sid: u64| {
        Arc::new(Message {
            topic: p.topic,
            payload: p.payload,
            qos: p.qos,
            retain: p.retain,
            sender_session_id: sid,
            properties: p.properties,
            created_at: Instant::now(),
        })
    };
    match pkt.qos {
        QoS::AtMostOnce => {
            let msg = mk_msg(pkt, hs.session.id);
            broker.publish_from_client_checked(
                msg,
                &hs.sec_ctx.client_id,
                hs.sec_ctx.username.as_deref(),
            )?;
        }
        QoS::AtLeastOnce => {
            let pid = pkt.packet_id.ok_or(ReasonCode::ProtocolError)?;
            let msg = mk_msg(pkt, hs.session.id);
            let res = broker.publish_from_client_checked(
                msg,
                &hs.sec_ctx.client_id,
                hs.sec_ctx.username.as_deref(),
            )?;
            let rc = pub_ack_reason(broker, hs.version.is_v5(), res.delivered);
            encode_packet(
                &Packet::PubAck(PubAckPacket {
                    packet_id: pid,
                    reason_code: rc,
                    properties: None,
                }),
                hs.version,
                write_buf,
            );
            broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
        }
        QoS::ExactlyOnce => {
            let pid = pkt.packet_id.ok_or(ReasonCode::ProtocolError)?;
            let rc = if hs.session.on_inbound_qos2_publish(pid) {
                let store = broker
                    .durable_sessions
                    .as_ref()
                    .filter(|_| hs.session.is_durable());
                if let Some(ds) = store {
                    if let Err(err) = ds.save_inbound_qos2(hs.session.client_id.as_str(), pid) {
                        tracing::warn!(%err, pid, "Cannot persist inbound QoS 2 packet");
                        hs.session.on_inbound_pubrel(pid);
                        return Err(ReasonCode::ImplementationSpecificError);
                    }
                }
                let msg = mk_msg(pkt, hs.session.id);
                let res = match broker.publish_from_client_checked(
                    msg,
                    &hs.sec_ctx.client_id,
                    hs.sec_ctx.username.as_deref(),
                ) {
                    Ok(res) => res,
                    Err(rc) => {
                        if let Some(ds) = store {
                            let _ = ds.clear_inbound_qos2(hs.session.client_id.as_str(), pid);
                        }
                        hs.session.on_inbound_pubrel(pid);
                        return Err(rc);
                    }
                };
                pub_ack_reason(broker, hs.version.is_v5(), res.delivered)
            } else {
                ReasonCode::Success
            };
            encode_packet(
                &Packet::PubRec(PubRecPacket {
                    packet_id: pid,
                    reason_code: rc,
                    properties: None,
                }),
                hs.version,
                write_buf,
            );
            broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

#[inline]
fn pub_ack_reason(broker: &Broker, is_v5: bool, delivered: usize) -> ReasonCode {
    if is_v5 && delivered == 0 && !broker.cluster.routes.has_remote_routes() {
        ReasonCode::NoMatchingSubscribers
    } else {
        ReasonCode::Success
    }
}

#[inline]
fn resolve_publish_topic(
    broker: &Broker,
    pkt: &mut PublishPacket,
    inbound_topic_aliases: &mut AHashMap<u16, MqttStr>,
) -> Result<MqttStr, ReasonCode> {
    let resolved = if let Some(alias) = pkt.properties.as_deref().and_then(|p| p.topic_alias) {
        if alias == 0 || alias > broker.config.topic_alias_maximum {
            return Err(ReasonCode::TopicAliasInvalid);
        }
        if pkt.topic.is_empty() {
            inbound_topic_aliases
                .get(&alias)
                .cloned()
                .ok_or(ReasonCode::ProtocolError)?
        } else {
            if !is_valid_topic_name(pkt.topic.as_str()) {
                return Err(ReasonCode::TopicNameInvalid);
            }
            inbound_topic_aliases.insert(alias, pkt.topic.clone());
            pkt.topic.clone()
        }
    } else {
        if !is_valid_topic_name(pkt.topic.as_str()) {
            return Err(ReasonCode::TopicNameInvalid);
        }
        pkt.topic.clone()
    };
    if let Some(props) = pkt.properties.as_deref_mut() {
        props.topic_alias = None;
    }
    Ok(resolved)
}
