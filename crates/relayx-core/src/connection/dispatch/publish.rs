//! Inbound MQTT `PUBLISH` rate limiting, topic alias resolution, AuthZ, ExHook, and routing.

use super::{encode_disconnect, encode_publish_ack, hook_client_info};
use crate::broker::{Broker, PublishError};
use crate::cm::now_epoch_ms;
use crate::connection::handshake::HandshakeSession;
use crate::file_transfer::{handle_file_transfer_publish, parse_file_topic, scope_file_command};
use crate::router::Message;
use ahash::AHashMap;
use bytes::{Bytes, BytesMut};
use relayx_exhook::{HookAuthzAction, HookMessage, HookPoint};
use relayx_proto::{
    is_valid_topic_name, parse_delayed_topic, MqttStr, PublishPacket, QoS, ReasonCode,
};
use relayx_security::{AclAction, ClientSecurityCtx, MountpointEngine};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

/// The wrapper is broker scheduling metadata, never the ACL resource.
pub(in crate::connection) fn authorization_topic(topic: &str) -> &str {
    parse_delayed_topic(topic).map_or(topic, |(_, target)| target)
}

pub(in crate::connection) fn prepare_publish_topic(
    broker: &Broker,
    ctx: &ClientSecurityCtx,
    prefix: &str,
    topic: MqttStr,
    will: bool,
) -> Result<MqttStr, ReasonCode> {
    // Both entry points already validated the wire topic.
    if prefix.is_empty() && !topic.starts_with('$') && !broker.security.topic_rewrite.has_rules() {
        return Ok(topic);
    }
    let rewritten = super::rewrite_topic(broker, ctx, AclAction::Publish, topic);
    let delayed = parse_delayed_topic(&rewritten);
    if rewritten.starts_with("$delayed/") && delayed.is_none() {
        return Err(ReasonCode::TopicNameInvalid);
    }
    let target = delayed.map_or(rewritten.as_str(), |(_, target)| target);
    let restricted = |name: &str| {
        (!ctx.is_superuser && name.starts_with("$SYS/"))
            || ((will || (delayed.is_some() && !ctx.is_superuser)) && name.starts_with("$file/"))
    };
    if restricted(target) {
        return Err(ReasonCode::NotAuthorized);
    }
    let command = broker.file_transfer.is_enabled()
        && delayed.is_none()
        && parse_file_topic(target).is_some();
    let topic = if prefix.is_empty() || command {
        rewritten
    } else {
        let mounted = MountpointEngine::mount(prefix, target);
        if restricted(&mounted) || mounted.starts_with("$delayed/") {
            return Err(ReasonCode::NotAuthorized);
        }
        match delayed {
            Some((secs, _)) => MqttStr::from(format!("$delayed/{secs}/{mounted}")),
            None => MqttStr::from(mounted),
        }
    };
    if !is_valid_topic_name(&topic) {
        return Err(ReasonCode::TopicNameInvalid);
    }
    Ok(topic)
}

pub(super) enum RateLimitDecision {
    Allow,
    Drop,
    Close,
}

#[inline]
pub(super) fn check_publish_rate_limits(
    broker: &Broker,
    hs: &mut HandshakeSession,
    pkt: &PublishPacket,
    write_buf: &mut BytesMut,
) -> RateLimitDecision {
    let limiter = &broker.security.rate_limiter.client;
    if hs.msg_limiter.as_mut().is_some_and(|lim| !lim.allow())
        || (limiter.is_enabled()
            && !limiter
                .check_publish(&hs.sec_ctx.client_id, 1, pkt.payload.len() as u64)
                .is_allowed())
        || hs.session.namespace().is_some_and(|ns| {
            broker
                .security
                .namespaces
                .check_publish_rate(ns, pkt.payload.len())
                .is_err()
        })
    {
        return reject_rate_limited_publish(broker, hs, pkt, write_buf);
    }
    RateLimitDecision::Allow
}

#[cold]
fn reject_rate_limited_publish(
    broker: &Broker,
    hs: &HandshakeSession,
    pkt: &PublishPacket,
    write_buf: &mut BytesMut,
) -> RateLimitDecision {
    broker
        .metrics
        .messages_dropped
        .fetch_add(1, Ordering::Relaxed);
    if pkt.qos == QoS::AtMostOnce {
        return RateLimitDecision::Drop;
    }
    if !hs.version.is_v5() {
        return RateLimitDecision::Close;
    }
    encode_publish_ack(
        pkt.qos,
        pkt.packet_id,
        ReasonCode::QuotaExceeded,
        hs.version,
        write_buf,
    );
    broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
    RateLimitDecision::Drop
}

#[inline]
pub(super) fn handle_publish(
    broker: &Broker,
    hs: &mut HandshakeSession,
    pkt: PublishPacket,
    write_buf: &mut BytesMut,
) -> Result<(), ReasonCode> {
    if !broker.security.authorize(
        &hs.sec_ctx,
        AclAction::Publish,
        authorization_topic(&pkt.topic),
    ) {
        encode_publish_ack(
            pkt.qos,
            pkt.packet_id,
            ReasonCode::NotAuthorized,
            hs.version,
            write_buf,
        );
        return Ok(());
    }

    dispatch_authorized_publish(broker, hs, (pkt.qos, pkt.packet_id), pkt, write_buf)
}

pub(in crate::connection) async fn handle_publish_async_to_buf(
    broker: &Broker,
    hs: &mut HandshakeSession,
    pkt: PublishPacket,
    write_buf: &mut BytesMut,
) -> bool {
    let wire_qos = pkt.qos;
    let wire_pid = pkt.packet_id;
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

    let wire = (wire_qos, wire_pid);
    let result = if broker.exhook.has_hook(HookPoint::MessagePublish) {
        apply_exhook_message_publish(broker, hs, wire, pkt, write_buf).await
    } else {
        dispatch_async_publish(broker, hs, wire, pkt, write_buf).await
    };
    if let Err(rc) = result {
        if hs.version.is_v5() {
            encode_disconnect(rc, hs.version, write_buf);
        }
        return false;
    }
    true
}

async fn authorize_publish_async(broker: &Broker, hs: &HandshakeSession, topic: &str) -> bool {
    let target = authorization_topic(topic);
    let hook = exhook_publish_decision(broker, &hs.sec_ctx, target).await;
    // An ordinary PUBLISH may delegate authorization to ExHook. Scheduling
    // requires the local ACL too, even if the hook explicitly allowed it.
    match hook {
        Some(false) => false,
        Some(true) if !topic.starts_with("$delayed/") => true,
        _ => {
            broker
                .security
                .authorize_async(&hs.sec_ctx, AclAction::Publish, target)
                .await
        }
    }
}

pub(in crate::connection) async fn exhook_publish_decision(
    broker: &Broker,
    ctx: &ClientSecurityCtx,
    target: &str,
) -> Option<bool> {
    if !broker.exhook.has_hook(HookPoint::ClientAuthorize) {
        return None;
    }
    broker
        .exhook
        .on_client_authorize(
            hook_client_info(broker, ctx),
            HookAuthzAction::Publish,
            target,
        )
        .await
}

async fn apply_exhook_message_publish(
    broker: &Broker,
    hs: &mut HandshakeSession,
    (wire_qos, wire_pid): (QoS, Option<u16>),
    mut pkt: PublishPacket,
    write_buf: &mut BytesMut,
) -> Result<(), ReasonCode> {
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
    if let Some(modified) = broker.exhook.on_message_publish(hm).await {
        if is_valid_topic_name(&modified.topic)
            && modified
                .headers
                .iter()
                .all(|(k, v)| k.len() <= u16::MAX as usize && v.len() <= u16::MAX as usize)
        {
            if modified.topic != pkt.topic.as_str() {
                let prefix = hs.session.mountpoint.as_deref().unwrap_or_default();
                let raw = MountpointEngine::unmount(prefix, &modified.topic);
                pkt.topic = prepare_publish_topic(broker, &hs.sec_ctx, prefix, raw.into(), false)?;
                if !authorize_publish_async(broker, hs, &pkt.topic).await {
                    return Err(ReasonCode::NotAuthorized);
                }
            }
            pkt.payload = Bytes::from(modified.payload);
            pkt.qos = QoS::from_u8(modified.qos).unwrap_or(pkt.qos);
            pkt.retain = modified.retain;
            return dispatch_async_publish(broker, hs, (wire_qos, wire_pid), pkt, write_buf).await;
        }
    }
    broker
        .metrics
        .messages_dropped
        .fetch_add(1, Ordering::Relaxed);
    if wire_qos != QoS::AtMostOnce {
        let reason = if wire_qos == QoS::ExactlyOnce && hs.version.is_v5() {
            ReasonCode::ImplementationSpecificError
        } else {
            if let (QoS::ExactlyOnce, Some(pid)) = (wire_qos, wire_pid) {
                hs.session.track_inbound_qos2(pid)?;
            }
            ReasonCode::Success
        };
        encode_publish_ack(wire_qos, wire_pid, reason, hs.version, write_buf);
        broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

async fn dispatch_async_publish(
    broker: &Broker,
    hs: &mut HandshakeSession,
    wire: (QoS, Option<u16>),
    pkt: PublishPacket,
    write_buf: &mut BytesMut,
) -> Result<(), ReasonCode> {
    // ExHook can rewrite either into or out of the file command namespace.
    if !broker.file_transfer.is_enabled() || parse_file_topic(&pkt.topic).is_none() {
        return dispatch_authorized_publish(broker, hs, wire, pkt, write_buf);
    }
    let topic = scope_file_command(
        &pkt.topic,
        hs.session.mountpoint.as_deref().unwrap_or_default(),
    )?
    .unwrap_or(pkt.topic);
    let permit = broker
        .file_io_sem
        .clone()
        .acquire_owned()
        .await
        .expect("file semaphore open");
    if let (QoS::ExactlyOnce, Some(pid)) = wire {
        hs.session.track_inbound_qos2(pid)?;
    }
    let mgr = Arc::clone(&broker.file_transfer);
    let client_id = hs.session.client_id.clone();
    let payload = pkt.payload;
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        handle_file_transfer_publish(&mgr, &topic, &payload, Some(&client_id))
            .expect("parsed file command")
    })
    .await;
    broker
        .metrics
        .messages_received
        .fetch_add(1, Ordering::Relaxed);
    let outcome = match result {
        Ok(Ok(_)) => Ok(ReasonCode::Success),
        error => {
            tracing::warn!(?error, "File command failed");
            broker
                .metrics
                .messages_dropped
                .fetch_add(1, Ordering::Relaxed);
            Err(PublishError::RejectAck(
                ReasonCode::ImplementationSpecificError,
            ))
        }
    };
    finish_publish(broker, hs, wire, outcome, write_buf)
}

#[inline]
fn dispatch_authorized_publish(
    broker: &Broker,
    hs: &mut HandshakeSession,
    (wire_qos, wire_pid): (QoS, Option<u16>),
    pkt: PublishPacket,
    write_buf: &mut BytesMut,
) -> Result<(), ReasonCode> {
    let qos2_id = wire_pid.filter(|_| wire_qos == QoS::ExactlyOnce);
    if let Some(pid) = qos2_id {
        hs.session.track_inbound_qos2(pid)?;
    }
    let msg = Arc::new(Message {
        topic: pkt.topic,
        payload: pkt.payload,
        qos: pkt.qos,
        retain: pkt.retain,
        sender_session_id: hs.session.id,
        properties: pkt.properties,
        created_at: Instant::now(),
    });
    let result = broker
        .publish_from_client_checked(
            msg,
            &hs.sec_ctx.client_id,
            hs.sec_ctx.username.as_deref(),
            hs.sec_ctx.is_superuser,
        )
        .map(|res| pub_ack_reason(broker, hs.version.is_v5(), res.delivered));
    finish_publish(broker, hs, (wire_qos, wire_pid), result, write_buf)
}

#[inline]
fn finish_publish(
    broker: &Broker,
    hs: &mut HandshakeSession,
    (wire_qos, wire_pid): (QoS, Option<u16>),
    result: Result<ReasonCode, PublishError>,
    write_buf: &mut BytesMut,
) -> Result<(), ReasonCode> {
    let rc = match result {
        Ok(rc) => rc,
        Err(error) => {
            if let (QoS::ExactlyOnce, Some(pid)) = (wire_qos, wire_pid) {
                hs.session.on_inbound_pubrel(pid);
            }
            match error {
                PublishError::Disconnect(rc) => return Err(rc),
                PublishError::RejectAck(_) if wire_qos == QoS::AtMostOnce => return Ok(()),
                PublishError::RejectAck(rc) if hs.version.is_v5() => rc,
                PublishError::RejectAck(rc) => return Err(rc),
            }
        }
    };
    if wire_qos != QoS::AtMostOnce {
        encode_publish_ack(wire_qos, wire_pid, rc, hs.version, write_buf);
        broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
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
pub(super) fn resolve_publish_topic(
    topic_alias_maximum: u16,
    pkt: &mut PublishPacket,
    inbound_topic_aliases: &mut AHashMap<u16, MqttStr>,
) -> Result<MqttStr, ReasonCode> {
    let resolved = if let Some(alias) = pkt.properties.as_deref().and_then(|p| p.topic_alias) {
        if alias == 0 || alias > topic_alias_maximum {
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
            inbound_topic_aliases.insert(alias, pkt.topic.to_compact());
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
