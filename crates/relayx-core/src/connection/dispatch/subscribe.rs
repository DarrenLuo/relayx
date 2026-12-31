//! Inbound MQTT `SUBSCRIBE` and `UNSUBSCRIBE` handling (sync fast path + async AuthZ/ExHook).

use super::{encode_disconnect, hook_client_info, rewrite_and_mount_topic};
use crate::broker::Broker;
use crate::connection::handshake::HandshakeSession;
use crate::router::{Delivery, DeliverySubIds};
use crate::session::SessionDelivery;
use crate::trace::TraceRecord;
use bytes::BytesMut;
use relayx_cluster::parse_stream_topic;
use relayx_exhook::{HookAuthzAction, HookPoint, HookTopicFilter};
use relayx_proto::{
    encode_packet, is_valid_topic_filter, parse_exclusive_filter, parse_shared_filter, MqttStr,
    Packet, ParsedFilter, ReasonCode, SubAckPacket, SubOptions, SubscribePacket,
    SubscribeProperties, UnsubAckPacket, UnsubscribePacket,
};
use relayx_security::{AclAction, ClientSecurityCtx};
use std::sync::atomic::Ordering;
use std::sync::Arc;

pub(super) fn handle_subscribe_sync(
    broker: &Broker,
    hs: &mut HandshakeSession,
    sub: SubscribePacket,
    write_buf: &mut BytesMut,
) -> bool {
    let mut return_codes = Vec::with_capacity(sub.filters.len());
    let mut retained_to_send: Vec<SessionDelivery> = Vec::new();

    let sub_props = sub.properties.as_deref();
    for (raw_filter, opts) in sub.filters {
        if !is_valid_topic_filter(raw_filter.as_str()) {
            return_codes.push(ReasonCode::TopicFilterInvalid);
            continue;
        }
        let filter = rewrite_and_mount_topic(
            broker,
            &hs.session,
            &hs.sec_ctx,
            AclAction::Subscribe,
            raw_filter,
        );
        if !is_valid_topic_filter(filter.as_str()) {
            return_codes.push(ReasonCode::TopicFilterInvalid);
            continue;
        }
        let (eff_filter, raw_topic, is_shared) = parse_filter_parts(filter.as_str());
        if !broker
            .security
            .authorize(&hs.sec_ctx, AclAction::Subscribe, raw_topic)
        {
            return_codes.push(ReasonCode::NotAuthorized);
            continue;
        }
        let mut out = SubApplyOut {
            write_buf,
            return_codes: &mut return_codes,
            retained: &mut retained_to_send,
            sub_props,
        };
        if !apply_authorized_subscription(
            broker, hs, &filter, eff_filter, is_shared, opts, &mut out,
        ) {
            return false;
        }
    }

    finish_subscribe_ack(
        broker,
        hs,
        sub.packet_id,
        return_codes,
        retained_to_send,
        write_buf,
    );
    true
}

pub(in crate::connection) async fn handle_subscribe_async_to_buf(
    broker: &Broker,
    hs: &mut HandshakeSession,
    sub: SubscribePacket,
    write_buf: &mut BytesMut,
) -> bool {
    let mut return_codes = Vec::with_capacity(sub.filters.len());
    let mut retained_to_send: Vec<SessionDelivery> = Vec::new();

    let sub_props = sub.properties.as_deref();
    for (raw_filter, opts) in sub.filters {
        if !is_valid_topic_filter(raw_filter.as_str()) {
            return_codes.push(ReasonCode::TopicFilterInvalid);
            continue;
        }
        let filter = rewrite_and_mount_topic(
            broker,
            &hs.session,
            &hs.sec_ctx,
            AclAction::Subscribe,
            raw_filter,
        );
        if !is_valid_topic_filter(filter.as_str()) {
            return_codes.push(ReasonCode::TopicFilterInvalid);
            continue;
        }
        let (eff_filter, raw_topic, is_shared) = parse_filter_parts(filter.as_str());
        if !authorize_subscribe_async(broker, hs, raw_topic).await {
            return_codes.push(ReasonCode::NotAuthorized);
            continue;
        }
        let mut out = SubApplyOut {
            write_buf,
            return_codes: &mut return_codes,
            retained: &mut retained_to_send,
            sub_props,
        };
        if !apply_authorized_subscription(
            broker, hs, &filter, eff_filter, is_shared, opts, &mut out,
        ) {
            return false;
        }
    }

    finish_subscribe_ack(
        broker,
        hs,
        sub.packet_id,
        return_codes,
        retained_to_send,
        write_buf,
    );
    true
}

pub(super) fn handle_unsubscribe_sync(
    broker: &Broker,
    hs: &mut HandshakeSession,
    unsub: UnsubscribePacket,
    write_buf: &mut BytesMut,
) {
    let mut reason_codes = Vec::with_capacity(unsub.filters.len());
    for raw_filter in unsub.filters {
        let filter = rewrite_and_mount_topic(
            broker,
            &hs.session,
            &hs.sec_ctx,
            AclAction::Subscribe,
            raw_filter,
        );
        if hs.session.subscriptions.remove(&filter).is_some() {
            broker.unsubscribe_client(&hs.session.client_id, filter.as_str(), hs.session.id);
            reason_codes.push(ReasonCode::Success);
            observe_unsubscribe(broker, &hs.sec_ctx, &filter);
        } else {
            reason_codes.push(ReasonCode::NoSubscriptionExisted);
        }
    }
    encode_packet(
        &Packet::UnsubAck(UnsubAckPacket {
            packet_id: unsub.packet_id,
            reason_codes,
            properties: None,
        }),
        hs.version,
        write_buf,
    );
    broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
}

fn parse_filter_parts(filter: &str) -> (&str, &str, bool) {
    let eff = parse_exclusive_filter(filter).unwrap_or(filter);
    let parsed = parse_shared_filter(eff);
    let raw_topic = match parsed {
        Some(ParsedFilter::Shared { filter: f, .. }) => f,
        Some(ParsedFilter::Regular(f)) => f,
        None => eff,
    };
    let is_shared = matches!(parsed, Some(ParsedFilter::Shared { .. }));
    (eff, raw_topic, is_shared)
}

async fn authorize_subscribe_async(
    broker: &Broker,
    hs: &HandshakeSession,
    raw_topic: &str,
) -> bool {
    if broker.exhook.has_hook(HookPoint::ClientAuthorize) {
        let ci = hook_client_info(broker, &hs.sec_ctx);
        if let Some(allow) = broker
            .exhook
            .on_client_authorize(ci, HookAuthzAction::Subscribe, raw_topic)
            .await
        {
            return allow;
        }
    }
    broker
        .security
        .authorize_async(&hs.sec_ctx, AclAction::Subscribe, raw_topic)
        .await
}

struct SubApplyOut<'a> {
    write_buf: &'a mut BytesMut,
    return_codes: &'a mut Vec<ReasonCode>,
    retained: &'a mut Vec<SessionDelivery>,
    sub_props: Option<&'a SubscribeProperties>,
}

fn apply_authorized_subscription(
    broker: &Broker,
    hs: &mut HandshakeSession,
    filter: &MqttStr,
    eff_filter: &str,
    is_shared: bool,
    opts: SubOptions,
    out: &mut SubApplyOut<'_>,
) -> bool {
    if hs.version.is_v5() && is_shared && opts.no_local {
        encode_disconnect(ReasonCode::ProtocolError, hs.version, out.write_buf);
        return false;
    }

    let existed = hs.session.subscriptions.contains_key(filter);
    if let Err(rc) = broker.subscribe_client(
        &hs.session.client_id,
        filter,
        hs.session.id,
        opts,
        hs.session.tx.clone(),
    ) {
        out.return_codes.push(rc);
        return true;
    }
    hs.session.subscriptions.insert(filter.clone(), opts);
    out.return_codes.push(ReasonCode::from_qos(opts.qos));
    observe_subscribe(broker, &hs.sec_ctx, filter, opts.qos.as_u8());

    if let Some(sname) = parse_stream_topic(filter.as_str()) {
        out.retained
            .extend(broker.collect_stream_replay_deliveries(sname, opts, out.sub_props));
        return true;
    }

    if !is_shared
        && !broker.retainer.is_empty()
        && (opts.retain_handling == 0 || (opts.retain_handling == 1 && !existed))
    {
        for msg in broker.retainer.match_filter(eff_filter) {
            out.retained.push(
                Delivery {
                    queue_lease: None,
                    qos: msg.qos.min_qos(opts.qos),
                    retain: true,
                    sub_ids: DeliverySubIds::from_option(opts.sub_id),
                    msg,
                }
                .into(),
            );
        }
    }
    true
}

fn finish_subscribe_ack(
    broker: &Broker,
    hs: &mut HandshakeSession,
    packet_id: u16,
    return_codes: Vec<ReasonCode>,
    retained_to_send: Vec<SessionDelivery>,
    write_buf: &mut BytesMut,
) {
    encode_packet(
        &Packet::SubAck(SubAckPacket {
            packet_id,
            return_codes,
            properties: None,
        }),
        hs.version,
        write_buf,
    );
    broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);

    for delivery in retained_to_send {
        hs.session.send_subscription_delivery(
            delivery,
            hs.version,
            hs.client_max_packet_size,
            write_buf,
            broker,
        );
    }
}

fn observe_subscribe(broker: &Broker, sec_ctx: &ClientSecurityCtx, filter: &MqttStr, qos: u8) {
    if broker.trace.is_active() {
        broker.trace.record(TraceRecord {
            clientid: &sec_ctx.client_id,
            peer_ip: Some(&sec_ctx.peer_ip),
            topic: Some(filter.as_str()),
            event: "packet.subscribe",
            qos: Some(qos),
            payload: None,
            detail: None,
        });
    }
    if broker.exhook.has_hook(HookPoint::SessionSubscribed) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let exhook = Arc::clone(&broker.exhook);
            let ci = hook_client_info(broker, sec_ctx);
            let tf = HookTopicFilter {
                name: filter.as_str().to_string(),
                qos,
            };
            handle.spawn(async move {
                exhook.on_session_subscribed(ci, vec![tf]).await;
            });
        }
    }
}

fn observe_unsubscribe(broker: &Broker, sec_ctx: &ClientSecurityCtx, filter: &MqttStr) {
    if broker.trace.is_active() {
        broker.trace.record(TraceRecord {
            clientid: &sec_ctx.client_id,
            peer_ip: Some(&sec_ctx.peer_ip),
            topic: Some(filter.as_str()),
            event: "packet.unsubscribe",
            qos: None,
            payload: None,
            detail: None,
        });
    }
    if broker.exhook.has_hook(HookPoint::SessionUnsubscribed) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let exhook = Arc::clone(&broker.exhook);
            let ci = hook_client_info(broker, sec_ctx);
            let tf = HookTopicFilter {
                name: filter.as_str().to_string(),
                qos: 0,
            };
            handle.spawn(async move {
                exhook.on_session_unsubscribed(ci, vec![tf]).await;
            });
        }
    }
}
