//! Inbound MQTT `SUBSCRIBE` and `UNSUBSCRIBE` handling (sync fast path + async AuthZ/ExHook).

use super::{encode_disconnect, hook_client_info, rewrite_and_mount_topic};
use crate::broker::{Broker, StreamReplay};
use crate::connection::handshake::HandshakeSession;
use crate::router::{Delivery, DeliverySubIds, Message};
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
use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::Arc;

fn packet_over_quota(
    hs: &HandshakeSession,
    count: usize,
    limit: usize,
    write_buf: &mut BytesMut,
) -> bool {
    if limit == 0 || count <= limit {
        return false;
    }
    if hs.version.is_v5() {
        encode_disconnect(ReasonCode::QuotaExceeded, hs.version, write_buf);
    }
    true
}

pub(super) fn handle_subscribe_sync(
    broker: &Broker,
    hs: &mut HandshakeSession,
    sub: SubscribePacket,
    write_buf: &mut BytesMut,
    pending: &mut VecDeque<PendingReplay>,
) -> bool {
    let cfg = broker.config_snapshot();
    if packet_over_quota(
        hs,
        sub.filters.len(),
        cfg.max_subscriptions_per_packet,
        write_buf,
    ) {
        return false;
    }
    let mut return_codes = Vec::with_capacity(sub.filters.len());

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
            pending,
            sub_props,
            max_subscriptions: cfg.max_subscriptions,
        };
        if !apply_authorized_subscription(
            broker, hs, &filter, eff_filter, is_shared, opts, &mut out,
        ) {
            return false;
        }
    }

    finish_subscribe_ack(broker, hs, sub.packet_id, return_codes, write_buf);
    true
}

pub(in crate::connection) async fn handle_subscribe_async_to_buf(
    broker: &Broker,
    hs: &mut HandshakeSession,
    sub: SubscribePacket,
    write_buf: &mut BytesMut,
    pending: &mut VecDeque<PendingReplay>,
) -> bool {
    let cfg = broker.config_snapshot();
    if packet_over_quota(
        hs,
        sub.filters.len(),
        cfg.max_subscriptions_per_packet,
        write_buf,
    ) {
        return false;
    }
    let mut return_codes = Vec::with_capacity(sub.filters.len());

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
        if !authorize_subscribe_async(broker, &hs.sec_ctx, raw_topic, false).await {
            return_codes.push(ReasonCode::NotAuthorized);
            continue;
        }
        let mut out = SubApplyOut {
            write_buf,
            return_codes: &mut return_codes,
            pending,
            sub_props,
            max_subscriptions: cfg.max_subscriptions,
        };
        if !apply_authorized_subscription(
            broker, hs, &filter, eff_filter, is_shared, opts, &mut out,
        ) {
            return false;
        }
    }

    finish_subscribe_ack(broker, hs, sub.packet_id, return_codes, write_buf);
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

/// Return the routing filter, ACL topic and shared flag after removing MQTT wrappers.
pub(in crate::connection) fn parse_filter_parts(filter: &str) -> (&str, &str, bool) {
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

/// Automatic subscriptions require local ACL approval even if ExHook explicitly allows them.
pub(in crate::connection) async fn authorize_subscribe_async(
    broker: &Broker,
    ctx: &ClientSecurityCtx,
    raw_topic: &str,
    require_local_acl: bool,
) -> bool {
    if broker.exhook.has_hook(HookPoint::ClientAuthorize) {
        let ci = hook_client_info(broker, ctx);
        if let Some(allow) = broker
            .exhook
            .on_client_authorize(ci, HookAuthzAction::Subscribe, raw_topic)
            .await
        {
            if !allow || !require_local_acl {
                return allow;
            }
        }
    }
    broker
        .security
        .authorize_async(ctx, AclAction::Subscribe, raw_topic)
        .await
}

struct SubApplyOut<'a> {
    max_subscriptions: usize,
    write_buf: &'a mut BytesMut,
    return_codes: &'a mut Vec<ReasonCode>,
    pending: &'a mut VecDeque<PendingReplay>,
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
    if !existed
        && out.max_subscriptions > 0
        && hs.session.subscriptions.len() >= out.max_subscriptions
    {
        out.return_codes.push(ReasonCode::QuotaExceeded);
        return true;
    }
    let stream = parse_stream_topic(filter.as_str());
    let replay_retained = stream.is_none()
        && !is_shared
        && !broker.retainer.is_empty()
        && (opts.retain_handling == 0 || (opts.retain_handling == 1 && !existed));
    if (stream.is_some() || replay_retained) && out.pending.len() >= MAX_PENDING_REPLAYS {
        out.return_codes.push(ReasonCode::QuotaExceeded);
        return true;
    }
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
    hs.session.subscriptions.insert(filter.to_compact(), opts);
    out.return_codes.push(ReasonCode::from_qos(opts.qos));
    observe_subscribe(broker, &hs.sec_ctx, filter, opts.qos.as_u8());

    if let Some(sname) = stream {
        if let Some(cursor) = broker.stream_replay(sname, opts, out.sub_props) {
            out.pending.push_back(PendingReplay::Stream(cursor));
        }
    } else if replay_retained {
        out.pending.push_back(PendingReplay::Retained {
            filter: MqttStr::from(eff_filter),
            opts,
            messages: None,
        });
    }
    true
}

// A client can pipeline SUBSCRIBEs without ever releasing its receive window.
// Only materialize matches for the front cursor.
const MAX_PENDING_REPLAYS: usize = 256;

pub(in crate::connection) enum PendingReplay {
    Retained {
        filter: MqttStr,
        opts: SubOptions,
        messages: Option<std::vec::IntoIter<Arc<Message>>>,
    },
    Stream(StreamReplay),
}

impl PendingReplay {
    pub(in crate::connection) fn can_send(&self, session: &crate::session::Session) -> bool {
        let opts = match self {
            Self::Retained { opts, .. } => opts,
            Self::Stream(cursor) => &cursor.opts,
        };
        session.can_send_replay(opts.qos)
    }

    fn next(&mut self, broker: &Broker) -> Option<SessionDelivery> {
        match self {
            Self::Stream(cursor) => cursor.next_delivery(broker),
            Self::Retained {
                filter,
                opts,
                messages,
            } => {
                let batch = messages
                    .get_or_insert_with(|| broker.retainer.match_filter(filter).into_iter());
                let msg = batch.next()?;
                Some(
                    Delivery {
                        queue_lease: None,
                        qos: msg.qos.min_qos(opts.qos),
                        retain: true,
                        sub_ids: DeliverySubIds::from_option(opts.sub_id),
                        msg,
                    }
                    .into(),
                )
            }
        }
    }

    async fn next_async(&mut self, broker: &Broker) -> Option<SessionDelivery> {
        match self {
            Self::Stream(cursor) => cursor.next_delivery_async(broker).await,
            Self::Retained { .. } => self.next(broker),
        }
    }

    fn done(&self) -> bool {
        match self {
            Self::Retained { messages, .. } => {
                messages.as_ref().is_some_and(|batch| batch.len() == 0)
            }
            Self::Stream(cursor) => cursor.is_done(),
        }
    }
}

pub(in crate::connection) fn pump_replays(
    broker: &Broker,
    hs: &mut HandshakeSession,
    pending: &mut VecDeque<PendingReplay>,
    write_buf: &mut BytesMut,
) -> u64 {
    let mut count = 0;
    // Count attempts too, so expired or oversized records cannot monopolize the loop.
    for _ in 0..64 {
        let Some(cursor) = pending.front_mut() else {
            break;
        };
        if write_buf.len() >= hs.session.drain_byte_cap || !cursor.can_send(&hs.session) {
            break;
        }
        let Some(item) = cursor.next(broker) else {
            pending.pop_front();
            continue;
        };
        hs.session.send_subscription_delivery(
            item,
            hs.version,
            hs.client_max_packet_size,
            write_buf,
            broker,
        );
        count += 1;
        if cursor.done() {
            pending.pop_front();
        }
    }
    count
}

pub(in crate::connection) async fn pump_replays_async(
    broker: &Broker,
    hs: &mut HandshakeSession,
    pending: &mut VecDeque<PendingReplay>,
    write_buf: &mut BytesMut,
) -> u64 {
    let mut count = 0;
    for _ in 0..64 {
        let Some(cursor) = pending.front_mut() else {
            break;
        };
        if write_buf.len() >= hs.session.drain_byte_cap || !cursor.can_send(&hs.session) {
            break;
        }
        let Some(item) = cursor.next_async(broker).await else {
            pending.pop_front();
            continue;
        };
        hs.session.send_subscription_delivery(
            item,
            hs.version,
            hs.client_max_packet_size,
            write_buf,
            broker,
        );
        count += 1;
        if cursor.done() {
            pending.pop_front();
        }
    }
    count
}

fn finish_subscribe_ack(
    broker: &Broker,
    hs: &mut HandshakeSession,
    packet_id: u16,
    return_codes: Vec<ReasonCode>,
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
        broker.spawn_exhook_notification(|exhook| {
            let ci = hook_client_info(broker, sec_ctx);
            let tf = HookTopicFilter {
                name: filter.as_str().to_string(),
                qos,
            };
            async move {
                exhook.on_session_subscribed(ci, vec![tf]).await;
            }
        });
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
        broker.spawn_exhook_notification(|exhook| {
            let ci = hook_client_info(broker, sec_ctx);
            let tf = HookTopicFilter {
                name: filter.as_str().to_string(),
                qos: 0,
            };
            async move {
                exhook.on_session_unsubscribed(ci, vec![tf]).await;
            }
        });
    }
}
