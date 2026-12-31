//! MQTT Queues (`$q/{name}`) and MQTT Streams (`$s/{name}`) broker publish/subscribe wiring.
//!
//! Delegates durable storage, lease management, DLQ routing, and `O(log N + K)` stream replay
//! to [`relayx_cluster::MessageQueueManager`] and [`relayx_cluster::StreamManager`],
//! guarded by ~1ns atomic fast-path checks so plain MQTT routing pays zero overhead.

use super::{Broker, PublishOrigin, RuleEvalPolicy};
use crate::router::{Delivery, DeliverySubIds, DispatchResult, Message, SessionId};
use crate::session::{SessionDelivery, StreamOffset};
use ahash::RandomState;
use bytes::Bytes;
use dashmap::{DashMap, DashSet};
use relayx_cluster::{
    parse_queue_topic, parse_stream_topic, NackOutcome, QueueLease, QueueMessage, ReplayCursor,
    StreamRecord,
};
use relayx_proto::{MqttStr, PublishProperties, QoS, SubOptions, SubscribeProperties};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;

const DEFAULT_QUEUE_LEASE_MS: u64 = 30_000;
const DEFAULT_STREAM_REPLAY_LIMIT: usize = 512;
const MAX_STREAM_REPLAY_LIMIT: usize = 4_096;
const MAX_DISPATCH_BURST: usize = 256;

const PROP_QUEUE_NAME: &str = "x-queue-name";
const PROP_QUEUE_MSG_ID: &str = "x-queue-msg-id";
const PROP_QUEUE_DELIVERY_COUNT: &str = "x-queue-delivery-count";
const PROP_QUEUE_ORIGIN_TOPIC: &str = "x-queue-origin-topic";

const PROP_STREAM_NAME: &str = "x-stream-name";
const PROP_STREAM_OFFSET: &str = "x-stream-offset";
const PROP_STREAM_TIMESTAMP_MS: &str = "x-stream-timestamp-ms";
const PROP_STREAM_ORIGIN_TOPIC: &str = "x-stream-origin-topic";

#[derive(Clone)]
struct QueueConsumerEntry {
    client_id: MqttStr,
    session_id: SessionId,
    opts: SubOptions,
    tx: mpsc::Sender<Delivery>,
}

/// Active `$q/{name}` MQTT consumer registry owned by [`Broker`].
pub(super) struct MqStreamBridge {
    queue_consumers: DashMap<String, Vec<QueueConsumerEntry>, RandomState>,
    dispatch_scheduled: DashSet<String, RandomState>,
}

impl Default for MqStreamBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl MqStreamBridge {
    pub(super) fn new() -> Self {
        Self {
            queue_consumers: DashMap::with_hasher(RandomState::new()),
            dispatch_scheduled: DashSet::with_hasher(RandomState::new()),
        }
    }

    pub(super) fn register_queue_consumer(
        &self,
        queue: &str,
        client_id: &MqttStr,
        session_id: SessionId,
        opts: SubOptions,
        tx: mpsc::Sender<Delivery>,
    ) -> bool {
        let mut list = self.queue_consumers.entry(queue.to_string()).or_default();
        if let Some(existing) = list.iter_mut().find(|c| c.session_id == session_id) {
            existing.opts = opts;
            existing.tx = tx;
            false
        } else {
            list.push(QueueConsumerEntry {
                client_id: client_id.clone(),
                session_id,
                opts,
                tx,
            });
            true
        }
    }

    pub(super) fn remove_queue_consumer(&self, queue: &str, session_id: SessionId) -> bool {
        let mut removed = false;
        let mut empty = false;
        if let Some(mut list) = self.queue_consumers.get_mut(queue) {
            let before = list.len();
            list.retain(|c| c.session_id != session_id);
            removed = list.len() < before;
            empty = list.is_empty();
        }
        if empty {
            self.queue_consumers
                .remove_if(queue, |_, list| list.is_empty());
        }
        removed
    }

    pub(super) fn remove_client_consumers(&self, client_id: &str) {
        let mut empty_queues = Vec::new();
        for mut entry in self.queue_consumers.iter_mut() {
            entry
                .value_mut()
                .retain(|c| c.client_id.as_str() != client_id);
            if entry.value().is_empty() {
                empty_queues.push(entry.key().clone());
            }
        }
        for q in empty_queues {
            self.queue_consumers
                .remove_if(&q, |_, list| list.is_empty());
        }
    }

    fn snapshot_consumers(&self, queue: &str) -> Vec<QueueConsumerEntry> {
        self.queue_consumers
            .get(queue)
            .map(|v| v.value().clone())
            .unwrap_or_default()
    }
}

pub(super) fn wire_mq_dlq_callback(broker: &Arc<Broker>) {
    let weak = Arc::downgrade(broker);
    broker
        .cluster
        .mq
        .set_dlq_callback(Arc::new(move |dlq_topic: &str, qmsg: &QueueMessage| {
            let Some(b) = weak.upgrade() else {
                return;
            };
            let mut user_properties = vec![
                (
                    MqttStr::from(PROP_QUEUE_NAME),
                    MqttStr::from(qmsg.queue.clone()),
                ),
                (
                    MqttStr::from(PROP_QUEUE_MSG_ID),
                    MqttStr::from(qmsg.msg_id.to_string()),
                ),
                (
                    MqttStr::from(PROP_QUEUE_ORIGIN_TOPIC),
                    MqttStr::from(qmsg.topic.clone()),
                ),
                (
                    MqttStr::from("x-queue-retries"),
                    MqttStr::from(qmsg.retries.to_string()),
                ),
            ];
            for (k, v) in &qmsg.props {
                user_properties.push((MqttStr::from(k.clone()), MqttStr::from(v.clone())));
            }
            let msg = Arc::new(Message {
                topic: MqttStr::from(dlq_topic.to_string()),
                payload: Bytes::from(qmsg.payload.clone()),
                qos: QoS::from_u8(qmsg.qos).unwrap_or(QoS::AtMostOnce),
                retain: false,
                sender_session_id: 0,
                properties: Some(Box::new(PublishProperties {
                    user_properties,
                    ..Default::default()
                })),
                created_at: Instant::now(),
            });
            b.publish_with_options(
                msg,
                Some("mq_dlq"),
                None,
                PublishOrigin::Local,
                RuleEvalPolicy::Evaluate,
            );
        }));
}

impl Broker {
    /// Intercept direct publishes to `$q/{name}` or `$s/{name}`.
    #[cold]
    pub(super) fn try_intercept_mq_or_stream_publish(
        &self,
        msg: &Message,
    ) -> Option<DispatchResult> {
        if let Some(qname) = parse_queue_topic(msg.topic.as_str()) {
            return Some(self.handle_direct_queue_publish(msg, qname));
        }
        if let Some(sname) = parse_stream_topic(msg.topic.as_str()) {
            return Some(self.handle_direct_stream_publish(msg, sname));
        }
        None
    }

    fn handle_direct_queue_publish(&self, msg: &Message, qname: &str) -> DispatchResult {
        self.metrics
            .messages_received
            .fetch_add(1, Ordering::Relaxed);
        let props = extract_user_props(msg);
        let matched = self.cluster.mq.enqueue_for_topic(
            msg.topic.as_str(),
            msg.payload.to_vec(),
            msg.qos.as_u8(),
            props,
        );
        if matched.is_empty() {
            self.metrics
                .messages_dropped
                .fetch_add(1, Ordering::Relaxed);
            return DispatchResult {
                delivered: 0,
                dropped: 1,
            };
        }
        self.dispatch_queue_leases(qname);
        DispatchResult {
            delivered: matched.len(),
            dropped: 0,
        }
    }

    fn handle_direct_stream_publish(&self, msg: &Message, sname: &str) -> DispatchResult {
        self.metrics
            .messages_received
            .fetch_add(1, Ordering::Relaxed);
        let appended = self.cluster.streams.append_for_topic(
            msg.topic.as_str(),
            msg.payload.to_vec(),
            msg.qos.as_u8(),
        );
        if appended.is_empty() {
            self.metrics
                .messages_dropped
                .fetch_add(1, Ordering::Relaxed);
            return DispatchResult {
                delivered: 0,
                dropped: 1,
            };
        }
        for (stream_name, offset) in &appended {
            self.dispatch_stream_live(stream_name, *offset, msg);
        }
        let _ = sname;
        DispatchResult {
            delivered: appended.len(),
            dropped: 0,
        }
    }

    /// Ingest a regular MQTT publish into all matching `$q/` queues and dispatch pending leases.
    #[cold]
    pub(super) fn ingest_publish_to_queues(&self, msg: &Message) {
        let props = extract_user_props(msg);
        let matched = self.cluster.mq.enqueue_for_topic(
            msg.topic.as_str(),
            msg.payload.to_vec(),
            msg.qos.as_u8(),
            props,
        );
        for (qname, _) in matched {
            self.dispatch_queue_leases(&qname);
        }
    }

    /// Ingest a regular MQTT publish into all matching `$s/` streams and fan out to live tailers.
    #[cold]
    pub(super) fn ingest_publish_to_streams(&self, msg: &Message) {
        let appended = self.cluster.streams.append_for_topic(
            msg.topic.as_str(),
            msg.payload.to_vec(),
            msg.qos.as_u8(),
        );
        for (sname, offset) in appended {
            self.dispatch_stream_live(&sname, offset, msg);
        }
    }

    /// Lease pending messages from `queue` and push-deliver them to subscribed `$q/{queue}` clients.
    pub fn dispatch_queue_leases(&self, queue: &str) {
        let consumers = self.mq_streams.snapshot_consumers(queue);
        if consumers.is_empty() {
            return;
        }
        let candidates: Vec<String> = consumers
            .iter()
            .map(|c| c.client_id.as_str().to_string())
            .collect();

        let mq = &self.cluster.mq;
        for _ in 0..MAX_DISPATCH_BURST {
            let Ok(Some(consumer_id)) = mq.select_consumer(queue, &candidates) else {
                return;
            };
            let target = consumers
                .iter()
                .find(|c| c.client_id.as_str() == consumer_id)
                .expect("selected consumer belongs to the snapshot");
            // Avoid charging a negative acknowledgement against the message's retry
            // budget when this consumer is already known to be saturated.
            if target.tx.capacity() == 0 || target.tx.is_closed() {
                self.schedule_queue_dispatch(queue, Some(target));
                return;
            }
            let Ok(Some(lease)) = mq.poll_lease(queue, &consumer_id, DEFAULT_QUEUE_LEASE_MS) else {
                return;
            };
            let delivery = lease_to_delivery(&lease, target.opts);
            let granted_qos = delivery.qos;
            match target.tx.try_send(delivery) {
                Ok(()) => {
                    if granted_qos == QoS::AtMostOnce {
                        let _ = mq.ack_for_consumer(queue, lease.msg_id, &consumer_id);
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.remove_session_queue_consumer(queue, target.session_id);
                    let _ = mq.nack_for_consumer(queue, lease.msg_id, &consumer_id);
                    self.schedule_queue_dispatch(queue, None);
                    return;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let _ = mq.nack_for_consumer(queue, lease.msg_id, &consumer_id);
                    self.schedule_queue_dispatch(queue, Some(target));
                    return;
                }
            }
        }
        self.schedule_queue_dispatch(queue, None);
    }

    pub(crate) fn remove_session_queue_consumer(&self, queue: &str, session_id: SessionId) {
        if self.mq_streams.remove_queue_consumer(queue, session_id) {
            self.metrics
                .subscriptions_active
                .fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn schedule_queue_dispatch(&self, queue: &str, blocked: Option<&QueueConsumerEntry>) {
        if !self.mq_streams.dispatch_scheduled.insert(queue.to_owned()) {
            return;
        }
        let broker = self.self_weak.get().expect("broker initialized").clone();
        let queue = queue.to_owned();
        let wait = blocked.map(|target| (target.session_id, target.tx.clone()));
        tokio::spawn(async move {
            let mut closed = None;
            if let Some((id, tx)) = wait {
                match tx.reserve().await {
                    Ok(permit) => drop(permit),
                    Err(_) => closed = Some(id),
                }
            } else {
                tokio::task::yield_now().await;
            }
            if let Some(broker) = broker.upgrade() {
                if let Some(id) = closed {
                    broker.remove_session_queue_consumer(&queue, id);
                }
                broker.mq_streams.dispatch_scheduled.remove(&queue);
                broker.dispatch_queue_leases(&queue);
            }
        });
    }

    /// Acknowledge a leased `$q/{name}` message when its MQTT QoS 1 PUBACK or QoS 2 PUBREC arrives.
    #[cold]
    pub(crate) fn on_queue_delivery_acked(
        &self,
        delivery: &Delivery,
        consumer_id: &str,
        accepted: bool,
    ) {
        let Some((queue, id)) = delivery.queue_lease.as_deref() else {
            return;
        };
        let mq = &self.cluster.mq;
        let settled = if accepted {
            matches!(mq.ack_for_consumer(queue, *id, consumer_id), Ok(true))
        } else {
            matches!(
                mq.nack_for_consumer(queue, *id, consumer_id),
                Ok(NackOutcome::Requeued { .. } | NackOutcome::DeadLettered { .. })
            )
        };
        if settled {
            self.dispatch_queue_leases(queue);
        }
    }

    /// Build initial replay deliveries for a client subscribing to `$s/{stream}`.
    #[cold]
    pub(crate) fn collect_stream_replay_deliveries(
        &self,
        stream: &str,
        opts: SubOptions,
        sub_props: Option<&SubscribeProperties>,
    ) -> Vec<SessionDelivery> {
        let parsed = parse_stream_sub_options(sub_props);
        if parsed.live_only {
            return Vec::new();
        }
        let cursor = match parsed.explicit_cursor {
            Some(c) => c,
            None => match parsed.group.as_deref() {
                Some(group) => match self.cluster.streams.get_group_offset(stream, group) {
                    Ok(Some(committed)) => ReplayCursor::Offset(committed.saturating_add(1)),
                    _ => ReplayCursor::Earliest,
                },
                None => ReplayCursor::Earliest,
            },
        };
        let Ok(records) = self.cluster.streams.replay(stream, cursor, parsed.limit) else {
            return Vec::new();
        };
        records
            .into_iter()
            .map(|rec| {
                let replay = parsed.group.as_ref().map(|group| {
                    Box::new(StreamOffset {
                        group: (stream.to_owned(), group.clone()),
                        offset: rec.offset,
                    })
                });
                SessionDelivery {
                    delivery: stream_record_to_delivery(stream, rec, opts),
                    replay,
                }
            })
            .collect()
    }

    fn dispatch_stream_live(&self, stream: &str, offset: u64, orig: &Message) {
        let stream_topic = format!("$s/{stream}");
        let mut user_properties = orig
            .properties
            .as_deref()
            .map(|p| p.user_properties.clone())
            .unwrap_or_default();
        user_properties.push((
            MqttStr::from(PROP_STREAM_NAME),
            MqttStr::from(stream.to_string()),
        ));
        user_properties.push((
            MqttStr::from(PROP_STREAM_OFFSET),
            MqttStr::from(offset.to_string()),
        ));
        user_properties.push((MqttStr::from(PROP_STREAM_ORIGIN_TOPIC), orig.topic.clone()));
        let live_msg = Arc::new(Message {
            topic: MqttStr::from(stream_topic),
            payload: orig.payload.clone(),
            qos: orig.qos,
            retain: false,
            sender_session_id: orig.sender_session_id,
            properties: Some(Box::new(PublishProperties {
                user_properties,
                ..Default::default()
            })),
            created_at: orig.created_at,
        });
        self.router.dispatch_local_regular(&live_msg);
    }
}

fn extract_user_props(msg: &Message) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(props) = msg.properties.as_deref() {
        for (k, v) in &props.user_properties {
            map.insert(k.as_str().to_string(), v.as_str().to_string());
        }
    }
    map
}

fn lease_to_delivery(lease: &QueueLease, opts: SubOptions) -> Delivery {
    let mut user_properties = vec![
        (
            MqttStr::from(PROP_QUEUE_NAME),
            MqttStr::from(lease.queue.clone()),
        ),
        (
            MqttStr::from(PROP_QUEUE_MSG_ID),
            MqttStr::from(lease.msg_id.to_string()),
        ),
        (
            MqttStr::from(PROP_QUEUE_DELIVERY_COUNT),
            MqttStr::from(lease.delivery_count.to_string()),
        ),
        (
            MqttStr::from(PROP_QUEUE_ORIGIN_TOPIC),
            MqttStr::from(lease.message.topic.clone()),
        ),
    ];
    for (k, v) in &lease.message.props {
        if matches!(
            k.as_str(),
            PROP_QUEUE_NAME
                | PROP_QUEUE_MSG_ID
                | PROP_QUEUE_DELIVERY_COUNT
                | PROP_QUEUE_ORIGIN_TOPIC
        ) {
            continue;
        }
        user_properties.push((MqttStr::from(k.clone()), MqttStr::from(v.clone())));
    }
    let msg_qos = QoS::from_u8(lease.message.qos).unwrap_or(QoS::AtMostOnce);
    let granted_qos = msg_qos.min_qos(opts.qos);
    let msg = Arc::new(Message {
        topic: MqttStr::from(format!("$q/{}", lease.queue)),
        payload: Bytes::from(lease.message.payload.clone()),
        qos: msg_qos,
        retain: false,
        sender_session_id: 0,
        properties: Some(Box::new(PublishProperties {
            user_properties,
            ..Default::default()
        })),
        created_at: Instant::now(),
    });
    Delivery {
        queue_lease: Some(Box::new((lease.queue.clone(), lease.msg_id))),
        qos: granted_qos,
        retain: false,
        sub_ids: DeliverySubIds::from_option(opts.sub_id),
        msg,
    }
}

fn stream_record_to_delivery(stream: &str, rec: StreamRecord, opts: SubOptions) -> Delivery {
    let msg_qos = QoS::from_u8(rec.qos).unwrap_or(QoS::AtMostOnce);
    let granted_qos = msg_qos.min_qos(opts.qos);
    let user_properties = vec![
        (
            MqttStr::from(PROP_STREAM_NAME),
            MqttStr::from(stream.to_string()),
        ),
        (
            MqttStr::from(PROP_STREAM_OFFSET),
            MqttStr::from(rec.offset.to_string()),
        ),
        (
            MqttStr::from(PROP_STREAM_TIMESTAMP_MS),
            MqttStr::from(rec.timestamp_ms.to_string()),
        ),
        (
            MqttStr::from(PROP_STREAM_ORIGIN_TOPIC),
            MqttStr::from(rec.topic),
        ),
    ];
    let msg = Arc::new(Message {
        topic: MqttStr::from(format!("$s/{stream}")),
        payload: Bytes::from(rec.payload),
        qos: msg_qos,
        retain: false,
        sender_session_id: 0,
        properties: Some(Box::new(PublishProperties {
            user_properties,
            ..Default::default()
        })),
        created_at: Instant::now(),
    });
    Delivery {
        queue_lease: None,
        qos: granted_qos,
        retain: false,
        sub_ids: DeliverySubIds::from_option(opts.sub_id),
        msg,
    }
}

struct StreamSubOptions {
    explicit_cursor: Option<ReplayCursor>,
    live_only: bool,
    limit: usize,
    group: Option<String>,
}

fn parse_stream_sub_options(sub_props: Option<&SubscribeProperties>) -> StreamSubOptions {
    let mut out = StreamSubOptions {
        explicit_cursor: None,
        live_only: false,
        limit: DEFAULT_STREAM_REPLAY_LIMIT,
        group: None,
    };
    let Some(props) = sub_props else {
        return out;
    };
    for (k, v) in &props.user_properties {
        match k.as_str() {
            "stream-offset" | "offset" | "x-stream-offset" => {
                if let Ok(off) = v.as_str().parse::<u64>() {
                    out.explicit_cursor = Some(ReplayCursor::Offset(off));
                }
            }
            "stream-timestamp-ms" | "timestamp_ms" | "x-stream-timestamp-ms" => {
                if let Ok(ts) = v.as_str().parse::<u64>() {
                    out.explicit_cursor = Some(ReplayCursor::TimestampMs(ts));
                }
            }
            "stream-cursor" | "cursor" => {
                if v.as_str().eq_ignore_ascii_case("latest") {
                    out.live_only = true;
                } else if v.as_str().eq_ignore_ascii_case("earliest") {
                    out.explicit_cursor = Some(ReplayCursor::Earliest);
                }
            }
            "stream-limit" | "limit" => {
                if let Ok(lim) = v.as_str().parse::<usize>() {
                    out.limit = lim.clamp(1, MAX_STREAM_REPLAY_LIMIT);
                }
            }
            "stream-group" | "group" if !v.as_str().is_empty() => {
                out.group = Some(v.as_str().to_string());
            }
            _ => {}
        }
    }
    out
}
