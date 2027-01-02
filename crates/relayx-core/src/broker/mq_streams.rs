//! MQTT Queues (`$q/{name}`) and MQTT Streams (`$s/{name}`) broker publish/subscribe wiring.
//!
//! Delegates durable storage, lease management, DLQ routing, and `O(log N + K)` stream replay
//! to [`relayx_cluster::MessageQueueManager`] and [`relayx_cluster::StreamManager`],
//! guarded by ~1ns atomic fast-path checks so plain MQTT routing pays zero overhead.

use super::{Broker, PublishOrigin, RuleEvalPolicy};
use crate::router::{Delivery, DeliverySubIds, DispatchResult, Message, SessionId};
use crate::session::{SessionDelivery, StreamOffset};
use ahash::{AHashMap, RandomState};
use bytes::Bytes;
use dashmap::DashMap;
use relayx_cluster::{
    parse_queue_topic, parse_stream_topic, ClusterError, NackOutcome, QueueLease, QueueMessage,
    ReplayCursor, StreamRecord,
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
    session_id: SessionId,
    opts: SubOptions,
    tx: mpsc::Sender<Delivery>,
}

#[derive(Clone, Default)]
struct ConsumerSnapshot {
    candidates: Vec<String>,
    consumers: AHashMap<MqttStr, QueueConsumerEntry>,
}

impl ConsumerSnapshot {
    fn remove(&mut self, client_id: &str) {
        self.consumers.remove(client_id);
        self.candidates.retain(|id| id != client_id);
    }
}

/// Active `$q/{name}` MQTT consumer registry owned by [`Broker`].
pub(super) struct MqStreamBridge {
    queue_consumers: DashMap<String, Arc<ConsumerSnapshot>, RandomState>,
    dispatch_scheduled: DashMap<String, tokio::sync::oneshot::Sender<()>, RandomState>,
    // Deletion waits for registrations and dispatches using the old queue generation.
    pub(super) lifecycle: parking_lot::RwLock<()>,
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
            dispatch_scheduled: DashMap::with_hasher(RandomState::new()),
            lifecycle: parking_lot::RwLock::new(()),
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
        let mut entry = self.queue_consumers.entry(queue.to_owned()).or_default();
        let snap = Arc::make_mut(&mut entry);
        let added = snap
            .consumers
            .insert(
                client_id.to_compact(),
                QueueConsumerEntry {
                    session_id,
                    opts,
                    tx,
                },
            )
            .is_none();
        if added {
            let pos = snap
                .candidates
                .partition_point(|id| id.as_str() < client_id.as_str());
            snap.candidates.insert(pos, client_id.to_string());
        }
        added
    }

    pub(super) fn remove_queue_consumer(
        &self,
        queue: &str,
        client_id: &str,
        session_id: SessionId,
    ) -> bool {
        let mut removed = false;
        self.queue_consumers.remove_if_mut(queue, |_, snap| {
            // A closed sender can belong to an earlier generation of this client.
            if snap
                .consumers
                .get(client_id)
                .is_some_and(|entry| entry.session_id == session_id)
            {
                Arc::make_mut(snap).remove(client_id);
                removed = true;
            }
            snap.consumers.is_empty()
        });
        removed
    }

    pub(super) fn remove_client_from_queue(&self, queue: &str, client_id: &str) {
        self.queue_consumers.remove_if_mut(queue, |_, snap| {
            Arc::make_mut(snap).remove(client_id);
            snap.consumers.is_empty()
        });
    }

    fn snapshot_consumers(&self, queue: &str) -> Option<Arc<ConsumerSnapshot>> {
        self.queue_consumers
            .get(queue)
            .map(|snap| Arc::clone(&snap))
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
    /// Delete a queue and detach its consumers before the name can be reused.
    pub async fn delete_queue(&self, name: &str) -> Result<bool, ClusterError> {
        let removed = self.cluster.mq.delete_queue(name)?;
        if removed {
            self.cleanup_queue_consumers(name);
        }
        Ok(removed)
    }

    /// Detach queue subscriptions after a local or replicated deletion.
    pub fn cleanup_queue_consumers(&self, queue_name: &str) {
        let _guard = self.mq_streams.lifecycle.write();
        self.mq_streams.dispatch_scheduled.remove(queue_name);
        if let Some((_, snapshot)) = self.mq_streams.queue_consumers.remove(queue_name) {
            self.metrics
                .subscriptions_active
                .fetch_sub(snapshot.consumers.len() as u64, Ordering::Relaxed);
        }
        // Queue subscriptions bypass the MQTT router. Closed consumers can still have metadata.
        let filter = format!("$q/{queue_name}");
        self.subscriptions
            .retain(|(_, topic), _| topic.as_str() != filter);
    }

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
        let mq = &self.cluster.mq;
        if !mq.has_ready_messages(queue) {
            return;
        }
        let _guard = self.mq_streams.lifecycle.read();
        let Some(snap) = self.mq_streams.snapshot_consumers(queue) else {
            return;
        };
        for _ in 0..MAX_DISPATCH_BURST {
            let Ok(Some(consumer_id)) = mq.select_consumer(queue, &snap.candidates) else {
                return;
            };
            let target = &snap.consumers[consumer_id.as_str()];
            // Avoid charging a negative acknowledgement against the message's retry
            // budget when this consumer is already known to be saturated.
            if target.tx.capacity() == 0 || target.tx.is_closed() {
                self.schedule_queue_dispatch(queue, Some((consumer_id, target)));
                return;
            }
            let Ok(Some(lease)) = mq.poll_lease(queue, &consumer_id, DEFAULT_QUEUE_LEASE_MS) else {
                return;
            };
            let delivery = lease_to_delivery(&lease, target.opts);
            let granted_qos = delivery.qos;
            match target.tx.try_send(delivery) {
                Ok(()) => {
                    if let Some(store) = &self.durable_sessions {
                        if self.metrics.sessions_persistent.load(Ordering::Acquire) > 0 {
                            self.cm.mark_parked_dirty_if_present(target.session_id);
                            self.cm.spill_dirty_parked_deliveries(store, &self.metrics);
                        }
                    }
                    if granted_qos == QoS::AtMostOnce {
                        let _ = mq.ack_for_consumer(queue, lease.msg_id, &consumer_id);
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.remove_session_queue_consumer(queue, &consumer_id, target.session_id);
                    let _ = mq.nack_for_consumer(queue, lease.msg_id, &consumer_id);
                    self.schedule_queue_dispatch(queue, None);
                    return;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let _ = mq.nack_for_consumer(queue, lease.msg_id, &consumer_id);
                    self.schedule_queue_dispatch(queue, Some((consumer_id, target)));
                    return;
                }
            }
        }
        self.schedule_queue_dispatch(queue, None);
    }

    pub(crate) fn remove_session_queue_consumer(
        &self,
        queue: &str,
        client_id: &str,
        session_id: SessionId,
    ) {
        if self
            .mq_streams
            .remove_queue_consumer(queue, client_id, session_id)
        {
            self.metrics
                .subscriptions_active
                .fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn schedule_queue_dispatch(&self, queue: &str, blocked: Option<(String, &QueueConsumerEntry)>) {
        let dashmap::mapref::entry::Entry::Vacant(slot) =
            self.mq_streams.dispatch_scheduled.entry(queue.to_owned())
        else {
            return;
        };
        let (cancel, mut cancelled) = tokio::sync::oneshot::channel();
        slot.insert(cancel);
        let broker = self.self_weak.get().expect("broker initialized").clone();
        let queue = queue.to_owned();
        let wait = blocked.map(|(cid, target)| (cid, target.session_id, target.tx.clone()));
        tokio::spawn(async move {
            let mut closed = None;
            if let Some((cid, id, tx)) = wait {
                tokio::select! {
                    _ = &mut cancelled => return,
                    permit = tx.reserve() => if permit.is_err() {
                        closed = Some((cid, id));
                    }
                }
            } else {
                tokio::task::yield_now().await;
            }
            if let Some(broker) = broker.upgrade() {
                let guard = broker.mq_streams.lifecycle.read();
                if !matches!(
                    cancelled.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                ) {
                    return;
                }
                if let Some((cid, id)) = closed {
                    broker.remove_session_queue_consumer(&queue, &cid, id);
                }
                broker.mq_streams.dispatch_scheduled.remove(&queue);
                drop(guard);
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

    /// Snapshot the upper offset so live messages never enter subsequent pages of replay
    /// history for a client subscribing to `$s/{stream}`.
    #[cold]
    pub(crate) fn stream_replay(
        &self,
        stream: &str,
        opts: SubOptions,
        sub_props: Option<&SubscribeProperties>,
    ) -> Option<StreamReplay> {
        let parsed = parse_stream_sub_options(sub_props);
        if parsed.live_only {
            return None;
        }
        if self.cluster.is_multi_raft_ds_active() {
            self.cluster.streams.get_stream(stream)?;
            return Some(StreamReplay {
                stream: stream.to_owned(),
                group: parsed.group,
                opts,
                explicit_cursor: parsed.explicit_cursor,
                next: parsed.explicit_cursor.unwrap_or(ReplayCursor::Earliest),
                end: None,
                remaining: parsed.limit,
                page: Vec::new().into_iter(),
            });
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
        let end = self.cluster.streams.latest_offset(stream).ok()?;
        if end == 0 {
            return None;
        }
        Some(StreamReplay {
            stream: stream.to_owned(),
            group: parsed.group,
            opts,
            explicit_cursor: parsed.explicit_cursor,
            next: cursor,
            end: Some(end),
            remaining: parsed.limit,
            page: Vec::new().into_iter(),
        })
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
        self.with_parked_spill(|notify| self.router.dispatch_local_regular_with(&live_msg, notify));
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

pub(crate) struct StreamReplay {
    stream: String,
    group: Option<String>,
    pub(crate) opts: SubOptions,
    explicit_cursor: Option<ReplayCursor>,
    next: ReplayCursor,
    end: Option<u64>,
    remaining: usize,
    page: std::vec::IntoIter<StreamRecord>,
}

impl StreamReplay {
    pub(crate) fn next_delivery(&mut self, broker: &Broker) -> Option<SessionDelivery> {
        let end = match self.end {
            Some(end) => end,
            None => {
                if self.explicit_cursor.is_none() {
                    if let Some(group) = self.group.as_deref() {
                        let committed = broker
                            .cluster
                            .streams
                            .get_group_offset(&self.stream, group)
                            .ok()?;
                        if let Some(committed) = committed {
                            self.next = ReplayCursor::Offset(committed.saturating_add(1));
                        }
                    }
                }
                let latest = broker.cluster.streams.latest_offset(&self.stream).ok()?;
                if latest == 0 {
                    self.remaining = 0;
                    return None;
                }
                self.end = Some(latest);
                latest
            }
        };
        if self.page.len() == 0 && self.remaining > 0 {
            let limit = self.remaining.min(64);
            let records = broker
                .cluster
                .streams
                .replay(&self.stream, self.next, limit)
                .ok()?;
            self.load_page(records, limit, end)?;
        }
        self.pop_page(end)
    }

    pub(crate) async fn next_delivery_async(&mut self, broker: &Broker) -> Option<SessionDelivery> {
        let end = match self.end {
            Some(end) => end,
            None => {
                if self.explicit_cursor.is_none() {
                    if let Some(group) = self.group.as_deref() {
                        let committed = broker
                            .cluster
                            .streams
                            .get_group_offset_async(&self.stream, group)
                            .await
                            .ok()?;
                        if let Some(committed) = committed {
                            self.next = ReplayCursor::Offset(committed.saturating_add(1));
                        }
                    }
                }
                let latest = broker
                    .cluster
                    .streams
                    .latest_offset_async(&self.stream)
                    .await
                    .ok()?;
                if latest == 0 {
                    self.remaining = 0;
                    return None;
                }
                self.end = Some(latest);
                latest
            }
        };
        if self.page.len() == 0 && self.remaining > 0 {
            let limit = self.remaining.min(64);
            let records = broker
                .cluster
                .streams
                .replay_async(&self.stream, self.next, limit)
                .await
                .ok()?;
            self.load_page(records, limit, end)?;
        }
        self.pop_page(end)
    }

    fn load_page(&mut self, records: Vec<StreamRecord>, limit: usize, end: u64) -> Option<()> {
        let last = records.last()?.offset;
        self.next = ReplayCursor::Offset(last.saturating_add(1));
        self.remaining = if last >= end || records.len() < limit {
            0
        } else {
            self.remaining - records.len()
        };
        self.page = records.into_iter();
        Some(())
    }

    fn pop_page(&mut self, end: u64) -> Option<SessionDelivery> {
        let rec = self.page.next()?;
        if rec.offset > end {
            return None;
        }
        let replay = self.group.as_ref().map(|group| {
            Box::new(StreamOffset {
                group: (self.stream.clone(), group.clone()),
                offset: rec.offset,
            })
        });
        Some(SessionDelivery {
            delivery: stream_record_to_delivery(&self.stream, rec, self.opts),
            replay,
        })
    }

    pub(crate) fn is_done(&self) -> bool {
        self.remaining == 0 && self.page.len() == 0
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

#[test]
fn queue_snapshot_is_shared_sorted_and_isolated_from_membership_changes() {
    let bridge = MqStreamBridge::new();
    let (tx, _rx) = mpsc::channel(1);
    for id in ["z", "b", "a"] {
        assert!(bridge.register_queue_consumer(
            "jobs",
            &id.into(),
            1,
            SubOptions::default(),
            tx.clone()
        ));
    }
    let snap = bridge.snapshot_consumers("jobs").unwrap();
    assert_eq!(snap.candidates, ["a", "b", "z"]);
    assert!(Arc::ptr_eq(
        &snap,
        &bridge.snapshot_consumers("jobs").unwrap()
    ));
    assert!(!bridge.register_queue_consumer("jobs", &"a".into(), 2, SubOptions::default(), tx));
    assert!(!bridge.remove_queue_consumer("jobs", "a", 1));
    assert!(bridge.remove_queue_consumer("jobs", "b", 1));
    bridge.remove_client_from_queue("jobs", "z");
    let next = bridge.snapshot_consumers("jobs").unwrap();
    assert_eq!(next.candidates, ["a"]);
    assert_eq!(next.consumers["a"].session_id, 2);
    assert_eq!(snap.consumers["a"].session_id, 1);
    assert_eq!(snap.consumers.len(), 3);
}

#[tokio::test]
async fn deleted_queues_do_not_keep_consumers_or_deliver_after_recreation() {
    use relayx_cluster::{ClusterCallbacks, QueueConfig};
    let broker = Broker::new(Default::default());
    let cfg = QueueConfig {
        name: "jobs".into(),
        topic_filter: "work".into(),
        ..Default::default()
    };
    let mq = &broker.cluster.mq;
    for remote in [false, true] {
        mq.create_queue(cfg.clone()).unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        for id in ["first", "second"] {
            broker
                .subscribe_client(
                    &id.into(),
                    &"$q/jobs".into(),
                    1,
                    SubOptions::default(),
                    tx.clone(),
                )
                .unwrap();
        }
        assert_eq!(
            broker.metrics.subscriptions_active.load(Ordering::Relaxed),
            2
        );
        if remote {
            mq.delete_queue("jobs").unwrap();
            broker.on_remote_queue_deleted("jobs");
        } else {
            assert!(broker.delete_queue("jobs").await.unwrap());
        }
        broker.on_remote_queue_deleted("jobs");
        assert!(broker.mq_streams.snapshot_consumers("jobs").is_none());
        assert!(broker.list_subscriptions().is_empty());
        assert_eq!(
            broker.metrics.subscriptions_active.load(Ordering::Relaxed),
            0
        );
        mq.create_queue(cfg.clone()).unwrap();
        mq.enqueue_for_topic("work", vec![1], 0, BTreeMap::new());
        broker.dispatch_queue_leases("jobs");
        assert!(mq.has_ready_messages("jobs"));
        assert!(rx.try_recv().is_err());
        mq.delete_queue("jobs").unwrap();
    }
}
