//! Delayed Publish manager mirroring EMQX's `emqx_delayed`.
//!
//! Intercepts publishes to `$delayed/{DelayInterval}/{TopicName}`, holds them in
//! a non-blocking timer registry backed by crash-safe [`DurableTimerStore`] (or legacy
//! [`StorageBackend`] WAL), and dispatches them to `{TopicName}` when due. Uses
//! `Weak<Broker>` in spawned timers to guarantee zero circular `Arc` reference leaks
//! on broker shutdown.

use crate::broker::{Broker, PublishOrigin, RuleEvalPolicy};
use crate::cm::now_epoch_ms;
use crate::router::Message;
use ahash::RandomState;
use bytes::Bytes;
use dashmap::DashMap;
use relayx_proto::{MqttStr, PublishProperties, QoS};
use relayx_storage::{
    DurableTimerStore, StorageBackend, StoredDelayed, TimerProperties, TimerRecord, WalOp,
};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// Parameters for scheduling a newly published delayed message.
pub struct DelayedPublishRequest {
    /// Weak handle to the owning [`Broker`].
    pub broker_weak: Weak<Broker>,
    /// Node identifier that accepted the delayed publish.
    pub node: String,
    /// Unwrapped target topic to publish when the delay elapses.
    pub target_topic: String,
    /// Message payload bytes.
    pub payload: Bytes,
    /// Message QoS level.
    pub qos: QoS,
    /// Whether the final publish should be retained.
    pub retain: bool,
    /// Originating MQTT client identifier (empty if internal).
    pub from_clientid: String,
    /// Authenticated username of the original sender.
    pub username: Option<String>,
    /// Delay interval in seconds.
    pub delay_secs: u64,
    /// Optional MQTT 5.0 PUBLISH properties to preserve until delivery.
    pub properties: Option<Box<PublishProperties>>,
}

/// Parameters for hydrating a previously persisted delayed message from WAL on startup.
pub struct DelayedHydrateRequest {
    /// Persisted message identifier.
    pub id: u64,
    /// Weak handle to the owning [`Broker`].
    pub broker_weak: Weak<Broker>,
    /// Local node identifier.
    pub node: String,
    /// Target topic to publish when due.
    pub target_topic: String,
    /// Message payload bytes.
    pub payload: Bytes,
    /// Message QoS level.
    pub qos: QoS,
    /// Retain flag.
    pub retain: bool,
    /// Originating client identifier.
    pub from_clientid: String,
    /// Authenticated username of the original sender.
    pub username: Option<String>,
    /// Original publish epoch timestamp in milliseconds.
    pub publish_at_ms: u64,
    /// Target delivery epoch timestamp in milliseconds.
    pub deliver_at_ms: u64,
    /// Original configured delay interval in seconds.
    pub delay_interval_secs: u64,
}

struct ScheduledDelayed {
    id: u64,
    broker_weak: Weak<Broker>,
    node: String,
    target_topic: String,
    payload: Bytes,
    qos: QoS,
    retain: bool,
    from_clientid: String,
    username: Option<String>,
    publish_at_ms: u64,
    deliver_at_ms: u64,
    delay_interval_secs: u64,
    properties: Option<Box<PublishProperties>>,
}

struct DelayedEntry {
    id: u64,
    topic: String,
    payload: Bytes,
    qos: QoS,
    retain: bool,
    node: String,
    from_clientid: String,
    publish_at_ms: u64,
    deliver_at_ms: u64,
    delay_interval_secs: u64,
    firing: bool,
    cancel_tx: Option<oneshot::Sender<()>>,
}

/// Serializable view of a pending delayed publish for `/api/v5/delayed/messages`.
#[derive(Debug, Clone, Serialize)]
pub struct DelayedMessageView {
    /// Unique delayed message identifier.
    pub msgid: u64,
    /// Target MQTT topic.
    pub topic: String,
    /// QoS level (`0`, `1`, or `2`).
    pub qos: u8,
    /// Retain flag.
    pub retain: bool,
    /// Owning broker node ID.
    pub node: String,
    /// Originating client ID.
    pub from_clientid: String,
    /// Creation timestamp (epoch ms).
    pub publish_at: u64,
    /// Configured delay interval in seconds.
    pub delayed_interval: u64,
    /// Remaining seconds before delivery.
    pub delayed_remaining: u64,
    /// UTF-8 lossy payload preview.
    pub payload: String,
}

impl DelayedEntry {
    fn to_view(&self, now_ms: u64) -> DelayedMessageView {
        let remaining_secs = self.deliver_at_ms.saturating_sub(now_ms) / 1000;
        DelayedMessageView {
            msgid: self.id,
            topic: self.topic.clone(),
            qos: self.qos.as_u8(),
            retain: self.retain,
            node: self.node.clone(),
            from_clientid: self.from_clientid.clone(),
            publish_at: self.publish_at_ms,
            delayed_interval: self.delay_interval_secs,
            delayed_remaining: remaining_secs,
            payload: String::from_utf8_lossy(&self.payload).into_owned(),
        }
    }
}

/// Registry and timer scheduler for `$delayed/{DelayInterval}/{Topic}` publishes.
pub struct DelayedManager {
    entries: DashMap<u64, DelayedEntry, RandomState>,
    admission: parking_lot::Mutex<usize>,
    next_id: AtomicU64,
    max_delayed_messages: usize,
    storage: Option<Arc<dyn StorageBackend>>,
    timer_store: Option<Arc<DurableTimerStore>>,
}

impl Default for DelayedManager {
    fn default() -> Self {
        Self::new(100_000, None)
    }
}

impl DelayedManager {
    /// Construct a new delayed message manager with an optional capacity cap and WAL backend.
    pub fn new(max_delayed_messages: usize, storage: Option<Arc<dyn StorageBackend>>) -> Self {
        Self::with_timer_store(max_delayed_messages, storage, None)
    }

    /// Construct a delayed message manager backed by a dedicated crash-safe [`DurableTimerStore`].
    pub fn with_timer_store(
        max_delayed_messages: usize,
        storage: Option<Arc<dyn StorageBackend>>,
        timer_store: Option<Arc<DurableTimerStore>>,
    ) -> Self {
        let initial_next_id = timer_store
            .as_deref()
            .map(|ts| ts.max_id().saturating_add(1))
            .unwrap_or(1)
            .max(1);
        Self {
            entries: DashMap::with_hasher(RandomState::new()),
            admission: parking_lot::Mutex::new(0),
            next_id: AtomicU64::new(initial_next_id),
            max_delayed_messages,
            storage,
            timer_store,
        }
    }

    /// Return the number of currently scheduled delayed messages.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` when no delayed messages are pending.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Schedule a delayed message for delivery after `req.delay_secs`.
    /// Returns `None` if the request could not be admitted and persisted.
    pub fn schedule(&self, req: DelayedPublishRequest) -> Option<u64> {
        self.schedule_checked(req)
            .map_err(|err| tracing::warn!(%err, "Delayed publish rejected"))
            .ok()
    }

    /// Admit, persist, and start a timer in that order. Fail closed without a runtime.
    pub fn schedule_checked(&self, req: DelayedPublishRequest) -> std::io::Result<u64> {
        let handle = tokio::runtime::Handle::try_current().map_err(std::io::Error::other)?;
        // Count writes in progress against capacity without serializing their I/O.
        {
            let mut pending = self.admission.lock();
            if self.max_delayed_messages > 0
                && self.entries.len() + *pending >= self.max_delayed_messages
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "delayed message capacity reached",
                ));
            }
            *pending += 1;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let now_ms = now_epoch_ms();
        let deliver_at_ms = now_ms.saturating_add(req.delay_secs.saturating_mul(1000));

        let persisted = self.persist(id, now_ms, deliver_at_ms, &req);
        let mut pending = self.admission.lock();
        *pending -= 1;
        persisted?;
        self.schedule_with_id(
            handle,
            ScheduledDelayed {
                id,
                broker_weak: req.broker_weak,
                node: req.node,
                target_topic: req.target_topic,
                payload: req.payload,
                qos: req.qos,
                retain: req.retain,
                from_clientid: req.from_clientid,
                username: req.username,
                publish_at_ms: now_ms,
                deliver_at_ms,
                delay_interval_secs: req.delay_secs,
                properties: req.properties,
            },
        );
        Ok(id)
    }

    fn persist(
        &self,
        id: u64,
        now_ms: u64,
        deliver_at_ms: u64,
        req: &DelayedPublishRequest,
    ) -> std::io::Result<()> {
        if let Some(ts) = &self.timer_store {
            let rec = TimerRecord {
                id,
                deliver_at_ms,
                topic: req.target_topic.clone(),
                payload: req.payload.to_vec(),
                qos: req.qos.as_u8(),
                retain: req.retain,
                properties: req.properties.as_deref().map(publish_props_to_timer_props),
                username: req.username.clone(),
                from_client_id: req.from_clientid.clone(),
                publish_at_ms: now_ms,
                delay_interval_secs: req.delay_secs,
            };
            ts.schedule(rec)?;
        } else if let Some(st) = &self.storage {
            st.append(&WalOp::PutDelayed(StoredDelayed {
                id: id.to_string(),
                topic: req.target_topic.clone(),
                payload: req.payload.to_vec(),
                qos: req.qos.as_u8(),
                retain: req.retain,
                publish_at_ms: deliver_at_ms,
                created_at_ms: now_ms,
                username: req.username.clone(),
                from_client_id: if req.from_clientid.is_empty() {
                    None
                } else {
                    Some(req.from_clientid.clone())
                },
            }))?;
        }
        Ok(())
    }

    /// Hydrate a previously persisted delayed message from legacy WAL on startup.
    pub fn hydrate(&self, req: DelayedHydrateRequest) {
        self.next_id
            .fetch_max(req.id.saturating_add(1), Ordering::Relaxed);
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let _admission = self.admission.lock();
        self.schedule_with_id(
            handle,
            ScheduledDelayed {
                id: req.id,
                broker_weak: req.broker_weak,
                node: req.node,
                target_topic: req.target_topic,
                payload: req.payload,
                qos: req.qos,
                retain: req.retain,
                from_clientid: req.from_clientid,
                username: req.username,
                publish_at_ms: req.publish_at_ms,
                deliver_at_ms: req.deliver_at_ms,
                delay_interval_secs: req.delay_interval_secs,
                properties: None,
            },
        );
    }

    /// Hydrate a [`TimerRecord`] recovered from [`DurableTimerStore`], preserving MQTT 5.0 properties.
    pub fn hydrate_timer_record(&self, rec: TimerRecord, broker_weak: Weak<Broker>, node: String) {
        self.next_id
            .fetch_max(rec.id.saturating_add(1), Ordering::Relaxed);
        let delay_interval_secs = if rec.delay_interval_secs > 0 {
            rec.delay_interval_secs
        } else {
            rec.deliver_at_ms.saturating_sub(rec.publish_at_ms) / 1000
        };
        let properties = rec
            .properties
            .map(timer_props_to_publish_props)
            .map(Box::new);
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let _admission = self.admission.lock();
        self.schedule_with_id(
            handle,
            ScheduledDelayed {
                id: rec.id,
                broker_weak,
                node,
                target_topic: rec.topic,
                payload: Bytes::from(rec.payload),
                qos: QoS::from_u8(rec.qos).unwrap_or(QoS::AtMostOnce),
                retain: rec.retain,
                from_clientid: rec.from_client_id,
                username: rec.username,
                publish_at_ms: rec.publish_at_ms,
                deliver_at_ms: rec.deliver_at_ms,
                delay_interval_secs,
                properties,
            },
        );
    }

    /// Mark a timer as delivered in durable storage after firing.
    pub(crate) fn mark_delivered(&self, id: u64) {
        if let Some(ts) = &self.timer_store {
            if let Err(err) = ts.mark_delivered(id) {
                tracing::warn!(
                    msgid = id,
                    "Failed to mark delayed timer delivered: {}",
                    err
                );
            }
        } else if let Some(st) = &self.storage {
            let _ = st.append(&WalOp::DelDelayed(id.to_string()));
        }
    }

    fn schedule_with_id(&self, handle: tokio::runtime::Handle, s: ScheduledDelayed) {
        let now_ms = now_epoch_ms();
        let remaining_ms = s.deliver_at_ms.saturating_sub(now_ms);
        let (cancel_tx, cancel_rx) = oneshot::channel();

        let entry = DelayedEntry {
            id: s.id,
            topic: s.target_topic.clone(),
            payload: s.payload.clone(),
            qos: s.qos,
            retain: s.retain,
            node: s.node.clone(),
            from_clientid: s.from_clientid.clone(),
            publish_at_ms: s.publish_at_ms,
            deliver_at_ms: s.deliver_at_ms,
            delay_interval_secs: s.delay_interval_secs,
            firing: false,
            cancel_tx: Some(cancel_tx),
        };
        self.entries.insert(s.id, entry);

        handle.spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(remaining_ms)) => {}
                _ = cancel_rx => return,
            }
            let Some(broker) = s.broker_weak.upgrade() else {
                return;
            };
            // Claim against cancellation, then release the map guard before
            // invoking a potentially reentrant publish.
            let Some(mut entry) = broker.delayed.entries.get_mut(&s.id) else {
                return;
            };
            entry.firing = true;
            drop(entry);
            let id = s.id;
            Self::dispatch_due(&broker, s);
            broker.on_delayed_removed(id);
            broker.delayed.entries.remove(&id);
        });
    }

    fn dispatch_due(broker: &Broker, s: ScheduledDelayed) {
        let mut properties = s.properties;
        if let Some(expiry) = properties
            .as_deref_mut()
            .and_then(|p| p.message_expiry_interval.as_mut())
        {
            let elapsed = now_epoch_ms().saturating_sub(s.publish_at_ms) / 1000;
            if elapsed >= u64::from(*expiry) {
                broker
                    .metrics
                    .messages_dropped
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            *expiry -= elapsed as u32;
        }
        let msg = Arc::new(Message {
            topic: MqttStr::from(s.target_topic),
            payload: s.payload,
            qos: s.qos,
            retain: s.retain,
            sender_session_id: 0,
            properties,
            created_at: Instant::now(),
        });
        let cid = (!s.from_clientid.is_empty()).then_some(s.from_clientid.as_str());
        // A dropped delivery can coexist with successful deliveries to other subscribers.
        broker.publish_with_options(
            msg,
            cid,
            s.username.as_deref(),
            PublishOrigin::Local,
            RuleEvalPolicy::Evaluate,
        );
    }

    /// Return all pending delayed messages ordered by message ID.
    pub fn list_delayed(&self) -> Vec<DelayedMessageView> {
        let now_ms = now_epoch_ms();
        let mut items: Vec<DelayedMessageView> = self
            .entries
            .iter()
            .map(|e| e.value().to_view(now_ms))
            .collect();
        items.sort_by_key(|v| v.msgid);
        items
    }

    /// Look up a single pending delayed message by ID.
    pub fn get_delayed(&self, msgid: u64) -> Option<DelayedMessageView> {
        let now_ms = now_epoch_ms();
        self.entries.get(&msgid).map(|e| e.value().to_view(now_ms))
    }

    /// Cancel and remove a scheduled delayed message by ID (also removes from durable store).
    pub fn delete_delayed(&self, msgid: u64) -> bool {
        let Some((_, mut entry)) = self.entries.remove_if(&msgid, |_, entry| !entry.firing) else {
            return false;
        };
        if let Some(cancel) = entry.cancel_tx.take() {
            let _ = cancel.send(());
        }
        let result = if let Some(ts) = &self.timer_store {
            ts.cancel_id(msgid).map(|_| ())
        } else if let Some(st) = &self.storage {
            st.append(&WalOp::DelDelayed(msgid.to_string()))
        } else {
            Ok(())
        };
        if let Err(err) = result {
            tracing::warn!(%err, msgid, "Failed to cancel durable delayed publish");
            return false;
        }
        true
    }

    /// Cancel all pending delayed messages targeting `topic` (both in-memory and on disk).
    pub fn cancel_topic(&self, topic: &str) -> usize {
        let ids: Vec<u64> = self
            .entries
            .iter()
            .filter(|e| e.value().topic == topic)
            .map(|e| *e.key())
            .collect();
        ids.into_iter()
            .filter(|id| self.delete_delayed(*id))
            .count()
    }

    /// Stop all in-memory timer tasks on broker shutdown WITHOUT deleting persisted records
    /// from [`DurableTimerStore`], so pending timers survive restarts cleanly.
    pub fn stop_timers(&self) {
        let ids: Vec<u64> = self.entries.iter().map(|e| *e.key()).collect();
        for id in ids {
            if let Some((_, mut entry)) = self.entries.remove(&id) {
                if let Some(cancel) = entry.cancel_tx.take() {
                    let _ = cancel.send(());
                }
            }
        }
    }

    /// Cancel and permanently clear all pending delayed messages (including durable storage).
    pub fn clear_all(&self) {
        let ids: Vec<u64> = self.entries.iter().map(|e| *e.key()).collect();
        for id in ids {
            self.delete_delayed(id);
        }
    }
}

fn publish_props_to_timer_props(props: &PublishProperties) -> TimerProperties {
    TimerProperties {
        message_expiry_interval: props.message_expiry_interval,
        content_type: props.content_type.as_ref().map(|s| s.as_str().to_string()),
        response_topic: props
            .response_topic
            .as_ref()
            .map(|s| s.as_str().to_string()),
        correlation_data: props.correlation_data.as_ref().map(|b| b.to_vec()),
        payload_format_indicator: props.payload_format_indicator,
        user_properties: props
            .user_properties
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.as_str().to_string()))
            .collect(),
    }
}

fn timer_props_to_publish_props(props: TimerProperties) -> PublishProperties {
    PublishProperties {
        payload_format_indicator: props.payload_format_indicator,
        message_expiry_interval: props.message_expiry_interval,
        topic_alias: None,
        response_topic: props.response_topic.map(MqttStr::from),
        correlation_data: props.correlation_data.map(Bytes::from),
        user_properties: props
            .user_properties
            .into_iter()
            .map(|(k, v)| (MqttStr::from(k), MqttStr::from(v)))
            .collect(),
        subscription_identifiers: Vec::new(),
        content_type: props.content_type.map(MqttStr::from),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relayx_storage::StorageSnapshot;
    use std::io;

    #[derive(Default)]
    struct TestStorage {
        fail: bool,
        tombstones: parking_lot::Mutex<Vec<String>>,
    }

    impl StorageBackend for TestStorage {
        fn load_snapshot(&self) -> io::Result<StorageSnapshot> {
            Ok(StorageSnapshot::default())
        }
        fn compact(&self, _: &StorageSnapshot) -> io::Result<()> {
            Ok(())
        }
        fn append(&self, op: &WalOp) -> io::Result<()> {
            if self.fail {
                return Err(io::Error::other("injected write failure"));
            }
            if let WalOp::DelDelayed(id) = op {
                self.tombstones.lock().push(id.clone());
            }
            Ok(())
        }
    }

    fn request() -> DelayedPublishRequest {
        DelayedPublishRequest {
            broker_weak: Weak::new(),
            node: "node".into(),
            target_topic: "test".into(),
            payload: Bytes::new(),
            qos: QoS::AtLeastOnce,
            retain: false,
            from_clientid: "timer-test".into(),
            username: None,
            delay_secs: 60,
            properties: None,
        }
    }

    #[tokio::test]
    async fn full_timer_capacity_is_a_recoverable_publish_rejection() {
        let broker = Broker::new(Default::default());
        *broker.delayed.admission.lock() = broker.delayed.max_delayed_messages;
        let msg = Arc::new(Message {
            topic: "$delayed/60/jobs".into(),
            payload: Bytes::new(),
            qos: QoS::ExactlyOnce,
            retain: false,
            sender_session_id: 0,
            properties: None,
            created_at: Instant::now(),
        });
        assert!(matches!(
            broker.publish_from_client_checked(msg, "device", None, false),
            Err(crate::broker::PublishError::RejectAck(
                relayx_proto::ReasonCode::QuotaExceeded
            ))
        ));
        assert!(broker.delayed.is_empty());
    }

    #[test]
    fn missing_runtime_does_not_admit_timer() {
        let manager = DelayedManager::default();
        assert!(manager.schedule(request()).is_none());
        assert!(manager.schedule_checked(request()).is_err());
        assert!(manager.is_empty());
    }

    #[tokio::test]
    async fn partial_delivery_fires_once_and_retires_timer() {
        let broker = Broker::new(Default::default());
        let (healthy, mut rx) = tokio::sync::mpsc::channel(2);
        let (closed, dead_rx) = tokio::sync::mpsc::channel(1);
        drop(dead_rx);
        let topic = MqttStr::from("test");
        broker
            .router
            .subscribe(&topic, 1, Default::default(), healthy);
        broker
            .router
            .subscribe(&topic, 2, Default::default(), closed);
        let id = broker
            .delayed
            .schedule_checked(DelayedPublishRequest {
                broker_weak: Arc::downgrade(&broker),
                delay_secs: 0,
                ..request()
            })
            .unwrap();
        let delivered = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap();
        assert_eq!(delivered.unwrap().msg.topic, topic);
        assert_eq!(broker.metrics.snapshot().messages_dropped, 1);
        assert!(broker.delayed.get_delayed(id).is_none());
        assert!(tokio::time::timeout(Duration::from_millis(1100), rx.recv())
            .await
            .is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timer_requires_persistence_and_atomic_capacity_and_cancels_legacy_wal() {
        let broken = Arc::new(TestStorage {
            fail: true,
            ..Default::default()
        });
        let manager = DelayedManager::new(1, Some(broken));
        assert!(manager.schedule_checked(request()).is_err());
        assert!(manager.is_empty());
        let storage = Arc::new(TestStorage::default());
        let manager = Arc::new(DelayedManager::new(1, Some(storage.clone())));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let manager = manager.clone();
            tasks.spawn(async move { manager.schedule(request()) });
        }
        let mut successes = Vec::new();
        while let Some(result) = tasks.join_next().await {
            successes.extend(result.unwrap());
        }
        assert_eq!(successes.len(), 1);
        assert_eq!(manager.cancel_topic("test"), 1);
        assert_eq!(*storage.tombstones.lock(), [successes[0].to_string()]);
        assert!(manager.is_empty());
    }
}
