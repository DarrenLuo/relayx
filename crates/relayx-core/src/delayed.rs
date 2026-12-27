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
    /// Returns `Some(msgid)` if scheduled, or `None` if capacity limit reached.
    pub fn schedule(&self, req: DelayedPublishRequest) -> Option<u64> {
        if self.max_delayed_messages > 0 && self.entries.len() >= self.max_delayed_messages {
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let now_ms = now_epoch_ms();
        let deliver_at_ms = now_ms.saturating_add(req.delay_secs.saturating_mul(1000));

        if let Some(ts) = &self.timer_store {
            let rec = TimerRecord {
                id,
                deliver_at_ms,
                topic: req.target_topic.clone(),
                payload: req.payload.to_vec(),
                qos: req.qos.as_u8(),
                retain: req.retain,
                properties: req.properties.as_deref().map(publish_props_to_timer_props),
                from_client_id: req.from_clientid.clone(),
                publish_at_ms: now_ms,
                delay_interval_secs: req.delay_secs,
            };
            if let Err(err) = ts.schedule(rec) {
                tracing::warn!(msgid = id, "Failed to persist delayed timer: {}", err);
            }
        } else if let Some(st) = &self.storage {
            let _ = st.append(&WalOp::PutDelayed(StoredDelayed {
                id: id.to_string(),
                topic: req.target_topic.clone(),
                payload: req.payload.to_vec(),
                qos: req.qos.as_u8(),
                retain: req.retain,
                publish_at_ms: deliver_at_ms,
                created_at_ms: now_ms,
                from_client_id: if req.from_clientid.is_empty() {
                    None
                } else {
                    Some(req.from_clientid.clone())
                },
            }));
        }

        self.schedule_with_id(ScheduledDelayed {
            id,
            broker_weak: req.broker_weak,
            node: req.node,
            target_topic: req.target_topic,
            payload: req.payload,
            qos: req.qos,
            retain: req.retain,
            from_clientid: req.from_clientid,
            publish_at_ms: now_ms,
            deliver_at_ms,
            delay_interval_secs: req.delay_secs,
            properties: req.properties,
        });
        Some(id)
    }

    /// Hydrate a previously persisted delayed message from legacy WAL on startup.
    pub fn hydrate(&self, req: DelayedHydrateRequest) {
        self.next_id
            .fetch_max(req.id.saturating_add(1), Ordering::Relaxed);
        self.schedule_with_id(ScheduledDelayed {
            id: req.id,
            broker_weak: req.broker_weak,
            node: req.node,
            target_topic: req.target_topic,
            payload: req.payload,
            qos: req.qos,
            retain: req.retain,
            from_clientid: req.from_clientid,
            publish_at_ms: req.publish_at_ms,
            deliver_at_ms: req.deliver_at_ms,
            delay_interval_secs: req.delay_interval_secs,
            properties: None,
        });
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
        self.schedule_with_id(ScheduledDelayed {
            id: rec.id,
            broker_weak,
            node,
            target_topic: rec.topic,
            payload: Bytes::from(rec.payload),
            qos: QoS::from_u8(rec.qos).unwrap_or(QoS::AtMostOnce),
            retain: rec.retain,
            from_clientid: rec.from_client_id,
            publish_at_ms: rec.publish_at_ms,
            deliver_at_ms: rec.deliver_at_ms,
            delay_interval_secs,
            properties,
        });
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

    fn schedule_with_id(&self, s: ScheduledDelayed) {
        let now_ms = now_epoch_ms();
        let remaining_ms = s.deliver_at_ms.saturating_sub(now_ms);
        let (cancel_tx, cancel_rx) = oneshot::channel();

        let entry = DelayedEntry {
            id: s.id,
            topic: s.target_topic.clone(),
            payload: s.payload.clone(),
            qos: s.qos,
            retain: s.retain,
            node: s.node,
            from_clientid: s.from_clientid.clone(),
            publish_at_ms: s.publish_at_ms,
            deliver_at_ms: s.deliver_at_ms,
            delay_interval_secs: s.delay_interval_secs,
            cancel_tx: Some(cancel_tx),
        };
        self.entries.insert(s.id, entry);

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if remaining_ms > 0 {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(remaining_ms)) => {}
                        _ = cancel_rx => return,
                    }
                }
                let Some(broker) = s.broker_weak.upgrade() else {
                    return;
                };
                if broker.delayed.entries.remove(&s.id).is_none() {
                    return;
                }
                broker.on_delayed_removed(s.id);
                let msg = Arc::new(Message {
                    topic: MqttStr::from(s.target_topic),
                    payload: s.payload,
                    qos: s.qos,
                    retain: s.retain,
                    sender_session_id: 0,
                    properties: s.properties,
                    created_at: Instant::now(),
                });
                let cid = if s.from_clientid.is_empty() {
                    None
                } else {
                    Some(s.from_clientid.as_str())
                };
                broker.publish_with_options(
                    msg,
                    cid,
                    None,
                    PublishOrigin::Local,
                    RuleEvalPolicy::Evaluate,
                );
            });
        }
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
        if let Some((_, mut entry)) = self.entries.remove(&msgid) {
            if let Some(cancel) = entry.cancel_tx.take() {
                let _ = cancel.send(());
            }
            if let Some(ts) = &self.timer_store {
                let _ = ts.cancel_id(msgid);
            } else if let Some(st) = &self.storage {
                let _ = st.append(&WalOp::DelDelayed(msgid.to_string()));
            }
            true
        } else {
            false
        }
    }

    /// Cancel all pending delayed messages targeting `topic` (both in-memory and on disk).
    pub fn cancel_topic(&self, topic: &str) -> usize {
        let ids: Vec<u64> = self
            .entries
            .iter()
            .filter(|e| e.value().topic == topic)
            .map(|e| *e.key())
            .collect();
        let mut cancelled = 0usize;
        for id in ids {
            if let Some((_, mut entry)) = self.entries.remove(&id) {
                if let Some(cancel) = entry.cancel_tx.take() {
                    let _ = cancel.send(());
                }
                cancelled += 1;
            }
        }
        if let Some(ts) = &self.timer_store {
            if let Ok(disk_cancelled) = ts.cancel_topic(topic) {
                cancelled = cancelled.max(disk_cancelled);
            }
        }
        cancelled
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
