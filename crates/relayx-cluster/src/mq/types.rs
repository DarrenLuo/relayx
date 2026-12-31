//! Types, configuration validation, and topic helpers for MQTT Queues (`$q/`).

use crate::error::ClusterError;
use relayx_proto::{is_valid_topic_filter, is_valid_topic_name};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// MQTT topic prefix identifying direct queue publishes and subscriptions (`"$q/"`).
pub const QUEUE_TOPIC_PREFIX: &str = "$q/";

/// Canonical sharded [`crate::replicated_ds::DsState`] stream prefix for durable queue storage.
pub const QUEUE_DS_PREFIX: &str = "$q:";

/// Canonical sharded DS stream prefix for persisted dead-letter queue records.
pub const QUEUE_DLQ_DS_PREFIX: &str = "$dlq:";

/// Default maximum buffered messages per MQTT queue (`10_000`).
pub const DEFAULT_QUEUE_MAX_LEN: usize = 10_000;

/// Default queue message TTL in seconds (`3600` = 1 hour; `0` disables TTL expiration).
pub const DEFAULT_QUEUE_TTL_SECS: u64 = 3_600;

/// Default maximum redelivery retries before dead-lettering (`3`).
pub const DEFAULT_QUEUE_MAX_RETRIES: u32 = 3;

/// Default lease visibility timeout in milliseconds (`30_000` = 30 seconds).
pub const DEFAULT_QUEUE_LEASE_MS: u64 = 30_000;

fn default_queue_max_len() -> usize {
    DEFAULT_QUEUE_MAX_LEN
}

fn default_queue_ttl_secs() -> u64 {
    DEFAULT_QUEUE_TTL_SECS
}

fn default_queue_max_retries() -> u32 {
    DEFAULT_QUEUE_MAX_RETRIES
}

/// Consumer dispatch strategy for an MQTT Queue (`$q/`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueDispatchStrategy {
    /// Rotate deliveries uniformly across active queue consumers.
    #[default]
    RoundRobin,
    /// Prefer the consumer currently holding the fewest in-flight unacknowledged leases.
    LeastInflight,
}

/// Configuration for a durable MQTT Queue (`$q/{name}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueConfig {
    /// Unique queue name (used in `$q/{name}` subscriptions and REST routes).
    pub name: String,
    /// MQTT topic filter whose matching publishes are durably enqueued (supports `+` and `#`).
    pub topic_filter: String,
    /// Strategy for selecting which consumer receives the next leased message.
    #[serde(default)]
    pub dispatch_strategy: QueueDispatchStrategy,
    /// Maximum messages held in the queue before oldest unleased messages are dropped.
    #[serde(default = "default_queue_max_len")]
    pub max_len: usize,
    /// Message time-to-live in seconds (`0` disables time-based expiration).
    #[serde(default = "default_queue_ttl_secs")]
    pub ttl_secs: u64,
    /// Maximum NACK / lease-expiry retries before routing to `dlq_topic`.
    #[serde(default = "default_queue_max_retries")]
    pub max_retries: u32,
    /// Optional MQTT topic where dead-lettered messages are routed after exhausting `max_retries`.
    #[serde(default)]
    pub dlq_topic: Option<String>,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            topic_filter: String::new(),
            dispatch_strategy: QueueDispatchStrategy::RoundRobin,
            max_len: DEFAULT_QUEUE_MAX_LEN,
            ttl_secs: DEFAULT_QUEUE_TTL_SECS,
            max_retries: DEFAULT_QUEUE_MAX_RETRIES,
            dlq_topic: None,
        }
    }
}

impl QueueConfig {
    /// Validate queue name, MQTT topic filter, capacity bounds, and optional DLQ topic.
    pub fn validate(&self) -> Result<(), ClusterError> {
        validate_resource_name("queue", &self.name)?;
        if !is_valid_topic_filter(&self.topic_filter) {
            return Err(ClusterError::InvalidConfig(format!(
                "queue '{}' has invalid MQTT topic_filter '{}'",
                self.name, self.topic_filter
            )));
        }
        if self.max_len == 0 {
            return Err(ClusterError::InvalidConfig(format!(
                "queue '{}' max_len must be >= 1",
                self.name
            )));
        }
        if let Some(ref dlq) = self.dlq_topic {
            if !is_valid_topic_name(dlq) {
                return Err(ClusterError::InvalidConfig(format!(
                    "queue '{}' has invalid dlq_topic '{}'",
                    self.name, dlq
                )));
            }
        }
        Ok(())
    }
}

/// A single durable message stored inside an MQTT Queue (`$q/`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueMessage {
    /// Strictly monotonic per-queue message identifier backed by sharded DS sequence numbers.
    pub msg_id: u64,
    /// Owning queue name.
    pub queue: String,
    /// Original MQTT publish topic name.
    pub topic: String,
    /// Raw message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    pub qos: u8,
    /// Optional MQTT 5.0 string user properties preserved with the queued message.
    #[serde(default)]
    pub props: BTreeMap<String, String>,
    /// Enqueue timestamp in Unix epoch milliseconds.
    pub enqueued_at_ms: u64,
    /// Number of prior NACK or lease-timeout retries (`0` on initial delivery).
    pub retries: u32,
}

/// Active consumer visibility lease issued by [`super::MessageQueueManager::poll_lease`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueLease {
    /// Leased message identifier (used for [`super::MessageQueueManager::ack`] / `nack`).
    pub msg_id: u64,
    /// Owning queue name.
    pub queue: String,
    /// Consumer identifier holding this visibility lease.
    pub consumer_id: String,
    /// 1-based delivery attempt counter (`1` = first delivery, `2` = first retry, ...).
    pub delivery_count: u32,
    /// Lease acquisition timestamp in Unix epoch milliseconds.
    pub leased_at_ms: u64,
    /// Lease expiration deadline in Unix epoch milliseconds.
    pub lease_expires_at_ms: u64,
    /// Full message payload and metadata leased to the consumer.
    pub message: QueueMessage,
}

/// Outcome returned by [`super::MessageQueueManager::nack`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum NackOutcome {
    /// The lease does not belong to the requesting consumer.
    NotFound,
    /// Message was returned to the queue for redelivery (`retries <= max_retries`).
    Requeued {
        /// Requeued message identifier.
        msg_id: u64,
        /// Updated retry count.
        retries: u32,
    },
    /// Message exceeded `max_retries` and was moved to the Dead-Letter Queue.
    DeadLettered {
        /// Dead-lettered message identifier.
        msg_id: u64,
        /// Configured DLQ publish topic, if any.
        dlq_topic: Option<String>,
        /// Dead-lettered message payload and metadata.
        message: QueueMessage,
    },
    /// Message identifier was not currently leased (already ACKed, expired, or unknown).
    NotInflight {
        /// Requested message identifier.
        msg_id: u64,
    },
}

/// Summary returned by [`super::MessageQueueManager::reclaim_expired_leases`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimReport {
    /// Expired leases requeued back to ready state for redelivery.
    pub requeued: usize,
    /// Expired leases that exceeded `max_retries` and were routed to DLQ.
    pub dead_lettered: usize,
    /// Ready or expired messages dropped because they exceeded queue `ttl_secs`.
    pub expired_ttl: usize,
}

/// Serializable live observability metrics for a single MQTT Queue.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueMetrics {
    /// Queue name.
    pub name: String,
    /// Deterministic DS shard index (`0..num_shards`) hosting this queue's durable log.
    pub shard_id: u16,
    /// Messages currently ready and awaiting consumer lease.
    pub pending: usize,
    /// Messages currently leased to consumers awaiting `ack` or `nack`.
    pub inflight: usize,
    /// Cumulative messages enqueued into this queue.
    pub enqueued_total: u64,
    /// Cumulative leases delivered to consumers.
    pub delivered_total: u64,
    /// Cumulative messages acknowledged via `ack`.
    pub acked_total: u64,
    /// Cumulative negative acknowledgements via `nack`.
    pub nacked_total: u64,
    /// Cumulative redeliveries caused by `nack` or expired leases.
    pub redelivered_total: u64,
    /// Cumulative messages evicted due to `ttl_secs` expiration.
    pub expired_total: u64,
    /// Cumulative messages dropped due to `max_len` capacity cap.
    pub dropped_total: u64,
    /// Cumulative messages routed to the Dead-Letter Queue after exhausting `max_retries`.
    pub dlq_count: u64,
    /// Distinct consumers currently holding at least one in-flight lease.
    pub active_consumers: usize,
}

/// Combined configuration and live metrics view for an MQTT Queue (`/api/v5/queues`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueView {
    /// Queue configuration.
    pub config: QueueConfig,
    /// Live queue depth, delivery, retry, and DLQ counters.
    pub metrics: QueueMetrics,
}

/// Callback invoked outside all locks whenever a message is dead-lettered to a `dlq_topic`.
pub type DlqCallback = Arc<dyn Fn(&str, &QueueMessage) + Send + Sync>;

/// Parse an MQTT queue topic (`"$q/{name}"`) and return `{name}` when well-formed.
pub fn parse_queue_topic(topic: &str) -> Option<&str> {
    let rest = topic.strip_prefix(QUEUE_TOPIC_PREFIX)?;
    if validate_resource_name("queue", rest).is_ok() {
        Some(rest)
    } else {
        None
    }
}

/// Build the canonical sharded DS stream identifier for queue `name` (`"$q:{name}"`).
#[inline]
pub fn queue_ds_stream_id(name: &str) -> String {
    format!("{QUEUE_DS_PREFIX}{name}")
}

/// Build the canonical sharded DS stream identifier for a queue's DLQ (`"$dlq:{name}"`).
#[inline]
pub fn queue_dlq_stream_id(name: &str) -> String {
    format!("{QUEUE_DLQ_DS_PREFIX}{name}")
}

/// Validate a queue or stream resource name (non-empty, ASCII-safe, no `/`, `+`, `#`, or whitespace).
pub(crate) fn validate_resource_name(kind: &str, name: &str) -> Result<(), ClusterError> {
    if name.is_empty() || name.len() > 128 {
        return Err(ClusterError::InvalidConfig(format!(
            "{kind} name must be 1..=128 characters"
        )));
    }
    if name
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '+' | '#'))
    {
        return Err(ClusterError::InvalidConfig(format!(
            "{kind} name '{name}' cannot contain whitespace, control characters, '/', '+', or '#'"
        )));
    }
    Ok(())
}
