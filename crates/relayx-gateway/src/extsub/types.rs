//! Configuration, status, metrics, validation, and topic mapping types for [`super::ExtSubManager`].

use crate::bridge::GatewayError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;

/// Default maximum number of external subscription definitions managed concurrently.
pub const DEFAULT_MAX_EXTSUBS: usize = 4_096;

/// Default message deduplication window in seconds (`60`, configurable via `config["dedup_window_secs"]`).
pub const DEFAULT_DEDUP_WINDOW_SECS: u64 = 60;

/// Default maximum cached deduplication keys per external subscription (`4096`).
pub const DEFAULT_DEDUP_CAPACITY: usize = 4_096;

/// Supported external broker / stream source types for [`ExtSubSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExtSubSourceType {
    /// Remote MQTT broker subscription.
    Mqtt,
    /// Apache Kafka topic/partition consumer.
    Kafka,
    /// RabbitMQ AMQP queue consumer.
    RabbitMq,
    /// NATS Core / JetStream subject subscriber.
    Nats,
}

impl ExtSubSourceType {
    /// Canonical lowercase identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mqtt => "mqtt",
            Self::Kafka => "kafka",
            Self::RabbitMq => "rabbitmq",
            Self::Nats => "nats",
        }
    }
}

impl FromStr for ExtSubSourceType {
    type Err = GatewayError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mqtt" => Ok(Self::Mqtt),
            "kafka" => Ok(Self::Kafka),
            "rabbitmq" | "amqp" => Ok(Self::RabbitMq),
            "nats" => Ok(Self::Nats),
            other => Err(GatewayError::Protocol(format!(
                "unsupported extsub source_type '{}'",
                other
            ))),
        }
    }
}

/// Lifecycle state of an external subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExtSubStatus {
    /// Registered but not actively ingesting messages.
    Stopped,
    /// Actively running and forwarding messages into the local broker.
    Running,
    /// Stopped or degraded due to a runtime error.
    Error,
}

/// Configuration specification for an external subscription (mirrors EMQX `emqx_extsub`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtSubSpec {
    /// Unique external subscription name (`1..=128` safe identifier chars).
    pub name: String,
    /// Source protocol (`mqtt`, `kafka`, `rabbitmq`, or `nats`).
    pub source_type: ExtSubSourceType,
    /// Remote broker/cluster endpoint (e.g. `"mqtt://10.0.0.5:1883"` or `"10.0.0.5:9092"`).
    pub remote_endpoint: String,
    /// Remote topic, queue, or subject to subscribe to.
    pub remote_topic: String,
    /// Local MQTT topic prefix prepended to forwarded messages (e.g. `"ext/kafka/"`).
    #[serde(default)]
    pub local_topic_prefix: String,
    /// Local MQTT publish QoS (`0`, `1`, or `2`).
    #[serde(default)]
    pub qos: u8,
    /// Whether this subscription should be started immediately upon creation.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Source-specific key-value configuration (e.g. `group_id`, `dedup_window_secs`, `dedup_capacity`).
    #[serde(default)]
    pub config: HashMap<String, serde_json::Value>,
}

fn default_true() -> bool {
    true
}

impl ExtSubSpec {
    pub(super) fn route_key(&self) -> (ExtSubSourceType, String, String, String) {
        (
            self.source_type,
            self.remote_endpoint.trim().to_string(),
            self.remote_topic.trim().to_string(),
            self.local_topic_prefix.trim().to_string(),
        )
    }

    pub(super) fn dedup_window_ms(&self) -> u64 {
        self.config
            .get("dedup_window_secs")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(DEFAULT_DEDUP_WINDOW_SECS)
            .saturating_mul(1_000)
    }

    pub(super) fn dedup_capacity(&self) -> usize {
        self.config
            .get("dedup_capacity")
            .and_then(serde_json::Value::as_u64)
            .map(|n| (n as usize).clamp(16, 100_000))
            .unwrap_or(DEFAULT_DEDUP_CAPACITY)
    }
}

/// Point-in-time counters tracked per external subscription.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtSubMetricsSnapshot {
    /// Total inbound messages forwarded into the local MQTT broker.
    pub messages_forwarded: u64,
    /// Total duplicate messages suppressed within the sliding deduplication window.
    pub messages_deduplicated: u64,
    /// Total forwarding or validation errors.
    pub errors: u64,
    /// Cumulative payload bytes forwarded.
    pub bytes_forwarded: u64,
    /// Timestamp (epoch ms) of the most recent forwarded message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message_at_ms: Option<u64>,
    /// Timestamp (epoch ms) when the subscription transitioned to `Running`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
}

/// Serializable runtime view of a single external subscription.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtSubView {
    /// Subscription configuration.
    pub spec: ExtSubSpec,
    /// Current lifecycle state.
    pub status: ExtSubStatus,
    /// Most recent runtime error, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Live forwarding and deduplication metrics.
    pub metrics: ExtSubMetricsSnapshot,
}

/// Aggregate metrics snapshot across all subscriptions in [`super::ExtSubManager`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtSubManagerMetrics {
    /// Total configured external subscriptions.
    pub total: usize,
    /// Number of subscriptions currently in `Running` state.
    pub running: usize,
    /// Number of subscriptions currently in `Stopped` state.
    pub stopped: usize,
    /// Number of subscriptions currently in `Error` state.
    pub error: usize,
    /// Cumulative messages forwarded across all subscriptions.
    pub messages_forwarded: u64,
    /// Cumulative duplicate messages suppressed across all subscriptions.
    pub messages_deduplicated: u64,
    /// Cumulative errors across all subscriptions.
    pub errors: u64,
}

/// Result of ingesting a message into an external subscription via [`super::ExtSubManager::ingest_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtSubIngestResult {
    /// Message was mapped and forwarded to `local_topic`.
    Forwarded {
        /// Destination local MQTT topic.
        local_topic: String,
    },
    /// Message matched an active key within the deduplication window and was dropped.
    Deduplicated,
}

/// Map a remote broker topic/subject onto a validated local MQTT publish topic.
pub fn map_local_topic(
    source_type: ExtSubSourceType,
    local_topic_prefix: &str,
    remote_topic: &str,
) -> Result<String, GatewayError> {
    let normalized_remote = match source_type {
        ExtSubSourceType::Nats => remote_topic.replace('.', "/"),
        _ => remote_topic.to_string(),
    };
    let trimmed_remote = normalized_remote.trim_start_matches('/');
    let prefix = local_topic_prefix.trim();
    let combined = if prefix.is_empty() {
        trimmed_remote.to_string()
    } else if prefix.ends_with('/') {
        format!("{}{}", prefix, trimmed_remote)
    } else {
        format!("{}/{}", prefix, trimmed_remote)
    };
    if combined.is_empty()
        || combined.len() > u16::MAX as usize
        || combined.bytes().any(|b| b == 0 || b == b'+' || b == b'#')
    {
        return Err(GatewayError::Protocol(format!(
            "mapped local topic '{}' is not a valid MQTT publish topic",
            combined
        )));
    }
    Ok(combined)
}

pub(super) fn validate_spec(spec: &ExtSubSpec) -> Result<(), GatewayError> {
    let name = spec.name.trim();
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(GatewayError::Protocol(format!(
            "invalid external subscription name '{}'",
            spec.name
        )));
    }
    if spec.remote_endpoint.trim().is_empty() {
        return Err(GatewayError::Protocol(
            "external subscription remote_endpoint cannot be empty".into(),
        ));
    }
    if spec.remote_topic.trim().is_empty() {
        return Err(GatewayError::Protocol(
            "external subscription remote_topic cannot be empty".into(),
        ));
    }
    if spec.qos > 2 {
        return Err(GatewayError::Protocol(format!(
            "external subscription qos {} must be 0, 1, or 2",
            spec.qos
        )));
    }
    if spec
        .local_topic_prefix
        .bytes()
        .any(|b| b == 0 || b == b'+' || b == b'#')
    {
        return Err(GatewayError::Protocol(format!(
            "invalid local_topic_prefix '{}': wildcards/NUL forbidden",
            spec.local_topic_prefix
        )));
    }
    Ok(())
}
