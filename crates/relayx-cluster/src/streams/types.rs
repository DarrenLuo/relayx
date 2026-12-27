//! Types, configuration validation, replay cursors, and topic helpers for MQTT Streams (`$s/`).

use crate::error::ClusterError;
use crate::mq::types::validate_resource_name;
use crate::replicated_ds::DsRecord;
use relayx_proto::is_valid_topic_filter;
use serde::{Deserialize, Serialize};

/// MQTT topic prefix identifying direct stream publishes and subscriptions (`"$s/"`).
pub const STREAM_TOPIC_PREFIX: &str = "$s/";

/// Canonical sharded [`crate::replicated_ds::DsState`] stream prefix for durable stream logs.
pub const STREAM_DS_PREFIX: &str = "$s:";

/// Default stream time-based retention in seconds (`86_400` = 24 hours; `0` disables time pruning).
pub const DEFAULT_STREAM_RETENTION_SECS: u64 = 86_400;

/// Default maximum retained bytes per stream (`64 MiB`; `0` disables byte-size pruning).
pub const DEFAULT_STREAM_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum retained records per stream (`10_000`).
pub const DEFAULT_STREAM_MAX_RECORDS: usize = 10_000;

fn default_stream_retention_secs() -> u64 {
    DEFAULT_STREAM_RETENTION_SECS
}

fn default_stream_max_bytes() -> usize {
    DEFAULT_STREAM_MAX_BYTES
}

fn default_stream_max_records() -> usize {
    DEFAULT_STREAM_MAX_RECORDS
}

/// Configuration for an append-only durable MQTT Stream (`$s/{name}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamConfig {
    /// Unique stream identifier (used in `$s/{name}` subscriptions and REST routes).
    pub name: String,
    /// MQTT topic filter whose matching publishes are appended to this stream (`+` and `#` supported).
    pub topic_filter: String,
    /// Time-based retention window in seconds (`0` disables age-based eviction).
    #[serde(default = "default_stream_retention_secs")]
    pub retention_secs: u64,
    /// Maximum retained payload + topic bytes (`0` disables byte-based eviction).
    #[serde(default = "default_stream_max_bytes")]
    pub max_bytes: usize,
    /// Maximum retained records (`>= 1`).
    #[serde(default = "default_stream_max_records")]
    pub max_records: usize,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            topic_filter: String::new(),
            retention_secs: DEFAULT_STREAM_RETENTION_SECS,
            max_bytes: DEFAULT_STREAM_MAX_BYTES,
            max_records: DEFAULT_STREAM_MAX_RECORDS,
        }
    }
}

impl StreamConfig {
    /// Validate stream name, MQTT topic filter, and record retention cap.
    pub fn validate(&self) -> Result<(), ClusterError> {
        validate_resource_name("stream", &self.name)?;
        if !is_valid_topic_filter(&self.topic_filter) {
            return Err(ClusterError::InvalidConfig(format!(
                "stream '{}' has invalid MQTT topic_filter '{}'",
                self.name, self.topic_filter
            )));
        }
        if self.max_records == 0 {
            return Err(ClusterError::InvalidConfig(format!(
                "stream '{}' max_records must be >= 1",
                self.name
            )));
        }
        Ok(())
    }
}

/// A single immutable record stored in an MQTT Stream (`$s/`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamRecord {
    /// Strictly monotonic 1-based stream offset assigned by sharded DS.
    pub offset: u64,
    /// Record creation timestamp in Unix epoch milliseconds.
    pub timestamp_ms: u64,
    /// Concrete MQTT publish topic name.
    pub topic: String,
    /// Raw message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    pub qos: u8,
}

impl From<DsRecord> for StreamRecord {
    fn from(rec: DsRecord) -> Self {
        Self {
            offset: rec.seq,
            timestamp_ms: rec.timestamp_ms,
            topic: rec.topic,
            payload: rec.payload,
            qos: rec.qos,
        }
    }
}

/// Starting cursor for [`super::StreamManager::replay`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum ReplayCursor {
    /// Replay from the oldest retained record in ascending offset order.
    Earliest,
    /// Replay the most recent `limit` retained records in ascending offset order.
    Latest,
    /// Replay records starting at `offset >= value` (inclusive) in ascending offset order.
    Offset(u64),
    /// Replay records with `timestamp_ms >= value` via `O(log N + K)` secondary time index.
    TimestampMs(u64),
}

/// Serializable live observability metrics for a single MQTT Stream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamMetrics {
    /// Stream name.
    pub name: String,
    /// Deterministic DS shard index (`0..num_shards`) hosting this stream's log.
    pub shard_id: u16,
    /// Number of retained records currently stored in this stream.
    pub record_count: usize,
    /// Approximate retained payload + topic bytes currently stored.
    pub retained_bytes: usize,
    /// Lowest retained record offset (`None` when empty).
    pub first_offset: Option<u64>,
    /// Highest retained record offset (`None` when empty).
    pub last_offset: Option<u64>,
    /// Cumulative records appended since creation.
    pub appended_total: u64,
    /// Cumulative records served via `replay`.
    pub replayed_total: u64,
    /// Cumulative records evicted by time/count/byte retention.
    pub evicted_total: u64,
    /// Number of consumer groups with persisted offsets on this stream.
    pub consumer_groups: usize,
}

/// Combined configuration and live metrics view for an MQTT Stream (`/api/v5/streams`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamView {
    /// Stream configuration.
    pub config: StreamConfig,
    /// Live stream offset, retention, and consumer group metrics.
    pub metrics: StreamMetrics,
}

/// Parse an MQTT stream topic (`"$s/{name}"`) and return `{name}` when well-formed.
pub fn parse_stream_topic(topic: &str) -> Option<&str> {
    let rest = topic.strip_prefix(STREAM_TOPIC_PREFIX)?;
    if validate_resource_name("stream", rest).is_ok() {
        Some(rest)
    } else {
        None
    }
}

/// Build the canonical sharded DS stream identifier for stream `name` (`"$s:{name}"`).
#[inline]
pub fn stream_ds_stream_id(name: &str) -> String {
    format!("{STREAM_DS_PREFIX}{name}")
}
