//! Core record, retention policy, and diagnostic view types for Replicated Durable Storage.

use crate::route_table::fnv1a_hash;
use serde::{Deserialize, Serialize};

/// Default maximum records retained per durable stream or offline session queue.
pub const DEFAULT_DS_MAX_RECORDS_PER_STREAM: usize = 10_000;

/// Default maximum distinct streams tracked by a Raft-backed DS state machine.
pub const DEFAULT_DS_MAX_STREAMS: usize = 4_096;

/// Default logical DS shard count used for deterministic stream partitioning (`16`).
pub const DEFAULT_DS_SHARDS: u16 = 16;

/// Maximum distinct consumer cursors retained per durable stream.
pub const DEFAULT_DS_MAX_CONSUMERS_PER_STREAM: usize = 256;

/// Maximum records accepted in a single Raft `DsAppendBatch` command.
pub const DEFAULT_DS_MAX_BATCH_RECORDS: usize = 1_000;

/// Maximum records returned by a single `read_after` or `query_by_time_range` query.
pub const DEFAULT_DS_MAX_READ_LIMIT: usize = 1_000;

/// Prefix used for durable offline MQTT session queues (`"session:{client_id}"`).
pub const OFFLINE_SESSION_STREAM_PREFIX: &str = "session:";

fn default_ds_shards() -> u16 {
    DEFAULT_DS_SHARDS
}

/// Compute the deterministic logical DS shard index for `stream_id`.
#[inline]
pub fn ds_shard_for_stream(stream_id: &str, shard_count: u16) -> u16 {
    let count = u64::from(shard_count.max(1));
    (fnv1a_hash(stream_id.as_bytes()) % count) as u16
}

/// Build the canonical durable stream ID for an MQTT client's offline QoS 1/2 session queue.
#[inline]
pub fn offline_session_stream_id(client_id: &str) -> String {
    format!("{OFFLINE_SESSION_STREAM_PREFIX}{client_id}")
}

/// Input payload submitted to Raft before deterministic sequence assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsInputRecord {
    /// MQTT topic name.
    pub topic: String,
    /// Raw message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (0, 1, or 2).
    pub qos: u8,
    /// Retain flag carried by the message.
    pub retain: bool,
    /// Producer creation timestamp in Unix epoch milliseconds.
    pub timestamp_ms: u64,
    /// Optional MQTT 5.0 message expiry interval in seconds.
    pub expiry_interval_secs: Option<u32>,
}

/// A committed durable message record replicated across Core Raft nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsRecord {
    /// Strictly monotonic per-stream sequence number assigned by Raft (`>= 1`).
    pub seq: u64,
    /// MQTT topic name.
    pub topic: String,
    /// Raw message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (0, 1, or 2).
    pub qos: u8,
    /// Retain flag carried by the message.
    pub retain: bool,
    /// Creation timestamp in Unix epoch milliseconds.
    pub timestamp_ms: u64,
    /// Optional MQTT 5.0 message expiry interval in seconds.
    pub expiry_interval_secs: Option<u32>,
}

/// Bounded retention and sharding configuration applied deterministically across all Core replicas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsRetentionPolicy {
    /// Maximum records retained in any single stream (oldest dropped FIFO when exceeded).
    pub max_records_per_stream: usize,
    /// Maximum distinct streams stored concurrently across all shards.
    pub max_streams: usize,
    /// Number of deterministic logical DS shards (default `16`).
    #[serde(default = "default_ds_shards")]
    pub num_shards: u16,
}

impl Default for DsRetentionPolicy {
    fn default() -> Self {
        Self {
            max_records_per_stream: DEFAULT_DS_MAX_RECORDS_PER_STREAM,
            max_streams: DEFAULT_DS_MAX_STREAMS,
            num_shards: DEFAULT_DS_SHARDS,
        }
    }
}

/// Per-shard diagnostic counters for multi-shard replicated durable storage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsShardStatsView {
    /// Deterministic shard index (`0..num_shards`).
    pub shard_id: u16,
    /// Number of streams assigned to this shard.
    pub stream_count: usize,
    /// Total retained records stored in this shard.
    pub record_count: usize,
}

/// Diagnostic metrics snapshot of the replicated durable storage state machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsStatsView {
    /// Total distinct durable streams currently tracked across all shards.
    pub stream_count: usize,
    /// Total retained message records across all shards.
    pub total_records: usize,
    /// Total durable consumer cursors across all shards.
    pub total_cursors: usize,
    /// Configured default maximum records retained per stream.
    pub max_records_per_stream: usize,
    /// Configured logical shard count.
    #[serde(default = "default_ds_shards")]
    pub num_shards: u16,
    /// Number of logical shards currently hosting at least one stream.
    #[serde(default)]
    pub active_shards: usize,
}
