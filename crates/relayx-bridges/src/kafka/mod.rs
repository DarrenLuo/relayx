//! Production-grade pure-Rust Kafka / Redpanda Produce Sink & Consumer Group Source
//! (`emqx_bridge_kafka`) powered by `kafka_protocol` and `crc32c`.
//!
//! Zero C dependencies! Supports dynamic Cluster Metadata v1 leader routing, optional TLS/mTLS
//! (`tokio-rustls`), SASL PLAIN & SCRAM-SHA-256, Snappy RecordBatch v2 compression,
//! Produce v3, Fetch v4 Consumer Source, Consumer Group coordination
//! (`FindCoordinator` / `JoinGroup` / `SyncGroup` / `Heartbeat` / `OffsetCommit` / `OffsetFetch`),
//! and atomic local disk offset checkpoints.

mod consumer;
#[cfg(feature = "mq")]
mod consumer_wire;
#[cfg(feature = "mq")]
mod group;
#[cfg(feature = "mq")]
mod group_session;
#[cfg(feature = "mq")]
mod sink;
#[cfg(feature = "mq")]
mod transport;
#[cfg(feature = "mq")]
mod wire;

#[cfg(feature = "mq")]
pub use consumer::KafkaSource;
pub use consumer::{KafkaOffsetReset, KafkaSourceConfig};
#[cfg(feature = "mq")]
pub use consumer_wire::{
    decode_fetch_response_v4, decode_list_offsets_response_v1, decode_record_batch_v2,
    encode_fetch_request_v4, encode_list_offsets_request_v1, FetchRequestParams,
    KafkaConsumedRecord, KafkaFetchPartitionResult, KafkaListOffsetResult,
};
#[cfg(feature = "mq")]
pub use crc32c::crc32c;
#[cfg(feature = "mq")]
pub use group::{
    decode_consumer_protocol_assignment, decode_find_coordinator_response_v1,
    decode_heartbeat_response_v1, decode_join_group_response_v2, decode_offset_commit_response_v2,
    decode_offset_fetch_response_v3, decode_sync_group_response_v1,
    encode_consumer_protocol_assignment, encode_consumer_protocol_metadata,
    encode_find_coordinator_request_v1, encode_heartbeat_request_v1, encode_join_group_request_v2,
    encode_offset_commit_request_v2, encode_offset_fetch_request_v3, encode_sync_group_request_v1,
    JoinGroupRequestParams, KafkaCoordinatorInfo, KafkaJoinGroupMember, KafkaJoinGroupResult,
    KafkaOffsetCommitResult, KafkaOffsetFetchResult, KafkaSyncGroupResult, OffsetCheckpointStore,
    OffsetCommitRequestParams, SyncGroupRequestParams,
};
#[cfg(feature = "mq")]
pub use sink::KafkaSink;
#[cfg(feature = "mq")]
pub use wire::{
    decode_metadata_response_v1, decode_produce_response_v3, decode_sasl_authenticate_response_v1,
    decode_sasl_handshake_response_v1, encode_api_versions_request_v0, encode_metadata_request_v1,
    encode_produce_request_v3, encode_record_batch_v2, encode_record_batch_v2_with_compression,
    encode_sasl_authenticate_request_v1, encode_sasl_handshake_request_v1,
};

use crate::auth_tls::ClientTlsConfig;
use serde::{Deserialize, Serialize};

#[cfg(feature = "mq")]
pub(super) const MAX_KAFKA_FRAME_BYTES: usize = 32 * 1024 * 1024;

#[cfg(feature = "mq")]
pub(super) const ERR_UNKNOWN_TOPIC_OR_PARTITION: i16 = 3;
#[cfg(feature = "mq")]
pub(super) const ERR_LEADER_NOT_AVAILABLE: i16 = 5;
#[cfg(feature = "mq")]
pub(super) const ERR_NOT_LEADER_FOR_PARTITION: i16 = 6;
#[cfg(feature = "mq")]
pub(super) const ERR_FENCED_LEADER_EPOCH: i16 = 74;

/// A `(topic, &[(partition, record_batch_bytes)])` slice item for Produce requests.
pub type TopicProduceBatch<'a> = (&'a str, &'a [(i32, Vec<u8>)]);

/// TLS configuration for Kafka brokers (re-uses shared [`ClientTlsConfig`]).
pub type KafkaTlsConfig = ClientTlsConfig;

/// RecordBatch v2 payload compression codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KafkaCompression {
    /// Uncompressed RecordBatch v2.
    #[default]
    None,
    /// Pure-Rust Snappy block compression.
    Snappy,
}

/// Supported Kafka SASL authentication mechanisms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KafkaSaslMechanism {
    /// SASL `PLAIN` username/password authentication.
    Plain,
    /// SASL `SCRAM-SHA-256` challenge-response authentication.
    ScramSha256,
}

impl KafkaSaslMechanism {
    /// Return the official Kafka wire mechanism string (`PLAIN` or `SCRAM-SHA-256`).
    pub fn wire_name(self) -> &'static str {
        match self {
            KafkaSaslMechanism::Plain => "PLAIN",
            KafkaSaslMechanism::ScramSha256 => "SCRAM-SHA-256",
        }
    }
}

/// SASL credentials for Kafka broker connections.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KafkaSaslConfig {
    /// Authentication mechanism.
    pub mechanism: KafkaSaslMechanism,
    /// SASL username.
    pub username: String,
    /// SASL password.
    pub password: String,
}

/// Configuration for `KafkaSink`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KafkaSinkConfig {
    /// Primary Kafka / Redpanda broker `host:port` (e.g. `127.0.0.1:9092`).
    pub broker: String,
    /// Optional additional bootstrap brokers for cluster metadata discovery & failover.
    #[serde(default)]
    pub bootstrap_brokers: Vec<String>,
    /// Target Kafka topic (supports `${topic}`, `${clientid}`, `${payload.foo}`).
    pub topic: String,
    /// Fixed partition index (or hashed across discovered/`num_partitions` when `None`).
    #[serde(default)]
    pub partition: Option<i32>,
    /// Fallback partition count used for key hashing before metadata discovery.
    #[serde(default = "default_num_partitions")]
    pub num_partitions: i32,
    /// Optional record key template.
    #[serde(default)]
    pub key_template: Option<String>,
    /// Optional record value template (defaults to raw MQTT payload bytes).
    #[serde(default)]
    pub value_template: Option<String>,
    /// Required acks: `0` (fire-and-forget), `1` (leader), `-1` (all ISR).
    #[serde(default = "default_acks")]
    pub acks: i16,
    /// Broker produce/socket timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: i32,
    /// Kafka `client_id` sent in request headers.
    #[serde(default = "default_client_id")]
    pub client_id: String,
    /// Maximum idle pooled connections per broker.
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    /// Proactively fetch Kafka Metadata v1 and route batches to each partition's Leader broker.
    #[serde(default)]
    pub discover_metadata: bool,
    /// Metadata cache TTL in milliseconds.
    #[serde(default = "default_metadata_ttl_ms")]
    pub metadata_ttl_ms: u64,
    /// Maximum retries on retriable leader-redirect errors (`NOT_LEADER_FOR_PARTITION`, etc.).
    #[serde(default = "default_max_redirect_retries")]
    pub max_redirect_retries: u32,
    /// RecordBatch compression algorithm (`none` or `snappy`).
    #[serde(default)]
    pub compression: KafkaCompression,
    /// Optional TLS/mTLS configuration.
    #[serde(default)]
    pub tls: Option<KafkaTlsConfig>,
    /// Optional SASL PLAIN or SCRAM-SHA-256 credentials.
    #[serde(default)]
    pub sasl: Option<KafkaSaslConfig>,
}

fn default_num_partitions() -> i32 {
    1
}
fn default_acks() -> i16 {
    1
}
fn default_timeout_ms() -> i32 {
    5_000
}
fn default_client_id() -> String {
    "relayx-kafka-bridge".into()
}
fn default_pool_size() -> usize {
    4
}
fn default_metadata_ttl_ms() -> u64 {
    60_000
}
fn default_max_redirect_retries() -> u32 {
    3
}

/// Record prepared for encoding into a Kafka `RecordBatch v2`.
#[derive(Debug, Clone)]
pub struct KafkaRecord {
    /// Record timestamp in Unix epoch milliseconds.
    pub timestamp_ms: i64,
    /// Optional record key bytes.
    pub key: Option<Vec<u8>>,
    /// Record value bytes.
    pub value: Vec<u8>,
    /// Record header `(key, value)` pairs.
    pub headers: Vec<(String, Vec<u8>)>,
}

/// Decoded `ProduceResponse v3` partition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaProducePartitionResult {
    /// Topic name.
    pub topic: String,
    /// Partition index.
    pub partition: i32,
    /// Kafka protocol error code (`0` = success).
    pub error_code: i16,
    /// Base offset assigned by the leader broker.
    pub base_offset: i64,
}

/// Decoded Kafka `Metadata` v1 broker entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaBrokerMeta {
    /// Broker node ID.
    pub node_id: i32,
    /// Broker hostname or IP.
    pub host: String,
    /// Broker TCP port.
    pub port: i32,
    /// Optional rack identifier.
    pub rack: Option<String>,
}

impl KafkaBrokerMeta {
    /// Format broker address as `host:port` (or `[ipv6]:port`).
    pub fn addr(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Decoded Kafka `Metadata` v1 partition leader/replica descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaPartitionMeta {
    /// Partition error code (`0` = healthy).
    pub error_code: i16,
    /// Partition index.
    pub partition_index: i32,
    /// Node ID of the current leader broker.
    pub leader_id: i32,
    /// Replica broker node IDs.
    pub replica_nodes: Vec<i32>,
    /// In-sync replica (ISR) broker node IDs.
    pub isr_nodes: Vec<i32>,
}

/// Decoded Kafka `Metadata` v1 topic descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaTopicMeta {
    /// Topic error code (`0` = healthy).
    pub error_code: i16,
    /// Topic name.
    pub name: String,
    /// Whether this is an internal Kafka topic (e.g. `__consumer_offsets`).
    pub is_internal: bool,
    /// Partition metadata entries for this topic.
    pub partitions: Vec<KafkaPartitionMeta>,
}

/// Decoded Kafka cluster `Metadata` v1 snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaClusterMetadata {
    /// Cluster brokers.
    pub brokers: Vec<KafkaBrokerMeta>,
    /// Controller broker node ID.
    pub controller_id: i32,
    /// Topic descriptors returned by the broker.
    pub topics: Vec<KafkaTopicMeta>,
}
