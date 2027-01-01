//! Core abstractions, traits, health status, metrics, and configuration types for `relayx-bridges`.

use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::watch;

pub use relayx_common::circuit_breaker::CircuitBreakerConfig;

/// Unified error type returned by bridge connectors, sinks, sources, and managers.
#[derive(Debug, Error)]
pub enum BridgeError {
    /// Invalid or incomplete bridge configuration.
    #[error("bridge configuration error: {0}")]
    Config(String),
    /// Network connection or TLS handshake failure.
    #[error("connection error: {0}")]
    Connection(String),
    /// Wire-protocol, authentication, or framing error.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// Upstream HTTP endpoint returned a non-2xx status code.
    #[error("HTTP error {status}: {body}")]
    Http {
        /// HTTP response status code.
        status: u16,
        /// Response body excerpt.
        body: String,
    },
    /// Operation exceeded its configured timeout.
    #[error("operation timed out")]
    Timeout,
    /// Circuit breaker is open and rejecting requests.
    #[error("circuit breaker is open")]
    CircuitOpen,
    /// Bounded memory/disk spillover buffer is full.
    #[error("buffer is full")]
    BufferFull,
    /// Local filesystem or socket I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Payload serialization or deserialization error.
    #[error("serialization error: {0}")]
    Serialization(String),
    /// Bridge is currently disabled or stopped.
    #[error("bridge is stopped")]
    Stopped,
}

#[cfg(not(all(feature = "db", feature = "mq", feature = "grpc")))]
impl BridgeError {
    pub(crate) fn missing_feature(component: &str, feature: &str) -> Self {
        Self::Config(format!(
            "{component} requires the `{feature}` feature on `relayx-bridges`"
        ))
    }
}

impl From<relayx_common::scram::ScramError> for BridgeError {
    fn from(err: relayx_common::scram::ScramError) -> Self {
        BridgeError::Protocol(err.to_string())
    }
}

/// Live connection health status reported by a bridge connector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BridgeHealth {
    /// Connector is healthy and ready to transfer data.
    Connected,
    /// Connector is establishing its initial connection.
    Connecting,
    /// Connector failed or lost connectivity.
    Disconnected {
        /// Human-readable disconnect diagnostic.
        reason: String,
    },
    /// Connector is intentionally stopped or disabled.
    Stopped,
}

impl BridgeHealth {
    /// Return a stable lowercase status string (`connected`, `connecting`, `disconnected`, `stopped`).
    pub fn status_str(&self) -> &'static str {
        match self {
            BridgeHealth::Connected => "connected",
            BridgeHealth::Connecting => "connecting",
            BridgeHealth::Disconnected { .. } => "disconnected",
            BridgeHealth::Stopped => "stopped",
        }
    }

    /// Returns `true` when the connector is in [`BridgeHealth::Connected`].
    pub fn is_connected(&self) -> bool {
        matches!(self, BridgeHealth::Connected)
    }
}

/// Lock-free atomic metrics tracked per data bridge.
#[derive(Debug, Default)]
pub struct BridgeMetrics {
    /// Total messages matched by this bridge's topic filters or direct dispatch.
    pub matched: AtomicU64,
    /// Total messages successfully delivered downstream.
    pub sent: AtomicU64,
    /// Total failed delivery attempts.
    pub failed: AtomicU64,
    /// Total messages dropped due to buffer overflow.
    pub dropped: AtomicU64,
    /// Total retry attempts performed across batches.
    pub retried: AtomicU64,
    /// Current number of messages queued in memory and disk spillover.
    pub buffered: AtomicU64,
    /// Total ingress messages received from external sources.
    pub received: AtomicU64,
    /// Current number of messages in flight to the downstream sink.
    pub inflight: AtomicU64,
    /// Timestamp (epoch ms) of the last successful downstream delivery.
    pub last_success_ms: AtomicU64,
    /// Most recent error message observed by this bridge.
    pub last_error: Mutex<Option<String>>,
}

impl BridgeMetrics {
    /// Increment failure counter and record the latest diagnostic error string.
    pub fn record_error(&self, err: impl Into<String>) {
        self.failed.fetch_add(1, Ordering::Relaxed);
        *self.last_error.lock() = Some(err.into());
    }

    /// Increment sent counter by `count` and update `last_success_ms`.
    pub fn record_sent(&self, count: u64) {
        self.sent.fetch_add(count, Ordering::Relaxed);
        self.last_success_ms.store(now_ms(), Ordering::Relaxed);
    }

    /// Capture a serializable point-in-time snapshot of all counters.
    pub fn snapshot(&self) -> BridgeMetricsView {
        BridgeMetricsView {
            matched: self.matched.load(Ordering::Relaxed),
            sent: self.sent.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            retried: self.retried.load(Ordering::Relaxed),
            buffered: self.buffered.load(Ordering::Relaxed),
            received: self.received.load(Ordering::Relaxed),
            inflight: self.inflight.load(Ordering::Relaxed),
            last_success_ms: self.last_success_ms.load(Ordering::Relaxed),
            last_error: self.last_error.lock().clone(),
        }
    }
}

/// Serializable point-in-time view of [`BridgeMetrics`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeMetricsView {
    /// Total messages matched.
    pub matched: u64,
    /// Total messages successfully sent.
    pub sent: u64,
    /// Total failed deliveries.
    pub failed: u64,
    /// Total dropped messages.
    pub dropped: u64,
    /// Total retried message deliveries.
    pub retried: u64,
    /// Current buffered backlog size.
    pub buffered: u64,
    /// Total ingress messages received.
    pub received: u64,
    /// Current in-flight message count.
    pub inflight: u64,
    /// Timestamp (epoch ms) of the last successful delivery.
    pub last_success_ms: u64,
    /// Last recorded error string, if any.
    pub last_error: Option<String>,
}

/// Message envelope flowing through bridges (both egress sinks and ingress sources).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeMessage {
    /// Unique message identifier.
    pub id: String,
    /// MQTT topic associated with this message.
    pub topic: String,
    /// Raw payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    #[serde(default)]
    pub qos: u8,
    /// MQTT retain flag.
    #[serde(default)]
    pub retain: bool,
    /// Originating MQTT client identifier.
    #[serde(default)]
    pub client_id: String,
    /// Optional authenticated username.
    #[serde(default)]
    pub username: Option<String>,
    /// Creation/publish timestamp in Unix epoch milliseconds.
    #[serde(default = "now_ms")]
    pub timestamp_ms: u64,
    /// Optional key-value message headers.
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Optional protocol-specific structured metadata.
    #[serde(default)]
    pub metadata: Value,
}

impl BridgeMessage {
    pub(crate) fn next_id(ts: u64) -> String {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        format!("{ts}-{seq}")
    }

    /// Construct a new [`BridgeMessage`] with an auto-generated ID and current timestamp.
    pub fn new(topic: impl Into<String>, payload: impl Into<Vec<u8>>) -> Self {
        let ts = now_ms();
        Self {
            id: Self::next_id(ts),
            topic: topic.into(),
            payload: payload.into(),
            qos: 0,
            retain: false,
            client_id: String::new(),
            username: None,
            timestamp_ms: ts,
            headers: Vec::new(),
            metadata: Value::Null,
        }
    }

    /// Lossily decode payload bytes as UTF-8.
    pub fn payload_utf8_lossy(&self) -> String {
        String::from_utf8_lossy(&self.payload).into_owned()
    }

    /// Parse payload bytes as JSON [`Value`], falling back to a UTF-8 JSON string.
    pub fn payload_json(&self) -> Value {
        serde_json::from_slice::<Value>(&self.payload)
            .unwrap_or_else(|_| Value::String(self.payload_utf8_lossy()))
    }

    /// Convert this message into a JSON object suitable for `${field}` template rendering.
    pub fn to_template_value(&self) -> Value {
        crate::template::MessageRenderCtx::new(self).into_value()
    }

    pub(crate) fn template_value(&self, payload: Value, raw: String) -> Value {
        let mut m = Map::new();
        m.insert("id".into(), Value::String(self.id.clone()));
        m.insert("topic".into(), Value::String(self.topic.clone()));
        m.insert("qos".into(), Value::Number(self.qos.into()));
        m.insert("retain".into(), Value::Bool(self.retain));
        m.insert("clientid".into(), Value::String(self.client_id.clone()));
        m.insert(
            "username".into(),
            self.username
                .as_ref()
                .map(|u| Value::String(u.clone()))
                .unwrap_or(Value::Null),
        );
        m.insert("timestamp".into(), Value::Number(self.timestamp_ms.into()));
        m.insert("payload".into(), payload);
        m.insert("payload_raw".into(), Value::String(raw));
        if !self.metadata.is_null() {
            m.insert("metadata".into(), self.metadata.clone());
        }
        Value::Object(m)
    }
}

/// Callback invoked by ingress [`Source`] bridges to inject messages into the local broker.
pub type IngressCallback = Arc<dyn Fn(BridgeMessage) + Send + Sync>;

/// A synchronous callback returning normally is the ingress handoff boundary.
#[cfg(any(feature = "mq", feature = "grpc"))]
pub(crate) fn handoff(
    cb: &IngressCallback,
    msg: BridgeMessage,
    shutdown: &watch::Receiver<bool>,
) -> Result<(), BridgeError> {
    if *shutdown.borrow() || shutdown.has_changed().is_err() {
        return Err(BridgeError::Stopped);
    }
    cb(msg);
    Ok(())
}

/// Base connector lifecycle & health probe trait.
#[async_trait]
pub trait Connector: Send + Sync {
    /// Logical connector instance name.
    fn name(&self) -> &str;
    /// Stable connector type identifier (e.g. `"kafka"`, `"rabbitmq_source"`).
    fn connector_type(&self) -> &'static str;
    /// Establish initial connectivity to the external resource.
    async fn connect(&self) -> Result<(), BridgeError>;
    /// Gracefully release open connections and resources.
    async fn disconnect(&self) -> Result<(), BridgeError>;
    /// Actively probe downstream health.
    async fn health_check(&self) -> BridgeHealth;
}

/// Pluggable async egress Sink trait with native batching.
#[async_trait]
pub trait Sink: Connector {
    /// Deliver a batch of messages to the external system.
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError>;

    /// Convenience helper delivering a single message via [`Self::send_batch`].
    async fn send_one(&self, msg: &BridgeMessage) -> Result<(), BridgeError> {
        self.send_batch(std::slice::from_ref(msg)).await
    }
}

/// Pluggable async ingress Source trait (e.g. MQTT bridge, Kafka consumer, RabbitMQ consumer).
#[async_trait]
pub trait Source: Connector {
    /// Start consuming messages and invoking `cb` until `shutdown` signals `true`.
    async fn start_ingress(
        &self,
        cb: IngressCallback,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), BridgeError>;
}

/// Eviction strategy applied when both memory and disk buffers reach capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OverflowPolicy {
    /// Evict the oldest buffered message to make room for new arrivals.
    #[default]
    DropOldest,
    /// Reject and drop the incoming message.
    DropNewest,
}

/// Configuration for [`crate::buffer::HybridBuffer`] and async batch worker retries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BufferConfig {
    /// Maximum messages buffered in memory before spilling to disk or dropping.
    #[serde(default = "default_max_memory_items")]
    pub max_memory_items: usize,
    /// Maximum bytes retained by queued messages, including pending spills.
    #[serde(default = "default_max_memory_bytes")]
    pub max_memory_bytes: usize,
    /// Optional directory for segmented disk spillover files.
    #[serde(default)]
    pub disk_dir: Option<PathBuf>,
    /// Maximum live spill bytes. Retired prefixes are removed with their segments.
    #[serde(default = "default_max_disk_bytes")]
    pub max_disk_bytes: u64,
    /// Policy applied when all buffer tiers are full.
    #[serde(default)]
    pub overflow_policy: OverflowPolicy,
    /// Maximum messages grouped into a single `send_batch` call.
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    /// Maximum wait time (ms) to accumulate a full batch.
    #[serde(default = "default_batch_time_ms")]
    pub batch_time_ms: u64,
    /// Maximum retry attempts per failed batch before requeuing.
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    /// Initial exponential retry backoff in milliseconds.
    #[serde(default = "default_retry_backoff_ms")]
    pub retry_backoff_ms: u64,
}

impl Default for BufferConfig {
    fn default() -> Self {
        Self {
            max_memory_items: default_max_memory_items(),
            max_memory_bytes: default_max_memory_bytes(),
            disk_dir: None,
            max_disk_bytes: default_max_disk_bytes(),
            overflow_policy: OverflowPolicy::DropOldest,
            batch_size: default_batch_size(),
            batch_time_ms: default_batch_time_ms(),
            max_retries: default_max_retries(),
            retry_backoff_ms: default_retry_backoff_ms(),
        }
    }
}

fn default_max_memory_items() -> usize {
    10_000
}
fn default_max_memory_bytes() -> usize {
    64 * 1024 * 1024
}
fn default_max_disk_bytes() -> u64 {
    64 * 1024 * 1024
}
fn default_batch_size() -> usize {
    100
}
fn default_batch_time_ms() -> u64 {
    50
}
fn default_max_retries() -> u32 {
    3
}
fn default_retry_backoff_ms() -> u64 {
    200
}
fn default_true() -> bool {
    true
}

/// Top-level specification used to register a Data Bridge in [`crate::BridgeManager`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeSpec {
    /// Unique bridge identifier.
    pub id: String,
    /// Human-readable bridge name.
    pub name: String,
    /// Whether the bridge should run immediately upon registration.
    #[serde(default = "default_true")]
    pub enable: bool,
    /// Optional MQTT topic filters that auto-feed this bridge on local publish.
    #[serde(default)]
    pub topics: Vec<String>,
    /// Buffering, batching, and retry settings.
    #[serde(default)]
    pub buffer: BufferConfig,
    /// Circuit breaker failure protection settings.
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
    /// Connector-specific configuration.
    pub config: BridgeConfig,
}

/// Tagged union of all supported Data Bridge sink and source configurations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BridgeConfig {
    /// HTTP Webhook egress sink.
    Webhook(crate::webhook::WebhookSinkConfig),
    /// Bidirectional MQTT bridge (egress + ingress).
    Mqtt(crate::mqtt::MqttBridgeConfig),
    /// Redis RESP2/RESP3 TCP egress sink.
    Redis(crate::redis::RedisSinkConfig),
    /// Kafka / Redpanda Produce v3 egress sink.
    Kafka(crate::kafka::KafkaSinkConfig),
    /// Kafka / Redpanda Fetch v4 + Consumer Group ingress source.
    KafkaSource(crate::kafka::KafkaSourceConfig),
    /// ClickHouse HTTP INSERT egress sink.
    Clickhouse(crate::tsdb::ClickHouseSinkConfig),
    /// InfluxDB v1/v2 Line Protocol egress sink.
    Influxdb(crate::tsdb::InfluxDbSinkConfig),
    /// TimescaleDB / PostgreSQL HTTP or Wire v3 egress sink.
    Timescaledb(crate::tsdb::TimescaleDbSinkConfig),
    /// AWS S3 / MinIO SigV4 PutObject egress sink.
    S3(crate::s3::S3SinkConfig),
    /// NDJSON / CSV Batch Object Aggregator wrapping an S3 sink.
    S3Aggregator(crate::aggregator::S3AggregatorBridgeConfig),
    /// MySQL 4.1 Wire Protocol v10 prepared-statement egress sink.
    Mysql(crate::mysql_sink::MysqlSinkConfig),
    /// Elasticsearch / OpenSearch `_bulk` NDJSON egress sink.
    Elasticsearch(crate::elasticsearch::ElasticsearchSinkConfig),
    /// TDengine REST SQL / Schemaless egress sink.
    Tdengine(crate::tdengine::TdengineSinkConfig),
    /// RabbitMQ AMQP 0-9-1 egress sink with Publisher Confirms.
    Rabbitmq(crate::rabbitmq::RabbitMqSinkConfig),
    /// RabbitMQ AMQP 0-9-1 `Basic.Consume` ingress source.
    #[serde(alias = "rabbitmq_source")]
    RabbitmqSource(crate::rabbitmq::RabbitMqSourceConfig),
    /// NATS Text Protocol (`PUB`/`HPUB`) egress sink.
    Nats(crate::nats::NatsSinkConfig),
    /// MongoDB BSON document database sink.
    Mongodb(crate::mongo_sink::MongoSinkConfig),
    /// Apache Doris Stream Load HTTP PUT JSON-lines sink.
    Doris(crate::cloud::DorisSinkConfig),
    /// GreptimeDB HTTP InfluxDB Line Protocol / SQL sink.
    Greptimedb(crate::cloud::GreptimeDbSinkConfig),
    /// Apache IoTDB REST v2 `/rest/v2/insertTablet` sink.
    Iotdb(crate::cloud::IoTdbSinkConfig),
    /// AWS Kinesis Data Streams (`PutRecords` + SigV4) sink.
    Kinesis(crate::cloud::KinesisSinkConfig),
    /// AWS DynamoDB (`PutItem` / `BatchWriteItem` + SigV4) sink.
    Dynamodb(crate::cloud::DynamoDbSinkConfig),
    /// Google Cloud Pub/Sub (`:publish` + OAuth 2.0) sink.
    GcpPubsub(Box<crate::cloud::GcpPubSubSinkConfig>),
    /// Microsoft Azure Event Hubs (`/messages` + SAS HMAC-SHA256 / OAuth 2.0) sink.
    AzureEventHubs(Box<crate::cloud::AzureEventHubsSinkConfig>),
    /// Apache Pulsar WebSocket / HTTP producer sink.
    Pulsar(Box<crate::cloud::PulsarSinkConfig>),
    /// Apache RocketMQ 5.x gRPC / HTTP proxy producer sink.
    Rocketmq(crate::cloud::RocketMqSinkConfig),
    /// External gRPC `relayx.connector.v1.ConnectorPlugin` egress sink.
    GrpcPlugin(crate::plugin_grpc::GrpcPluginSinkConfig),
    /// External gRPC `relayx.connector.v1.ConnectorPlugin` streaming ingress source.
    GrpcPluginSource(crate::plugin_grpc::GrpcPluginSourceConfig),
}

impl BridgeConfig {
    /// Return the stable snake_case type name for this bridge configuration.
    pub fn kind_name(&self) -> &'static str {
        match self {
            BridgeConfig::Webhook(_) => "webhook",
            BridgeConfig::Mqtt(_) => "mqtt",
            BridgeConfig::Redis(_) => "redis",
            BridgeConfig::Kafka(_) => "kafka",
            BridgeConfig::KafkaSource(_) => "kafka_source",
            BridgeConfig::Clickhouse(_) => "clickhouse",
            BridgeConfig::Influxdb(_) => "influxdb",
            BridgeConfig::Timescaledb(_) => "timescaledb",
            BridgeConfig::S3(_) => "s3",
            BridgeConfig::S3Aggregator(_) => "s3_aggregator",
            BridgeConfig::Mysql(_) => "mysql",
            BridgeConfig::Elasticsearch(_) => "elasticsearch",
            BridgeConfig::Tdengine(_) => "tdengine",
            BridgeConfig::Rabbitmq(_) => "rabbitmq",
            BridgeConfig::RabbitmqSource(_) => "rabbitmq_source",
            BridgeConfig::Nats(_) => "nats",
            BridgeConfig::Mongodb(_) => "mongodb",
            BridgeConfig::Doris(_) => "doris",
            BridgeConfig::Greptimedb(_) => "greptimedb",
            BridgeConfig::Iotdb(_) => "iotdb",
            BridgeConfig::Kinesis(_) => "kinesis",
            BridgeConfig::Dynamodb(_) => "dynamodb",
            BridgeConfig::GcpPubsub(_) => "gcp_pubsub",
            BridgeConfig::AzureEventHubs(_) => "azure_event_hubs",
            BridgeConfig::Pulsar(_) => "pulsar",
            BridgeConfig::Rocketmq(_) => "rocketmq",
            BridgeConfig::GrpcPlugin(_) => "grpc_plugin",
            BridgeConfig::GrpcPluginSource(_) => "grpc_plugin_source",
        }
    }
}

/// Serializable runtime view of a managed bridge returned by [`crate::BridgeManager`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeView {
    /// Unique bridge identifier.
    pub id: String,
    /// Human-readable bridge name.
    pub name: String,
    /// Connector type label.
    pub bridge_type: String,
    /// Whether the bridge is enabled.
    pub enable: bool,
    /// Short lowercase status label.
    pub status: String,
    /// Detailed health state.
    pub health: BridgeHealth,
    /// Current circuit breaker state label.
    pub circuit_state: String,
    /// Auto-matched publish topic filters.
    pub topics: Vec<String>,
    /// Live metrics snapshot.
    pub metrics: BridgeMetricsView,
}

/// Return current wall-clock Unix epoch time in milliseconds.
pub fn now_ms() -> u64 {
    relayx_common::time::now_epoch_ms()
}

/// Read an HTTP error response body with a strict 64 KiB cap to prevent OOM on misbehaving servers.
pub(crate) async fn read_http_error_body(resp: reqwest::Response) -> String {
    const MAX_HTTP_ERROR_BODY_BYTES: usize = 64 * 1024;
    match relayx_common::http::read_bounded_body(resp, MAX_HTTP_ERROR_BODY_BYTES).await {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) => e.to_string(),
    }
}
