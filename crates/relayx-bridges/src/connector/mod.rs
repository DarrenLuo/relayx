//! Three-layer EMQX v5 Resource Model: **Connector -> Action / Source** (`emqx_connector`).
//!
//! Separates shared connection lifecycle, TLS/OAuth2 credentials, and live health probing
//! ([`ConnectorConfig`] / [`ConnectorStatus`]) from per-rule egress [`ActionConfig`]s and
//! ingress [`SourceConfig`]s managed with referential integrity by [`ResourceRegistry`].

pub mod oauth2;
pub mod probe;
pub mod registry;
mod registry_children;

pub use oauth2::{OAuth2Config, OAuth2Token, OAuth2TokenProvider, OAuth2View};
pub use registry::ResourceRegistry;

use crate::types::{now_ms, BridgeHealth};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

fn default_true() -> bool {
    true
}

/// Placeholder used by management views for credentials stored in plaintext.
pub const SECRET_MASK: &str = "******";

/// Credential names shared by connector and authentication chain configuration.
pub fn is_secret_field(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().replace('-', "_").as_str(),
        "password"
            | "passwd"
            | "secret"
            | "secret_key"
            | "secret_access_key"
            | "access_key_secret"
            | "api_key"
            | "x_api_key"
            | "api_secret"
            | "private_key"
            | "private_key_pem"
            | "passphrase"
            | "token"
            | "access_token"
            | "refresh_token"
            | "auth_token"
            | "session_token"
            | "client_secret"
            | "bearer_token"
            | "bind_password"
            | "sasl_password"
            | "sas_key"
            | "authorization"
            | "proxy_authorization"
            | "cookie"
    )
}

/// Strip credentials and query strings before displaying endpoint URLs.
pub fn redact_url(value: &str) -> String {
    if !value.contains("://") || !value.contains(['@', '?', '#']) {
        return value.to_owned();
    }
    let Ok(mut url) = reqwest::Url::parse(value) else {
        return SECRET_MASK.to_owned();
    };
    if url.set_password(None).is_err() || url.set_username("").is_err() {
        return SECRET_MASK.to_owned();
    }
    url.set_query(None);
    url.set_fragment(None);
    url.into()
}

/// Build a read-only view without changing stored credentials or sealed vault values.
pub fn redacted_config(config: &Value) -> Value {
    fn redact(value: &Value, sensitive: bool) -> Value {
        match value {
            Value::String(s)
                if s.starts_with("enc:v1:")
                    || s.starts_with("enc:vault:v1:")
                    || s.starts_with("enc:awskms:v1:") =>
            {
                value.clone()
            }
            Value::Object(fields) => Value::Object(
                fields
                    .iter()
                    .map(|(key, v)| (key.clone(), redact(v, sensitive || is_secret_field(key))))
                    .collect(),
            ),
            Value::Array(items) => match items.as_slice() {
                // Webhook headers are serialized as [name, value] pairs.
                [Value::String(key), v] if is_secret_field(key) => {
                    Value::Array(vec![Value::String(key.clone()), redact(v, true)])
                }
                _ => Value::Array(items.iter().map(|v| redact(v, sensitive)).collect()),
            },
            _ if sensitive => Value::String(SECRET_MASK.to_owned()),
            Value::String(s) => Value::String(redact_url(s)),
            _ => value.clone(),
        }
    }
    redact(config, false)
}

/// Supported external resource connector types in the three-layer resource model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorKind {
    /// HTTP / HTTPS Webhook connector.
    #[serde(alias = "http")]
    Webhook,
    /// Apache Kafka / Redpanda connector.
    Kafka,
    /// Remote MQTT 3.1.1 / 5.0 broker connector.
    Mqtt,
    /// PostgreSQL / TimescaleDB wire connector.
    #[serde(alias = "pgsql", alias = "postgresql", alias = "timescaledb")]
    Postgres,
    /// MySQL 8.0 / MariaDB connector.
    Mysql,
    /// Redis / Valkey RESP2/RESP3 connector.
    Redis,
    /// RabbitMQ AMQP 0-9-1 connector.
    #[serde(rename = "rabbitmq", alias = "rabbit_mq")]
    RabbitMq,
    /// NATS Core / JetStream connector.
    Nats,
    /// ClickHouse HTTP connector.
    #[serde(rename = "clickhouse", alias = "click_house")]
    ClickHouse,
    /// InfluxDB v1/v2 Line Protocol HTTP connector.
    #[serde(rename = "influxdb", alias = "influx_db")]
    InfluxDb,
    /// TDengine REST SQL / Schemaless connector.
    Tdengine,
    /// Elasticsearch / OpenSearch `_bulk` connector.
    Elasticsearch,
    /// AWS S3 / MinIO SigV4 object storage connector.
    S3,
    /// MongoDB BSON document database connector.
    #[serde(rename = "mongodb", alias = "mongo_db", alias = "mongo")]
    MongoDb,
    /// Apache Doris Stream Load OLAP connector.
    Doris,
    /// GreptimeDB time-series / SQL HTTP connector.
    #[serde(rename = "greptimedb", alias = "greptime_db", alias = "greptime")]
    GreptimeDb,
    /// Apache IoTDB REST v2 time-series connector.
    #[serde(rename = "iotdb", alias = "io_tdb", alias = "iot_db")]
    IoTdb,
    /// AWS Kinesis Data Streams SigV4 connector.
    Kinesis,
    /// AWS DynamoDB SigV4 NoSQL connector.
    #[serde(rename = "dynamodb", alias = "dynamo_db")]
    DynamoDb,
    /// Google Cloud Pub/Sub REST + OAuth 2.0 connector.
    #[serde(rename = "gcp_pubsub", alias = "gcp_pub_sub", alias = "pubsub")]
    GcpPubSub,
    /// Microsoft Azure Event Hubs SAS / OAuth 2.0 connector.
    #[serde(rename = "azure_event_hubs", alias = "eventhubs", alias = "event_hubs")]
    AzureEventHubs,
    /// Apache Pulsar WebSocket / HTTP producer connector.
    Pulsar,
    /// Apache RocketMQ 5.x gRPC / HTTP proxy connector.
    #[serde(rename = "rocketmq", alias = "rocket_mq")]
    RocketMq,
    /// External gRPC `relayx.connector.v1.ConnectorPlugin` connector.
    #[serde(rename = "grpc_plugin", alias = "plugin")]
    GrpcPlugin,
}

impl ConnectorKind {
    /// Return the stable lowercase snake_case identifier for this connector kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            ConnectorKind::Webhook => "webhook",
            ConnectorKind::Kafka => "kafka",
            ConnectorKind::Mqtt => "mqtt",
            ConnectorKind::Postgres => "postgres",
            ConnectorKind::Mysql => "mysql",
            ConnectorKind::Redis => "redis",
            ConnectorKind::RabbitMq => "rabbitmq",
            ConnectorKind::Nats => "nats",
            ConnectorKind::ClickHouse => "clickhouse",
            ConnectorKind::InfluxDb => "influxdb",
            ConnectorKind::Tdengine => "tdengine",
            ConnectorKind::Elasticsearch => "elasticsearch",
            ConnectorKind::S3 => "s3",
            ConnectorKind::MongoDb => "mongodb",
            ConnectorKind::Doris => "doris",
            ConnectorKind::GreptimeDb => "greptimedb",
            ConnectorKind::IoTdb => "iotdb",
            ConnectorKind::Kinesis => "kinesis",
            ConnectorKind::DynamoDb => "dynamodb",
            ConnectorKind::GcpPubSub => "gcp_pubsub",
            ConnectorKind::AzureEventHubs => "azure_event_hubs",
            ConnectorKind::Pulsar => "pulsar",
            ConnectorKind::RocketMq => "rocketmq",
            ConnectorKind::GrpcPlugin => "grpc_plugin",
        }
    }

    /// Returns `true` when this connector kind supports ingress [`SourceConfig`] consumers.
    pub const fn supports_source(self) -> bool {
        matches!(
            self,
            ConnectorKind::Mqtt
                | ConnectorKind::Kafka
                | ConnectorKind::RabbitMq
                | ConnectorKind::GrpcPlugin
        )
    }
}

impl fmt::Display for ConnectorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Live operational status reported for a connector, action, or source resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorStatus {
    /// Resource is connected and passing health probes.
    Connected,
    /// Resource is establishing initial connectivity.
    Connecting,
    /// Resource failed its last probe or lost connectivity.
    Disconnected,
    /// Resource is intentionally disabled or stopped.
    #[default]
    Stopped,
}

impl ConnectorStatus {
    /// Return a stable lowercase status string (`connected`, `connecting`, `disconnected`, `stopped`).
    pub const fn as_str(self) -> &'static str {
        match self {
            ConnectorStatus::Connected => "connected",
            ConnectorStatus::Connecting => "connecting",
            ConnectorStatus::Disconnected => "disconnected",
            ConnectorStatus::Stopped => "stopped",
        }
    }
}

impl From<&BridgeHealth> for ConnectorStatus {
    fn from(health: &BridgeHealth) -> Self {
        match health {
            BridgeHealth::Connected => ConnectorStatus::Connected,
            BridgeHealth::Connecting => ConnectorStatus::Connecting,
            BridgeHealth::Disconnected { .. } => ConnectorStatus::Disconnected,
            BridgeHealth::Stopped => ConnectorStatus::Stopped,
        }
    }
}

/// Configuration for a shared external [`ConnectorConfig`] resource.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorConfig {
    /// Unique connector name (e.g. `"prod_pg"`, `"corp_webhook"`).
    pub name: String,
    /// Connector protocol kind (accepts JSON key `"kind"` or `"type"`).
    #[serde(alias = "type")]
    pub kind: ConnectorKind,
    /// Whether this connector is enabled (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Protocol-specific connection settings (host/port, endpoint URL, TLS, credentials).
    #[serde(default)]
    pub config: Value,
    /// Optional OAuth 2.0 `client_credentials` token provider configuration.
    #[serde(default)]
    pub oauth2: Option<OAuth2Config>,
    /// Human-readable description.
    #[serde(default)]
    pub description: String,
}

/// Configuration for an egress [`ActionConfig`] (sink) bound to a named [`ConnectorConfig`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionConfig {
    /// Unique action name (e.g. `"insert_telemetry"`).
    pub name: String,
    /// Referenced [`ConnectorConfig::name`].
    pub connector: String,
    /// Whether this action is enabled (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Action-specific parameters merged on top of its connector config (topic, table, SQL, templates).
    #[serde(default)]
    pub parameters: Value,
    /// Optional MQTT topic filters that auto-feed this action on local publish.
    #[serde(default)]
    pub topics: Vec<String>,
    /// Human-readable description.
    #[serde(default)]
    pub description: String,
}

/// Configuration for an ingress [`SourceConfig`] bound to a named [`ConnectorConfig`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceConfig {
    /// Unique source name (e.g. `"consume_orders"`).
    pub name: String,
    /// Referenced [`ConnectorConfig::name`].
    pub connector: String,
    /// Whether this source is enabled (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Source-specific parameters merged on top of its connector config (queue, topic, group_id).
    #[serde(default)]
    pub parameters: Value,
    /// Human-readable description.
    #[serde(default)]
    pub description: String,
}

/// Lock-free atomic metrics tracked per connector, action, or source resource.
#[derive(Debug, Default)]
pub struct ResourceMetrics {
    /// Total matched invocations or probes.
    pub matched: AtomicU64,
    /// Total successful executions or probes.
    pub succeeded: AtomicU64,
    /// Total failed executions or probes.
    pub failed: AtomicU64,
    /// Total retried attempts.
    pub retried: AtomicU64,
    /// Total dropped messages.
    pub dropped: AtomicU64,
    /// Total ingress messages received (for sources).
    pub received: AtomicU64,
    /// Unix epoch ms of the most recent recorded activity.
    pub last_activity_ms: AtomicU64,
    /// Most recent error diagnostic, if any.
    pub last_error: Mutex<Option<String>>,
}

impl ResourceMetrics {
    /// Record a successful operation or probe.
    pub fn record_success(&self, count: u64) {
        self.matched.fetch_add(count, Ordering::Relaxed);
        self.succeeded.fetch_add(count, Ordering::Relaxed);
        self.last_activity_ms.store(now_ms(), Ordering::Relaxed);
    }

    /// Record a failed operation or probe with its diagnostic message.
    pub fn record_failure(&self, err: impl Into<String>) {
        self.matched.fetch_add(1, Ordering::Relaxed);
        self.failed.fetch_add(1, Ordering::Relaxed);
        self.last_activity_ms.store(now_ms(), Ordering::Relaxed);
        *self.last_error.lock() = Some(err.into());
    }

    /// Capture a serializable point-in-time snapshot of all counters.
    pub fn snapshot(&self) -> ResourceMetricsView {
        ResourceMetricsView {
            matched: self.matched.load(Ordering::Relaxed),
            success: self.succeeded.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            retried: self.retried.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            received: self.received.load(Ordering::Relaxed),
            last_activity_ms: self.last_activity_ms.load(Ordering::Relaxed),
            last_error: self.last_error.lock().clone(),
        }
    }
}

/// Serializable point-in-time snapshot of [`ResourceMetrics`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceMetricsView {
    /// Total matched operations or probes.
    pub matched: u64,
    /// Total successful operations or probes.
    #[serde(alias = "succeeded")]
    pub success: u64,
    /// Total failed operations or probes.
    pub failed: u64,
    /// Total retried attempts.
    pub retried: u64,
    /// Total dropped messages.
    pub dropped: u64,
    /// Total ingress messages received.
    pub received: u64,
    /// Timestamp (epoch ms) of last recorded activity.
    pub last_activity_ms: u64,
    /// Last recorded error string, if any.
    pub last_error: Option<String>,
}

/// Serializable runtime view of a registered connector returned by [`ResourceRegistry`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorView {
    /// Unique connector name.
    pub name: String,
    /// Connector protocol kind (accepts JSON key `"kind"` or `"type"`).
    #[serde(alias = "type")]
    pub kind: ConnectorKind,
    /// Whether this connector is enabled.
    pub enabled: bool,
    /// Live connectivity status.
    pub status: ConnectorStatus,
    /// Optional status diagnostic detail.
    pub status_reason: Option<String>,
    /// Connection configuration with plaintext credentials and URL secrets removed.
    pub config: Value,
    /// Redacted OAuth 2.0 configuration view (never exposes `client_secret`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oauth2: Option<OAuth2View>,
    /// Whether an OAuth 2.0 token provider is configured for this connector.
    pub oauth2_configured: bool,
    /// Human-readable description.
    pub description: String,
    /// Sorted names of actions currently referencing this connector.
    pub dependent_actions: Vec<String>,
    /// Sorted names of sources currently referencing this connector.
    pub dependent_sources: Vec<String>,
    /// Per-connector probe and token metrics snapshot.
    pub metrics: ResourceMetricsView,
    /// Creation timestamp in Unix epoch ms.
    pub created_at_ms: u64,
    /// Last update timestamp in Unix epoch ms.
    pub updated_at_ms: u64,
}

/// Serializable runtime view of a registered egress action returned by [`ResourceRegistry`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionView {
    /// Unique action name.
    pub name: String,
    /// Referenced connector name.
    pub connector: String,
    /// Protocol kind inherited from the referenced connector.
    pub connector_kind: ConnectorKind,
    /// Whether this action is enabled.
    pub enabled: bool,
    /// Effective operational status.
    pub status: ConnectorStatus,
    /// Action-specific parameter JSON.
    pub parameters: Value,
    /// MQTT topic filters auto-dispatched to this action.
    pub topics: Vec<String>,
    /// Human-readable description.
    pub description: String,
    /// Linked [`crate::BridgeManager`] bridge ID when active as a runtime bridge.
    pub bridge_id: Option<String>,
    /// Per-action metrics snapshot.
    pub metrics: ResourceMetricsView,
    /// Creation timestamp in Unix epoch ms.
    pub created_at_ms: u64,
    /// Last update timestamp in Unix epoch ms.
    pub updated_at_ms: u64,
}

/// Serializable runtime view of a registered ingress source returned by [`ResourceRegistry`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceView {
    /// Unique source name.
    pub name: String,
    /// Referenced connector name.
    pub connector: String,
    /// Protocol kind inherited from the referenced connector.
    pub connector_kind: ConnectorKind,
    /// Whether this source is enabled.
    pub enabled: bool,
    /// Effective operational status.
    pub status: ConnectorStatus,
    /// Source-specific parameter JSON.
    pub parameters: Value,
    /// Human-readable description.
    pub description: String,
    /// Linked [`crate::BridgeManager`] bridge ID when active as a runtime source bridge.
    pub bridge_id: Option<String>,
    /// Per-source metrics snapshot.
    pub metrics: ResourceMetricsView,
    /// Creation timestamp in Unix epoch ms.
    pub created_at_ms: u64,
    /// Last update timestamp in Unix epoch ms.
    pub updated_at_ms: u64,
}

/// Outcome of a live connectivity health probe returned by [`ResourceRegistry::probe_connector`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    /// Name of the probed connector.
    pub connector: String,
    /// Connector protocol kind (accepts JSON key `"kind"` or `"type"`).
    #[serde(alias = "type")]
    pub kind: ConnectorKind,
    /// `true` when the probe reached and authenticated with the downstream service.
    pub ok: bool,
    /// Resulting [`ConnectorStatus`].
    pub status: ConnectorStatus,
    /// End-to-end probe duration in milliseconds.
    pub latency_ms: u64,
    /// Human-readable diagnostic or success summary.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn header_pairs_hide_plaintext_and_keep_sealed_values() {
        let config = json!({"headers":[
            ["Authorization", "Bearer sensitive"],
            ["X-API-Key", "enc:v1:sealed"],
            ["Content-Type", "application/json"]
        ]});
        let view = redacted_config(&config);
        assert_eq!(view["headers"][0][1], SECRET_MASK);
        assert_eq!(view["headers"][1], config["headers"][1]);
        assert_eq!(view["headers"][2], config["headers"][2]);
    }
}
