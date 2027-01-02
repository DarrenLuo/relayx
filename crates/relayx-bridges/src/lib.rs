//! EMQX-compatible Data Bridges & Connectors framework (`emqx_bridge` / `emqx_connector`).
//!
//! The default `full` feature enables all transports. Select `db` for database drivers,
//! `mq` for brokers and Pulsar WebSocket, and `grpc` for plugins and RocketMQ gRPC.
//! HTTP transports and all configuration types are always available. Creating a bridge
//! with a disabled transport returns [`BridgeError::Config`].
//!
//! Pure-Rust pluggable `Connector` / `Sink` / `Source` framework with:
//! - Async batching (`run_sink_worker`)
//! - Bounded memory + disk spillover queue (`HybridBuffer`)
//! - Lock-safe Circuit Breaker (`CircuitBreaker`)
//! - Health status (`Connected` / `Connecting` / `Disconnected` / `Stopped`) & lock-free per-bridge metrics
//! - Real pure-Rust sinks & sources powered by mature ecosystem crates (zero C dependencies):
//!   - HTTP Webhook (`WebhookSink` via `reqwest`)
//!   - Bidirectional MQTT Bridge (`MqttBridge` via `rumqttc`)
//!   - Redis RESP2 / RESP3 Sink (`RedisSink` via `redis`)
//!   - Kafka / Redpanda Sink (`KafkaSink`) & Consumer Group Source (`KafkaSource`) via `kafka-protocol` + `crc32c`
//!   - MySQL Prepared Statement Sink (`MysqlSink` via `mysql_async`)
//!   - PostgreSQL / TimescaleDB Wire v3 & HTTP Sink (`PgWireSink` via `tokio-postgres` + `tokio-postgres-rustls`, `TimescaleDbSink`)
//!   - ClickHouse HTTP INSERT Sink (`ClickHouseSink`)
//!   - InfluxDB Line Protocol Sink (`InfluxDbSink`)
//!   - TDengine REST SQL & Schemaless Sink (`TdengineSink`)
//!   - Elasticsearch / OpenSearch `_bulk` NDJSON Sink (`ElasticsearchSink`)
//!   - RabbitMQ AMQP 0-9-1 Sink & Consumer Source (`RabbitMqSink`, `RabbitMqSource` via `amqprs`)
//!   - NATS `PUB` / `HPUB` Sink (`NatsSink` via `async-nats`)
//!   - AWS S3 / MinIO SigV4 PutObject Sink (`S3Sink`) & NDJSON/CSV Batch Object Aggregator (`BatchAggregatorSink`)

pub mod aggregator;
pub mod auth_tls;
pub mod buffer;
pub mod circuit_breaker;
pub mod cloud;
pub mod connector;
pub mod elasticsearch;
pub mod kafka;
pub mod manager;
pub mod mongo_sink;
pub mod mqtt;
pub mod mysql_sink;
pub mod nats;
pub mod pg_wire;
pub mod plugin_grpc;
pub mod rabbitmq;
pub mod redis;
pub mod s3;
pub mod tdengine;
pub mod template;
pub mod tsdb;
pub mod types;
pub mod webhook;

pub use aggregator::{
    encode_csv_batch, encode_ndjson_batch, AggregateFormat, BatchAggregatorConfig,
    BatchAggregatorSink, S3AggregatorBridgeConfig,
};
pub use auth_tls::{ClientTlsConfig, ScramSha256Client};
pub use buffer::{run_sink_worker, HybridBuffer, PushResult};
pub use circuit_breaker::{CircuitBreaker, CircuitState};
pub use cloud::{
    azure_sas_token, json_to_dynamodb_attr, sigv4_sign_api_request, AzureEventHubsSink,
    AzureEventHubsSinkConfig, DorisSink, DorisSinkConfig, DynamoDbSink, DynamoDbSinkConfig,
    DynamoDbWriteMode, GcpPubSubSink, GcpPubSubSinkConfig, GreptimeDbSink, GreptimeDbSinkConfig,
    GreptimeMode, IoTdbSink, IoTdbSinkConfig, KinesisSink, KinesisSinkConfig, PulsarMode,
    PulsarSink, PulsarSinkConfig, RocketMqProtocol, RocketMqSink, RocketMqSinkConfig,
    SigV4ApiRequest, SigV4ApiSigned,
};
#[cfg(feature = "grpc")]
pub use cloud::{
    RocketMqMessage, RocketMqResource, RocketMqSendEntry, RocketMqSendRequest,
    RocketMqSendResponse, RocketMqStatus, RocketMqSystemProps, ROCKETMQ_GRPC_SEND_PATH,
    ROCKETMQ_STATUS_MULTIPLE_RESULTS, ROCKETMQ_STATUS_OK,
};
pub use connector::{
    ActionConfig, ActionView, ConnectorConfig, ConnectorKind, ConnectorStatus, ConnectorView,
    OAuth2Config, OAuth2Token, OAuth2TokenProvider, OAuth2View, ProbeResult, ResourceMetrics,
    ResourceMetricsView, ResourceRegistry, SourceConfig, SourceView,
};
pub use elasticsearch::{
    check_bulk_response_errors, ElasticsearchSink, ElasticsearchSinkConfig, EsAuth, EsBulkAction,
};
#[cfg(feature = "mq")]
pub use kafka::{
    crc32c, decode_consumer_protocol_assignment, decode_fetch_response_v4,
    decode_find_coordinator_response_v1, decode_heartbeat_response_v1,
    decode_join_group_response_v2, decode_list_offsets_response_v1, decode_metadata_response_v1,
    decode_offset_commit_response_v2, decode_offset_fetch_response_v3, decode_produce_response_v3,
    decode_record_batch_v2, decode_sasl_authenticate_response_v1,
    decode_sasl_handshake_response_v1, decode_sync_group_response_v1,
    encode_api_versions_request_v0, encode_consumer_protocol_assignment,
    encode_consumer_protocol_metadata, encode_fetch_request_v4, encode_find_coordinator_request_v1,
    encode_heartbeat_request_v1, encode_join_group_request_v2, encode_list_offsets_request_v1,
    encode_metadata_request_v1, encode_offset_commit_request_v2, encode_offset_fetch_request_v3,
    encode_produce_request_v3, encode_record_batch_v2, encode_record_batch_v2_with_compression,
    encode_sasl_authenticate_request_v1, encode_sasl_handshake_request_v1,
    encode_sync_group_request_v1, FetchRequestParams, JoinGroupRequestParams, KafkaConsumedRecord,
    KafkaCoordinatorInfo, KafkaFetchPartitionResult, KafkaJoinGroupMember, KafkaJoinGroupResult,
    KafkaListOffsetResult, KafkaOffsetCommitResult, KafkaOffsetFetchResult, KafkaSink, KafkaSource,
    KafkaSyncGroupResult, OffsetCheckpointStore, OffsetCommitRequestParams, SyncGroupRequestParams,
};
pub use kafka::{
    KafkaBrokerMeta, KafkaClusterMetadata, KafkaCompression, KafkaOffsetReset, KafkaPartitionMeta,
    KafkaProducePartitionResult, KafkaRecord, KafkaSaslConfig, KafkaSaslMechanism, KafkaSinkConfig,
    KafkaSourceConfig, KafkaTlsConfig, KafkaTopicMeta,
};
pub use manager::BridgeManager;
#[cfg(feature = "db")]
pub use mongo_sink::{message_to_bson_doc, MongoSink};
pub use mongo_sink::{redact_mongo_uri, MongoSinkConfig};
#[cfg(feature = "mq")]
pub use mqtt::MqttBridge;
pub use mqtt::{MqttBridgeConfig, MqttIngressRule};
#[cfg(feature = "db")]
pub use mysql_sink::MysqlSink;
pub use mysql_sink::{MysqlSinkConfig, MysqlSslMode};
#[cfg(feature = "mq")]
pub use nats::NatsSink;
pub use nats::{validate_nats_subject, NatsSinkConfig};
#[cfg(feature = "db")]
pub use pg_wire::PgWireSink;
pub use pg_wire::{PgSslMode, PgWireConfig};
pub use plugin_grpc::{
    validate_plugin_endpoint, ConnectorPluginInfo, ConnectorPluginRegistry, ConnectorPluginSpec,
    GrpcPluginSinkConfig, GrpcPluginSourceConfig, PluginAuthDecision, PluginAuthRequest,
    PluginAuthResult, PluginAuthzRequest, PluginAuthzResult, PluginBatchOutcome, PluginCapability,
    PluginProbeOutcome, GRPC_PATH_AUTHENTICATE, GRPC_PATH_AUTHORIZE, GRPC_PATH_DESCRIBE,
    GRPC_PATH_PROBE, GRPC_PATH_SEND_BATCH, GRPC_PATH_SUBSCRIBE, GRPC_SERVICE_NAME,
};
#[cfg(feature = "grpc")]
pub use plugin_grpc::{
    AuthenticateRequest, AuthenticateResponse, AuthorizeRequest, AuthorizeResponse,
    DescribeRequest, DescribeResponse, GrpcPluginClient, GrpcPluginSink, GrpcPluginSource,
    PluginBridgeMessage, ProbeRequest, ProbeResponse, SendBatchRequest, SendBatchResponse,
    SourceMessage, SubscribeRequest,
};
#[cfg(feature = "mq")]
pub use rabbitmq::{RabbitMqSink, RabbitMqSource};
pub use rabbitmq::{RabbitMqSinkConfig, RabbitMqSourceConfig};
#[cfg(feature = "db")]
pub use redis::RedisSink;
pub use redis::{build_redis_args, RedisCommand, RedisSinkConfig};
pub use s3::{
    aws_uri_encode, derive_sigv4_signing_key, sigv4_sign_put_object, unix_secs_to_amz_dates,
    S3Sink, S3SinkConfig, SigV4PutObjectRequest, SigV4SignedRequest,
};
pub use tdengine::{TdengineMode, TdengineSink, TdengineSinkConfig};
pub use template::{render_message_template, render_value_template, MessageRenderCtx, SqlDialect};
pub use tsdb::{
    escape_influx_measurement, escape_influx_string, escape_influx_tag, ClickHouseSink,
    ClickHouseSinkConfig, InfluxDbSink, InfluxDbSinkConfig, TimescaleDbSink, TimescaleDbSinkConfig,
    TimescaleMode,
};
pub use types::{
    BridgeConfig, BridgeError, BridgeHealth, BridgeMessage, BridgeMetrics, BridgeMetricsView,
    BridgeSpec, BridgeView, BufferConfig, CircuitBreakerConfig, Connector, IngressCallback,
    OverflowPolicy, Sink, Source,
};
pub use webhook::{WebhookSink, WebhookSinkConfig};

/// Optional bridge backends compiled into this crate.
pub fn compiled_features() -> &'static [&'static str] {
    &[
        #[cfg(any(feature = "db", feature = "mq"))]
        "bridges",
        #[cfg(feature = "grpc")]
        "grpc",
    ]
}

#[cfg(test)]
mod tests;
