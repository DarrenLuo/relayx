//! Live connectivity probing and Connector + Action/Source JSON merging into [`BridgeConfig`].

use super::oauth2::OAuth2TokenProvider;
use super::{ConnectorKind, ConnectorStatus, ProbeResult};
use crate::auth_tls::install_rustls_ring_provider;
use crate::cloud::{
    AzureEventHubsSink, AzureEventHubsSinkConfig, DorisSink, DorisSinkConfig, DynamoDbSink,
    DynamoDbSinkConfig, GcpPubSubSink, GcpPubSubSinkConfig, GreptimeDbSink, GreptimeDbSinkConfig,
    IoTdbSink, IoTdbSinkConfig, KinesisSink, KinesisSinkConfig, PulsarSink, PulsarSinkConfig,
    RocketMqSink, RocketMqSinkConfig,
};
use crate::elasticsearch::EsAuth;
use crate::tsdb::{TimescaleDbSinkConfig, TimescaleMode};
use crate::types::{BridgeConfig, BridgeError, BridgeHealth, Connector};
use crate::{
    ConnectorPluginRegistry, GrpcPluginSourceConfig, KafkaSourceConfig, PgWireConfig,
    RabbitMqSourceConfig,
};
#[cfg(feature = "grpc")]
use crate::{GrpcPluginSink, GrpcPluginSinkConfig};
#[cfg(feature = "mq")]
use crate::{
    KafkaSink, KafkaSinkConfig, MqttBridge, MqttBridgeConfig, NatsSink, NatsSinkConfig,
    RabbitMqSink, RabbitMqSinkConfig,
};
#[cfg(feature = "db")]
use crate::{
    MongoSink, MongoSinkConfig, MysqlSink, MysqlSinkConfig, PgWireSink, RedisSink, RedisSinkConfig,
};
use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Merge `overlay` JSON fields onto `base` JSON (recursively merging nested objects).
pub fn merge_json_objects(base: &Value, overlay: &Value) -> Value {
    match (base, overlay) {
        (Value::Object(b), Value::Object(o)) => {
            let mut out = b.clone();
            for (k, v) in o {
                if let Some(existing) = out.get(k) {
                    if existing.is_object() && v.is_object() {
                        out.insert(k.clone(), merge_json_objects(existing, v));
                        continue;
                    }
                }
                out.insert(k.clone(), v.clone());
            }
            Value::Object(out)
        }
        (Value::Null, other) => other.clone(),
        (other, Value::Null) => other.clone(),
        (_, other) => other.clone(),
    }
}

/// Merge a connector's connection JSON with an action's parameter JSON into a runnable [`BridgeConfig`].
pub fn compile_action_bridge_config(
    kind: ConnectorKind,
    conn_cfg: &Value,
    params: &Value,
    bearer_token: Option<&str>,
) -> Result<BridgeConfig, BridgeError> {
    compile_merged_action_config(kind, merge_json_objects(conn_cfg, params), bearer_token)
}

pub(super) fn compile_merged_action_config(
    kind: ConnectorKind,
    mut merged: Value,
    bearer_token: Option<&str>,
) -> Result<BridgeConfig, BridgeError> {
    if let Some(tok) = bearer_token {
        inject_bearer_token(kind, &mut merged, tok);
    }
    match kind {
        ConnectorKind::Webhook => Ok(BridgeConfig::Webhook(parse_cfg(merged, "webhook")?)),
        ConnectorKind::Kafka => Ok(BridgeConfig::Kafka(parse_cfg(merged, "kafka")?)),
        ConnectorKind::Mqtt => Ok(BridgeConfig::Mqtt(parse_cfg(merged, "mqtt")?)),
        ConnectorKind::Postgres => compile_postgres_bridge_config(merged),
        ConnectorKind::Mysql => Ok(BridgeConfig::Mysql(parse_cfg(merged, "mysql")?)),
        ConnectorKind::Redis => Ok(BridgeConfig::Redis(parse_cfg(merged, "redis")?)),
        ConnectorKind::RabbitMq => Ok(BridgeConfig::Rabbitmq(parse_cfg(merged, "rabbitmq")?)),
        ConnectorKind::Nats => Ok(BridgeConfig::Nats(parse_cfg(merged, "nats")?)),
        ConnectorKind::ClickHouse => Ok(BridgeConfig::Clickhouse(parse_cfg(merged, "clickhouse")?)),
        ConnectorKind::InfluxDb => Ok(BridgeConfig::Influxdb(parse_cfg(merged, "influxdb")?)),
        ConnectorKind::Tdengine => Ok(BridgeConfig::Tdengine(parse_cfg(merged, "tdengine")?)),
        ConnectorKind::Elasticsearch => Ok(BridgeConfig::Elasticsearch(parse_cfg(
            merged,
            "elasticsearch",
        )?)),
        ConnectorKind::S3 => Ok(BridgeConfig::S3(parse_cfg(merged, "s3")?)),
        ConnectorKind::MongoDb => Ok(BridgeConfig::Mongodb(parse_cfg(merged, "mongodb")?)),
        ConnectorKind::Doris => Ok(BridgeConfig::Doris(parse_cfg(merged, "doris")?)),
        ConnectorKind::GreptimeDb => Ok(BridgeConfig::Greptimedb(parse_cfg(merged, "greptimedb")?)),
        ConnectorKind::IoTdb => Ok(BridgeConfig::Iotdb(parse_cfg(merged, "iotdb")?)),
        ConnectorKind::Kinesis => Ok(BridgeConfig::Kinesis(parse_cfg(merged, "kinesis")?)),
        ConnectorKind::DynamoDb => Ok(BridgeConfig::Dynamodb(parse_cfg(merged, "dynamodb")?)),
        ConnectorKind::GcpPubSub => Ok(BridgeConfig::GcpPubsub(parse_cfg(merged, "gcp_pubsub")?)),
        ConnectorKind::AzureEventHubs => Ok(BridgeConfig::AzureEventHubs(parse_cfg(
            merged,
            "azure_event_hubs",
        )?)),
        ConnectorKind::Pulsar => Ok(BridgeConfig::Pulsar(parse_cfg(merged, "pulsar")?)),
        ConnectorKind::RocketMq => Ok(BridgeConfig::Rocketmq(parse_cfg(merged, "rocketmq")?)),
        ConnectorKind::GrpcPlugin => {
            Ok(BridgeConfig::GrpcPlugin(parse_cfg(merged, "grpc_plugin")?))
        }
    }
}

/// Merge a connector's connection JSON with a source's parameter JSON into a runnable [`BridgeConfig`].
pub fn compile_source_bridge_config(
    kind: ConnectorKind,
    conn_cfg: &Value,
    params: &Value,
) -> Result<BridgeConfig, BridgeError> {
    let merged = merge_json_objects(conn_cfg, params);
    match kind {
        ConnectorKind::Mqtt => Ok(BridgeConfig::Mqtt(parse_cfg(merged, "mqtt_source")?)),
        ConnectorKind::Kafka => {
            let cfg: KafkaSourceConfig = parse_cfg(merged, "kafka_source")?;
            Ok(BridgeConfig::KafkaSource(cfg))
        }
        ConnectorKind::RabbitMq => {
            let cfg: RabbitMqSourceConfig = parse_cfg(merged, "rabbitmq_source")?;
            Ok(BridgeConfig::RabbitmqSource(cfg))
        }
        ConnectorKind::GrpcPlugin => {
            let cfg: GrpcPluginSourceConfig = parse_cfg(merged, "grpc_plugin_source")?;
            Ok(BridgeConfig::GrpcPluginSource(cfg))
        }
        other => Err(BridgeError::Config(format!(
            "connector kind '{}' does not support ingress sources",
            other
        ))),
    }
}

/// Perform a live connectivity and authentication probe against a connector's downstream endpoint.
pub async fn probe_connector_live(
    name: &str,
    kind: ConnectorKind,
    config: &Value,
    oauth2: Option<&OAuth2TokenProvider>,
) -> ProbeResult {
    probe_connector_live_with_plugins(name, kind, config, oauth2, None).await
}

/// Perform a live connectivity probe with optional access to [`ConnectorPluginRegistry`].
pub async fn probe_connector_live_with_plugins(
    name: &str,
    kind: ConnectorKind,
    config: &Value,
    oauth2: Option<&OAuth2TokenProvider>,
    plugins: Option<&Arc<ConnectorPluginRegistry>>,
) -> ProbeResult {
    let started = Instant::now();
    // An unavailable transport must fail before any OAuth2 network request.
    #[cfg(not(all(feature = "db", feature = "mq", feature = "grpc")))]
    let oauth2 = match kind {
        #[cfg(not(feature = "db"))]
        ConnectorKind::Redis
        | ConnectorKind::Postgres
        | ConnectorKind::Mysql
        | ConnectorKind::MongoDb => None,
        #[cfg(not(feature = "mq"))]
        ConnectorKind::RabbitMq
        | ConnectorKind::Nats
        | ConnectorKind::Kafka
        | ConnectorKind::Mqtt => None,
        #[cfg(not(feature = "mq"))]
        ConnectorKind::Pulsar if config["mode"] != "http" => None,
        #[cfg(not(feature = "grpc"))]
        ConnectorKind::GrpcPlugin => None,
        #[cfg(not(feature = "grpc"))]
        ConnectorKind::RocketMq if config["protocol"] != "http" => None,
        _ => oauth2,
    };
    let auth_header = if let Some(provider) = oauth2 {
        match provider.get_authorization_header().await {
            Ok(hdr) => Some(hdr),
            Err(err) => {
                return ProbeResult {
                    connector: name.to_string(),
                    kind,
                    ok: false,
                    status: ConnectorStatus::Disconnected,
                    latency_ms: started.elapsed().as_millis() as u64,
                    message: format!("OAuth2 token acquisition failed: {err}"),
                };
            }
        }
    } else {
        None
    };

    let outcome = execute_kind_probe(name, kind, config, auth_header.as_deref(), plugins).await;
    let latency_ms = started.elapsed().as_millis() as u64;
    match outcome {
        Ok(msg) => ProbeResult {
            connector: name.to_string(),
            kind,
            ok: true,
            status: ConnectorStatus::Connected,
            latency_ms,
            message: msg,
        },
        Err(err) => ProbeResult {
            connector: name.to_string(),
            kind,
            ok: false,
            status: ConnectorStatus::Disconnected,
            latency_ms,
            message: err,
        },
    }
}

async fn execute_kind_probe(
    name: &str,
    kind: ConnectorKind,
    config: &Value,
    auth_header: Option<&str>,
    plugins: Option<&Arc<ConnectorPluginRegistry>>,
) -> Result<String, String> {
    match kind {
        ConnectorKind::Redis => probe_redis(name, config).await,
        ConnectorKind::Postgres => probe_postgres(name, config).await,
        ConnectorKind::Mysql => probe_mysql(name, config).await,
        ConnectorKind::RabbitMq => probe_rabbitmq(name, config).await,
        ConnectorKind::Nats => probe_nats(name, config).await,
        ConnectorKind::Kafka => probe_kafka(name, config).await,
        ConnectorKind::Mqtt => probe_mqtt(name, config).await,
        ConnectorKind::MongoDb => probe_mongodb(name, config).await,
        ConnectorKind::RocketMq => probe_rocketmq(name, config).await,
        ConnectorKind::Pulsar => probe_pulsar(name, config, auth_header).await,
        ConnectorKind::GrpcPlugin => probe_grpc_plugin(name, config, plugins).await,
        ConnectorKind::Doris
        | ConnectorKind::GreptimeDb
        | ConnectorKind::IoTdb
        | ConnectorKind::Kinesis
        | ConnectorKind::DynamoDb
        | ConnectorKind::GcpPubSub
        | ConnectorKind::AzureEventHubs => {
            probe_cloud_connector(name, kind, config, auth_header).await
        }
        ConnectorKind::Webhook
        | ConnectorKind::ClickHouse
        | ConnectorKind::InfluxDb
        | ConnectorKind::Tdengine
        | ConnectorKind::Elasticsearch
        | ConnectorKind::S3 => probe_http_connector(kind, config, auth_header).await,
    }
}

#[cfg(not(feature = "grpc"))]
async fn probe_grpc_plugin(
    _name: &str,
    _cfg: &Value,
    _plugins: Option<&Arc<ConnectorPluginRegistry>>,
) -> Result<String, String> {
    Err("gRPC probe requires the `grpc` feature on `relayx-bridges`".into())
}

#[cfg(feature = "grpc")]
async fn probe_grpc_plugin(
    name: &str,
    cfg: &Value,
    plugins: Option<&Arc<ConnectorPluginRegistry>>,
) -> Result<String, String> {
    let parsed: GrpcPluginSinkConfig =
        parse_cfg(cfg.clone(), "grpc_plugin").map_err(|e| e.to_string())?;
    if let Some(reg) = plugins {
        let outcome = reg
            .probe_named(&parsed.plugin_id, name, &parsed.config)
            .await
            .map_err(|e| e.to_string())?;
        return if outcome.ok {
            Ok(if outcome.message.is_empty() {
                "gRPC plugin probe succeeded".into()
            } else {
                outcome.message
            })
        } else {
            Err(outcome.message)
        };
    }
    let sink = GrpcPluginSink::new(name, parsed).map_err(|e| e.to_string())?;
    health_to_probe(sink.health_check().await, "gRPC plugin probe succeeded")
}

#[cfg(not(feature = "db"))]
async fn probe_mongodb(_name: &str, _cfg: &Value) -> Result<String, String> {
    Err("MongoDB probe requires the `db` feature on `relayx-bridges`".into())
}

#[cfg(feature = "db")]
async fn probe_mongodb(name: &str, cfg: &Value) -> Result<String, String> {
    let patched = with_defaults(
        cfg,
        &[
            ("database", json!("admin")),
            ("collection", json!("_probe")),
        ],
    );
    let parsed: MongoSinkConfig = parse_cfg(patched, "mongodb").map_err(|e| e.to_string())?;
    let sink = MongoSink::new(name, parsed).map_err(|e| e.to_string())?;
    let health = sink.health_check().await;
    let _ = sink.disconnect().await;
    health_to_probe(health, "MongoDB ping succeeded")
}

async fn probe_rocketmq(name: &str, cfg: &Value) -> Result<String, String> {
    let patched = with_defaults(cfg, &[("topic", json!("_probe"))]);
    let parsed: RocketMqSinkConfig = parse_cfg(patched, "rocketmq").map_err(|e| e.to_string())?;
    let sink = RocketMqSink::new(name, parsed).map_err(|e| e.to_string())?;
    let health = sink.health_check().await;
    let _ = sink.disconnect().await;
    health_to_probe(health, "RocketMQ proxy probe succeeded")
}

async fn probe_pulsar(
    name: &str,
    cfg: &Value,
    auth_header: Option<&str>,
) -> Result<String, String> {
    let mut patched = with_defaults(cfg, &[("topic", json!("_probe"))]);
    if let Some(tok) = strip_bearer_prefix(auth_header) {
        inject_bearer_token(ConnectorKind::Pulsar, &mut patched, tok);
    }
    let parsed: PulsarSinkConfig = parse_cfg(patched, "pulsar").map_err(|e| e.to_string())?;
    let sink = PulsarSink::new(name, parsed).map_err(|e| e.to_string())?;
    health_to_probe(sink.health_check().await, "Pulsar broker health succeeded")
}

async fn probe_cloud_connector(
    name: &str,
    kind: ConnectorKind,
    cfg: &Value,
    auth_header: Option<&str>,
) -> Result<String, String> {
    let mut patched = cfg.clone();
    if let Some(tok) = strip_bearer_prefix(auth_header) {
        inject_bearer_token(kind, &mut patched, tok);
    }
    let health = match kind {
        ConnectorKind::Doris => {
            let v = with_defaults(&patched, &[("database", json!("_")), ("table", json!("_"))]);
            let p: DorisSinkConfig = parse_cfg(v, "doris").map_err(|e| e.to_string())?;
            DorisSink::new(name, p)
                .map_err(|e| e.to_string())?
                .health_check()
                .await
        }
        ConnectorKind::GreptimeDb => {
            let p: GreptimeDbSinkConfig =
                parse_cfg(patched, "greptimedb").map_err(|e| e.to_string())?;
            GreptimeDbSink::new(name, p)
                .map_err(|e| e.to_string())?
                .health_check()
                .await
        }
        ConnectorKind::IoTdb => {
            let v = with_defaults(
                &patched,
                &[
                    ("measurements", json!(["s1"])),
                    ("data_types", json!(["TEXT"])),
                ],
            );
            let p: IoTdbSinkConfig = parse_cfg(v, "iotdb").map_err(|e| e.to_string())?;
            IoTdbSink::new(name, p)
                .map_err(|e| e.to_string())?
                .health_check()
                .await
        }
        ConnectorKind::Kinesis => {
            let v = with_defaults(&patched, &[("stream_name", json!("_probe"))]);
            let p: KinesisSinkConfig = parse_cfg(v, "kinesis").map_err(|e| e.to_string())?;
            KinesisSink::new(name, p)
                .map_err(|e| e.to_string())?
                .health_check()
                .await
        }
        ConnectorKind::DynamoDb => {
            let v = with_defaults(&patched, &[("table_name", json!("_probe"))]);
            let p: DynamoDbSinkConfig = parse_cfg(v, "dynamodb").map_err(|e| e.to_string())?;
            DynamoDbSink::new(name, p)
                .map_err(|e| e.to_string())?
                .health_check()
                .await
        }
        ConnectorKind::GcpPubSub => {
            let v = with_defaults(&patched, &[("topic", json!("_probe"))]);
            let p: GcpPubSubSinkConfig = parse_cfg(v, "gcp_pubsub").map_err(|e| e.to_string())?;
            GcpPubSubSink::new(name, p)
                .map_err(|e| e.to_string())?
                .health_check()
                .await
        }
        ConnectorKind::AzureEventHubs => {
            let v = with_defaults(&patched, &[("event_hub", json!("_probe"))]);
            let p: AzureEventHubsSinkConfig =
                parse_cfg(v, "azure_event_hubs").map_err(|e| e.to_string())?;
            AzureEventHubsSink::new(name, p)
                .map_err(|e| e.to_string())?
                .health_check()
                .await
        }
        _ => return Err(format!("unsupported cloud probe kind '{kind}'")),
    };
    health_to_probe(health, &format!("{kind} probe succeeded"))
}

fn strip_bearer_prefix(auth_header: Option<&str>) -> Option<&str> {
    let h = auth_header?.trim();
    Some(
        h.strip_prefix("Bearer ")
            .or_else(|| h.strip_prefix("bearer "))
            .unwrap_or(h),
    )
}

#[cfg(not(feature = "db"))]
async fn probe_redis(_name: &str, _cfg: &Value) -> Result<String, String> {
    Err("Redis probe requires the `db` feature on `relayx-bridges`".into())
}

#[cfg(feature = "db")]
async fn probe_redis(name: &str, cfg: &Value) -> Result<String, String> {
    let patched = with_defaults(cfg, &[("command", json!({"cmd": "raw", "args": ["PING"]}))]);
    let parsed: RedisSinkConfig = parse_cfg(patched, "redis").map_err(|e| e.to_string())?;
    let sink = RedisSink::new(name, parsed).map_err(|e| e.to_string())?;
    health_to_probe(sink.health_check().await, "Redis PING succeeded")
}

#[cfg(not(feature = "db"))]
async fn probe_postgres(_name: &str, _cfg: &Value) -> Result<String, String> {
    Err("PostgreSQL probe requires the `db` feature on `relayx-bridges`".into())
}

#[cfg(feature = "db")]
async fn probe_postgres(name: &str, cfg: &Value) -> Result<String, String> {
    let patched = with_defaults(cfg, &[("table", json!("_probe"))]);
    let parsed: PgWireConfig = parse_cfg(patched, "postgres").map_err(|e| e.to_string())?;
    let sink = PgWireSink::new(name, parsed).map_err(|e| e.to_string())?;
    let health = sink.health_check().await;
    let _ = sink.disconnect().await;
    health_to_probe(health, "PostgreSQL SELECT 1 succeeded")
}

#[cfg(not(feature = "db"))]
async fn probe_mysql(_name: &str, _cfg: &Value) -> Result<String, String> {
    Err("MySQL probe requires the `db` feature on `relayx-bridges`".into())
}

#[cfg(feature = "db")]
async fn probe_mysql(name: &str, cfg: &Value) -> Result<String, String> {
    let patched = with_defaults(
        cfg,
        &[
            ("username", json!("root")),
            ("database", json!("mysql")),
            ("table", json!("_probe")),
        ],
    );
    let parsed: MysqlSinkConfig = parse_cfg(patched, "mysql").map_err(|e| e.to_string())?;
    let sink = MysqlSink::new(name, parsed).map_err(|e| e.to_string())?;
    let health = sink.health_check().await;
    let _ = sink.disconnect().await;
    health_to_probe(health, "MySQL PING succeeded")
}

#[cfg(not(feature = "mq"))]
async fn probe_rabbitmq(_name: &str, _cfg: &Value) -> Result<String, String> {
    Err("RabbitMQ probe requires the `mq` feature on `relayx-bridges`".into())
}

#[cfg(feature = "mq")]
async fn probe_rabbitmq(name: &str, cfg: &Value) -> Result<String, String> {
    let patched = with_defaults(cfg, &[("publisher_confirms", json!(false))]);
    let parsed: RabbitMqSinkConfig = parse_cfg(patched, "rabbitmq").map_err(|e| e.to_string())?;
    let sink = RabbitMqSink::new(name, parsed).map_err(|e| e.to_string())?;
    let health = sink.health_check().await;
    let _ = sink.disconnect().await;
    health_to_probe(health, "RabbitMQ AMQP 0-9-1 handshake succeeded")
}

#[cfg(not(feature = "mq"))]
async fn probe_nats(_name: &str, _cfg: &Value) -> Result<String, String> {
    Err("NATS probe requires the `mq` feature on `relayx-bridges`".into())
}

#[cfg(feature = "mq")]
async fn probe_nats(name: &str, cfg: &Value) -> Result<String, String> {
    let patched = with_defaults(cfg, &[("subject_template", json!("_probe"))]);
    let parsed: NatsSinkConfig = parse_cfg(patched, "nats").map_err(|e| e.to_string())?;
    let sink = NatsSink::new(name, parsed).map_err(|e| e.to_string())?;
    let health = sink.health_check().await;
    let _ = sink.disconnect().await;
    health_to_probe(health, "NATS handshake and flush succeeded")
}

#[cfg(not(feature = "mq"))]
async fn probe_kafka(_name: &str, _cfg: &Value) -> Result<String, String> {
    Err("Kafka probe requires the `mq` feature on `relayx-bridges`".into())
}

#[cfg(feature = "mq")]
async fn probe_kafka(name: &str, cfg: &Value) -> Result<String, String> {
    let patched = with_defaults(cfg, &[("topic", json!("_probe"))]);
    let parsed: KafkaSinkConfig = parse_cfg(patched, "kafka").map_err(|e| e.to_string())?;
    let sink = KafkaSink::new(name, parsed).map_err(|e| e.to_string())?;
    let health = sink.health_check().await;
    let _ = sink.disconnect().await;
    health_to_probe(health, "Kafka ApiVersions probe succeeded")
}

#[cfg(not(feature = "mq"))]
async fn probe_mqtt(_name: &str, _cfg: &Value) -> Result<String, String> {
    Err("MQTT probe requires the `mq` feature on `relayx-bridges`".into())
}

#[cfg(feature = "mq")]
async fn probe_mqtt(name: &str, cfg: &Value) -> Result<String, String> {
    let parsed: MqttBridgeConfig = parse_cfg(cfg.clone(), "mqtt").map_err(|e| e.to_string())?;
    let bridge = MqttBridge::new(name, parsed).map_err(|e| e.to_string())?;
    bridge.connect().await.map_err(|e| e.to_string())?;
    let _ = bridge.disconnect().await;
    Ok("MQTT CONNECT/CONNACK succeeded".into())
}

async fn probe_http_connector(
    kind: ConnectorKind,
    cfg: &Value,
    auth_header: Option<&str>,
) -> Result<String, String> {
    let url = cfg
        .get("url")
        .or_else(|| cfg.get("endpoint"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{} connector requires a valid 'url' or 'endpoint'", kind))?;
    relayx_common::url::validate_http_url(url)
        .map_err(|e| format!("invalid {kind} probe URL: {e}"))?;
    let timeout_ms = cfg
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(5_000)
        .max(200);
    install_rustls_ring_provider();
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(timeout_ms))
        .build()
        .map_err(|e| format!("failed to build HTTP probe client: {e}"))?;
    // Keep protocol-specific probes on this client as well. Sink clients have
    // their own redirect policy and may forward credentials on a redirect.
    let native =
        auth_header.is_none() && cfg.get("url").is_none() && kind != ConnectorKind::Webhook;
    let req = if let Some(auth) = auth_header {
        client.get(url).header("Authorization", auth)
    } else if native {
        native_health_request(&client, kind, url, cfg)?
    } else {
        client.get(url)
    };
    let resp = req
        .send()
        .await
        .map_err(|e| format!("HTTP probe failed: {}", e.without_url()))?;
    let code = resp.status();
    if code.is_redirection() {
        return Err(format!("HTTP probe refused redirect ({code})"));
    }
    if native {
        return if code.is_success() || kind == ConnectorKind::S3 {
            Ok("HTTP endpoint probe succeeded".into())
        } else {
            Err(format!("HTTP {code}"))
        };
    }
    if code == reqwest::StatusCode::UNAUTHORIZED || code == reqwest::StatusCode::FORBIDDEN {
        return Err(format!("HTTP endpoint rejected authorization ({})", code));
    }
    if code.is_server_error() {
        return Err(format!("HTTP endpoint returned server error {}", code));
    }
    Ok(format!("HTTP endpoint reachable (status {})", code))
}

fn native_health_request(
    client: &reqwest::Client,
    kind: ConnectorKind,
    endpoint: &str,
    cfg: &Value,
) -> Result<reqwest::RequestBuilder, String> {
    let base = endpoint.trim_end_matches('/');
    let request = match kind {
        ConnectorKind::ClickHouse => client.get(format!("{base}/ping")),
        ConnectorKind::InfluxDb => client.get(format!("{base}/health")),
        ConnectorKind::S3 => client.head(endpoint),
        ConnectorKind::Tdengine => {
            let req = client.get(format!("{base}/-/ping"));
            match cfg["username"].as_str() {
                Some(user) => req.basic_auth(user, cfg["password"].as_str()),
                None => req,
            }
        }
        ConnectorKind::Elasticsearch => {
            let req = client.get(format!("{base}/_cluster/health"));
            let Some(auth) = cfg.get("auth") else {
                return Ok(req);
            };
            match serde_json::from_value::<EsAuth>(auth.clone()).map_err(|e| e.to_string())? {
                EsAuth::None => req,
                EsAuth::Basic { username, password } => req.basic_auth(username, Some(password)),
                EsAuth::ApiKey { api_key } => {
                    req.header("Authorization", format!("ApiKey {api_key}"))
                }
                EsAuth::Bearer { token } => req.bearer_auth(token),
            }
        }
        _ => unreachable!("only native HTTP probes have health endpoints"),
    };
    Ok(request)
}

fn compile_postgres_bridge_config(merged: Value) -> Result<BridgeConfig, BridgeError> {
    if merged.get("wire").is_some() || merged.get("mode").is_some() {
        let cfg: TimescaleDbSinkConfig = parse_cfg(merged, "postgres")?;
        return Ok(BridgeConfig::Timescaledb(cfg));
    }
    let wire_cfg: PgWireConfig = parse_cfg(merged, "postgres")?;
    let ts_cfg = TimescaleDbSinkConfig {
        endpoint: wire_cfg.server.clone(),
        table: wire_cfg.table.clone(),
        mode: TimescaleMode::Wire,
        bearer_token: None,
        api_key: None,
        columns: Vec::new(),
        timeout_ms: wire_cfg.timeout_ms,
        wire: Some(wire_cfg),
    };
    Ok(BridgeConfig::Timescaledb(ts_cfg))
}

fn inject_bearer_token(kind: ConnectorKind, merged: &mut Value, token: &str) {
    let Some(obj) = merged.as_object_mut() else {
        return;
    };
    match kind {
        ConnectorKind::Webhook => {
            let headers = obj
                .entry("headers")
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(arr) = headers.as_array_mut() {
                arr.push(json!(["Authorization", format!("Bearer {token}")]));
            }
        }
        ConnectorKind::InfluxDb => {
            obj.entry("token")
                .or_insert_with(|| Value::String(token.to_string()));
        }
        ConnectorKind::Postgres
        | ConnectorKind::GreptimeDb
        | ConnectorKind::GcpPubSub
        | ConnectorKind::AzureEventHubs
        | ConnectorKind::Pulsar => {
            obj.entry("bearer_token")
                .or_insert_with(|| Value::String(token.to_string()));
        }
        _ => {}
    }
}

fn with_defaults(cfg: &Value, defaults: &[(&str, Value)]) -> Value {
    let mut map = cfg.as_object().cloned().unwrap_or_else(Map::new);
    for (k, v) in defaults {
        map.entry((*k).to_string()).or_insert_with(|| v.clone());
    }
    Value::Object(map)
}

fn parse_cfg<T: serde::de::DeserializeOwned>(val: Value, label: &str) -> Result<T, BridgeError> {
    serde_json::from_value(val)
        .map_err(|e| BridgeError::Config(format!("invalid {label} configuration: {e}")))
}

fn health_to_probe(health: BridgeHealth, ok_msg: &str) -> Result<String, String> {
    match health {
        BridgeHealth::Connected => Ok(ok_msg.to_string()),
        BridgeHealth::Disconnected { reason } => Err(reason),
        BridgeHealth::Connecting => Err("connector still connecting".into()),
        BridgeHealth::Stopped => Err("connector is stopped".into()),
    }
}
