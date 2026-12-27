//! Apache RocketMQ 5.x Producer Sink (`tonic`/`prost` HTTP/2 gRPC proxy + HTTP proxy fallback).

use super::{build_http_client, validate_http_endpoint};
use crate::auth_tls::install_rustls_ring_provider;
use crate::template::render_message_template;
use crate::types::{
    read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use http::uri::PathAndQuery;
use prost::Message as ProstMessage;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt;
use std::time::Duration;
use tonic::codec::ProstCodec;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint};

fn default_timeout_ms() -> u64 {
    10_000
}

fn default_rocketmq_client_id() -> String {
    "relayx-rocketmq-producer".into()
}

/// Canonical RocketMQ 5.x gRPC unary RPC path for `MessagingService/SendMessage`.
pub const ROCKETMQ_GRPC_SEND_PATH: &str = "/apache.rocketmq.v2.MessagingService/SendMessage";

/// RocketMQ 5.x `apache.rocketmq.v2.Code.OK` numeric status code (`20000`).
pub const ROCKETMQ_STATUS_OK: i32 = 20_000;

/// RocketMQ 5.x `apache.rocketmq.v2.Resource` protobuf wire message.
#[derive(Clone, PartialEq, ProstMessage)]
pub struct RocketMqResource {
    /// Resource namespace.
    #[prost(string, tag = "1")]
    pub resource_namespace: String,
    /// Topic or resource name.
    #[prost(string, tag = "2")]
    pub name: String,
}

/// RocketMQ 5.x `apache.rocketmq.v2.SystemProperties` protobuf wire message.
#[derive(Clone, PartialEq, ProstMessage)]
pub struct RocketMqSystemProps {
    /// Optional message tag.
    #[prost(string, optional, tag = "1")]
    pub tag: Option<String>,
    /// Indexed message keys.
    #[prost(string, repeated, tag = "2")]
    pub keys: Vec<String>,
    /// Client-assigned unique message ID.
    #[prost(string, tag = "3")]
    pub message_id: String,
}

/// RocketMQ 5.x `apache.rocketmq.v2.Message` protobuf wire message.
#[derive(Clone, PartialEq, ProstMessage)]
pub struct RocketMqMessage {
    /// Destination topic resource.
    #[prost(message, optional, tag = "1")]
    pub topic: Option<RocketMqResource>,
    /// Custom string user properties.
    #[prost(map = "string, string", tag = "2")]
    pub user_properties: HashMap<String, String>,
    /// System properties (tag, keys, message_id).
    #[prost(message, optional, tag = "3")]
    pub system_properties: Option<RocketMqSystemProps>,
    /// Raw message body bytes.
    #[prost(bytes = "vec", tag = "4")]
    pub body: Vec<u8>,
}

/// RocketMQ 5.x `apache.rocketmq.v2.SendMessageRequest` protobuf wire message.
#[derive(Clone, PartialEq, ProstMessage)]
pub struct RocketMqSendRequest {
    /// Batch of messages to send to RocketMQ 5.x proxy.
    #[prost(message, repeated, tag = "1")]
    pub messages: Vec<RocketMqMessage>,
}

/// RocketMQ 5.x `apache.rocketmq.v2.Status` protobuf wire message.
#[derive(Clone, PartialEq, ProstMessage)]
pub struct RocketMqStatus {
    /// RocketMQ v2 status code (`20000` = `OK`).
    #[prost(int32, tag = "1")]
    pub code: i32,
    /// Human-readable status diagnostic.
    #[prost(string, tag = "2")]
    pub message: String,
}

/// RocketMQ 5.x `apache.rocketmq.v2.SendResultEntry` protobuf wire message.
#[derive(Clone, PartialEq, ProstMessage)]
pub struct RocketMqSendEntry {
    /// Per-message status.
    #[prost(message, optional, tag = "1")]
    pub status: Option<RocketMqStatus>,
    /// Assigned broker message ID.
    #[prost(string, tag = "2")]
    pub message_id: String,
    /// Optional transaction ID.
    #[prost(string, tag = "3")]
    pub transaction_id: String,
    /// Offset assigned by the store.
    #[prost(int64, tag = "4")]
    pub offset: i64,
}

/// RocketMQ 5.x `apache.rocketmq.v2.SendMessageResponse` protobuf wire message.
#[derive(Clone, PartialEq, ProstMessage)]
pub struct RocketMqSendResponse {
    /// Top-level RPC status.
    #[prost(message, optional, tag = "1")]
    pub status: Option<RocketMqStatus>,
    /// Per-message send result entries.
    #[prost(message, repeated, tag = "2")]
    pub entries: Vec<RocketMqSendEntry>,
}

/// Transport protocol for [`RocketMqSink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RocketMqProtocol {
    /// Native RocketMQ 5.x HTTP/2 gRPC proxy (`tonic` + `prost`, default).
    #[default]
    Grpc,
    /// HTTP JSON proxy fallback (`POST /v5/messages`).
    Http,
}

/// Configuration for [`RocketMqSink`].
#[derive(Clone, Serialize, Deserialize)]
pub struct RocketMqSinkConfig {
    /// RocketMQ 5.x proxy endpoint (`http://127.0.0.1:8081` or `https://...`).
    pub endpoint: String,
    /// RocketMQ namespace (optional, defaults to empty string).
    #[serde(default)]
    pub namespace: String,
    /// Target RocketMQ topic name.
    pub topic: String,
    /// Optional message tag template.
    #[serde(default)]
    pub tag_template: Option<String>,
    /// Optional message key template.
    #[serde(default)]
    pub key_template: Option<String>,
    /// Transport protocol (`grpc` default, or `http` proxy fallback).
    #[serde(default)]
    pub protocol: RocketMqProtocol,
    /// Optional ACL access key.
    #[serde(default)]
    pub access_key: Option<String>,
    /// Optional ACL secret key.
    #[serde(default)]
    pub secret_key: Option<String>,
    /// Client ID reported in `x-mq-client-id` gRPC metadata.
    #[serde(default = "default_rocketmq_client_id")]
    pub client_id: String,
    /// RPC/HTTP timeout in milliseconds (defaults to `10000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl fmt::Debug for RocketMqSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RocketMqSinkConfig")
            .field("endpoint", &self.endpoint)
            .field("namespace", &self.namespace)
            .field("topic", &self.topic)
            .field("protocol", &self.protocol)
            .field("access_key", &self.access_key)
            .field(
                "secret_key",
                &self.secret_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_id", &self.client_id)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Pure-Rust Apache RocketMQ 5.x Producer Sink (`tonic`/`prost` gRPC proxy + HTTP fallback).
pub struct RocketMqSink {
    name: String,
    endpoint: String,
    config: RocketMqSinkConfig,
    http: reqwest::Client,
    grpc_channel: tokio::sync::RwLock<Option<Channel>>,
}

impl RocketMqSink {
    /// Validate configuration and build a [`RocketMqSink`].
    pub fn new(name: impl Into<String>, config: RocketMqSinkConfig) -> Result<Self, BridgeError> {
        let endpoint = validate_http_endpoint(&config.endpoint, "RocketMQ")?;
        if config.topic.trim().is_empty() {
            return Err(BridgeError::Config("RocketMQ topic cannot be empty".into()));
        }
        install_rustls_ring_provider();
        let http = build_http_client(config.timeout_ms)?;
        Ok(Self {
            name: name.into(),
            endpoint,
            config,
            http,
            grpc_channel: tokio::sync::RwLock::new(None),
        })
    }

    async fn get_or_connect_grpc(&self) -> Result<Channel, BridgeError> {
        if let Some(ch) = self.grpc_channel.read().await.as_ref() {
            return Ok(ch.clone());
        }
        let timeout = Duration::from_millis(self.config.timeout_ms.max(250));
        let ep = Endpoint::from_shared(self.endpoint.clone())
            .map_err(|e| BridgeError::Config(format!("invalid RocketMQ gRPC endpoint: {e}")))?
            .connect_timeout(timeout)
            .timeout(timeout);
        let channel = ep
            .connect()
            .await
            .map_err(|e| BridgeError::Connection(format!("RocketMQ gRPC connect failed: {e}")))?;
        *self.grpc_channel.write().await = Some(channel.clone());
        Ok(channel)
    }

    async fn send_via_grpc(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        let channel = self.get_or_connect_grpc().await?;
        let messages: Vec<RocketMqMessage> = batch
            .iter()
            .map(|msg| {
                let mut user_properties = HashMap::new();
                user_properties.insert("mqtt_topic".into(), msg.topic.clone());
                if !msg.client_id.is_empty() {
                    user_properties.insert("mqtt_client_id".into(), msg.client_id.clone());
                }
                let tag = self
                    .config
                    .tag_template
                    .as_deref()
                    .map(|t| render_message_template(t, msg))
                    .filter(|s| !s.trim().is_empty());
                let keys = self
                    .config
                    .key_template
                    .as_deref()
                    .map(|t| render_message_template(t, msg))
                    .filter(|s| !s.trim().is_empty())
                    .into_iter()
                    .collect();
                RocketMqMessage {
                    topic: Some(RocketMqResource {
                        resource_namespace: self.config.namespace.clone(),
                        name: self.config.topic.trim().to_string(),
                    }),
                    user_properties,
                    system_properties: Some(RocketMqSystemProps {
                        tag,
                        keys,
                        message_id: msg.id.clone(),
                    }),
                    body: msg.payload.clone(),
                }
            })
            .collect();

        let mut req = tonic::Request::new(RocketMqSendRequest { messages });
        if let Ok(v) = MetadataValue::try_from(self.config.client_id.as_str()) {
            req.metadata_mut().insert("x-mq-client-id", v);
        }
        if !self.config.namespace.is_empty() {
            if let Ok(v) = MetadataValue::try_from(self.config.namespace.as_str()) {
                req.metadata_mut().insert("x-mq-namespace", v);
            }
        }
        if let Ok(v) = MetadataValue::try_from("v2") {
            req.metadata_mut().insert("x-mq-protocol", v);
        }

        let mut grpc = tonic::client::Grpc::new(channel);
        grpc.ready()
            .await
            .map_err(|e| BridgeError::Connection(format!("RocketMQ gRPC not ready: {e}")))?;
        let path = PathAndQuery::from_static(ROCKETMQ_GRPC_SEND_PATH);
        let codec = ProstCodec::<RocketMqSendRequest, RocketMqSendResponse>::default();
        let resp = grpc
            .unary(req, path, codec)
            .await
            .map_err(|s| BridgeError::Protocol(format!("RocketMQ gRPC SendMessage failed: {s}")))?
            .into_inner();
        if let Some(st) = resp.status {
            if st.code != ROCKETMQ_STATUS_OK && st.code != 0 {
                return Err(BridgeError::Protocol(format!(
                    "RocketMQ SendMessage status {}: {}",
                    st.code, st.message
                )));
            }
        }
        Ok(())
    }

    async fn send_via_http(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        let url = format!("{}/v5/messages", self.endpoint);
        let messages: Vec<Value> = batch
            .iter()
            .map(|msg| {
                json!({
                    "topic": self.config.topic.trim(),
                    "namespace": self.config.namespace,
                    "tag": self.config.tag_template.as_deref().map(|t| render_message_template(t, msg)),
                    "keys": self.config.key_template.as_deref().map(|t| vec![render_message_template(t, msg)]).unwrap_or_default(),
                    "body": BASE64.encode(&msg.payload),
                    "properties": {
                        "mqtt_topic": msg.topic,
                        "mqtt_client_id": msg.client_id,
                    }
                })
            })
            .collect();
        let mut req = self.http.post(&url).json(&json!({ "messages": messages }));
        if let (Some(ak), Some(sk)) = (&self.config.access_key, &self.config.secret_key) {
            req = req.basic_auth(ak, Some(sk));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| BridgeError::Connection(e.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let err = read_http_error_body(resp).await;
            return Err(BridgeError::Http { status, body: err });
        }
        Ok(())
    }
}

#[async_trait]
impl Connector for RocketMqSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "rocketmq"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        if self.config.protocol == RocketMqProtocol::Grpc {
            let _ = self.get_or_connect_grpc().await?;
        }
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        *self.grpc_channel.write().await = None;
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        match self.config.protocol {
            RocketMqProtocol::Grpc => match self.get_or_connect_grpc().await {
                Ok(_) => BridgeHealth::Connected,
                Err(e) => BridgeHealth::Disconnected {
                    reason: e.to_string(),
                },
            },
            RocketMqProtocol::Http => {
                let url = format!("{}/health", self.endpoint);
                match self.http.get(&url).send().await {
                    Ok(resp) if resp.status().is_success() => BridgeHealth::Connected,
                    Ok(resp) => BridgeHealth::Disconnected {
                        reason: format!("RocketMQ HTTP proxy returned {}", resp.status()),
                    },
                    Err(e) => BridgeHealth::Disconnected {
                        reason: e.to_string(),
                    },
                }
            }
        }
    }
}

#[async_trait]
impl Sink for RocketMqSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        match self.config.protocol {
            RocketMqProtocol::Grpc => self.send_via_grpc(batch).await,
            RocketMqProtocol::Http => self.send_via_http(batch).await,
        }
    }
}
