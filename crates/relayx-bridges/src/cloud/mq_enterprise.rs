//! Enterprise Messaging Connectors:
//! - **Apache Pulsar** WebSocket (`/ws/v2/producer/...` via `tokio-tungstenite`) & HTTP REST Producer ([`PulsarSink`])
//! - Re-exports **Apache RocketMQ 5.x** (`tonic` + `prost` gRPC proxy & HTTP fallback) from [`super::rocketmq`].

#[cfg(feature = "grpc")]
pub use super::rocketmq::{
    RocketMqMessage, RocketMqResource, RocketMqSendEntry, RocketMqSendRequest,
    RocketMqSendResponse, RocketMqStatus, RocketMqSystemProps, ROCKETMQ_GRPC_SEND_PATH,
    ROCKETMQ_STATUS_MULTIPLE_RESULTS, ROCKETMQ_STATUS_OK,
};
pub use super::rocketmq::{RocketMqProtocol, RocketMqSink, RocketMqSinkConfig};

use super::build_http_client;
use crate::auth_tls::ClientTlsConfig;
use crate::connector::{OAuth2Config, OAuth2TokenProvider};
use crate::template::render_message_template;
use crate::types::{
    read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::sync::Arc;

#[cfg(feature = "mq")]
use {
    crate::auth_tls::{build_tls_connector, split_host_port},
    futures_util::{SinkExt, StreamExt},
    rustls::pki_types::ServerName,
    std::time::Duration,
    tokio::io::{AsyncRead, AsyncWrite},
    tokio::net::TcpStream,
    tokio_tungstenite::tungstenite::client::IntoClientRequest,
    tokio_tungstenite::tungstenite::Message as WsMessage,
};

fn default_timeout_ms() -> u64 {
    10_000
}

fn default_pulsar_tenant() -> String {
    "public".into()
}

fn default_pulsar_ns() -> String {
    "default".into()
}

/// Transport protocol used by [`PulsarSink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PulsarMode {
    /// Native Apache Pulsar WebSocket Producer API (`/ws/v2/producer/persistent/...`).
    #[default]
    WebSocket,
    /// Apache Pulsar HTTP REST Produce API (`/topics/persistent/...`).
    Http,
}

/// Configuration for [`PulsarSink`].
#[derive(Clone, Serialize, Deserialize)]
pub struct PulsarSinkConfig {
    /// Pulsar broker/proxy base URL (`ws://host:8080`, `wss://...`, or `http://host:8080`).
    pub endpoint: String,
    /// Pulsar tenant name (defaults to `"public"`).
    #[serde(default = "default_pulsar_tenant")]
    pub tenant: String,
    /// Pulsar namespace name (defaults to `"default"`).
    #[serde(default = "default_pulsar_ns")]
    pub namespace: String,
    /// Pulsar topic name.
    pub topic: String,
    /// Transport mode (`web_socket` or `http`).
    #[serde(default)]
    pub mode: PulsarMode,
    /// Optional producer name query parameter.
    #[serde(default)]
    pub producer_name: Option<String>,
    /// Optional partition key template.
    #[serde(default)]
    pub key_template: Option<String>,
    /// Optional OAuth 2.0 token provider configuration.
    #[serde(default)]
    pub oauth2: Option<OAuth2Config>,
    /// Optional static JWT / Bearer authentication token.
    #[serde(default)]
    pub bearer_token: Option<String>,
    /// Optional TLS configuration for `wss://` WebSocket connections.
    #[serde(default)]
    pub tls: Option<ClientTlsConfig>,
    /// Request/handshake timeout in milliseconds (defaults to `10000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl fmt::Debug for PulsarSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PulsarSinkConfig")
            .field("endpoint", &self.endpoint)
            .field("tenant", &self.tenant)
            .field("namespace", &self.namespace)
            .field("topic", &self.topic)
            .field("mode", &self.mode)
            .field("oauth2", &self.oauth2)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Pure-Rust Apache Pulsar Producer Sink supporting WebSocket (`/ws/v2/producer`) and HTTP REST.
pub struct PulsarSink {
    name: String,
    endpoint: String,
    config: PulsarSinkConfig,
    http: reqwest::Client,
    oauth2: Option<Arc<OAuth2TokenProvider>>,
}

impl PulsarSink {
    /// Validate configuration and build a [`PulsarSink`].
    pub fn new(name: impl Into<String>, config: PulsarSinkConfig) -> Result<Self, BridgeError> {
        #[cfg(not(feature = "mq"))]
        if config.mode == PulsarMode::WebSocket {
            return Err(BridgeError::missing_feature(
                "Pulsar WebSocket transport",
                "mq",
            ));
        }
        let ep = config.endpoint.trim().trim_end_matches('/').to_string();
        if !(ep.starts_with("ws://")
            || ep.starts_with("wss://")
            || ep.starts_with("http://")
            || ep.starts_with("https://"))
        {
            return Err(BridgeError::Config(
                "Pulsar endpoint must start with ws://, wss://, http://, or https://".into(),
            ));
        }
        if config.topic.trim().is_empty() {
            return Err(BridgeError::Config("Pulsar topic cannot be empty".into()));
        }
        let oauth2 = match &config.oauth2 {
            Some(o) => Some(Arc::new(OAuth2TokenProvider::new(o.clone())?)),
            None => None,
        };
        let http = build_http_client(config.timeout_ms)?;
        Ok(Self {
            name: name.into(),
            endpoint: ep,
            config,
            http,
            oauth2,
        })
    }

    async fn resolve_auth_header(&self) -> Result<Option<String>, BridgeError> {
        if let Some(ref provider) = self.oauth2 {
            return Ok(Some(provider.get_authorization_header().await?));
        }
        Ok(self
            .config
            .bearer_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|t| format!("Bearer {t}")))
    }

    #[cfg(feature = "mq")]
    fn ws_producer_url(&self) -> String {
        let base = if let Some(rest) = self.endpoint.strip_prefix("http://") {
            format!("ws://{rest}")
        } else if let Some(rest) = self.endpoint.strip_prefix("https://") {
            format!("wss://{rest}")
        } else {
            self.endpoint.clone()
        };
        let mut url = format!(
            "{base}/ws/v2/producer/persistent/{}/{}/{}",
            self.config.tenant.trim(),
            self.config.namespace.trim(),
            self.config.topic.trim()
        );
        if let Some(ref prod) = self.config.producer_name {
            if !prod.trim().is_empty() {
                url.push_str(&format!("?producerName={}", prod.trim()));
            }
        }
        url
    }

    fn http_base_url(&self) -> String {
        if let Some(rest) = self.endpoint.strip_prefix("ws://") {
            format!("http://{rest}")
        } else if let Some(rest) = self.endpoint.strip_prefix("wss://") {
            format!("https://{rest}")
        } else {
            self.endpoint.clone()
        }
    }

    #[cfg(feature = "mq")]
    async fn send_via_ws_stream<S>(
        &self,
        stream: S,
        req: http::Request<()>,
        batch: &[BridgeMessage],
    ) -> Result<(), BridgeError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let timeout = Duration::from_millis(self.config.timeout_ms.max(250));
        let (mut ws, _) =
            tokio::time::timeout(timeout, tokio_tungstenite::client_async(req, stream))
                .await
                .map_err(|_| BridgeError::Timeout)?
                .map_err(|e| BridgeError::Connection(format!("Pulsar WS handshake failed: {e}")))?;

        for msg in batch {
            let mut frame = json!({
                "payload": BASE64.encode(&msg.payload),
                "context": msg.id,
                "properties": {
                    "mqtt_topic": msg.topic,
                    "mqtt_client_id": msg.client_id,
                }
            });
            if let Some(ref kt) = self.config.key_template {
                let rendered = render_message_template(kt, msg);
                if !rendered.trim().is_empty() {
                    if let Some(obj) = frame.as_object_mut() {
                        obj.insert("key".into(), Value::String(rendered));
                    }
                }
            }
            tokio::time::timeout(timeout, async {
                ws.send(WsMessage::Text(frame.to_string().into()))
                    .await
                    .map_err(|e| BridgeError::Connection(format!("Pulsar WS send failed: {e}")))?;
                await_pulsar_ack(&mut ws, &msg.id).await
            })
            .await
            .map_err(|_| BridgeError::Timeout)??;
        }
        let _ = ws.close(None).await;
        Ok(())
    }

    #[cfg(feature = "mq")]
    async fn send_via_websocket(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        let ws_url = self.ws_producer_url();
        let (scheme, rest) = ws_url
            .split_once("://")
            .ok_or_else(|| BridgeError::Config(format!("invalid Pulsar WS URL '{ws_url}'")))?;
        let host_port_raw = rest.split('/').next().unwrap_or(rest);
        let default_port = if scheme == "wss" { 443 } else { 80 };
        let (host, port) = split_host_port(host_port_raw, default_port)?;

        let mut req = ws_url
            .as_str()
            .into_client_request()
            .map_err(|e| BridgeError::Config(format!("invalid Pulsar WS request: {e}")))?;
        if let Some(auth) = self.resolve_auth_header().await? {
            let hv = http::HeaderValue::from_str(&auth)
                .map_err(|e| BridgeError::Config(format!("invalid Pulsar auth header: {e}")))?;
            req.headers_mut().insert(http::header::AUTHORIZATION, hv);
        }

        let timeout = Duration::from_millis(self.config.timeout_ms.max(250));
        let tcp = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
            .await
            .map_err(|_| BridgeError::Timeout)?
            .map_err(|e| BridgeError::Connection(format!("Pulsar TCP connect failed: {e}")))?;
        if scheme == "wss" {
            let tls_cfg = self.config.tls.clone().unwrap_or_default();
            let connector = build_tls_connector(&tls_cfg)?;
            let server_name = ServerName::try_from(host)
                .map_err(|e| BridgeError::Config(format!("invalid Pulsar TLS host: {e}")))?;
            let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| BridgeError::Timeout)?
                .map_err(|e| {
                    BridgeError::Connection(format!("Pulsar TLS handshake failed: {e}"))
                })?;
            self.send_via_ws_stream(tls_stream, req, batch).await
        } else {
            self.send_via_ws_stream(tcp, req, batch).await
        }
    }

    async fn send_via_http(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        let url = format!(
            "{}/topics/persistent/{}/{}/{}",
            self.http_base_url(),
            self.config.tenant.trim(),
            self.config.namespace.trim(),
            self.config.topic.trim()
        );
        let messages: Vec<Value> = batch
            .iter()
            .map(|msg| {
                json!({
                    "payload": BASE64.encode(&msg.payload),
                    "key": self.config.key_template.as_deref()
                        .map(|t| render_message_template(t, msg))
                        .unwrap_or_else(|| msg.topic.clone()),
                    "properties": {
                        "mqtt_topic": msg.topic,
                        "mqtt_client_id": msg.client_id,
                    }
                })
            })
            .collect();
        let mut req = self.http.post(&url).json(&json!({ "messages": messages }));
        if let Some(auth) = self.resolve_auth_header().await? {
            req = req.header("Authorization", auth);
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

#[cfg(feature = "mq")]
async fn await_pulsar_ack<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut tokio_tungstenite::WebSocketStream<S>,
    id: &str,
) -> Result<(), BridgeError> {
    loop {
        match ws.next().await {
            Some(Ok(WsMessage::Ping(data))) => ws
                .send(WsMessage::Pong(data))
                .await
                .map_err(|e| BridgeError::Connection(format!("Pulsar WS pong failed: {e}")))?,
            Some(Ok(WsMessage::Pong(_) | WsMessage::Frame(_))) => continue,
            None | Some(Ok(WsMessage::Close(_))) => {
                return Err(BridgeError::Connection(
                    "Pulsar WebSocket closed before ACK".into(),
                ))
            }
            Some(Err(e)) => {
                return Err(BridgeError::Connection(format!(
                    "Pulsar WS read failed: {e}"
                )))
            }
            Some(Ok(WsMessage::Text(t))) => return validate_pulsar_ws_ack(t.as_bytes(), id),
            Some(Ok(WsMessage::Binary(b))) => return validate_pulsar_ws_ack(&b, id),
        }
    }
}

#[cfg(feature = "mq")]
fn validate_pulsar_ws_ack(data: &[u8], id: &str) -> Result<(), BridgeError> {
    let parsed: Value = serde_json::from_slice(data)
        .map_err(|e| BridgeError::Protocol(format!("invalid Pulsar ACK JSON: {e}")))?;
    let result = parsed["result"].as_str().unwrap_or("missing result");
    if !result.eq_ignore_ascii_case("ok") {
        let reason = parsed["errorMsg"].as_str().unwrap_or(result);
        return Err(BridgeError::Protocol(format!(
            "Pulsar producer rejected message: {reason}"
        )));
    }
    if parsed
        .get("context")
        .filter(|c| !c.is_null())
        .is_some_and(|context| context != id)
    {
        return Err(BridgeError::Protocol("Pulsar ACK context mismatch".into()));
    }
    Ok(())
}

#[async_trait]
impl Connector for PulsarSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "pulsar"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let url = format!("{}/admin/v2/brokers/health", self.http_base_url());
        let mut req = self.http.get(&url);
        if let Ok(Some(auth)) = self.resolve_auth_header().await {
            req = req.header("Authorization", auth);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => BridgeHealth::Connected,
            Ok(resp) => BridgeHealth::Disconnected {
                reason: format!("Pulsar broker health returned HTTP {}", resp.status()),
            },
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[async_trait]
impl Sink for PulsarSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        #[cfg(feature = "mq")]
        if self.config.mode == PulsarMode::WebSocket {
            return self.send_via_websocket(batch).await;
        }
        self.send_via_http(batch).await
    }
}
