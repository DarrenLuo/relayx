//! Pure-Rust NATS Sink (`emqx_bridge_nats`) powered by `async_nats`.
//!
//! Zero C dependencies! Supports TLS/mTLS (`rustls` + `ring`), token and username/password
//! authentication, NATS `PUB` and `HPUB` (with MQTT metadata headers), and flush verification.

use crate::auth_tls::ClientTlsConfig;
use crate::types::BridgeError;
use serde::{Deserialize, Serialize};

#[cfg(feature = "mq")]
use {
    crate::auth_tls::{build_tls_client_config, install_rustls_ring_provider},
    crate::template::MessageRenderCtx,
    crate::types::{BridgeHealth, BridgeMessage, Connector, Sink},
    async_nats::header::{HeaderName, HeaderValue},
    async_nats::{Client, ConnectOptions, HeaderMap},
    async_trait::async_trait,
    std::str::FromStr,
    std::time::Duration,
    tokio::sync::Mutex,
};

/// Configuration for `NatsSink`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatsSinkConfig {
    /// NATS server `host:port` or `nats://host:port` (e.g. `127.0.0.1:4222`).
    pub server: String,
    /// Target NATS subject template (e.g. `mqtt.${topic}` — `/` is mapped to `.` automatically
    /// when `replace_slashes_with_dots` is enabled).
    pub subject_template: String,
    /// Replace `/` in rendered subjects with `.` to match NATS hierarchical naming.
    #[serde(default = "default_true")]
    pub replace_slashes_with_dots: bool,
    /// Optional payload template; defaults to raw MQTT payload bytes.
    #[serde(default)]
    pub payload_template: Option<String>,
    /// Emit NATS `HPUB` frames including MQTT metadata headers.
    #[serde(default)]
    pub include_headers: bool,
    /// Optional NATS auth token.
    #[serde(default)]
    pub auth_token: Option<String>,
    /// Optional NATS username for user/pass authentication.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional NATS password for user/pass authentication.
    #[serde(default)]
    pub password: Option<String>,
    /// Optional TLS configuration for `tls://` NATS servers.
    #[serde(default)]
    pub tls: Option<ClientTlsConfig>,
    /// Connection pool concurrency hint (retained for config compatibility).
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    /// Socket connect and round-trip timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_true() -> bool {
    true
}
fn default_pool_size() -> usize {
    4
}
fn default_timeout_ms() -> u64 {
    5_000
}

/// Validate a NATS publish subject (non-empty, ASCII printable, no whitespace, wildcards, or empty tokens).
pub fn validate_nats_subject(subject: &str) -> Result<(), BridgeError> {
    if subject.is_empty()
        || subject
            .bytes()
            .any(|b| b <= b' ' || b == b'*' || b == b'>' || b == 0x7F)
        || subject.split('.').any(|tok| tok.is_empty())
    {
        return Err(BridgeError::Protocol(format!(
            "invalid NATS publish subject '{}'",
            subject
        )));
    }
    Ok(())
}

#[cfg(feature = "mq")]
/// Pure-Rust NATS Sink powered by `async_nats`, implementing [`Connector`] and [`Sink`].
pub struct NatsSink {
    name: String,
    config: NatsSinkConfig,
    tls_config: Option<rustls::ClientConfig>,
    client: Mutex<Option<Client>>,
}

#[cfg(feature = "mq")]
impl NatsSink {
    /// Validate configuration and build a `NatsSink`.
    pub fn new(name: impl Into<String>, config: NatsSinkConfig) -> Result<Self, BridgeError> {
        if config.server.trim().is_empty() || config.subject_template.trim().is_empty() {
            return Err(BridgeError::Config(
                "NATS server and subject_template cannot be empty".into(),
            ));
        }
        let tls_config = match &config.tls {
            Some(tls_cfg) => Some(build_tls_client_config(tls_cfg)?),
            None => None,
        };
        Ok(Self {
            name: name.into(),
            config,
            tls_config,
            client: Mutex::new(None),
        })
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms.max(200))
    }

    async fn open_client(&self) -> Result<Client, BridgeError> {
        install_rustls_ring_provider();
        let timeout = self.timeout();
        let mut opts = ConnectOptions::new()
            .name("relayx-bridge")
            .connection_timeout(timeout);

        if let Some(tok) = &self.config.auth_token {
            opts = opts.token(tok.clone());
        } else if let (Some(user), Some(pass)) = (&self.config.username, &self.config.password) {
            opts = opts.user_and_password(user.clone(), pass.clone());
        }
        if let Some(tls_cfg) = &self.tls_config {
            opts = opts.tls_client_config(tls_cfg.clone()).require_tls(true);
        }

        tokio::time::timeout(timeout, opts.connect(&self.config.server))
            .await
            .map_err(|_| BridgeError::Timeout)?
            .map_err(|e| BridgeError::Connection(format!("NATS connect failed: {}", e)))
    }

    async fn get_or_connect(&self) -> Result<Client, BridgeError> {
        {
            let guard = self.client.lock().await;
            if let Some(c) = guard.as_ref() {
                if matches!(
                    c.connection_state(),
                    async_nats::connection::State::Connected
                ) {
                    return Ok(c.clone());
                }
            }
        }
        let fresh = self.open_client().await?;
        let mut guard = self.client.lock().await;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    async fn invalidate_client(&self) {
        *self.client.lock().await = None;
    }

    fn format_subject(&self, ctx: &MessageRenderCtx<'_>) -> String {
        let rendered = ctx.render(&self.config.subject_template);
        if self.config.replace_slashes_with_dots {
            rendered.replace('/', ".")
        } else {
            rendered
        }
    }

    fn build_headers(msg: &BridgeMessage) -> HeaderMap {
        let mut headers = HeaderMap::new();
        insert_sanitized_header(&mut headers, "MQTT-Topic", &msg.topic);
        insert_sanitized_header(&mut headers, "MQTT-ClientId", &msg.client_id);
        insert_sanitized_header(&mut headers, "MQTT-QoS", &msg.qos.to_string());
        for (k, v) in &msg.headers {
            insert_sanitized_header(&mut headers, k, v);
        }
        headers
    }
}

#[cfg(feature = "mq")]
fn insert_sanitized_header(map: &mut HeaderMap, key: &str, value: &str) {
    let clean_k = key.replace(['\r', '\n', ':', ' '], "");
    let clean_v = value.replace(['\r', '\n'], " ");
    if clean_k.is_empty() {
        return;
    }
    if let (Ok(name), Ok(val)) = (
        HeaderName::from_str(&clean_k),
        HeaderValue::from_str(&clean_v),
    ) {
        map.append(name, val);
    }
}

#[cfg(feature = "mq")]
#[async_trait]
impl Connector for NatsSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "nats"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        let client = self.open_client().await?;
        *self.client.lock().await = Some(client);
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        if let Some(c) = self.client.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), c.flush()).await;
        }
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let timeout = self.timeout();
        match self.get_or_connect().await {
            Ok(client) => match tokio::time::timeout(timeout, client.flush()).await {
                Ok(Ok(())) => BridgeHealth::Connected,
                Ok(Err(e)) => {
                    self.invalidate_client().await;
                    BridgeHealth::Disconnected {
                        reason: e.to_string(),
                    }
                }
                Err(_) => {
                    self.invalidate_client().await;
                    BridgeHealth::Disconnected {
                        reason: "NATS health check timed out".into(),
                    }
                }
            },
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[cfg(feature = "mq")]
#[async_trait]
impl Sink for NatsSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut prepared = Vec::with_capacity(batch.len());
        for msg in batch {
            let ctx = MessageRenderCtx::new(msg);
            let subject = self.format_subject(&ctx);
            validate_nats_subject(&subject)?;
            let payload: bytes::Bytes = match &self.config.payload_template {
                Some(tpl) => ctx.render(tpl).into_bytes().into(),
                None => bytes::Bytes::copy_from_slice(&msg.payload),
            };
            let headers = self
                .config
                .include_headers
                .then(|| Self::build_headers(msg));
            prepared.push((subject, headers, payload));
        }

        let timeout = self.timeout();
        let client = self.get_or_connect().await?;
        let res = tokio::time::timeout(timeout, async {
            for (subject, headers, payload) in prepared {
                match headers {
                    Some(hdrs) => client
                        .publish_with_headers(subject, hdrs, payload)
                        .await
                        .map_err(|e| BridgeError::Connection(format!("NATS HPUB failed: {}", e)))?,
                    None => client
                        .publish(subject, payload)
                        .await
                        .map_err(|e| BridgeError::Connection(format!("NATS PUB failed: {}", e)))?,
                }
            }
            client
                .flush()
                .await
                .map_err(|e| BridgeError::Connection(format!("NATS flush failed: {}", e)))
        })
        .await
        .map_err(|_| BridgeError::Timeout)?;

        if res.is_err() {
            self.invalidate_client().await;
        }
        res
    }
}
