//! Pure-Rust Google Cloud & Microsoft Azure Messaging Sinks:
//! - **GCP Pub/Sub** (`:publish` with [`OAuth2TokenProvider`] Bearer auth, [`GcpPubSubSink`])
//! - **Azure Event Hubs** (`/messages` with SAS HMAC-SHA256 via `ring` or OAuth2 Bearer auth, [`AzureEventHubsSink`])

use super::{azure_sas_token, build_http_client, validate_http_endpoint};
use crate::connector::{OAuth2Config, OAuth2TokenProvider};
use crate::template::MessageRenderCtx;
use crate::types::{
    now_ms, read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

fn default_timeout_ms() -> u64 {
    10_000
}

fn default_gcp_endpoint() -> String {
    "https://pubsub.googleapis.com".into()
}

fn default_sas_ttl_secs() -> u64 {
    3_600
}

// ============================================================================
// 1. GCP Pub/Sub Sink
// ============================================================================

const PUBSUB_MAX_MESSAGES: usize = 1_000;
const PUBSUB_MAX_BYTES: usize = 10 * 1024 * 1024;
const PUBLISH_PREFIX: &[u8] = br#"{"messages":["#;
const PUBLISH_SUFFIX: &[u8] = b"]}";

/// Configuration for [`GcpPubSubSink`].
#[derive(Clone, Serialize, Deserialize)]
pub struct GcpPubSubSinkConfig {
    /// GCP Pub/Sub API base URL (defaults to `"https://pubsub.googleapis.com"`).
    #[serde(default = "default_gcp_endpoint")]
    pub endpoint: String,
    /// Google Cloud project ID.
    pub project_id: String,
    /// Target Pub/Sub topic short name.
    pub topic: String,
    /// Optional ordering key template (e.g. `"${clientid}"`).
    #[serde(default)]
    pub ordering_key_template: Option<String>,
    /// Static or templated attributes attached to every published Pub/Sub message.
    #[serde(default)]
    pub attributes: Vec<(String, String)>,
    /// Optional OAuth 2.0 `client_credentials` token provider configuration.
    #[serde(default)]
    pub oauth2: Option<OAuth2Config>,
    /// Optional static Bearer token (used when `oauth2` is not configured).
    #[serde(default)]
    pub bearer_token: Option<String>,
    /// HTTP request timeout in milliseconds (defaults to `10000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl fmt::Debug for GcpPubSubSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcpPubSubSinkConfig")
            .field("endpoint", &self.endpoint)
            .field("project_id", &self.project_id)
            .field("topic", &self.topic)
            .field("ordering_key_template", &self.ordering_key_template)
            .field("oauth2", &self.oauth2)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Pure-Rust Google Cloud Pub/Sub REST Sink (`POST /v1/projects/{p}/topics/{t}:publish`).
pub struct GcpPubSubSink {
    name: String,
    endpoint: String,
    config: GcpPubSubSinkConfig,
    client: reqwest::Client,
    oauth2: Option<Arc<OAuth2TokenProvider>>,
    accepted: tokio::sync::Mutex<HashSet<(usize, String)>>,
}

impl GcpPubSubSink {
    /// Validate configuration and build a [`GcpPubSubSink`].
    pub fn new(name: impl Into<String>, config: GcpPubSubSinkConfig) -> Result<Self, BridgeError> {
        let endpoint = validate_http_endpoint(&config.endpoint, "GCP Pub/Sub")?;
        if config.project_id.trim().is_empty() || config.topic.trim().is_empty() {
            return Err(BridgeError::Config(
                "GCP Pub/Sub project_id and topic cannot be empty".into(),
            ));
        }
        let oauth2 = match &config.oauth2 {
            Some(o) => Some(Arc::new(OAuth2TokenProvider::new(o.clone())?)),
            None => None,
        };
        let client = build_http_client(config.timeout_ms)?;
        Ok(Self {
            name: name.into(),
            endpoint,
            config,
            client,
            oauth2,
            accepted: tokio::sync::Mutex::default(),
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

    fn encode_message(
        &self,
        ctx: &MessageRenderCtx<'_>,
        key: Option<&str>,
    ) -> Result<Vec<u8>, BridgeError> {
        let msg = ctx.msg;
        let mut attrs = Map::new();
        attrs.insert("mqtt_topic".into(), Value::String(msg.topic.clone()));
        if !msg.client_id.is_empty() {
            attrs.insert(
                "mqtt_client_id".into(),
                Value::String(msg.client_id.clone()),
            );
        }
        for (k, v) in &self.config.attributes {
            attrs.insert(k.clone(), Value::String(ctx.render(v)));
        }
        let mut entry = Map::new();
        entry.insert("data".into(), Value::String(BASE64.encode(&msg.payload)));
        entry.insert("attributes".into(), Value::Object(attrs));
        if let Some(key) = key {
            entry.insert("orderingKey".into(), Value::String(key.to_owned()));
        }
        let encoded =
            serde_json::to_vec(&entry).map_err(|e| BridgeError::Serialization(e.to_string()))?;
        if PUBLISH_PREFIX.len() + encoded.len() + PUBLISH_SUFFIX.len() > PUBSUB_MAX_BYTES {
            return Err(BridgeError::Serialization(format!(
                "GCP Pub/Sub message {} exceeds the 10 MiB publish request limit",
                msg.id
            )));
        }
        Ok(encoded)
    }

    async fn publish(&self, mut body: Vec<u8>) -> Result<(), BridgeError> {
        body.extend_from_slice(PUBLISH_SUFFIX);
        let url = format!("{}:publish", self.topic_resource_url());
        let mut req = self
            .client
            .post(url)
            .header("content-type", "application/json")
            .body(body);
        if let Some(hdr) = self.resolve_auth_header().await? {
            req = req.header("Authorization", hdr);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| BridgeError::Connection(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(BridgeError::Http {
                status: resp.status().as_u16(),
                body: read_http_error_body(resp).await,
            });
        }
        Ok(())
    }

    fn topic_resource_url(&self) -> String {
        format!(
            "{}/v1/projects/{}/topics/{}",
            self.endpoint,
            self.config.project_id.trim(),
            self.config.topic.trim()
        )
    }
}

#[async_trait]
impl Connector for GcpPubSubSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "gcp_pubsub"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let auth = match self.resolve_auth_header().await {
            Ok(a) => a,
            Err(e) => {
                return BridgeHealth::Disconnected {
                    reason: format!("GCP OAuth2 failed: {e}"),
                }
            }
        };
        let mut req = self.client.get(self.topic_resource_url());
        if let Some(hdr) = auth {
            req = req.header("Authorization", hdr);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => BridgeHealth::Connected,
            Ok(resp) => BridgeHealth::Disconnected {
                reason: format!("GCP Pub/Sub topic probe returned HTTP {}", resp.status()),
            },
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[async_trait]
impl Sink for GcpPubSubSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut accepted = self.accepted.lock().await;
        accepted.retain(|(i, id)| batch.get(*i).is_some_and(|msg| msg.id == *id));
        let mut groups: HashMap<Option<String>, Vec<_>> = HashMap::new();
        for (index, msg) in batch.iter().enumerate() {
            let position = (index, msg.id.clone());
            if accepted.contains(&position) {
                continue;
            }
            let ctx = MessageRenderCtx::new(msg);
            let key = self
                .config
                .ordering_key_template
                .as_deref()
                .map(|tpl| ctx.render(tpl))
                .filter(|key| !key.trim().is_empty());
            groups.entry(key).or_default().push((index, ctx));
        }

        // Keep groups in first-seen order, and messages within each group in FIFO order.
        let mut groups: Vec<_> = groups.into_iter().collect();
        groups.sort_unstable_by_key(|(_, group)| group[0].0);
        for (key, group) in groups {
            let mut body = PUBLISH_PREFIX.to_vec();
            let mut chunk = Vec::new();
            for (index, ctx) in group {
                let position = (index, batch[index].id.clone());
                let encoded = self.encode_message(&ctx, key.as_deref())?;
                // Include the next comma and closing delimiters in the wire size.
                let next_len = body.len()
                    + usize::from(!chunk.is_empty())
                    + encoded.len()
                    + PUBLISH_SUFFIX.len();
                if chunk.len() == PUBSUB_MAX_MESSAGES || next_len > PUBSUB_MAX_BYTES {
                    self.publish(body).await?;
                    accepted.extend(chunk.drain(..));
                    body = PUBLISH_PREFIX.to_vec();
                }
                if !chunk.is_empty() {
                    body.push(b',');
                }
                body.extend_from_slice(&encoded);
                chunk.push(position);
            }
            self.publish(body).await?;
            accepted.extend(chunk);
        }
        accepted.clear();
        Ok(())
    }
}

// ============================================================================
// 2. Azure Event Hubs Sink (SAS HMAC-SHA256 or OAuth2 Bearer)
// ============================================================================

/// Configuration for [`AzureEventHubsSink`].
#[derive(Clone, Serialize, Deserialize)]
pub struct AzureEventHubsSinkConfig {
    /// Event Hubs namespace base URL (e.g. `https://my-ns.servicebus.windows.net`).
    pub endpoint: String,
    /// Target Event Hub entity name.
    pub event_hub: String,
    /// Shared Access Policy name (`skn`) for SAS HMAC-SHA256 authentication.
    #[serde(default)]
    pub sas_key_name: Option<String>,
    /// Shared Access Policy key for SAS HMAC-SHA256 authentication.
    #[serde(default)]
    pub sas_key: Option<String>,
    /// Lifetime in seconds for generated SAS tokens (defaults to `3600`).
    #[serde(default = "default_sas_ttl_secs")]
    pub sas_ttl_secs: u64,
    /// Optional OAuth 2.0 `client_credentials` token provider (Azure Entra ID).
    #[serde(default)]
    pub oauth2: Option<OAuth2Config>,
    /// Optional static Bearer token.
    #[serde(default)]
    pub bearer_token: Option<String>,
    /// Optional partition key template sent in `BrokerProperties.PartitionKey`.
    #[serde(default)]
    pub partition_key_template: Option<String>,
    /// HTTP request timeout in milliseconds (defaults to `10000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl fmt::Debug for AzureEventHubsSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AzureEventHubsSinkConfig")
            .field("endpoint", &self.endpoint)
            .field("event_hub", &self.event_hub)
            .field("sas_key_name", &self.sas_key_name)
            .field("sas_key", &self.sas_key.as_ref().map(|_| "[REDACTED]"))
            .field("sas_ttl_secs", &self.sas_ttl_secs)
            .field("oauth2", &self.oauth2)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

const EVENT_HUBS_MAX_BATCH_BYTES: usize = 1024 * 1024;

/// Pure-Rust Azure Event Hubs REST Sink (`/messages`) with SAS HMAC-SHA256 or OAuth 2.0 Bearer auth.
pub struct AzureEventHubsSink {
    name: String,
    endpoint: String,
    config: AzureEventHubsSinkConfig,
    client: reqwest::Client,
    oauth2: Option<Arc<OAuth2TokenProvider>>,
    accepted: tokio::sync::Mutex<HashSet<(usize, String)>>,
}

impl AzureEventHubsSink {
    /// Validate configuration and build an [`AzureEventHubsSink`].
    pub fn new(
        name: impl Into<String>,
        config: AzureEventHubsSinkConfig,
    ) -> Result<Self, BridgeError> {
        let endpoint = validate_http_endpoint(&config.endpoint, "Azure Event Hubs")?;
        if config.event_hub.trim().is_empty() {
            return Err(BridgeError::Config(
                "Azure Event Hubs event_hub cannot be empty".into(),
            ));
        }
        let oauth2 = match &config.oauth2 {
            Some(o) => Some(Arc::new(OAuth2TokenProvider::new(o.clone())?)),
            None => None,
        };
        let client = build_http_client(config.timeout_ms)?;
        Ok(Self {
            name: name.into(),
            endpoint,
            config,
            client,
            oauth2,
            accepted: tokio::sync::Mutex::default(),
        })
    }

    fn hub_resource_uri(&self) -> String {
        format!("{}/{}", self.endpoint, self.config.event_hub.trim())
    }

    async fn resolve_auth_header(&self) -> Result<Option<String>, BridgeError> {
        if let Some(ref provider) = self.oauth2 {
            return Ok(Some(provider.get_authorization_header().await?));
        }
        if let Some(tok) = self
            .config
            .bearer_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(Some(format!("Bearer {tok}")));
        }
        if let (Some(skn), Some(key)) = (&self.config.sas_key_name, &self.config.sas_key) {
            if !skn.trim().is_empty() && !key.is_empty() {
                let expiry = (now_ms() / 1_000).saturating_add(self.config.sas_ttl_secs.max(60));
                let sas = azure_sas_token(&self.hub_resource_uri(), skn.trim(), key, expiry);
                return Ok(Some(sas));
            }
        }
        Ok(None)
    }
}

#[async_trait]
impl Connector for AzureEventHubsSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "azure_event_hubs"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let auth = match self.resolve_auth_header().await {
            Ok(a) => a,
            Err(e) => {
                return BridgeHealth::Disconnected {
                    reason: format!("Azure auth failed: {e}"),
                }
            }
        };
        let mut req = self.client.get(self.hub_resource_uri());
        if let Some(hdr) = auth {
            req = req.header("Authorization", hdr);
        }
        match req.send().await {
            Ok(resp)
                if resp.status().is_success()
                    || resp.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED =>
            {
                BridgeHealth::Connected
            }
            Ok(resp) => BridgeHealth::Disconnected {
                reason: format!("Azure Event Hubs probe returned HTTP {}", resp.status()),
            },
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

impl AzureEventHubsSink {
    fn encode_event(&self, msg: &BridgeMessage) -> Result<Vec<u8>, BridgeError> {
        if msg.payload.len() > EVENT_HUBS_MAX_BATCH_BYTES {
            return Err(BridgeError::Serialization(
                "Event Hubs payload exceeds 1 MiB".into(),
            ));
        }
        let mut broker_props = Map::new();
        if let Some(ref pk_tpl) = self.config.partition_key_template {
            let pk = MessageRenderCtx::new(msg).render(pk_tpl);
            if !pk.trim().is_empty() {
                broker_props.insert("PartitionKey".into(), Value::String(pk));
            }
        }
        let mut entry = json!({
            "UserProperties": {
                "mqtt_topic": msg.topic,
                "mqtt_client_id": msg.client_id,
                "mqtt_qos": msg.qos,
            }
        });
        match std::str::from_utf8(&msg.payload) {
            Ok(text) => entry["Body"] = Value::String(text.to_owned()),
            Err(_) => {
                entry["Body"] = Value::String(BASE64.encode(&msg.payload));
                entry["IsBodyBase64"] = Value::Bool(true);
            }
        }
        if !broker_props.is_empty() {
            entry["BrokerProperties"] = Value::Object(broker_props);
        }
        let encoded =
            serde_json::to_vec(&entry).map_err(|e| BridgeError::Serialization(e.to_string()))?;
        if encoded.len() + 2 > EVENT_HUBS_MAX_BATCH_BYTES {
            return Err(BridgeError::Serialization(
                "Event Hubs event exceeds 1 MiB request limit".into(),
            ));
        }
        Ok(encoded)
    }

    async fn publish(&self, mut body: Vec<u8>) -> Result<(), BridgeError> {
        body.push(b']');
        let auth = self.resolve_auth_header().await?;
        let url = format!("{}/messages", self.hub_resource_uri());
        let mut req = self
            .client
            .post(url)
            .header("content-type", "application/vnd.microsoft.servicebus.json")
            .body(body);
        if let Some(hdr) = auth {
            req = req.header("Authorization", hdr);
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
impl Sink for AzureEventHubsSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut accepted = self.accepted.lock().await;
        accepted.retain(|(i, id)| batch.get(*i).is_some_and(|msg| msg.id == *id));
        let mut body = vec![b'['];
        let mut chunk = Vec::new();
        for (index, msg) in batch.iter().enumerate() {
            let position = (index, msg.id.clone());
            if accepted.contains(&position) {
                continue;
            }
            let event = self.encode_event(msg)?;
            if body.len() + usize::from(!chunk.is_empty()) + event.len() + 1
                > EVENT_HUBS_MAX_BATCH_BYTES
            {
                self.publish(body).await?;
                accepted.extend(chunk.drain(..));
                body = vec![b'['];
            }
            if !chunk.is_empty() {
                body.push(b',');
            }
            body.extend_from_slice(&event);
            chunk.push(position);
        }
        if !chunk.is_empty() {
            self.publish(body).await?;
        }
        accepted.clear();
        Ok(())
    }
}
