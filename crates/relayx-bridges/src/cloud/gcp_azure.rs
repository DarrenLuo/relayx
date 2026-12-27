//! Pure-Rust Google Cloud & Microsoft Azure Messaging Sinks:
//! - **GCP Pub/Sub** (`:publish` with [`OAuth2TokenProvider`] Bearer auth, [`GcpPubSubSink`])
//! - **Azure Event Hubs** (`/messages` with SAS HMAC-SHA256 via `ring` or OAuth2 Bearer auth, [`AzureEventHubsSink`])

use super::{azure_sas_token, build_http_client, validate_http_endpoint};
use crate::connector::{OAuth2Config, OAuth2TokenProvider};
use crate::template::render_message_template;
use crate::types::{
    now_ms, read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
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
        let auth = self.resolve_auth_header().await?;
        let messages: Vec<Value> = batch
            .iter()
            .map(|msg| {
                let mut attrs = Map::new();
                attrs.insert("mqtt_topic".into(), Value::String(msg.topic.clone()));
                if !msg.client_id.is_empty() {
                    attrs.insert(
                        "mqtt_client_id".into(),
                        Value::String(msg.client_id.clone()),
                    );
                }
                for (k, v) in &self.config.attributes {
                    attrs.insert(k.clone(), Value::String(render_message_template(v, msg)));
                }
                let mut entry = Map::new();
                entry.insert("data".into(), Value::String(BASE64.encode(&msg.payload)));
                entry.insert("attributes".into(), Value::Object(attrs));
                if let Some(ref ok_tpl) = self.config.ordering_key_template {
                    let key = render_message_template(ok_tpl, msg);
                    if !key.trim().is_empty() {
                        entry.insert("orderingKey".into(), Value::String(key));
                    }
                }
                Value::Object(entry)
            })
            .collect();

        let url = format!("{}:publish", self.topic_resource_url());
        let mut req = self
            .client
            .post(&url)
            .json(&json!({ "messages": messages }));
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

/// Pure-Rust Azure Event Hubs REST Sink (`/messages`) with SAS HMAC-SHA256 or OAuth 2.0 Bearer auth.
pub struct AzureEventHubsSink {
    name: String,
    endpoint: String,
    config: AzureEventHubsSinkConfig,
    client: reqwest::Client,
    oauth2: Option<Arc<OAuth2TokenProvider>>,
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

#[async_trait]
impl Sink for AzureEventHubsSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let auth = self.resolve_auth_header().await?;
        let url = format!("{}/messages", self.hub_resource_uri());
        let events: Vec<Value> = batch
            .iter()
            .map(|msg| {
                let mut broker_props = Map::new();
                if let Some(ref pk_tpl) = self.config.partition_key_template {
                    let pk = render_message_template(pk_tpl, msg);
                    if !pk.trim().is_empty() {
                        broker_props.insert("PartitionKey".into(), Value::String(pk));
                    }
                }
                let mut entry = json!({
                    "Body": msg.payload_utf8_lossy(),
                    "UserProperties": {
                        "mqtt_topic": msg.topic,
                        "mqtt_client_id": msg.client_id,
                        "mqtt_qos": msg.qos,
                    }
                });
                if !broker_props.is_empty() {
                    if let Some(obj) = entry.as_object_mut() {
                        obj.insert("BrokerProperties".into(), Value::Object(broker_props));
                    }
                }
                entry
            })
            .collect();

        let body =
            serde_json::to_vec(&events).map_err(|e| BridgeError::Serialization(e.to_string()))?;
        let mut req = self
            .client
            .post(&url)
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
