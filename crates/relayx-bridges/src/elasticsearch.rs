//! Pure-Rust Elasticsearch / OpenSearch `_bulk` NDJSON Sink (`emqx_bridge_elasticsearch`).
//!
//! Formats spec-compliant NDJSON `_bulk` payloads, supports index/document/ID templating,
//! Basic / ApiKey / Bearer authentication, optional ingest pipeline routing, bounded response
//! body reading via [`relayx_common::http::read_bounded_body`], and per-item error checking.

use crate::template::render_message_template;
use crate::types::{
    read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

const MAX_BULK_RESPONSE_BYTES: usize = 1024 * 1024;

/// Bulk indexing action supported by Elasticsearch / OpenSearch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EsBulkAction {
    /// Upsert document (`{"index": ...}`).
    #[default]
    Index,
    /// Fail if document ID already exists (`{"create": ...}`).
    Create,
}

impl EsBulkAction {
    fn as_str(self) -> &'static str {
        match self {
            EsBulkAction::Index => "index",
            EsBulkAction::Create => "create",
        }
    }
}

/// Authentication method for Elasticsearch / OpenSearch HTTP requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EsAuth {
    /// No HTTP authentication header.
    #[default]
    None,
    /// HTTP Basic authentication (`Authorization: Basic ...`).
    Basic {
        /// Account username.
        username: String,
        /// Account password.
        password: String,
    },
    /// Elastic API key (`Authorization: ApiKey ...`).
    ApiKey {
        /// Encoded Elastic API key string.
        api_key: String,
    },
    /// OAuth / JWT bearer token (`Authorization: Bearer ...`).
    Bearer {
        /// Raw bearer token string.
        token: String,
    },
}

/// Configuration for [`ElasticsearchSink`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElasticsearchSinkConfig {
    /// Base HTTP(S) endpoint (e.g. `http://127.0.0.1:9200`).
    pub endpoint: String,
    /// Target index name (supports `${topic}`, `${clientid}`, `${payload.*}` templates).
    pub index: String,
    /// Optional document `_id` template.
    #[serde(default)]
    pub id_template: Option<String>,
    /// Optional JSON document body template; defaults to standard message envelope.
    #[serde(default)]
    pub doc_template: Option<String>,
    /// Bulk action (`index` or `create`).
    #[serde(default)]
    pub action: EsBulkAction,
    /// Optional HTTP authentication.
    #[serde(default)]
    pub auth: EsAuth,
    /// Optional ingest pipeline name (`?pipeline=...`).
    #[serde(default)]
    pub pipeline: Option<String>,
    /// HTTP request timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    5_000
}

/// Pure-Rust Elasticsearch / OpenSearch `_bulk` Sink implementing [`Connector`] and [`Sink`].
pub struct ElasticsearchSink {
    name: String,
    config: ElasticsearchSinkConfig,
    client: reqwest::Client,
}

impl ElasticsearchSink {
    /// Validate configuration and build an [`ElasticsearchSink`].
    pub fn new(
        name: impl Into<String>,
        config: ElasticsearchSinkConfig,
    ) -> Result<Self, BridgeError> {
        if config.endpoint.trim().is_empty() || config.index.trim().is_empty() {
            return Err(BridgeError::Config(
                "Elasticsearch endpoint and index cannot be empty".into(),
            ));
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.timeout_ms.max(200)))
            .build()
            .map_err(|e| BridgeError::Config(e.to_string()))?;
        Ok(Self {
            name: name.into(),
            config,
            client,
        })
    }

    /// Build the target `_bulk` endpoint URL (including optional `?pipeline=`).
    pub fn bulk_url(&self) -> String {
        let base = self.config.endpoint.trim_end_matches('/');
        match &self.config.pipeline {
            Some(p) if !p.trim().is_empty() => format!("{}/_bulk?pipeline={}", base, p.trim()),
            _ => format!("{}/_bulk", base),
        }
    }

    /// Encode a batch of [`BridgeMessage`]s into spec-compliant `_bulk` NDJSON (with trailing `\n`).
    pub fn encode_bulk_ndjson(&self, batch: &[BridgeMessage]) -> String {
        let mut out = String::with_capacity(batch.len() * 192);
        let action_key = self.config.action.as_str();

        for msg in batch {
            let index = render_message_template(&self.config.index, msg);
            let meta = match &self.config.id_template {
                Some(id_tpl) => {
                    let id = render_message_template(id_tpl, msg);
                    json!({ action_key: { "_index": index, "_id": id } })
                }
                None => json!({ action_key: { "_index": index } }),
            };
            let doc_line = match &self.config.doc_template {
                Some(tpl) => {
                    let rendered = render_message_template(tpl, msg);
                    serde_json::from_str::<Value>(&rendered)
                        .and_then(|v| serde_json::to_string(&v))
                        .unwrap_or_else(|_| {
                            serde_json::to_string(&json!({ "message": rendered }))
                                .unwrap_or_else(|_| "{}".into())
                        })
                }
                None => {
                    serde_json::to_string(&msg.to_template_value()).unwrap_or_else(|_| "{}".into())
                }
            };

            out.push_str(&meta.to_string());
            out.push('\n');
            out.push_str(&doc_line);
            out.push('\n');
        }
        out
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.config.auth {
            EsAuth::None => req,
            EsAuth::Basic { username, password } => {
                let raw = format!("{}:{}", username, password);
                let b64 = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
                req.header("authorization", format!("Basic {}", b64))
            }
            EsAuth::ApiKey { api_key } => {
                req.header("authorization", format!("ApiKey {}", api_key))
            }
            EsAuth::Bearer { token } => req.header("authorization", format!("Bearer {}", token)),
        }
    }
}

/// Inspect an Elasticsearch `_bulk` JSON response and return an error if any item failed.
pub fn check_bulk_response_errors(body: &[u8]) -> Result<(), BridgeError> {
    if body.is_empty() {
        return Ok(());
    }
    let parsed: Value = serde_json::from_slice(body).map_err(|e| {
        BridgeError::Protocol(format!("invalid Elasticsearch _bulk response JSON: {}", e))
    })?;
    if parsed.get("errors").and_then(|v| v.as_bool()) != Some(true) {
        return Ok(());
    }
    let detail = extract_first_bulk_error(&parsed).unwrap_or_else(|| "item failure".into());
    Err(BridgeError::Protocol(format!(
        "Elasticsearch _bulk reported errors: {}",
        detail
    )))
}

fn extract_first_bulk_error(resp: &Value) -> Option<String> {
    let items = resp.get("items")?.as_array()?;
    for item in items {
        let obj = item.as_object()?;
        for (action, entry) in obj {
            let status = entry.get("status").and_then(|v| v.as_u64()).unwrap_or(200);
            if status >= 300 || entry.get("error").is_some() {
                let reason = entry
                    .get("error")
                    .and_then(|e| {
                        e.get("reason")
                            .and_then(|r| r.as_str())
                            .or_else(|| e.as_str())
                    })
                    .unwrap_or("unknown");
                return Some(format!("{} status {}: {}", action, status, reason));
            }
        }
    }
    None
}

#[async_trait]
impl Connector for ElasticsearchSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "elasticsearch"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let url = format!(
            "{}/_cluster/health",
            self.config.endpoint.trim_end_matches('/')
        );
        let req = self.apply_auth(self.client.get(&url));
        match req.send().await {
            Ok(r) if r.status().is_success() => BridgeHealth::Connected,
            Ok(r) => BridgeHealth::Disconnected {
                reason: format!("HTTP {}", r.status()),
            },
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[async_trait]
impl Sink for ElasticsearchSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let body = self.encode_bulk_ndjson(batch);
        let req = self.apply_auth(
            self.client
                .post(self.bulk_url())
                .header("content-type", "application/x-ndjson")
                .body(body),
        );
        let resp = req
            .send()
            .await
            .map_err(|e| BridgeError::Connection(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let text = read_http_error_body(resp).await;
            return Err(BridgeError::Http {
                status: status.as_u16(),
                body: text,
            });
        }
        let resp_bytes = relayx_common::http::read_bounded_body(resp, MAX_BULK_RESPONSE_BYTES)
            .await
            .map_err(|e| BridgeError::Protocol(e.to_string()))?;
        check_bulk_response_errors(&resp_bytes)
    }
}
