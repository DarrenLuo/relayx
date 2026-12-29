//! Pure-Rust HTTP Webhook Sink (`emqx_bridge_http`) using `reqwest`.
//!
//! Supports templated URLs, headers, single or batched JSON array delivery, configurable HTTP method,
//! and status-code validation.

use crate::connector::{OAuth2Config, OAuth2TokenProvider};
use crate::template::render_message_template;
use crate::types::{
    read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use reqwest::{Method, RequestBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

/// Configuration for [`WebhookSink`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookSinkConfig {
    /// Target HTTP(S) URL (supports `${topic}`, `${clientid}`, `${payload.*}` templates).
    pub url: String,
    /// HTTP method (`POST`, `PUT`, `PATCH`, etc.; defaults to `POST`).
    #[serde(default = "default_method")]
    pub method: String,
    /// Additional HTTP request `(name, value_template)` headers.
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// OAuth 2.0 client credentials used unless an Authorization header is supplied.
    #[serde(default)]
    pub oauth2: Option<OAuth2Config>,
    /// Optional body template per message (supports `${topic}`, `${clientid}`, `${payload.foo}`, etc.).
    #[serde(default)]
    pub body_template: Option<String>,
    /// When true and batch has >1 items, sends a single JSON array body in one HTTP request.
    #[serde(default = "default_true")]
    pub batch_json_array: bool,
    /// HTTP request timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_method() -> String {
    "POST".into()
}
fn default_true() -> bool {
    true
}
fn default_timeout_ms() -> u64 {
    5_000
}

/// Pure-Rust HTTP Webhook Sink implementing [`Connector`] and [`Sink`].
pub struct WebhookSink {
    name: String,
    config: WebhookSinkConfig,
    client: reqwest::Client,
    method: Method,
    oauth2: Option<Arc<OAuth2TokenProvider>>,
}

impl WebhookSink {
    /// Validate configuration and build a [`WebhookSink`].
    pub fn new(name: impl Into<String>, config: WebhookSinkConfig) -> Result<Self, BridgeError> {
        if config.url.trim().is_empty() {
            return Err(BridgeError::Config("webhook url cannot be empty".into()));
        }
        let method = Method::from_bytes(config.method.trim().to_ascii_uppercase().as_bytes())
            .map_err(|_| BridgeError::Config(format!("invalid HTTP method '{}'", config.method)))?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.timeout_ms.max(100)))
            .build()
            .map_err(|e| BridgeError::Config(format!("failed to build HTTP client: {}", e)))?;

        let oauth2 = config
            .oauth2
            .clone()
            .map(OAuth2TokenProvider::new)
            .transpose()?
            .map(Arc::new);
        Ok(Self {
            name: name.into(),
            config,
            client,
            method,
            oauth2,
        })
    }

    async fn authorize(&self, req: RequestBuilder) -> Result<RequestBuilder, BridgeError> {
        if let Some(provider) = &self.oauth2 {
            if !self
                .config
                .headers
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case("Authorization"))
            {
                return Ok(req.header("Authorization", provider.get_authorization_header().await?));
            }
        }
        Ok(req)
    }

    async fn deliver(&self, req: RequestBuilder) -> Result<(), BridgeError> {
        let resp = self
            .authorize(req)
            .await?
            .send()
            .await
            .map_err(|e| BridgeError::Connection(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(BridgeError::Http {
                status: status.as_u16(),
                body: read_http_error_body(resp).await,
            });
        }
        Ok(())
    }

    /// Render a single [`BridgeMessage`] into `(body_string, content_type)`.
    pub fn format_single_body(&self, msg: &BridgeMessage) -> (String, &'static str) {
        if let Some(tpl) = &self.config.body_template {
            let rendered = render_message_template(tpl, msg);
            let ct = if rendered.trim_start().starts_with('{')
                || rendered.trim_start().starts_with('[')
            {
                "application/json"
            } else {
                "text/plain; charset=utf-8"
            };
            (rendered, ct)
        } else {
            let val = msg.to_template_value();
            (
                serde_json::to_string(&val).unwrap_or_else(|_| "{}".into()),
                "application/json",
            )
        }
    }

    /// Render a batch of [`BridgeMessage`]s into a JSON array body string.
    pub fn format_batch_json(&self, batch: &[BridgeMessage]) -> String {
        let items: Vec<Value> = batch
            .iter()
            .map(|msg| {
                if let Some(tpl) = &self.config.body_template {
                    let rendered = render_message_template(tpl, msg);
                    serde_json::from_str::<Value>(&rendered).unwrap_or(Value::String(rendered))
                } else {
                    msg.to_template_value()
                }
            })
            .collect();
        serde_json::to_string(&items).unwrap_or_else(|_| "[]".into())
    }
}

#[async_trait]
impl Connector for WebhookSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "webhook"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        // Basic non-destructive check if URL has no dynamic template placeholders
        if self.config.url.contains("${") {
            return BridgeHealth::Connected;
        }
        let mut req = self.client.head(&self.config.url);
        for (key, value) in &self.config.headers {
            if !value.contains("${") {
                req = req.header(key, value);
            }
        }
        let req = match self.authorize(req).await {
            Ok(req) => req,
            Err(e) => {
                return BridgeHealth::Disconnected {
                    reason: e.to_string(),
                }
            }
        };
        match req.send().await {
            Ok(resp) if matches!(resp.status().as_u16(), 401 | 403) => BridgeHealth::Disconnected {
                reason: format!("webhook probe returned HTTP {}", resp.status()),
            },
            Ok(_) => BridgeHealth::Connected,
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[async_trait]
impl Sink for WebhookSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }

        let dynamic_url = self.config.url.contains("${");
        let dynamic_headers = self.config.headers.iter().any(|(_, v)| v.contains("${"));

        if self.config.batch_json_array && batch.len() > 1 && !dynamic_url && !dynamic_headers {
            let body = self.format_batch_json(batch);
            let mut req = self
                .client
                .request(self.method.clone(), &self.config.url)
                .header("content-type", "application/json")
                .body(body);
            for (k, v) in &self.config.headers {
                req = req.header(k.as_str(), v.as_str());
            }
            return self.deliver(req).await;
        }

        for msg in batch {
            let url = render_message_template(&self.config.url, msg);
            let (body, default_ct) = self.format_single_body(msg);
            let mut req = self.client.request(self.method.clone(), &url).body(body);
            let mut has_ct = false;
            for (k, v) in &self.config.headers {
                if k.eq_ignore_ascii_case("content-type") {
                    has_ct = true;
                }
                let rendered_v = render_message_template(v, msg);
                req = req.header(k.as_str(), rendered_v);
            }
            if !has_ct {
                req = req.header("content-type", default_ct);
            }
            self.deliver(req).await?;
        }
        Ok(())
    }
}
