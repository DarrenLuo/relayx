//! Pure-Rust HTTP Webhook Sink (`emqx_bridge_http`) using `reqwest`.
//!
//! Supports templated URLs, headers, single or batched JSON array delivery, configurable HTTP method,
//! and status-code validation.

use crate::connector::{OAuth2Config, OAuth2TokenProvider};
use crate::template::MessageRenderCtx;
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
    allowed_origin: String,
    allowed_username: String,
    allowed_password: Option<String>,
    oauth2: Option<Arc<OAuth2TokenProvider>>,
}

fn validate_template(raw: &str) -> Result<reqwest::Url, BridgeError> {
    relayx_common::url::validate_http_url(raw).map_err(|e| BridgeError::Config(e.to_string()))?;
    let (scheme, rest) = raw.split_once("://").unwrap();
    let (authority, mut suffix) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    if authority.contains("${") || authority.contains('\\') {
        return Err(BridgeError::Config(
            "webhook authority must be static".into(),
        ));
    }
    let mut sample = format!("{scheme}://{authority}");
    while let Some((prefix, rest)) = suffix.split_once("${") {
        let (key, tail) = rest
            .split_once('}')
            .ok_or_else(|| BridgeError::Config("unterminated webhook placeholder".into()))?;
        if key.is_empty() || key.contains("${") {
            return Err(BridgeError::Config("invalid webhook placeholder".into()));
        }
        sample.push_str(prefix);
        sample.push('x');
        suffix = tail;
    }
    sample.push_str(suffix);
    let parsed = reqwest::Url::parse(&sample).map_err(|e| BridgeError::Config(e.to_string()))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host().is_none() {
        return Err(BridgeError::Config("invalid webhook origin".into()));
    }
    Ok(parsed)
}

fn encode_segment(value: &str) -> String {
    match value {
        "." => "%2E".into(),
        ".." => "%2E%2E".into(),
        _ => relayx_common::url::percent_encode_segment(value),
    }
}

impl WebhookSink {
    /// Validate configuration and build a [`WebhookSink`].
    pub fn new(name: impl Into<String>, config: WebhookSinkConfig) -> Result<Self, BridgeError> {
        let url = validate_template(&config.url)?;
        let method = Method::from_bytes(config.method.trim().to_ascii_uppercase().as_bytes())
            .map_err(|_| BridgeError::Config(format!("invalid HTTP method '{}'", config.method)))?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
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
            allowed_origin: url.origin().ascii_serialization(),
            allowed_username: url.username().to_owned(),
            allowed_password: url.password().map(str::to_owned),
            oauth2,
        })
    }

    fn render_url(&self, ctx: &MessageRenderCtx<'_>) -> Result<reqwest::Url, BridgeError> {
        let rendered = ctx.render_with(&self.config.url, encode_segment);
        // The URL parser resolves even percent-encoded dot segments. Refuse
        // dynamic path traversal before normalization can erase that evidence.
        let path = rendered.split(['?', '#']).next().unwrap();
        if self.config.url.contains("${")
            && path.split('/').any(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e."
                )
            })
        {
            return Err(BridgeError::Protocol("unsafe webhook path segment".into()));
        }
        let url =
            reqwest::Url::parse(&rendered).map_err(|e| BridgeError::Protocol(e.to_string()))?;
        if !matches!(url.scheme(), "http" | "https")
            || url.origin().ascii_serialization() != self.allowed_origin
            || url.username() != self.allowed_username
            || url.password() != self.allowed_password.as_deref()
        {
            return Err(BridgeError::Protocol("webhook destination changed".into()));
        }
        Ok(url)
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
        self.single_body(MessageRenderCtx::new(msg))
    }

    fn single_body(&self, ctx: MessageRenderCtx<'_>) -> (String, &'static str) {
        if let Some(tpl) = &self.config.body_template {
            let rendered = ctx.render(tpl);
            let ct = if rendered.trim_start().starts_with('{')
                || rendered.trim_start().starts_with('[')
            {
                "application/json"
            } else {
                "text/plain; charset=utf-8"
            };
            (rendered, ct)
        } else {
            (ctx.into_value().to_string(), "application/json")
        }
    }

    /// Render a batch of [`BridgeMessage`]s into a JSON array body string.
    pub fn format_batch_json(&self, batch: &[BridgeMessage]) -> String {
        let items: Vec<Value> = batch
            .iter()
            .map(|msg| {
                if let Some(tpl) = &self.config.body_template {
                    let rendered = MessageRenderCtx::new(msg).render(tpl);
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
            Ok(resp) if matches!(resp.status().as_u16(), 300..=399 | 401 | 403) => {
                BridgeHealth::Disconnected {
                    reason: format!("webhook probe returned HTTP {}", resp.status()),
                }
            }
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
            let ctx = MessageRenderCtx::new(msg);
            let url = self.render_url(&ctx)?;
            let mut req = self.client.request(self.method.clone(), url);
            let mut has_ct = false;
            for (k, v) in &self.config.headers {
                if k.eq_ignore_ascii_case("content-type") {
                    has_ct = true;
                }
                let rendered_v = ctx.render(v);
                req = req.header(k.as_str(), rendered_v);
            }
            let (body, default_ct) = self.single_body(ctx);
            req = req.body(body);
            if !has_ct {
                req = req.header("content-type", default_ct);
            }
            self.deliver(req).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn sink(url: &str) -> Result<WebhookSink, BridgeError> {
        WebhookSink::new(
            "test",
            serde_json::from_value(serde_json::json!({"url":url})).unwrap(),
        )
    }

    #[test]
    fn rejects_mixed_case_encoded_parent_segment() {
        let sink = sink("https://example.org/hooks/%2e${payload.x}").unwrap();
        let msg = BridgeMessage::new("test", br#"{"x":"."}"#.to_vec());
        assert!(matches!(
            sink.render_url(&MessageRenderCtx::new(&msg)),
            Err(BridgeError::Protocol(_))
        ));
    }

    #[test]
    fn pin_credentials_and_origin_and_encode_values_as_segments() {
        for url in [
            "",
            "file:///tmp/x",
            "http:///hook",
            "https://${topic}/",
            "https://user:${payload}@host/",
            "http://host:${qos}",
            "http://example.org/ x",
            "http://host/\x7f",
            "https://a/${topic",
        ] {
            assert!(matches!(sink(url), Err(BridgeError::Config(_))), "{url}");
        }
        let mut sink = sink("http://u:p@127.0.0.1:8080/hook/${topic}?x=${payload_raw}").unwrap();
        let msg = BridgeMessage::new("//remote/a?b#c", b"x&y=z".to_vec());
        let ctx = MessageRenderCtx::new(&msg);
        assert_eq!(
            sink.render_url(&ctx).unwrap().as_str(),
            "http://u:p@127.0.0.1:8080/hook/%2F%2Fremote%2Fa%3Fb%23c?x=x%26y%3Dz"
        );
        assert_eq!(encode_segment("."), "%2E");
        assert_eq!(encode_segment(".."), "%2E%2E");
        assert!(sink
            .render_url(&MessageRenderCtx::new(&BridgeMessage::new("..", vec![])))
            .is_err());
        for url in [
            "http://u:p@localhost:8080/",
            "http://v:p@127.0.0.1:8080/",
            "http://u:q@127.0.0.1:8080/",
        ] {
            sink.config.url = url.into();
            assert!(matches!(
                sink.render_url(&ctx),
                Err(BridgeError::Protocol(_))
            ));
        }
    }

    #[tokio::test]
    async fn refuses_redirects_for_delivery_and_probe() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for method in ["POST", "HEAD"] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0; 4096];
                let n = socket.read(&mut buf).await.unwrap();
                assert!(buf[..n].starts_with(format!("{method} /hook ").as_bytes()));
                socket.write_all(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            }
        });
        let sink = sink(&url).unwrap();
        assert!(matches!(
            sink.send_one(&BridgeMessage::new("t", vec![])).await,
            Err(BridgeError::Http { status: 307, .. })
        ));
        assert!(matches!(
            sink.health_check().await,
            BridgeHealth::Disconnected { .. }
        ));
        server.await.unwrap();
    }
}
