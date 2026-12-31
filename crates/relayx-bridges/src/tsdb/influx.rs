//! InfluxDB v1 & v2 Line Protocol HTTP Sink.

use super::{default_timeout_ms, scale_timestamp_ms};
use crate::template::MessageRenderCtx;
use crate::types::{
    read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use relayx_common::url::percent_encode_segment;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

/// Configuration for [`InfluxDbSink`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfluxDbSinkConfig {
    /// Base InfluxDB HTTP endpoint (e.g. `http://127.0.0.1:8086`).
    pub endpoint: String,
    /// InfluxDB v2 org (if set alongside `bucket`, uses `/api/v2/write`).
    #[serde(default)]
    pub org: Option<String>,
    /// InfluxDB v2 bucket.
    #[serde(default)]
    pub bucket: Option<String>,
    /// InfluxDB v2 API token (`Authorization: Token <token>`).
    #[serde(default)]
    pub token: Option<String>,
    /// InfluxDB v1 database name (fallback when `bucket` is not set).
    #[serde(default)]
    pub database: Option<String>,
    /// Timestamp precision: `ms`, `s`, `us`, `ns`.
    #[serde(default = "default_influx_precision")]
    pub precision: String,
    /// Measurement name (supports `${topic}` templates).
    pub measurement: String,
    /// Static or templated tag key/value pairs.
    #[serde(default)]
    pub tags: Vec<(String, String)>,
    /// Explicit field templates; when empty, automatically extracts scalar JSON fields from payload.
    #[serde(default)]
    pub fields: Vec<(String, String)>,
    /// HTTP request timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_influx_precision() -> String {
    "ms".into()
}

/// Pure-Rust InfluxDB v1/v2 Line Protocol Sink implementing [`Connector`] and [`Sink`].
pub struct InfluxDbSink {
    name: String,
    config: InfluxDbSinkConfig,
    client: reqwest::Client,
}

impl InfluxDbSink {
    /// Validate configuration and build an [`InfluxDbSink`].
    pub fn new(name: impl Into<String>, config: InfluxDbSinkConfig) -> Result<Self, BridgeError> {
        if config.endpoint.trim().is_empty() || config.measurement.trim().is_empty() {
            return Err(BridgeError::Config(
                "InfluxDB endpoint and measurement cannot be empty".into(),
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

    /// Construct the InfluxDB v1 (`/write`) or v2 (`/api/v2/write`) HTTP write URL.
    pub fn write_url(&self) -> String {
        let base = self.config.endpoint.trim_end_matches('/');
        if let (Some(org), Some(bucket)) = (&self.config.org, &self.config.bucket) {
            format!(
                "{}/api/v2/write?org={}&bucket={}&precision={}",
                base,
                percent_encode_segment(org),
                percent_encode_segment(bucket),
                percent_encode_segment(&self.config.precision)
            )
        } else {
            let db = self.config.database.as_deref().unwrap_or("mqtt");
            format!(
                "{}/write?db={}&precision={}",
                base,
                percent_encode_segment(db),
                percent_encode_segment(&self.config.precision)
            )
        }
    }

    /// Encode a single [`BridgeMessage`] as an InfluxDB Line Protocol record.
    pub fn encode_line(&self, msg: &BridgeMessage) -> Result<String, BridgeError> {
        let ctx = MessageRenderCtx::new(msg);
        let measurement = escape_influx_measurement(&ctx.render(&self.config.measurement));
        if measurement.is_empty() {
            return Err(BridgeError::Protocol("empty InfluxDB measurement".into()));
        }
        let mut line = String::with_capacity(128);
        line.push_str(&measurement);
        append_influx_tags(&self.config.tags, &ctx, &mut line);

        let mut field_parts = if !self.config.fields.is_empty() {
            format_explicit_fields(&self.config.fields, &ctx)
        } else {
            format_auto_fields(&ctx)
        };
        if field_parts.is_empty() {
            field_parts.push(format!("payload=\"{}\"", escape_influx_string(ctx.raw())));
        }

        line.push(' ');
        line.push_str(&field_parts.join(","));

        let ts = scale_timestamp_ms(msg.timestamp_ms, &self.config.precision);
        line.push(' ');
        line.push_str(&ts.to_string());
        Ok(line)
    }

    /// Encode a batch of messages into newline-separated InfluxDB Line Protocol lines.
    pub fn encode_batch(&self, batch: &[BridgeMessage]) -> Result<String, BridgeError> {
        let mut lines = Vec::with_capacity(batch.len());
        for msg in batch {
            lines.push(self.encode_line(msg)?);
        }
        Ok(lines.join("\n"))
    }
}

fn append_influx_tags(tags: &[(String, String)], ctx: &MessageRenderCtx<'_>, line: &mut String) {
    for (tk, tv) in tags {
        let k = escape_influx_tag(tk);
        let v = escape_influx_tag(&ctx.render(tv));
        if !k.is_empty() && !v.is_empty() {
            line.push(',');
            line.push_str(&k);
            line.push('=');
            line.push_str(&v);
        }
    }
}

fn format_explicit_fields(fields: &[(String, String)], ctx: &MessageRenderCtx<'_>) -> Vec<String> {
    let mut parts = Vec::with_capacity(fields.len());
    for (fk, fv_tpl) in fields {
        let rendered = ctx.render(fv_tpl);
        let fk_esc = escape_influx_tag(fk);
        if let Ok(i) = rendered.parse::<i64>() {
            parts.push(format!("{}={}i", fk_esc, i));
        } else if let Some(f) = rendered.parse::<f64>().ok().filter(|v| v.is_finite()) {
            parts.push(format!("{}={}", fk_esc, f));
        } else if rendered == "true" || rendered == "false" {
            parts.push(format!("{}={}", fk_esc, rendered));
        } else {
            parts.push(format!(
                "{}=\"{}\"",
                fk_esc,
                escape_influx_string(&rendered)
            ));
        }
    }
    parts
}

fn format_auto_fields(ctx: &MessageRenderCtx<'_>) -> Vec<String> {
    let mut parts = Vec::new();
    match ctx.payload() {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(v) = map.get(k) {
                    let fk_esc = escape_influx_tag(k);
                    if fk_esc.is_empty() {
                        continue;
                    }
                    match v {
                        Value::Number(n) => {
                            if let Some(i) = n.as_i64() {
                                parts.push(format!("{}={}i", fk_esc, i));
                            } else if let Some(f) = n.as_f64() {
                                parts.push(format!("{}={}", fk_esc, f));
                            }
                        }
                        Value::Bool(b) => parts.push(format!("{}={}", fk_esc, b)),
                        Value::String(s) => {
                            parts.push(format!("{}=\"{}\"", fk_esc, escape_influx_string(s)));
                        }
                        _ => {}
                    }
                }
            }
        }
        other => {
            parts.push(format!(
                "value=\"{}\"",
                escape_influx_string(&other.to_string())
            ));
        }
    }
    parts
}

/// Escape commas and spaces in an InfluxDB Line Protocol measurement name.
pub fn escape_influx_measurement(s: &str) -> String {
    escape_name(s, false)
}

/// Escape a tag key, value or field key.
pub fn escape_influx_tag(s: &str) -> String {
    escape_name(s, true)
}

fn escape_name(s: &str, tag: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\0' | '\r' | '\n') {
            continue;
        }
        if matches!(c, ',' | ' ' | '\\') || (tag && c == '=') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Escape string fields without introducing line breaks.
pub fn escape_influx_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\0' => {}
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

#[async_trait]
impl Connector for InfluxDbSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "influxdb"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let url = format!("{}/health", self.config.endpoint.trim_end_matches('/'));
        match self.client.get(&url).send().await {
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
impl Sink for InfluxDbSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let body = self.encode_batch(batch)?;
        let url = self.write_url();
        let mut req = self
            .client
            .post(&url)
            .header("content-type", "text/plain; charset=utf-8")
            .body(body);
        if let Some(tok) = &self.config.token {
            req = req.header("authorization", format!("Token {}", tok));
        }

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
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_and_auto_fields_cannot_inject_new_lines() {
        assert_eq!(escape_influx_tag("a\r=\n,\0 \\"), r"a\=\,\ \\");
        assert_eq!(escape_influx_measurement("x\0\r\n\\"), r"x\\");
        assert_eq!(escape_influx_string("a\0\r\n\"\\"), r#"a\r\n\"\\"#);
        let cfg = serde_json::from_value(serde_json::json!({
            "endpoint":"http://localhost","measurement":"${topic}",
            "tags":[["tag\n","${payload.k}"]]
        }))
        .unwrap();
        let sink = InfluxDbSink::new("test", cfg).unwrap();
        let mut msg = BridgeMessage::new(
            "a\r\n,\0",
            br#"{"k":"a\nb\r\u0000","v\nk":"x\ny"}"#.to_vec(),
        );
        let line = sink.encode_line(&msg).unwrap();
        assert!(!line.contains(['\0', '\r', '\n']));
        assert!(line.contains(r#"vk="x\ny""#));
        msg.topic = "\r\n\0".into();
        assert!(matches!(
            sink.encode_line(&msg),
            Err(BridgeError::Protocol(_))
        ));
    }
}
