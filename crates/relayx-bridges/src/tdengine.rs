//! Pure-Rust TDengine REST SQL & Schemaless Influx Line Protocol Sink (`emqx_bridge_tdengine`).
//!
//! Supports:
//! - `TdengineMode::Sql`: `POST /rest/sql/{database}` with Basic Auth, super-table (`USING`)
//!   auto-creation templates or explicit SQL templates, and response `code` validation.
//! - `TdengineMode::Schemaless`: `POST /influx/v1/write?db={database}&precision={precision}`
//!   using InfluxDB Line Protocol.

use crate::template::{write_sql_value, MessageRenderCtx, SqlDialect};
use crate::tsdb::{escape_influx_measurement, escape_influx_string, escape_influx_tag};
use crate::types::{
    read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

const MAX_TDENGINE_RESPONSE_BYTES: usize = 256 * 1024;

/// TDengine HTTP write protocol mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TdengineMode {
    /// REST SQL endpoint (`POST /rest/sql/{database}`).
    #[default]
    Sql,
    /// Schemaless Influx Line Protocol endpoint (`POST /influx/v1/write`).
    Schemaless,
}

/// Configuration for [`TdengineSink`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TdengineSinkConfig {
    /// Base TDengine taosAdapter HTTP endpoint (e.g. `http://127.0.0.1:6041`).
    pub endpoint: String,
    /// Target TDengine database name.
    pub database: String,
    /// Optional HTTP Basic Auth username for taosAdapter.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional HTTP Basic Auth password for taosAdapter.
    #[serde(default)]
    pub password: Option<String>,
    /// Ingestion protocol mode (`sql` or `schemaless`).
    #[serde(default)]
    pub mode: TdengineMode,
    /// Explicit per-message SQL template (used in `Sql` mode when set).
    #[serde(default)]
    pub sql_template: Option<String>,
    /// Optional super-table name for auto-generated `INSERT INTO <sub> USING <stable> TAGS (...)`.
    #[serde(default)]
    pub super_table: Option<String>,
    /// Sub-table (or schemaless measurement) name template (e.g. `dev_${clientid}`).
    #[serde(default = "default_sub_table_template")]
    pub sub_table_template: String,
    /// Ordered `(tag_name, "${template}")` bindings.
    #[serde(default)]
    pub tags: Vec<(String, String)>,
    /// Ordered `(col_name, "${template}")` bindings (defaults to `ts`, `topic`, `payload`).
    #[serde(default)]
    pub columns: Vec<(String, String)>,
    /// Timestamp precision for schemaless writes (`ms`, `us`, `ns`, `s`).
    #[serde(default = "default_precision")]
    pub precision: String,
    /// HTTP request timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_sub_table_template() -> String {
    "mqtt_messages".into()
}
fn default_precision() -> String {
    "ms".into()
}
fn default_timeout_ms() -> u64 {
    5_000
}

/// Pure-Rust TDengine Sink implementing [`Connector`] and [`Sink`].
pub struct TdengineSink {
    name: String,
    config: TdengineSinkConfig,
    client: reqwest::Client,
}

impl TdengineSink {
    /// Validate configuration and build a [`TdengineSink`].
    pub fn new(name: impl Into<String>, config: TdengineSinkConfig) -> Result<Self, BridgeError> {
        if config.endpoint.trim().is_empty() || config.database.trim().is_empty() {
            return Err(BridgeError::Config(
                "TDengine endpoint and database cannot be empty".into(),
            ));
        }
        validate_td_ident(&config.database)?;
        if !matches!(config.precision.as_str(), "s" | "ms" | "us" | "ns") {
            return Err(BridgeError::Config(format!(
                "invalid TDengine precision '{}' (expected s, ms, us, or ns)",
                config.precision
            )));
        }
        if let Some(st) = &config.super_table {
            validate_td_ident(st)?;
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

    /// Build the target HTTP write URL for the configured mode.
    pub fn write_url(&self) -> String {
        let base = self.config.endpoint.trim_end_matches('/');
        match self.config.mode {
            TdengineMode::Sql => format!("{}/rest/sql/{}", base, self.config.database),
            TdengineMode::Schemaless => format!(
                "{}/influx/v1/write?db={}&precision={}",
                base, self.config.database, self.config.precision
            ),
        }
    }

    /// Format a batch into a single TDengine multi-table `INSERT INTO ...` SQL statement.
    pub fn build_sql_batch(&self, batch: &[BridgeMessage]) -> Result<String, BridgeError> {
        if let Some(tpl) = &self.config.sql_template {
            let stmts: Vec<String> = batch
                .iter()
                .map(|m| MessageRenderCtx::new(m).render_sql(tpl, SqlDialect::Tdengine))
                .collect();
            return Ok(stmts.join("; "));
        }

        let mut parts = Vec::with_capacity(batch.len());
        for msg in batch {
            let ctx = MessageRenderCtx::new(msg);
            let sub = sanitize_td_subtable(&ctx.render(&self.config.sub_table_template))?;
            let vals = self.format_sql_values(msg, &ctx);
            if let Some(stable) = &self.config.super_table {
                let tag_vals: Vec<String> = self
                    .config
                    .tags
                    .iter()
                    .map(|(_, tpl)| td_sql_literal(&ctx.render(tpl)))
                    .collect();
                parts.push(format!(
                    "{} USING {} TAGS ({}) VALUES ({})",
                    sub,
                    stable,
                    tag_vals.join(", "),
                    vals
                ));
            } else {
                parts.push(format!("{} VALUES ({})", sub, vals));
            }
        }
        Ok(format!("INSERT INTO {}", parts.join(" ")))
    }

    /// Format a batch into TDengine Influx Line Protocol lines for schemaless ingestion.
    pub fn build_schemaless_batch(&self, batch: &[BridgeMessage]) -> String {
        let mut lines = Vec::with_capacity(batch.len());
        for msg in batch {
            let ctx = MessageRenderCtx::new(msg);
            let meas = escape_influx_measurement(&ctx.render(&self.config.sub_table_template));
            let mut line = if meas.is_empty() {
                "mqtt_messages".into()
            } else {
                meas
            };
            for (tk, tv) in &self.config.tags {
                let k = escape_influx_tag(tk);
                let v = escape_influx_tag(&ctx.render(tv));
                if !k.is_empty() && !v.is_empty() {
                    line.push(',');
                    line.push_str(&k);
                    line.push('=');
                    line.push_str(&v);
                }
            }
            let fields = self.format_schemaless_fields(&ctx);
            let ts = scale_timestamp(msg.timestamp_ms, &self.config.precision);
            line.push(' ');
            line.push_str(&fields);
            line.push(' ');
            line.push_str(&ts.to_string());
            lines.push(line);
        }
        lines.join("\n")
    }

    fn format_sql_values(&self, msg: &BridgeMessage, ctx: &MessageRenderCtx<'_>) -> String {
        if self.config.columns.is_empty() {
            return format!(
                "{}, {}, {}",
                msg.timestamp_ms,
                td_sql_literal(&msg.topic),
                td_sql_literal(ctx.raw())
            );
        }
        self.config
            .columns
            .iter()
            .map(|(_, tpl)| td_sql_literal(&ctx.render(tpl)))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn format_schemaless_fields(&self, ctx: &MessageRenderCtx<'_>) -> String {
        if self.config.columns.is_empty() {
            return format!("payload=\"{}\"", escape_influx_string(ctx.raw()));
        }
        let mut out = Vec::with_capacity(self.config.columns.len());
        for (col, tpl) in &self.config.columns {
            let k = escape_influx_tag(col);
            let rendered = ctx.render(tpl);
            if let Ok(i) = rendered.parse::<i64>() {
                out.push(format!("{}={}i", k, i));
            } else if let Some(f) = rendered.parse::<f64>().ok().filter(|v| v.is_finite()) {
                out.push(format!("{}={}", k, f));
            } else if rendered == "true" || rendered == "false" {
                out.push(format!("{}={}", k, rendered));
            } else {
                out.push(format!("{}=\"{}\"", k, escape_influx_string(&rendered)));
            }
        }
        out.join(",")
    }

    fn apply_basic_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(user) = &self.config.username {
            let pass = self.config.password.as_deref().unwrap_or("");
            let raw = format!("{}:{}", user, pass);
            let b64 = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
            req.header("authorization", format!("Basic {}", b64))
        } else {
            req
        }
    }
}

fn td_sql_literal(rendered: &str) -> String {
    let mut out = String::new();
    write_sql_value(&mut out, rendered, false, SqlDialect::Tdengine);
    out
}

fn validate_td_ident(ident: &str) -> Result<(), BridgeError> {
    if ident.is_empty()
        || ident.len() > 192
        || !ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(BridgeError::Config(format!(
            "invalid TDengine identifier '{}'",
            ident
        )));
    }
    Ok(())
}

fn sanitize_td_subtable(raw: &str) -> Result<String, BridgeError> {
    let mut cleaned: String = raw
        .chars()
        .take(192)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        return Err(BridgeError::Config(
            "TDengine sub-table name cannot be empty".into(),
        ));
    }
    if cleaned.as_bytes()[0].is_ascii_digit() {
        cleaned.insert_str(0, "t_");
        cleaned.truncate(192);
    }
    Ok(cleaned)
}

fn scale_timestamp(ts_ms: u64, precision: &str) -> u64 {
    match precision {
        "s" => ts_ms / 1000,
        "us" => ts_ms.saturating_mul(1_000),
        "ns" => ts_ms.saturating_mul(1_000_000),
        _ => ts_ms,
    }
}

fn check_tdengine_sql_response(body: &[u8]) -> Result<(), BridgeError> {
    if body.is_empty() {
        return Ok(());
    }
    let v: Value = serde_json::from_slice(body)
        .map_err(|e| BridgeError::Protocol(format!("invalid TDengine JSON response: {}", e)))?;
    let code = v.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
    if code != 0 {
        let desc = v
            .get("desc")
            .and_then(|d| d.as_str())
            .unwrap_or("unknown TDengine error");
        return Err(BridgeError::Protocol(format!(
            "TDengine SQL error {}: {}",
            code, desc
        )));
    }
    Ok(())
}

#[async_trait]
impl Connector for TdengineSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "tdengine"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let url = format!("{}/-/ping", self.config.endpoint.trim_end_matches('/'));
        match self.apply_basic_auth(self.client.get(&url)).send().await {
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
impl Sink for TdengineSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let body = match self.config.mode {
            TdengineMode::Sql => self.build_sql_batch(batch)?,
            TdengineMode::Schemaless => self.build_schemaless_batch(batch),
        };
        let req = self.apply_basic_auth(
            self.client
                .post(self.write_url())
                .header("content-type", "text/plain; charset=utf-8")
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
        if self.config.mode == TdengineMode::Sql {
            let bytes = relayx_common::http::read_bounded_body(resp, MAX_TDENGINE_RESPONSE_BYTES)
                .await
                .map_err(|e| BridgeError::Protocol(e.to_string()))?;
            check_tdengine_sql_response(&bytes)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_and_schemaless_sinks_escape_message_content() {
        let cfg = serde_json::from_value(serde_json::json!({
            "endpoint":"http://localhost","database":"db","sub_table_template":"${clientid}",
            "sql_template":"VALUES ('${topic}', ${payload_raw})"
        }))
        .unwrap();
        let sink = TdengineSink::new("td", cfg).unwrap();
        let mut msg = BridgeMessage::new("o'brien\0", b"x\\';drop".to_vec());
        msg.client_id = "\n\0".into();
        assert_eq!(
            sink.build_sql_batch(std::slice::from_ref(&msg)).unwrap(),
            r"VALUES ('o''brien', 'x\\'';drop')"
        );
        assert_eq!(td_sql_literal("a\0b"), "'ab'");
        assert!(sink
            .build_schemaless_batch(&[msg])
            .starts_with("mqtt_messages "));
    }
}
