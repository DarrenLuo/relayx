//! Enterprise OLAP & Time-Series Connectors:
//! - **Apache Doris** Stream Load HTTP PUT JSON-lines sink ([`DorisSink`])
//! - **GreptimeDB** HTTP InfluxDB Line Protocol / SQL ingest sink ([`GreptimeDbSink`])
//! - Re-exports **Apache IoTDB** REST v2 `/rest/v2/insertTablet` sink from [`super::iotdb`]

pub use super::iotdb::{IoTdbSink, IoTdbSinkConfig};

use super::{build_http_client, validate_http_endpoint};
use crate::template::MessageRenderCtx;
use crate::tsdb::{
    escape_influx_measurement, escape_influx_string, escape_influx_tag, scale_timestamp_ms,
};
use crate::types::{
    now_ms, read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_RESP_BYTES: usize = 256 * 1024;

fn default_timeout_ms() -> u64 {
    10_000
}

fn default_doris_label_prefix() -> String {
    "relayx".into()
}

fn default_greptime_db() -> String {
    "public".into()
}

fn default_greptime_precision() -> String {
    "ms".into()
}

// ============================================================================
// 1. Apache Doris Stream Load Sink
// ============================================================================

/// Configuration for [`DorisSink`] (Apache Doris HTTP Stream Load JSON-lines ingestion).
#[derive(Clone, Serialize, Deserialize)]
pub struct DorisSinkConfig {
    /// Doris FE/BE HTTP endpoint (e.g. `http://127.0.0.1:8030`).
    pub endpoint: String,
    /// Target Doris database name.
    pub database: String,
    /// Target Doris table name.
    pub table: String,
    /// Doris username (HTTP Basic Auth).
    #[serde(default)]
    pub username: Option<String>,
    /// Doris password (HTTP Basic Auth).
    #[serde(default)]
    pub password: Option<String>,
    /// Prefix used to generate unique Stream Load `label` headers.
    #[serde(default = "default_doris_label_prefix")]
    pub label_prefix: String,
    /// Optional explicit Doris column projection list (`columns` header).
    #[serde(default)]
    pub columns: Vec<String>,
    /// HTTP request timeout in milliseconds (defaults to `10000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl fmt::Debug for DorisSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DorisSinkConfig")
            .field("endpoint", &self.endpoint)
            .field("database", &self.database)
            .field("table", &self.table)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("label_prefix", &self.label_prefix)
            .field("columns", &self.columns)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Pure-Rust Apache Doris Stream Load (`PUT /api/{db}/{table}/_stream_load`) Sink.
pub struct DorisSink {
    name: String,
    endpoint: String,
    config: DorisSinkConfig,
    client: reqwest::Client,
    label_seq: AtomicU64,
}

impl DorisSink {
    /// Validate configuration and build a [`DorisSink`].
    pub fn new(name: impl Into<String>, config: DorisSinkConfig) -> Result<Self, BridgeError> {
        let endpoint = validate_http_endpoint(&config.endpoint, "Doris")?;
        if config.database.trim().is_empty() || config.table.trim().is_empty() {
            return Err(BridgeError::Config(
                "Doris database and table cannot be empty".into(),
            ));
        }
        let client = build_http_client(config.timeout_ms)?;
        Ok(Self {
            name: name.into(),
            endpoint,
            config,
            client,
            label_seq: AtomicU64::new(1),
        })
    }

    /// Encode a batch of [`BridgeMessage`]s into Doris Stream Load JSON-lines (`read_json_by_line`).
    pub fn encode_json_lines(&self, batch: &[BridgeMessage]) -> String {
        let mut out = String::new();
        for msg in batch {
            let row = match serde_json::from_slice::<Value>(&msg.payload) {
                Ok(Value::Object(mut map)) => {
                    map.entry("topic")
                        .or_insert_with(|| Value::String(msg.topic.clone()));
                    map.entry("ts")
                        .or_insert_with(|| Value::Number(msg.timestamp_ms.into()));
                    Value::Object(map)
                }
                Ok(val) => json!({
                    "topic": msg.topic,
                    "client_id": msg.client_id,
                    "payload": val,
                    "ts": msg.timestamp_ms
                }),
                Err(_) => json!({
                    "topic": msg.topic,
                    "client_id": msg.client_id,
                    "payload": msg.payload_utf8_lossy(),
                    "ts": msg.timestamp_ms
                }),
            };
            if let Ok(line) = serde_json::to_string(&row) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out
    }
}

#[async_trait]
impl Connector for DorisSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "doris"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let url = format!("{}/api/health", self.endpoint);
        let mut req = self.client.get(&url);
        if let Some(ref u) = self.config.username {
            req = req.basic_auth(u, self.config.password.as_deref());
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => BridgeHealth::Connected,
            Ok(resp) => BridgeHealth::Disconnected {
                reason: format!("Doris health returned HTTP {}", resp.status()),
            },
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[async_trait]
impl Sink for DorisSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let seq = self.label_seq.fetch_add(1, Ordering::Relaxed);
        let label = format!("{}_{}_{}", self.config.label_prefix, now_ms(), seq);
        let url = format!(
            "{}/api/{}/{}/_stream_load",
            self.endpoint,
            self.config.database.trim(),
            self.config.table.trim()
        );
        let body = self.encode_json_lines(batch);
        let mut req = self
            .client
            .put(&url)
            .header("format", "json")
            .header("read_json_by_line", "true")
            .header("label", label)
            .header("content-type", "application/json")
            .body(body);
        if !self.config.columns.is_empty() {
            req = req.header("columns", self.config.columns.join(","));
        }
        if let Some(ref u) = self.config.username {
            req = req.basic_auth(u, self.config.password.as_deref());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| BridgeError::Connection(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let err = read_http_error_body(resp).await;
            return Err(BridgeError::Http {
                status: status.as_u16(),
                body: err,
            });
        }
        let bytes = relayx_common::http::read_bounded_body(resp, MAX_RESP_BYTES)
            .await
            .map_err(|e| BridgeError::Protocol(format!("Doris response read failed: {e}")))?;
        if let Ok(parsed) = serde_json::from_slice::<Value>(&bytes) {
            if let Some(st) = parsed.get("Status").and_then(Value::as_str) {
                if !st.eq_ignore_ascii_case("Success")
                    && !st.eq_ignore_ascii_case("Publish Timeout")
                {
                    let msg = parsed.get("Message").and_then(Value::as_str).unwrap_or(st);
                    return Err(BridgeError::Protocol(format!(
                        "Doris Stream Load rejected ({st}): {msg}"
                    )));
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// 2. GreptimeDB HTTP Line Protocol / SQL Sink
// ============================================================================

/// Ingestion mode for [`GreptimeDbSink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GreptimeMode {
    /// InfluxDB Line Protocol (`POST /v1/influxdb/write?db=...`).
    #[default]
    InfluxLine,
    /// Parameterized SQL endpoint (`POST /v1/sql?db=...`).
    Sql,
}

/// Configuration for [`GreptimeDbSink`].
#[derive(Clone, Serialize, Deserialize)]
pub struct GreptimeDbSinkConfig {
    /// GreptimeDB HTTP endpoint (e.g. `http://127.0.0.1:4000`).
    pub endpoint: String,
    /// Target database name (defaults to `"public"`).
    #[serde(default = "default_greptime_db")]
    pub database: String,
    /// Ingestion mode (`influx_line` or `sql`).
    #[serde(default)]
    pub mode: GreptimeMode,
    /// Target table/measurement name for `influx_line` mode.
    #[serde(default)]
    pub measurement: Option<String>,
    /// SQL statement template for `sql` mode (e.g. `INSERT INTO sensors VALUES ('${topic}', ${payload})`).
    #[serde(default)]
    pub sql_template: Option<String>,
    /// Line protocol timestamp precision (`ns`, `us`, `ms`, `s`; defaults to `"ms"`).
    #[serde(default = "default_greptime_precision")]
    pub precision: String,
    /// Optional HTTP Basic Auth username.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional HTTP Basic Auth password.
    #[serde(default)]
    pub password: Option<String>,
    /// Optional Bearer authentication token.
    #[serde(default)]
    pub bearer_token: Option<String>,
    /// HTTP request timeout in milliseconds (defaults to `10000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl fmt::Debug for GreptimeDbSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GreptimeDbSinkConfig")
            .field("endpoint", &self.endpoint)
            .field("database", &self.database)
            .field("mode", &self.mode)
            .field("measurement", &self.measurement)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Pure-Rust GreptimeDB HTTP ingest sink supporting InfluxDB Line Protocol and SQL.
pub struct GreptimeDbSink {
    name: String,
    endpoint: String,
    config: GreptimeDbSinkConfig,
    client: reqwest::Client,
}

impl GreptimeDbSink {
    /// Validate configuration and build a [`GreptimeDbSink`].
    pub fn new(name: impl Into<String>, config: GreptimeDbSinkConfig) -> Result<Self, BridgeError> {
        let endpoint = validate_http_endpoint(&config.endpoint, "GreptimeDB")?;
        if config.database.trim().is_empty() {
            return Err(BridgeError::Config(
                "GreptimeDB database cannot be empty".into(),
            ));
        }
        if !matches!(config.precision.trim(), "s" | "ms" | "us" | "ns") {
            return Err(BridgeError::Config(format!(
                "invalid GreptimeDB precision '{}': expected s, ms, us, or ns",
                config.precision
            )));
        }
        if config.mode == GreptimeMode::Sql
            && config
                .sql_template
                .as_deref()
                .map(str::trim)
                .unwrap_or_default()
                .is_empty()
        {
            return Err(BridgeError::Config(
                "GreptimeDB SQL mode requires non-empty sql_template".into(),
            ));
        }
        let client = build_http_client(config.timeout_ms)?;
        Ok(Self {
            name: name.into(),
            endpoint,
            config,
            client,
        })
    }

    fn apply_auth(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(ref tok) = self.config.bearer_token {
            req = req.bearer_auth(tok);
        } else if let Some(ref user) = self.config.username {
            req = req.basic_auth(user, self.config.password.as_deref());
        }
        req
    }

    /// Encode a single [`BridgeMessage`] as an InfluxDB line protocol row for GreptimeDB.
    pub fn encode_line(&self, msg: &BridgeMessage) -> String {
        let raw_meas = self
            .config
            .measurement
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("mqtt_messages");
        let ctx = MessageRenderCtx::new(msg);
        let meas = escape_influx_measurement(&ctx.render(raw_meas));
        let meas = if meas.is_empty() {
            "mqtt_messages"
        } else {
            &meas
        };
        let mut line = format!("{meas},topic={}", escape_influx_tag(&msg.topic));
        if !msg.client_id.is_empty() {
            line.push_str(",client_id=");
            line.push_str(&escape_influx_tag(&msg.client_id));
        }
        let mut fields = Vec::new();
        if let Value::Object(map) = ctx.payload() {
            for (k, v) in map {
                let fk = escape_influx_tag(k);
                if fk.is_empty() {
                    continue;
                }
                match v {
                    Value::Number(n) => fields.push(format!("{fk}={n}")),
                    Value::Bool(b) => fields.push(format!("{fk}={b}")),
                    Value::String(s) => {
                        fields.push(format!("{fk}=\"{}\"", escape_influx_string(s)))
                    }
                    _ => {}
                }
            }
        }
        if fields.is_empty() {
            fields.push(format!("payload=\"{}\"", escape_influx_string(ctx.raw())));
        }
        line.push(' ');
        line.push_str(&fields.join(","));
        line.push(' ');
        let ts = scale_timestamp_ms(msg.timestamp_ms, self.config.precision.trim());
        line.push_str(&ts.to_string());
        line
    }
}

#[async_trait]
impl Connector for GreptimeDbSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "greptimedb"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let url = format!("{}/health", self.endpoint);
        match self.apply_auth(self.client.get(&url)).send().await {
            Ok(resp) if resp.status().is_success() => BridgeHealth::Connected,
            Ok(resp) => BridgeHealth::Disconnected {
                reason: format!("GreptimeDB health returned HTTP {}", resp.status()),
            },
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[async_trait]
impl Sink for GreptimeDbSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        match self.config.mode {
            GreptimeMode::InfluxLine => {
                let body = batch
                    .iter()
                    .map(|m| self.encode_line(m))
                    .collect::<Vec<_>>()
                    .join("\n");
                let url = format!(
                    "{}/v1/influxdb/write?db={}&precision={}",
                    self.endpoint,
                    self.config.database.trim(),
                    self.config.precision.trim()
                );
                let resp = self
                    .apply_auth(
                        self.client
                            .post(&url)
                            .header("content-type", "text/plain; charset=utf-8")
                            .body(body),
                    )
                    .send()
                    .await
                    .map_err(|e| BridgeError::Connection(e.to_string()))?;
                if !resp.status().is_success() {
                    let status = resp.status().as_u16();
                    let text = read_http_error_body(resp).await;
                    return Err(BridgeError::Http { status, body: text });
                }
            }
            GreptimeMode::Sql => {
                let tpl = self.config.sql_template.as_deref().unwrap_or_default();
                let url = format!(
                    "{}/v1/sql?db={}",
                    self.endpoint,
                    self.config.database.trim()
                );
                for msg in batch {
                    let sql = MessageRenderCtx::new(msg)
                        .render_sql(tpl, crate::template::SqlDialect::Standard);
                    let resp = self
                        .apply_auth(self.client.post(&url).form(&[("sql", sql)]))
                        .send()
                        .await
                        .map_err(|e| BridgeError::Connection(e.to_string()))?;
                    if !resp.status().is_success() {
                        let status = resp.status().as_u16();
                        let text = read_http_error_body(resp).await;
                        return Err(BridgeError::Http { status, body: text });
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn greptime(precision: &str) -> Result<GreptimeDbSink, BridgeError> {
        let config = serde_json::from_value(json!({
            "endpoint": "http://localhost:4000",
            "precision": precision,
        }))
        .unwrap();
        GreptimeDbSink::new("test", config)
    }

    #[test]
    fn greptime_scales_line_timestamp_to_configured_precision() {
        let mut msg = BridgeMessage::new("sensor", b"42".to_vec());
        msg.timestamp_ms = 12_345;
        for (precision, expected) in [
            ("s", 12_u64),
            ("ms", 12_345),
            (" us ", 12_345_000),
            ("ns", 12_345_000_000),
        ] {
            let line = greptime(precision).unwrap().encode_line(&msg);
            assert!(
                line.ends_with(&format!(" {expected}")),
                "{precision}: {line}"
            );
        }
        msg.timestamp_ms = u64::MAX;
        assert!(greptime("ns")
            .unwrap()
            .encode_line(&msg)
            .ends_with(&u64::MAX.to_string()));
    }

    #[test]
    fn greptime_rejects_invalid_precision() {
        assert!(matches!(greptime("minutes"), Err(BridgeError::Config(_))));
    }
}
