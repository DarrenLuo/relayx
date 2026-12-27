//! ClickHouse HTTP `INSERT ... FORMAT JSONEachRow` Sink.

use super::{default_timeout_ms, validate_sql_ident};
use crate::template::render_message_template;
use crate::types::{
    read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use relayx_common::url::percent_encode_segment;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::time::Duration;

/// Configuration for [`ClickHouseSink`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClickHouseSinkConfig {
    /// Base ClickHouse HTTP endpoint (e.g. `http://127.0.0.1:8123`).
    pub endpoint: String,
    /// Target database name (default `"default"`).
    #[serde(default = "default_ch_db")]
    pub database: String,
    /// Target table name.
    pub table: String,
    /// Optional `X-ClickHouse-User` header value.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional `X-ClickHouse-Key` header value.
    #[serde(default)]
    pub password: Option<String>,
    /// Optional per-message JSON template; defaults to standard `{topic, clientid, qos, timestamp, payload}`.
    #[serde(default)]
    pub row_template: Option<String>,
    /// HTTP request timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_ch_db() -> String {
    "default".into()
}

/// Pure-Rust ClickHouse HTTP `JSONEachRow` Sink implementing [`Connector`] and [`Sink`].
pub struct ClickHouseSink {
    name: String,
    config: ClickHouseSinkConfig,
    client: reqwest::Client,
}

impl ClickHouseSink {
    /// Validate configuration and build a [`ClickHouseSink`].
    pub fn new(name: impl Into<String>, config: ClickHouseSinkConfig) -> Result<Self, BridgeError> {
        if config.endpoint.trim().is_empty() || config.table.trim().is_empty() {
            return Err(BridgeError::Config(
                "ClickHouse endpoint and table cannot be empty".into(),
            ));
        }
        validate_sql_ident(&config.database)?;
        validate_sql_ident(&config.table)?;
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

    /// Build the `INSERT INTO <db>.<table> FORMAT JSONEachRow` query string.
    pub fn build_insert_query(&self) -> String {
        format!(
            "INSERT INTO {}.{} FORMAT JSONEachRow",
            self.config.database, self.config.table
        )
    }

    /// Format a batch of [`BridgeMessage`]s into newline-delimited ClickHouse JSONEachRow rows.
    pub fn format_json_each_row(&self, batch: &[BridgeMessage]) -> String {
        let mut out = String::with_capacity(batch.len() * 128);
        for msg in batch {
            let line = if let Some(tpl) = &self.config.row_template {
                render_message_template(tpl, msg)
            } else {
                let mut m = Map::new();
                m.insert("topic".into(), Value::String(msg.topic.clone()));
                m.insert("clientid".into(), Value::String(msg.client_id.clone()));
                m.insert("qos".into(), Value::Number(msg.qos.into()));
                m.insert("retain".into(), Value::Bool(msg.retain));
                m.insert("timestamp".into(), Value::Number(msg.timestamp_ms.into()));
                m.insert("payload".into(), msg.payload_json());
                serde_json::to_string(&Value::Object(m)).unwrap_or_else(|_| "{}".into())
            };
            out.push_str(&line);
            out.push('\n');
        }
        out
    }
}

#[async_trait]
impl Connector for ClickHouseSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "clickhouse"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let url = format!("{}/ping", self.config.endpoint.trim_end_matches('/'));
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
impl Sink for ClickHouseSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let body = self.format_json_each_row(batch);
        let url = format!(
            "{}/?query={}",
            self.config.endpoint.trim_end_matches('/'),
            percent_encode_segment(&self.build_insert_query())
        );

        let mut req = self
            .client
            .post(&url)
            .header("content-type", "application/x-ndjson")
            .body(body);
        if let Some(user) = &self.config.username {
            req = req.header("X-ClickHouse-User", user.as_str());
        }
        if let Some(pass) = &self.config.password {
            req = req.header("X-ClickHouse-Key", pass.as_str());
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
