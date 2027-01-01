//! TimescaleDB / PostgreSQL HTTP (PostgREST / HTTP-SQL) and Native Wire v3 Sink.

use super::{default_timeout_ms, validate_sql_ident};
use crate::pg_wire::PgWireConfig;
#[cfg(feature = "db")]
use crate::pg_wire::{PgSslMode, PgWireSink};
use crate::template::MessageRenderCtx;
use crate::types::{
    read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::time::Duration;

/// Transport protocol mode for [`TimescaleDbSink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TimescaleMode {
    /// PostgREST-compatible JSON bulk INSERT (`POST <endpoint>/<table>`).
    #[default]
    Postgrest,
    /// HTTP-SQL proxy accepting `{"sql": "..."}`.
    HttpSql,
    /// Native PostgreSQL / TimescaleDB Wire Protocol v3 over TCP (+ optional SSL/SCRAM-SHA-256).
    Wire,
}

/// Configuration for [`TimescaleDbSink`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimescaleDbSinkConfig {
    /// Base HTTP endpoint (PostgREST/HTTP-SQL URL) or `host:port` when `mode = wire`.
    pub endpoint: String,
    /// Target SQL table name.
    pub table: String,
    /// Write transport mode (`postgrest`, `http_sql`, or `wire`).
    #[serde(default)]
    pub mode: TimescaleMode,
    /// Optional HTTP Bearer token.
    #[serde(default)]
    pub bearer_token: Option<String>,
    /// Optional PostgREST/Supabase `apikey` header.
    #[serde(default)]
    pub api_key: Option<String>,
    /// Optional column mapping `(db_column, "${payload.temp}" / "${topic}" / ...)`.
    #[serde(default)]
    pub columns: Vec<(String, String)>,
    /// Request timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Optional native PostgreSQL Wire v3 settings (used when `mode == TimescaleMode::Wire`).
    #[serde(default)]
    pub wire: Option<PgWireConfig>,
}

/// TimescaleDB / PostgreSQL Sink supporting PostgREST, HTTP-SQL, and native PG Wire v3.
pub struct TimescaleDbSink {
    name: String,
    config: TimescaleDbSinkConfig,
    client: reqwest::Client,
    #[cfg(feature = "db")]
    wire_sink: Option<PgWireSink>,
}

impl TimescaleDbSink {
    /// Validate configuration and build a [`TimescaleDbSink`].
    pub fn new(
        name: impl Into<String>,
        config: TimescaleDbSinkConfig,
    ) -> Result<Self, BridgeError> {
        #[cfg(not(feature = "db"))]
        if config.mode == TimescaleMode::Wire {
            return Err(BridgeError::missing_feature(
                "PostgreSQL/TimescaleDB wire transport",
                "db",
            ));
        }
        let name = name.into();
        if config.mode != TimescaleMode::Wire
            && (config.endpoint.trim().is_empty() || config.table.trim().is_empty())
        {
            return Err(BridgeError::Config(
                "TimescaleDB endpoint and table cannot be empty".into(),
            ));
        }
        if !config.table.trim().is_empty() {
            validate_sql_ident(&config.table)?;
        }
        for (col, _) in &config.columns {
            validate_sql_ident(col)?;
        }
        #[cfg(feature = "db")]
        let wire_sink = if config.mode == TimescaleMode::Wire {
            let wire_cfg = match &config.wire {
                Some(w) => w.clone(),
                None => PgWireConfig {
                    server: config.endpoint.clone(),
                    username: "postgres".into(),
                    password: String::new(),
                    database: "postgres".into(),
                    table: config.table.clone(),
                    sql: None,
                    params: config.columns.clone(),
                    ssl_mode: PgSslMode::Disable,
                    tls: None,
                    pool_size: 4,
                    timeout_ms: config.timeout_ms,
                },
            };
            Some(PgWireSink::new(&name, wire_cfg)?)
        } else {
            None
        };
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.timeout_ms.max(200)))
            .build()
            .map_err(|e| BridgeError::Config(e.to_string()))?;
        Ok(Self {
            name,
            config,
            client,
            #[cfg(feature = "db")]
            wire_sink,
        })
    }

    /// Build PostgREST-compatible JSON row objects from a message batch.
    pub fn build_postgrest_rows(&self, batch: &[BridgeMessage]) -> Vec<Value> {
        batch
            .iter()
            .map(|msg| {
                let mut row = Map::new();
                if self.config.columns.is_empty() {
                    row.insert("topic".into(), Value::String(msg.topic.clone()));
                    row.insert("clientid".into(), Value::String(msg.client_id.clone()));
                    row.insert("qos".into(), Value::Number(msg.qos.into()));
                    row.insert("ts_ms".into(), Value::Number(msg.timestamp_ms.into()));
                    row.insert("payload".into(), msg.payload_json());
                } else {
                    let ctx = MessageRenderCtx::new(msg);
                    for (col, tpl) in &self.config.columns {
                        let rendered = ctx.render(tpl);
                        let val = serde_json::from_str::<Value>(&rendered)
                            .unwrap_or(Value::String(rendered));
                        row.insert(col.clone(), val);
                    }
                }
                Value::Object(row)
            })
            .collect()
    }

    /// Generate a safely-escaped PostgreSQL multi-row `INSERT INTO <table> (...) VALUES ...` statement.
    pub fn build_sql_insert(&self, batch: &[BridgeMessage]) -> String {
        let cols: Vec<&str> = if self.config.columns.is_empty() {
            vec!["topic", "clientid", "qos", "ts_ms", "payload"]
        } else {
            self.config
                .columns
                .iter()
                .map(|(c, _)| c.as_str())
                .collect()
        };
        let rows = self.build_postgrest_rows(batch);
        let mut values_sql = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut tuple = Vec::with_capacity(cols.len());
            for c in &cols {
                let v = row.get(*c).unwrap_or(&Value::Null);
                tuple.push(sql_literal(v));
            }
            values_sql.push(format!("({})", tuple.join(", ")));
        }
        format!(
            "INSERT INTO {} ({}) VALUES {};",
            self.config.table,
            cols.join(", "),
            values_sql.join(", ")
        )
    }
}

fn sql_literal(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("'{}'", s.replace('\0', "").replace('\'', "''")),
        other => format!(
            "'{}'",
            other.to_string().replace('\0', "").replace('\'', "''")
        ),
    }
}

#[async_trait]
impl Connector for TimescaleDbSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "timescaledb"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        #[cfg(feature = "db")]
        if let Some(ws) = &self.wire_sink {
            return ws.connect().await;
        }
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        #[cfg(feature = "db")]
        if let Some(ws) = &self.wire_sink {
            return ws.disconnect().await;
        }
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        #[cfg(feature = "db")]
        if let Some(ws) = &self.wire_sink {
            return ws.health_check().await;
        }
        match self.client.head(&self.config.endpoint).send().await {
            Ok(_) => BridgeHealth::Connected,
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[async_trait]
impl Sink for TimescaleDbSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        #[cfg(feature = "db")]
        if let Some(ws) = &self.wire_sink {
            return ws.send_batch(batch).await;
        }

        let mut req = match self.config.mode {
            TimescaleMode::Postgrest => {
                let url = format!(
                    "{}/{}",
                    self.config.endpoint.trim_end_matches('/'),
                    self.config.table
                );
                let rows = self.build_postgrest_rows(batch);
                self.client
                    .post(&url)
                    .header("Prefer", "return=minimal")
                    .json(&rows)
            }
            TimescaleMode::HttpSql => {
                let sql = self.build_sql_insert(batch);
                self.client
                    .post(&self.config.endpoint)
                    .json(&serde_json::json!({ "sql": sql }))
            }
            TimescaleMode::Wire => {
                return Err(BridgeError::Config(
                    "TimescaleDB wire sink not initialized".into(),
                ));
            }
        };

        if let Some(tok) = &self.config.bearer_token {
            req = req.header("authorization", format!("Bearer {}", tok));
        }
        if let Some(key) = &self.config.api_key {
            req = req.header("apikey", key.as_str());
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
