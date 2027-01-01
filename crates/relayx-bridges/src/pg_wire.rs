//! Native Pure-Rust PostgreSQL / TimescaleDB Wire Protocol v3 Sink (`emqx_bridge_pgsql`)
//! powered by `tokio_postgres` + `tokio_postgres_rustls`.
//!
//! Supports `SSLRequest` TLS/mTLS (`rustls` + `ring`), `Trust` / `Cleartext` / `MD5` /
//! `SCRAM-SHA-256` authentication, parameterized prepared-statement batch execution, and
//! automatic reconnect on disconnect.

use crate::auth_tls::ClientTlsConfig;
use serde::{Deserialize, Serialize};

#[cfg(feature = "db")]
use {
    crate::auth_tls::{build_tls_client_config, install_rustls_ring_provider, split_host_port},
    crate::template::{insert_chunk_size, MessageRenderCtx},
    crate::types::{BridgeError, BridgeHealth, BridgeMessage, Connector, Sink},
    async_trait::async_trait,
    std::collections::HashMap,
    std::sync::Arc,
    std::time::Duration,
    tokio::sync::Mutex,
    tokio::task::JoinHandle,
    tokio_postgres::config::SslMode as TpSslMode,
    tokio_postgres::types::{ToSql, Type},
    tokio_postgres::{Client, Config, NoTls},
    tokio_postgres_rustls::MakeRustlsConnect,
};

/// SSL/TLS negotiation mode for PostgreSQL / TimescaleDB connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PgSslMode {
    /// Plaintext TCP without `SSLRequest`.
    #[default]
    Disable,
    /// Attempt `SSLRequest` TLS upgrade and fall back to plaintext if declined.
    Prefer,
    /// Require TLS via `SSLRequest` and fail closed if the server declines or cert verification fails.
    Require,
}

/// Configuration for `PgWireSink`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PgWireConfig {
    /// PostgreSQL / TimescaleDB `host:port` (e.g. `127.0.0.1:5432`).
    pub server: String,
    /// Database login username (default `"postgres"`).
    #[serde(default = "default_pg_user")]
    pub username: String,
    /// Database login password.
    #[serde(default)]
    pub password: String,
    /// Target database name (default `"postgres"`).
    #[serde(default = "default_pg_db")]
    pub database: String,
    /// Target table used when `sql` is omitted (builds `INSERT INTO <table> (...) VALUES ($1, $2, ...)`).
    #[serde(default = "default_pg_table")]
    pub table: String,
    /// Optional explicit parameterized SQL statement (e.g. `INSERT INTO metrics(dev, temp) VALUES ($1, $2)`).
    #[serde(default)]
    pub sql: Option<String>,
    /// Column/parameter mappings `(col_name, template)`.
    #[serde(default)]
    pub params: Vec<(String, String)>,
    /// SSL/TLS negotiation mode (`disable`, `prefer`, or `require`).
    #[serde(default)]
    pub ssl_mode: PgSslMode,
    /// Optional TLS client/CA certificate settings.
    #[serde(default)]
    pub tls: Option<ClientTlsConfig>,
    /// Connection pool concurrency hint (retained for config compatibility).
    #[serde(default = "default_pg_pool")]
    pub pool_size: usize,
    /// Per-operation connect/write/read timeout in milliseconds.
    #[serde(default = "default_pg_timeout")]
    pub timeout_ms: u64,
}

fn default_pg_user() -> String {
    "postgres".into()
}
fn default_pg_db() -> String {
    "postgres".into()
}
fn default_pg_table() -> String {
    "mqtt_messages".into()
}
fn default_pg_pool() -> usize {
    4
}
fn default_pg_timeout() -> u64 {
    5_000
}

#[cfg(feature = "db")]
struct ActivePgClient {
    client: Client,
    stmts: parking_lot::Mutex<HashMap<usize, tokio_postgres::Statement>>,
    preparing: Mutex<()>,
    driver: JoinHandle<()>,
}

#[cfg(feature = "db")]
impl Drop for ActivePgClient {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

#[cfg(feature = "db")]
/// Pure-Rust PostgreSQL / TimescaleDB Wire v3 Sink powered by `tokio_postgres`,
/// implementing [`Connector`] and [`Sink`].
pub struct PgWireSink {
    name: String,
    config: PgWireConfig,
    host: String,
    port: u16,
    compiled_sql: String,
    param_templates: Vec<String>,
    tls_config: Option<rustls::ClientConfig>,
    active: Mutex<Option<Arc<ActivePgClient>>>,
}

#[cfg(feature = "db")]
impl PgWireSink {
    /// Validate configuration and build a `PgWireSink`.
    pub fn new(name: impl Into<String>, config: PgWireConfig) -> Result<Self, BridgeError> {
        let (host, port) = split_host_port(&config.server, 5432).map_err(|_| {
            BridgeError::Config("PostgreSQL server address cannot be empty or invalid".into())
        })?;
        if config.params.len() > 32767 {
            return Err(BridgeError::Config("too many PostgreSQL parameters".into()));
        }
        let (compiled_sql, param_templates) = build_prepared_sql_and_templates(&config)?;
        let tls_config = match config.ssl_mode {
            PgSslMode::Disable => None,
            PgSslMode::Prefer => {
                let tls_cfg = config.tls.clone().unwrap_or(ClientTlsConfig {
                    insecure_skip_verify: true,
                    ..Default::default()
                });
                Some(build_tls_client_config(&tls_cfg)?)
            }
            PgSslMode::Require => {
                let tls_cfg = config.tls.clone().unwrap_or_default();
                Some(build_tls_client_config(&tls_cfg)?)
            }
        };

        Ok(Self {
            name: name.into(),
            config,
            host,
            port,
            compiled_sql,
            param_templates,
            tls_config,
            active: Mutex::new(None),
        })
    }

    /// Return the resolved parameterized SQL `INSERT` statement used by Extended Query batches.
    pub fn prepared_sql(&self) -> &str {
        &self.compiled_sql
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms.max(200))
    }

    fn build_pg_config(&self) -> Config {
        let mut cfg = Config::new();
        cfg.host(&self.host)
            .port(self.port)
            .user(&self.config.username)
            .dbname(&self.config.database)
            .connect_timeout(self.timeout());
        if !self.config.password.is_empty() {
            cfg.password(&self.config.password);
        }
        match self.config.ssl_mode {
            PgSslMode::Disable => {
                cfg.ssl_mode(TpSslMode::Disable);
            }
            PgSslMode::Prefer => {
                cfg.ssl_mode(TpSslMode::Prefer);
            }
            PgSslMode::Require => {
                cfg.ssl_mode(TpSslMode::Require);
            }
        }
        cfg
    }

    async fn open_client(&self) -> Result<ActivePgClient, BridgeError> {
        install_rustls_ring_provider();
        let timeout = self.timeout();
        let pg_cfg = self.build_pg_config();

        if let Some(tls_cfg) = &self.tls_config {
            let connector = MakeRustlsConnect::new(tls_cfg.clone());
            let (client, conn) = tokio::time::timeout(timeout, pg_cfg.connect(connector))
                .await
                .map_err(|_| BridgeError::Timeout)?
                .map_err(map_pg_error)?;
            let driver = tokio::spawn(async move {
                if let Err(e) = conn.await {
                    tracing::warn!(%e,"PostgreSQL connection closed");
                }
            });
            Ok(ActivePgClient {
                client,
                stmts: parking_lot::Mutex::default(),
                preparing: Mutex::default(),
                driver,
            })
        } else {
            let (client, conn) = tokio::time::timeout(timeout, pg_cfg.connect(NoTls))
                .await
                .map_err(|_| BridgeError::Timeout)?
                .map_err(map_pg_error)?;
            let driver = tokio::spawn(async move {
                if let Err(e) = conn.await {
                    tracing::warn!(%e,"PostgreSQL connection closed");
                }
            });
            Ok(ActivePgClient {
                client,
                stmts: parking_lot::Mutex::default(),
                preparing: Mutex::default(),
                driver,
            })
        }
    }

    async fn get_client(&self) -> Result<Arc<ActivePgClient>, BridgeError> {
        let mut active = self.active.lock().await;
        if let Some(conn) = active.as_ref().filter(|conn| !conn.client.is_closed()) {
            return Ok(conn.clone());
        }
        let conn = Arc::new(self.open_client().await?);
        *active = Some(conn.clone());
        Ok(conn)
    }

    async fn statement(
        &self,
        conn: &ActivePgClient,
        rows: usize,
    ) -> Result<tokio_postgres::Statement, BridgeError> {
        // Serialize prepares across concurrent sends on this connection.
        let _preparing = conn.preparing.lock().await;
        if let Some(stmt) = conn.stmts.lock().get(&rows).cloned() {
            return Ok(stmt);
        }
        let cols = self.param_templates.len();
        let mut sql = self.compiled_sql.clone();
        for row in 1..rows {
            sql.push_str(", (");
            for col in 1..=cols {
                if col > 1 {
                    sql.push_str(", ");
                }
                sql.push('$');
                sql.push_str(&(row * cols + col).to_string());
            }
            sql.push(')');
        }
        let stmt = conn
            .client
            .prepare_typed(&sql, &vec![Type::UNKNOWN; cols * rows])
            .await
            .map_err(map_pg_error)?;
        conn.stmts.lock().insert(rows, stmt.clone());
        Ok(stmt)
    }

    async fn reset_client(&self) {
        *self.active.lock().await = None;
    }
}

#[cfg(feature = "db")]
fn map_pg_error(err: tokio_postgres::Error) -> BridgeError {
    if let Some(db) = err.as_db_error() {
        return BridgeError::Protocol(format!(
            "PostgreSQL query failed ({}): {}",
            db.code().code(),
            db.message()
        ));
    }
    if err.is_closed() {
        BridgeError::Connection(format!("PostgreSQL connection closed: {}", err))
    } else {
        BridgeError::Protocol(format!("PostgreSQL error: {}", err))
    }
}

#[cfg(feature = "db")]
fn build_prepared_sql_and_templates(
    config: &PgWireConfig,
) -> Result<(String, Vec<String>), BridgeError> {
    if let Some(sql) = &config.sql {
        let trimmed = sql.trim();
        if trimmed.is_empty() {
            return Err(BridgeError::Config(
                "PostgreSQL sql template cannot be empty".into(),
            ));
        }
        let templates = config.params.iter().map(|(_, tpl)| tpl.clone()).collect();
        return Ok((trimmed.to_string(), templates));
    }

    validate_pg_ident(&config.table)?;
    let (cols, templates): (Vec<String>, Vec<String>) = if config.params.is_empty() {
        (
            vec![
                "topic".into(),
                "clientid".into(),
                "qos".into(),
                "ts_ms".into(),
                "payload".into(),
            ],
            vec![
                "${topic}".into(),
                "${clientid}".into(),
                "${qos}".into(),
                "${timestamp}".into(),
                "${payload_raw}".into(),
            ],
        )
    } else {
        let mut c = Vec::with_capacity(config.params.len());
        let mut t = Vec::with_capacity(config.params.len());
        for (col, tpl) in &config.params {
            validate_pg_ident(col)?;
            c.push(col.clone());
            t.push(tpl.clone());
        }
        (c, t)
    };

    let placeholders: Vec<String> = (1..=cols.len()).map(|i| format!("${}", i)).collect();
    let sql = format!(
        "INSERT INTO {} ({}) VALUES ({})",
        config.table,
        cols.join(", "),
        placeholders.join(", ")
    );
    Ok((sql, templates))
}

#[cfg(feature = "db")]
fn validate_pg_ident(ident: &str) -> Result<(), BridgeError> {
    if ident.is_empty()
        || !ident
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return Err(BridgeError::Config(format!(
            "invalid PostgreSQL SQL identifier '{}'",
            ident
        )));
    }
    Ok(())
}

#[cfg(feature = "db")]
#[async_trait]
impl Connector for PgWireSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "timescaledb_wire"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        let fresh = self.open_client().await?;
        *self.active.lock().await = Some(Arc::new(fresh));
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        self.reset_client().await;
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let timeout = self.timeout();
        match self.get_client().await {
            Ok(client) => {
                match tokio::time::timeout(timeout, client.client.simple_query("SELECT 1")).await {
                    Ok(Ok(_)) => BridgeHealth::Connected,
                    Ok(Err(e)) => {
                        self.reset_client().await;
                        BridgeHealth::Disconnected {
                            reason: e.to_string(),
                        }
                    }
                    Err(_) => {
                        self.reset_client().await;
                        BridgeHealth::Disconnected {
                            reason: "PostgreSQL health check timed out".into(),
                        }
                    }
                }
            }
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[cfg(feature = "db")]
#[async_trait]
impl Sink for PgWireSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let timeout = self.timeout();
        let client = self.get_client().await?;
        let res: Result<(), BridgeError> = tokio::time::timeout(timeout, async {
            let mut remaining = batch;
            while !remaining.is_empty() {
                let cols = self.param_templates.len();
                let rows = if self.config.sql.is_some() {
                    1
                } else {
                    insert_chunk_size(remaining.len(), cols, 32767)
                };
                let stmt = self.statement(&client, rows).await?;
                let mut rendered = Vec::with_capacity(rows * cols);
                for msg in &remaining[..rows] {
                    let ctx = MessageRenderCtx::new(msg);
                    rendered.extend(self.param_templates.iter().map(|tpl| ctx.render(tpl)));
                }
                let refs: Vec<&(dyn ToSql + Sync)> =
                    rendered.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
                if let Err(e) = client.client.execute(&stmt, &refs).await {
                    client.stmts.lock().remove(&rows);
                    return Err(map_pg_error(e));
                }
                remaining = &remaining[rows..];
            }
            Ok(())
        })
        .await
        .unwrap_or(Err(BridgeError::Timeout));

        if matches!(res, Err(BridgeError::Timeout)) || client.client.is_closed() {
            self.reset_client().await;
        }
        res
    }
}
