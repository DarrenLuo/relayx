//! Pure-Rust MySQL Sink (`emqx_bridge_mysql`) powered by `mysql_async`.
//!
//! Zero C dependencies! Supports TLS/mTLS (`rustls` + `ring`), `mysql_native_password` and
//! `caching_sha2_password`, connection pooling, and parameterized prepared-statement batch inserts.

use crate::auth_tls::ClientTlsConfig;
use serde::{Deserialize, Serialize};

#[cfg(feature = "db")]
use {
    crate::auth_tls::{build_tls_client_config, install_rustls_ring_provider, split_host_port},
    crate::template::{insert_chunk_size, MessageRenderCtx},
    crate::types::{BridgeError, BridgeHealth, BridgeMessage, Connector, Sink},
    async_trait::async_trait,
    mysql_async::prelude::Queryable as _,
    mysql_async::{
        ClientIdentity, Opts, OptsBuilder, Params, Pool, PoolConstraints, PoolOpts, SslOpts,
        Value as MysqlValue,
    },
    std::path::PathBuf,
    std::time::Duration,
    tokio::sync::Mutex,
};

/// SSL/TLS negotiation mode for MySQL connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MysqlSslMode {
    /// Plaintext TCP without TLS.
    #[default]
    Disable,
    /// Attempt TLS upgrade when configured, accepting self-signed certificates by default.
    Prefer,
    /// Require TLS with explicit certificate verification (fail-closed if unconfigured).
    Require,
}

/// Configuration for `MysqlSink`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MysqlSinkConfig {
    /// MySQL server `host:port` (e.g. `127.0.0.1:3306`).
    pub server: String,
    /// Database login username.
    pub username: String,
    /// Database login password.
    #[serde(default)]
    pub password: String,
    /// Target database schema name.
    pub database: String,
    /// Target table used when `sql` is omitted.
    #[serde(default)]
    pub table: String,
    /// Optional explicit parameterized SQL (`INSERT INTO t (a, b) VALUES (?, ?)`).
    #[serde(default)]
    pub sql: Option<String>,
    /// Ordered `(column_name, "${template}")` bindings for prepared statement execution.
    #[serde(default)]
    pub params: Vec<(String, String)>,
    /// SSL/TLS negotiation mode (`disable`, `prefer`, or `require`).
    #[serde(default)]
    pub ssl_mode: MysqlSslMode,
    /// Optional TLS client/CA certificate settings.
    #[serde(default)]
    pub tls: Option<ClientTlsConfig>,
    /// Maximum pooled connections.
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    /// Per-operation connect/read/write timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_pool_size() -> usize {
    4
}
fn default_timeout_ms() -> u64 {
    5_000
}

#[cfg(feature = "db")]
/// Pure-Rust MySQL Sink powered by `mysql_async`, implementing [`Connector`] and [`Sink`].
pub struct MysqlSink {
    name: String,
    config: MysqlSinkConfig,
    resolved_sql: String,
    resolved_params: Vec<String>,
    opts: Opts,
    pool: Mutex<Option<Pool>>,
}

#[cfg(feature = "db")]
impl MysqlSink {
    /// Validate configuration and build a `MysqlSink`.
    pub fn new(name: impl Into<String>, config: MysqlSinkConfig) -> Result<Self, BridgeError> {
        if config.server.trim().is_empty() || config.database.trim().is_empty() {
            return Err(BridgeError::Config(
                "MySQL server and database cannot be empty".into(),
            ));
        }
        if config.params.len() > 65535 {
            return Err(BridgeError::Config("too many MySQL parameters".into()));
        }
        let (resolved_sql, resolved_params) = resolve_mysql_statement(&config)?;
        let ssl_opts = build_mysql_ssl_opts(&config)?;
        let (host, port) = split_host_port(&config.server, 3306)?;
        let max_pool = config.pool_size.max(1);
        // This pool belongs to a single sink. Keep statements across checkouts.
        let pool_opts = PoolOpts::default()
            .with_constraints(PoolConstraints::new(1, max_pool).unwrap())
            .with_reset_connection(false);

        let mut builder = OptsBuilder::default()
            .ip_or_hostname(host)
            .tcp_port(port)
            .user(Some(config.username.clone()))
            .db_name(Some(config.database.clone()))
            .pool_opts(pool_opts)
            .prefer_socket(false)
            .max_allowed_packet(Some(16 * 1024 * 1024))
            .wait_timeout(Some(28_800))
            .stmt_cache_size(32);
        if !config.password.is_empty() {
            builder = builder.pass(Some(config.password.clone()));
        }
        if let Some(ssl) = ssl_opts {
            builder = builder.ssl_opts(ssl);
        }

        install_rustls_ring_provider();
        Ok(Self {
            name: name.into(),
            config,
            resolved_sql,
            resolved_params,
            opts: Opts::from(builder),
            pool: Mutex::new(None),
        })
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms.max(200))
    }

    async fn get_pool(&self) -> Pool {
        let mut guard = self.pool.lock().await;
        if let Some(pool) = guard.as_ref() {
            return pool.clone();
        }
        let pool = Pool::new(self.opts.clone());
        *guard = Some(pool.clone());
        pool
    }
}

#[cfg(feature = "db")]
fn build_mysql_ssl_opts(config: &MysqlSinkConfig) -> Result<Option<SslOpts>, BridgeError> {
    let tls_cfg = match config.ssl_mode {
        MysqlSslMode::Disable => return Ok(None),
        MysqlSslMode::Prefer => config.tls.clone().unwrap_or(ClientTlsConfig {
            insecure_skip_verify: true,
            ..Default::default()
        }),
        MysqlSslMode::Require => config.tls.clone().unwrap_or_default(),
    };
    // Validate TLS certificate/key completeness fail-closed before constructing driver opts.
    let _ = build_tls_client_config(&tls_cfg)?;

    let mut ssl = SslOpts::default()
        .with_danger_accept_invalid_certs(tls_cfg.insecure_skip_verify)
        .with_danger_skip_domain_validation(tls_cfg.insecure_skip_verify);

    let mut roots = Vec::new();
    if let Some(ca_path) = &tls_cfg.ca_cert_path {
        roots.push(PathBuf::from(ca_path).into());
    }
    if let Some(ca_pem) = &tls_cfg.ca_cert_pem {
        roots.push(ca_pem.as_bytes().to_vec().into());
    }
    if !roots.is_empty() {
        ssl = ssl.with_root_certs(roots);
    }

    let cert_src = match (&tls_cfg.client_cert_path, &tls_cfg.client_cert_pem) {
        (Some(p), _) => Some(PathBuf::from(p).into()),
        (None, Some(pem)) => Some(pem.as_bytes().to_vec().into()),
        (None, None) => None,
    };
    let key_src = match (&tls_cfg.client_key_path, &tls_cfg.client_key_pem) {
        (Some(p), _) => Some(PathBuf::from(p).into()),
        (None, Some(pem)) => Some(pem.as_bytes().to_vec().into()),
        (None, None) => None,
    };
    if let (Some(cert), Some(key)) = (cert_src, key_src) {
        ssl = ssl.with_client_identity(Some(ClientIdentity::new(cert, key)));
    }
    Ok(Some(ssl))
}

#[cfg(feature = "db")]
fn map_mysql_error(err: mysql_async::Error) -> BridgeError {
    match err {
        mysql_async::Error::Server(srv) => BridgeError::Protocol(format!("MySQL error: {}", srv)),
        other => BridgeError::Connection(format!("MySQL error: {}", other)),
    }
}

#[cfg(feature = "db")]
fn resolve_mysql_statement(cfg: &MysqlSinkConfig) -> Result<(String, Vec<String>), BridgeError> {
    if let Some(sql) = &cfg.sql {
        if sql.trim().is_empty() {
            return Err(BridgeError::Config("MySQL sql cannot be empty".into()));
        }
        let params = cfg.params.iter().map(|(_, t)| t.clone()).collect();
        return Ok((sql.clone(), params));
    }
    validate_mysql_ident(&cfg.table)?;
    if cfg.params.is_empty() {
        let sql = format!(
            "INSERT INTO {} (topic, clientid, qos, ts_ms, payload) VALUES (?, ?, ?, ?, ?)",
            cfg.table
        );
        let params = vec![
            "${topic}".into(),
            "${clientid}".into(),
            "${qos}".into(),
            "${timestamp}".into(),
            "${payload_raw}".into(),
        ];
        return Ok((sql, params));
    }
    let mut cols = Vec::with_capacity(cfg.params.len());
    let mut tpls = Vec::with_capacity(cfg.params.len());
    for (col, tpl) in &cfg.params {
        validate_mysql_ident(col)?;
        cols.push(col.as_str());
        tpls.push(tpl.clone());
    }
    let placeholders = vec!["?"; cols.len()].join(", ");
    let sql = format!(
        "INSERT INTO {} ({}) VALUES ({})",
        cfg.table,
        cols.join(", "),
        placeholders
    );
    Ok((sql, tpls))
}

#[cfg(feature = "db")]
fn validate_mysql_ident(ident: &str) -> Result<(), BridgeError> {
    if ident.is_empty()
        || !ident
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return Err(BridgeError::Config(format!(
            "invalid MySQL identifier '{}'",
            ident
        )));
    }
    Ok(())
}

#[cfg(feature = "db")]
#[async_trait]
impl Connector for MysqlSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "mysql"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        let timeout = self.timeout();
        let pool = self.get_pool().await;
        let _conn = tokio::time::timeout(timeout, pool.get_conn())
            .await
            .map_err(|_| BridgeError::Timeout)?
            .map_err(map_mysql_error)?;
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        if let Some(pool) = self.pool.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), pool.disconnect()).await;
        }
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let timeout = self.timeout();
        let pool = self.get_pool().await;
        match tokio::time::timeout(timeout, pool.get_conn()).await {
            Ok(Ok(mut conn)) => match tokio::time::timeout(timeout, conn.ping()).await {
                Ok(Ok(())) => BridgeHealth::Connected,
                Ok(Err(e)) => BridgeHealth::Disconnected {
                    reason: e.to_string(),
                },
                Err(_) => BridgeHealth::Disconnected {
                    reason: "MySQL PING timed out".into(),
                },
            },
            Ok(Err(e)) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
            Err(_) => BridgeHealth::Disconnected {
                reason: "MySQL connect timed out".into(),
            },
        }
    }
}

#[cfg(feature = "db")]
#[async_trait]
impl Sink for MysqlSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let timeout = self.timeout();
        let pool = self.get_pool().await;
        tokio::time::timeout(timeout, async {
            let mut conn = pool.get_conn().await.map_err(map_mysql_error)?;
            let mut remaining = batch;
            let cols = self.resolved_params.len();
            while !remaining.is_empty() {
                let rows = if self.config.sql.is_some() {
                    1
                } else {
                    insert_chunk_size(remaining.len(), cols, 65535)
                };
                let mut sql = self.resolved_sql.clone();
                if rows > 1 {
                    let tuple = format!(", ({})", vec!["?"; cols].join(", "));
                    for _ in 1..rows {
                        sql.push_str(&tuple);
                    }
                }
                let stmt = conn.prep(sql).await.map_err(map_mysql_error)?;
                let mut values = Vec::with_capacity(rows * cols);
                for msg in &remaining[..rows] {
                    let ctx = MessageRenderCtx::new(msg);
                    values.extend(
                        self.resolved_params
                            .iter()
                            .map(|tpl| MysqlValue::Bytes(ctx.render(tpl).into_bytes())),
                    );
                }
                if let Err(err) = conn.exec_drop(&stmt, Params::Positional(values)).await {
                    if matches!(&err, mysql_async::Error::Server(s) if matches!(s.code, 1243 | 1615)) {
                        let _ = conn.disconnect().await;
                    }
                    return Err(map_mysql_error(err));
                }
                remaining = &remaining[rows..];
            }
            Ok(())
        })
        .await
        .map_err(|_| BridgeError::Timeout)?
    }
}
