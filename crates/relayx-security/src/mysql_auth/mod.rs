//! MySQL AuthN & AuthZ Provider backed by `mysql_async` (`rustls-tls` + `ring`).
//!
//! Uses `mysql_async::Pool` for bounded connection pooling, prepared-statement caching,
//! `mysql_native_password` & `caching_sha2_password` authentication, optional `rustls` TLS,
//! and parameterized binary prepared statements (`?` placeholders).

use serde::{Deserialize, Serialize};
#[cfg(feature = "external-db")]
use {
    crate::auth_ext::{DbAclRow, DbAuthOutcome},
    crate::pg_auth::{evaluate_db_acl_rows, evaluate_db_authn_rows, parse_db_acl_rows},
    crate::AclAction,
    mysql_async::prelude::Queryable,
    mysql_async::{OptsBuilder, Params, Pool, PoolConstraints, PoolOpts, Row, SslOpts, Value},
    std::io,
    std::path::PathBuf,
    std::time::Duration,
};

const DEFAULT_MYSQL_AUTHN_QUERY: &str =
    "SELECT password_hash, salt, is_superuser FROM mqtt_user WHERE username = ? LIMIT 1";
const DEFAULT_MYSQL_AUTHZ_QUERY: &str =
    "SELECT action, permission, topic FROM mqtt_acl WHERE username = ? OR clientid = ?";
#[cfg(feature = "external-db")]
const DEFAULT_MAX_ALLOWED_PACKET: usize = 4 * 1024 * 1024;
#[cfg(feature = "external-db")]
const DEFAULT_WAIT_TIMEOUT_SECS: usize = 28_800;

/// Configuration for the MySQL AuthN & AuthZ provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MysqlAuthConfig {
    /// Enable MySQL authentication and authorization queries.
    pub enabled: bool,
    /// MySQL server hostname or IP address.
    pub host: String,
    /// MySQL TCP port (default `3306`).
    pub port: u16,
    /// Target MySQL database/schema name.
    pub database: String,
    /// MySQL login username.
    pub username: String,
    /// MySQL login password.
    pub password: String,
    /// Upgrade connection using MySQL `CLIENT_SSL` before sending credentials.
    pub ssl: bool,
    /// Optional CA PEM file for verifying the MySQL server certificate.
    pub ca_cert_path: Option<String>,
    /// Allow self-signed server certificates when `ssl = true` (disabled by default).
    pub ssl_insecure_skip_verify: bool,
    /// Maximum pooled connections (`1..=64`).
    pub pool_size: usize,
    /// Connect and per-query timeout in milliseconds.
    pub timeout_ms: u64,
    /// Parameterized AuthN SQL (`?` = username), returning `(password_hash, salt, is_superuser)`.
    pub authn_query: Option<String>,
    /// Parameterized AuthZ SQL (`?` = username, `?` = client_id), returning `(action, permission, topic)`.
    pub authz_query: Option<String>,
}

impl Default for MysqlAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: "127.0.0.1".to_string(),
            port: 3306,
            database: "mqtt".to_string(),
            username: "root".to_string(),
            password: String::new(),
            ssl: false,
            ca_cert_path: None,
            ssl_insecure_skip_verify: false,
            pool_size: 8,
            timeout_ms: 3000,
            authn_query: Some(DEFAULT_MYSQL_AUTHN_QUERY.to_string()),
            authz_query: Some(DEFAULT_MYSQL_AUTHZ_QUERY.to_string()),
        }
    }
}

/// MySQL AuthN & AuthZ Provider backed by `mysql_async::Pool`.
#[cfg(feature = "external-db")]
pub struct MysqlAuthProvider {
    config: MysqlAuthConfig,
    pool: Pool,
}

#[cfg(feature = "external-db")]
impl MysqlAuthProvider {
    /// Create a new [`MysqlAuthProvider`] with a bounded `mysql_async::Pool` (`1..=64`).
    pub fn new(config: MysqlAuthConfig) -> Self {
        crate::pg_auth::ensure_rustls_ring_provider();
        let cap = config.pool_size.clamp(1, 64);
        let pool_opts = PoolConstraints::new(0, cap)
            .map(|c| PoolOpts::default().with_constraints(c))
            .unwrap_or_default();

        let mut builder = OptsBuilder::default()
            .ip_or_hostname(config.host.clone())
            .tcp_port(config.port)
            .db_name((!config.database.is_empty()).then(|| config.database.clone()))
            .user((!config.username.is_empty()).then(|| config.username.clone()))
            .pass((!config.password.is_empty()).then(|| config.password.clone()))
            .max_allowed_packet(Some(DEFAULT_MAX_ALLOWED_PACKET))
            .wait_timeout(Some(DEFAULT_WAIT_TIMEOUT_SECS))
            .pool_opts(pool_opts);

        if config.ssl {
            let mut ssl = SslOpts::default()
                .with_danger_accept_invalid_certs(config.ssl_insecure_skip_verify)
                .with_danger_skip_domain_validation(config.ssl_insecure_skip_verify);
            if let Some(ca_path) = &config.ca_cert_path {
                ssl = ssl
                    .with_root_certs(vec![PathBuf::from(ca_path).into()])
                    .with_disable_built_in_roots(true);
            }
            builder = builder.ssl_opts(ssl);
        }

        let pool = Pool::new(builder);
        Self { config, pool }
    }

    /// Return `true` when this MySQL provider is enabled.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Borrow the active [`MysqlAuthConfig`].
    pub fn config(&self) -> &MysqlAuthConfig {
        &self.config
    }

    /// Execute a SQL-injection-safe MySQL prepared statement (`?` placeholders) using the pool.
    pub async fn execute_prepared(
        &self,
        sql: &str,
        params: &[&str],
    ) -> io::Result<Vec<Vec<Option<String>>>> {
        let timeout = Duration::from_millis(self.config.timeout_ms.max(100));
        tokio::time::timeout(timeout, self.execute_prepared_inner(sql, params))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MySQL query timed out"))?
    }

    async fn execute_prepared_inner(
        &self,
        sql: &str,
        params: &[&str],
    ) -> io::Result<Vec<Vec<Option<String>>>> {
        let mut conn = self.pool.get_conn().await.map_err(map_mysql_err)?;
        let values: Vec<Value> = params
            .iter()
            .map(|p| Value::Bytes(p.as_bytes().to_vec()))
            .collect();
        let rows: Vec<Row> = conn
            .exec(sql, Params::Positional(values))
            .await
            .map_err(map_mysql_err)?;
        Ok(rows.into_iter().map(decode_mysql_row).collect())
    }

    /// Authenticate an MQTT client via parameterized MySQL prepared statement (`?` = username).
    pub async fn authenticate(&self, username: &str, password: &[u8]) -> DbAuthOutcome {
        if !self.config.enabled {
            return DbAuthOutcome::Ignore;
        }
        let Some(sql) = self.config.authn_query.as_deref() else {
            return DbAuthOutcome::Ignore;
        };
        let rows = match self.execute_prepared(sql, &[username]).await {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!("MySQL AuthN query failed for {}: {}", username, e);
                return DbAuthOutcome::Ignore;
            }
        };
        evaluate_db_authn_rows(&rows, password).await
    }

    /// Fetch per-client ACL rows via parameterized MySQL prepared statement (`?` = username, `?` = client_id).
    pub async fn fetch_acl_rules(
        &self,
        client_id: &str,
        username: Option<&str>,
    ) -> io::Result<Vec<DbAclRow>> {
        let Some(sql) = self.config.authz_query.as_deref() else {
            return Ok(Vec::new());
        };
        let user = username.unwrap_or("");
        let rows = self.execute_prepared(sql, &[user, client_id]).await?;
        Ok(parse_db_acl_rows(rows))
    }

    /// Authorize an MQTT PUBLISH/SUBSCRIBE action via MySQL ACL rows.
    pub async fn authorize(
        &self,
        client_id: &str,
        username: Option<&str>,
        peer_ip: &str,
        cert_cn: Option<&str>,
        action: AclAction,
        topic: &str,
    ) -> Option<bool> {
        self.authorize_strict(client_id, username, peer_ip, cert_cn, action, topic)
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "mysql authorization failed");
                None
            })
    }

    /// Authorize while preserving backend errors separately from unmatched requests.
    pub async fn authorize_strict(
        &self,
        client_id: &str,
        username: Option<&str>,
        peer_ip: &str,
        cert_cn: Option<&str>,
        action: AclAction,
        topic: &str,
    ) -> io::Result<Option<bool>> {
        if !self.config.enabled || self.config.authz_query.is_none() {
            return Ok(None);
        }
        let rules = self.fetch_acl_rules(client_id, username).await?;
        Ok(evaluate_db_acl_rows(
            &rules, client_id, username, peer_ip, cert_cn, action, topic,
        ))
    }
}

#[cfg(feature = "external-db")]
fn decode_mysql_row(row: Row) -> Vec<Option<String>> {
    (0..row.len())
        .map(|idx| match row.as_ref(idx) {
            None | Some(Value::NULL) => None,
            Some(Value::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
            Some(Value::Int(i)) => Some(i.to_string()),
            Some(Value::UInt(u)) => Some(u.to_string()),
            Some(Value::Float(f)) => Some(f.to_string()),
            Some(Value::Double(d)) => Some(d.to_string()),
            Some(other) => Some(other.as_sql(true)),
        })
        .collect()
}

#[cfg(feature = "external-db")]
fn map_mysql_err(err: mysql_async::Error) -> io::Error {
    match err {
        mysql_async::Error::Io(mysql_async::IoError::Io(io_err)) => io_err,
        other => io::Error::other(other.to_string()),
    }
}

#[cfg(all(test, feature = "external-db"))]
mod tests;
