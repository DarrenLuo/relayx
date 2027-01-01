//! PostgreSQL AuthN & AuthZ Provider backed by `tokio-postgres` + `tokio-postgres-rustls`.
//!
//! Supports `Trust`, `CleartextPassword`, `MD5Password`, and `SCRAM-SHA-256` authentication
//! (including mutual `AuthenticationSASLFinal` verification), `SSLRequest` TLS with `rustls` +
//! `ring`, parameterized Extended Query statements (`$1`, `$2`), bounded connection pooling,
//! and EMQX AuthN/AuthZ row evaluation.

use relayx_common::tls::ring_provider;
use serde::{Deserialize, Serialize};
#[cfg(feature = "external-db")]
use {
    crate::auth_ext::{verify_password_async, DbAclRow, DbAuthOutcome},
    crate::{acl_topic_matches, action_matches, AclAction},
    parking_lot::Mutex,
    relayx_common::tls::{
        load_pem_certs, load_pem_certs_from_str, load_pem_key, load_pem_key_from_str,
        ClientTlsConfig, InsecureSkipVerifier,
    },
    rustls::{ClientConfig, RootCertStore},
    std::io,
    std::sync::Arc,
    std::time::Duration,
    tokio::sync::Semaphore,
    tokio_postgres::config::SslMode,
    tokio_postgres::types::{ToSql, Type},
    tokio_postgres::{Client, NoTls, Row},
    tokio_postgres_rustls::MakeRustlsConnect,
};

const DEFAULT_PG_AUTHN_QUERY: &str =
    "SELECT password_hash, salt, is_superuser FROM mqtt_user WHERE username = $1 LIMIT 1";
const DEFAULT_PG_AUTHZ_QUERY: &str =
    "SELECT action, permission, topic FROM mqtt_acl WHERE username = $1 OR clientid = $2";

/// Configuration for the PostgreSQL AuthN & AuthZ provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PgAuthConfig {
    /// Enable PostgreSQL authentication and authorization queries.
    pub enabled: bool,
    /// PostgreSQL server hostname or IP address.
    pub host: String,
    /// PostgreSQL TCP port (default `5432`).
    pub port: u16,
    /// Target PostgreSQL database name.
    pub database: String,
    /// Database login role/username.
    pub username: String,
    /// Database login password.
    pub password: String,
    /// Negotiate TLS via PostgreSQL `SSLRequest` before `StartupMessage`.
    pub ssl: bool,
    /// Optional CA PEM file for verifying the PostgreSQL server certificate.
    pub ca_cert_path: Option<String>,
    /// Allow self-signed certificates when `ssl = true` (disabled by default).
    pub ssl_insecure_skip_verify: bool,
    /// Maximum pooled TCP/TLS connections (`1..=64`).
    pub pool_size: usize,
    /// Connect and per-query timeout in milliseconds.
    pub timeout_ms: u64,
    /// Parameterized AuthN SQL (`$1` = username), returning `(password_hash, salt, is_superuser)`.
    pub authn_query: Option<String>,
    /// Parameterized AuthZ SQL (`$1` = username, `$2` = client_id), returning `(action, permission, topic)`.
    pub authz_query: Option<String>,
}

impl Default for PgAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: "127.0.0.1".to_string(),
            port: 5432,
            database: "mqtt".to_string(),
            username: "postgres".to_string(),
            password: String::new(),
            ssl: false,
            ca_cert_path: None,
            ssl_insecure_skip_verify: false,
            pool_size: 8,
            timeout_ms: 3000,
            authn_query: Some(DEFAULT_PG_AUTHN_QUERY.to_string()),
            authz_query: Some(DEFAULT_PG_AUTHZ_QUERY.to_string()),
        }
    }
}

/// Idempotently install the `ring` crypto provider as the process-wide `rustls` default.
pub(crate) fn ensure_rustls_ring_provider() {
    let _ = (*ring_provider()).clone().install_default();
}

/// Build a shared `rustls::ClientConfig` from [`ClientTlsConfig`] (used by PostgreSQL & LDAP).
#[cfg(feature = "external-db")]
pub(crate) fn build_rustls_client_config(cfg: &ClientTlsConfig) -> io::Result<ClientConfig> {
    ensure_rustls_ring_provider();
    let provider = ring_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    let client_auth = match (
        &cfg.client_cert_path,
        &cfg.client_cert_pem,
        &cfg.client_key_path,
        &cfg.client_key_pem,
    ) {
        (Some(cp), _, Some(kp), _) => Some((load_pem_certs(cp)?, load_pem_key(kp)?)),
        (_, Some(cpem), _, Some(kpem)) => {
            Some((load_pem_certs_from_str(cpem)?, load_pem_key_from_str(kpem)?))
        }
        (Some(cp), _, _, Some(kpem)) => Some((load_pem_certs(cp)?, load_pem_key_from_str(kpem)?)),
        (_, Some(cpem), Some(kp), _) => Some((load_pem_certs_from_str(cpem)?, load_pem_key(kp)?)),
        (None, None, None, None) => None,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "both client cert and client key must be provided for mTLS",
            ));
        }
    };

    if cfg.insecure_skip_verify {
        let dangerous = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerifier::new()));
        return match client_auth {
            Some((certs, key)) => dangerous
                .with_client_auth_cert(certs, key)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string())),
            None => Ok(dangerous.with_no_client_auth()),
        };
    }

    let mut roots = RootCertStore::empty();
    if let Some(ca_path) = &cfg.ca_cert_path {
        for c in load_pem_certs(ca_path)? {
            roots
                .add(c)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        }
    }
    if let Some(ca_pem) = &cfg.ca_cert_pem {
        for c in load_pem_certs_from_str(ca_pem)? {
            roots
                .add(c)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        }
    }
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TLS verification requires ca_cert_path, ca_cert_pem, or insecure_skip_verify=true",
        ));
    }

    let with_roots = builder.with_root_certificates(roots);
    match client_auth {
        Some((certs, key)) => with_roots
            .with_client_auth_cert(certs, key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string())),
        None => Ok(with_roots.with_no_client_auth()),
    }
}

/// PostgreSQL AuthN & AuthZ Provider backed by `tokio-postgres` with bounded connection pooling.
#[cfg(feature = "external-db")]
pub struct PgAuthProvider {
    config: PgAuthConfig,
    pool_limit: Arc<Semaphore>,
    idle: Mutex<Vec<Client>>,
}

#[cfg(feature = "external-db")]
impl PgAuthProvider {
    /// Create a new [`PgAuthProvider`] with a bounded connection pool (`1..=64`).
    pub fn new(config: PgAuthConfig) -> Self {
        let cap = config.pool_size.clamp(1, 64);
        Self {
            config,
            pool_limit: Arc::new(Semaphore::new(cap)),
            idle: Mutex::new(Vec::with_capacity(cap)),
        }
    }

    /// Return `true` when this PostgreSQL provider is enabled.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Borrow the active [`PgAuthConfig`].
    pub fn config(&self) -> &PgAuthConfig {
        &self.config
    }

    /// Execute a parameterized query using a pooled connection with timeout and automatic retry on stale socket.
    pub async fn query_params(
        &self,
        sql: &str,
        params: &[&str],
    ) -> io::Result<Vec<Vec<Option<String>>>> {
        let timeout = Duration::from_millis(self.config.timeout_ms.max(100));
        tokio::time::timeout(timeout, self.query_params_inner(sql, params, timeout))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "PostgreSQL query timed out"))?
    }

    async fn query_params_inner(
        &self,
        sql: &str,
        params: &[&str],
        timeout: Duration,
    ) -> io::Result<Vec<Vec<Option<String>>>> {
        let _permit = self
            .pool_limit
            .acquire()
            .await
            .map_err(|_| io::Error::other("PG pool closed"))?;

        let cached = self.pop_live_client();
        if let Some(client) = cached {
            if let Ok(rows) = run_pg_query(&client, sql, params).await {
                self.return_client(client);
                return Ok(rows);
            }
        }

        let client = self.connect_client(timeout).await?;
        let res = run_pg_query(&client, sql, params).await;
        if res.is_ok() && !client.is_closed() {
            self.return_client(client);
        }
        res
    }

    fn pop_live_client(&self) -> Option<Client> {
        let mut pool = self.idle.lock();
        while let Some(client) = pool.pop() {
            if !client.is_closed() {
                return Some(client);
            }
        }
        None
    }

    fn return_client(&self, client: Client) {
        let mut pool = self.idle.lock();
        if pool.len() < self.config.pool_size.clamp(1, 64) {
            pool.push(client);
        }
    }

    async fn connect_client(&self, timeout: Duration) -> io::Result<Client> {
        let mut pg_cfg = tokio_postgres::Config::new();
        pg_cfg
            .host(&self.config.host)
            .port(self.config.port)
            .dbname(&self.config.database)
            .user(&self.config.username)
            .password(&self.config.password)
            .connect_timeout(timeout);

        if self.config.ssl {
            pg_cfg.ssl_mode(SslMode::Require);
            let tls_cfg = build_rustls_client_config(&ClientTlsConfig {
                ca_cert_path: self.config.ca_cert_path.clone(),
                insecure_skip_verify: self.config.ssl_insecure_skip_verify,
                ..Default::default()
            })?;
            let (client, conn) = pg_cfg
                .connect(MakeRustlsConnect::new(tls_cfg))
                .await
                .map_err(map_pg_connect_err)?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(client)
        } else {
            pg_cfg.ssl_mode(SslMode::Disable);
            let (client, conn) = pg_cfg.connect(NoTls).await.map_err(map_pg_connect_err)?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(client)
        }
    }

    /// Authenticate an MQTT client via parameterized PostgreSQL query (`$1 = username`).
    pub async fn authenticate(&self, username: &str, password: &[u8]) -> DbAuthOutcome {
        if !self.config.enabled {
            return DbAuthOutcome::Ignore;
        }
        let Some(sql) = self.config.authn_query.as_deref() else {
            return DbAuthOutcome::Ignore;
        };
        let rows = match self.query_params(sql, &[username]).await {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!("PG AuthN query failed for {}: {}", username, e);
                return DbAuthOutcome::Ignore;
            }
        };
        evaluate_db_authn_rows(&rows, password).await
    }

    /// Fetch per-client ACL rows via parameterized PostgreSQL query (`$1 = username, $2 = client_id`).
    pub async fn fetch_acl_rules(
        &self,
        client_id: &str,
        username: Option<&str>,
    ) -> io::Result<Vec<DbAclRow>> {
        let Some(sql) = self.config.authz_query.as_deref() else {
            return Ok(Vec::new());
        };
        let user = username.unwrap_or("");
        let rows = self.query_params(sql, &[user, client_id]).await?;
        Ok(parse_db_acl_rows(rows))
    }

    /// Authorize an MQTT PUBLISH/SUBSCRIBE action via PostgreSQL ACL rows.
    /// Returns `Some(true)` on allow, `Some(false)` on deny, or `None` on nomatch/error (graceful fallback).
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
                tracing::warn!(%error, "pg authorization failed");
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
async fn run_pg_query(
    client: &Client,
    sql: &str,
    params: &[&str],
) -> io::Result<Vec<Vec<Option<String>>>> {
    let boxed: Vec<&(dyn ToSql + Sync)> = params.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
    let rows = client.query(sql, &boxed).await.map_err(map_pg_err)?;
    Ok(rows.iter().map(decode_pg_row).collect())
}

#[cfg(feature = "external-db")]
fn decode_pg_row(row: &Row) -> Vec<Option<String>> {
    let mut cols = Vec::with_capacity(row.len());
    for (idx, col) in row.columns().iter().enumerate() {
        let val = match *col.type_() {
            Type::BOOL => row
                .try_get::<_, Option<bool>>(idx)
                .ok()
                .flatten()
                .map(|b| b.to_string()),
            Type::INT2 => row
                .try_get::<_, Option<i16>>(idx)
                .ok()
                .flatten()
                .map(|v| v.to_string()),
            Type::INT4 => row
                .try_get::<_, Option<i32>>(idx)
                .ok()
                .flatten()
                .map(|v| v.to_string()),
            Type::INT8 => row
                .try_get::<_, Option<i64>>(idx)
                .ok()
                .flatten()
                .map(|v| v.to_string()),
            _ => row.try_get::<_, Option<String>>(idx).ok().flatten(),
        };
        cols.push(val);
    }
    cols
}

#[cfg(feature = "external-db")]
fn map_pg_connect_err(err: tokio_postgres::Error) -> io::Error {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    let kind = if lower.contains("authentication")
        || lower.contains("password")
        || lower.contains("sasl")
        || lower.contains("scram")
        || lower.contains("unexpected message")
    {
        io::ErrorKind::PermissionDenied
    } else if lower.contains("tls") || lower.contains("ssl") {
        io::ErrorKind::ConnectionRefused
    } else {
        io::ErrorKind::Other
    };
    io::Error::new(kind, msg)
}

#[cfg(feature = "external-db")]
fn map_pg_err(err: tokio_postgres::Error) -> io::Error {
    io::Error::other(err.to_string())
}

/// Evaluate the first `(password_hash, salt, is_superuser)` row returned by a DB AuthN query.
#[cfg(feature = "external-db")]
pub(crate) async fn evaluate_db_authn_rows(
    rows: &[Vec<Option<String>>],
    password: &[u8],
) -> DbAuthOutcome {
    let Some(row) = rows.first() else {
        return DbAuthOutcome::Ignore;
    };
    if password.is_empty() {
        return DbAuthOutcome::Deny;
    }
    let Some(Some(hash_str)) = row.first() else {
        return DbAuthOutcome::Ignore;
    };
    let salt_str = row.get(1).and_then(|v| v.as_deref()).unwrap_or("");
    let is_super = row
        .get(2)
        .and_then(|v| v.as_deref())
        .is_some_and(parse_db_bool);

    if verify_password_async(password, salt_str, hash_str).await {
        DbAuthOutcome::Allow {
            is_superuser: is_super,
        }
    } else {
        DbAuthOutcome::Deny
    }
}

/// Parse `(action, permission, topic)` rows returned by a DB AuthZ query into [`DbAclRow`] values.
#[cfg(feature = "external-db")]
pub(crate) fn parse_db_acl_rows(rows: Vec<Vec<Option<String>>>) -> Vec<DbAclRow> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(action) = row.first().and_then(|v| v.clone()) else {
            continue;
        };
        let Some(permission) = row.get(1).and_then(|v| v.clone()) else {
            continue;
        };
        let Some(topic) = row.get(2).and_then(|v| v.clone()) else {
            continue;
        };
        out.push(DbAclRow {
            action,
            permission,
            topic,
        });
    }
    out
}

/// Parse PostgreSQL/MySQL stringified boolean representations (`t`, `true`, `1`, `yes`, `y`).
#[cfg(feature = "external-db")]
pub(crate) fn parse_db_bool(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "t" | "true" | "1" | "yes" | "y"
    )
}

/// Evaluate fetched [`DbAclRow`] rules against the client context, action, and topic.
#[cfg(feature = "external-db")]
pub(crate) fn evaluate_db_acl_rows(
    rules: &[DbAclRow],
    client_id: &str,
    username: Option<&str>,
    peer_ip: &str,
    cert_cn: Option<&str>,
    action: AclAction,
    topic: &str,
) -> Option<bool> {
    for rule in rules {
        if !action_matches(&rule.action, action) {
            continue;
        }
        if acl_topic_matches(&rule.topic, topic, client_id, username, peer_ip, cert_cn) {
            return Some(rule.permission.eq_ignore_ascii_case("allow"));
        }
    }
    None
}

#[cfg(all(test, feature = "external-db"))]
mod tests;
