//! Async Redis RESP2/RESP3 Authentication backend backed by the `redis` crate
//! (mirrors `emqx_auth_redis`, supporting plaintext TCP and `rediss://` TLS via `rustls`).

use serde::{Deserialize, Serialize};
#[cfg(feature = "external-db")]
use {
    super::password::verify_password_async,
    redis::aio::{ConnectionManager, ConnectionManagerConfig},
    redis::{ConnectionAddr, ConnectionInfo, RedisConnectionInfo},
    std::io,
    std::sync::Arc,
    std::time::Duration,
    tokio::sync::OnceCell,
};

/// Configuration for the Redis AuthN backend.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RedisAuthConfig {
    /// Redis server address `host:port` (e.g. `127.0.0.1:6379`).
    pub server: String,
    /// Optional Redis `AUTH` password.
    pub password: Option<String>,
    /// Redis logical database index (`0`–`15`).
    pub database: u8,
    /// Enable TLS (`rediss://`) via `rustls` + `ring`.
    pub use_tls: bool,
    /// Key prefix for `HMGET {key_prefix}{username} ...` (EMQX default: `"mqtt_user:"`).
    pub key_prefix: String,
    /// Hash field storing the encoded password hash.
    pub password_hash_field: String,
    /// Hash field storing the optional per-user salt.
    pub salt_field: String,
    /// Hash field storing the optional superuser flag (`"1"` / `"true"`).
    pub is_superuser_field: String,
    /// End-to-end Redis authentication timeout in milliseconds.
    pub timeout_ms: u64,
}

impl std::fmt::Debug for RedisAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisAuthConfig")
            .field("server", &self.server)
            .field("database", &self.database)
            .field("use_tls", &self.use_tls)
            .finish_non_exhaustive()
    }
}

impl Default for RedisAuthConfig {
    fn default() -> Self {
        Self {
            server: "127.0.0.1:6379".to_string(),
            password: None,
            database: 0,
            use_tls: false,
            key_prefix: "mqtt_user:".to_string(),
            password_hash_field: "password_hash".to_string(),
            salt_field: "salt".to_string(),
            is_superuser_field: "is_superuser".to_string(),
            timeout_ms: 2000,
        }
    }
}

impl RedisAuthConfig {
    /// Parse a Redis URL such as `redis://[:password@]host:port[/db]` or `rediss://...`.
    pub fn from_url(url: &str) -> Option<Self> {
        let trimmed = url.trim();
        let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("rediss://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("redis://") {
            (false, r)
        } else {
            (false, trimmed)
        };

        let (auth_part, host_db) = match rest.rsplit_once('@') {
            Some((auth, hd)) => (Some(auth), hd),
            None => (None, rest),
        };

        let password = auth_part.and_then(|a| {
            let p = a.split_once(':').map(|(_, pass)| pass).unwrap_or(a);
            (!p.is_empty()).then(|| p.to_string())
        });

        let (server, database) = match host_db.split_once('/') {
            Some((srv, db_str)) => (srv.to_string(), db_str.parse::<u8>().unwrap_or(0)),
            None => (host_db.to_string(), 0),
        };
        if server.is_empty() {
            return None;
        }
        Some(Self {
            server,
            password,
            database,
            use_tls,
            ..Default::default()
        })
    }

    #[cfg(feature = "external-db")]
    fn to_connection_info(&self) -> io::Result<ConnectionInfo> {
        let (host, port) = parse_host_port(&self.server, 6379)?;
        let addr = if self.use_tls {
            ConnectionAddr::TcpTls {
                host,
                port,
                insecure: false,
                tls_params: None,
            }
        } else {
            ConnectionAddr::Tcp(host, port)
        };
        Ok(ConnectionInfo {
            addr,
            redis: RedisConnectionInfo {
                db: i64::from(self.database),
                username: None,
                password: self.password.clone(),
                ..Default::default()
            },
        })
    }
}

#[cfg(feature = "external-db")]
fn parse_host_port(server: &str, default_port: u16) -> io::Result<(String, u16)> {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Redis server address must not be empty",
        ));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unterminated IPv6 bracket in Redis server address",
            ));
        };
        let port = match after.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Redis port"))?,
            None => default_port,
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Redis port"))?;
        return Ok((host.to_string(), port));
    }
    Ok((trimmed.to_string(), default_port))
}

/// Outcome returned by `RedisAuthenticator::authenticate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedisAuthOutcome {
    /// User matched in Redis and password verified.
    Allow {
        /// Whether the matched user is a superuser.
        is_superuser: bool,
    },
    /// User matched in Redis but password verification failed.
    Deny,
    /// User key was absent or Redis was unreachable; continue auth chain.
    Ignore,
}

/// Async Redis Authenticator backed by `redis::Client`.
#[derive(Clone)]
#[cfg(feature = "external-db")]
pub struct RedisAuthenticator {
    manager: Arc<OnceCell<ConnectionManager>>,
    /// Active Redis connection and hash-field mapping configuration.
    pub config: RedisAuthConfig,
}

#[cfg(feature = "external-db")]
impl std::fmt::Debug for RedisAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisAuthenticator")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "external-db")]
impl RedisAuthenticator {
    /// Construct a new [`RedisAuthenticator`] from `config`.
    pub fn new(config: RedisAuthConfig) -> Self {
        Self {
            config,
            manager: Arc::new(OnceCell::new()),
        }
    }

    /// Authenticate `username` and `password` against Redis within `timeout_ms`.
    pub async fn authenticate(&self, username: &str, password: &[u8]) -> RedisAuthOutcome {
        let timeout = Duration::from_millis(self.config.timeout_ms.max(100));
        match tokio::time::timeout(timeout, self.authenticate_inner(username, password)).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(e)) => {
                tracing::debug!("Redis AuthN error for {}: {}", username, e);
                RedisAuthOutcome::Ignore
            }
            Err(_) => {
                tracing::debug!("Redis AuthN timed out for {}", username);
                RedisAuthOutcome::Ignore
            }
        }
    }

    /// Execute the Redis `AUTH`/`SELECT`/`HMGET` query and return any transport or protocol error.
    pub async fn authenticate_strict(
        &self,
        username: &str,
        password: &[u8],
    ) -> io::Result<RedisAuthOutcome> {
        let timeout = Duration::from_millis(self.config.timeout_ms.max(100));
        tokio::time::timeout(timeout, self.authenticate_inner(username, password))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Redis AuthN timed out"))?
    }

    async fn authenticate_inner(
        &self,
        username: &str,
        password: &[u8],
    ) -> io::Result<RedisAuthOutcome> {
        let mut conn = self
            .manager
            .get_or_try_init(|| async {
                crate::pg_auth::ensure_rustls_ring_provider();
                let client = redis::Client::open(self.config.to_connection_info()?)
                    .map_err(map_redis_err)?;
                let timeout = Duration::from_millis(self.config.timeout_ms.max(100));
                let cfg = ConnectionManagerConfig::new()
                    .set_connection_timeout(timeout)
                    .set_response_timeout(timeout)
                    .set_number_of_retries(0);
                ConnectionManager::new_with_config(client, cfg)
                    .await
                    .map_err(map_redis_err)
            })
            .await?
            .clone();

        let key = format!("{}{}", self.config.key_prefix, username);
        let items: Vec<Option<String>> = redis::cmd("HMGET")
            .arg(&key)
            .arg(&self.config.password_hash_field)
            .arg(&self.config.salt_field)
            .arg(&self.config.is_superuser_field)
            .query_async(&mut conn)
            .await
            .map_err(map_redis_err)?;

        if password.is_empty() && items.iter().any(Option::is_some) {
            return Ok(RedisAuthOutcome::Deny);
        }
        let Some(Some(hash_str)) = items.first() else {
            return Ok(RedisAuthOutcome::Ignore);
        };
        let salt_str = items.get(1).and_then(|v| v.as_deref()).unwrap_or("");
        let is_super = items
            .get(2)
            .and_then(|v| v.as_deref())
            .is_some_and(|s| s == "1" || s.eq_ignore_ascii_case("true"));

        if verify_password_async(password, salt_str, hash_str).await {
            Ok(RedisAuthOutcome::Allow {
                is_superuser: is_super,
            })
        } else {
            Ok(RedisAuthOutcome::Deny)
        }
    }
}

#[cfg(feature = "external-db")]
fn map_redis_err(err: redis::RedisError) -> io::Error {
    let kind = match err.kind() {
        redis::ErrorKind::AuthenticationFailed => io::ErrorKind::PermissionDenied,
        redis::ErrorKind::ResponseError => io::ErrorKind::InvalidInput,
        redis::ErrorKind::IoError => io::ErrorKind::ConnectionReset,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, err.to_string())
}
