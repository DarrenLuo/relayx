//! Pure-Rust Redis RESP2 / RESP3 Sink (`emqx_bridge_redis`) powered by [`redis`].
//!
//! Supports `SET`, `PUBLISH`, `LPUSH`, `RPUSH`, `HSET`, `SADD`, and custom raw commands with
//! pipelined batching, `AUTH`, `HELLO 3` (RESP3), `SELECT db`, TLS (`rustls` + `ring`), and
//! multiplexed async connections via `redis::aio::MultiplexedConnection`.

use crate::auth_tls::{install_rustls_ring_provider, split_host_port};
use crate::template::render_message_template;
use crate::types::{BridgeError, BridgeHealth, BridgeMessage, Connector, Sink};
use async_trait::async_trait;
use redis::aio::MultiplexedConnection;
use redis::{
    Client, Cmd, ConnectionAddr, ConnectionInfo, Pipeline, ProtocolVersion, RedisConnectionInfo,
    Value as RedisValue,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::sync::Mutex;

/// Templated Redis write command executed per message by [`RedisSink`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum RedisCommand {
    /// Execute `SET <key> <value> [EX <ttl_secs>]`.
    Set {
        /// Redis key template.
        key: String,
        /// Redis value template.
        value: String,
        /// Optional expiration in seconds.
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    /// Execute `PUBLISH <channel> <message>`.
    Publish {
        /// Target Pub/Sub channel template.
        channel: String,
        /// Message body template.
        message: String,
    },
    /// Execute `LPUSH <key> <value>`.
    Lpush {
        /// List key template.
        key: String,
        /// Element value template.
        value: String,
    },
    /// Execute `RPUSH <key> <value>`.
    Rpush {
        /// List key template.
        key: String,
        /// Element value template.
        value: String,
    },
    /// Execute `HSET <key> <field1> <val1> ...`.
    Hset {
        /// Hash key template.
        key: String,
        /// Ordered `(field_template, value_template)` pairs.
        fields: Vec<(String, String)>,
    },
    /// Execute `SADD <key> <member>`.
    Sadd {
        /// Set key template.
        key: String,
        /// Member value template.
        member: String,
    },
    /// Execute an arbitrary raw Redis command argument list.
    Raw {
        /// Ordered command and argument templates.
        args: Vec<String>,
    },
}

/// Configuration for [`RedisSink`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedisSinkConfig {
    /// Redis server `host:port` or `redis://` / `rediss://` URL (e.g. `127.0.0.1:6379`).
    pub server: String,
    /// Optional Redis 6+ ACL username.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional authentication password.
    #[serde(default)]
    pub password: Option<String>,
    /// Logical database index (`SELECT <database>` when `> 0`).
    #[serde(default)]
    pub database: u8,
    /// Enable RESP3 protocol negotiation via `HELLO 3`.
    #[serde(default)]
    pub resp3: bool,
    /// Command template executed for every message.
    pub command: RedisCommand,
    /// Connection pool concurrency hint (retained for config compatibility).
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    /// Per-operation TCP connect/write/read timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_pool_size() -> usize {
    4
}
fn default_timeout_ms() -> u64 {
    5_000
}

/// Build the Redis command argument vector for a single [`BridgeMessage`].
pub fn build_redis_args(cmd: &RedisCommand, msg: &BridgeMessage) -> Vec<Vec<u8>> {
    match cmd {
        RedisCommand::Set {
            key,
            value,
            ttl_secs,
        } => {
            let mut args = vec![
                b"SET".to_vec(),
                render_message_template(key, msg).into_bytes(),
                render_message_template(value, msg).into_bytes(),
            ];
            if let Some(ttl) = ttl_secs {
                args.push(b"EX".to_vec());
                args.push(ttl.to_string().into_bytes());
            }
            args
        }
        RedisCommand::Publish { channel, message } => vec![
            b"PUBLISH".to_vec(),
            render_message_template(channel, msg).into_bytes(),
            render_message_template(message, msg).into_bytes(),
        ],
        RedisCommand::Lpush { key, value } => vec![
            b"LPUSH".to_vec(),
            render_message_template(key, msg).into_bytes(),
            render_message_template(value, msg).into_bytes(),
        ],
        RedisCommand::Rpush { key, value } => vec![
            b"RPUSH".to_vec(),
            render_message_template(key, msg).into_bytes(),
            render_message_template(value, msg).into_bytes(),
        ],
        RedisCommand::Hset { key, fields } => {
            let mut args = vec![
                b"HSET".to_vec(),
                render_message_template(key, msg).into_bytes(),
            ];
            for (f, v) in fields {
                args.push(render_message_template(f, msg).into_bytes());
                args.push(render_message_template(v, msg).into_bytes());
            }
            args
        }
        RedisCommand::Sadd { key, member } => vec![
            b"SADD".to_vec(),
            render_message_template(key, msg).into_bytes(),
            render_message_template(member, msg).into_bytes(),
        ],
        RedisCommand::Raw { args } => args
            .iter()
            .map(|a| render_message_template(a, msg).into_bytes())
            .collect(),
    }
}

/// Pure-Rust pipelined Redis RESP2/RESP3 Sink powered by [`redis`], implementing [`Connector`] and [`Sink`].
pub struct RedisSink {
    name: String,
    config: RedisSinkConfig,
    client: Client,
    conn: Mutex<Option<MultiplexedConnection>>,
}

impl RedisSink {
    /// Validate configuration and build a [`RedisSink`].
    pub fn new(name: impl Into<String>, config: RedisSinkConfig) -> Result<Self, BridgeError> {
        if config.server.trim().is_empty() {
            return Err(BridgeError::Config("redis server cannot be empty".into()));
        }
        if let RedisCommand::Hset { fields, .. } = &config.command {
            if fields.is_empty() {
                return Err(BridgeError::Config(
                    "redis HSET requires at least one field".into(),
                ));
            }
        }
        if let RedisCommand::Raw { args } = &config.command {
            if args.is_empty() {
                return Err(BridgeError::Config(
                    "redis Raw command cannot be empty".into(),
                ));
            }
        }
        install_rustls_ring_provider();
        let conn_info = build_connection_info(&config)?;
        let client = Client::open(conn_info)
            .map_err(|e| BridgeError::Config(format!("invalid Redis configuration: {}", e)))?;
        Ok(Self {
            name: name.into(),
            config,
            client,
            conn: Mutex::new(None),
        })
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms.max(200))
    }

    async fn open_conn(&self) -> Result<MultiplexedConnection, BridgeError> {
        let timeout = self.timeout();
        let cfg = redis::AsyncConnectionConfig::new()
            .set_connection_timeout(timeout)
            .set_response_timeout(timeout);
        tokio::time::timeout(
            timeout,
            self.client
                .get_multiplexed_async_connection_with_config(&cfg),
        )
        .await
        .map_err(|_| BridgeError::Timeout)?
        .map_err(map_redis_error)
    }

    async fn get_conn(&self) -> Result<MultiplexedConnection, BridgeError> {
        {
            let guard = self.conn.lock().await;
            if let Some(c) = guard.as_ref() {
                return Ok(c.clone());
            }
        }
        let fresh = self.open_conn().await?;
        let mut guard = self.conn.lock().await;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    async fn reset_conn(&self) {
        *self.conn.lock().await = None;
    }
}

fn build_connection_info(config: &RedisSinkConfig) -> Result<ConnectionInfo, BridgeError> {
    let trimmed = config.server.trim();
    let mut info = if trimmed.contains("://") {
        let mut parsed: ConnectionInfo = trimmed
            .parse()
            .map_err(|e| BridgeError::Config(format!("invalid Redis URL '{}': {}", trimmed, e)))?;
        if config.username.is_some() {
            parsed.redis.username = config.username.clone();
        }
        if config.password.is_some() {
            parsed.redis.password = config.password.clone();
        }
        if config.database > 0 {
            parsed.redis.db = i64::from(config.database);
        }
        if config.resp3 {
            parsed.redis.protocol = ProtocolVersion::RESP3;
        }
        parsed
    } else {
        let (host, port) = split_host_port(trimmed, 6379)?;
        ConnectionInfo {
            addr: ConnectionAddr::Tcp(host, port),
            redis: RedisConnectionInfo {
                db: i64::from(config.database),
                username: config.username.clone(),
                password: config.password.clone(),
                protocol: if config.resp3 {
                    ProtocolVersion::RESP3
                } else {
                    ProtocolVersion::RESP2
                },
            },
        }
    };
    if info.redis.password.is_some() && info.redis.username.is_none() && config.resp3 {
        info.redis.username = Some("default".into());
    }
    Ok(info)
}

fn map_redis_error(err: redis::RedisError) -> BridgeError {
    if err.is_timeout() {
        BridgeError::Timeout
    } else if err.is_io_error() || err.is_connection_dropped() || err.is_connection_refusal() {
        BridgeError::Connection(format!("Redis connection error: {}", err))
    } else {
        BridgeError::Protocol(format!("Redis command error: {}", err))
    }
}

#[async_trait]
impl Connector for RedisSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "redis"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        let fresh = self.open_conn().await?;
        *self.conn.lock().await = Some(fresh);
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        self.reset_conn().await;
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let timeout = self.timeout();
        match self.get_conn().await {
            Ok(mut conn) => {
                let res = tokio::time::timeout(
                    timeout,
                    redis::cmd("PING").query_async::<RedisValue>(&mut conn),
                )
                .await;
                match res {
                    Ok(Ok(_)) => BridgeHealth::Connected,
                    Ok(Err(e)) => {
                        self.reset_conn().await;
                        BridgeHealth::Disconnected {
                            reason: e.to_string(),
                        }
                    }
                    Err(_) => {
                        self.reset_conn().await;
                        BridgeHealth::Disconnected {
                            reason: "Redis PING timed out".into(),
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

#[async_trait]
impl Sink for RedisSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut pipeline = Pipeline::with_capacity(batch.len());
        for msg in batch {
            let owned = build_redis_args(&self.config.command, msg);
            let Some((head, tail)) = owned.split_first() else {
                return Err(BridgeError::Config("empty Redis command".into()));
            };
            let mut cmd = Cmd::new();
            cmd.arg(head.as_slice());
            for arg in tail {
                cmd.arg(arg.as_slice());
            }
            pipeline.add_command(cmd);
        }

        let timeout = self.timeout();
        let mut conn = self.get_conn().await?;
        let res = tokio::time::timeout(timeout, pipeline.query_async::<Vec<RedisValue>>(&mut conn))
            .await
            .map_err(|_| BridgeError::Timeout)?;

        match res {
            Ok(_) => Ok(()),
            Err(e) => {
                self.reset_conn().await;
                Err(map_redis_error(e))
            }
        }
    }
}
