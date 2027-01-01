//! Pure-Rust RabbitMQ AMQP 0-9-1 Sink & Source (`emqx_bridge_rabbitmq`) powered by `amqprs`.
//!
//! Zero C dependencies! Supports TLS/mTLS (`rustls` + `ring`), optional topology declarations
//! (`Exchange.Declare`, `Queue.Declare`, `Queue.Bind`), `Confirm.Select` Publisher Confirms with
//! ACK/NACK tracking, and `Basic.Qos`/`Basic.Consume`/`Basic.Ack` ingress consumption.

mod consumer;

#[cfg(feature = "mq")]
pub use consumer::RabbitMqSource;
pub use consumer::RabbitMqSourceConfig;

use crate::auth_tls::ClientTlsConfig;
use serde::{Deserialize, Serialize};

#[cfg(feature = "mq")]
use {
    crate::auth_tls::{build_tls_connector, install_rustls_ring_provider, split_host_port},
    crate::template::MessageRenderCtx,
    crate::types::{BridgeError, BridgeHealth, BridgeMessage, Connector, Sink},
    amqprs::callbacks::{ChannelCallback, DefaultConnectionCallback},
    amqprs::channel::{
        BasicPublishArguments, Channel, ConfirmSelectArguments, ExchangeDeclareArguments,
        QueueBindArguments, QueueDeclareArguments,
    },
    amqprs::connection::{Connection, OpenConnectionArguments},
    amqprs::tls::TlsAdaptor,
    amqprs::{Ack, BasicProperties, Cancel, CloseChannel, Nack, Return},
    async_trait::async_trait,
    parking_lot::Mutex as SyncMutex,
    std::collections::BTreeSet,
    std::sync::Arc,
    std::time::Duration,
    tokio::sync::{Mutex, Notify},
    tokio_rustls::TlsConnector,
};

/// Configuration for `RabbitMqSink`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RabbitMqSinkConfig {
    /// RabbitMQ broker `host:port` (e.g. `127.0.0.1:5672`).
    pub server: String,
    /// AMQP virtual host (defaults to `"/"`).
    #[serde(default = "default_vhost")]
    pub vhost: String,
    /// SASL PLAIN username (defaults to `"guest"`).
    #[serde(default = "default_guest")]
    pub username: String,
    /// SASL PLAIN password (defaults to `"guest"`).
    #[serde(default = "default_guest")]
    pub password: String,
    /// Target AMQP exchange (supports `${topic}` / `${payload.*}` templates).
    #[serde(default)]
    pub exchange: String,
    /// Target routing key template (defaults to `${topic}`).
    #[serde(default = "default_routing_key")]
    pub routing_key: String,
    /// Optional payload template; defaults to raw MQTT payload bytes.
    #[serde(default)]
    pub payload_template: Option<String>,
    /// Delivery mode: `1` = transient, `2` = persistent.
    #[serde(default = "default_delivery_mode")]
    pub delivery_mode: u8,
    /// Content-Type AMQP basic property.
    #[serde(default = "default_content_type")]
    pub content_type: String,
    /// Enable AMQP Publisher Confirms (`Confirm.Select` + `Basic.Ack` wait).
    #[serde(default = "default_true")]
    pub publisher_confirms: bool,
    /// Declare `exchange` (`Exchange.Declare`) on connect (requires a static exchange name).
    #[serde(default)]
    pub declare_exchange: bool,
    /// Exchange type used when `declare_exchange` is enabled (defaults to `"topic"`).
    #[serde(default = "default_exchange_type")]
    pub exchange_type: String,
    /// Mark declared exchanges/queues as durable (defaults to `true`).
    #[serde(default = "default_true")]
    pub durable: bool,
    /// Optional queue name to declare (`Queue.Declare`) on connect.
    #[serde(default)]
    pub declare_queue: Option<String>,
    /// Optional routing key used to bind `declare_queue` to `exchange` (`Queue.Bind`).
    #[serde(default)]
    pub bind_routing_key: Option<String>,
    /// Optional TLS configuration (`amqps://`).
    #[serde(default)]
    pub tls: Option<ClientTlsConfig>,
    /// Maximum number of pooled AMQP connections (defaults to `4`).
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    /// Network and confirm timeout in milliseconds (defaults to `5000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_vhost() -> String {
    "/".into()
}
fn default_guest() -> String {
    "guest".into()
}
fn default_routing_key() -> String {
    "${topic}".into()
}
fn default_delivery_mode() -> u8 {
    2
}
fn default_content_type() -> String {
    "application/octet-stream".into()
}
fn default_exchange_type() -> String {
    "topic".into()
}
fn default_true() -> bool {
    true
}
fn default_pool_size() -> usize {
    4
}
fn default_timeout_ms() -> u64 {
    5_000
}

#[cfg(feature = "mq")]
pub(super) struct AmqpConnectParams<'a> {
    pub(super) server: &'a str,
    pub(super) username: &'a str,
    pub(super) password: &'a str,
    pub(super) vhost: &'a str,
    pub(super) tls_connector: Option<&'a TlsConnector>,
    pub(super) sni: Option<&'a str>,
    pub(super) timeout: Duration,
}

#[cfg(feature = "mq")]
pub(super) struct AmqpTopologySpec<'a> {
    pub(super) declare_exchange: bool,
    pub(super) exchange: &'a str,
    pub(super) exchange_type: &'a str,
    pub(super) declare_queue: Option<&'a str>,
    pub(super) bind_routing_key: Option<&'a str>,
    pub(super) durable: bool,
}

#[cfg(feature = "mq")]
pub(super) async fn open_amqprs_session(
    params: &AmqpConnectParams<'_>,
) -> Result<(Connection, Channel), BridgeError> {
    install_rustls_ring_provider();
    let default_port = if params.tls_connector.is_some() {
        5671
    } else {
        5672
    };
    let (host, port) = split_host_port(params.server, default_port)?;
    let mut args = OpenConnectionArguments::new(&host, port, params.username, params.password);
    args.virtual_host(params.vhost).heartbeat(60);
    if let Some(connector) = params.tls_connector {
        let domain = params
            .sni
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&host)
            .to_string();
        args.tls_adaptor(TlsAdaptor::new(connector.clone(), domain));
    }

    let conn = tokio::time::timeout(params.timeout, Connection::open(&args))
        .await
        .map_err(|_| BridgeError::Timeout)?
        .map_err(|e| BridgeError::Connection(format!("RabbitMQ connect failed: {}", e)))?;
    let _ = conn.register_callback(DefaultConnectionCallback).await;
    let channel = tokio::time::timeout(params.timeout, conn.open_channel(None))
        .await
        .map_err(|_| BridgeError::Timeout)?
        .map_err(|e| BridgeError::Protocol(format!("RabbitMQ open_channel failed: {}", e)))?;
    Ok((conn, channel))
}

#[cfg(feature = "mq")]
pub(super) async fn declare_amqprs_topology(
    channel: &Channel,
    spec: &AmqpTopologySpec<'_>,
    timeout: Duration,
) -> Result<(), BridgeError> {
    tokio::time::timeout(timeout, async {
        if spec.declare_exchange && !spec.exchange.is_empty() {
            let ex_type = if spec.exchange_type.trim().is_empty() {
                "topic"
            } else {
                spec.exchange_type
            };
            let mut args = ExchangeDeclareArguments::new(spec.exchange, ex_type);
            args.durable(spec.durable);
            channel
                .exchange_declare(args.finish())
                .await
                .map_err(|e| BridgeError::Protocol(format!("Exchange.Declare failed: {}", e)))?;
        }
        if let Some(queue) = spec.declare_queue.filter(|q| !q.is_empty()) {
            let mut q_args = QueueDeclareArguments::new(queue);
            q_args.durable(spec.durable);
            channel
                .queue_declare(q_args.finish())
                .await
                .map_err(|e| BridgeError::Protocol(format!("Queue.Declare failed: {}", e)))?;
            if let Some(rk) = spec.bind_routing_key {
                if !spec.exchange.is_empty() {
                    let b_args = QueueBindArguments::new(queue, spec.exchange, rk).finish();
                    channel
                        .queue_bind(b_args)
                        .await
                        .map_err(|e| BridgeError::Protocol(format!("Queue.Bind failed: {}", e)))?;
                }
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| BridgeError::Timeout)?
}

#[cfg(feature = "mq")]
#[derive(Default)]
struct ConfirmState {
    pending: BTreeSet<u64>,
    nacked: bool,
    closed_reason: Option<String>,
}

#[cfg(feature = "mq")]
struct ConfirmTracker {
    state: SyncMutex<ConfirmState>,
    notify: Notify,
}

#[cfg(feature = "mq")]
impl ConfirmTracker {
    fn new() -> Self {
        Self {
            state: SyncMutex::new(ConfirmState::default()),
            notify: Notify::new(),
        }
    }

    fn register_range(&self, start_tag: u64, target_tag: u64) {
        let mut st = self.state.lock();
        st.nacked = false;
        st.pending.extend(start_tag..=target_tag);
    }

    async fn wait_confirmed(&self, timeout: Duration) -> Result<(), BridgeError> {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.notify.notified();
                {
                    let st = self.state.lock();
                    if st.nacked {
                        return Err(BridgeError::Protocol(
                            "RabbitMQ broker NACKed published message".into(),
                        ));
                    }
                    if let Some(reason) = &st.closed_reason {
                        return Err(BridgeError::Protocol(format!(
                            "RabbitMQ channel closed before confirm: {}",
                            reason
                        )));
                    }
                    if st.pending.is_empty() {
                        return Ok(());
                    }
                }
                notified.await;
            }
        })
        .await
        .map_err(|_| BridgeError::Timeout)?
    }
}

#[cfg(feature = "mq")]
struct ConfirmChannelCallback {
    tracker: Arc<ConfirmTracker>,
}

#[cfg(feature = "mq")]
#[async_trait]
impl ChannelCallback for ConfirmChannelCallback {
    async fn close(
        &mut self,
        _channel: &Channel,
        close: CloseChannel,
    ) -> std::result::Result<(), amqprs::error::Error> {
        self.tracker.state.lock().closed_reason = Some(close.to_string());
        self.tracker.notify.notify_waiters();
        Ok(())
    }

    async fn cancel(
        &mut self,
        _channel: &Channel,
        _cancel: Cancel,
    ) -> std::result::Result<(), amqprs::error::Error> {
        Ok(())
    }

    async fn flow(
        &mut self,
        _channel: &Channel,
        active: bool,
    ) -> std::result::Result<bool, amqprs::error::Error> {
        Ok(active)
    }

    async fn publish_ack(&mut self, _channel: &Channel, ack: Ack) {
        let mut st = self.tracker.state.lock();
        let tag = ack.delivery_tag();
        if ack.mutiple() {
            st.pending.retain(|&t| t > tag);
        } else {
            st.pending.remove(&tag);
        }
        self.tracker.notify.notify_waiters();
    }

    async fn publish_nack(&mut self, _channel: &Channel, _nack: Nack) {
        self.tracker.state.lock().nacked = true;
        self.tracker.notify.notify_waiters();
    }

    async fn publish_return(
        &mut self,
        _channel: &Channel,
        _ret: Return,
        _basic_properties: BasicProperties,
        _content: Vec<u8>,
    ) {
    }
}

#[cfg(feature = "mq")]
struct PooledAmqpChannel {
    _conn: Connection,
    channel: Channel,
    tracker: Arc<ConfirmTracker>,
    next_publish_seq: u64,
}

#[cfg(feature = "mq")]
/// Pure-Rust RabbitMQ AMQP 0-9-1 Sink powered by `amqprs`, implementing [`Connector`] and [`Sink`].
pub struct RabbitMqSink {
    name: String,
    config: RabbitMqSinkConfig,
    tls_connector: Option<TlsConnector>,
    pool: Mutex<Vec<PooledAmqpChannel>>,
}

#[cfg(feature = "mq")]
impl RabbitMqSink {
    /// Validate configuration and build a `RabbitMqSink`.
    pub fn new(name: impl Into<String>, config: RabbitMqSinkConfig) -> Result<Self, BridgeError> {
        if config.server.trim().is_empty() {
            return Err(BridgeError::Config(
                "RabbitMQ server cannot be empty".into(),
            ));
        }
        if config.declare_exchange && config.exchange.contains("${") {
            return Err(BridgeError::Config(
                "RabbitMQ declare_exchange requires a static exchange name without templates"
                    .into(),
            ));
        }
        let tls_connector = match &config.tls {
            Some(tls_cfg) => Some(build_tls_connector(tls_cfg)?),
            None => None,
        };
        Ok(Self {
            name: name.into(),
            config,
            tls_connector,
            pool: Mutex::new(Vec::new()),
        })
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms.max(200))
    }

    async fn acquire(&self) -> Result<PooledAmqpChannel, BridgeError> {
        if let Some(c) = self.pool.lock().await.pop() {
            if c.channel.is_open() {
                return Ok(c);
            }
        }
        self.open_connection().await
    }

    async fn release(&self, conn: PooledAmqpChannel) {
        if !conn.channel.is_open() {
            return;
        }
        let cap = self.config.pool_size.max(1);
        let mut guard = self.pool.lock().await;
        if guard.len() < cap {
            guard.push(conn);
        }
    }

    async fn open_connection(&self) -> Result<PooledAmqpChannel, BridgeError> {
        let timeout = self.timeout();
        let params = AmqpConnectParams {
            server: &self.config.server,
            username: &self.config.username,
            password: &self.config.password,
            vhost: &self.config.vhost,
            tls_connector: self.tls_connector.as_ref(),
            sni: self
                .config
                .tls
                .as_ref()
                .and_then(|t| t.server_name.as_deref()),
            timeout,
        };
        let (conn, channel) = open_amqprs_session(&params).await?;
        let tracker = Arc::new(ConfirmTracker::new());
        channel
            .register_callback(ConfirmChannelCallback {
                tracker: Arc::clone(&tracker),
            })
            .await
            .map_err(|e| BridgeError::Protocol(format!("register_callback failed: {}", e)))?;

        if self.config.publisher_confirms {
            tokio::time::timeout(
                timeout,
                channel.confirm_select(ConfirmSelectArguments::new(false)),
            )
            .await
            .map_err(|_| BridgeError::Timeout)?
            .map_err(|e| BridgeError::Protocol(format!("Confirm.Select failed: {}", e)))?;
        }

        let topology = AmqpTopologySpec {
            declare_exchange: self.config.declare_exchange,
            exchange: &self.config.exchange,
            exchange_type: &self.config.exchange_type,
            declare_queue: self.config.declare_queue.as_deref(),
            bind_routing_key: self.config.bind_routing_key.as_deref(),
            durable: self.config.durable,
        };
        declare_amqprs_topology(&channel, &topology, timeout).await?;

        Ok(PooledAmqpChannel {
            _conn: conn,
            channel,
            tracker,
            next_publish_seq: 1,
        })
    }
}

#[cfg(feature = "mq")]
#[async_trait]
impl Connector for RabbitMqSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "rabbitmq"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        let conn = self.open_connection().await?;
        self.release(conn).await;
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        let conns: Vec<PooledAmqpChannel> = self.pool.lock().await.drain(..).collect();
        for c in conns {
            let _ = tokio::time::timeout(Duration::from_secs(2), c._conn.close()).await;
        }
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        match self.open_connection().await {
            Ok(c) => {
                self.release(c).await;
                BridgeHealth::Connected
            }
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[cfg(feature = "mq")]
#[async_trait]
impl Sink for RabbitMqSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let timeout = self.timeout();
        let mut conn = self.acquire().await?;

        let start_tag = conn.next_publish_seq;
        let target_tag = start_tag.saturating_add((batch.len() as u64).saturating_sub(1));
        if self.config.publisher_confirms {
            conn.tracker.register_range(start_tag, target_tag);
        }

        let res: Result<(), BridgeError> = async {
            for msg in batch {
                let ctx = MessageRenderCtx::new(msg);
                let exchange = ctx.render(&self.config.exchange);
                let routing_key = ctx.render(&self.config.routing_key);
                let body = match &self.config.payload_template {
                    Some(tpl) => ctx.render(tpl).into_bytes(),
                    None => msg.payload.clone(),
                };
                let mut props = BasicProperties::default();
                if !self.config.content_type.is_empty() {
                    props.with_content_type(&self.config.content_type);
                }
                props.with_delivery_mode(self.config.delivery_mode);
                let args = BasicPublishArguments::new(&exchange, &routing_key).finish();
                tokio::time::timeout(
                    timeout,
                    conn.channel.basic_publish(props.finish(), body, args),
                )
                .await
                .map_err(|_| BridgeError::Timeout)?
                .map_err(|e| BridgeError::Connection(format!("Basic.Publish failed: {}", e)))?;
                conn.next_publish_seq = conn.next_publish_seq.saturating_add(1);
            }
            if self.config.publisher_confirms {
                conn.tracker.wait_confirmed(timeout).await?;
            }
            Ok(())
        }
        .await;

        if res.is_ok() {
            self.release(conn).await;
        }
        res
    }
}
