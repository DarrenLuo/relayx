//! Pure-Rust RabbitMQ AMQP 0-9-1 Ingress Consumer Source (`emqx_bridge_rabbitmq_source`)
//! powered by `amqprs`.
//!
//! Consumes messages from a RabbitMQ queue using `Basic.Qos` + `Basic.Consume` ->
//! `IngressCallback` forwarding -> `Basic.Ack` (when `!auto_ack`), with optional
//! topology declaration (`Exchange.Declare`, `Queue.Declare`, `Queue.Bind`) and
//! automatic reconnect on disconnect.

use crate::auth_tls::ClientTlsConfig;
use serde::{Deserialize, Serialize};

#[cfg(feature = "mq")]
use {
    super::{declare_amqprs_topology, open_amqprs_session, AmqpConnectParams, AmqpTopologySpec},
    crate::auth_tls::build_tls_connector,
    crate::template::render_value_template,
    crate::types::{BridgeError, BridgeHealth, BridgeMessage, Connector, IngressCallback, Source},
    amqprs::callbacks::DefaultChannelCallback,
    amqprs::channel::{
        BasicAckArguments, BasicConsumeArguments, BasicQosArguments, Channel, ConsumerMessage,
    },
    amqprs::connection::Connection,
    amqprs::Deliver,
    async_trait::async_trait,
    serde_json::json,
    std::time::Duration,
    tokio::sync::{mpsc, watch},
    tokio_rustls::TlsConnector,
};

/// Configuration for `RabbitMqSource` (AMQP 0-9-1 Consumer -> MQTT Ingress).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RabbitMqSourceConfig {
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
    /// Queue name to consume messages from.
    pub queue: String,
    /// Optional exchange to declare and/or bind the queue to.
    #[serde(default)]
    pub exchange: Option<String>,
    /// Exchange type when `declare_exchange` is enabled (defaults to `"topic"`).
    #[serde(default = "default_exchange_type")]
    pub exchange_type: String,
    /// Routing key used for `Queue.Bind` when `exchange` is configured (defaults to `"#"`).
    #[serde(default = "default_bind_routing_key")]
    pub bind_routing_key: String,
    /// Declare `exchange` (`Exchange.Declare`) on connect if `exchange` is set.
    #[serde(default)]
    pub declare_exchange: bool,
    /// Declare `queue` (`Queue.Declare`) on connect.
    #[serde(default)]
    pub declare_queue: bool,
    /// Mark declared exchanges/queues as durable (defaults to `true`).
    #[serde(default = "default_true")]
    pub durable: bool,
    /// Optional consumer tag (`""` lets the broker assign one).
    #[serde(default)]
    pub consumer_tag: String,
    /// Channel QoS prefetch count (`Basic.Qos`, defaults to `64`; `0` disables `Basic.Qos`).
    #[serde(default = "default_prefetch_count")]
    pub prefetch_count: u16,
    /// When `false` (default), sends `Basic.Ack` after invoking the ingress callback.
    #[serde(default)]
    pub auto_ack: bool,
    /// Target local MQTT topic template (`${queue}`, `${exchange}`, `${routing_key}`).
    #[serde(default = "default_mqtt_topic_template")]
    pub mqtt_topic_template: String,
    /// Local MQTT QoS assigned to forwarded ingress messages (`0`, `1`, or `2`).
    #[serde(default = "default_mqtt_qos")]
    pub mqtt_qos: u8,
    /// Local MQTT retain flag assigned to forwarded ingress messages.
    #[serde(default)]
    pub mqtt_retain: bool,
    /// Optional TLS configuration (`amqps://`).
    #[serde(default)]
    pub tls: Option<ClientTlsConfig>,
    /// Connection and handshake timeout in milliseconds (defaults to `5000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Delay before reconnecting after an error or disconnect (defaults to `1000` ms).
    #[serde(default = "default_reconnect_ms")]
    pub reconnect_interval_ms: u64,
}

fn default_vhost() -> String {
    "/".into()
}
fn default_guest() -> String {
    "guest".into()
}
fn default_exchange_type() -> String {
    "topic".into()
}
fn default_bind_routing_key() -> String {
    "#".into()
}
fn default_true() -> bool {
    true
}
fn default_prefetch_count() -> u16 {
    64
}
fn default_mqtt_topic_template() -> String {
    "rabbitmq/${queue}/${routing_key}".into()
}
fn default_mqtt_qos() -> u8 {
    1
}
fn default_timeout_ms() -> u64 {
    5_000
}
fn default_reconnect_ms() -> u64 {
    1_000
}

#[cfg(feature = "mq")]
/// Pure-Rust RabbitMQ AMQP 0-9-1 Ingress Consumer powered by `amqprs`,
/// implementing [`Connector`] and [`Source`].
pub struct RabbitMqSource {
    name: String,
    config: RabbitMqSourceConfig,
    tls_connector: Option<TlsConnector>,
}

#[cfg(feature = "mq")]
impl RabbitMqSource {
    /// Validate configuration and build a `RabbitMqSource`.
    pub fn new(name: impl Into<String>, config: RabbitMqSourceConfig) -> Result<Self, BridgeError> {
        if config.server.trim().is_empty() {
            return Err(BridgeError::Config(
                "RabbitMQ source server cannot be empty".into(),
            ));
        }
        if config.queue.trim().is_empty() {
            return Err(BridgeError::Config(
                "RabbitMQ source queue cannot be empty".into(),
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
        })
    }

    fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms.max(200))
    }

    async fn open_and_prepare(&self) -> Result<(Connection, Channel), BridgeError> {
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
        let _ = channel.register_callback(DefaultChannelCallback).await;

        let topology = AmqpTopologySpec {
            declare_exchange: self.config.declare_exchange,
            exchange: self.config.exchange.as_deref().unwrap_or(""),
            exchange_type: &self.config.exchange_type,
            declare_queue: self
                .config
                .declare_queue
                .then_some(self.config.queue.as_str()),
            bind_routing_key: self
                .config
                .exchange
                .as_deref()
                .filter(|ex| !ex.is_empty())
                .map(|_| self.config.bind_routing_key.as_str()),
            durable: self.config.durable,
        };
        declare_amqprs_topology(&channel, &topology, timeout).await?;
        Ok((conn, channel))
    }

    async fn open_and_subscribe(
        &self,
    ) -> Result<
        (
            Connection,
            Channel,
            mpsc::UnboundedReceiver<ConsumerMessage>,
        ),
        BridgeError,
    > {
        let timeout = self.timeout();
        let (conn, channel) = self.open_and_prepare().await?;
        let rx = tokio::time::timeout(timeout, async {
            if self.config.prefetch_count > 0 {
                let qos = BasicQosArguments::new(0, self.config.prefetch_count, false).finish();
                channel
                    .basic_qos(qos)
                    .await
                    .map_err(|e| BridgeError::Protocol(format!("Basic.Qos failed: {}", e)))?;
            }
            let mut consume_args =
                BasicConsumeArguments::new(&self.config.queue, &self.config.consumer_tag);
            consume_args.manual_ack(!self.config.auto_ack);
            let (_tag, rx) = channel
                .basic_consume_rx(consume_args.finish())
                .await
                .map_err(|e| BridgeError::Protocol(format!("Basic.Consume failed: {}", e)))?;
            Ok::<_, BridgeError>(rx)
        })
        .await
        .map_err(|_| BridgeError::Timeout)??;
        Ok((conn, channel, rx))
    }

    async fn run_consume_session(
        &self,
        channel: &Channel,
        rx: &mut mpsc::UnboundedReceiver<ConsumerMessage>,
        callback: &IngressCallback,
        stop_rx: &mut watch::Receiver<bool>,
    ) -> Result<(), BridgeError> {
        let timeout = self.timeout();
        loop {
            if *stop_rx.borrow() {
                return Ok(());
            }
            let maybe_msg = tokio::select! {
                biased;
                _ = stop_rx.changed() => return Ok(()),
                msg = rx.recv() => msg,
            };
            let Some(delivery) = maybe_msg else {
                return Err(BridgeError::Connection(
                    "RabbitMQ consumer stream closed".into(),
                ));
            };
            let (Some(deliver), Some(content)) = (delivery.deliver, delivery.content) else {
                continue;
            };
            let delivery_tag = deliver.delivery_tag();
            let msg = self.deliver_to_bridge_message(&deliver, content);
            crate::types::handoff(callback, msg, stop_rx)?;
            if !self.config.auto_ack {
                let ack = BasicAckArguments::new(delivery_tag, false);
                tokio::time::timeout(timeout, channel.basic_ack(ack))
                    .await
                    .map_err(|_| BridgeError::Timeout)?
                    .map_err(|e| BridgeError::Connection(format!("Basic.Ack failed: {}", e)))?;
            }
        }
    }

    fn deliver_to_bridge_message(&self, deliver: &Deliver, payload: Vec<u8>) -> BridgeMessage {
        let ctx = json!({
            "queue": self.config.queue,
            "exchange": deliver.exchange(),
            "routing_key": deliver.routing_key(),
        });
        let topic = render_value_template(&self.config.mqtt_topic_template, &ctx);
        let mut msg = BridgeMessage::new(topic, payload);
        msg.qos = self.config.mqtt_qos.min(2);
        msg.retain = self.config.mqtt_retain;
        msg.client_id = format!("rabbitmq-source:{}", self.name);
        msg
    }
}

#[cfg(feature = "mq")]
#[async_trait]
impl Connector for RabbitMqSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "rabbitmq_source"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        let (conn, _ch) = self.open_and_prepare().await?;
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.close()).await;
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        match self.open_and_prepare().await {
            Ok((conn, _ch)) => {
                let _ = tokio::time::timeout(Duration::from_secs(2), conn.close()).await;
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
impl Source for RabbitMqSource {
    async fn start_ingress(
        &self,
        callback: IngressCallback,
        mut stop_rx: watch::Receiver<bool>,
    ) -> Result<(), BridgeError> {
        let backoff = Duration::from_millis(self.config.reconnect_interval_ms.max(50));
        loop {
            if *stop_rx.borrow() {
                return Ok(());
            }
            let session = tokio::select! {
                biased;
                _ = stop_rx.changed() => return Ok(()),
                session = self.open_and_subscribe() => session,
            };
            match session {
                Ok((conn, channel, mut rx)) => {
                    if let Err(err) = self
                        .run_consume_session(&channel, &mut rx, &callback, &mut stop_rx)
                        .await
                    {
                        tracing::warn!(
                            bridge = %self.name,
                            queue = %self.config.queue,
                            error = %err,
                            "RabbitMQ consumer session interrupted; reconnecting"
                        );
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(1), conn.close()).await;
                }
                Err(err) => {
                    tracing::warn!(
                        bridge = %self.name,
                        server = %self.config.server,
                        queue = %self.config.queue,
                        error = %err,
                        "RabbitMQ consumer connect/subscribe failed; retrying"
                    );
                }
            }
            if *stop_rx.borrow() {
                return Ok(());
            }
            tokio::select! {
                _ = stop_rx.changed() => return Ok(()),
                _ = tokio::time::sleep(backoff) => {}
            }
        }
    }
}
