//! Pure-Rust Bidirectional MQTT Bridge (`emqx_bridge_mqtt`) powered by `rumqttc`.
//!
//! Supports:
//! - Egress: forwarding local messages to a remote MQTT 3.1.1 / 5.0 broker (QoS 0/1/2)
//! - Ingress: subscribing to remote MQTT topics and injecting received messages into the local broker
//! - Keep-alive `PINGREQ`/`PINGRESP`, clean `DISCONNECT`, and zero locks across `.await`

use serde::{Deserialize, Serialize};

#[cfg(feature = "mq")]
use {
    crate::auth_tls::{install_rustls_ring_provider, split_host_port},
    crate::template::MessageRenderCtx,
    crate::types::{
        BridgeError, BridgeHealth, BridgeMessage, Connector, IngressCallback, Sink, Source,
    },
    async_trait::async_trait,
    parking_lot::RwLock,
    relayx_proto::topic_matches,
    std::sync::atomic::{AtomicBool, AtomicU64, Ordering},
    std::sync::Arc,
    std::time::Duration,
    tokio::sync::{oneshot, watch, Notify},
};

/// Remote subscription rule forwarding remote MQTT publishes into the local broker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MqttIngressRule {
    /// Topic filter to subscribe on the remote MQTT broker.
    pub remote_topic: String,
    /// Requested subscription QoS (`0`, `1`, or `2`).
    #[serde(default)]
    pub qos: u8,
    /// Optional local topic template (e.g. `remote/${topic}`); defaults to remote topic as-is.
    #[serde(default)]
    pub local_topic_template: Option<String>,
}

/// Configuration for `MqttBridge`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MqttBridgeConfig {
    /// Remote broker `host:port` (e.g. `127.0.0.1:1883`).
    pub server: String,
    /// MQTT client identifier presented to the remote broker.
    #[serde(default = "default_client_id")]
    pub client_id: String,
    /// Optional authentication username.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional authentication password.
    #[serde(default)]
    pub password: Option<String>,
    /// MQTT protocol version (`3` / `4` = MQTT 3.1.1, `5` = MQTT 5.0).
    #[serde(default = "default_proto_ver")]
    pub protocol_version: u8,
    /// Keep-alive interval in seconds.
    #[serde(default = "default_keep_alive")]
    pub keep_alive: u16,
    /// Clean session / clean start flag.
    #[serde(default = "default_true")]
    pub clean_start: bool,
    /// Optional remote topic template for egress messages (defaults to `${topic}`).
    #[serde(default)]
    pub remote_topic_template: Option<String>,
    /// Optional egress QoS override (otherwise uses message QoS).
    #[serde(default)]
    pub egress_qos: Option<u8>,
    /// Optional egress retain override.
    #[serde(default)]
    pub egress_retain: Option<bool>,
    /// Optional egress payload template.
    #[serde(default)]
    pub payload_template: Option<String>,
    /// Remote subscriptions for bidirectional ingress.
    #[serde(default)]
    pub ingress_subscriptions: Vec<MqttIngressRule>,
    /// Connect and ACK timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub connect_timeout_ms: u64,
}

fn default_client_id() -> String {
    "relayx-bridge".into()
}
fn default_proto_ver() -> u8 {
    4
}
fn default_keep_alive() -> u16 {
    30
}
fn default_true() -> bool {
    true
}
fn default_timeout_ms() -> u64 {
    5_000
}

#[cfg(feature = "mq")]
#[derive(Clone)]
enum MqttClientHandle {
    V4(rumqttc::AsyncClient),
    V5(rumqttc::v5::AsyncClient),
}

#[cfg(feature = "mq")]
struct AckTracker {
    sent: AtomicU64,
    acked: AtomicU64,
    closed: AtomicBool,
    notify: Notify,
}

#[cfg(feature = "mq")]
impl AckTracker {
    fn new() -> Self {
        Self {
            sent: AtomicU64::new(0),
            acked: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn record_ack(&self) {
        self.acked.fetch_add(1, Ordering::Release);
        self.notify.notify_waiters();
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    async fn wait_for(&self, target: u64, timeout: Duration) -> Result<(), BridgeError> {
        tokio::time::timeout(timeout, async {
            loop {
                if self.acked.load(Ordering::Acquire) >= target {
                    return Ok(());
                }
                if self.closed.load(Ordering::Acquire) {
                    return Err(BridgeError::Connection(
                        "MQTT bridge session closed before ACK".into(),
                    ));
                }
                self.notify.notified().await;
            }
        })
        .await
        .map_err(|_| BridgeError::Timeout)?
    }
}

#[cfg(feature = "mq")]
struct ActiveSession {
    client: MqttClientHandle,
    acks: Arc<AckTracker>,
    stop_tx: watch::Sender<bool>,
}

#[cfg(feature = "mq")]
struct SessionRuntime {
    ingress_rules: Vec<MqttIngressRule>,
    ingress_cb: Arc<RwLock<Option<IngressCallback>>>,
    health: Arc<RwLock<BridgeHealth>>,
    acks: Arc<AckTracker>,
}

#[cfg(feature = "mq")]
/// Bidirectional MQTT 3.1.1 / 5.0 bridge powered by `rumqttc`,
/// implementing [`Connector`], [`Sink`], and [`Source`].
pub struct MqttBridge {
    name: String,
    config: MqttBridgeConfig,
    host: String,
    port: u16,
    is_v5: bool,
    session: RwLock<Option<ActiveSession>>,
    ingress_cb: Arc<RwLock<Option<IngressCallback>>>,
    health: Arc<RwLock<BridgeHealth>>,
}

#[cfg(feature = "mq")]
impl MqttBridge {
    /// Validate configuration and build an `MqttBridge`.
    pub fn new(name: impl Into<String>, config: MqttBridgeConfig) -> Result<Self, BridgeError> {
        let (host, port) = split_host_port(&config.server, 1883).map_err(|_| {
            BridgeError::Config("mqtt bridge server cannot be empty or invalid".into())
        })?;
        let is_v5 = match config.protocol_version {
            3 | 4 => false,
            5 => true,
            other => {
                return Err(BridgeError::Config(format!(
                    "unsupported MQTT protocol version {}",
                    other
                )));
            }
        };
        install_rustls_ring_provider();
        Ok(Self {
            name: name.into(),
            config,
            host,
            port,
            is_v5,
            session: RwLock::new(None),
            ingress_cb: Arc::new(RwLock::new(None)),
            health: Arc::new(RwLock::new(BridgeHealth::Stopped)),
        })
    }

    /// Register the callback invoked when remote ingress messages arrive.
    pub fn set_ingress_callback(&self, cb: IngressCallback) {
        *self.ingress_cb.write() = Some(cb);
    }

    async fn ensure_connected(&self) -> Result<(MqttClientHandle, Arc<AckTracker>), BridgeError> {
        if let Some((client, acks)) = self.session.read().as_ref().and_then(|s| {
            (!s.acks.closed.load(Ordering::Acquire))
                .then(|| (s.client.clone(), Arc::clone(&s.acks)))
        }) {
            return Ok((client, acks));
        }
        self.connect().await?;
        self.session
            .read()
            .as_ref()
            .map(|s| (s.client.clone(), Arc::clone(&s.acks)))
            .ok_or_else(|| BridgeError::Connection("MQTT bridge session not established".into()))
    }
}

#[cfg(feature = "mq")]
fn dispatch_inbound_publish(
    rt: &SessionRuntime,
    topic: &str,
    payload: Vec<u8>,
    qos: u8,
    retain: bool,
) {
    let maybe_cb = rt.ingress_cb.read().clone();
    if let Some(cb) = maybe_cb {
        let mut msg = BridgeMessage::new(topic, payload);
        msg.qos = qos;
        msg.retain = retain;
        if let Some(rule) = rt
            .ingress_rules
            .iter()
            .find(|r| topic_matches(&msg.topic, &r.remote_topic))
        {
            if let Some(tpl) = &rule.local_topic_template {
                msg.topic = MessageRenderCtx::new(&msg).render(tpl);
            }
        }
        cb(msg);
    }
}

#[cfg(feature = "mq")]
fn to_v4_qos(qos: u8) -> rumqttc::QoS {
    match qos {
        1 => rumqttc::QoS::AtLeastOnce,
        2 => rumqttc::QoS::ExactlyOnce,
        _ => rumqttc::QoS::AtMostOnce,
    }
}

#[cfg(feature = "mq")]
fn to_v5_qos(qos: u8) -> rumqttc::v5::mqttbytes::QoS {
    match qos {
        1 => rumqttc::v5::mqttbytes::QoS::AtLeastOnce,
        2 => rumqttc::v5::mqttbytes::QoS::ExactlyOnce,
        _ => rumqttc::v5::mqttbytes::QoS::AtMostOnce,
    }
}

#[cfg(feature = "mq")]
async fn run_v4_loop(
    mut eventloop: rumqttc::EventLoop,
    client: rumqttc::AsyncClient,
    rt: SessionRuntime,
    mut conn_tx: Option<oneshot::Sender<Result<(), BridgeError>>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        let poll_res = tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    let _ = client.disconnect().await;
                    break;
                }
                continue;
            }
            ev = eventloop.poll() => ev,
        };
        match poll_res {
            Ok(rumqttc::Event::Incoming(pkt)) => match pkt {
                rumqttc::Packet::ConnAck(_) => {
                    *rt.health.write() = BridgeHealth::Connected;
                    for rule in &rt.ingress_rules {
                        let _ = client
                            .subscribe(rule.remote_topic.clone(), to_v4_qos(rule.qos))
                            .await;
                    }
                    if let Some(tx) = conn_tx.take() {
                        let _ = tx.send(Ok(()));
                    }
                }
                rumqttc::Packet::PubAck(_) | rumqttc::Packet::PubComp(_) => rt.acks.record_ack(),
                rumqttc::Packet::Publish(p) => {
                    dispatch_inbound_publish(
                        &rt,
                        &p.topic,
                        p.payload.to_vec(),
                        p.qos as u8,
                        p.retain,
                    );
                }
                rumqttc::Packet::Disconnect => {
                    *rt.health.write() = BridgeHealth::Disconnected {
                        reason: "remote broker sent DISCONNECT".into(),
                    };
                    break;
                }
                _ => {}
            },
            Ok(rumqttc::Event::Outgoing(_)) => {}
            Err(err) => {
                let reason = err.to_string();
                *rt.health.write() = BridgeHealth::Disconnected {
                    reason: reason.clone(),
                };
                if let Some(tx) = conn_tx.take() {
                    let _ = tx.send(Err(BridgeError::Connection(reason)));
                }
                break;
            }
        }
    }
    rt.acks.mark_closed();
}

#[cfg(feature = "mq")]
async fn run_v5_loop(
    mut eventloop: rumqttc::v5::EventLoop,
    client: rumqttc::v5::AsyncClient,
    rt: SessionRuntime,
    mut conn_tx: Option<oneshot::Sender<Result<(), BridgeError>>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        let poll_res = tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    let _ = client.disconnect().await;
                    break;
                }
                continue;
            }
            ev = eventloop.poll() => ev,
        };
        match poll_res {
            Ok(rumqttc::v5::Event::Incoming(pkt)) => match pkt {
                rumqttc::v5::Incoming::ConnAck(_) => {
                    *rt.health.write() = BridgeHealth::Connected;
                    for rule in &rt.ingress_rules {
                        let _ = client
                            .subscribe(rule.remote_topic.clone(), to_v5_qos(rule.qos))
                            .await;
                    }
                    if let Some(tx) = conn_tx.take() {
                        let _ = tx.send(Ok(()));
                    }
                }
                rumqttc::v5::Incoming::PubAck(_) | rumqttc::v5::Incoming::PubComp(_) => {
                    rt.acks.record_ack();
                }
                rumqttc::v5::Incoming::Publish(p) => {
                    let topic = String::from_utf8_lossy(&p.topic).into_owned();
                    dispatch_inbound_publish(
                        &rt,
                        &topic,
                        p.payload.to_vec(),
                        p.qos as u8,
                        p.retain,
                    );
                }
                rumqttc::v5::Incoming::Disconnect(_) => {
                    *rt.health.write() = BridgeHealth::Disconnected {
                        reason: "remote broker sent DISCONNECT".into(),
                    };
                    break;
                }
                _ => {}
            },
            Ok(rumqttc::v5::Event::Outgoing(_)) => {}
            Err(err) => {
                let reason = err.to_string();
                *rt.health.write() = BridgeHealth::Disconnected {
                    reason: reason.clone(),
                };
                if let Some(tx) = conn_tx.take() {
                    let _ = tx.send(Err(BridgeError::Connection(reason)));
                }
                break;
            }
        }
    }
    rt.acks.mark_closed();
}

#[cfg(feature = "mq")]
#[async_trait]
impl Connector for MqttBridge {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "mqtt"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        *self.health.write() = BridgeHealth::Connecting;
        let timeout = Duration::from_millis(self.config.connect_timeout_ms.max(200));
        let keep_alive = Duration::from_secs(u64::from(self.config.keep_alive.max(5)));
        let acks = Arc::new(AckTracker::new());
        let (conn_tx, conn_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = watch::channel(false);
        let rt = SessionRuntime {
            ingress_rules: self.config.ingress_subscriptions.clone(),
            ingress_cb: Arc::clone(&self.ingress_cb),
            health: Arc::clone(&self.health),
            acks: Arc::clone(&acks),
        };

        let handle = if self.is_v5 {
            let mut opts =
                rumqttc::v5::MqttOptions::new(&self.config.client_id, &self.host, self.port);
            opts.set_keep_alive(keep_alive)
                .set_clean_start(self.config.clean_start);
            if let Some(user) = &self.config.username {
                opts.set_credentials(user, self.config.password.as_deref().unwrap_or(""));
            }
            let (client, eventloop) = rumqttc::v5::AsyncClient::new(opts, 1024);
            tokio::spawn(run_v5_loop(
                eventloop,
                client.clone(),
                rt,
                Some(conn_tx),
                stop_rx,
            ));
            MqttClientHandle::V5(client)
        } else {
            let mut opts = rumqttc::MqttOptions::new(&self.config.client_id, &self.host, self.port);
            opts.set_keep_alive(keep_alive)
                .set_clean_session(self.config.clean_start);
            if let Some(user) = &self.config.username {
                opts.set_credentials(user, self.config.password.as_deref().unwrap_or(""));
            }
            let (client, eventloop) = rumqttc::AsyncClient::new(opts, 1024);
            tokio::spawn(run_v4_loop(
                eventloop,
                client.clone(),
                rt,
                Some(conn_tx),
                stop_rx,
            ));
            MqttClientHandle::V4(client)
        };

        match tokio::time::timeout(timeout, conn_rx).await {
            Ok(Ok(Ok(()))) => {
                if let Some(old) = self.session.write().replace(ActiveSession {
                    client: handle,
                    acks,
                    stop_tx,
                }) {
                    let _ = old.stop_tx.send(true);
                }
                Ok(())
            }
            Ok(Ok(Err(e))) => {
                let _ = stop_tx.send(true);
                Err(e)
            }
            Ok(Err(_)) => {
                let _ = stop_tx.send(true);
                Err(BridgeError::Connection(
                    "MQTT bridge eventloop exited before CONNACK".into(),
                ))
            }
            Err(_) => {
                let _ = stop_tx.send(true);
                Err(BridgeError::Timeout)
            }
        }
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        if let Some(sess) = self.session.write().take() {
            let _ = sess.stop_tx.send(true);
        }
        *self.health.write() = BridgeHealth::Stopped;
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        self.health.read().clone()
    }
}

#[cfg(feature = "mq")]
#[async_trait]
impl Sink for MqttBridge {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let (client, acks) = self.ensure_connected().await?;
        let timeout = Duration::from_millis(self.config.connect_timeout_ms.max(500));

        for msg in batch {
            let ctx = MessageRenderCtx::new(msg);
            let target_topic = match &self.config.remote_topic_template {
                Some(tpl) => ctx.render(tpl),
                None => msg.topic.clone(),
            };
            let payload = match &self.config.payload_template {
                Some(tpl) => ctx.render(tpl).into_bytes(),
                None => msg.payload.clone(),
            };
            let qos_u8 = self.config.egress_qos.unwrap_or(msg.qos).min(2);
            let retain = self.config.egress_retain.unwrap_or(msg.retain);
            let target_ack = (qos_u8 > 0).then(|| acks.sent.fetch_add(1, Ordering::AcqRel) + 1);

            match &client {
                MqttClientHandle::V4(c) => c
                    .publish(target_topic, to_v4_qos(qos_u8), retain, payload)
                    .await
                    .map_err(|e| BridgeError::Connection(format!("MQTT publish failed: {}", e)))?,
                MqttClientHandle::V5(c) => c
                    .publish(target_topic, to_v5_qos(qos_u8), retain, payload)
                    .await
                    .map_err(|e| BridgeError::Connection(format!("MQTT publish failed: {}", e)))?,
            }

            if let Some(seq) = target_ack {
                acks.wait_for(seq, timeout).await?;
            }
        }
        Ok(())
    }
}

#[cfg(feature = "mq")]
#[async_trait]
impl Source for MqttBridge {
    async fn start_ingress(
        &self,
        cb: IngressCallback,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), BridgeError> {
        self.set_ingress_callback(cb);
        self.connect().await?;
        let _ = shutdown.changed().await;
        self.disconnect().await
    }
}
