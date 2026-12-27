//! NATS Server Protocol TCP Gateway.
//!
//! Default TCP port: `0.0.0.0:4222`.
//! Implements pure-Rust NATS client-server framing (`INFO`, `CONNECT`, `PUB`, `HPUB`, `SUB`,
//! `UNSUB`, `PING`/`PONG`, `MSG`) with bidirectional NATS subject (`.`/`*`/`>`) <-> MQTT topic
//! (`/`/`+`/`#`) translation over [`GatewayBridge`], strict line/payload bounds, and connection caps.

pub mod codec;
#[cfg(test)]
mod tests;

pub use codec::{
    decode_command, encode_err, encode_info, encode_msg, is_concrete_nats_subject,
    is_valid_client_name, mqtt_topic_to_nats_subject, nats_subject_to_mqtt_topic, NatsCommand,
    NatsDecodeStatus,
};

use crate::bridge::{
    now_epoch_ms, try_acquire_conn_permit, BridgeHandle, GatewayBridge, GatewayClientInfo,
    GatewayError, GatewayMessage,
};
use crate::manager::GatewayStats;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use relayx_proto::{topic_matches, QoS};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

static NATS_CLIENT_SEQ: AtomicU64 = AtomicU64::new(1);

/// NATS server protocol gateway configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NatsGatewayConfig {
    /// TCP bind address (default `0.0.0.0:4222`).
    pub listen_addr: String,
    /// Server identifier advertised in the initial `INFO` banner.
    pub server_id: String,
    /// Maximum allowed payload size for `PUB`/`HPUB` messages in bytes.
    pub max_payload_bytes: usize,
    /// Maximum allowed control line length in bytes.
    pub max_line_bytes: usize,
    /// Maximum concurrent TCP client connections (`0` = unlimited).
    pub max_connections: usize,
    /// Maximum active `SUB` entries per connection (`0` = unlimited, default `1024`).
    pub max_subscriptions_per_conn: usize,
    /// Idle read/write timeout in seconds before closing inactive connections.
    pub idle_timeout_secs: u64,
    /// Per-connection MQTT downlink delivery channel capacity.
    pub channel_capacity: usize,
}

impl Default for NatsGatewayConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:4222".to_string(),
            server_id: "relayx-nats".to_string(),
            max_payload_bytes: 1_048_576,
            max_line_bytes: 8_192,
            max_connections: 10_000,
            max_subscriptions_per_conn: 1_024,
            idle_timeout_secs: 120,
            channel_capacity: 256,
        }
    }
}

#[derive(Clone)]
struct NatsShared {
    config: NatsGatewayConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
}

struct NatsSubEntry {
    mqtt_filter: String,
    remaining: Option<u64>,
}

struct NatsConnState {
    stream: TcpStream,
    peer: SocketAddr,
    config: NatsGatewayConfig,
    br: Arc<dyn GatewayBridge>,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    tx: mpsc::Sender<GatewayMessage>,
    client_id: String,
    registered: bool,
    verbose: bool,
    subs: HashMap<String, NatsSubEntry>,
}

/// Start the NATS server protocol TCP gateway.
pub async fn start_nats_gateway(
    config: NatsGatewayConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    let listener = TcpListener::bind(&config.listen_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!("NATS server protocol gateway listening on {}", local_addr);

    let shared = NatsShared {
        config,
        bridge,
        stats,
        clients_registry,
    };

    let handle = tokio::spawn(async move {
        let active_conns = Arc::new(AtomicUsize::new(0));
        loop {
            tokio::select! {
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            let Some(permit) = try_acquire_conn_permit(
                                &active_conns,
                                shared.config.max_connections,
                            ) else {
                                shared.stats.errors.fetch_add(1, Ordering::Relaxed);
                                drop(stream);
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let shared_c = shared.clone();
                            let shut_c = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_connection(stream, peer, shared_c, shut_c).await;
                            });
                        }
                        Err(e) => {
                            shared.stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("NATS accept error: {}", e);
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
        tracing::info!("NATS gateway stopped ({})", local_addr);
    });

    Ok((local_addr, handle))
}

async fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    shared: NatsShared,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(br) = shared.bridge.upgrade() else {
        return;
    };
    let (tx, mut rx) = mpsc::channel::<GatewayMessage>(shared.config.channel_capacity);
    let default_cid = format!("nats_{}", NATS_CLIENT_SEQ.fetch_add(1, Ordering::Relaxed));
    let idle_timeout = Duration::from_secs(shared.config.idle_timeout_secs.max(1));
    let max_line = shared.config.max_line_bytes.max(128);
    let max_payload = shared.config.max_payload_bytes.max(64);
    let max_buf = max_line.saturating_add(max_payload).saturating_mul(2);

    let mut state = NatsConnState {
        stream,
        peer,
        config: shared.config,
        br,
        stats: shared.stats,
        clients_registry: shared.clients_registry,
        tx,
        client_id: default_cid,
        registered: false,
        verbose: false,
        subs: HashMap::new(),
    };

    let info = encode_info(&state.config.server_id, max_payload, true);
    if state.write_raw(info.as_bytes()).await.is_err() {
        return;
    }

    let mut read_buf = BytesMut::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    'conn: loop {
        loop {
            match decode_command(&mut read_buf, max_line, max_payload) {
                Ok(NatsDecodeStatus::Complete(cmd)) => {
                    if !state.handle_command(cmd).await {
                        break 'conn;
                    }
                }
                Ok(NatsDecodeStatus::Incomplete) => break,
                Err(e) => {
                    state.stats.errors.fetch_add(1, Ordering::Relaxed);
                    let _ = state.write_raw(encode_err(&e.to_string()).as_bytes()).await;
                    break 'conn;
                }
            }
        }

        if read_buf.len() > max_buf {
            state.stats.errors.fetch_add(1, Ordering::Relaxed);
            break 'conn;
        }

        tokio::select! {
            res = tokio::time::timeout(idle_timeout, state.stream.read(&mut tmp)) => {
                match res {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break 'conn,
                    Ok(Ok(n)) => {
                        state.stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                        read_buf.extend_from_slice(&tmp[..n]);
                    }
                }
            }
            Some(msg) = rx.recv() => {
                if !state.deliver_mqtt_message(&msg).await {
                    break 'conn;
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break 'conn;
                }
            }
        }
    }

    state.cleanup();
}

impl NatsConnState {
    async fn handle_command(&mut self, cmd: NatsCommand) -> bool {
        match cmd {
            NatsCommand::Connect { options_json } => self.handle_connect(&options_json).await,
            NatsCommand::Pub {
                subject, payload, ..
            } => self.handle_publish(&subject, payload).await,
            NatsCommand::HPub {
                subject, payload, ..
            } => self.handle_publish(&subject, payload).await,
            NatsCommand::Sub { subject, sid, .. } => self.handle_subscribe(&subject, sid).await,
            NatsCommand::Unsub { sid, max_msgs } => self.handle_unsubscribe(&sid, max_msgs).await,
            NatsCommand::Ping => self.write_raw(b"PONG\r\n").await.is_ok(),
            NatsCommand::Pong => true,
        }
    }

    async fn send_err(&mut self, msg: &str) {
        let _ = self.write_raw(encode_err(msg).as_bytes()).await;
    }

    async fn handle_connect(&mut self, options_json: &str) -> bool {
        if self.registered {
            self.send_err("CONNECT already processed").await;
            return false;
        }
        let Ok(parsed) = serde_json::from_str::<Value>(options_json) else {
            self.send_err("invalid CONNECT JSON").await;
            return false;
        };

        self.verbose = parsed
            .get("verbose")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let cid = match parsed.get("name").and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() => {
                if !is_valid_client_name(s) {
                    self.send_err("Invalid Client Name").await;
                    return false;
                }
                s.to_string()
            }
            _ => self.client_id.clone(),
        };
        let user = parsed.get("user").and_then(|v| v.as_str());
        let pass = parsed
            .get("pass")
            .or_else(|| parsed.get("auth_token"))
            .and_then(|v| v.as_str())
            .map(str::as_bytes);

        if !self.br.authenticate(&cid, user, pass, self.peer) {
            self.send_err("Authorization Violation").await;
            return false;
        }
        if !self.register_client(cid, user.map(str::to_string)) {
            return false;
        }
        self.maybe_send_ok().await
    }

    fn register_client(&mut self, cid: String, username: Option<String>) -> bool {
        if self.registered {
            return true;
        }
        self.client_id = cid.clone();
        let info = GatewayClientInfo {
            client_id: cid.clone(),
            protocol: "nats".to_string(),
            peer_addr: self.peer,
            username,
            keepalive: self.config.idle_timeout_secs.min(u16::MAX as u64) as u16,
            connected_at_ms: now_epoch_ms(),
        };
        if self.br.register_client(info.clone()).is_err() {
            return false;
        }
        self.clients_registry.insert(cid, info);
        self.stats.on_connect();
        self.registered = true;
        true
    }

    async fn ensure_implicit_registration(&mut self) -> bool {
        if self.registered {
            return true;
        }
        if !self.br.authenticate(&self.client_id, None, None, self.peer) {
            self.send_err("Authorization Violation").await;
            return false;
        }
        let cid = self.client_id.clone();
        self.register_client(cid, None)
    }

    async fn handle_publish(&mut self, subject: &str, payload: Bytes) -> bool {
        if !self.ensure_implicit_registration().await {
            return false;
        }
        let Ok(topic) = nats_subject_to_mqtt_topic(subject) else {
            self.send_err("Invalid Publish Subject").await;
            return true;
        };
        if !is_concrete_nats_subject(subject) {
            self.send_err("Invalid Publish Subject").await;
            return true;
        }
        if self
            .br
            .publish(&topic, payload, QoS::AtMostOnce, false, &self.client_id)
            .is_ok()
        {
            self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
        }
        self.maybe_send_ok().await
    }

    async fn handle_subscribe(&mut self, subject: &str, sid: String) -> bool {
        if !self.ensure_implicit_registration().await {
            return false;
        }
        let sub_limit = self.config.max_subscriptions_per_conn;
        if sub_limit > 0 && !self.subs.contains_key(&sid) && self.subs.len() >= sub_limit {
            self.send_err("Maximum Subscriptions Exceeded").await;
            return true;
        }
        let Ok(mqtt_filter) = nats_subject_to_mqtt_topic(subject) else {
            self.send_err("Invalid Subject").await;
            return true;
        };
        if self
            .br
            .subscribe(
                &mqtt_filter,
                QoS::AtMostOnce,
                &self.client_id,
                self.tx.clone(),
            )
            .is_err()
        {
            self.send_err("Subscribe Failed").await;
            return true;
        }
        let prev = self.subs.insert(
            sid,
            NatsSubEntry {
                mqtt_filter: mqtt_filter.clone(),
                remaining: None,
            },
        );
        if let Some(old) = prev.filter(|p| p.mqtt_filter != mqtt_filter) {
            self.unsubscribe_filter_if_unused(&old.mqtt_filter);
        }
        self.maybe_send_ok().await
    }

    async fn handle_unsubscribe(&mut self, sid: &str, max_msgs: Option<u64>) -> bool {
        match max_msgs {
            Some(n) if n > 0 => {
                if let Some(sub) = self.subs.get_mut(sid) {
                    sub.remaining = Some(n);
                }
            }
            _ => {
                if let Some(removed) = self.subs.remove(sid) {
                    self.unsubscribe_filter_if_unused(&removed.mqtt_filter);
                }
            }
        }
        self.maybe_send_ok().await
    }

    async fn deliver_mqtt_message(&mut self, msg: &GatewayMessage) -> bool {
        let subject = mqtt_topic_to_nats_subject(&msg.topic);
        let matching_sids: Vec<String> = self
            .subs
            .iter()
            .filter(|(_, entry)| topic_matches(&msg.topic, &entry.mqtt_filter))
            .map(|(sid, _)| sid.clone())
            .collect();

        let mut auto_unsub = Vec::new();
        for sid in matching_sids {
            let wire = encode_msg(&subject, &sid, None, &msg.payload);
            if self.write_raw(&wire).await.is_err() {
                return false;
            }
            self.stats.messages_out.fetch_add(1, Ordering::Relaxed);
            if let Some(entry) = self.subs.get_mut(&sid) {
                if let Some(rem) = entry.remaining.as_mut() {
                    *rem = rem.saturating_sub(1);
                    if *rem == 0 {
                        auto_unsub.push(sid);
                    }
                }
            }
        }

        for sid in auto_unsub {
            if let Some(removed) = self.subs.remove(&sid) {
                self.unsubscribe_filter_if_unused(&removed.mqtt_filter);
            }
        }
        true
    }

    fn unsubscribe_filter_if_unused(&self, filter: &str) {
        let still_used = self.subs.values().any(|s| s.mqtt_filter == filter);
        if !still_used {
            let _ = self.br.unsubscribe(filter, &self.client_id);
        }
    }

    async fn maybe_send_ok(&mut self) -> bool {
        if self.verbose {
            self.write_raw(b"+OK\r\n").await.is_ok()
        } else {
            true
        }
    }

    async fn write_raw(&mut self, data: &[u8]) -> Result<(), GatewayError> {
        let timeout = Duration::from_secs(self.config.idle_timeout_secs.max(1));
        tokio::time::timeout(timeout, self.stream.write_all(data))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "NATS write timeout")
            })??;
        self.stats
            .bytes_out
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn cleanup(&mut self) {
        let filters: Vec<String> = self.subs.values().map(|s| s.mqtt_filter.clone()).collect();
        self.subs.clear();
        for filter in filters {
            let _ = self.br.unsubscribe(&filter, &self.client_id);
        }
        if self.registered {
            self.clients_registry.remove(&self.client_id);
            self.br.unregister_client(&self.client_id);
            self.stats.on_disconnect();
            self.registered = false;
        }
    }
}
