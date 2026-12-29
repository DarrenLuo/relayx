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
    decode_command, encode_err, encode_hmsg, encode_info, encode_msg, is_concrete_nats_subject,
    is_valid_client_name, is_valid_queue_group, mqtt_topic_to_nats_subject,
    nats_subject_to_mqtt_topic, parse_headers, NatsCommand, NatsDecodeStatus,
};

use crate::bridge::{
    now_epoch_ms, try_acquire_conn_permit, BridgeHandle, GatewayBridge, GatewayClientInfo,
    GatewayError, GatewayMessage,
};
use crate::manager::GatewayStats;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use futures_util::stream::{self, BoxStream, SelectAll, StreamExt};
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
    queue_group: Option<String>,
    match_filter: String,
    broker_filter: String,
    delivered: u64,
    max_msgs: Option<u64>,
}

// A broker can deliver both a plain and a shared copy to the same connection.
// Keep their sources distinct so only the intended SIDs receive each copy.
type Downlink = BoxStream<'static, (Option<Arc<str>>, GatewayMessage)>;

struct NatsConnState {
    stream: TcpStream,
    peer: SocketAddr,
    config: NatsGatewayConfig,
    br: Arc<dyn GatewayBridge>,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    downlinks: SelectAll<Downlink>,
    queue_cursors: HashMap<String, usize>,
    headers_enabled: bool,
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
        downlinks: SelectAll::new(),
        queue_cursors: HashMap::new(),
        headers_enabled: false,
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
            Some((group, msg)) = state.downlinks.next() => {
                if !state.deliver_mqtt_message(group.as_deref(), &msg).await {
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
                subject,
                reply_to,
                payload,
            } => {
                self.handle_publish(&subject, reply_to.as_deref(), None, payload)
                    .await
            }
            NatsCommand::HPub {
                subject,
                reply_to,
                headers,
                payload,
            } => {
                self.handle_publish(&subject, reply_to.as_deref(), Some(&headers), payload)
                    .await
            }
            NatsCommand::Sub {
                subject,
                sid,
                queue_group,
            } => self.handle_subscribe(&subject, sid, queue_group).await,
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

        self.headers_enabled = parsed.get("headers").and_then(Value::as_bool) == Some(true);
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

    async fn handle_publish(
        &mut self,
        subject: &str,
        reply_to: Option<&str>,
        headers: Option<&[u8]>,
        payload: Bytes,
    ) -> bool {
        if !self.ensure_implicit_registration().await {
            return false;
        }
        if !is_concrete_nats_subject(subject) {
            self.send_err("Invalid Publish Subject").await;
            return true;
        }
        if reply_to.is_some_and(|reply| !is_concrete_nats_subject(reply)) {
            self.send_err("Invalid Reply Subject").await;
            return true;
        }
        let topic = subject.replace('.', "/");
        let response_topic = reply_to.map(|reply| reply.replace('.', "/"));
        let Ok(properties) = headers.map(parse_headers).transpose() else {
            self.send_err("Invalid Headers").await;
            return true;
        };
        if self
            .br
            .publish_with_props(
                &topic,
                payload,
                QoS::AtMostOnce,
                false,
                &self.client_id,
                response_topic,
                properties.unwrap_or_default(),
            )
            .is_err()
        {
            self.send_err("Publish Failed").await;
            return true;
        }
        self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
        self.maybe_send_ok().await
    }

    async fn handle_subscribe(
        &mut self,
        subject: &str,
        sid: String,
        queue_group: Option<String>,
    ) -> bool {
        if !self.ensure_implicit_registration().await {
            return false;
        }
        let sub_limit = self.config.max_subscriptions_per_conn;
        if sub_limit > 0 && !self.subs.contains_key(&sid) && self.subs.len() >= sub_limit {
            self.send_err("Maximum Subscriptions Exceeded").await;
            return true;
        }
        let Ok(match_filter) = nats_subject_to_mqtt_topic(subject) else {
            self.send_err("Invalid Subject").await;
            return true;
        };
        let broker_filter = match &queue_group {
            Some(group) if is_valid_queue_group(group) => format!("$share/{group}/{match_filter}"),
            Some(_) => {
                self.send_err("Invalid Queue Group").await;
                return true;
            }
            None => match_filter.clone(),
        };
        if !self.subs.values().any(|s| s.broker_filter == broker_filter) {
            let (tx, rx) = mpsc::channel(self.config.channel_capacity);
            if self
                .br
                .subscribe(&broker_filter, QoS::AtMostOnce, &self.client_id, tx)
                .is_err()
            {
                self.send_err("Subscribe Failed").await;
                return true;
            }
            let group = queue_group.as_deref().map(Arc::from);
            self.downlinks.push(
                stream::unfold(rx, move |mut rx| {
                    let group = group.clone();
                    async move { rx.recv().await.map(|msg| ((group, msg), rx)) }
                })
                .boxed(),
            );
        }
        let prev = self.subs.insert(
            sid,
            NatsSubEntry {
                queue_group,
                match_filter,
                broker_filter,
                delivered: 0,
                max_msgs: None,
            },
        );
        if let Some(old) = prev {
            self.unsubscribe_filter_if_unused(old);
        }
        self.maybe_send_ok().await
    }

    async fn handle_unsubscribe(&mut self, sid: &str, max_msgs: Option<u64>) -> bool {
        if let Some(entry) = self.subs.get_mut(sid) {
            if max_msgs.is_some_and(|max| max > entry.delivered) {
                entry.max_msgs = max_msgs;
            } else {
                let old = self.subs.remove(sid).unwrap();
                self.unsubscribe_filter_if_unused(old);
            }
        }
        self.maybe_send_ok().await
    }

    async fn deliver_mqtt_message(&mut self, group: Option<&str>, msg: &GatewayMessage) -> bool {
        let subject = mqtt_topic_to_nats_subject(&msg.topic);
        let reply = msg
            .response_topic
            .as_deref()
            .map(mqtt_topic_to_nats_subject)
            .filter(|r| is_concrete_nats_subject(r));
        let mut matching_sids: Vec<String> = self
            .subs
            .iter()
            .filter(|(_, entry)| {
                entry.queue_group.as_deref() == group
                    && topic_matches(&msg.topic, &entry.match_filter)
            })
            .map(|(sid, _)| sid.clone())
            .collect();
        if let Some(group) = group.filter(|_| matching_sids.len() > 1) {
            let cursor = self.queue_cursors.entry(group.to_owned()).or_default();
            let index = *cursor % matching_sids.len();
            *cursor = index + 1;
            matching_sids.swap(0, index);
            matching_sids.truncate(1);
        }

        for sid in matching_sids {
            let wire = if self.headers_enabled && !msg.user_properties.is_empty() {
                encode_hmsg(
                    &subject,
                    &sid,
                    reply.as_deref(),
                    &msg.user_properties,
                    &msg.payload,
                )
            } else {
                encode_msg(&subject, &sid, reply.as_deref(), &msg.payload)
            };
            if self.write_raw(&wire).await.is_err() {
                return false;
            }
            self.stats.messages_out.fetch_add(1, Ordering::Relaxed);
            let entry = self.subs.get_mut(&sid).unwrap();
            entry.delivered += 1;
            if entry.max_msgs.is_some_and(|max| entry.delivered >= max) {
                let old = self.subs.remove(&sid).unwrap();
                self.unsubscribe_filter_if_unused(old);
            }
        }
        true
    }

    fn unsubscribe_filter_if_unused(&mut self, old: NatsSubEntry) {
        if !self
            .subs
            .values()
            .any(|s| s.broker_filter == old.broker_filter)
        {
            let _ = self.br.unsubscribe(&old.broker_filter, &self.client_id);
        }
        if let Some(group) = old.queue_group {
            if !self
                .subs
                .values()
                .any(|s| s.queue_group.as_ref() == Some(&group))
            {
                self.queue_cursors.remove(&group);
            }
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
        let filters: Vec<String> = self
            .subs
            .values()
            .map(|s| s.broker_filter.clone())
            .collect();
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
