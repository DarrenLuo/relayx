//! STOMP 1.2 TCP Gateway (mirrors EMQX `emqx_gateway_stomp`).
//!
//! Default TCP port: `0.0.0.0:61613`.
//! Supports:
//! - Full STOMP 1.2 wire framing (`\n`/`\r\n`, binary-safe `content-length`, header escaping,
//!   heartbeat `\n` frames, max frame size guard).
//! - Commands: `CONNECT`/`STOMP` -> `CONNECTED`, `SEND`, `SUBSCRIBE`, `UNSUBSCRIBE`,
//!   `MESSAGE`, `ACK`/`NACK`, `BEGIN`/`COMMIT`/`ABORT`, `DISCONNECT`, `RECEIPT`, `ERROR`.

pub mod codec;
#[cfg(test)]
pub(crate) mod tests;

pub use codec::{decode_frame, encode_frame, StompDecoder, StompFrame, DEFAULT_MAX_FRAME_SIZE};

use crate::bridge::{
    now_epoch_ms, try_acquire_conn_permit, BridgeHandle, GatewayClientInfo, GatewayError,
    GatewayMessage,
};
use crate::manager::GatewayStats;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use relayx_proto::{is_valid_topic_name, topic_matches, QoS};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{timeout, timeout_at, Instant};

const MAX_UNACKED_DELIVERIES: usize = 4096;
const MAX_PENDING_TX_BYTES: usize = 16 * 1024 * 1024;
const MAX_SUBSCRIPTIONS: usize = 1_024;
const MAX_ACTIVE_TRANSACTIONS: usize = 16;
const MAX_TX_BUFFERED_MESSAGES: usize = 1024;

static STOMP_CLIENT_SEQ: AtomicU64 = AtomicU64::new(1);
static STOMP_MSG_SEQ: AtomicU64 = AtomicU64::new(1);

/// STOMP 1.2 gateway configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StompConfig {
    /// TCP bind address (default `0.0.0.0:61613`).
    pub listen_addr: String,
    /// Maximum concurrent TCP connections, including handshakes (0 = unlimited).
    pub max_connections: usize,
    /// Uplink idle timeout after CONNECT, in seconds (0 = disabled).
    pub idle_timeout_secs: u64,
    /// Maximum allowed STOMP frame size in bytes (default `1 MiB`).
    pub max_frame_size: usize,
    /// Per-client downlink MQTT delivery channel capacity.
    pub channel_capacity: usize,
    /// Advertised STOMP `heart-beat` interval in milliseconds (`0` = disabled).
    pub default_heartbeat_ms: u64,
}

impl Default for StompConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:61613".to_string(),
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_connections: 10_000,
            idle_timeout_secs: 300,
            channel_capacity: 256,
            default_heartbeat_ms: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AckMode {
    Auto,
    Client,
    Individual,
}

struct PendingSend {
    destination: String,
    payload: Bytes,
    qos: QoS,
    retain: bool,
}

impl PendingSend {
    fn buffered_bytes(&self) -> usize {
        self.destination.len() + self.payload.len()
    }
}

/// Start the STOMP 1.2 TCP gateway listener.
pub async fn start_stomp_gateway(
    config: StompConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    let listener = TcpListener::bind(&config.listen_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!("STOMP 1.2 TCP gateway listening on {}", local_addr);

    let handle = tokio::spawn(async move {
        let active_conns = Arc::default();
        loop {
            tokio::select! {
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            let Some(permit) = try_acquire_conn_permit(
                                &active_conns, config.max_connections,
                            ) else {
                                stats.errors.fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let cfg_c = config.clone();
                            let br_c = bridge.clone();
                            let stats_c = Arc::clone(&stats);
                            let reg_c = Arc::clone(&clients_registry);
                            let shut_c = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_stomp_connection(stream, peer, cfg_c, br_c, stats_c, reg_c, shut_c).await;
                            });
                        }
                        Err(e) => {
                            stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("STOMP accept error: {}", e);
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
        tracing::info!("STOMP gateway stopped ({})", local_addr);
    });

    Ok((local_addr, handle))
}

async fn read_connect_frame(
    stream: &mut TcpStream,
    read_buf: &mut BytesMut,
    max_frame_size: usize,
    deadline: Instant,
    stats: &GatewayStats,
) -> Option<StompFrame> {
    let mut decoder = StompDecoder::new(max_frame_size);
    while Instant::now() < deadline {
        match decoder.decode(read_buf) {
            Ok(Some(frame)) => return Some(frame),
            Ok(None) => match timeout_at(deadline, stream.read_buf(read_buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
                Ok(Ok(n)) => {
                    stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                }
            },
            Err(e) => {
                let err_f = StompFrame::new("ERROR").with_header("message", e.to_string());
                let _ = write_frame(stream, &err_f, stats).await;
                return None;
            }
        }
    }
    None
}

async fn perform_stomp_handshake(
    stream: &mut TcpStream,
    read_buf: &mut BytesMut,
    peer: SocketAddr,
    config: &StompConfig,
    br: &Arc<dyn crate::bridge::GatewayBridge>,
    stats: &GatewayStats,
    clients_registry: &DashMap<String, GatewayClientInfo>,
) -> Option<String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let connect_frame =
        read_connect_frame(stream, read_buf, config.max_frame_size, deadline, stats).await?;
    if connect_frame.command != "CONNECT" && connect_frame.command != "STOMP" {
        let _ = send_error(stream, "expected CONNECT or STOMP frame", stats).await;
        return None;
    }

    let client_id = connect_frame
        .header("client-id")
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("stomp_{}", STOMP_CLIENT_SEQ.fetch_add(1, Ordering::Relaxed)));
    let username = connect_frame.header("login").map(str::to_string);
    let passcode = connect_frame
        .header("passcode")
        .map(|s| s.as_bytes().to_vec());

    if !br.authenticate(&client_id, username.as_deref(), passcode.as_deref(), peer) {
        let _ = send_error(stream, "authentication failed", stats).await;
        return None;
    }

    let info = GatewayClientInfo {
        client_id: client_id.clone(),
        protocol: "stomp".to_string(),
        peer_addr: peer,
        username,
        keepalive: (config.default_heartbeat_ms / 1000) as u16,
        connected_at_ms: now_epoch_ms(),
    };
    {
        // Serialize bridge registration with cleanup for this client ID.
        let entry = clients_registry.entry(client_id.clone());
        br.register_client(info.clone()).ok()?;
        entry.insert(info);
    }
    stats.on_connect();

    let hb_header = format!(
        "{},{}",
        config.default_heartbeat_ms, config.default_heartbeat_ms
    );
    let connected = StompFrame::new("CONNECTED")
        .with_header("version", "1.2")
        .with_header("session", &client_id)
        .with_header("server", "relayx/0.2")
        .with_header("heart-beat", hb_header);
    if write_frame(stream, &connected, stats).await.is_err() {
        cleanup_stomp(&client_id, peer, clients_registry, br, stats);
        return None;
    }
    Some(client_id)
}

async fn handle_stomp_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    config: StompConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(br) = bridge.upgrade() else {
        return;
    };
    let mut read_buf = BytesMut::with_capacity(4096);
    let Some(client_id) = perform_stomp_handshake(
        &mut stream,
        &mut read_buf,
        peer,
        &config,
        &br,
        &stats,
        &clients_registry,
    )
    .await
    else {
        return;
    };

    let (tx, mut rx) = mpsc::channel::<GatewayMessage>(config.channel_capacity);
    let mut ctx = StompConnCtx {
        client_id: &client_id,
        br: &br,
        stream: &mut stream,
        subs: HashMap::new(),
        unacked: VecDeque::new(),
        negatively_acked: 0,
        txs: HashMap::new(),
        pending_tx_bytes: 0,
        tx: &tx,
        stats: &stats,
    };

    let idle = Duration::from_secs(config.idle_timeout_secs);
    let read_deadline = tokio::time::sleep(idle);
    tokio::pin!(read_deadline);
    let mut decoder = StompDecoder::new(config.max_frame_size);
    'conn: loop {
        loop {
            match decoder.decode(&mut read_buf) {
                Ok(Some(frame)) => {
                    if !ctx.process_frame(frame).await {
                        break 'conn;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                    let _ = send_error(ctx.stream, &e.to_string(), ctx.stats).await;
                    break 'conn;
                }
            }
        }

        tokio::select! {
            _ = &mut read_deadline, if !idle.is_zero() => break 'conn,
            res = ctx.stream.read_buf(&mut read_buf) => {
                match res {
                    Ok(0) | Err(_) => break 'conn,
                    Ok(n) => {
                        read_deadline.set(tokio::time::sleep(idle));
                        ctx.stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }
            Some(msg) = rx.recv() => {
                if !ctx.deliver_message(msg).await {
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

    cleanup_stomp(&client_id, peer, &clients_registry, &br, &stats);
}

struct StompConnCtx<'a> {
    client_id: &'a str,
    br: &'a Arc<dyn crate::bridge::GatewayBridge>,
    stream: &'a mut TcpStream,
    subs: HashMap<Arc<str>, (String, AckMode)>,
    unacked: VecDeque<(String, Arc<str>)>,
    negatively_acked: u64,
    txs: HashMap<String, Vec<PendingSend>>,
    pending_tx_bytes: usize,
    tx: &'a mpsc::Sender<GatewayMessage>,
    stats: &'a Arc<GatewayStats>,
}

impl StompConnCtx<'_> {
    async fn deliver_message(&mut self, msg: GatewayMessage) -> bool {
        for (sub_id, (dest, mode)) in &self.subs {
            if !topic_matches(&msg.topic, dest) {
                continue;
            }
            let msg_id = format!("msg-{}", STOMP_MSG_SEQ.fetch_add(1, Ordering::Relaxed));
            let mut frame = StompFrame::new("MESSAGE")
                .with_header("subscription", sub_id.as_ref())
                .with_header("message-id", &msg_id)
                .with_header("destination", &msg.topic)
                .with_body(msg.payload.clone());
            if *mode != AckMode::Auto {
                if self.unacked.len() >= MAX_UNACKED_DELIVERIES {
                    // Keep processing ACKs and auto-ack subscriptions while saturated.
                    self.stats.errors.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                frame = frame.with_header("ack", &msg_id);
                self.unacked.push_back((msg_id, sub_id.clone()));
            }
            if msg.retain {
                frame = frame.with_header("retain", "true");
            }
            if write_frame(self.stream, &frame, self.stats).await.is_err() {
                return false;
            }
            self.stats.messages_out.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    async fn process_frame(&mut self, frame: StompFrame) -> bool {
        let receipt = frame.header("receipt").map(str::to_string);
        let ok = match frame.command.as_str() {
            "SEND" => self.handle_send(frame).await,
            "SUBSCRIBE" => self.handle_subscribe(&frame).await,
            "UNSUBSCRIBE" => self.handle_unsubscribe(&frame).await,
            "ACK" | "NACK" => self.handle_ack(&frame).await,
            "BEGIN" => self.handle_begin(&frame).await,
            "COMMIT" => self.handle_commit(&frame).await,
            "ABORT" => {
                if let Some(tx_id) = frame.header("transaction") {
                    self.take_transaction(tx_id);
                }
                true
            }
            "DISCONNECT" => {
                if let Some(rid) = receipt {
                    let rec = StompFrame::new("RECEIPT").with_header("receipt-id", rid);
                    let _ = write_frame(self.stream, &rec, self.stats).await;
                }
                return false;
            }
            other => {
                let _ = send_error(
                    self.stream,
                    &format!("unsupported STOMP command {}", other),
                    self.stats,
                )
                .await;
                return false;
            }
        };

        if !ok {
            return false;
        }
        if let Some(rid) = receipt {
            let rec = StompFrame::new("RECEIPT").with_header("receipt-id", rid);
            if write_frame(self.stream, &rec, self.stats).await.is_err() {
                return false;
            }
        }
        true
    }

    async fn handle_send(&mut self, frame: StompFrame) -> bool {
        let Some(destination) = frame
            .header("destination")
            .filter(|d| !d.is_empty())
            .map(str::to_string)
        else {
            let _ = send_error(self.stream, "SEND missing destination header", self.stats).await;
            return false;
        };
        let qos = parse_stomp_qos(frame.header("qos"));
        let retain = matches!(frame.header("retain"), Some("true" | "1"));

        if let Some(tx_id) = frame.header("transaction") {
            let Some(buf) = self.txs.get_mut(tx_id) else {
                let _ = send_error(self.stream, "unknown STOMP transaction", self.stats).await;
                return false;
            };
            if buf.len() >= MAX_TX_BUFFERED_MESSAGES {
                let _ = send_error(
                    self.stream,
                    "STOMP transaction buffer limit exceeded",
                    self.stats,
                )
                .await;
                return false;
            }
            let item = PendingSend {
                destination,
                payload: frame.body,
                qos,
                retain,
            };
            let bytes = item.buffered_bytes();
            if bytes > MAX_PENDING_TX_BYTES - self.pending_tx_bytes {
                return self.fail("STOMP transaction byte limit exceeded").await;
            }
            self.pending_tx_bytes += bytes;
            buf.push(item);
            return true;
        }

        match self
            .br
            .publish(&destination, frame.body, qos, retain, self.client_id)
        {
            Ok(()) => {
                self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(e) => {
                let _ = send_error(self.stream, &e.to_string(), self.stats).await;
                false
            }
        }
    }

    async fn handle_subscribe(&mut self, frame: &StompFrame) -> bool {
        let Some(id) = frame
            .header("id")
            .filter(|v| !v.is_empty())
            .map(str::to_string)
        else {
            let _ = send_error(self.stream, "SUBSCRIBE missing id header", self.stats).await;
            return false;
        };
        let Some(destination) = frame
            .header("destination")
            .filter(|v| !v.is_empty())
            .map(str::to_string)
        else {
            let _ = send_error(
                self.stream,
                "SUBSCRIBE missing destination header",
                self.stats,
            )
            .await;
            return false;
        };
        if self.subs.contains_key(id.as_str()) {
            return self.fail("duplicate subscription id").await;
        }
        if self.subs.len() >= MAX_SUBSCRIPTIONS {
            return self.fail("STOMP subscription limit exceeded").await;
        }
        let ack = match frame.header("ack").unwrap_or("auto") {
            "auto" => AckMode::Auto,
            "client" => AckMode::Client,
            "client-individual" => AckMode::Individual,
            _ => return self.fail("unknown subscription ack mode").await,
        };
        let qos = parse_stomp_qos(frame.header("qos"));
        if let Err(e) = self
            .br
            .subscribe(&destination, qos, self.client_id, self.tx.clone())
        {
            let _ = send_error(self.stream, &e.to_string(), self.stats).await;
            return false;
        }
        self.subs.insert(id.into(), (destination.clone(), ack));
        for ret in self.br.match_retained(&destination) {
            let _ = self.tx.try_send(ret);
        }
        true
    }

    async fn handle_unsubscribe(&mut self, frame: &StompFrame) -> bool {
        let Some(id) = frame
            .header("id")
            .filter(|v| !v.is_empty())
            .map(str::to_string)
        else {
            let _ = send_error(self.stream, "UNSUBSCRIBE missing id header", self.stats).await;
            return false;
        };
        if let Some((dest, _)) = self.subs.remove(id.as_str()) {
            self.unacked.retain(|(_, sub)| sub.as_ref() != id);
            if !self.subs.values().any(|(d, _)| d == &dest) {
                let _ = self.br.unsubscribe(&dest, self.client_id);
            }
        }
        true
    }

    async fn fail(&mut self, message: &str) -> bool {
        self.stats.errors.fetch_add(1, Ordering::Relaxed);
        let _ = send_error(self.stream, message, self.stats).await;
        false
    }

    async fn handle_ack(&mut self, frame: &StompFrame) -> bool {
        let Some(id) = frame.header("id").filter(|v| !v.is_empty()) else {
            return self.fail("ACK/NACK missing id").await;
        };
        let Some(pos) = self.unacked.iter().position(|(ack, _)| ack == id) else {
            // An unsubscribe or cumulative ACK may already have settled this ID.
            if frame.command == "ACK" {
                return true;
            }
            return self.fail("unknown acknowledgement id").await;
        };
        let (_, sub) = self.unacked.remove(pos).unwrap();
        let mut count = 1;
        if self.subs[&sub].1 == AckMode::Client {
            let before = self.unacked.len();
            let mut prior = pos;
            self.unacked.retain(|(_, other)| {
                let keep = prior == 0 || other != &sub;
                prior = prior.saturating_sub(1);
                keep
            });
            count += before - self.unacked.len();
        }
        if frame.command == "NACK" {
            self.negatively_acked += count as u64;
            tracing::warn!(client_id = self.client_id, subscription = %sub, id, count, total = self.negatively_acked,
                "STOMP deliveries negatively acknowledged");
        }
        true
    }

    async fn handle_begin(&mut self, frame: &StompFrame) -> bool {
        let Some(tx_id) = frame.header("transaction").filter(|id| !id.is_empty()) else {
            let _ = send_error(self.stream, "BEGIN missing transaction header", self.stats).await;
            return false;
        };
        if self.txs.contains_key(tx_id) {
            return self.fail("duplicate transaction id").await;
        }
        if self.txs.len() >= MAX_ACTIVE_TRANSACTIONS {
            let _ = send_error(
                self.stream,
                "too many active STOMP transactions",
                self.stats,
            )
            .await;
            return false;
        }
        self.txs.insert(tx_id.to_string(), Vec::new());
        true
    }

    fn take_transaction(&mut self, id: &str) -> Option<Vec<PendingSend>> {
        let items = self.txs.remove(id)?;
        self.pending_tx_bytes -= items.iter().map(PendingSend::buffered_bytes).sum::<usize>();
        Some(items)
    }

    async fn handle_commit(&mut self, frame: &StompFrame) -> bool {
        let Some(tx_id) = frame.header("transaction").filter(|id| !id.is_empty()) else {
            return self.fail("COMMIT missing transaction header").await;
        };
        let Some(items) = self.take_transaction(tx_id) else {
            return self.fail("COMMIT unknown transaction").await;
        };
        if items
            .iter()
            .any(|item| !is_valid_topic_name(&item.destination))
        {
            return self.fail("COMMIT invalid destination").await;
        }
        for item in items {
            if let Err(err) = self.br.publish(
                &item.destination,
                item.payload,
                item.qos,
                item.retain,
                self.client_id,
            ) {
                return self.fail(&format!("COMMIT publish failed: {err}")).await;
            }
            self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
        }
        true
    }
}

fn parse_stomp_qos(raw: Option<&str>) -> QoS {
    match raw {
        Some("1") => QoS::AtLeastOnce,
        Some("2") => QoS::ExactlyOnce,
        _ => QoS::AtMostOnce,
    }
}

fn cleanup_stomp(
    client_id: &str,
    peer: SocketAddr,
    clients_registry: &DashMap<String, GatewayClientInfo>,
    br: &Arc<dyn crate::bridge::GatewayBridge>,
    stats: &GatewayStats,
) {
    clients_registry.remove_if(client_id, |_, current| {
        if current.peer_addr != peer {
            return false;
        }
        br.unregister_client(client_id);
        true
    });
    stats.on_disconnect();
}

async fn send_error(
    stream: &mut TcpStream,
    msg: &str,
    stats: &GatewayStats,
) -> Result<(), GatewayError> {
    let f = StompFrame::new("ERROR").with_header("message", msg);
    write_frame(stream, &f, stats).await
}

async fn write_frame(
    stream: &mut TcpStream,
    frame: &StompFrame,
    stats: &GatewayStats,
) -> Result<(), GatewayError> {
    let raw = encode_frame(frame);
    timeout(Duration::from_secs(15), stream.write_all(&raw))
        .await
        .map_err(std::io::Error::from)??;
    stats
        .bytes_out
        .fetch_add(raw.len() as u64, Ordering::Relaxed);
    Ok(())
}
