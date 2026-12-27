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
mod tests;

pub use codec::{decode_frame, encode_frame, StompFrame, DEFAULT_MAX_FRAME_SIZE};

use crate::bridge::{now_epoch_ms, BridgeHandle, GatewayClientInfo, GatewayError, GatewayMessage};
use crate::manager::GatewayStats;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use relayx_proto::{topic_matches, QoS};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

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
            channel_capacity: 256,
            default_heartbeat_ms: 0,
        }
    }
}

struct PendingSend {
    destination: String,
    payload: Bytes,
    qos: QoS,
    retain: bool,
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
        loop {
            tokio::select! {
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            let _ = stream.set_nodelay(true);
                            let cfg_c = config.clone();
                            let br_c = bridge.clone();
                            let stats_c = Arc::clone(&stats);
                            let reg_c = Arc::clone(&clients_registry);
                            let shut_c = shutdown_rx.clone();
                            tokio::spawn(async move {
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
    stats: &GatewayStats,
) -> Option<StompFrame> {
    loop {
        match decode_frame(read_buf, max_frame_size) {
            Ok(Some(frame)) => return Some(frame),
            Ok(None) => {
                match tokio::time::timeout(Duration::from_secs(15), stream.read_buf(read_buf)).await
                {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
                    Ok(Ok(n)) => {
                        stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }
            Err(e) => {
                let err_f = StompFrame::new("ERROR").with_header("message", e.to_string());
                let _ = write_frame(stream, &err_f, stats).await;
                return None;
            }
        }
    }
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
    let connect_frame = read_connect_frame(stream, read_buf, config.max_frame_size, stats).await?;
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
    if br.register_client(info.clone()).is_err() {
        return None;
    }
    clients_registry.insert(client_id.clone(), info);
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
        clients_registry.remove(&client_id);
        br.unregister_client(&client_id);
        stats.on_disconnect();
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
        txs: HashMap::new(),
        tx: &tx,
        stats: &stats,
    };

    'conn: loop {
        loop {
            match decode_frame(&mut read_buf, config.max_frame_size) {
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
            res = ctx.stream.read_buf(&mut read_buf) => {
                match res {
                    Ok(0) | Err(_) => break 'conn,
                    Ok(n) => {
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

    cleanup_stomp(&client_id, &clients_registry, &bridge, &stats);
}

struct StompConnCtx<'a> {
    client_id: &'a str,
    br: &'a Arc<dyn crate::bridge::GatewayBridge>,
    stream: &'a mut TcpStream,
    subs: HashMap<String, (String, String)>,
    txs: HashMap<String, Vec<PendingSend>>,
    tx: &'a mpsc::Sender<GatewayMessage>,
    stats: &'a Arc<GatewayStats>,
}

impl StompConnCtx<'_> {
    async fn deliver_message(&mut self, msg: GatewayMessage) -> bool {
        let matching_ids: Vec<String> = self
            .subs
            .iter()
            .filter(|(_, (dest, _))| topic_matches(&msg.topic, dest))
            .map(|(id, _)| id.clone())
            .collect();

        for sub_id in matching_ids {
            let msg_id = format!("msg-{}", STOMP_MSG_SEQ.fetch_add(1, Ordering::Relaxed));
            let mut frame = StompFrame::new("MESSAGE")
                .with_header("subscription", sub_id)
                .with_header("message-id", msg_id)
                .with_header("destination", &msg.topic)
                .with_body(msg.payload.clone());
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
            "ACK" | "NACK" => true,
            "BEGIN" => self.handle_begin(&frame).await,
            "COMMIT" => self.handle_commit(&frame).await,
            "ABORT" => {
                if let Some(tx_id) = frame.header("transaction") {
                    self.txs.remove(tx_id);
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
            buf.push(PendingSend {
                destination,
                payload: frame.body,
                qos,
                retain,
            });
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
        let ack = frame.header("ack").unwrap_or("auto").to_string();
        let qos = parse_stomp_qos(frame.header("qos"));
        if let Err(e) = self
            .br
            .subscribe(&destination, qos, self.client_id, self.tx.clone())
        {
            let _ = send_error(self.stream, &e.to_string(), self.stats).await;
            return false;
        }
        self.subs.insert(id, (destination.clone(), ack));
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
        if let Some((dest, _)) = self.subs.remove(&id) {
            if !self.subs.values().any(|(d, _)| d == &dest) {
                let _ = self.br.unsubscribe(&dest, self.client_id);
            }
        }
        true
    }

    async fn handle_begin(&mut self, frame: &StompFrame) -> bool {
        let Some(tx_id) = frame.header("transaction") else {
            let _ = send_error(self.stream, "BEGIN missing transaction header", self.stats).await;
            return false;
        };
        if !self.txs.contains_key(tx_id) && self.txs.len() >= MAX_ACTIVE_TRANSACTIONS {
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

    async fn handle_commit(&mut self, frame: &StompFrame) -> bool {
        let Some(tx_id) = frame.header("transaction") else {
            return true;
        };
        let Some(items) = self.txs.remove(tx_id) else {
            let _ = send_error(self.stream, "COMMIT unknown transaction", self.stats).await;
            return false;
        };
        for item in items {
            if self
                .br
                .publish(
                    &item.destination,
                    item.payload,
                    item.qos,
                    item.retain,
                    self.client_id,
                )
                .is_ok()
            {
                self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
            }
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
    clients_registry: &DashMap<String, GatewayClientInfo>,
    bridge: &BridgeHandle,
    stats: &GatewayStats,
) {
    clients_registry.remove(client_id);
    if let Ok(br) = bridge.upgrade() {
        br.unregister_client(client_id);
    }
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
    stream.write_all(&raw).await?;
    stats
        .bytes_out
        .fetch_add(raw.len() as u64, Ordering::Relaxed);
    Ok(())
}
