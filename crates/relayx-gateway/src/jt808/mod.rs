//! JT/T 808 Automotive Telematics TCP Gateway (mirrors EMQX `emqx_gateway_jt808`).
//!
//! Default TCP port: `0.0.0.0:6207`.
//! Supports:
//! - Full `0x7E` frame delimiter + `0x7D` escape/unescape (`0x7D 0x02` <-> `0x7E`, `0x7D 0x01` <-> `0x7D`).
//! - XOR BCC checksum computation and strict verification.
//! - JT/T 808-2013 (6-byte BCD phone) and JT/T 808-2019 (version + 10-byte BCD phone) headers.
//! - Terminal Registration (`0x0100` -> `0x8100`), Authentication (`0x0102` -> `0x8001`),
//!   Heartbeat (`0x0002` -> `0x8001`), Logout (`0x0003` -> `0x8001`), and Location Report
//!   (`0x0200` -> `0x8001`) mapped to MQTT topics `jt808/{phone}/up/{msg_id:04x}`.
//! - Automatic downlink subscription on `jt808/{phone}/dn/#` for platform-to-vehicle commands.

pub mod codec;
#[cfg(test)]
mod tests;

pub use codec::{
    build_general_response, build_registration_response, compute_bcc, decode_bcd, decode_frame,
    encode_bcd, encode_frame, escape_bytes, extract_frame, msg_id, parse_location_report,
    parse_registration, unescape_bytes, Jt808Frame, LocationReport, RegistrationInfo, ESCAPE_BYTE,
    FRAME_DELIMITER, MAX_FRAME_LEN,
};

use crate::bridge::{
    now_epoch_ms, try_acquire_conn_permit, BridgeHandle, GatewayClientInfo, GatewayError,
    GatewayMessage,
};
use crate::manager::GatewayStats;
use bytes::{Bytes, BytesMut};
use codec::to_hex;
use dashmap::DashMap;
use relayx_proto::QoS;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{timeout, timeout_at, Instant};

/// JT/T 808 gateway configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Jt808Config {
    /// TCP bind address (default `0.0.0.0:6207`).
    pub listen_addr: String,
    /// Maximum concurrent TCP connections, including handshakes (0 = unlimited).
    pub max_connections: usize,
    /// Per-vehicle downlink MQTT command channel capacity.
    pub channel_capacity: usize,
    /// Per-connection idle read timeout in seconds.
    pub idle_timeout_secs: u64,
    /// Prefix used to generate registration auth codes returned in `0x8100`.
    pub auth_code_prefix: String,
}

impl Default for Jt808Config {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:6207".to_string(),
            max_connections: 10_000,
            channel_capacity: 256,
            idle_timeout_secs: 300,
            auth_code_prefix: "AUTH_".to_string(),
        }
    }
}

/// Start the JT/T 808 Automotive TCP gateway.
pub async fn start_jt808_gateway(
    config: Jt808Config,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    let listener = TcpListener::bind(&config.listen_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!(
        "JT/T 808 Automotive TCP gateway listening on {}",
        local_addr
    );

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
                                handle_jt808_connection(stream, peer, cfg_c, br_c, stats_c, reg_c, shut_c).await;
                            });
                        }
                        Err(e) => {
                            stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("JT808 accept error: {}", e);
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
        tracing::info!("JT/T 808 gateway stopped ({})", local_addr);
    });

    Ok((local_addr, handle))
}

struct Jt808ConnState {
    peer: SocketAddr,
    config: Jt808Config,
    br: Arc<dyn crate::bridge::GatewayBridge>,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    tx: mpsc::Sender<GatewayMessage>,
    server_seq: u16,
    registered_phone: Option<String>,
    is_v2019: bool,
    proto_ver: u8,
}

impl Jt808ConnState {
    fn ensure_registered(&mut self, frame: &Jt808Frame) -> bool {
        if let Some(phone) = &self.registered_phone {
            return *phone == frame.phone;
        }
        let cid = format!("jt808_{}", frame.phone);
        if !self
            .br
            .authenticate(&cid, Some(&frame.phone), None, self.peer)
        {
            return false;
        }
        let info = GatewayClientInfo {
            client_id: cid.clone(),
            protocol: "jt808".to_string(),
            peer_addr: self.peer,
            username: Some(frame.phone.clone()),
            keepalive: self.config.idle_timeout_secs as u16,
            connected_at_ms: now_epoch_ms(),
        };
        // Serialize registration, subscription and disconnect cleanup per vehicle.
        let entry = self.clients_registry.entry(cid.clone());
        if self.br.register_client(info.clone()).is_err() {
            return false;
        }
        let dn_filter = format!("jt808/{}/dn/#", frame.phone);
        if self
            .br
            .subscribe(&dn_filter, QoS::AtMostOnce, &cid, self.tx.clone())
            .is_err()
        {
            self.br.unregister_client(&cid);
            return false;
        }
        entry.insert(info);
        self.stats.on_connect();
        self.registered_phone = Some(frame.phone.clone());
        true
    }

    async fn dispatch_frame(&mut self, stream: &mut TcpStream, frame: Jt808Frame) -> bool {
        self.is_v2019 = frame.is_v2019;
        self.proto_ver = frame.protocol_version;
        self.server_seq = self.server_seq.wrapping_add(1);
        if !self.ensure_registered(&frame) {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            let resp = build_general_response(
                &frame.phone,
                self.server_seq,
                frame.seq,
                frame.msg_id,
                1,
                self.is_v2019,
                self.proto_ver,
            );
            let _ = write_jt808(stream, &resp, &self.stats).await;
            return false;
        }

        let phone = self.registered_phone.as_deref().unwrap();
        let client_id = format!("jt808_{phone}");
        let topic = format!("jt808/{phone}/up/{:04x}", frame.msg_id);
        let payload = Bytes::from(Self::build_uplink(&frame).to_string());
        let published = self
            .br
            .publish(&topic, payload, QoS::AtMostOnce, false, &client_id);
        let result = match published {
            Ok(()) => {
                self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
                0x00
            }
            Err(err) => {
                self.stats.errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(%err, "JT/T 808 publish failed");
                if frame.msg_id == msg_id::TERMINAL_REGISTER {
                    0x04
                } else {
                    0x01
                }
            }
        };
        let response = if frame.msg_id == msg_id::TERMINAL_REGISTER {
            let auth_code = if result == 0 {
                format!("{}{}", self.config.auth_code_prefix, phone)
            } else {
                String::new()
            };
            build_registration_response(
                phone,
                self.server_seq,
                frame.seq,
                result,
                &auth_code,
                self.is_v2019,
                self.proto_ver,
            )
        } else {
            build_general_response(
                phone,
                self.server_seq,
                frame.seq,
                frame.msg_id,
                result,
                self.is_v2019,
                self.proto_ver,
            )
        };
        if write_jt808(stream, &response, &self.stats).await.is_err() {
            return false;
        }
        frame.msg_id != msg_id::TERMINAL_LOGOUT
    }

    fn build_uplink(frame: &Jt808Frame) -> serde_json::Value {
        let mut payload = json!({
            "msg_id": format!("{:04x}", frame.msg_id),
            "phone": frame.phone,
            "seq": frame.seq,
        });
        match frame.msg_id {
            msg_id::TERMINAL_REGISTER => match parse_registration(&frame.body) {
                Ok(reg) => payload["registration"] = json!(reg),
                Err(_) => payload["body_hex"] = json!(to_hex(&frame.body)),
            },
            msg_id::LOCATION_REPORT => match parse_location_report(&frame.body) {
                Ok(loc) => payload["location"] = json!(loc),
                Err(_) => payload["body_hex"] = json!(to_hex(&frame.body)),
            },
            msg_id::TERMINAL_AUTH => {
                payload["auth_code"] = json!(String::from_utf8_lossy(&frame.body))
            }
            msg_id::TERMINAL_LOGOUT | msg_id::TERMINAL_HEARTBEAT => {}
            _ => payload["body_hex"] = json!(to_hex(&frame.body)),
        }
        payload
    }

    async fn send_downlink(&mut self, stream: &mut TcpStream, msg: GatewayMessage) -> bool {
        let Some(ref phone) = self.registered_phone else {
            return true;
        };
        let dn_msg_id = msg
            .topic
            .rsplit('/')
            .next()
            .and_then(|s| u16::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0x8300);
        self.server_seq = self.server_seq.wrapping_add(1);
        let dn_frame = Jt808Frame {
            msg_id: dn_msg_id,
            phone: phone.clone(),
            seq: self.server_seq,
            is_v2019: self.is_v2019,
            protocol_version: self.proto_ver,
            subpackage: None,
            body: msg.payload,
        };
        if write_jt808(stream, &dn_frame, &self.stats).await.is_err() {
            return false;
        }
        self.stats.messages_out.fetch_add(1, Ordering::Relaxed);
        true
    }
}

async fn handle_jt808_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    config: Jt808Config,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(br) = bridge.upgrade() else {
        return;
    };

    let mut read_buf = BytesMut::with_capacity(4096);
    let (tx, mut rx) = mpsc::channel::<GatewayMessage>(config.channel_capacity);
    let idle_timeout = Duration::from_secs(config.idle_timeout_secs.max(1));
    let mut state = Jt808ConnState {
        peer,
        config,
        br,
        stats,
        clients_registry,
        tx,
        server_seq: 0,
        registered_phone: None,
        is_v2019: false,
        proto_ver: 0,
    };

    let mut read_deadline = Instant::now() + idle_timeout.min(Duration::from_secs(15));
    'conn: while Instant::now() < read_deadline {
        loop {
            match extract_frame(&mut read_buf) {
                Ok(Some(frame)) => {
                    let first = state.registered_phone.is_none();
                    if !state.dispatch_frame(&mut stream, frame).await {
                        break 'conn;
                    }
                    if first {
                        read_deadline = Instant::now() + idle_timeout;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    state.stats.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!("JT808 decode error from {}: {}", peer, e);
                    break 'conn;
                }
            }
        }

        tokio::select! {
            res = timeout_at(read_deadline, stream.read_buf(&mut read_buf)) => {
                match res {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break 'conn,
                    Ok(Ok(n)) => {
                        if state.registered_phone.is_some() {
                            read_deadline = Instant::now() + idle_timeout;
                        }
                        state.stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }
            Some(msg) = rx.recv() => {
                if !state.send_downlink(&mut stream, msg).await {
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

    if let Some(phone) = state.registered_phone {
        let cid = format!("jt808_{}", phone);
        state.clients_registry.remove_if(&cid, |_, current| {
            if current.peer_addr != state.peer {
                return false;
            }
            let _ = state.br.unsubscribe(&format!("jt808/{phone}/dn/#"), &cid);
            state.br.unregister_client(&cid);
            true
        });
        state.stats.on_disconnect();
    }
}

async fn write_jt808(
    stream: &mut TcpStream,
    frame: &Jt808Frame,
    stats: &GatewayStats,
) -> Result<(), GatewayError> {
    let wire = encode_frame(frame)?;
    timeout(Duration::from_secs(15), stream.write_all(&wire))
        .await
        .map_err(std::io::Error::from)??;
    stats
        .bytes_out
        .fetch_add(wire.len() as u64, Ordering::Relaxed);
    Ok(())
}
