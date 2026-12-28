//! GB/T 32960 National NEV (New Energy Vehicle) Automotive TCP Gateway.
//!
//! Default TCP port: `0.0.0.0:7329`.
//! Implements China's GB/T 32960.3 telematics framing (`0x23 0x23` header, command byte,
//! response flag, validated 17-char VIN, encryption mode, payload length, BCC XOR checksum):
//! - Rejects invalid/wildcard VINs (`+`, `#`, `/`, `\0`) and enforces `max_connections` + idle timeout.
//! - Translates uplink frames into MQTT JSON messages on `{mountpoint}{vin}/up/{cmd}`.
//! - Translates downlink MQTT messages on `{mountpoint}{vin}/dn/#` into GB/T 32960 TCP frames.

pub mod codec;
pub mod telemetry;
#[cfg(test)]
mod tests;

pub use codec::{
    compute_bcc, current_time_sync_payload, decode_frame, encode_frame, encode_utc_time_6,
    is_valid_vin, CommandId, DecodeStatus, EncryptionMode, Gbt32960Frame, ResponseFlag,
    FRAME_HEADER, MAX_PAYLOAD_LEN, MIN_FRAME_LEN, VIN_LEN,
};
pub use telemetry::{
    decode_telemetry_payload, AlarmData, DriveMotorData, ExtremumData, Gbt32960Telemetry,
    GbtTimestamp, LocationData, VehicleData, UNIT_ALARM, UNIT_DRIVE_MOTOR, UNIT_EXTREMUM,
    UNIT_LOCATION, UNIT_VEHICLE,
};

use crate::bridge::{
    now_epoch_ms, try_acquire_conn_permit, BridgeHandle, GatewayBridge, GatewayClientInfo,
    GatewayError, GatewayMessage,
};
use crate::manager::GatewayStats;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use relayx_proto::QoS;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// GB/T 32960 NEV automotive TCP gateway configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Gbt32960Config {
    /// TCP bind address (default `0.0.0.0:7329`).
    pub listen_addr: String,
    /// MQTT topic mountpoint prefix (default `"gbt32960/"`).
    pub mountpoint: String,
    /// Per-connection idle read timeout in seconds.
    pub idle_timeout_secs: u64,
    /// Maximum concurrent TCP vehicle connections (`0` = unlimited).
    pub max_connections: usize,
    /// Maximum permitted frame payload length in bytes (clamped to `65_531`).
    pub max_payload_len: usize,
    /// Per-vehicle downlink MQTT delivery channel capacity.
    pub channel_capacity: usize,
}

impl Default for Gbt32960Config {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:7329".to_string(),
            mountpoint: "gbt32960/".to_string(),
            idle_timeout_secs: 120,
            max_connections: 10_000,
            max_payload_len: MAX_PAYLOAD_LEN,
            channel_capacity: 256,
        }
    }
}

#[derive(Clone)]
struct Gbt32960Shared {
    config: Gbt32960Config,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
}

/// Start the GB/T 32960 national NEV TCP gateway.
pub async fn start_gbt32960_gateway(
    config: Gbt32960Config,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    let listener = TcpListener::bind(&config.listen_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!("GB/T 32960 NEV TCP gateway listening on {}", local_addr);

    let shared = Gbt32960Shared {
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
                            tracing::warn!("GB/T 32960 accept error: {}", e);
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
        tracing::info!("GB/T 32960 gateway stopped ({})", local_addr);
    });

    Ok((local_addr, handle))
}

struct Gbt32960ConnState {
    stream: TcpStream,
    peer: SocketAddr,
    config: Gbt32960Config,
    br: Arc<dyn GatewayBridge>,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    tx: mpsc::Sender<GatewayMessage>,
    vin: Option<String>,
}

async fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    shared: Gbt32960Shared,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(br) = shared.bridge.upgrade() else {
        return;
    };
    let (tx, mut rx) = mpsc::channel::<GatewayMessage>(shared.config.channel_capacity);
    let max_payload = shared.config.max_payload_len.min(MAX_PAYLOAD_LEN);
    let max_buf = (MIN_FRAME_LEN + max_payload).saturating_mul(2);
    let idle_timeout = Duration::from_secs(shared.config.idle_timeout_secs.max(1));

    let mut state = Gbt32960ConnState {
        stream,
        peer,
        config: shared.config,
        br,
        stats: shared.stats,
        clients_registry: shared.clients_registry,
        tx,
        vin: None,
    };

    let mut read_buf = BytesMut::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let mut read_deadline = tokio::time::Instant::now() + idle_timeout;
    'conn: loop {
        loop {
            match decode_frame(&mut read_buf, max_payload) {
                Ok(DecodeStatus::Complete(frame)) => {
                    if !state.handle_frame(frame).await {
                        break 'conn;
                    }
                }
                Ok(DecodeStatus::Incomplete) => break,
                Err(e) => {
                    state.stats.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!("GB/T 32960 frame error from {}: {}", peer, e);
                    break 'conn;
                }
            }
        }

        if read_buf.len() > max_buf {
            state.stats.errors.fetch_add(1, Ordering::Relaxed);
            break 'conn;
        }

        tokio::select! {
            res = tokio::time::timeout_at(read_deadline, state.stream.read(&mut tmp)) => {
                match res {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break 'conn,
                    Ok(Ok(n)) => {
                        read_deadline = tokio::time::Instant::now() + idle_timeout;
                        state.stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                        read_buf.extend_from_slice(&tmp[..n]);
                    }
                }
            }
            Some(msg) = rx.recv() => {
                if !state.send_downlink(&msg).await {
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

impl Gbt32960ConnState {
    async fn handle_frame(&mut self, frame: Gbt32960Frame) -> bool {
        if !self.ensure_registered(&frame).await {
            return false;
        }
        if self.vin.as_deref() != Some(frame.vin.as_str()) {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            let err_reply = Gbt32960Frame {
                command: frame.command,
                response_flag: ResponseFlag::Error,
                vin: frame.vin,
                encryption: EncryptionMode::None,
                payload: Bytes::new(),
            };
            let _ = self.write_frame(&err_reply).await;
            return false;
        }

        let published = self.publish_uplink(&frame);
        if let Err(err) = &published {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%err, "GB/T 32960 publish failed");
        }

        if frame.response_flag == ResponseFlag::Command {
            let mut reply = build_ack_reply(&frame);
            if published.is_err() {
                reply.response_flag = ResponseFlag::Error;
            }
            if self.write_frame(&reply).await.is_err() {
                return false;
            }
        }

        frame.command != CommandId::VehicleLogout
    }

    async fn ensure_registered(&mut self, frame: &Gbt32960Frame) -> bool {
        if self.vin.is_some() {
            return true;
        }
        if !self.br.authenticate(&frame.vin, None, None, self.peer) {
            let deny = Gbt32960Frame {
                command: frame.command,
                response_flag: ResponseFlag::Error,
                vin: frame.vin.clone(),
                encryption: EncryptionMode::None,
                payload: Bytes::new(),
            };
            let _ = self.write_frame(&deny).await;
            return false;
        }

        let info = GatewayClientInfo {
            client_id: frame.vin.clone(),
            protocol: "gbt32960".to_string(),
            peer_addr: self.peer,
            username: None,
            keepalive: self.config.idle_timeout_secs.min(u16::MAX as u64) as u16,
            connected_at_ms: now_epoch_ms(),
        };
        let entry = self.clients_registry.entry(frame.vin.clone());
        if self.br.register_client(info.clone()).is_err() {
            return false;
        }

        let dn_filter = format!("{}{}/dn/#", self.config.mountpoint, frame.vin);
        if self
            .br
            .subscribe(&dn_filter, QoS::AtMostOnce, &frame.vin, self.tx.clone())
            .is_err()
        {
            if matches!(entry, dashmap::mapref::entry::Entry::Vacant(_)) {
                self.br.unregister_client(&frame.vin);
            }
            return false;
        }

        entry.insert(info);
        self.stats.on_connect();
        self.vin = Some(frame.vin.clone());
        true
    }

    fn publish_uplink(&self, frame: &Gbt32960Frame) -> Result<(), GatewayError> {
        let topic = format!(
            "{}{}/up/{}",
            self.config.mountpoint,
            frame.vin,
            frame.command.topic_slug()
        );
        let mut body = json!({
            "vin": frame.vin,
            "command": frame.command.topic_slug(),
            "command_id": frame.command.as_u8(),
            "response_flag": frame.response_flag.as_u8(),
            "encryption": frame.encryption.as_u8(),
            "payload_b64": BASE64.encode(&frame.payload),
            "payload_len": frame.payload.len(),
        });
        if matches!(
            frame.command,
            CommandId::RealtimeData | CommandId::ReissueData
        ) && frame.encryption == EncryptionMode::None
        {
            if let Ok(decoded) = decode_telemetry_payload(&frame.payload) {
                if let (Some(obj), Ok(val)) = (body.as_object_mut(), serde_json::to_value(decoded))
                {
                    obj.insert("telemetry".to_string(), val);
                }
            }
        }
        self.br.publish(
            &topic,
            Bytes::from(body.to_string().into_bytes()),
            QoS::AtMostOnce,
            false,
            &frame.vin,
        )?;
        self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn send_downlink(&mut self, msg: &GatewayMessage) -> bool {
        let Some(ref vin) = self.vin else {
            return true;
        };
        let Some(frame) = build_downlink_frame(vin, msg) else {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            return true;
        };
        if self.write_frame(&frame).await.is_err() {
            return false;
        }
        self.stats.messages_out.fetch_add(1, Ordering::Relaxed);
        true
    }

    async fn write_frame(&mut self, frame: &Gbt32960Frame) -> Result<(), GatewayError> {
        let wire = encode_frame(frame)?;
        let timeout = Duration::from_secs(self.config.idle_timeout_secs.max(1));
        tokio::time::timeout(timeout, self.stream.write_all(&wire))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "GB/T 32960 write timeout")
            })??;
        self.stats
            .bytes_out
            .fetch_add(wire.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn cleanup(&mut self) {
        if let Some(vin) = self.vin.take() {
            self.clients_registry.remove_if(&vin, |_, current| {
                if current.peer_addr != self.peer {
                    return false;
                }
                let dn_filter = format!("{}{}/dn/#", self.config.mountpoint, vin);
                let _ = self.br.unsubscribe(&dn_filter, &vin);
                self.br.unregister_client(&vin);
                true
            });
            self.stats.on_disconnect();
        }
    }
}

fn build_ack_reply(frame: &Gbt32960Frame) -> Gbt32960Frame {
    let payload = match frame.command {
        CommandId::TimeSync => current_time_sync_payload(),
        CommandId::Heartbeat => Bytes::new(),
        CommandId::VehicleLogin
        | CommandId::RealtimeData
        | CommandId::ReissueData
        | CommandId::VehicleLogout
        | CommandId::PlatformLogin
        | CommandId::PlatformLogout => {
            if frame.payload.len() >= 6 {
                frame.payload.slice(0..6)
            } else {
                Bytes::new()
            }
        }
        CommandId::Custom(_) => Bytes::new(),
    };
    Gbt32960Frame {
        command: frame.command,
        response_flag: ResponseFlag::Success,
        vin: frame.vin.clone(),
        encryption: EncryptionMode::None,
        payload,
    }
}

fn build_downlink_frame(vin: &str, msg: &GatewayMessage) -> Option<Gbt32960Frame> {
    let topic_cmd = msg.topic.rsplit('/').next().and_then(CommandId::parse_slug);

    if let Ok(val) = serde_json::from_slice::<Value>(&msg.payload) {
        let command = val
            .get("command_id")
            .and_then(|v| v.as_u64())
            .and_then(|v| u8::try_from(v).ok())
            .map(CommandId::from_u8)
            .or_else(|| {
                val.get("command")
                    .and_then(|v| v.as_str())
                    .and_then(CommandId::parse_slug)
            })
            .or(topic_cmd)
            .unwrap_or(CommandId::Custom(0x82));

        let response_flag = val
            .get("response_flag")
            .and_then(|v| v.as_u64())
            .and_then(|v| u8::try_from(v).ok())
            .map(ResponseFlag::from_u8)
            .unwrap_or(ResponseFlag::Command);

        let encryption = val
            .get("encryption")
            .and_then(|v| v.as_u64())
            .and_then(|v| u8::try_from(v).ok())
            .map(EncryptionMode::from_u8)
            .unwrap_or(EncryptionMode::None);

        let payload = if let Some(b64) = val.get("payload_b64").and_then(|v| v.as_str()) {
            Bytes::from(BASE64.decode(b64).ok()?)
        } else {
            Bytes::new()
        };

        return Some(Gbt32960Frame {
            command,
            response_flag,
            vin: vin.to_string(),
            encryption,
            payload,
        });
    }

    Some(Gbt32960Frame {
        command: topic_cmd.unwrap_or(CommandId::Custom(0x82)),
        response_flag: ResponseFlag::Command,
        vin: vin.to_string(),
        encryption: EncryptionMode::None,
        payload: msg.payload.clone(),
    })
}
