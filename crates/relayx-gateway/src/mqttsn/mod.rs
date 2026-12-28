//! MQTT-SN v1.2 UDP Gateway (mirrors EMQX `emqx_gateway_mqttsn`).
//!
//! Default UDP port: `0.0.0.0:1884`.
//! Supports:
//! - Full MQTT-SN v1.2 wire codec (`ADVERTISE`, `SEARCHGW`, `GWINFO`, `CONNECT`, `CONNACK`,
//!   `REGISTER`, `REGACK`, `PUBLISH`, `PUBACK`, `PUBREC`, `PUBREL`, `PUBCOMP`,
//!   `SUBSCRIBE`, `SUBACK`, `UNSUBSCRIBE`, `UNSUBACK`, `PINGREQ`, `PINGRESP`, `DISCONNECT`).
//! - Normal (`0b00`), Pre-defined (`0b01`), and Short 2-byte (`0b10`) topic IDs.
//! - Extended 3-byte packet length framing (`0x01` + u16 BE) for payloads > 255 bytes.
//! - QoS 0, QoS 1 (`PUBACK`), QoS 2 (`PUBREC`/`PUBREL`/`PUBCOMP`), and QoS -1 (no CONNECT).

mod codec;
mod handlers;
#[cfg(test)]
mod tests;
mod types;

pub use codec::{decode_packet, encode_packet};
pub use types::{
    MqttSnFlags, MqttSnPacket, MqttSnQoS, ReturnCode, TopicIdType, TopicSelector,
    MQTTSN_PROTOCOL_ID,
};

use crate::bridge::{BridgeHandle, GatewayClientInfo, GatewayError, GatewayMessage};
use crate::manager::GatewayStats;
use crate::udp_guard::{UdpGuardConfig, UdpPeerGuard};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// MQTT-SN gateway configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MqttSnConfig {
    /// UDP bind address (default `0.0.0.0:1884`).
    pub listen_addr: String,
    /// Numeric MQTT-SN gateway identifier returned in `GWINFO` / `ADVERTISE`.
    pub gateway_id: u8,
    /// Gateway advertisement duration in seconds.
    pub advertise_duration_secs: u16,
    /// Allow connectionless QoS -1 (`0b11`) publishes without prior `CONNECT`.
    pub enable_qos3: bool,
    /// Idle timeout in seconds for clients with keepalive `0`.
    pub idle_timeout_secs: u64,
    /// Static map of pre-defined 16-bit topic IDs to MQTT topic names.
    pub predefined_topics: HashMap<u16, String>,
    /// Per-session downlink MQTT delivery queue capacity.
    pub channel_capacity: usize,
    /// Per-source-IP UDP flood and session-cap protection settings.
    pub udp_guard: UdpGuardConfig,
}

impl Default for MqttSnConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:1884".to_string(),
            gateway_id: 1,
            advertise_duration_secs: 900,
            enable_qos3: true,
            idle_timeout_secs: 120,
            predefined_topics: HashMap::new(),
            channel_capacity: 256,
            udp_guard: UdpGuardConfig::default(),
        }
    }
}

const MAX_REGISTERED_TOPICS: usize = 4096;

enum OutboundQos2Phase {
    AwaitingPubRec,
    AwaitingPubComp,
}

pub(super) struct MqttSnSession {
    inbound_qos2: HashSet<u16>,
    outbound_qos2: HashMap<u16, OutboundQos2Phase>,
    next_msg_id: u16,
    pub(super) client_id: String,
    pub(super) peer_addr: SocketAddr,
    pub(super) keepalive_secs: u16,
    pub(super) last_seen: Instant,
    pub(super) id_to_topic: HashMap<u16, String>,
    pub(super) topic_to_id: HashMap<String, u16>,
    pub(super) next_topic_id: u16,
    pub(super) tx: mpsc::Sender<GatewayMessage>,
    pub(super) delivery_task: JoinHandle<()>,
}

impl MqttSnSession {
    fn register_topic(&mut self, topic: &str) -> Option<u16> {
        if let Some(&id) = self.topic_to_id.get(topic) {
            return Some(id);
        }
        if self.topic_to_id.len() >= MAX_REGISTERED_TOPICS
            || !relayx_proto::is_valid_topic_name(topic)
        {
            return None;
        }
        let id = self.next_topic_id;
        self.next_topic_id += 1;
        self.id_to_topic.insert(id, topic.to_string());
        self.topic_to_id.insert(topic.to_string(), id);
        Some(id)
    }

    fn allocate_id(&mut self) -> Option<u16> {
        for _ in 0..u16::MAX {
            let id = self.next_msg_id;
            self.next_msg_id = id.wrapping_add(1).max(1);
            if !self.outbound_qos2.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }
}

pub(super) struct MqttSnGatewayCtx {
    pub(super) socket: Arc<UdpSocket>,
    pub(super) config: MqttSnConfig,
    pub(super) bridge: BridgeHandle,
    pub(super) stats: Arc<GatewayStats>,
    pub(super) guard: Arc<UdpPeerGuard>,
    pub(super) sessions: Arc<DashMap<SocketAddr, MqttSnSession>>,
    pub(super) peer_by_client: Arc<DashMap<String, SocketAddr>>,
    pub(super) clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
}

/// Serve the MQTT-SN v1.2 UDP gateway until `shutdown_rx` signals `true`.
/// Returns the bound local `SocketAddr` and spawns the UDP loop.
pub async fn start_mqttsn_gateway(
    config: MqttSnConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    let socket = Arc::new(UdpSocket::bind(&config.listen_addr).await?);
    let local_addr = socket.local_addr()?;
    tracing::info!("MQTT-SN v1.2 UDP gateway listening on {}", local_addr);

    let handle = tokio::spawn(async move {
        let guard = UdpPeerGuard::new(config.udp_guard.clone());
        let ctx = MqttSnGatewayCtx {
            socket,
            config,
            bridge,
            stats,
            guard,
            sessions: Arc::new(DashMap::new()),
            peer_by_client: Arc::new(DashMap::new()),
            clients_registry,
        };
        let mut recv_buf = vec![0u8; 65_535];
        let mut sweep = tokio::time::interval(Duration::from_secs(15));

        loop {
            tokio::select! {
                res = ctx.socket.recv_from(&mut recv_buf) => {
                    let (n, peer) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("MQTT-SN recv error: {}", e);
                            continue;
                        }
                    };
                    if !ctx.guard.check_packet(peer.ip()) {
                        ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    ctx.stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                    let pkt = match decode_packet(&recv_buf[..n]) {
                        Ok(p) => p,
                        Err(e) => {
                            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::debug!("MQTT-SN decode error from {}: {}", peer, e);
                            continue;
                        }
                    };

                    if let Err(e) = ctx.handle_datagram(pkt, peer).await {
                        ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!("MQTT-SN handler error for {}: {}", peer, e);
                    }
                }
                _ = sweep.tick() => {
                    ctx.reap_expired();
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        ctx.shutdown_cleanup();
        tracing::info!("MQTT-SN gateway stopped ({})", local_addr);
    });

    Ok((local_addr, handle))
}

impl MqttSnGatewayCtx {
    pub(super) fn touch_session(&self, peer: SocketAddr) {
        if let Some(mut s) = self.sessions.get_mut(&peer) {
            s.last_seen = Instant::now();
        }
    }

    pub(super) fn cleanup_session(&self, peer: SocketAddr) {
        if let Some((_, sess)) = self.sessions.remove(&peer) {
            sess.delivery_task.abort();
            let _ = sess.peer_addr;
            self.peer_by_client.remove(&sess.client_id);
            self.clients_registry.remove(&sess.client_id);
            if let Ok(br) = self.bridge.upgrade() {
                br.unregister_client(&sess.client_id);
            }
            self.stats.on_disconnect();
        }
    }

    fn reap_expired(&self) {
        let now = Instant::now();
        let expired: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter_map(|entry| {
                let s = entry.value();
                let timeout = if s.keepalive_secs > 0 {
                    Duration::from_secs((s.keepalive_secs as u64).saturating_mul(3) / 2 + 1)
                } else {
                    Duration::from_secs(self.config.idle_timeout_secs)
                };
                (now.duration_since(s.last_seen) > timeout).then_some(*entry.key())
            })
            .collect();

        for peer in expired {
            self.cleanup_session(peer);
        }
        self.guard.reap_idle_buckets();
    }

    fn shutdown_cleanup(&self) {
        let all_peers: Vec<SocketAddr> = self.sessions.iter().map(|e| *e.key()).collect();
        for peer in all_peers {
            self.cleanup_session(peer);
        }
    }

    pub(super) async fn send_packet(
        &self,
        peer: SocketAddr,
        pkt: &MqttSnPacket,
    ) -> Result<(), GatewayError> {
        send_packet(&self.socket, peer, pkt, &self.stats).await
    }
}

pub(super) async fn send_packet(
    socket: &UdpSocket,
    peer: SocketAddr,
    pkt: &MqttSnPacket,
    stats: &GatewayStats,
) -> Result<(), GatewayError> {
    let raw = encode_packet(pkt)?;
    socket.send_to(&raw, peer).await?;
    stats
        .bytes_out
        .fetch_add(raw.len() as u64, Ordering::Relaxed);
    Ok(())
}
