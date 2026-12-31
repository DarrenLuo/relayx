//! OMA LwM2M 1.0 / 1.1 UDP Gateway (mirrors EMQX `emqx_gateway_lwm2m`).
//!
//! Default UDP port: `0.0.0.0:5684`.
//! Built on RFC 7252 CoAP framing (`crate::coap`) with `UdpPeerGuard` flood protection.
//!
//! Supports:
//! - Registration Interface (`/rd`, `/rd/<loc>`, lifetime reaper, NAT peer rebinding)
//! - Uplink MQTT topics (`{mountpoint}{ep}/up/{register,update,deregister,resp,notify}`)
//! - Downlink MQTT commands (`{mountpoint}{ep}/dn/#` -> CoAP CON requests to device)

mod ops;
#[cfg(test)]
mod tests;

use crate::bridge::{BridgeHandle, GatewayBridge, GatewayClientInfo, GatewayError};
use crate::coap::{code, decode_packet, encode_packet, CoapPacket, CoapType};
use crate::manager::GatewayStats;
use crate::udp_guard::{UdpGuardConfig, UdpPeerGuard};
use bytes::Bytes;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// OMA LwM2M gateway configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LwM2mConfig {
    /// UDP bind address (default `0.0.0.0:5684`).
    pub listen_addr: String,
    /// Minimum permitted endpoint registration lifetime in seconds.
    pub lifetime_min_secs: u64,
    /// Maximum permitted endpoint registration lifetime in seconds.
    pub lifetime_max_secs: u64,
    /// Default lifetime if client omits `lt` query parameter.
    pub default_lifetime_secs: u64,
    /// Timeout for correlating pending downlink CoAP commands in milliseconds.
    pub ack_timeout_ms: u64,
    /// MQTT topic prefix (default `"lwm2m/"`, producing `lwm2m/{ep}/up/...` & `lwm2m/{ep}/dn/#`).
    pub mountpoint: String,
    /// Per-endpoint downlink channel capacity.
    pub channel_capacity: usize,
    /// UDP flood / DoS protection guard configuration.
    pub udp_guard: UdpGuardConfig,
}

impl Default for LwM2mConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:5684".to_string(),
            lifetime_min_secs: 1,
            lifetime_max_secs: 86_400,
            default_lifetime_secs: 300,
            ack_timeout_ms: 10_000,
            mountpoint: "lwm2m/".to_string(),
            channel_capacity: 256,
            udp_guard: UdpGuardConfig::default(),
        }
    }
}

pub(super) struct LwM2mSession {
    pub(super) location: String,
    pub(super) peer_addr: SocketAddr,
    pub(super) lifetime_secs: u64,
    pub(super) lwm2m_version: String,
    pub(super) binding: String,
    pub(super) objects: Vec<String>,
    pub(super) last_seen: Instant,
    pub(super) downlink_task: JoinHandle<()>,
}

#[derive(Clone)]
pub(super) struct PendingCommand {
    pub(super) ep: String,
    pub(super) req_id: Value,
    pub(super) msg_type: String,
    pub(super) path: String,
    pub(super) token: Bytes,
    pub(super) is_observe: bool,
    pub(super) message_id: u16,
    pub(super) created_at: Instant,
}

impl PendingCommand {
    fn observe_key(&self) -> (String, String) {
        let path = self
            .path
            .split('/')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("/");
        (self.ep.clone(), path)
    }
}

pub(super) struct LwM2mGatewayCtx {
    active_observes: Arc<DashMap<(String, String), Bytes>>,
    pub(super) socket: Arc<UdpSocket>,
    pub(super) config: LwM2mConfig,
    pub(super) bridge: BridgeHandle,
    pub(super) stats: Arc<GatewayStats>,
    pub(super) guard: Arc<UdpPeerGuard>,
    pub(super) sessions_by_ep: Arc<DashMap<String, LwM2mSession>>,
    pub(super) ep_by_loc: Arc<DashMap<String, String>>,
    pub(super) ep_by_peer: Arc<DashMap<SocketAddr, String>>,
    pub(super) pending_by_mid: Arc<DashMap<(SocketAddr, u16), PendingCommand>>,
    pub(super) pending_by_tok: Arc<DashMap<(SocketAddr, Bytes), PendingCommand>>,
    pub(super) clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    pub(super) next_mid: Arc<AtomicU16>,
    pub(super) next_tok: Arc<AtomicU64>,
}

/// Maximum byte length of a valid OMA LwM2M endpoint client name (`ep`).
pub const MAX_ENDPOINT_NAME_LEN: usize = 256;

/// Validate an OMA LwM2M endpoint name (`ep`) before interpolating it into MQTT topics.
pub fn is_valid_endpoint_name(ep: &str) -> bool {
    !ep.is_empty()
        && ep.len() <= MAX_ENDPOINT_NAME_LEN
        && !ep.chars().any(|c| {
            c == '+' || c == '#' || c == '/' || c == '\0' || c.is_control() || c.is_whitespace()
        })
}

/// Format a CoAP code byte as `"class.detail"` (e.g. `2.05`, `4.04`).
pub fn format_coap_code(c: u8) -> String {
    format!("{}.{:02}", c >> 5, c & 0x1F)
}

/// Parse CoRE Link Format object list (`</1/0>,</3/0>,</3303/0>`) into path strings.
pub fn parse_core_links(payload: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(payload);
    text.split(',')
        .filter_map(|item| {
            let trimmed = item.trim();
            let start = trimmed.find('<')?;
            let end = trimmed[start + 1..].find('>')?;
            let path = trimmed[start + 1..start + 1 + end].trim();
            (!path.is_empty()).then(|| path.to_string())
        })
        .collect()
}

/// Start the OMA LwM2M 1.0/1.1 UDP gateway.
pub async fn start_lwm2m_gateway(
    config: LwM2mConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    let socket = Arc::new(UdpSocket::bind(&config.listen_addr).await?);
    let local_addr = socket.local_addr()?;
    tracing::info!("OMA LwM2M 1.0/1.1 UDP gateway listening on {}", local_addr);

    let handle = tokio::spawn(async move {
        let guard = UdpPeerGuard::new(config.udp_guard.clone());
        let ctx = LwM2mGatewayCtx {
            socket,
            config,
            bridge,
            stats,
            guard,
            sessions_by_ep: Arc::new(DashMap::new()),
            ep_by_loc: Arc::new(DashMap::new()),
            ep_by_peer: Arc::new(DashMap::new()),
            pending_by_mid: Arc::new(DashMap::new()),
            pending_by_tok: Arc::new(DashMap::new()),
            active_observes: Arc::new(DashMap::new()),
            clients_registry,
            next_mid: Arc::new(AtomicU16::new(1)),
            next_tok: Arc::new(AtomicU64::new(1)),
        };

        let mut recv_buf = vec![0u8; 65_535];
        let mut sweep = tokio::time::interval(Duration::from_secs(2));

        loop {
            tokio::select! {
                res = ctx.socket.recv_from(&mut recv_buf) => {
                    let (n, peer) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("LwM2M recv error: {}", e);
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
                            tracing::debug!("LwM2M CoAP decode error from {}: {}", peer, e);
                            continue;
                        }
                    };

                    if let Err(e) = ctx.handle_packet(pkt, peer).await {
                        ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!("LwM2M handler error for {}: {}", peer, e);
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
        tracing::info!("OMA LwM2M gateway stopped ({})", local_addr);
    });

    Ok((local_addr, handle))
}

impl LwM2mGatewayCtx {
    async fn handle_packet(&self, pkt: CoapPacket, peer: SocketAddr) -> Result<(), GatewayError> {
        if pkt.msg_type == CoapType::Acknowledgement || pkt.msg_type == CoapType::Reset {
            return self.handle_ack_or_rst(&pkt, peer);
        }

        if pkt.msg_type == CoapType::Confirmable && pkt.code == code::EMPTY {
            let rst = CoapPacket {
                msg_type: CoapType::Reset,
                code: code::EMPTY,
                message_id: pkt.message_id,
                token: Bytes::new(),
                options: Vec::new(),
                payload: Bytes::new(),
            };
            return self.send(peer, &rst).await;
        }

        if (pkt.code >> 5) >= 2 {
            return self.handle_separate_response(&pkt, peer).await;
        }

        let reply_type = match pkt.msg_type {
            CoapType::Confirmable => CoapType::Acknowledgement,
            _ => CoapType::NonConfirmable,
        };
        let segments = pkt.uri_path_segments();

        if pkt.code == code::POST && segments.len() == 1 && segments[0] == "rd" {
            return self.handle_register(&pkt, peer, reply_type).await;
        }
        if pkt.code == code::POST && segments.len() == 2 && segments[0] == "rd" {
            return self
                .handle_update(&pkt, peer, reply_type, &segments[1])
                .await;
        }
        if pkt.code == code::DELETE && segments.len() == 2 && segments[0] == "rd" {
            return self
                .handle_deregister(&pkt, peer, reply_type, &segments[1])
                .await;
        }
        if pkt.code == code::POST
            && !segments.is_empty()
            && (segments[0] == "dp" || segments[0] == "notify")
        {
            if let Some(ep) = self.ep_by_peer.get(&peer).map(|e| e.value().clone()) {
                self.refresh_ep_liveness(&ep, peer);
                self.publish_unsolicited_notify(&ep, &pkt)?;
                let resp = pkt.reply(reply_type, code::CHANGED, Bytes::new());
                return self.send(peer, &resp).await;
            }
        }

        let resp = pkt.reply(reply_type, code::NOT_FOUND, Bytes::new());
        self.send(peer, &resp).await
    }

    fn handle_ack_or_rst(&self, pkt: &CoapPacket, peer: SocketAddr) -> Result<(), GatewayError> {
        if pkt.msg_type == CoapType::Acknowledgement && pkt.code == code::EMPTY {
            self.pending_by_mid.remove(&(peer, pkt.message_id));
            return Ok(());
        }

        let cmd = self
            .pending_by_mid
            .remove(&(peer, pkt.message_id))
            .map(|(_, c)| c)
            .or_else(|| {
                if pkt.token.is_empty() {
                    None
                } else {
                    self.pending_by_tok
                        .get(&(peer, pkt.token.clone()))
                        .map(|c| c.clone())
                }
            });

        if let Some(cmd) = cmd {
            self.finish_response(peer, &cmd, pkt)?;
        }
        Ok(())
    }

    async fn handle_separate_response(
        &self,
        pkt: &CoapPacket,
        peer: SocketAddr,
    ) -> Result<(), GatewayError> {
        if pkt.msg_type == CoapType::Confirmable {
            let ack = CoapPacket {
                msg_type: CoapType::Acknowledgement,
                code: code::EMPTY,
                message_id: pkt.message_id,
                token: Bytes::new(),
                options: Vec::new(),
                payload: Bytes::new(),
            };
            self.send(peer, &ack).await?;
        }

        let cmd = if !pkt.token.is_empty() {
            self.pending_by_tok
                .get(&(peer, pkt.token.clone()))
                .map(|c| c.clone())
        } else {
            None
        };

        if let Some(cmd) = cmd {
            self.finish_response(peer, &cmd, pkt)?;
        } else if let Some(ep) = self.ep_by_peer.get(&peer).map(|e| e.value().clone()) {
            self.refresh_ep_liveness(&ep, peer);
            self.publish_unsolicited_notify(&ep, pkt)?;
        }
        Ok(())
    }

    fn finish_response(
        &self,
        peer: SocketAddr,
        cmd: &PendingCommand,
        pkt: &CoapPacket,
    ) -> Result<(), GatewayError> {
        if !cmd.is_observe || pkt.msg_type == CoapType::Reset || pkt.code >> 5 >= 4 {
            self.pending_by_tok
                .remove_if(&(peer, cmd.token.clone()), |_, pending| {
                    pending.message_id == cmd.message_id
                });
            if cmd.is_observe {
                self.active_observes
                    .remove_if(&cmd.observe_key(), |_, token| token == &cmd.token);
            }
        }
        self.refresh_ep_liveness(&cmd.ep, peer);
        self.publish_uplink_response(cmd, pkt)
    }

    fn remove_session_entry(&self, ep: &str, br: Option<&Arc<dyn GatewayBridge>>) -> bool {
        let Some((_, sess)) = self.sessions_by_ep.remove(ep) else {
            return false;
        };
        sess.downlink_task.abort();
        self.ep_by_loc.remove(&sess.location);
        self.ep_by_peer.remove(&sess.peer_addr);
        self.clients_registry.remove(ep);
        if let Some(br) = br {
            let dn_filter = format!("{}{}/dn/#", self.config.mountpoint, ep);
            if let Err(err) = br.unsubscribe(&dn_filter, ep) {
                tracing::warn!(%err, ep, "LwM2M unsubscribe failed");
            }
            br.unregister_client(ep);
        }
        self.stats.on_disconnect();
        true
    }

    pub(super) fn cleanup_endpoint(&self, ep: &str) {
        if self.remove_session_entry(ep, self.bridge.upgrade().ok().as_ref()) {
            self.active_observes
                .retain(|(endpoint, _), _| endpoint != ep);
            self.pending_by_mid.retain(|_, cmd| cmd.ep != ep);
            self.pending_by_tok.retain(|_, cmd| cmd.ep != ep);
        }
    }

    fn reap_expired(&self) {
        let now = Instant::now();
        let expired_eps: HashSet<String> = self
            .sessions_by_ep
            .iter()
            .filter(|s| now.duration_since(s.last_seen) > Duration::from_secs(s.lifetime_secs))
            .map(|s| s.key().clone())
            .collect();
        if !expired_eps.is_empty() {
            let bridge = self.bridge.upgrade().ok();
            // Downlink writers pin their session while inserting into the indexes.
            for ep in &expired_eps {
                self.remove_session_entry(ep, bridge.as_ref());
            }
            self.active_observes
                .retain(|(ep, _), _| !expired_eps.contains(ep));
        }
        let ack_ttl = Duration::from_millis(self.config.ack_timeout_ms.max(500));
        self.pending_by_mid.retain(|_, cmd| {
            !expired_eps.contains(&cmd.ep) && now.duration_since(cmd.created_at) <= ack_ttl
        });
        self.pending_by_tok.retain(|_, cmd| {
            !expired_eps.contains(&cmd.ep)
                && (cmd.is_observe || now.duration_since(cmd.created_at) <= ack_ttl)
        });
        self.guard.reap_idle_buckets();
    }

    fn shutdown_cleanup(&self) {
        let all_eps: Vec<String> = self
            .sessions_by_ep
            .iter()
            .map(|s| s.key().clone())
            .collect();
        let bridge = self.bridge.upgrade().ok();
        for ep in all_eps {
            self.remove_session_entry(&ep, bridge.as_ref());
        }
        self.active_observes.clear();
        self.pending_by_mid.clear();
        self.pending_by_tok.clear();
    }

    pub(super) async fn send(
        &self,
        peer: SocketAddr,
        pkt: &CoapPacket,
    ) -> Result<(), GatewayError> {
        send_lwm2m(&self.socket, peer, pkt, &self.stats).await
    }
}

pub(super) async fn send_lwm2m(
    socket: &UdpSocket,
    peer: SocketAddr,
    pkt: &CoapPacket,
    stats: &GatewayStats,
) -> Result<(), GatewayError> {
    let raw = encode_packet(pkt)?;
    socket.send_to(&raw, peer).await?;
    stats
        .bytes_out
        .fetch_add(raw.len() as u64, Ordering::Relaxed);
    Ok(())
}
