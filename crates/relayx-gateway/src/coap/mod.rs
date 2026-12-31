//! RFC 7252 CoAP + RFC 7641 Observe UDP Gateway (mirrors EMQX `emqx_gateway_coap`).
//!
//! Default UDP port: `0.0.0.0:5683`.
//! - Full CoAP binary packet codec (`CON`, `NON`, `ACK`, `RST`, 0..8 byte token, delta-encoded
//!   options including extended 13/14 encodings, `0xFF` payload marker validation).
//! - Pub/Sub topic mapping:
//!   - `POST /ps/{topic}` or `PUT /ps/{topic}` (also `/mqtt/{topic}`) -> MQTT publish.
//!   - `GET /ps/{topic}` with `Observe=0` -> MQTT subscribe + RFC 7641 Observe notifications.
//!   - `GET /ps/{topic}` with `Observe=1` or `DELETE /ps/{topic}` or `RST` -> unsubscribe.
//!   - `GET /ps/{topic}` without `Observe` -> fetch matching retained message (`2.05` or `4.04`).

pub mod codec;
#[cfg(test)]
mod tests;

pub use codec::{
    code, decode_packet, decode_uint, encode_packet, encode_uint, opt, CoapOption, CoapPacket,
    CoapType, COAP_VERSION,
};

use crate::bridge::{now_epoch_ms, BridgeHandle, GatewayClientInfo, GatewayError, GatewayMessage};
use crate::manager::GatewayStats;
use crate::udp_guard::{UdpGuardConfig, UdpPeerGuard};
use bytes::Bytes;
use dashmap::DashMap;
use relayx_proto::QoS;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};

/// CoAP gateway configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CoapConfig {
    /// UDP bind address (default `0.0.0.0:5683`).
    pub listen_addr: String,
    /// Per-observer downlink MQTT notification channel capacity.
    pub channel_capacity: usize,
    /// Emit `CON` notifications instead of `NON` even for QoS 0 observations.
    pub notify_confirmable: bool,
    /// Initial timeout for a confirmable notification, doubled after each retry.
    pub ack_timeout_ms: u64,
    /// Number of retries after the initial confirmable notification.
    pub max_retransmit: u8,
    /// Idle publisher eviction timeout in seconds.
    pub idle_timeout_secs: u64,
    /// Per-peer UDP flood / rate-limit protection settings.
    pub udp_guard: UdpGuardConfig,
}

impl Default for CoapConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:5683".to_string(),
            channel_capacity: 256,
            notify_confirmable: false,
            ack_timeout_ms: 2_000,
            max_retransmit: 4,
            idle_timeout_secs: 120,
            udp_guard: UdpGuardConfig::default(),
        }
    }
}

struct ObserveEntry {
    client_id: String,
    topic: String,
    last_msg_id: Arc<AtomicU16>,
    task: AbortHandle,
}

type PendingAcks = DashMap<(SocketAddr, u16), oneshot::Sender<CoapType>>;

struct PendingAck<'a> {
    pending: &'a PendingAcks,
    key: (SocketAddr, u16),
}

impl Drop for PendingAck<'_> {
    fn drop(&mut self) {
        self.pending.remove(&self.key);
    }
}

struct CoapGatewayCtx {
    pending_acks: Arc<PendingAcks>,
    observer_tasks: JoinSet<(SocketAddr, Bytes)>,
    socket: Arc<UdpSocket>,
    config: CoapConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    guard: Arc<UdpPeerGuard>,
    observers: Arc<DashMap<(SocketAddr, Bytes), ObserveEntry>>,
    publishers: Arc<DashMap<String, Instant>>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    next_mid: Arc<AtomicU16>,
}

struct CoapRequestCtx {
    peer: SocketAddr,
    reply_type: CoapType,
    topic: String,
    client_id: String,
    username: Option<String>,
    qos: QoS,
    retain: bool,
}

fn extract_ps_topic(segments: &[String]) -> Option<String> {
    if segments.len() >= 2 && (segments[0] == "ps" || segments[0] == "mqtt") {
        let topic = segments[1..].join("/");
        if !topic.is_empty() {
            return Some(topic);
        }
    }
    None
}

/// Start the RFC 7252 CoAP UDP gateway.
pub async fn start_coap_gateway(
    config: CoapConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    let socket = Arc::new(UdpSocket::bind(&config.listen_addr).await?);
    let local_addr = socket.local_addr()?;
    tracing::info!("CoAP (RFC 7252) UDP gateway listening on {}", local_addr);

    let handle = tokio::spawn(async move {
        let guard = UdpPeerGuard::new(config.udp_guard.clone());
        let mut ctx = CoapGatewayCtx {
            pending_acks: Arc::new(DashMap::new()),
            observer_tasks: JoinSet::new(),
            socket,
            config,
            bridge,
            stats,
            guard,
            observers: Arc::new(DashMap::new()),
            publishers: Arc::new(DashMap::new()),
            clients_registry,
            next_mid: Arc::new(AtomicU16::new(1)),
        };
        let mut recv_buf = vec![0u8; 65_535];
        let mut sweep = tokio::time::interval(Duration::from_secs(30));

        loop {
            tokio::select! {
                res = ctx.socket.recv_from(&mut recv_buf) => {
                    let (n, peer) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("CoAP recv error: {}", e);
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
                            tracing::debug!("CoAP decode error from {}: {}", peer, e);
                            continue;
                        }
                    };

                    if let Err(e) = ctx.handle_packet(pkt, peer).await {
                        ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!("CoAP handler error for {}: {}", peer, e);
                    }
                }
                Some(result) = ctx.observer_tasks.join_next_with_id() => {
                    match result {
                        Ok((id, key)) => {
                            // A cancellation or replacement may have raced completion.
                            if ctx.observers.get(&key).is_some_and(|entry| entry.task.id() == id) {
                                ctx.remove_observer(&key);
                            }
                        }
                        Err(e) if e.is_cancelled() => {}
                        Err(e) => std::panic::resume_unwind(e.into_panic()),
                    }
                }
                _ = sweep.tick() => {
                    ctx.reap_idle();
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        ctx.shutdown_cleanup();
        tracing::info!("CoAP gateway stopped ({})", local_addr);
    });

    Ok((local_addr, handle))
}

impl CoapGatewayCtx {
    async fn handle_packet(
        &mut self,
        pkt: CoapPacket,
        peer: SocketAddr,
    ) -> Result<(), GatewayError> {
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

        if matches!(pkt.msg_type, CoapType::Acknowledgement | CoapType::Reset) {
            if let Some((_, tx)) = self.pending_acks.remove(&(peer, pkt.message_id)) {
                let _ = tx.send(pkt.msg_type);
            } else if pkt.msg_type == CoapType::Reset {
                self.handle_reset(&pkt, peer);
            }
            return Ok(());
        }

        let reply_type = match pkt.msg_type {
            CoapType::Confirmable => CoapType::Acknowledgement,
            _ => CoapType::NonConfirmable,
        };

        let segments = pkt.uri_path_segments();
        let Some(topic) = extract_ps_topic(&segments) else {
            let resp = pkt.reply(
                reply_type,
                code::NOT_FOUND,
                Bytes::from_static(b"expected /ps/{topic}"),
            );
            return self.send(peer, &resp).await;
        };

        let (req, password) = parse_request_ctx(&pkt, peer, reply_type, topic);
        let br = self.bridge.upgrade()?;
        if !br.authenticate(
            &req.client_id,
            req.username.as_deref(),
            password.as_deref(),
            peer,
        ) {
            let resp = pkt.reply(reply_type, code::UNAUTHORIZED, Bytes::new());
            return self.send(peer, &resp).await;
        }

        match pkt.code {
            code::POST | code::PUT => self.handle_publish(&pkt, req, &br).await,
            code::GET => self.handle_get(&pkt, req, &br).await,
            code::DELETE => self.handle_delete(&pkt, &req).await,
            _ => {
                let resp = pkt.reply(reply_type, code::METHOD_NOT_ALLOWED, Bytes::new());
                self.send(peer, &resp).await
            }
        }
    }

    fn handle_reset(&self, pkt: &CoapPacket, peer: SocketAddr) {
        let matching_keys: Vec<(SocketAddr, Bytes)> = self
            .observers
            .iter()
            .filter(|e| {
                e.key().0 == peer && e.value().last_msg_id.load(Ordering::Relaxed) == pkt.message_id
            })
            .map(|e| e.key().clone())
            .collect();
        for key in matching_keys {
            self.remove_observer(&key);
        }
    }

    async fn handle_publish(
        &self,
        pkt: &CoapPacket,
        req: CoapRequestCtx,
        br: &Arc<dyn crate::bridge::GatewayBridge>,
    ) -> Result<(), GatewayError> {
        if !self.clients_registry.contains_key(&req.client_id) {
            if !self.guard.can_accept_session(self.clients_registry.len()) {
                let resp = pkt.reply(
                    req.reply_type,
                    code::INTERNAL_SERVER_ERROR,
                    Bytes::from_static(b"session limit reached"),
                );
                return self.send(req.peer, &resp).await;
            }
            let info = GatewayClientInfo {
                client_id: req.client_id.clone(),
                protocol: "coap".to_string(),
                peer_addr: req.peer,
                username: req.username,
                keepalive: self.config.idle_timeout_secs as u16,
                connected_at_ms: now_epoch_ms(),
            };
            let _ = br.register_client(info.clone());
            self.clients_registry.insert(req.client_id.clone(), info);
            self.stats.on_connect();
        }
        self.publishers
            .insert(req.client_id.clone(), Instant::now());

        match br.publish(
            &req.topic,
            pkt.payload.clone(),
            req.qos,
            req.retain,
            &req.client_id,
        ) {
            Ok(()) => {
                self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
                let resp_code = if pkt.code == code::POST {
                    code::CHANGED
                } else {
                    code::CREATED
                };
                let resp = pkt.reply(req.reply_type, resp_code, Bytes::new());
                self.send(req.peer, &resp).await
            }
            Err(_) => {
                let resp = pkt.reply(
                    req.reply_type,
                    code::BAD_REQUEST,
                    Bytes::from_static(b"invalid topic"),
                );
                self.send(req.peer, &resp).await
            }
        }
    }

    async fn handle_get(
        &mut self,
        pkt: &CoapPacket,
        req: CoapRequestCtx,
        br: &Arc<dyn crate::bridge::GatewayBridge>,
    ) -> Result<(), GatewayError> {
        match pkt.observe_value() {
            Some(0) => self.handle_observe_register(pkt, req, br).await,
            Some(1) => {
                let obs_key = (req.peer, pkt.token.clone());
                self.remove_observer(&obs_key);
                let resp = pkt.reply(req.reply_type, code::CONTENT, Bytes::new());
                self.send(req.peer, &resp).await
            }
            _ => {
                let resp = if let Some(retained) = br.match_retained(&req.topic).into_iter().next()
                {
                    pkt.reply(req.reply_type, code::CONTENT, retained.payload)
                } else {
                    pkt.reply(req.reply_type, code::NOT_FOUND, Bytes::new())
                };
                self.send(req.peer, &resp).await
            }
        }
    }

    async fn handle_observe_register(
        &mut self,
        pkt: &CoapPacket,
        req: CoapRequestCtx,
        br: &Arc<dyn crate::bridge::GatewayBridge>,
    ) -> Result<(), GatewayError> {
        let obs_key = (req.peer, pkt.token.clone());
        self.remove_observer(&obs_key);

        let is_new_client = !self.clients_registry.contains_key(&req.client_id);
        if !self.guard.can_accept_session(self.observers.len()) {
            let resp = pkt.reply(
                req.reply_type,
                code::INTERNAL_SERVER_ERROR,
                Bytes::from_static(b"observer limit reached"),
            );
            return self.send(req.peer, &resp).await;
        }
        if is_new_client {
            let info = GatewayClientInfo {
                client_id: req.client_id.clone(),
                protocol: "coap".to_string(),
                peer_addr: req.peer,
                username: req.username,
                keepalive: 0,
                connected_at_ms: now_epoch_ms(),
            };
            br.register_client(info.clone())?;
            self.clients_registry.insert(req.client_id.clone(), info);
            self.stats.on_connect();
        }

        let (tx, rx) = mpsc::channel::<GatewayMessage>(self.config.channel_capacity);
        if br
            .subscribe(&req.topic, req.qos, &req.client_id, tx)
            .is_err()
        {
            if is_new_client {
                self.clients_registry.remove(&req.client_id);
                br.unregister_client(&req.client_id);
                self.stats.on_disconnect();
            }
            let resp = pkt.reply(req.reply_type, code::BAD_REQUEST, Bytes::new());
            return self.send(req.peer, &resp).await;
        }

        let initial_payload = br
            .match_retained(&req.topic)
            .into_iter()
            .next()
            .map(|m| m.payload)
            .unwrap_or_default();

        let mut resp = pkt.reply(req.reply_type, code::CONTENT, initial_payload);
        resp.options.push(CoapOption {
            number: opt::OBSERVE,
            value: encode_uint(0),
        });
        self.send(req.peer, &resp).await?;

        let last_msg_id = Arc::new(AtomicU16::new(pkt.message_id));
        let observer = Observer {
            socket: self.socket.clone(),
            stats: self.stats.clone(),
            next_mid: self.next_mid.clone(),
            last_mid: last_msg_id.clone(),
            pending_acks: self.pending_acks.clone(),
            ack_timeout: Duration::from_millis(self.config.ack_timeout_ms),
            max_retransmit: self.config.max_retransmit,
            notify_type: if self.config.notify_confirmable || req.qos != QoS::AtMostOnce {
                CoapType::Confirmable
            } else {
                CoapType::NonConfirmable
            },
        };
        let key = obs_key.clone();
        let task = self.observer_tasks.spawn(async move {
            if let Err(e) = observer.run(key.0, &key.1, rx).await {
                observer.stats.errors.fetch_add(1, Ordering::Relaxed);
                tracing::debug!("CoAP notification to {} failed: {e}", key.0);
            }
            key
        });

        self.observers.insert(
            obs_key,
            ObserveEntry {
                client_id: req.client_id,
                topic: req.topic,
                last_msg_id,
                task,
            },
        );
        Ok(())
    }

    async fn handle_delete(
        &self,
        pkt: &CoapPacket,
        req: &CoapRequestCtx,
    ) -> Result<(), GatewayError> {
        let matching_keys: Vec<(SocketAddr, Bytes)> = self
            .observers
            .iter()
            .filter(|e| e.key().0 == req.peer && e.value().topic == req.topic)
            .map(|e| e.key().clone())
            .collect();
        for key in matching_keys {
            self.remove_observer(&key);
        }
        let resp = pkt.reply(req.reply_type, code::DELETED, Bytes::new());
        self.send(req.peer, &resp).await
    }

    fn remove_observer(&self, key: &(SocketAddr, Bytes)) {
        if let Some((_, entry)) = self.observers.remove(key) {
            entry.task.abort();
            let has_other_same_topic = self
                .observers
                .iter()
                .any(|o| o.value().client_id == entry.client_id && o.value().topic == entry.topic);
            let has_other_any = self
                .observers
                .iter()
                .any(|o| o.value().client_id == entry.client_id);

            if let Ok(br) = self.bridge.upgrade() {
                if !has_other_same_topic {
                    let _ = br.unsubscribe(&entry.topic, &entry.client_id);
                }
                if !has_other_any {
                    br.unregister_client(&entry.client_id);
                }
            }
            if !has_other_any && self.clients_registry.remove(&entry.client_id).is_some() {
                self.stats.on_disconnect();
            }
        }
    }

    fn reap_idle(&self) {
        let now = Instant::now();
        let ttl = Duration::from_secs(self.config.idle_timeout_secs.max(1));
        let expired: Vec<String> = self
            .publishers
            .iter()
            .filter(|e| now.duration_since(*e.value()) > ttl)
            .map(|e| e.key().clone())
            .collect();
        if expired.is_empty() {
            self.guard.reap_idle_buckets();
            return;
        }
        let active_observers: HashSet<String> = self
            .observers
            .iter()
            .map(|entry| entry.client_id.clone())
            .collect();
        let bridge = self.bridge.upgrade().ok();
        for cid in expired {
            self.publishers.remove(&cid);
            if !active_observers.contains(&cid) && self.clients_registry.remove(&cid).is_some() {
                if let Some(br) = &bridge {
                    br.unregister_client(&cid);
                }
                self.stats.on_disconnect();
            }
        }
        self.guard.reap_idle_buckets();
    }

    fn shutdown_cleanup(&self) {
        let keys: Vec<(SocketAddr, Bytes)> =
            self.observers.iter().map(|e| e.key().clone()).collect();
        for key in keys {
            if let Some((_, entry)) = self.observers.remove(&key) {
                entry.task.abort();
                if let Ok(br) = self.bridge.upgrade() {
                    let _ = br.unsubscribe(&entry.topic, &entry.client_id);
                    br.unregister_client(&entry.client_id);
                }
                self.clients_registry.remove(&entry.client_id);
                self.stats.on_disconnect();
            }
        }
        let pub_ids: Vec<String> = self.publishers.iter().map(|e| e.key().clone()).collect();
        for cid in pub_ids {
            self.publishers.remove(&cid);
            if self.clients_registry.remove(&cid).is_some() {
                if let Ok(br) = self.bridge.upgrade() {
                    br.unregister_client(&cid);
                }
                self.stats.on_disconnect();
            }
        }
    }

    async fn send(&self, peer: SocketAddr, pkt: &CoapPacket) -> Result<(), GatewayError> {
        send_coap(&self.socket, peer, pkt, &self.stats).await
    }
}

struct Observer {
    socket: Arc<UdpSocket>,
    stats: Arc<GatewayStats>,
    next_mid: Arc<AtomicU16>,
    last_mid: Arc<AtomicU16>,
    pending_acks: Arc<PendingAcks>,
    ack_timeout: Duration,
    max_retransmit: u8,
    notify_type: CoapType,
}

impl Observer {
    async fn run(
        &self,
        peer: SocketAddr,
        token: &Bytes,
        mut rx: mpsc::Receiver<GatewayMessage>,
    ) -> Result<(), GatewayError> {
        let mut seq = 0;
        let mut next = rx.recv().await;
        'updates: while let Some(msg) = next {
            seq = (seq + 1) & 0x00ff_ffff;
            let mid = self.next_mid.fetch_add(1, Ordering::Relaxed);
            self.last_mid.store(mid, Ordering::Relaxed);
            let notif = CoapPacket {
                msg_type: self.notify_type,
                code: code::CONTENT,
                message_id: mid,
                token: token.clone(),
                options: vec![CoapOption {
                    number: opt::OBSERVE,
                    value: encode_uint(seq),
                }],
                payload: msg.payload,
            };
            if self.notify_type == CoapType::Confirmable {
                let (tx, mut ack) = oneshot::channel();
                let key = (peer, mid);
                self.pending_acks.insert(key, tx);
                let _registration = PendingAck {
                    pending: &self.pending_acks,
                    key,
                };
                let mut timeout = self.ack_timeout;
                for attempt in 0..=self.max_retransmit {
                    self.send(peer, &notif).await?;
                    tokio::select! {
                        biased;
                        result = &mut ack => match result {
                            Ok(CoapType::Acknowledgement) => break,
                            _ => return Ok(()),
                        },
                        // RFC 7641 section 4.5.2: a newer representation supersedes retries.
                        newer = rx.recv() => {
                            next = newer;
                            continue 'updates;
                        }
                        _ = tokio::time::sleep(timeout) => {
                            if attempt == self.max_retransmit {
                                return Ok(());
                            }
                            timeout = timeout.saturating_mul(2);
                        }
                    }
                }
            } else {
                self.send(peer, &notif).await?;
            }
            next = rx.recv().await;
        }
        Ok(())
    }

    async fn send(&self, peer: SocketAddr, pkt: &CoapPacket) -> Result<(), GatewayError> {
        send_coap(&self.socket, peer, pkt, &self.stats).await?;
        self.stats.messages_out.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn parse_request_ctx(
    pkt: &CoapPacket,
    peer: SocketAddr,
    reply_type: CoapType,
    topic: String,
) -> (CoapRequestCtx, Option<Vec<u8>>) {
    let mut client_id = format!("coap_{}", peer);
    let mut username: Option<String> = None;
    let mut password: Option<Vec<u8>> = None;
    let mut qos = QoS::AtMostOnce;
    let mut retain = false;

    for (k, v) in pkt.uri_queries() {
        match k.as_str() {
            "clientid" | "c" if !v.is_empty() => client_id = v,
            "username" | "u" => username = Some(v),
            "password" | "p" => password = Some(v.into_bytes()),
            "qos" => {
                qos = match v.as_str() {
                    "1" => QoS::AtLeastOnce,
                    "2" => QoS::ExactlyOnce,
                    _ => QoS::AtMostOnce,
                };
            }
            "retain" => {
                retain = v == "1" || v.eq_ignore_ascii_case("true");
            }
            _ => {}
        }
    }

    (
        CoapRequestCtx {
            peer,
            reply_type,
            topic,
            client_id,
            username,
            qos,
            retain,
        },
        password,
    )
}

async fn send_coap(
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
