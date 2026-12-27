//! ExProto UDP listener and per-peer session runtime.

use super::rpc::ExProtoRpcClient;
use super::{ExProtoCommand, ExProtoConfig, EXPROTO_CONN_SEQ};
use crate::bridge::{
    now_epoch_ms, BridgeHandle, GatewayBridge, GatewayClientInfo, GatewayError, GatewayMessage,
};
use crate::manager::GatewayStats;
use crate::udp_guard::UdpPeerGuard;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use dashmap::DashMap;
use relayx_proto::QoS;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

struct ExProtoUdpPeer {
    conn_id: String,
    client_id: String,
    registered: bool,
    last_seen: Instant,
    tx: mpsc::Sender<GatewayMessage>,
    downlink_task: JoinHandle<()>,
}

struct ExProtoUdpCtx {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    config: ExProtoConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    rpc: Arc<ExProtoRpcClient>,
    peers: Arc<DashMap<SocketAddr, ExProtoUdpPeer>>,
    guard: Arc<UdpPeerGuard>,
    buf_cap: usize,
}

struct UdpPeerState<'a> {
    peer: SocketAddr,
    br: &'a Arc<dyn GatewayBridge>,
    client_id: &'a mut String,
    registered: &'a mut bool,
    tx: &'a mpsc::Sender<GatewayMessage>,
}

pub(super) async fn start_exproto_udp(
    config: ExProtoConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    let socket = Arc::new(UdpSocket::bind(&config.listen_addr).await?);
    let local_addr = socket.local_addr()?;
    let rpc = Arc::new(ExProtoRpcClient::new(config.clone()));
    tracing::info!(
        "ExProto UDP custom-protocol gateway listening on {} -> {}",
        local_addr,
        config.handler_url
    );

    let handle = tokio::spawn(async move {
        let guard = UdpPeerGuard::new(config.udp_guard.clone());
        let buf_cap = config.max_buffer_bytes.clamp(64, 65_535);
        let ctx = ExProtoUdpCtx {
            socket,
            local_addr,
            config,
            bridge,
            stats,
            clients_registry,
            rpc,
            peers: Arc::new(DashMap::new()),
            guard,
            buf_cap,
        };
        let mut recv_buf = vec![0u8; buf_cap];
        let mut sweep = tokio::time::interval(Duration::from_secs(15));

        loop {
            tokio::select! {
                res = ctx.socket.recv_from(&mut recv_buf) => {
                    let (n, peer) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("ExProto UDP recv error: {}", e);
                            continue;
                        }
                    };
                    if !ctx.guard.check_packet(peer.ip()) {
                        ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    ctx.stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                    ctx.handle_datagram(peer, &recv_buf[..n]).await;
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
        tracing::info!("ExProto UDP gateway stopped ({})", local_addr);
    });

    Ok((local_addr, handle))
}

impl ExProtoUdpCtx {
    async fn handle_datagram(&self, peer: SocketAddr, data: &[u8]) {
        let Ok(br) = self.bridge.upgrade() else {
            return;
        };
        let Some((conn_id, mut client_id, mut registered, tx)) =
            self.get_or_create_peer(peer).await
        else {
            return;
        };

        let bytes_req = serde_json::json!({
            "conn": conn_id,
            "bytes_b64": BASE64.encode(data),
        });
        let Ok(resp) = self
            .rpc
            .call("/v1/on_received_bytes", "OnReceivedBytes", &bytes_req)
            .await
        else {
            return;
        };

        let mut peer_state = UdpPeerState {
            peer,
            br: &br,
            client_id: &mut client_id,
            registered: &mut registered,
            tx: &tx,
        };
        let should_close = self
            .execute_udp_commands(&mut peer_state, resp.commands)
            .await;

        if let Some(mut entry) = self.peers.get_mut(&peer) {
            entry.client_id = client_id;
            entry.registered = registered;
        }
        if should_close {
            self.cleanup_peer(peer);
        }
    }

    async fn get_or_create_peer(
        &self,
        peer: SocketAddr,
    ) -> Option<(String, String, bool, mpsc::Sender<GatewayMessage>)> {
        if let Some(mut entry) = self.peers.get_mut(&peer) {
            entry.last_seen = Instant::now();
            return Some((
                entry.conn_id.clone(),
                entry.client_id.clone(),
                entry.registered,
                entry.tx.clone(),
            ));
        }

        if !self.guard.can_accept_session(self.peers.len()) {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let cid = format!(
            "exproto-udp-{}",
            EXPROTO_CONN_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let (tx, mut rx) = mpsc::channel::<GatewayMessage>(self.config.channel_capacity);
        let sock_c = Arc::clone(&self.socket);
        let rpc_c = Arc::clone(&self.rpc);
        let stats_c = Arc::clone(&self.stats);
        let conn_c = cid.clone();
        let max_b = self.buf_cap;

        let downlink_task = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                let req = serde_json::json!({
                    "conn": conn_c,
                    "messages": [{
                        "topic": msg.topic,
                        "qos": msg.qos.as_u8(),
                        "retain": msg.retain,
                        "payload_b64": BASE64.encode(&msg.payload),
                    }]
                });
                if let Ok(resp) = rpc_c
                    .call("/v1/on_received_messages", "OnReceivedMessages", &req)
                    .await
                {
                    for cmd in resp.commands {
                        if let ExProtoCommand::Send { bytes_b64 } = cmd {
                            if let Ok(raw) = BASE64.decode(&bytes_b64) {
                                if raw.len() <= max_b && sock_c.send_to(&raw, peer).await.is_ok() {
                                    stats_c
                                        .bytes_out
                                        .fetch_add(raw.len() as u64, Ordering::Relaxed);
                                    stats_c.messages_out.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
            }
        });

        self.peers.insert(
            peer,
            ExProtoUdpPeer {
                conn_id: cid.clone(),
                client_id: cid.clone(),
                registered: false,
                last_seen: Instant::now(),
                tx: tx.clone(),
                downlink_task,
            },
        );
        self.stats.on_connect();

        let created_req = serde_json::json!({
            "conn": cid,
            "conninfo": {
                "socktype": "udp",
                "peername": peer.to_string(),
                "sockname": self.local_addr.to_string(),
            }
        });
        let _ = self
            .rpc
            .call("/v1/on_socket_created", "OnSocketCreated", &created_req)
            .await;

        Some((cid.clone(), cid, false, tx))
    }

    async fn execute_udp_commands(
        &self,
        st: &mut UdpPeerState<'_>,
        commands: Vec<ExProtoCommand>,
    ) -> bool {
        for cmd in commands {
            match cmd {
                ExProtoCommand::Send { bytes_b64 } => {
                    if let Ok(raw) = BASE64.decode(&bytes_b64) {
                        if raw.len() <= self.buf_cap
                            && self.socket.send_to(&raw, st.peer).await.is_ok()
                        {
                            self.stats
                                .bytes_out
                                .fetch_add(raw.len() as u64, Ordering::Relaxed);
                            self.stats.messages_out.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                ExProtoCommand::Close { .. } => return true,
                ExProtoCommand::Authenticate {
                    client_id: cid,
                    username,
                    password,
                    keepalive,
                } => {
                    if !self.udp_authenticate(st, cid, username, password, keepalive) {
                        return true;
                    }
                }
                ExProtoCommand::Publish {
                    topic,
                    payload_b64,
                    qos,
                    retain,
                } => self.udp_publish(st, &topic, &payload_b64, qos, retain),
                ExProtoCommand::Subscribe { topic, qos } => self.udp_subscribe(st, &topic, qos),
                ExProtoCommand::Unsubscribe { topic } => {
                    let _ = st.br.unsubscribe(&topic, st.client_id);
                }
            }
        }
        false
    }

    fn udp_authenticate(
        &self,
        st: &mut UdpPeerState<'_>,
        cid: String,
        username: Option<String>,
        password: Option<String>,
        keepalive: Option<u16>,
    ) -> bool {
        if !st.br.authenticate(
            &cid,
            username.as_deref(),
            password.as_deref().map(str::as_bytes),
            st.peer,
        ) {
            return false;
        }
        if *st.registered && *st.client_id != cid {
            self.clients_registry.remove(st.client_id.as_str());
            st.br.unregister_client(st.client_id);
        }
        *st.client_id = cid.clone();
        let info = GatewayClientInfo {
            client_id: cid.clone(),
            protocol: "exproto".to_string(),
            peer_addr: st.peer,
            username,
            keepalive: keepalive.unwrap_or(60),
            connected_at_ms: now_epoch_ms(),
        };
        if st.br.register_client(info.clone()).is_ok() {
            self.clients_registry.insert(cid, info);
            *st.registered = true;
        }
        true
    }

    fn udp_publish(
        &self,
        st: &UdpPeerState<'_>,
        topic: &str,
        payload_b64: &str,
        qos: u8,
        retain: bool,
    ) {
        if let Ok(raw) = BASE64.decode(payload_b64) {
            if raw.len() <= self.buf_cap {
                let q = QoS::from_u8(qos).unwrap_or(QoS::AtMostOnce);
                if st
                    .br
                    .publish(topic, Bytes::from(raw), q, retain, st.client_id)
                    .is_ok()
                {
                    self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn udp_subscribe(&self, st: &mut UdpPeerState<'_>, topic: &str, qos: u8) {
        if !*st.registered {
            let info = GatewayClientInfo {
                client_id: st.client_id.clone(),
                protocol: "exproto".to_string(),
                peer_addr: st.peer,
                username: None,
                keepalive: 60,
                connected_at_ms: now_epoch_ms(),
            };
            if st.br.register_client(info.clone()).is_ok() {
                self.clients_registry.insert(st.client_id.clone(), info);
                *st.registered = true;
            }
        }
        let q = QoS::from_u8(qos).unwrap_or(QoS::AtMostOnce);
        let _ = st.br.subscribe(topic, q, st.client_id, st.tx.clone());
    }

    fn cleanup_peer(&self, peer: SocketAddr) {
        if let Some((_, entry)) = self.peers.remove(&peer) {
            entry.downlink_task.abort();
            if entry.registered {
                self.clients_registry.remove(&entry.client_id);
                if let Ok(br) = self.bridge.upgrade() {
                    br.unregister_client(&entry.client_id);
                }
            }
            self.stats.on_disconnect();
        }
    }

    fn reap_idle(&self) {
        let now = Instant::now();
        let ttl = Duration::from_secs(self.config.idle_timeout_secs.max(1));
        let expired: Vec<SocketAddr> = self
            .peers
            .iter()
            .filter(|e| now.duration_since(e.value().last_seen) > ttl)
            .map(|e| *e.key())
            .collect();
        for p in expired {
            self.cleanup_peer(p);
        }
        self.guard.reap_idle_buckets();
    }

    fn shutdown_cleanup(&self) {
        let all_peers: Vec<SocketAddr> = self.peers.iter().map(|e| *e.key()).collect();
        for p in all_peers {
            self.cleanup_peer(p);
        }
    }
}
