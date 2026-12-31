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
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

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
    peers: DashMap<SocketAddr, ExProtoUdpPeer>,
    admission: parking_lot::Mutex<()>,
    guard: Arc<UdpPeerGuard>,
    buf_cap: usize,
}

struct UdpPeerState {
    peer: SocketAddr,
    conn_id: String,
    br: Arc<dyn GatewayBridge>,
    client_id: String,
    registered: bool,
    tx: mpsc::Sender<GatewayMessage>,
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
        let ctx = Arc::new(ExProtoUdpCtx {
            socket,
            local_addr,
            config,
            bridge,
            stats,
            clients_registry,
            rpc,
            peers: DashMap::new(),
            admission: parking_lot::Mutex::new(()),
            guard,
            buf_cap,
        });
        let mut tasks = JoinSet::new();
        let mut workers = Vec::new();
        for _ in 0..ctx.config.udp_workers.max(1) {
            let (tx, rx) = mpsc::channel(ctx.config.udp_worker_queue_capacity.max(1));
            workers.push(tx);
            tasks.spawn(Arc::clone(&ctx).run_worker(rx, shutdown_rx.clone()));
        }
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
                    let worker = &workers[worker_index(peer, workers.len())];
                    if worker.try_send((peer, Bytes::copy_from_slice(&recv_buf[..n]))).is_err() {
                        ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
                _ = sweep.tick() => {
                    ctx.reap_idle();
                }
                _ = shutdown_rx.changed() => break,
            }
        }

        drop(workers);
        while let Some(result) = tasks.join_next().await {
            result.expect("ExProto UDP worker panicked");
        }
        ctx.shutdown_cleanup();
        tracing::info!("ExProto UDP gateway stopped ({})", local_addr);
    });

    Ok((local_addr, handle))
}

fn worker_index(peer: SocketAddr, count: usize) -> usize {
    let mut hasher = DefaultHasher::new();
    peer.hash(&mut hasher);
    hasher.finish() as usize % count
}

impl ExProtoUdpCtx {
    async fn run_worker(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<(SocketAddr, Bytes)>,
        mut worker_shut: watch::Receiver<bool>,
    ) {
        loop {
            let packet = tokio::select! {
                biased;
                _ = worker_shut.changed() => break,
                packet = rx.recv() => packet,
            };
            let Some((peer, data)) = packet else { break };
            tokio::select! {
                biased;
                _ = worker_shut.changed() => break,
                () = self.handle_datagram(peer, &data) => {}
            }
        }
    }

    async fn handle_datagram(&self, peer: SocketAddr, data: &[u8]) {
        let Some(mut state) = self.get_or_create_peer(peer).await else {
            return;
        };

        let bytes_req = serde_json::json!({
            "conn": state.conn_id,
            "bytes_b64": BASE64.encode(data),
        });
        let resp = match self
            .rpc
            .call("/v1/on_received_bytes", "OnReceivedBytes", &bytes_req)
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                self.stats.errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(%err, %peer, "ExProto UDP OnReceivedBytes failed");
                return;
            }
        };

        let should_close = self.execute_udp_commands(&mut state, resp.commands).await;
        if should_close {
            self.cleanup_peer(peer);
        } else if let Some(mut entry) = self
            .peers
            .get_mut(&peer)
            .filter(|entry| entry.conn_id == state.conn_id)
        {
            entry.last_seen = Instant::now();
        }
    }

    async fn get_or_create_peer(&self, peer: SocketAddr) -> Option<UdpPeerState> {
        let br = self.bridge.upgrade().ok()?;
        if let Some(mut entry) = self.peers.get_mut(&peer) {
            entry.last_seen = Instant::now();
            return Some(UdpPeerState {
                peer,
                conn_id: entry.conn_id.clone(),
                br,
                client_id: entry.client_id.clone(),
                registered: entry.registered,
                tx: entry.tx.clone(),
            });
        }

        let (cid, tx) = self.create_peer(peer)?;
        let created_req = serde_json::json!({
            "conn": cid,
            "conninfo": {
                "socktype": "udp",
                "peername": peer.to_string(),
                "sockname": self.local_addr.to_string(),
            }
        });
        if let Err(err) = self
            .rpc
            .call("/v1/on_socket_created", "OnSocketCreated", &created_req)
            .await
        {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%err, %peer, "ExProto UDP OnSocketCreated failed");
            self.cleanup_peer(peer);
            return None;
        }

        Some(UdpPeerState {
            peer,
            conn_id: cid.clone(),
            br,
            client_id: cid,
            registered: false,
            tx,
        })
    }

    fn create_peer(&self, peer: SocketAddr) -> Option<(String, mpsc::Sender<GatewayMessage>)> {
        // Serialize admission through insertion so concurrent workers respect max_sessions.
        let _admission = self.admission.lock();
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

        Some((cid, tx))
    }

    async fn execute_udp_commands(
        &self,
        st: &mut UdpPeerState,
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
                ExProtoCommand::Subscribe { topic, qos } => {
                    if !self.udp_subscribe(st, &topic, qos) {
                        return true;
                    }
                }
                ExProtoCommand::Unsubscribe { topic } => {
                    let _ = st.br.unsubscribe(&topic, &st.client_id);
                }
            }
        }
        false
    }

    fn udp_authenticate(
        &self,
        st: &mut UdpPeerState,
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
        if st.registered && st.client_id != cid {
            self.clients_registry.remove(st.client_id.as_str());
            st.br.unregister_client(&st.client_id);
        }
        st.client_id = cid;
        self.register_udp_client(st, username, keepalive.unwrap_or(60))
    }

    fn register_udp_client(
        &self,
        st: &mut UdpPeerState,
        username: Option<String>,
        keepalive: u16,
    ) -> bool {
        let info = GatewayClientInfo {
            client_id: st.client_id.clone(),
            protocol: "exproto".to_string(),
            peer_addr: st.peer,
            username,
            keepalive,
            connected_at_ms: now_epoch_ms(),
        };
        if let Err(err) = st.br.register_client(info.clone()) {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%err, "ExProto UDP registration failed");
            return false;
        }
        self.clients_registry.insert(st.client_id.clone(), info);
        // Publish registration to the reaper before any further awaits.
        let Some(mut entry) = self
            .peers
            .get_mut(&st.peer)
            .filter(|entry| entry.conn_id == st.conn_id)
        else {
            self.clients_registry.remove(st.client_id.as_str());
            st.br.unregister_client(&st.client_id);
            return false;
        };
        entry.client_id.clone_from(&st.client_id);
        entry.registered = true;
        st.registered = true;
        true
    }

    fn udp_publish(
        &self,
        st: &UdpPeerState,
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
                    .publish(topic, Bytes::from(raw), q, retain, &st.client_id)
                    .is_ok()
                {
                    self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn udp_subscribe(&self, st: &mut UdpPeerState, topic: &str, qos: u8) -> bool {
        if !st.registered && !self.register_udp_client(st, None, 60) {
            return false;
        }
        // Pin the peer through subscription so cleanup cannot unregister it first.
        let Some(_entry) = self
            .peers
            .get(&st.peer)
            .filter(|entry| entry.conn_id == st.conn_id)
        else {
            return false;
        };
        let q = QoS::from_u8(qos).unwrap_or(QoS::AtMostOnce);
        if let Err(err) = st.br.subscribe(topic, q, &st.client_id, st.tx.clone()) {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%err, "ExProto UDP subscription failed");
            return false;
        }
        true
    }

    fn cleanup_peer(&self, peer: SocketAddr) {
        if let Some((_, entry)) = self.peers.remove(&peer) {
            self.disconnect(entry);
        }
    }

    fn disconnect(&self, entry: ExProtoUdpPeer) {
        entry.downlink_task.abort();
        if entry.registered {
            self.clients_registry.remove(&entry.client_id);
            if let Ok(br) = self.bridge.upgrade() {
                br.unregister_client(&entry.client_id);
            }
        }
        self.stats.on_disconnect();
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
            if let Some((_, entry)) = self
                .peers
                .remove_if(&p, |_, e| now.duration_since(e.last_seen) > ttl)
            {
                self.disconnect(entry);
            }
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

#[cfg(test)]
mod tests;
