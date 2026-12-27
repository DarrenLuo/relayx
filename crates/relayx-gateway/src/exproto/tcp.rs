//! ExProto TCP listener and per-connection session runtime.

use super::rpc::ExProtoRpcClient;
use super::{ExProtoCommand, ExProtoConfig, EXPROTO_CONN_SEQ};
use crate::bridge::{
    now_epoch_ms, try_acquire_conn_permit, BridgeHandle, GatewayBridge, GatewayClientInfo,
    GatewayError, GatewayMessage,
};
use crate::manager::GatewayStats;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use dashmap::DashMap;
use relayx_proto::QoS;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

#[derive(Clone)]
struct ExProtoTcpShared {
    local_addr: SocketAddr,
    config: ExProtoConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    rpc: Arc<ExProtoRpcClient>,
}

struct ExProtoTcpSession {
    conn_id: String,
    peer: SocketAddr,
    stream: TcpStream,
    br: Arc<dyn GatewayBridge>,
    client_id: String,
    registered: bool,
    tx: mpsc::Sender<GatewayMessage>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    stats: Arc<GatewayStats>,
    rpc: Arc<ExProtoRpcClient>,
    max_frame_bytes: usize,
    close_reason: String,
}

pub(super) async fn start_exproto_tcp(
    config: ExProtoConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    let listener = TcpListener::bind(&config.listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let rpc = Arc::new(ExProtoRpcClient::new(config.clone()));
    tracing::info!(
        "ExProto TCP custom-protocol gateway listening on {} -> {}",
        local_addr,
        config.handler_url
    );

    let shared = ExProtoTcpShared {
        local_addr,
        config,
        bridge,
        stats,
        clients_registry,
        rpc,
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
                                handle_exproto_tcp_conn(stream, peer, shared_c, shut_c).await;
                            });
                        }
                        Err(e) => {
                            shared.stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("ExProto TCP accept error: {}", e);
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
        tracing::info!("ExProto TCP gateway stopped ({})", local_addr);
    });

    Ok((local_addr, handle))
}

async fn handle_exproto_tcp_conn(
    stream: TcpStream,
    peer: SocketAddr,
    shared: ExProtoTcpShared,
    shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(br) = shared.bridge.upgrade() else {
        return;
    };

    let conn_id = format!(
        "exproto-tcp-{}",
        EXPROTO_CONN_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let (tx, rx) = mpsc::channel::<GatewayMessage>(shared.config.channel_capacity);
    shared.stats.on_connect();

    let mut session = ExProtoTcpSession {
        client_id: conn_id.clone(),
        conn_id,
        peer,
        stream,
        br,
        registered: false,
        tx,
        clients_registry: shared.clients_registry,
        stats: shared.stats,
        rpc: shared.rpc,
        max_frame_bytes: shared.config.max_buffer_bytes,
        close_reason: "normal".to_string(),
    };

    let created_req = serde_json::json!({
        "conn": session.conn_id,
        "conninfo": {
            "socktype": "tcp",
            "peername": peer.to_string(),
            "sockname": shared.local_addr.to_string(),
        }
    });
    match session
        .rpc
        .call("/v1/on_socket_created", "OnSocketCreated", &created_req)
        .await
    {
        Ok(resp) => {
            if !session.execute_commands(resp.commands).await {
                session.cleanup().await;
                return;
            }
        }
        Err(e) => {
            session.stats.errors.fetch_add(1, Ordering::Relaxed);
            tracing::debug!("ExProto OnSocketCreated failed: {}", e);
            session.stats.on_disconnect();
            return;
        }
    }

    session.run_loop(rx, &shared.config, shutdown_rx).await;
    session.cleanup().await;
}

impl ExProtoTcpSession {
    async fn run_loop(
        &mut self,
        mut rx: mpsc::Receiver<GatewayMessage>,
        config: &ExProtoConfig,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let buf_cap = config.max_buffer_bytes.clamp(64, 16 * 1024 * 1024);
        self.max_frame_bytes = buf_cap;
        let mut read_buf = vec![0u8; buf_cap.min(16 * 1024)];
        let idle_timeout = Duration::from_secs(config.idle_timeout_secs.max(1));

        loop {
            tokio::select! {
                res = tokio::time::timeout(idle_timeout, self.stream.read(&mut read_buf)) => {
                    if !self.handle_read_result(res, &read_buf).await {
                        break;
                    }
                }
                Some(msg) = rx.recv() => {
                    if !self.handle_downlink_message(msg).await {
                        break;
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        self.close_reason = "shutdown".into();
                        break;
                    }
                }
            }
        }
    }

    async fn handle_read_result(
        &mut self,
        res: Result<std::io::Result<usize>, tokio::time::error::Elapsed>,
        read_buf: &[u8],
    ) -> bool {
        match res {
            Ok(Ok(0)) => {
                self.close_reason = "closed_by_peer".into();
                false
            }
            Ok(Ok(n)) => {
                self.stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                let req = serde_json::json!({
                    "conn": self.conn_id,
                    "bytes_b64": BASE64.encode(&read_buf[..n]),
                });
                match self
                    .rpc
                    .call("/v1/on_received_bytes", "OnReceivedBytes", &req)
                    .await
                {
                    Ok(resp) => self.execute_commands(resp.commands).await,
                    Err(e) => {
                        self.stats.errors.fetch_add(1, Ordering::Relaxed);
                        self.close_reason = format!("handler_error: {}", e);
                        false
                    }
                }
            }
            Ok(Err(e)) => {
                self.close_reason = format!("io_error: {}", e);
                false
            }
            Err(_) => {
                self.close_reason = "idle_timeout".into();
                false
            }
        }
    }

    async fn handle_downlink_message(&mut self, msg: GatewayMessage) -> bool {
        let req = serde_json::json!({
            "conn": self.conn_id,
            "messages": [{
                "topic": msg.topic,
                "qos": msg.qos.as_u8(),
                "retain": msg.retain,
                "payload_b64": BASE64.encode(&msg.payload),
            }]
        });
        match self
            .rpc
            .call("/v1/on_received_messages", "OnReceivedMessages", &req)
            .await
        {
            Ok(resp) => self.execute_commands(resp.commands).await,
            Err(e) => {
                self.stats.errors.fetch_add(1, Ordering::Relaxed);
                tracing::debug!("ExProto OnReceivedMessages error: {}", e);
                true
            }
        }
    }

    async fn execute_commands(&mut self, commands: Vec<ExProtoCommand>) -> bool {
        for cmd in commands {
            let keep_open = match cmd {
                ExProtoCommand::Send { bytes_b64 } => self.cmd_send(&bytes_b64).await,
                ExProtoCommand::Close { reason } => {
                    self.close_reason = reason.unwrap_or_else(|| "closed_by_handler".into());
                    false
                }
                ExProtoCommand::Authenticate {
                    client_id,
                    username,
                    password,
                    keepalive,
                } => self.cmd_authenticate(client_id, username, password, keepalive),
                ExProtoCommand::Publish {
                    topic,
                    payload_b64,
                    qos,
                    retain,
                } => {
                    self.cmd_publish(&topic, &payload_b64, qos, retain);
                    true
                }
                ExProtoCommand::Subscribe { topic, qos } => {
                    self.cmd_subscribe(&topic, qos);
                    true
                }
                ExProtoCommand::Unsubscribe { topic } => {
                    let _ = self.br.unsubscribe(&topic, &self.client_id);
                    true
                }
            };
            if !keep_open {
                return false;
            }
        }
        true
    }

    async fn cmd_send(&mut self, bytes_b64: &str) -> bool {
        let Ok(raw) = BASE64.decode(bytes_b64) else {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            return true;
        };
        if raw.len() > self.max_frame_bytes {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            self.close_reason = "outbound_frame_too_large".into();
            return false;
        }
        if self.stream.write_all(&raw).await.is_err() {
            self.close_reason = "write_error".into();
            return false;
        }
        self.stats
            .bytes_out
            .fetch_add(raw.len() as u64, Ordering::Relaxed);
        self.stats.messages_out.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn cmd_authenticate(
        &mut self,
        cid: String,
        username: Option<String>,
        password: Option<String>,
        keepalive: Option<u16>,
    ) -> bool {
        if !self.br.authenticate(
            &cid,
            username.as_deref(),
            password.as_deref().map(str::as_bytes),
            self.peer,
        ) {
            self.close_reason = "auth_failed".into();
            return false;
        }
        if self.registered && self.client_id != cid {
            self.clients_registry.remove(self.client_id.as_str());
            self.br.unregister_client(&self.client_id);
        }
        self.client_id = cid.clone();
        let info = GatewayClientInfo {
            client_id: cid.clone(),
            protocol: "exproto".to_string(),
            peer_addr: self.peer,
            username,
            keepalive: keepalive.unwrap_or(60),
            connected_at_ms: now_epoch_ms(),
        };
        if self.br.register_client(info.clone()).is_err() {
            return false;
        }
        self.clients_registry.insert(cid, info);
        self.registered = true;
        true
    }

    fn cmd_publish(&self, topic: &str, payload_b64: &str, qos: u8, retain: bool) {
        let Ok(raw) = BASE64.decode(payload_b64) else {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if raw.len() > self.max_frame_bytes {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let q = QoS::from_u8(qos).unwrap_or(QoS::AtMostOnce);
        if self
            .br
            .publish(topic, Bytes::from(raw), q, retain, &self.client_id)
            .is_ok()
        {
            self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn cmd_subscribe(&mut self, topic: &str, qos: u8) {
        if !self.registered {
            let info = GatewayClientInfo {
                client_id: self.client_id.clone(),
                protocol: "exproto".to_string(),
                peer_addr: self.peer,
                username: None,
                keepalive: 60,
                connected_at_ms: now_epoch_ms(),
            };
            if self.br.register_client(info.clone()).is_ok() {
                self.clients_registry.insert(self.client_id.clone(), info);
                self.registered = true;
            }
        }
        let q = QoS::from_u8(qos).unwrap_or(QoS::AtMostOnce);
        let _ = self
            .br
            .subscribe(topic, q, &self.client_id, self.tx.clone());
    }

    async fn cleanup(&self) {
        if self.registered {
            self.clients_registry.remove(&self.client_id);
            self.br.unregister_client(&self.client_id);
        }
        self.stats.on_disconnect();
        let req = serde_json::json!({
            "conn": self.conn_id,
            "reason": self.close_reason,
        });
        let _ = self
            .rpc
            .call("/v1/on_socket_closed", "OnSocketClosed", &req)
            .await;
    }
}
