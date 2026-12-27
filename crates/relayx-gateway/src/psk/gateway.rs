//! NB-IoT / constrained-device TLS-PSK gateway TCP listener (`psk` gateway in `GatewayManager`).
//!
//! Wire framing:
//! 1. Server sends a 32-byte CSPRNG challenge nonce immediately upon TCP accept.
//! 2. Client sends `[u16 BE id_len][psk_identity UTF-8][32-byte RFC 8446 external PSK binder]`.
//! 3. Server verifies the identity + binder in constant time against [`PskStore`] and responds
//!    with `0x00` (authenticated) or `0x01` (rejected, closing socket).
//! 4. Post-authentication binary frames:
//!    - `0x01` (`PUBLISH`): `[0x01][u16 BE topic_len][topic][u32 BE payload_len][payload]`
//!    - `0x02` (`SUBSCRIBE`): `[0x02][u16 BE filter_len][filter][qos: 1B]`
//!    - `0x03` (`UNSUBSCRIBE`): `[0x03][u16 BE filter_len][filter]`
//!    - `0x04` (`PINGREQ`) -> server replies `0x05` (`PINGRESP`)

use super::binder::PSK_BINDER_LEN;
use super::{PskStore, MAX_PSK_ID_LEN};
use crate::bridge::{
    now_epoch_ms, try_acquire_conn_permit, BridgeHandle, GatewayBridge, GatewayClientInfo,
    GatewayError, GatewayMessage,
};
use crate::manager::GatewayStats;
use bytes::Bytes;
use dashmap::DashMap;
use relayx_proto::QoS;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// PSK gateway frame opcode: publish telemetry or receive downlink message.
pub const PSK_OP_PUBLISH: u8 = 0x01;
/// PSK gateway frame opcode: subscribe to MQTT topic filter.
pub const PSK_OP_SUBSCRIBE: u8 = 0x02;
/// PSK gateway frame opcode: unsubscribe from MQTT topic filter.
pub const PSK_OP_UNSUBSCRIBE: u8 = 0x03;
/// PSK gateway frame opcode: keepalive ping request.
pub const PSK_OP_PINGREQ: u8 = 0x04;
/// PSK gateway frame opcode: keepalive ping response.
pub const PSK_OP_PINGRESP: u8 = 0x05;

/// NB-IoT TLS-PSK gateway configuration (mirrors EMQX `emqx_psk`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PskGatewayConfig {
    /// TCP bind address (default `0.0.0.0:8884`).
    pub listen_addr: String,
    /// MQTT topic prefix applied to device publishes/subscriptions (default `"psk/"`).
    pub mountpoint: String,
    /// Optional path to a PSK CSV/JSON file loaded on gateway start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk_file: Option<String>,
    /// Separator character for CSV PSK files (`':'` by default, matching EMQX `init_file`).
    pub separator: char,
    /// Optional inline initial PSK pairs (`id -> secret` or `hex:...`) loaded into [`PskStore`].
    #[serde(default)]
    pub initial_keys: HashMap<String, String>,
    /// Maximum concurrent PSK client connections (`0` = unlimited).
    pub max_connections: usize,
    /// Idle read/handshake timeout in seconds.
    pub idle_timeout_secs: u64,
    /// Maximum frame payload size in bytes.
    pub max_payload_bytes: usize,
    /// Per-client downlink MQTT channel capacity.
    pub channel_capacity: usize,
}

impl Default for PskGatewayConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:8884".to_string(),
            mountpoint: "psk/".to_string(),
            psk_file: None,
            separator: ':',
            initial_keys: HashMap::new(),
            max_connections: 10_000,
            idle_timeout_secs: 120,
            max_payload_bytes: 65_536,
            channel_capacity: 256,
        }
    }
}

#[derive(Clone)]
struct PskShared {
    config: PskGatewayConfig,
    store: Arc<PskStore>,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
}

/// Start the NB-IoT TLS-PSK gateway listener backed by `store`.
pub async fn start_psk_gateway(
    config: PskGatewayConfig,
    store: Arc<PskStore>,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    if let Some(ref path) = config.psk_file {
        store.hot_reload_file(Path::new(path), config.separator)?;
    }
    for (id, raw_secret) in &config.initial_keys {
        store.upsert_encoded(id, raw_secret, None)?;
    }

    let listener = TcpListener::bind(&config.listen_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!("TLS-PSK NB-IoT gateway listening on {}", local_addr);

    let shared = PskShared {
        config,
        store,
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
                                handle_psk_connection(stream, peer, shared_c, shut_c).await;
                            });
                        }
                        Err(e) => {
                            shared.stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("TLS-PSK accept error: {}", e);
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
        tracing::info!("TLS-PSK gateway stopped ({})", local_addr);
    });

    Ok((local_addr, handle))
}

async fn perform_psk_handshake(
    stream: &mut TcpStream,
    peer: SocketAddr,
    shared: &PskShared,
    br: &Arc<dyn GatewayBridge>,
) -> Option<String> {
    let mut challenge = [0u8; 32];
    if getrandom::getrandom(&mut challenge).is_err() {
        shared.stats.errors.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let hs_timeout = Duration::from_secs(shared.config.idle_timeout_secs.clamp(1, 30));
    tokio::time::timeout(hs_timeout, stream.write_all(&challenge))
        .await
        .ok()
        .and_then(Result::ok)?;

    let mut id_len_buf = [0u8; 2];
    tokio::time::timeout(hs_timeout, stream.read_exact(&mut id_len_buf))
        .await
        .ok()
        .and_then(Result::ok)?;
    let id_len = usize::from(u16::from_be_bytes(id_len_buf));
    if id_len == 0 || id_len > MAX_PSK_ID_LEN {
        let _ = stream.write_all(&[0x01]).await;
        shared.stats.errors.fetch_add(1, Ordering::Relaxed);
        return None;
    }

    let mut body = vec![0u8; id_len + PSK_BINDER_LEN];
    tokio::time::timeout(hs_timeout, stream.read_exact(&mut body))
        .await
        .ok()
        .and_then(Result::ok)?;
    let Ok(psk_id) = std::str::from_utf8(&body[..id_len]) else {
        let _ = stream.write_all(&[0x01]).await;
        shared.stats.errors.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    let binder = &body[id_len..];

    let binder_ok = shared
        .store
        .verify_challenge_binder(psk_id, &challenge, binder);
    let auth_ok = binder_ok && br.authenticate(psk_id, Some(psk_id), None, peer);
    if !auth_ok {
        let _ = stream.write_all(&[0x01]).await;
        shared.stats.errors.fetch_add(1, Ordering::Relaxed);
        return None;
    }

    tokio::time::timeout(hs_timeout, stream.write_all(&[0x00]))
        .await
        .ok()
        .and_then(Result::ok)?;
    Some(psk_id.to_string())
}

async fn handle_psk_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    shared: PskShared,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(br) = shared.bridge.upgrade() else {
        return;
    };
    let psk_id = tokio::select! {
        res = perform_psk_handshake(&mut stream, peer, &shared, &br) => match res {
            Some(id) => id,
            None => return,
        },
        _ = shutdown_rx.changed() => return,
    };

    let info = GatewayClientInfo {
        client_id: psk_id.clone(),
        protocol: "psk".to_string(),
        peer_addr: peer,
        username: Some(psk_id.clone()),
        keepalive: shared.config.idle_timeout_secs.min(u16::MAX as u64) as u16,
        connected_at_ms: now_epoch_ms(),
    };
    if br.register_client(info.clone()).is_err() {
        return;
    }
    shared.clients_registry.insert(psk_id.clone(), info);
    shared.stats.on_connect();

    let (tx, mut rx) = mpsc::channel::<GatewayMessage>(shared.config.channel_capacity);
    let mut subs: HashSet<String> = HashSet::new();
    let idle = Duration::from_secs(shared.config.idle_timeout_secs.max(1));

    loop {
        let mut op = [0u8; 1];
        tokio::select! {
            read_res = tokio::time::timeout(idle, stream.read_exact(&mut op)) => {
                let Ok(Ok(_)) = read_res else { break; };
                let ok = tokio::time::timeout(
                    idle,
                    handle_psk_frame(op[0], &mut stream, &psk_id, &shared, &br, &tx, &mut subs),
                )
                .await
                .unwrap_or(false);
                if !ok {
                    break;
                }
            }
            Some(msg) = rx.recv() => {
                if !write_downlink_publish(&mut stream, &msg, &shared.stats).await {
                    break;
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    for filter in subs {
        let _ = br.unsubscribe(&filter, &psk_id);
    }
    shared.clients_registry.remove(&psk_id);
    br.unregister_client(&psk_id);
    shared.stats.on_disconnect();
}

async fn handle_psk_frame(
    op: u8,
    stream: &mut TcpStream,
    psk_id: &str,
    shared: &PskShared,
    br: &Arc<dyn GatewayBridge>,
    tx: &mpsc::Sender<GatewayMessage>,
    subs: &mut HashSet<String>,
) -> bool {
    match op {
        PSK_OP_PUBLISH => handle_uplink_publish(stream, psk_id, shared, br).await,
        PSK_OP_SUBSCRIBE => handle_subscribe(stream, psk_id, shared, br, tx, subs).await,
        PSK_OP_UNSUBSCRIBE => handle_unsubscribe(stream, psk_id, shared, br, subs).await,
        PSK_OP_PINGREQ => stream.write_all(&[PSK_OP_PINGRESP]).await.is_ok(),
        _ => {
            shared.stats.errors.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

async fn read_len_prefixed_str(stream: &mut TcpStream, max_len: usize) -> Option<String> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await.ok()?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    if len == 0 || len > max_len {
        return None;
    }
    let mut raw = vec![0u8; len];
    stream.read_exact(&mut raw).await.ok()?;
    String::from_utf8(raw).ok()
}

async fn handle_uplink_publish(
    stream: &mut TcpStream,
    psk_id: &str,
    shared: &PskShared,
    br: &Arc<dyn GatewayBridge>,
) -> bool {
    let Some(topic) = read_len_prefixed_str(stream, 1024).await else {
        shared.stats.errors.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    let mut plen_buf = [0u8; 4];
    if stream.read_exact(&mut plen_buf).await.is_err() {
        return false;
    }
    let plen = u32::from_be_bytes(plen_buf) as usize;
    if plen > shared.config.max_payload_bytes {
        shared.stats.errors.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let mut payload = vec![0u8; plen];
    if plen > 0 && stream.read_exact(&mut payload).await.is_err() {
        return false;
    }
    let full_topic = format!("{}{}", shared.config.mountpoint, topic);
    if full_topic.bytes().any(|b| b == 0 || b == b'+' || b == b'#') {
        shared.stats.errors.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    shared
        .stats
        .bytes_in
        .fetch_add((7 + topic.len() + plen) as u64, Ordering::Relaxed);
    if br
        .publish(
            &full_topic,
            Bytes::from(payload),
            QoS::AtMostOnce,
            false,
            psk_id,
        )
        .is_ok()
    {
        shared.stats.messages_in.fetch_add(1, Ordering::Relaxed);
    }
    true
}

async fn handle_subscribe(
    stream: &mut TcpStream,
    psk_id: &str,
    shared: &PskShared,
    br: &Arc<dyn GatewayBridge>,
    tx: &mpsc::Sender<GatewayMessage>,
    subs: &mut HashSet<String>,
) -> bool {
    let Some(filter) = read_len_prefixed_str(stream, 1024).await else {
        shared.stats.errors.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    let mut qos_b = [0u8; 1];
    if stream.read_exact(&mut qos_b).await.is_err() {
        return false;
    }
    let qos = match qos_b[0] {
        0 => QoS::AtMostOnce,
        1 => QoS::AtLeastOnce,
        2 => QoS::ExactlyOnce,
        _ => QoS::AtMostOnce,
    };
    let full_filter = format!("{}{}", shared.config.mountpoint, filter);
    if !subs.contains(&full_filter) && subs.len() >= 256 {
        shared.stats.errors.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    if br.subscribe(&full_filter, qos, psk_id, tx.clone()).is_ok() {
        subs.insert(full_filter);
    }
    true
}

async fn handle_unsubscribe(
    stream: &mut TcpStream,
    psk_id: &str,
    shared: &PskShared,
    br: &Arc<dyn GatewayBridge>,
    subs: &mut HashSet<String>,
) -> bool {
    let Some(filter) = read_len_prefixed_str(stream, 1024).await else {
        return false;
    };
    let full_filter = format!("{}{}", shared.config.mountpoint, filter);
    let _ = br.unsubscribe(&full_filter, psk_id);
    subs.remove(&full_filter);
    true
}

async fn write_downlink_publish(
    stream: &mut TcpStream,
    msg: &GatewayMessage,
    stats: &GatewayStats,
) -> bool {
    let topic_bytes = msg.topic.as_bytes();
    if topic_bytes.len() > u16::MAX as usize || msg.payload.len() > u32::MAX as usize {
        stats.errors.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    let mut frame = Vec::with_capacity(7 + topic_bytes.len() + msg.payload.len());
    frame.push(PSK_OP_PUBLISH);
    frame.extend_from_slice(&(topic_bytes.len() as u16).to_be_bytes());
    frame.extend_from_slice(topic_bytes);
    frame.extend_from_slice(&(msg.payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&msg.payload);
    if stream.write_all(&frame).await.is_err() {
        return false;
    }
    stats
        .bytes_out
        .fetch_add(frame.len() as u64, Ordering::Relaxed);
    stats.messages_out.fetch_add(1, Ordering::Relaxed);
    true
}
