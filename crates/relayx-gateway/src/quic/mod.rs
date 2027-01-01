//! MQTT 3.1.1 / 5.0 over QUIC Transport Listener (mirrors EMQX `emqx_quic_connection`).
//!
//! Default UDP port: `0.0.0.0:14567`.
//! Powered by `quinn` + `rustls` (TLS 1.3 with `ring` crypto provider) + `relayx-proto`.
//! Features:
//! - True QUIC 0-RTT early data acceptance (`max_early_data_size = u32::MAX` + `into_0rtt()`).
//! - ALPN negotiation for `mqtt`, `mqttv5`, `mqttv3.1`.
//! - Control stream plus concurrent additional bidirectional data streams sharing one session.
//! - PEM cert/key loading + `rcgen` self-signed certificate helper.

mod config;
#[cfg(feature = "quic")]
mod session;
#[cfg(all(test, feature = "quic"))]
mod tests;

#[cfg(feature = "quic")]
pub use config::{
    build_quic_server_config, build_quic_server_config_from, generate_self_signed_cert,
    load_pem_cert_and_key,
};
pub use config::{QuicConfig, QUIC_ALPN_PROTOCOLS};

use crate::bridge::{BridgeHandle, GatewayClientInfo, GatewayError};
use crate::manager::GatewayStats;
use dashmap::DashMap;
use rustls_pki_types::CertificateDer;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::task::JoinHandle;
#[cfg(feature = "quic")]
use {
    crate::bridge::{try_acquire_conn_permit, GatewayMessage},
    crate::udp_guard::UdpPeerGuard,
    session::{
        accept_control_connect, cleanup_quic, run_control_stream_loop, spawn_extra_streams_task,
        QuicMqttSession,
    },
    std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    std::time::Duration,
    tokio::sync::mpsc,
};

#[cfg(feature = "quic")]
pub(crate) static QUIC_CLIENT_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(feature = "quic")]
#[derive(Clone)]
pub(super) struct QuicGatewayShared {
    pub(super) config: QuicConfig,
    pub(super) bridge: BridgeHandle,
    pub(super) stats: Arc<GatewayStats>,
    pub(super) clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
}

/// Starting this listener requires the `quic` feature.
#[cfg(not(feature = "quic"))]
pub async fn start_quic_gateway(
    _config: QuicConfig,
    _bridge: BridgeHandle,
    _stats: Arc<GatewayStats>,
    _clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    _shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, Vec<CertificateDer<'static>>, JoinHandle<()>), GatewayError> {
    Err(GatewayError::Protocol(
        "MQTT-over-QUIC requires the `quic` feature of `relayx-gateway`".into(),
    ))
}

/// Start the MQTT-over-QUIC listener.
///
/// Returns `(local_addr, cert_chain_der, server_task_handle)` so callers & tests can
/// inspect the bound port and (for self-signed certs) trust the generated DER cert.
#[cfg(feature = "quic")]
pub async fn start_quic_gateway(
    config: QuicConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, Vec<CertificateDer<'static>>, JoinHandle<()>), GatewayError> {
    let (certs, key) = match (&config.cert_path, &config.key_path) {
        (Some(cp), Some(kp)) => load_pem_cert_and_key(cp, kp)?,
        _ => generate_self_signed_cert(&config.self_signed_hosts)?,
    };
    let certs_out = certs.clone();
    let server_config = build_quic_server_config_from(certs, key, &config)?;

    let bind_addr: SocketAddr = config
        .listen_addr
        .parse()
        .map_err(|e| GatewayError::Protocol(format!("invalid QUIC listen_addr: {}", e)))?;
    let endpoint = quinn::Endpoint::server(server_config, bind_addr)?;
    let local_addr = endpoint.local_addr()?;
    tracing::info!(
        "MQTT-over-QUIC listener started on {} (0-RTT={}, zero_rtt_qos0_only={}, max_conns={}, max_bidi={})",
        local_addr,
        config.enable_0rtt,
        config.zero_rtt_qos0_only,
        config.max_connections,
        config.max_concurrent_bidi_streams
    );

    let shared = QuicGatewayShared {
        config,
        bridge,
        stats,
        clients_registry,
    };

    let handle = tokio::spawn(async move {
        let active_conns = Arc::new(AtomicUsize::new(0));
        let guard = UdpPeerGuard::new(shared.config.udp_guard.clone());
        let mut sweep = tokio::time::interval(Duration::from_secs(30));

        loop {
            tokio::select! {
                incoming = endpoint.accept() => {
                    let Some(inc) = incoming else {
                        break;
                    };
                    if !guard.check_packet(inc.remote_address().ip()) {
                        shared.stats.errors.fetch_add(1, Ordering::Relaxed);
                        inc.refuse();
                        continue;
                    }
                    let Some(permit) = try_acquire_conn_permit(
                        &active_conns,
                        shared.config.max_connections,
                    ) else {
                        shared.stats.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            "QUIC max_connections ({}) reached; refusing {}",
                            shared.config.max_connections,
                            inc.remote_address()
                        );
                        inc.refuse();
                        continue;
                    };
                    let shared_c = shared.clone();
                    let shut_c = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_incoming_quic(inc, shared_c, shut_c).await;
                    });
                }
                _ = sweep.tick() => {
                    guard.reap_idle_buckets();
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        endpoint.close(0u32.into(), b"shutdown");
                        break;
                    }
                }
            }
        }
        tracing::info!("MQTT-over-QUIC listener stopped ({})", local_addr);
    });

    Ok((local_addr, certs_out, handle))
}

#[cfg(feature = "quic")]
async fn handle_incoming_quic(
    incoming: quinn::Incoming,
    shared: QuicGatewayShared,
    shutdown_rx: watch::Receiver<bool>,
) {
    let peer = incoming.remote_address();
    let connecting = match incoming.accept() {
        Ok(c) => c,
        Err(e) => {
            shared.stats.errors.fetch_add(1, Ordering::Relaxed);
            tracing::debug!("QUIC accept failed from {}: {}", peer, e);
            return;
        }
    };

    let handshake_confirmed = Arc::new(AtomicBool::new(false));
    let conn = if shared.config.enable_0rtt {
        match connecting.into_0rtt() {
            Ok((conn, zero_rtt_accepted)) => {
                let confirmed_c = Arc::clone(&handshake_confirmed);
                tokio::spawn(async move {
                    let accepted = zero_rtt_accepted.await;
                    confirmed_c.store(true, Ordering::Release);
                    tracing::debug!("QUIC 0-RTT handshake from {} accepted={}", peer, accepted);
                });
                conn
            }
            Err(connecting) => match connecting.await {
                Ok(c) => {
                    handshake_confirmed.store(true, Ordering::Release);
                    c
                }
                Err(e) => {
                    shared.stats.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!("QUIC 1-RTT handshake failed from {}: {}", peer, e);
                    return;
                }
            },
        }
    } else {
        match connecting.await {
            Ok(c) => {
                handshake_confirmed.store(true, Ordering::Release);
                c
            }
            Err(e) => {
                shared.stats.errors.fetch_add(1, Ordering::Relaxed);
                tracing::debug!("QUIC handshake failed from {}: {}", peer, e);
                return;
            }
        }
    };

    handle_quic_connection(conn, peer, shared, handshake_confirmed, shutdown_rx).await;
}

#[cfg(feature = "quic")]
async fn handle_quic_connection(
    conn: quinn::Connection,
    peer: SocketAddr,
    shared: QuicGatewayShared,
    handshake_confirmed: Arc<AtomicBool>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(br) = shared.bridge.upgrade() else {
        return;
    };
    let (mut ctrl_send, mut ctrl_recv) =
        match tokio::time::timeout(Duration::from_secs(15), conn.accept_bi()).await {
            Ok(Ok(pair)) => pair,
            _ => return,
        };

    let Some(accepted) =
        accept_control_connect(&mut ctrl_send, &mut ctrl_recv, peer, &shared, &br).await
    else {
        return;
    };

    let (tx, rx) = mpsc::channel::<GatewayMessage>(shared.config.channel_capacity);
    let session = QuicMqttSession {
        qos2: Default::default(),
        proto_ver: accepted.proto_ver,
        client_id: accepted.client_id.clone(),
        bridge: Arc::clone(&br),
        tx,
        stats: Arc::clone(&shared.stats),
        handshake_confirmed,
        zero_rtt_qos0_only: shared.config.zero_rtt_qos0_only,
    };

    let extra_streams_task =
        spawn_extra_streams_task(conn.clone(), session.clone(), accepted.decode_opts);

    run_control_stream_loop(
        &session,
        &mut ctrl_send,
        &mut ctrl_recv,
        accepted.read_buf,
        accepted.decode_opts,
        rx,
        shutdown_rx,
    )
    .await;

    extra_streams_task.abort();
    let _ = ctrl_send.finish();
    conn.close(0u32.into(), b"closed");
    cleanup_quic(
        &accepted.client_id,
        &shared.clients_registry,
        &br,
        &shared.stats,
    );
}
