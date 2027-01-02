use relayx_core::{spawn_file_transfer_reaper, Broker, ListenerKind, ListenerSpec};
use relayx_gateway::{
    CoapConfig, ExProtoConfig, Gbt32960Config, Jt808Config, LwM2mConfig, MqttSnConfig,
    NatsGatewayConfig, OcppConfig, QuicConfig, StompConfig,
};
use relayx_mgmt::{serve_mgmt_with_config, MgmtAuthConfig};
use std::sync::Arc;
use tokio::sync::watch;

/// Start cluster transport, management API, dynamic TCP/TLS/WS/WSS listeners, and protocol gateways.
pub(crate) async fn start_listeners_and_gateways(
    broker: &Arc<Broker>,
    shutdown_rx: &watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = broker.config_snapshot();

    // 1. Start Core+Replicant Cluster Engine if enabled
    if broker.cluster.config.enabled {
        broker.cluster.start(shutdown_rx.clone()).await?;
    }

    // 2. Start EMQX v5 Management REST API + Prometheus if configured
    if let Some(mgmt_addr) = cfg
        .stats_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
    {
        let auth = MgmtAuthConfig::from_env_checked()?;
        serve_mgmt_with_config(Arc::clone(broker), auth, mgmt_addr, shutdown_rx.clone()).await?;
    }

    // 3. Start default plain MQTT TCP listener via dynamic ListenerManager
    let tcp_addr = cfg.listen_addr.trim();
    if !tcp_addr.is_empty() && !tcp_addr.eq_ignore_ascii_case("none") {
        let mut tcp_spec = ListenerSpec::tcp("tcp:default", tcp_addr);
        tcp_spec.proxy_protocol = cfg.proxy_protocol;
        let tcp_info = broker.listeners.create(tcp_spec).await?;
        tracing::info!("relayx MQTT TCP listener started on {}", tcp_info.bind);
    }

    // 4. Start TLS / mTLS listener if configured
    if let Some(tls_addr) = cfg.tls_listen_addr.clone() {
        let cert = cfg
            .tls_cert_path
            .clone()
            .ok_or("TLS enabled but --tls-cert not specified")?;
        let key = cfg
            .tls_key_path
            .clone()
            .ok_or("TLS enabled but --tls-key not specified")?;
        broker
            .listeners
            .create(ListenerSpec {
                id: "ssl:default".to_string(),
                kind: ListenerKind::Tls,
                bind_addr: tls_addr,
                enabled: true,
                max_connections: 1_024_000,
                max_conn_rate: 0,
                ws_path: cfg.ws_path.clone(),
                tls_cert_path: Some(cert),
                tls_key_path: Some(key),
                tls_ca_cert_path: cfg.tls_ca_cert_path.clone(),
                proxy_protocol: cfg.proxy_protocol,
            })
            .await?;
    }

    // 5. Start WebSocket listener if configured
    if let Some(ws_addr) = cfg.ws_listen_addr.clone() {
        broker
            .listeners
            .create(ListenerSpec {
                id: "ws:default".to_string(),
                kind: ListenerKind::Ws,
                bind_addr: ws_addr,
                enabled: true,
                max_connections: 1_024_000,
                max_conn_rate: 0,
                ws_path: cfg.ws_path.clone(),
                tls_cert_path: None,
                tls_key_path: None,
                tls_ca_cert_path: None,
                proxy_protocol: cfg.proxy_protocol,
            })
            .await?;
    }

    // 6. Start WSS listener if configured
    if let Some(wss_addr) = cfg.wss_listen_addr.clone() {
        let cert = cfg
            .tls_cert_path
            .clone()
            .ok_or("WSS enabled but --tls-cert not specified")?;
        let key = cfg
            .tls_key_path
            .clone()
            .ok_or("WSS enabled but --tls-key not specified")?;
        broker
            .listeners
            .create(ListenerSpec {
                id: "wss:default".to_string(),
                kind: ListenerKind::Wss,
                bind_addr: wss_addr,
                enabled: true,
                max_connections: 1_024_000,
                max_conn_rate: 0,
                ws_path: cfg.ws_path.clone(),
                tls_cert_path: Some(cert),
                tls_key_path: Some(key),
                tls_ca_cert_path: cfg.tls_ca_cert_path.clone(),
                proxy_protocol: cfg.proxy_protocol,
            })
            .await?;
    }

    // 7. Start configured Multi-Protocol Gateways, Cluster Links & File Transfer reaper
    start_gateways(broker).await?;
    broker.start_configured_cluster_links();
    spawn_file_transfer_reaper(Arc::clone(&broker.file_transfer), shutdown_rx.clone());

    // 8. Unix SIGHUP hot TLS certificate reload handler
    spawn_sighup_handler(Arc::clone(broker), shutdown_rx.clone());

    Ok(())
}

fn log_gw(label: &str, scheme: &str, addr: impl std::fmt::Display) {
    tracing::info!("{label} gateway started on {scheme}{addr}");
}

async fn start_gateways(broker: &Arc<Broker>) -> Result<(), Box<dyn std::error::Error>> {
    start_datagram_gateways(broker).await?;
    start_stream_gateways(broker).await?;
    Ok(())
}

async fn start_datagram_gateways(broker: &Arc<Broker>) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = broker.config_snapshot();
    let gw = &cfg.gateways;
    if let Some(q) = gw.quic.clone() {
        let q: QuicConfig = q;
        let (addr, _certs) = broker.gateways.start_quic(q).await?;
        log_gw("MQTT over QUIC (0-RTT)", "udp://", addr);
    }
    if let Some(c) = gw.mqttsn.clone() {
        let c: MqttSnConfig = c;
        log_gw(
            "MQTT-SN v1.2",
            "udp://",
            broker.gateways.start_mqttsn(c).await?,
        );
    }
    if let Some(c) = gw.coap.clone() {
        let c: CoapConfig = c;
        log_gw(
            "CoAP (RFC 7252/7641)",
            "udp://",
            broker.gateways.start_coap(c).await?,
        );
    }
    if let Some(c) = gw.lwm2m.clone() {
        let c: LwM2mConfig = c;
        log_gw(
            "OMA LwM2M 1.0/1.1",
            "udp://",
            broker.gateways.start_lwm2m(c).await?,
        );
    }
    if let Some(c) = gw.exproto.clone() {
        let c: ExProtoConfig = c;
        log_gw(
            "ExProto custom-protocol",
            "",
            broker.gateways.start_exproto(c).await?,
        );
    }
    Ok(())
}

async fn start_stream_gateways(broker: &Arc<Broker>) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = broker.config_snapshot();
    let gw = &cfg.gateways;
    if let Some(c) = gw.stomp.clone() {
        let c: StompConfig = c;
        log_gw("STOMP 1.2", "tcp://", broker.gateways.start_stomp(c).await?);
    }
    if let Some(c) = gw.jt808.clone() {
        let c: Jt808Config = c;
        log_gw(
            "JT/T 808 Automotive",
            "tcp://",
            broker.gateways.start_jt808(c).await?,
        );
    }
    if let Some(c) = gw.gbt32960.clone() {
        let c: Gbt32960Config = c;
        log_gw(
            "GB/T 32960 NEV Automotive",
            "tcp://",
            broker.gateways.start_gbt32960(c).await?,
        );
    }
    if let Some(c) = gw.ocpp.clone() {
        let c: OcppConfig = c;
        log_gw(
            "OCPP 1.6J/2.0.1 EV Charger",
            "ws://",
            broker.gateways.start_ocpp(c).await?,
        );
    }
    if let Some(c) = gw.nats.clone() {
        let c: NatsGatewayConfig = c;
        log_gw(
            "NATS Server Protocol",
            "tcp://",
            broker.gateways.start_nats(c).await?,
        );
    }
    Ok(())
}

#[cfg(unix)]
fn spawn_sighup_handler(broker: Arc<Broker>, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        if let Ok(mut sighup) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        {
            loop {
                tokio::select! {
                    _ = sighup.recv() => {
                        match broker.reload_tls_certs() {
                            Ok(gen_id) => tracing::info!(generation = gen_id, "SIGHUP: TLS certificates reloaded"),
                            Err(e) => tracing::warn!("SIGHUP: TLS certificate reload failed: {}", e),
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        }
    });
}

#[cfg(not(unix))]
fn spawn_sighup_handler(_broker: Arc<Broker>, _shutdown_rx: watch::Receiver<bool>) {}

/// Wait for either `SIGINT` (`Ctrl+C`) or Unix `SIGTERM`.
pub(crate) async fn wait_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_plaintext_and_management_listeners_are_not_bound() {
        for addr in ["", "   ", " NoNe "] {
            let broker = Broker::new(relayx_core::BrokerConfig {
                listen_addr: addr.into(),
                stats_addr: Some(addr.into()),
                ..Default::default()
            });
            let (_stop, shutdown) = watch::channel(false);
            start_listeners_and_gateways(&broker, &shutdown)
                .await
                .unwrap();
            assert!(broker.listeners.get("tcp:default").is_none());
        }
    }
}
