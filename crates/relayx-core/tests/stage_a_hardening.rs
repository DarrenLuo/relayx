//! Phase 2 Stage A Production Hardening Tests:
//! 1. Slow-consumer backpressure: `max_inflight`, `max_mqueue_len`, `mqueue_store_qos0`,
//!    and EMQX-style `force_shutdown` preserving healthy subscribers.
//! 2. Graceful shutdown (`Broker::is_ready`, `Broker::begin_graceful_shutdown`) with
//!    readiness transition, connection rejection, `0x8B ServerShuttingDown`, and durable storage flush.
//! 3. Zero-downtime Hot TLS Certificate Reload (`ReloadableTlsAcceptor` + `Broker::reload_tls_certs`)
//!    including atomic rollback on invalid PEM files.

use bytes::{Bytes, BytesMut};
use relayx_core::config::ForceShutdownConfig;
use relayx_core::connection::{bind_addr, serve, serve_tls_reloadable};
use relayx_core::{Broker, BrokerConfig, ReloadableTlsAcceptor};
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, ConnectProperties, DecodeOptions,
    DisconnectPacket, MqttStr, Packet, ProtocolVersion, PubAckPacket, PublishPacket, QoS,
    ReasonCode, SubOptions, SubscribePacket,
};
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

struct TestClient<S> {
    stream: S,
    rbuf: BytesMut,
    version: ProtocolVersion,
}

impl<S: AsyncRead + AsyncWrite + Unpin> TestClient<S> {
    async fn handshake(mut stream: S, pkt: ConnectPacket) -> (Self, Packet) {
        let version = pkt.protocol_version;
        let mut wbuf = BytesMut::new();
        encode_packet(&Packet::Connect(pkt), version, &mut wbuf);
        stream.write_all(&wbuf).await.expect("write CONNECT");
        let mut c = Self {
            stream,
            rbuf: BytesMut::with_capacity(4096),
            version,
        };
        let ack = c
            .recv(Duration::from_secs(3))
            .await
            .expect("expected CONNACK");
        (c, ack)
    }

    async fn send(&mut self, pkt: Packet) {
        let mut wbuf = BytesMut::new();
        encode_packet(&pkt, self.version, &mut wbuf);
        self.stream.write_all(&wbuf).await.expect("write packet");
    }

    async fn recv(&mut self, dur: Duration) -> Option<Packet> {
        let opts = DecodeOptions {
            protocol_version: self.version,
            max_packet_size: 1024 * 1024,
        };
        tokio::time::timeout(dur, async {
            loop {
                if let Some(pkt) = decode_packet(&mut self.rbuf, opts).expect("decode packet") {
                    return Some(pkt);
                }
                let n = self.stream.read_buf(&mut self.rbuf).await.unwrap_or(0);
                if n == 0 {
                    return None;
                }
            }
        })
        .await
        .unwrap_or(None)
    }
}

fn mk_connect(
    version: ProtocolVersion,
    client_id: &str,
    clean_start: bool,
    session_expiry: Option<u32>,
) -> ConnectPacket {
    let properties = if version.is_v5() {
        session_expiry.map(|exp| {
            Box::new(ConnectProperties {
                session_expiry_interval: Some(exp),
                ..Default::default()
            })
        })
    } else {
        None
    };
    ConnectPacket {
        protocol_version: version,
        clean_start,
        keep_alive: 60,
        client_id: MqttStr::from(client_id),
        username: None,
        password: None,
        will: None,
        properties,
    }
}

async fn connect_tcp(addr: SocketAddr, pkt: ConnectPacket) -> (TestClient<TcpStream>, Packet) {
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
    let _ = stream.set_nodelay(true);
    TestClient::handshake(stream, pkt).await
}

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "relayx_stage_a_{}_{}_{}",
        prefix,
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("create temp dir");
    p
}

#[tokio::test]
async fn test_mqueue_store_qos0_max_mqueue_len_and_max_inflight() {
    verify_mqueue_drop_qos0_and_inflight_window().await;
    verify_mqueue_store_qos0_enabled().await;
}

async fn publish_offline_qos0_and_qos1_burst(addr: std::net::SocketAddr) {
    let (mut pubc, _) = connect_tcp(
        addr,
        mk_connect(ProtocolVersion::V5, "mq-pub", true, Some(0)),
    )
    .await;
    for i in 0..8u8 {
        pubc.send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: MqttStr::from("mq/test"),
            packet_id: None,
            payload: Bytes::from(format!("q0-{}", i)),
            properties: None,
        }))
        .await;
    }
    for i in 0..8u16 {
        pubc.send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: MqttStr::from("mq/test"),
            packet_id: Some(100 + i),
            payload: Bytes::from(format!("q1-{}", i)),
            properties: None,
        }))
        .await;
        assert!(matches!(
            pubc.recv(Duration::from_secs(2)).await,
            Some(Packet::PubAck(_))
        ));
    }
}

async fn verify_mqueue_drop_qos0_and_inflight_window() {
    let listener = bind_addr("127.0.0.1:0", 128).unwrap();
    let addr = listener.local_addr().unwrap();
    let broker = Broker::new(BrokerConfig {
        listen_addr: addr.to_string(),
        max_inflight: 3,
        max_mqueue_len: 5,
        mqueue_store_qos0: false,
        ..BrokerConfig::default()
    });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let b = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve(b, listener, shutdown_rx).await;
    });

    park_offline_subscriber(addr, "offline-sub-1", "mq/test", QoS::AtLeastOnce).await;
    publish_offline_qos0_and_qos1_burst(addr).await;

    let (mut sub2, ack) = connect_tcp(
        addr,
        mk_connect(ProtocolVersion::V5, "offline-sub-1", false, Some(300)),
    )
    .await;
    match ack {
        Packet::ConnAck(ca) => assert!(ca.session_present, "expected persistent session resume"),
        other => panic!("expected CONNACK, got {:?}", other),
    }

    let mut received_payloads = Vec::new();
    let mut first_batch_pids = Vec::new();
    for _ in 0..3 {
        match sub2.recv(Duration::from_secs(2)).await {
            Some(Packet::Publish(p)) => {
                assert_eq!(p.qos, QoS::AtLeastOnce);
                received_payloads.push(String::from_utf8(p.payload.to_vec()).unwrap());
                first_batch_pids.push(p.packet_id.expect("QoS 1 packet_id"));
            }
            other => panic!("expected queued QoS 1 publish, got {:?}", other),
        }
    }
    assert!(sub2.recv(Duration::from_millis(120)).await.is_none());

    for pid in first_batch_pids {
        sub2.send(Packet::PubAck(PubAckPacket {
            packet_id: pid,
            reason_code: ReasonCode::Success,
            properties: None,
        }))
        .await;
    }
    for _ in 0..2 {
        match sub2.recv(Duration::from_secs(2)).await {
            Some(Packet::Publish(p)) => {
                received_payloads.push(String::from_utf8(p.payload.to_vec()).unwrap());
                sub2.send(Packet::PubAck(PubAckPacket {
                    packet_id: p.packet_id.unwrap(),
                    reason_code: ReasonCode::Success,
                    properties: None,
                }))
                .await;
            }
            other => panic!("expected remaining queued QoS 1 publish, got {:?}", other),
        }
    }
    assert!(sub2.recv(Duration::from_millis(100)).await.is_none());
    assert_eq!(
        received_payloads,
        vec!["q1-3", "q1-4", "q1-5", "q1-6", "q1-7"]
    );
    assert!(broker.metrics.snapshot().messages_mqueue_dropped >= 11);
    let _ = shutdown_tx.send(true);
}

async fn verify_mqueue_store_qos0_enabled() {
    let listener2 = bind_addr("127.0.0.1:0", 128).unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let broker2 = Broker::new(BrokerConfig {
        listen_addr: addr2.to_string(),
        max_mqueue_len: 4,
        mqueue_store_qos0: true,
        ..BrokerConfig::default()
    });
    let (shutdown_tx2, shutdown_rx2) = watch::channel(false);
    let b2 = Arc::clone(&broker2);
    tokio::spawn(async move {
        let _ = serve(b2, listener2, shutdown_rx2).await;
    });

    park_offline_subscriber(addr2, "offline-q0", "mq/q0", QoS::AtMostOnce).await;

    let (mut p2, _) = connect_tcp(
        addr2,
        mk_connect(ProtocolVersion::V5, "mq-pub2", true, Some(0)),
    )
    .await;
    for i in 0..6u8 {
        p2.send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: MqttStr::from("mq/q0"),
            packet_id: None,
            payload: Bytes::from(format!("m-{}", i)),
            properties: None,
        }))
        .await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (mut s_q0_resume, _) = connect_tcp(
        addr2,
        mk_connect(ProtocolVersion::V5, "offline-q0", false, Some(300)),
    )
    .await;
    let mut got = Vec::new();
    for _ in 0..4 {
        match s_q0_resume.recv(Duration::from_secs(2)).await {
            Some(Packet::Publish(p)) => got.push(String::from_utf8(p.payload.to_vec()).unwrap()),
            other => panic!("expected offline QoS 0 message, got {:?}", other),
        }
    }
    assert_eq!(got, vec!["m-2", "m-3", "m-4", "m-5"]);
    assert!(
        broker2
            .metrics
            .messages_mqueue_dropped
            .load(Ordering::Relaxed)
            >= 2
    );
    let _ = shutdown_tx2.send(true);
}

async fn park_offline_subscriber(addr: std::net::SocketAddr, cid: &str, topic: &str, qos: QoS) {
    let (mut sub, _) =
        connect_tcp(addr, mk_connect(ProtocolVersion::V5, cid, true, Some(300))).await;
    sub.send(Packet::Subscribe(SubscribePacket {
        packet_id: 1,
        filters: vec![(
            MqttStr::from(topic),
            SubOptions {
                qos,
                ..Default::default()
            },
        )],
        properties: None,
    }))
    .await;
    assert!(matches!(
        sub.recv(Duration::from_secs(2)).await,
        Some(Packet::SubAck(_))
    ));
    sub.send(Packet::Disconnect(DisconnectPacket {
        reason_code: ReasonCode::Success,
        properties: None,
    }))
    .await;
    drop(sub);
    tokio::time::sleep(Duration::from_millis(80)).await;
}

async fn subscribe_tcp_qos0(
    addr: std::net::SocketAddr,
    cid: &str,
    packet_id: u16,
    topic: &str,
) -> TestClient<TcpStream> {
    let (mut sub, _) = connect_tcp(addr, mk_connect(ProtocolVersion::V5, cid, true, Some(0))).await;
    sub.send(Packet::Subscribe(SubscribePacket {
        packet_id,
        filters: vec![(MqttStr::from(topic), SubOptions::default())],
        properties: None,
    }))
    .await;
    assert!(matches!(
        sub.recv(Duration::from_secs(2)).await,
        Some(Packet::SubAck(_))
    ));
    sub
}

async fn wait_for_force_shutdown(broker: &Broker, client_id: &str) -> bool {
    for _ in 0..40 {
        if broker
            .metrics
            .clients_force_shutdown
            .load(Ordering::Relaxed)
            >= 1
            && broker.cm.get_client(client_id).is_none()
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn test_force_shutdown_stalled_consumer_preserves_healthy_subscriber() {
    let listener = bind_addr("127.0.0.1:0", 128).unwrap();
    let addr = listener.local_addr().unwrap();
    let broker = Broker::new(BrokerConfig {
        listen_addr: addr.to_string(),
        channel_capacity: 256,
        force_shutdown: ForceShutdownConfig {
            enable: true,
            max_mailbox_size: 64,
            max_heap_size: 16 * 1024,
        },
        ..BrokerConfig::default()
    });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let b = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve(b, listener, shutdown_rx).await;
    });

    let slow_sub = subscribe_tcp_qos0(addr, "stalled-sub", 1, "bp/flood").await;
    let mut fast_sub = subscribe_tcp_qos0(addr, "healthy-sub", 2, "bp/flood").await;

    let total_msgs = 400usize;
    let fast_received = Arc::new(AtomicU64::new(0));
    let fast_cnt = Arc::clone(&fast_received);
    let fast_task = tokio::spawn(async move {
        let mut count = 0usize;
        while count < total_msgs {
            match fast_sub.recv(Duration::from_secs(5)).await {
                Some(Packet::Publish(_)) => {
                    count += 1;
                    fast_cnt.fetch_add(1, Ordering::Relaxed);
                }
                _ => break,
            }
        }
        fast_sub
    });

    let payload = Bytes::from(vec![b'X'; 8 * 1024]);
    let (mut pubc, _) = connect_tcp(
        addr,
        mk_connect(ProtocolVersion::V5, "bp-pub", true, Some(0)),
    )
    .await;
    for _ in 0..total_msgs {
        pubc.send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: MqttStr::from("bp/flood"),
            packet_id: None,
            payload: payload.clone(),
            properties: None,
        }))
        .await;
    }

    assert!(wait_for_force_shutdown(&broker, "stalled-sub").await);
    assert!(broker.metrics.messages_dropped.load(Ordering::Relaxed) > 0);
    let _fast_sub_alive = fast_task.await.unwrap();
    assert_eq!(fast_received.load(Ordering::Relaxed), total_msgs as u64);
    assert!(broker.cm.get_client("healthy-sub").is_some());
    drop(slow_sub);
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_force_shutdown_heap_only_above_256kib() {
    // Regression: when max_mailbox_size=0 and max_heap_size > 256 KiB, write_high_water must
    // allow write_buf to grow up to max_heap_size so max_heap_size triggers independently.
    let listener = bind_addr("127.0.0.1:0", 128).unwrap();
    let addr = listener.local_addr().unwrap();

    let cfg = BrokerConfig {
        listen_addr: addr.to_string(),
        channel_capacity: 1024,
        force_shutdown: ForceShutdownConfig {
            enable: true,
            max_mailbox_size: 0,
            max_heap_size: 384 * 1024,
        },
        ..BrokerConfig::default()
    };

    let broker = Broker::new(cfg);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let b = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve(b, listener, shutdown_rx).await;
    });

    let (mut slow_sub, _) = connect_tcp(
        addr,
        mk_connect(ProtocolVersion::V5, "heap-stalled-sub", true, Some(0)),
    )
    .await;
    slow_sub
        .send(Packet::Subscribe(SubscribePacket {
            packet_id: 1,
            filters: vec![(MqttStr::from("bp/heap"), SubOptions::default())],
            properties: None,
        }))
        .await;
    assert!(matches!(
        slow_sub.recv(Duration::from_secs(2)).await,
        Some(Packet::SubAck(_))
    ));

    let payload = Bytes::from(vec![b'H'; 16 * 1024]);
    let (mut pubc, _) = connect_tcp(
        addr,
        mk_connect(ProtocolVersion::V5, "heap-pub", true, Some(0)),
    )
    .await;
    for _ in 0..400 {
        pubc.send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: MqttStr::from("bp/heap"),
            packet_id: None,
            payload: payload.clone(),
            properties: None,
        }))
        .await;
    }

    let mut kicked = false;
    for _ in 0..40 {
        if broker
            .metrics
            .clients_force_shutdown
            .load(Ordering::Relaxed)
            >= 1
            && broker.cm.get_client("heap-stalled-sub").is_none()
        {
            kicked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        kicked,
        "heap-only force_shutdown (>256 KiB) must disconnect stalled consumer"
    );
    drop((slow_sub, pubc));
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_graceful_shutdown_readiness_and_storage_flush() {
    let dir = temp_dir("graceful");
    let listener = bind_addr("127.0.0.1:0", 128).unwrap();
    let addr = listener.local_addr().unwrap();

    let mut cfg = BrokerConfig {
        listen_addr: addr.to_string(),
        data_dir: Some(dir.to_string_lossy().to_string()),
        ..BrokerConfig::default()
    };
    cfg.security.overload.enabled = true;
    cfg.security.overload.max_connections = 2;
    cfg.security.overload.high_watermark_pct = 50;
    cfg.security.overload.low_watermark_pct = 25;

    let broker = Broker::new(cfg.clone());
    assert!(broker.is_ready());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let b = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve(b, listener, shutdown_rx).await;
    });

    let (mut cli, _) = connect_tcp(
        addr,
        mk_connect(ProtocolVersion::V5, "graceful-cli", true, Some(600)),
    )
    .await;
    assert!(!broker.is_ready());
    broker.security.overload.set_enabled(false);
    assert!(broker.is_ready());

    seed_persistent_session_and_retained(&mut cli).await;

    broker.begin_graceful_shutdown(Duration::from_secs(3)).await;
    assert!(!broker.is_ready() && !broker.is_accepting() && broker.is_shutting_down());
    match cli.recv(Duration::from_secs(2)).await {
        Some(Packet::Disconnect(d)) => assert_eq!(d.reason_code, ReasonCode::ServerShuttingDown),
        other => panic!("expected DISCONNECT(ServerShuttingDown), got {:?}", other),
    }

    if let Ok(mut sock) = TcpStream::connect(addr).await {
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_millis(500), sock.read(&mut buf))
            .await
            .unwrap_or(Ok(0))
            .unwrap_or(0);
        assert_eq!(n, 0);
    }

    let _ = shutdown_tx.send(true);
    drop(broker);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let broker_reopen = Broker::new(BrokerConfig {
        data_dir: Some(dir.to_string_lossy().to_string()),
        ..BrokerConfig::default()
    });
    let retained = broker_reopen.retainer.match_filter("persist/retained");
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].payload.as_ref(), b"durable-val");
    assert!(broker_reopen
        .cm
        .list_all_client_ids()
        .iter()
        .any(|id| id == "graceful-cli"));
    let _ = std::fs::remove_dir_all(&dir);
}

async fn seed_persistent_session_and_retained(cli: &mut TestClient<TcpStream>) {
    cli.send(Packet::Subscribe(SubscribePacket {
        packet_id: 1,
        filters: vec![(MqttStr::from("persist/topic"), SubOptions::default())],
        properties: None,
    }))
    .await;
    assert!(matches!(
        cli.recv(Duration::from_secs(2)).await,
        Some(Packet::SubAck(_))
    ));
    cli.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtLeastOnce,
        retain: true,
        topic: MqttStr::from("persist/retained"),
        packet_id: Some(2),
        payload: Bytes::from_static(b"durable-val"),
        properties: None,
    }))
    .await;
    assert!(matches!(
        cli.recv(Duration::from_secs(2)).await,
        Some(Packet::PubAck(_))
    ));
}

fn make_insecure_tls_connector() -> tokio_rustls::TlsConnector {
    relayx_common::tls::build_tls_connector(&relayx_common::tls::ClientTlsConfig {
        insecure_skip_verify: true,
        ..relayx_common::tls::ClientTlsConfig::default()
    })
    .expect("build insecure test TLS connector")
}

async fn connect_and_read_server_cert(
    connector: &tokio_rustls::TlsConnector,
    addr: std::net::SocketAddr,
    sni: &'static str,
) -> (tokio_rustls::client::TlsStream<TcpStream>, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from(sni).unwrap(), tcp)
        .await
        .unwrap();
    let der = tls
        .get_ref()
        .1
        .peer_certificates()
        .unwrap()
        .first()
        .unwrap()
        .as_ref()
        .to_vec();
    (tls, der)
}

#[tokio::test]
async fn test_hot_tls_cert_reload_zero_downtime_and_rollback() {
    let dir = temp_dir("tls_reload");
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");

    let cert_v1 = rcgen::generate_simple_self_signed(vec!["broker-v1.local".to_string()]).unwrap();
    let der_v1 = cert_v1.cert.der().to_vec();
    std::fs::write(&cert_path, cert_v1.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_v1.key_pair.serialize_pem()).unwrap();

    let cert_v2 = rcgen::generate_simple_self_signed(vec!["broker-v2.local".to_string()]).unwrap();
    let der_v2 = cert_v2.cert.der().to_vec();
    assert_ne!(der_v1, der_v2);

    let tls_listener = bind_addr("127.0.0.1:0", 128).unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let broker = Broker::new(BrokerConfig {
        tls_listen_addr: Some(tls_addr.to_string()),
        tls_cert_path: Some(cert_path.to_string_lossy().to_string()),
        tls_key_path: Some(key_path.to_string_lossy().to_string()),
        ..BrokerConfig::default()
    });
    let reloadable = ReloadableTlsAcceptor::from_paths(
        cert_path.to_str().unwrap(),
        key_path.to_str().unwrap(),
        None,
    )
    .unwrap();
    broker.set_tls_acceptor(reloadable.clone());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let b = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve_tls_reloadable(b, tls_listener, reloadable, shutdown_rx).await;
    });

    let connector = make_insecure_tls_connector();
    let (tls1, seen_der_1) =
        connect_and_read_server_cert(&connector, tls_addr, "broker-v1.local").await;
    assert_eq!(seen_der_1, der_v1);
    let (mut cli1, _) = TestClient::handshake(
        tls1,
        mk_connect(ProtocolVersion::V5, "tls-c1", true, Some(0)),
    )
    .await;
    cli1.send(Packet::Subscribe(SubscribePacket {
        packet_id: 1,
        filters: vec![(MqttStr::from("tls/reload"), SubOptions::default())],
        properties: None,
    }))
    .await;
    assert!(matches!(
        cli1.recv(Duration::from_secs(2)).await,
        Some(Packet::SubAck(_))
    ));

    let next_cert = dir.join("server-v2.crt");
    let next_key = dir.join("server-v2.key");
    std::fs::write(&next_cert, "NOT A VALID PEM").unwrap();
    std::fs::write(&next_key, cert_v2.key_pair.serialize_pem()).unwrap();
    broker
        .update_config(serde_json::json!({
            "tls_cert_path": next_cert,
            "tls_key_path": next_key,
        }))
        .unwrap();
    assert!(broker.reload_tls_certs().is_err());
    let active = broker.get_tls_acceptor().unwrap();
    assert_eq!(active.cert_path().as_deref(), cert_path.to_str());
    assert_eq!(active.reload_count(), 0);
    let (_tls_still_v1, seen_after_failed) =
        connect_and_read_server_cert(&connector, tls_addr, "broker-v1.local").await;
    assert_eq!(seen_after_failed, der_v1);

    std::fs::write(&next_cert, cert_v2.cert.pem()).unwrap();
    assert_eq!(
        broker.reload_tls_certs().expect("valid cert V2 hot reload"),
        1
    );

    assert_eq!(active.cert_path().as_deref(), next_cert.to_str());
    let (tls2, seen_der_2) =
        connect_and_read_server_cert(&connector, tls_addr, "broker-v2.local").await;
    assert_eq!(seen_der_2, der_v2);
    let (mut cli2, _) = TestClient::handshake(
        tls2,
        mk_connect(ProtocolVersion::V5, "tls-c2", true, Some(0)),
    )
    .await;
    cli2.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtMostOnce,
        retain: false,
        topic: MqttStr::from("tls/reload"),
        packet_id: None,
        payload: Bytes::from_static(b"zero-downtime-reload"),
        properties: None,
    }))
    .await;
    match cli1.recv(Duration::from_secs(2)).await {
        Some(Packet::Publish(p)) => assert_eq!(p.payload.as_ref(), b"zero-downtime-reload"),
        other => panic!(
            "existing TLS client 1 must stay alive after hot cert reload, got {:?}",
            other
        ),
    }

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn shutdown_waits_for_connection_owner_even_after_active_count_reaches_zero() {
    let dir = temp_dir("drain-barrier");
    let broker = Broker::new(BrokerConfig {
        data_dir: Some(dir.to_string_lossy().to_string()),
        ..BrokerConfig::default()
    });
    let guard = broker.cm.begin_connection_task();
    let ds = broker.durable_sessions.as_ref().unwrap();
    let before = ds.stats().compactions_completed;
    let b = Arc::clone(&broker);
    let shutdown =
        tokio::spawn(async move { b.begin_graceful_shutdown(Duration::from_secs(4)).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!shutdown.is_finished());
    assert_eq!(ds.stats().compactions_completed, before);
    assert_eq!(
        broker
            .cm
            .wait_connection_tasks_drain(std::time::Instant::now())
            .await,
        1
    );
    drop(guard);
    shutdown.await.unwrap();
    assert_eq!(ds.stats().compactions_completed, before + 1);
    broker.shutdown_subsystems();
    assert_eq!(ds.stats().compactions_completed, before + 1);
    drop(broker);
    let _ = std::fs::remove_dir_all(dir);
}
