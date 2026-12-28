use super::session::QuicMqttSession;
use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};
use bytes::{Bytes, BytesMut};
use quinn::crypto::rustls::QuicClientConfig;
use relayx_common::tls::ring_provider;
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, DecodeOptions, DisconnectPacket, MqttStr, Packet,
    ProtocolVersion, PublishPacket, QoS, ReasonCode, SubOptions, SubscribePacket,
    UnsubscribePacket,
};

fn make_test_client_endpoint(
    server_cert: CertificateDer<'static>,
    enable_early_data: bool,
) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server_cert).unwrap();

    let mut client_crypto = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![b"mqtt".to_vec()];
    client_crypto.enable_early_data = enable_early_data;

    let client_cfg =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto).unwrap()));
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(client_cfg);
    ep
}

async fn client_read_packet(
    recv: &mut quinn::RecvStream,
    buf: &mut BytesMut,
    ver: ProtocolVersion,
) -> Packet {
    let opts = DecodeOptions {
        protocol_version: ver,
        max_packet_size: 1024 * 1024,
    };
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(p) = decode_packet(buf, opts).unwrap() {
            return p;
        }
        let n = tokio::time::timeout(Duration::from_secs(3), recv.read(&mut chunk))
            .await
            .unwrap()
            .unwrap()
            .expect("unexpected QUIC stream FIN");
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn client_send_packet(send: &mut quinn::SendStream, pkt: &Packet, ver: ProtocolVersion) {
    let mut out = BytesMut::new();
    encode_packet(pkt, ver, &mut out);
    send.write_all(&out).await.unwrap();
}

async fn connect_mqtt_on_stream(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    rbuf: &mut BytesMut,
    ver: ProtocolVersion,
    client_id: &str,
) {
    client_send_packet(
        send,
        &Packet::Connect(ConnectPacket {
            protocol_version: ver,
            clean_start: true,
            keep_alive: 30,
            client_id: MqttStr::from(client_id),
            username: Some(MqttStr::from("u1")),
            password: None,
            will: None,
            properties: None,
        }),
        ver,
    )
    .await;
    match client_read_packet(recv, rbuf, ver).await {
        Packet::ConnAck(ack) => assert_eq!(ack.reason_code, ReasonCode::Success),
        other => panic!("expected CONNACK, got {:?}", other),
    }
}

async fn verify_0rtt_resumption(client_ep: &quinn::Endpoint, addr: SocketAddr) {
    let connecting2 = client_ep.connect(addr, "localhost").unwrap();
    let (conn2, used_0rtt) = match connecting2.into_0rtt() {
        Ok((c, accepted)) => {
            let (mut s2, mut r2) = c.open_bi().await.unwrap();
            let mut rbuf2 = BytesMut::new();
            connect_mqtt_on_stream(
                &mut s2,
                &mut r2,
                &mut rbuf2,
                ProtocolVersion::V311,
                "quic-car-0rtt",
            )
            .await;
            assert!(accepted.await, "expected server to accept 0-RTT early data");
            (c, true)
        }
        Err(c1rtt) => (c1rtt.await.unwrap(), false),
    };
    assert!(used_0rtt, "expected TLS 1.3 0-RTT session resumption");
    conn2.close(0u32.into(), b"done");
}

async fn verify_multistream_publish(conn: &quinn::Connection, bridge: &InMemoryBridge) {
    let (btx, mut brx) = mpsc::channel(8);
    bridge
        .subscribe("vehicle/telemetry", QoS::AtLeastOnce, "cloud-sub", btx)
        .unwrap();
    let (mut dsend, mut drecv) = conn.open_bi().await.unwrap();
    let mut dbuf = BytesMut::new();
    client_send_packet(
        &mut dsend,
        &Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: MqttStr::from("vehicle/telemetry"),
            packet_id: Some(77),
            payload: Bytes::from_static(b"speed=88"),
            properties: None,
        }),
        ProtocolVersion::V5,
    )
    .await;
    match client_read_packet(&mut drecv, &mut dbuf, ProtocolVersion::V5).await {
        Packet::PubAck(pa) => assert_eq!(pa.packet_id, 77),
        other => panic!("expected PUBACK, got {:?}", other),
    }
    assert_eq!(
        brx.recv().await.unwrap().payload,
        Bytes::from_static(b"speed=88")
    );
}

#[tokio::test]
async fn test_quic_mqtt5_pubsub_multistream_and_0rtt_loopback() {
    let bridge = InMemoryBridge::new();
    let (tx_shut, rx_shut) = watch::channel(false);

    let (addr, certs, _handle) = start_quic_gateway(
        QuicConfig {
            listen_addr: "127.0.0.1:0".into(),
            enable_0rtt: true,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        Arc::new(GatewayStats::default()),
        Arc::new(DashMap::new()),
        rx_shut,
    )
    .await
    .unwrap();

    let client_ep = make_test_client_endpoint(certs[0].clone(), true);
    let conn1 = client_ep.connect(addr, "localhost").unwrap().await.unwrap();
    let (mut send1, mut recv1) = conn1.open_bi().await.unwrap();
    let mut rbuf = BytesMut::new();
    connect_mqtt_on_stream(
        &mut send1,
        &mut recv1,
        &mut rbuf,
        ProtocolVersion::V5,
        "quic-car-1",
    )
    .await;

    client_send_packet(
        &mut send1,
        &Packet::Subscribe(SubscribePacket {
            packet_id: 1,
            filters: vec![(
                MqttStr::from("vehicle/cmd/#"),
                SubOptions {
                    qos: QoS::AtLeastOnce,
                    ..Default::default()
                },
            )],
            properties: None,
        }),
        ProtocolVersion::V5,
    )
    .await;
    match client_read_packet(&mut recv1, &mut rbuf, ProtocolVersion::V5).await {
        Packet::SubAck(sa) => assert_eq!(sa.return_codes, vec![ReasonCode::GrantedQoS1]),
        other => panic!("expected SUBACK, got {:?}", other),
    }

    bridge
        .publish(
            "vehicle/cmd/horn",
            Bytes::from_static(b"BEEP"),
            QoS::AtMostOnce,
            false,
            "core",
        )
        .unwrap();
    match client_read_packet(&mut recv1, &mut rbuf, ProtocolVersion::V5).await {
        Packet::Publish(p) => assert_eq!(p.payload, Bytes::from_static(b"BEEP")),
        other => panic!("expected PUBLISH, got {:?}", other),
    }

    verify_multistream_publish(&conn1, &bridge).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    client_send_packet(
        &mut send1,
        &Packet::Disconnect(DisconnectPacket {
            reason_code: ReasonCode::Success,
            properties: None,
        }),
        ProtocolVersion::V5,
    )
    .await;
    let _ = send1.finish();
    conn1.close(0u32.into(), b"done");

    verify_0rtt_resumption(&client_ep, addr).await;
    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn test_quic_hardening_max_connections_and_replay_guard() {
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let cfg = QuicConfig {
        listen_addr: "127.0.0.1:0".into(),
        enable_0rtt: true,
        zero_rtt_qos0_only: true,
        max_idle_timeout_ms: Some(15_000),
        max_concurrent_bidi_streams: 4,
        max_connections: 1,
        ..Default::default()
    };
    assert_eq!(cfg.effective_idle_timeout_ms(), 15_000);

    let (addr, certs, _handle) =
        start_quic_gateway(cfg, BridgeHandle::from_arc(bridge), stats, clients, rx_shut)
            .await
            .unwrap();

    let client_ep1 = make_test_client_endpoint(certs[0].clone(), false);
    let client_ep2 = make_test_client_endpoint(certs[0].clone(), false);

    let conn1 = client_ep1
        .connect(addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut s1, mut r1) = conn1.open_bi().await.unwrap();
    let mut buf1 = BytesMut::new();
    connect_mqtt_on_stream(
        &mut s1,
        &mut r1,
        &mut buf1,
        ProtocolVersion::V5,
        "quic-slot-1",
    )
    .await;

    let conn2_res = tokio::time::timeout(
        Duration::from_secs(2),
        client_ep2.connect(addr, "localhost").unwrap(),
    )
    .await
    .unwrap();
    assert!(conn2_res.is_err());

    conn1.close(0u32.into(), b"bye");
    tokio::time::sleep(Duration::from_millis(80)).await;
    let conn3 = client_ep2
        .connect(addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    conn3.close(0u32.into(), b"bye");
    let _ = tx_shut.send(true);
}

async fn send_0rtt_guard_probe_packets(session: &QuicMqttSession, send: &mut quinn::SendStream) {
    assert!(
        session
            .handle_packet(
                Packet::Publish(PublishPacket {
                    dup: false,
                    qos: QoS::AtLeastOnce,
                    retain: false,
                    topic: MqttStr::from("t/1"),
                    packet_id: Some(10),
                    payload: Bytes::from_static(b"x"),
                    properties: None,
                }),
                send,
            )
            .await
    );
    assert!(
        session
            .handle_packet(
                Packet::Subscribe(SubscribePacket {
                    packet_id: 11,
                    filters: vec![(MqttStr::from("a/b"), SubOptions::default())],
                    properties: None,
                }),
                send,
            )
            .await
    );
    assert!(
        session
            .handle_packet(
                Packet::Unsubscribe(UnsubscribePacket {
                    packet_id: 12,
                    filters: vec![MqttStr::from("keep/me")],
                    properties: None,
                }),
                send,
            )
            .await
    );
    assert!(
        session
            .handle_packet(
                Packet::Publish(PublishPacket {
                    dup: false,
                    qos: QoS::AtMostOnce,
                    retain: false,
                    topic: MqttStr::from("keep/me"),
                    packet_id: None,
                    payload: Bytes::from_static(b"qos0-ok"),
                    properties: None,
                }),
                send,
            )
            .await
    );
}

#[tokio::test]
async fn test_quic_0rtt_replay_guard_rejects_unsubscribe_subscribe_and_qos1() {
    let (certs, key) = generate_self_signed_cert(&["localhost".into()]).unwrap();
    let server_cfg =
        build_quic_server_config_from(certs.clone(), key, &QuicConfig::default()).unwrap();
    let srv_ep = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = srv_ep.local_addr().unwrap();
    let cli_ep = make_test_client_endpoint(certs[0].clone(), false);

    let srv_task = tokio::spawn(async move {
        let conn = srv_ep.accept().await.unwrap().await.unwrap();
        let (mut s_send, _s_recv) = conn.accept_bi().await.unwrap();
        let br: Arc<dyn GatewayBridge> = InMemoryBridge::new();
        let stats = Arc::new(GatewayStats::default());
        let (tx, rx) = mpsc::channel(8);
        br.subscribe("keep/me", QoS::AtMostOnce, "c-0rtt", tx.clone())
            .unwrap();

        let session = QuicMqttSession {
            qos2: Default::default(),
            proto_ver: ProtocolVersion::V5,
            client_id: "c-0rtt".to_string(),
            bridge: br,
            tx,
            stats,
            handshake_confirmed: Arc::new(AtomicBool::new(false)),
            zero_rtt_qos0_only: true,
        };
        send_0rtt_guard_probe_packets(&session, &mut s_send).await;
        let _ = s_send.finish();
        (conn, rx)
    });

    let conn = cli_ep.connect(addr, "localhost").unwrap().await.unwrap();
    let (mut c_send, mut c_recv) = conn.open_bi().await.unwrap();
    c_send.write_all(&[0u8]).await.unwrap();

    let mut rbuf = BytesMut::new();
    match client_read_packet(&mut c_recv, &mut rbuf, ProtocolVersion::V5).await {
        Packet::PubAck(pa) => assert_eq!(pa.reason_code, ReasonCode::NotAuthorized),
        other => panic!("expected PubAck(NotAuthorized), got {:?}", other),
    }
    match client_read_packet(&mut c_recv, &mut rbuf, ProtocolVersion::V5).await {
        Packet::SubAck(sa) => assert_eq!(sa.return_codes, vec![ReasonCode::NotAuthorized]),
        other => panic!("expected SubAck(NotAuthorized), got {:?}", other),
    }
    match client_read_packet(&mut c_recv, &mut rbuf, ProtocolVersion::V5).await {
        Packet::UnsubAck(ua) => assert_eq!(ua.reason_codes, vec![ReasonCode::NotAuthorized]),
        other => panic!("expected UnsubAck(NotAuthorized), got {:?}", other),
    }

    let (_srv_conn, mut rx) = srv_task.await.unwrap();
    let delivered = rx
        .try_recv()
        .expect("subscription keep/me must still be active and receive qos0 publish");
    assert_eq!(delivered.payload, Bytes::from_static(b"qos0-ok"));
    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn qos2_uplink_is_shared_across_streams_and_publish_gated() {
    use relayx_proto::PubRelPacket;
    let stats = Arc::new(GatewayStats::default());
    let bridge = Arc::new(crate::stomp::tests::RejectingBridge {
        prefix: "reject",
        ..Default::default()
    });
    let (_shutdown, rx) = watch::channel(false);
    let (addr, certs, _) = start_quic_gateway(
        QuicConfig {
            listen_addr: "127.0.0.1:0".into(),
            enable_0rtt: false,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge),
        stats.clone(),
        Arc::default(),
        rx,
    )
    .await
    .unwrap();
    let endpoint = make_test_client_endpoint(certs[0].clone(), false);
    let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut buf = BytesMut::new();
    let ver = ProtocolVersion::V5;
    connect_mqtt_on_stream(&mut send, &mut recv, &mut buf, ver, "qos2-up").await;
    let (mut extra_send, mut extra_recv) = conn.open_bi().await.unwrap();
    let mut extra_buf = BytesMut::new();
    let publish = |topic: &'static str, dup| {
        Packet::Publish(PublishPacket {
            dup,
            qos: QoS::ExactlyOnce,
            retain: false,
            topic: MqttStr::from(topic),
            packet_id: Some(7),
            payload: Bytes::new(),
            properties: None,
        })
    };
    client_send_packet(&mut send, &publish("reject", false), ver).await;
    let Packet::PubRec(rec) = client_read_packet(&mut recv, &mut buf, ver).await else {
        panic!()
    };
    assert_eq!(rec.reason_code.as_u8(), 0x83);
    assert_eq!(stats.errors.load(Ordering::Relaxed), 1);
    for expected in [1, 2] {
        client_send_packet(&mut send, &publish("ok", false), ver).await;
        let Packet::PubRec(rec) = client_read_packet(&mut recv, &mut buf, ver).await else {
            panic!()
        };
        assert_eq!(rec.reason_code, ReasonCode::Success);
        client_send_packet(&mut extra_send, &publish("ok", true), ver).await;
        assert_eq!(
            client_read_packet(&mut extra_recv, &mut extra_buf, ver).await,
            Packet::PubRec(rec)
        );
        assert_eq!(stats.messages_in.load(Ordering::Relaxed), expected);
        client_send_packet(
            &mut extra_send,
            &Packet::PubRel(PubRelPacket {
                packet_id: 7,
                reason_code: ReasonCode::Success,
                properties: None,
            }),
            ver,
        )
        .await;
        assert!(
            matches!(client_read_packet(&mut extra_recv, &mut extra_buf, ver).await, Packet::PubComp(comp) if comp.packet_id == 7)
        );
    }
}

#[tokio::test]
async fn qos2_downlink_releases_until_pubcomp_or_negative_pubrec() {
    use relayx_proto::{PubCompPacket, PubRecPacket};
    let bridge = InMemoryBridge::new();
    let (_shutdown, rx) = watch::channel(false);
    let (addr, certs, _) = start_quic_gateway(
        QuicConfig {
            listen_addr: "127.0.0.1:0".into(),
            enable_0rtt: false,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        Arc::default(),
        Arc::default(),
        rx,
    )
    .await
    .unwrap();
    let endpoint = make_test_client_endpoint(certs[0].clone(), false);
    let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut buf = BytesMut::new();
    let ver = ProtocolVersion::V5;
    connect_mqtt_on_stream(&mut send, &mut recv, &mut buf, ver, "qos2-down").await;
    client_send_packet(
        &mut send,
        &Packet::Subscribe(SubscribePacket {
            packet_id: 1,
            properties: None,
            filters: vec![(
                MqttStr::from("dn"),
                SubOptions {
                    qos: QoS::ExactlyOnce,
                    ..Default::default()
                },
            )],
        }),
        ver,
    )
    .await;
    assert!(matches!(
        client_read_packet(&mut recv, &mut buf, ver).await,
        Packet::SubAck(_)
    ));
    for reject in [false, true] {
        bridge
            .publish("dn", Bytes::new(), QoS::ExactlyOnce, false, "src")
            .unwrap();
        let Packet::Publish(p) = client_read_packet(&mut recv, &mut buf, ver).await else {
            panic!()
        };
        let packet_id = p.packet_id.unwrap();
        assert_eq!(p.qos, QoS::ExactlyOnce);
        let rec = |reason_code| {
            Packet::PubRec(PubRecPacket {
                packet_id,
                reason_code,
                properties: None,
            })
        };
        if reject {
            client_send_packet(
                &mut send,
                &rec(ReasonCode::ImplementationSpecificError),
                ver,
            )
            .await;
        } else {
            for _ in 0..2 {
                client_send_packet(&mut send, &rec(ReasonCode::Success), ver).await;
                assert!(
                    matches!(client_read_packet(&mut recv, &mut buf, ver).await, Packet::PubRel(rel) if rel.packet_id == packet_id)
                );
            }
            client_send_packet(
                &mut send,
                &Packet::PubComp(PubCompPacket {
                    packet_id,
                    reason_code: ReasonCode::Success,
                    properties: None,
                }),
                ver,
            )
            .await;
        }
        client_send_packet(&mut send, &rec(ReasonCode::Success), ver).await;
        client_send_packet(&mut send, &Packet::PingReq, ver).await;
        assert_eq!(
            client_read_packet(&mut recv, &mut buf, ver).await,
            Packet::PingResp
        );
    }
}
