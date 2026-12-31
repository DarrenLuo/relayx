use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};

fn uri_path_opts(segments: &[&[u8]]) -> Vec<CoapOption> {
    segments
        .iter()
        .map(|s| CoapOption {
            number: opt::URI_PATH,
            value: Bytes::copy_from_slice(s),
        })
        .collect()
}

async fn send_and_recv_coap(client: &UdpSocket, addr: SocketAddr, pkt: &CoapPacket) -> CoapPacket {
    client
        .send_to(&encode_packet(pkt).unwrap(), addr)
        .await
        .unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    decode_packet(&buf[..n]).unwrap()
}

#[test]
fn test_coap_codec_delta_extended_options_and_payload() {
    let long_val = Bytes::from(vec![b'a'; 300]);
    let pkt = CoapPacket {
        msg_type: CoapType::Confirmable,
        code: code::POST,
        message_id: 0x1234,
        token: Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF]),
        options: vec![
            CoapOption {
                number: opt::URI_PATH,
                value: Bytes::from_static(b"ps"),
            },
            CoapOption {
                number: opt::URI_PATH,
                value: Bytes::from_static(b"sensors"),
            },
            CoapOption {
                number: opt::URI_QUERY,
                value: Bytes::from_static(b"clientid=c1"),
            },
            CoapOption {
                number: 300,
                value: long_val.clone(),
            },
            CoapOption {
                number: opt::OBSERVE,
                value: encode_uint(42),
            },
        ],
        payload: Bytes::from_static(b"{\"temp\":25.4}"),
    };

    let wire = encode_packet(&pkt).unwrap();
    let decoded = decode_packet(&wire).unwrap();

    assert_eq!(decoded.msg_type, CoapType::Confirmable);
    assert_eq!(decoded.code, code::POST);
    assert_eq!(decoded.message_id, 0x1234);
    assert_eq!(decoded.token, pkt.token);
    assert_eq!(decoded.observe_value(), Some(42));
    assert_eq!(decoded.uri_path_segments(), vec!["ps", "sensors"]);
    assert_eq!(
        decoded.uri_queries(),
        vec![("clientid".into(), "c1".into())]
    );
    assert_eq!(decoded.payload, Bytes::from_static(b"{\"temp\":25.4}"));
    assert_eq!(
        decoded
            .options
            .iter()
            .find(|o| o.number == 300)
            .unwrap()
            .value,
        long_val
    );
}

#[test]
fn test_coap_malformed_inputs_never_panic() {
    assert!(decode_packet(&[]).is_err());
    assert!(decode_packet(&[0x40, 0x01, 0x00]).is_err());
    assert!(decode_packet(&[0x80, 0x01, 0x00, 0x01]).is_err());
    assert!(decode_packet(&[0x49, 0x01, 0x00, 0x01]).is_err());
    assert!(decode_packet(&[0x40, 0x01, 0x00, 0x01, 0xFF]).is_err());
    assert!(decode_packet(&[0x40, 0x01, 0x00, 0x01, 0xF0]).is_err());
    assert!(decode_packet(&[0x40, 0x01, 0x00, 0x01, 0x0F]).is_err());
}

async fn spawn_test_coap() -> (SocketAddr, Arc<InMemoryBridge>, watch::Sender<bool>) {
    let bridge = InMemoryBridge::new();
    let (tx_shut, rx_shut) = watch::channel(false);
    let (addr, _handle) = start_coap_gateway(
        CoapConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        Arc::new(GatewayStats::default()),
        Arc::new(DashMap::new()),
        rx_shut,
    )
    .await
    .unwrap();
    (addr, bridge, tx_shut)
}

#[tokio::test]
async fn test_coap_post_publish_loopback() {
    let (addr, bridge, tx_shut) = spawn_test_coap().await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (btx, mut brx) = mpsc::channel(16);
    bridge
        .subscribe("factory/line1", QoS::AtMostOnce, "mqtt-sub", btx)
        .unwrap();

    let mut post_opts = uri_path_opts(&[b"ps", b"factory", b"line1"]);
    post_opts.push(CoapOption {
        number: opt::URI_QUERY,
        value: Bytes::from_static(b"clientid=coap-pub-1"),
    });
    let ack = send_and_recv_coap(
        &client,
        addr,
        &CoapPacket {
            msg_type: CoapType::Confirmable,
            code: code::POST,
            message_id: 100,
            token: Bytes::from_static(&[1, 2]),
            options: post_opts,
            payload: Bytes::from_static(b"rpm=1450"),
        },
    )
    .await;
    assert_eq!(ack.msg_type, CoapType::Acknowledgement);
    assert_eq!(ack.code, code::CHANGED);

    let delivered = tokio::time::timeout(Duration::from_secs(2), brx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(delivered.topic, "factory/line1");
    assert_eq!(delivered.payload, Bytes::from_static(b"rpm=1450"));
    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn test_coap_get_observe_and_deregister_loopback() {
    let (addr, bridge, tx_shut) = spawn_test_coap().await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let obs_token = Bytes::from_static(&[0xAA, 0xBB]);
    let mut obs_opts = vec![CoapOption {
        number: opt::OBSERVE,
        value: encode_uint(0),
    }];
    obs_opts.extend(uri_path_opts(&[b"ps", b"cmd", b"valve"]));
    obs_opts.push(CoapOption {
        number: opt::URI_QUERY,
        value: Bytes::from_static(b"clientid=coap-obs-1"),
    });
    let ack_obs = send_and_recv_coap(
        &client,
        addr,
        &CoapPacket {
            msg_type: CoapType::Confirmable,
            code: code::GET,
            message_id: 101,
            token: obs_token.clone(),
            options: obs_opts,
            payload: Bytes::new(),
        },
    )
    .await;
    assert_eq!(ack_obs.code, code::CONTENT);
    assert_eq!(ack_obs.observe_value(), Some(0));

    bridge
        .publish(
            "cmd/valve",
            Bytes::from_static(b"OPEN"),
            QoS::AtMostOnce,
            false,
            "core",
        )
        .unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let notif = decode_packet(&buf[..n]).unwrap();
    assert_eq!(notif.code, code::CONTENT);
    assert_eq!(notif.token, obs_token);
    assert_eq!(notif.observe_value(), Some(1));
    assert_eq!(notif.payload, Bytes::from_static(b"OPEN"));

    let mut unobs_opts = vec![CoapOption {
        number: opt::OBSERVE,
        value: encode_uint(1),
    }];
    unobs_opts.extend(uri_path_opts(&[b"ps", b"cmd", b"valve"]));
    let unobs_ack = send_and_recv_coap(
        &client,
        addr,
        &CoapPacket {
            msg_type: CoapType::Confirmable,
            code: code::GET,
            message_id: 102,
            token: obs_token,
            options: unobs_opts,
            payload: Bytes::new(),
        },
    )
    .await;
    assert_eq!(unobs_ack.code, code::CONTENT);
    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn test_coap_ping_rst_and_retained_get_loopback() {
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let (addr, _handle) = start_coap_gateway(
        CoapConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats,
        clients,
        rx_shut,
    )
    .await
    .unwrap();

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rst = send_and_recv_coap(
        &client,
        addr,
        &CoapPacket {
            msg_type: CoapType::Confirmable,
            code: code::EMPTY,
            message_id: 200,
            token: Bytes::new(),
            options: Vec::new(),
            payload: Bytes::new(),
        },
    )
    .await;
    assert_eq!(rst.msg_type, CoapType::Reset);
    assert_eq!(rst.code, code::EMPTY);
    assert_eq!(rst.message_id, 200);

    bridge
        .publish(
            "status/device1",
            Bytes::from_static(b"ONLINE"),
            QoS::AtMostOnce,
            true,
            "core",
        )
        .unwrap();
    let ret_resp = send_and_recv_coap(
        &client,
        addr,
        &CoapPacket {
            msg_type: CoapType::Confirmable,
            code: code::GET,
            message_id: 201,
            token: Bytes::from_static(&[0x77]),
            options: uri_path_opts(&[b"ps", b"status", b"device1"]),
            payload: Bytes::new(),
        },
    )
    .await;
    assert_eq!(ret_resp.code, code::CONTENT);
    assert_eq!(ret_resp.payload, Bytes::from_static(b"ONLINE"));

    let _ = tx_shut.send(true);
}

async fn confirmable_observer() -> (
    UdpSocket,
    SocketAddr,
    Arc<InMemoryBridge>,
    watch::Sender<bool>,
) {
    let bridge = InMemoryBridge::new();
    let (shutdown, rx) = watch::channel(false);
    let (addr, _) = start_coap_gateway(
        CoapConfig {
            listen_addr: "127.0.0.1:0".into(),
            notify_confirmable: true,
            ack_timeout_ms: 60,
            max_retransmit: 2,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        Arc::new(GatewayStats::default()),
        Arc::new(DashMap::new()),
        rx,
    )
    .await
    .unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut options = uri_path_opts(&[b"ps", b"sensor"]);
    options.push(CoapOption {
        number: opt::OBSERVE,
        value: encode_uint(0),
    });
    let request = CoapPacket {
        msg_type: CoapType::Confirmable,
        code: code::GET,
        message_id: 100,
        token: Bytes::from_static(b"token"),
        options,
        payload: Bytes::new(),
    };
    let ack = send_and_recv_coap(&client, addr, &request).await;
    assert_eq!(ack.observe_value(), Some(0));
    (client, addr, bridge, shutdown)
}

async fn receive_notification(client: &UdpSocket) -> CoapPacket {
    let mut buf = [0; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let pkt = decode_packet(&buf[..n]).unwrap();
    assert_eq!(pkt.msg_type, CoapType::Confirmable);
    pkt
}

async fn respond(client: &UdpSocket, addr: SocketAddr, mid: u16, msg_type: CoapType) {
    let response = CoapPacket {
        msg_type,
        code: code::EMPTY,
        message_id: mid,
        token: Bytes::new(),
        options: vec![],
        payload: Bytes::new(),
    };
    client
        .send_to(&encode_packet(&response).unwrap(), addr)
        .await
        .unwrap();
}

async fn wait_for_removal(bridge: &InMemoryBridge) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while bridge.subscription_count() != 0 || bridge.client_count() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn confirmable_retry_ack_keeps_observer_and_reset_removes_it() {
    let (client, addr, bridge, _shutdown) = confirmable_observer().await;
    bridge
        .publish(
            "sensor",
            Bytes::from_static(b"1"),
            QoS::AtMostOnce,
            false,
            "app",
        )
        .unwrap();
    let first = receive_notification(&client).await;
    let retry = receive_notification(&client).await;
    assert_eq!(retry, first);
    respond(&client, addr, retry.message_id, CoapType::Acknowledgement).await;
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(bridge.subscription_count(), 1);
    bridge
        .publish(
            "sensor",
            Bytes::from_static(b"2"),
            QoS::AtMostOnce,
            false,
            "app",
        )
        .unwrap();
    let next = receive_notification(&client).await;
    assert_ne!(next.message_id, first.message_id);
    assert_eq!(next.observe_value(), Some(2));
    respond(&client, addr, next.message_id, CoapType::Reset).await;
    wait_for_removal(&bridge).await;
}

#[tokio::test]
async fn newer_notification_supersedes_unacked_confirmable() {
    let (client, addr, bridge, _shutdown) = confirmable_observer().await;
    for payload in ["old", "new"] {
        bridge
            .publish(
                "sensor",
                Bytes::from(payload),
                QoS::AtMostOnce,
                false,
                "app",
            )
            .unwrap();
    }
    let old = receive_notification(&client).await;
    let new = receive_notification(&client).await;
    assert_ne!(old.message_id, new.message_id);
    assert_eq!(new.payload, "new");
    respond(&client, addr, old.message_id, CoapType::Acknowledgement).await;
    assert_eq!(receive_notification(&client).await, new);
    respond(&client, addr, new.message_id, CoapType::Acknowledgement).await;
}

#[tokio::test]
async fn unacked_confirmable_exhausts_retries_and_unsubscribes() {
    let (client, _, bridge, _shutdown) = confirmable_observer().await;
    bridge
        .publish(
            "sensor",
            Bytes::from_static(b"1"),
            QoS::AtMostOnce,
            false,
            "app",
        )
        .unwrap();
    let first = receive_notification(&client).await;
    for _ in 0..2 {
        assert_eq!(receive_notification(&client).await, first);
    }
    wait_for_removal(&bridge).await;
    assert_eq!(
        client.try_recv(&mut [0; 2048]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn idle_publishers_are_reaped_without_disconnecting_observers() {
    let bridge = InMemoryBridge::new();
    let mut ctx = CoapGatewayCtx {
        pending_acks: Arc::default(),
        observer_tasks: JoinSet::new(),
        socket: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
        config: CoapConfig::default(),
        bridge: BridgeHandle::from_arc(bridge.clone()),
        stats: Arc::default(),
        guard: UdpPeerGuard::new(Default::default()),
        observers: Arc::default(),
        publishers: Arc::default(),
        clients_registry: Arc::default(),
        next_mid: Arc::default(),
    };
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = client.local_addr().unwrap();
    for cid in ["old-a", "old-b", "observer", "fresh"] {
        let mut pkt = CoapPacket {
            msg_type: CoapType::Confirmable,
            code: code::POST,
            message_id: 1,
            token: Bytes::from_static(b"x"),
            options: uri_path_opts(&[b"ps", b"temp"]),
            payload: Bytes::new(),
        };
        pkt.options.push(CoapOption {
            number: opt::URI_QUERY,
            value: Bytes::from(format!("c={cid}")),
        });
        ctx.handle_packet(pkt.clone(), peer).await.unwrap();
        if cid != "fresh" {
            *ctx.publishers.get_mut(cid).unwrap() = Instant::now() - Duration::from_secs(180);
        }
        if cid == "observer" {
            pkt.code = code::GET;
            pkt.options.push(CoapOption {
                number: opt::OBSERVE,
                value: encode_uint(0),
            });
            ctx.handle_packet(pkt, peer).await.unwrap();
        }
    }
    ctx.reap_idle();
    ctx.reap_idle();
    assert_eq!(ctx.publishers.len(), 1);
    assert!(ctx.publishers.contains_key("fresh"));
    assert_eq!(ctx.clients_registry.len(), 2);
    for cid in ["observer", "fresh"] {
        assert!(ctx.clients_registry.contains_key(cid));
        assert!(bridge.clients.contains_key(cid));
    }
    assert_eq!(ctx.stats.snapshot().connections_active, 2);
    assert_eq!(bridge.client_count(), 2);
    assert_eq!(bridge.subscription_count(), 1);
    ctx.shutdown_cleanup();
    assert_eq!(bridge.client_count(), 0);
}
