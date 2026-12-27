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
