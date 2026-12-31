use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};
use bytes::BufMut;

fn sample_registration_frame(phone: &str, seq: u16) -> Jt808Frame {
    let mut body = BytesMut::new();
    body.put_u16(31);
    body.put_u16(100);
    body.put_slice(b"EMQX\0");
    body.put_slice(b"TBOX-PRO\0\0\0\0\0\0\0\0\0\0\0\0");
    body.put_slice(b"DEV0001");
    body.put_u8(1);
    body.put_slice(b"SH-A12345");
    Jt808Frame {
        msg_id: msg_id::TERMINAL_REGISTER,
        phone: phone.into(),
        seq,
        is_v2019: false,
        protocol_version: 0,
        subpackage: None,
        body: body.freeze(),
    }
}

fn sample_location_frame(phone: &str, seq: u16) -> Jt808Frame {
    let mut body = BytesMut::new();
    body.put_u32(0);
    body.put_u32(0x0000_0002);
    body.put_u32(31_230_416);
    body.put_u32(121_473_701);
    body.put_u16(15);
    body.put_u16(625);
    body.put_u16(90);
    body.put_slice(&[0x26, 0x12, 0x25, 0x19, 0x30, 0x00]);
    Jt808Frame {
        msg_id: msg_id::LOCATION_REPORT,
        phone: phone.into(),
        seq,
        is_v2019: false,
        protocol_version: 0,
        subpackage: None,
        body: body.freeze(),
    }
}

async fn read_next_jt808(sock: &mut TcpStream, rbuf: &mut BytesMut) -> Jt808Frame {
    loop {
        if let Some(f) = extract_frame(rbuf).unwrap() {
            return f;
        }
        let n = tokio::time::timeout(Duration::from_secs(2), sock.read_buf(rbuf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "unexpected EOF waiting for JT808 frame");
    }
}

#[test]
fn test_jt808_escaping_bcc_and_frame_roundtrip() {
    let body = Bytes::from_static(&[0x01, 0x7E, 0x7D, 0x02, 0x7D, 0x7E]);
    let frame = Jt808Frame {
        msg_id: msg_id::TERMINAL_AUTH,
        phone: "013800138000".into(),
        seq: 0x007E,
        is_v2019: false,
        protocol_version: 0,
        subpackage: None,
        body,
    };

    let wire = encode_frame(&frame).unwrap();
    assert_eq!(wire[0], FRAME_DELIMITER);
    assert_eq!(wire[wire.len() - 1], FRAME_DELIMITER);
    assert!(!wire[1..wire.len() - 1].contains(&FRAME_DELIMITER));
    assert_eq!(decode_frame(&wire).unwrap(), frame);

    let mut bad = wire.to_vec();
    bad[2] ^= 0xFF;
    assert!(decode_frame(&bad).is_err());
}

#[test]
fn test_jt808_2019_and_malformed_inputs() {
    let frame19 = Jt808Frame {
        msg_id: msg_id::TERMINAL_HEARTBEAT,
        phone: "00000000013800138000".into(),
        seq: 9,
        is_v2019: true,
        protocol_version: 1,
        subpackage: Some((2, 1)),
        body: Bytes::new(),
    };
    let wire = encode_frame(&frame19).unwrap();
    assert_eq!(decode_frame(&wire).unwrap(), frame19);

    assert!(decode_frame(&[]).is_err());
    assert!(decode_frame(&[0x7E, 0x7E]).is_err());
    assert!(decode_frame(&[0x7E, 0x7D, 0x03, 0x7E]).is_err());
    assert!(decode_frame(&[0x7E, 0x7D, 0x7E]).is_err());
}

#[tokio::test]
async fn test_jt808_registration_heartbeat_location_and_downlink() {
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let (addr, _handle) = start_jt808_gateway(
        Jt808Config {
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

    let (btx, mut brx) = mpsc::channel(16);
    bridge
        .subscribe("jt808/013800138000/up/#", QoS::AtMostOnce, "fleet-app", btx)
        .unwrap();

    let mut sock = TcpStream::connect(addr).await.unwrap();
    let mut rbuf = BytesMut::new();

    sock.write_all(&encode_frame(&sample_registration_frame("013800138000", 1)).unwrap())
        .await
        .unwrap();
    let reg_resp = read_next_jt808(&mut sock, &mut rbuf).await;
    assert_eq!(reg_resp.msg_id, msg_id::TERMINAL_REGISTER_RESP);
    assert_eq!(&reg_resp.body[3..], b"AUTH_013800138000");
    let m1 = tokio::time::timeout(Duration::from_secs(2), brx.recv())
        .await
        .unwrap()
        .unwrap();
    let v1: serde_json::Value = serde_json::from_slice(&m1.payload).unwrap();
    assert_eq!(v1["registration"]["plate_no"], "SH-A12345");

    let hb = Jt808Frame {
        msg_id: msg_id::TERMINAL_HEARTBEAT,
        phone: "013800138000".into(),
        seq: 2,
        is_v2019: false,
        protocol_version: 0,
        subpackage: None,
        body: Bytes::new(),
    };
    sock.write_all(&encode_frame(&hb).unwrap()).await.unwrap();
    let hb_resp = read_next_jt808(&mut sock, &mut rbuf).await;
    assert_eq!(hb_resp.msg_id, msg_id::PLATFORM_GENERAL_RESP);
    assert_eq!(
        brx.recv().await.unwrap().topic,
        "jt808/013800138000/up/0002"
    );

    sock.write_all(&encode_frame(&sample_location_frame("013800138000", 3)).unwrap())
        .await
        .unwrap();
    let loc_resp = read_next_jt808(&mut sock, &mut rbuf).await;
    assert_eq!(loc_resp.msg_id, msg_id::PLATFORM_GENERAL_RESP);
    let m3 = brx.recv().await.unwrap();
    let v3: serde_json::Value = serde_json::from_slice(&m3.payload).unwrap();
    assert!((v3["location"]["latitude"].as_f64().unwrap() - 31.230416).abs() < 1e-6);
    assert_eq!(v3["location"]["timestamp"], "2026-12-25 19:30:00");

    bridge
        .publish(
            "jt808/013800138000/dn/8300",
            Bytes::from_static(b"\x01SLOW DOWN"),
            QoS::AtMostOnce,
            false,
            "dispatch",
        )
        .unwrap();
    let dn = read_next_jt808(&mut sock, &mut rbuf).await;
    assert_eq!(dn.msg_id, 0x8300);
    assert_eq!(dn.body, Bytes::from_static(b"\x01SLOW DOWN"));

    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn failed_uplink_reports_failure_to_vehicle() {
    let stats = Arc::new(GatewayStats::default());
    let (_shutdown, rx) = watch::channel(false);
    let (addr, _) = start_jt808_gateway(
        Jt808Config {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        BridgeHandle::from_arc(Arc::new(crate::stomp::tests::RejectingBridge::default())),
        stats.clone(),
        Arc::default(),
        rx,
    )
    .await
    .unwrap();
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let mut buf = BytesMut::new();
    let registration = sample_registration_frame("013800138000", 2);
    sock.write_all(&encode_frame(&registration).unwrap())
        .await
        .unwrap();
    let reply = read_next_jt808(&mut sock, &mut buf).await;
    assert_eq!(reply.msg_id, msg_id::TERMINAL_REGISTER_RESP);
    assert_eq!(&reply.body[2..], &[0x04]);
    for id in [msg_id::LOCATION_REPORT, 0x0704, 0x0900] {
        let mut frame = sample_location_frame("013800138000", 3);
        frame.msg_id = id;
        sock.write_all(&encode_frame(&frame).unwrap())
            .await
            .unwrap();
        let reply = read_next_jt808(&mut sock, &mut buf).await;
        assert_eq!(reply.msg_id, msg_id::PLATFORM_GENERAL_RESP);
        assert_eq!(reply.body[4], 0x01);
    }
    assert_eq!(stats.errors.load(Ordering::Relaxed), 4);
    assert_eq!(stats.messages_in.load(Ordering::Relaxed), 0);
}

async fn test_gateway(
    max_connections: usize,
    idle_timeout_secs: u64,
) -> (
    SocketAddr,
    Arc<InMemoryBridge>,
    Arc<GatewayStats>,
    watch::Sender<bool>,
) {
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let (shutdown, rx) = watch::channel(false);
    let (addr, _) = start_jt808_gateway(
        Jt808Config {
            listen_addr: "127.0.0.1:0".into(),
            max_connections,
            idle_timeout_secs,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats.clone(),
        Arc::default(),
        rx,
    )
    .await
    .unwrap();
    (addr, bridge, stats, shutdown)
}

async fn register_vehicle(addr: SocketAddr) -> TcpStream {
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let frame = sample_registration_frame("013800138000", 1);
    sock.write_all(&encode_frame(&frame).unwrap())
        .await
        .unwrap();
    let reply = read_next_jt808(&mut sock, &mut BytesMut::new()).await;
    assert_eq!(reply.msg_id, msg_id::TERMINAL_REGISTER_RESP);
    assert_eq!(reply.body[2], 0);
    sock
}

#[tokio::test]
async fn connection_limit_includes_pending_registrations() {
    let (addr, _, stats, _shutdown) = test_gateway(1, 300).await;
    let _first = TcpStream::connect(addr).await.unwrap();
    let mut second = TcpStream::connect(addr).await.unwrap();
    let read = timeout(Duration::from_secs(2), second.read_u8())
        .await
        .unwrap();
    assert!(read.is_err());
    assert_eq!(stats.errors.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn cross_phone_frame_fails_and_closes_without_publication() {
    let (addr, bridge, stats, _shutdown) = test_gateway(0, 300).await;
    let mut sock = register_vehicle(addr).await;
    let (tx, mut rx) = mpsc::channel(1);
    bridge
        .subscribe("jt808/+/up/#", QoS::AtMostOnce, "fleet", tx)
        .unwrap();
    let spoof = sample_location_frame("013800138001", 2);
    sock.write_all(&encode_frame(&spoof).unwrap())
        .await
        .unwrap();
    let response = read_next_jt808(&mut sock, &mut BytesMut::new()).await;
    assert_eq!(response.msg_id, msg_id::PLATFORM_GENERAL_RESP);
    assert_eq!(response.body[4], 1);
    assert!(timeout(Duration::from_secs(2), sock.read_u8())
        .await
        .unwrap()
        .is_err());
    assert_eq!(stats.errors.load(Ordering::Relaxed), 1);
    assert_eq!(stats.messages_in.load(Ordering::Relaxed), 1);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn stale_disconnect_preserves_reconnected_vehicle() {
    let (addr, bridge, _, _shutdown) = test_gateway(0, 300).await;
    let mut old = register_vehicle(addr).await;
    let mut current = register_vehicle(addr).await;
    old.shutdown().await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), old.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(
        bridge.clients.get("jt808_013800138000").unwrap().peer_addr,
        current.local_addr().unwrap()
    );
    bridge
        .publish(
            "jt808/013800138000/dn/8300",
            Bytes::from_static(b"live"),
            QoS::AtMostOnce,
            false,
            "fleet",
        )
        .unwrap();
    let downlink = read_next_jt808(&mut current, &mut BytesMut::new()).await;
    assert_eq!(&downlink.body[..], b"live");
}

#[tokio::test]
async fn downlinks_do_not_extend_jt808_uplink_deadline() {
    let (addr, bridge, _, _shutdown) = test_gateway(0, 1).await;
    let sock = register_vehicle(addr).await;
    crate::stomp::tests::assert_downlinks_do_not_extend_idle(
        sock,
        &bridge,
        "jt808/013800138000/dn/8300",
    )
    .await;
}

#[tokio::test]
async fn bad_checksum_closes_the_vehicle_connection() {
    let (addr, bridge, stats, _shutdown) = test_gateway(0, 300).await;
    let mut sock = register_vehicle(addr).await;
    let mut wire = encode_frame(&sample_location_frame("013800138000", 2))
        .unwrap()
        .to_vec();
    wire[2] ^= 1;
    sock.write_all(&wire).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), sock.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(stats.errors.load(Ordering::Relaxed), 1);
    assert_eq!(bridge.client_count(), 0);
}

#[tokio::test]
async fn partial_registration_does_not_extend_initial_deadline() {
    let (addr, _, stats, _shutdown) = test_gateway(1, 1).await;
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let wire = encode_frame(&sample_registration_frame("013800138000", 1)).unwrap();
    for byte in &wire[..4] {
        sock.write_u8(*byte).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let read = timeout(Duration::from_millis(700), sock.read_u8())
        .await
        .unwrap();
    assert!(read.is_err());
    assert_eq!(stats.connections_total.load(Ordering::Relaxed), 0);
}
