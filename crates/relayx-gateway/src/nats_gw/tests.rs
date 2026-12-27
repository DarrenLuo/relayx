use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};
use bytes::Buf;

async fn read_line(stream: &mut TcpStream, buf: &mut BytesMut) -> String {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&buf[..pos]).into_owned();
            buf.advance(pos + 2);
            return line;
        }
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "unexpected EOF reading NATS line");
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_exact_bytes(stream: &mut TcpStream, buf: &mut BytesMut, len: usize) -> Vec<u8> {
    let mut tmp = [0u8; 1024];
    while buf.len() < len {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "unexpected EOF reading NATS payload");
        buf.extend_from_slice(&tmp[..n]);
    }
    buf.split_to(len).to_vec()
}

#[test]
fn test_nats_subject_topic_translation_and_codec_bounds() {
    assert_eq!(
        nats_subject_to_mqtt_topic("sensors.room1.temp").unwrap(),
        "sensors/room1/temp"
    );
    assert_eq!(
        nats_subject_to_mqtt_topic("sensors.*.temp").unwrap(),
        "sensors/+/temp"
    );
    assert_eq!(
        nats_subject_to_mqtt_topic("factory.>").unwrap(),
        "factory/#"
    );
    assert_eq!(
        mqtt_topic_to_nats_subject("factory/line1/status"),
        "factory.line1.status"
    );

    assert!(nats_subject_to_mqtt_topic("").is_err());
    assert!(nats_subject_to_mqtt_topic("a..b").is_err());
    assert!(nats_subject_to_mqtt_topic("a.>.b").is_err());
    assert!(nats_subject_to_mqtt_topic("a/b").is_err());
    assert!(nats_subject_to_mqtt_topic("a+b").is_err());
    assert!(!is_concrete_nats_subject("a.*.b"));
    assert!(!is_concrete_nats_subject("a.>"));
    assert!(is_concrete_nats_subject("a.b.c"));

    // Payload cap enforcement
    let mut big = BytesMut::from(&b"PUB a.b 1024\r\n"[..]);
    assert!(decode_command(&mut big, 1024, 128).is_err());

    // Line cap enforcement
    let mut long_line = BytesMut::from(vec![b'A'; 300].as_slice());
    assert!(decode_command(&mut long_line, 128, 1024).is_err());

    // HPUB roundtrip: "NATS/1.0\r\nK: V\r\n\r\n" is 18 bytes + 4-byte payload "DATA" = 22 bytes
    let mut hpub = BytesMut::from(&b"HPUB a.b 18 22\r\nNATS/1.0\r\nK: V\r\n\r\nDATA\r\n"[..]);
    match decode_command(&mut hpub, 1024, 1024).unwrap() {
        NatsDecodeStatus::Complete(NatsCommand::HPub {
            subject,
            headers,
            payload,
            ..
        }) => {
            assert_eq!(subject, "a.b");
            assert_eq!(headers.len(), 18);
            assert_eq!(&payload[..], b"DATA");
        }
        other => panic!("unexpected {:?}", other),
    }
}

#[tokio::test]
async fn test_nats_gateway_pub_hpub_sub_wildcard_mqtt_bridge_loopback() {
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let (addr, _handle) = start_nats_gateway(
        NatsGatewayConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats.clone(),
        clients.clone(),
        rx_shut,
    )
    .await
    .unwrap();

    // MQTT subscriber listens on sensors/+/temp
    let (m_tx, mut m_rx) = mpsc::channel(16);
    bridge
        .subscribe("sensors/+/temp", QoS::AtMostOnce, "mqtt-app", m_tx)
        .unwrap();

    let mut sock = TcpStream::connect(addr).await.unwrap();
    let mut rbuf = BytesMut::new();

    // 1. Server sends INFO banner
    let info = read_line(&mut sock, &mut rbuf).await;
    assert!(info.starts_with("INFO {"));

    // 2. CONNECT + PING -> +OK + PONG
    sock.write_all(b"CONNECT {\"name\":\"nats-dev-1\",\"verbose\":true}\r\nPING\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut sock, &mut rbuf).await, "+OK");
    assert_eq!(read_line(&mut sock, &mut rbuf).await, "PONG");
    assert!(clients.contains_key("nats-dev-1"));

    // 3. PUB & HPUB -> translated to MQTT topic sensors/room1/temp & sensors/room2/temp
    sock.write_all(b"PUB sensors.room1.temp 4\r\n24.5\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut sock, &mut rbuf).await, "+OK");
    let m1 = tokio::time::timeout(Duration::from_secs(2), m_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m1.topic, "sensors/room1/temp");
    assert_eq!(&m1.payload[..], b"24.5");

    sock.write_all(b"HPUB sensors.room2.temp 18 22\r\nNATS/1.0\r\nK: V\r\n\r\n25.0\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut sock, &mut rbuf).await, "+OK");
    let m2 = tokio::time::timeout(Duration::from_secs(2), m_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m2.topic, "sensors/room2/temp");
    assert_eq!(&m2.payload[..], b"25.0");

    // 4. SUB factory.> sub1 -> MQTT publish to factory/line1/status -> NATS MSG
    sock.write_all(b"SUB factory.> sub1\r\n").await.unwrap();
    assert_eq!(read_line(&mut sock, &mut rbuf).await, "+OK");

    bridge
        .publish(
            "factory/line1/status",
            Bytes::from_static(b"RUN"),
            QoS::AtMostOnce,
            false,
            "core",
        )
        .unwrap();
    let msg_hdr = read_line(&mut sock, &mut rbuf).await;
    assert_eq!(msg_hdr, "MSG factory.line1.status sub1 3");
    let body = read_exact_bytes(&mut sock, &mut rbuf, 5).await;
    assert_eq!(&body[..], b"RUN\r\n");

    // 5. UNSUB sub1 -> stops further deliveries
    sock.write_all(b"UNSUB sub1\r\n").await.unwrap();
    assert_eq!(read_line(&mut sock, &mut rbuf).await, "+OK");

    drop(sock);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(clients.is_empty());
    let _ = tx_shut.send(true);
}

#[test]
fn test_nats_connect_leading_multibyte_utf8_whitespace_never_panics() {
    // Regression test for P0 UTF-8 boundary slicing panic on untrusted input
    let mut utf8_ws =
        BytesMut::from("\u{3000}\u{3000}\u{3000}CONNECT {\"verbose\":true}\r\n".as_bytes());
    assert_eq!(
        decode_command(&mut utf8_ws, 1024, 1024).unwrap(),
        NatsDecodeStatus::Complete(NatsCommand::Connect {
            options_json: "{\"verbose\":true}".to_string(),
        })
    );

    let mut ascii_ws = BytesMut::from(&b"   CONNECT {}\r\n"[..]);
    assert_eq!(
        decode_command(&mut ascii_ws, 1024, 1024).unwrap(),
        NatsDecodeStatus::Complete(NatsCommand::Connect {
            options_json: "{}".to_string(),
        })
    );

    assert!(is_valid_client_name("nats-client_1"));
    assert!(!is_valid_client_name("bad+name"));
    assert!(!is_valid_client_name("bad name"));
    assert!(!is_valid_client_name("bad/name"));
}

#[tokio::test]
async fn test_nats_sub_limit_duplicate_sid_cleanup_and_reject_re_connect() {
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let (addr, _handle) = start_nats_gateway(
        NatsGatewayConfig {
            listen_addr: "127.0.0.1:0".into(),
            max_subscriptions_per_conn: 2,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats,
        clients,
        rx_shut,
    )
    .await
    .unwrap();

    let mut sock = TcpStream::connect(addr).await.unwrap();
    let mut rbuf = BytesMut::new();
    let _info = read_line(&mut sock, &mut rbuf).await;

    sock.write_all(b"CONNECT {\"name\":\"nats-cap-1\",\"verbose\":true}\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut sock, &mut rbuf).await, "+OK");

    // Subscribe s1 -> a.1, then overwrite s1 -> a.2 (must clean up old a/1 sub!)
    sock.write_all(b"SUB a.1 s1\r\nSUB a.2 s1\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut sock, &mut rbuf).await, "+OK");
    assert_eq!(read_line(&mut sock, &mut rbuf).await, "+OK");
    assert_eq!(bridge.subscription_count(), 1);

    // 2nd distinct sid fits limit (2); 3rd distinct sid must be rejected with -ERR
    sock.write_all(b"SUB b.1 s2\r\nSUB c.1 s3\r\n")
        .await
        .unwrap();
    assert_eq!(read_line(&mut sock, &mut rbuf).await, "+OK");
    assert!(read_line(&mut sock, &mut rbuf)
        .await
        .contains("Maximum Subscriptions Exceeded"));
    assert_eq!(bridge.subscription_count(), 2);

    // Duplicate CONNECT after registration must be rejected and close cleanly
    sock.write_all(b"CONNECT {\"name\":\"nats-hijack\"}\r\n")
        .await
        .unwrap();
    assert!(read_line(&mut sock, &mut rbuf)
        .await
        .contains("CONNECT already processed"));

    let _ = tx_shut.send(true);
}
