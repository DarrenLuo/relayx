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

async fn loopback() -> (SocketAddr, Arc<InMemoryBridge>, watch::Sender<bool>) {
    let bridge = InMemoryBridge::new();
    let (shutdown, rx) = watch::channel(false);
    let (addr, _) = start_nats_gateway(
        NatsGatewayConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        Arc::new(GatewayStats::default()),
        Arc::new(DashMap::new()),
        rx,
    )
    .await
    .unwrap();
    (addr, bridge, shutdown)
}

struct Client {
    sock: TcpStream,
    buf: BytesMut,
}

impl Client {
    async fn connect(addr: SocketAddr, setup: &str) -> Self {
        let mut client = Self {
            sock: TcpStream::connect(addr).await.unwrap(),
            buf: BytesMut::new(),
        };
        assert!(client.line().await.starts_with("INFO "));
        client.send(&format!("{setup}PING\r\n")).await;
        assert_eq!(client.line().await, "PONG");
        client
    }

    async fn line(&mut self) -> String {
        read_line(&mut self.sock, &mut self.buf).await
    }

    async fn send(&mut self, data: &str) {
        self.sock.write_all(data.as_bytes()).await.unwrap();
    }

    async fn expect_no_more(&mut self) {
        assert!(
            tokio::time::timeout(Duration::from_millis(100), self.line())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn queue_workers_split_jobs_while_plain_subscriber_gets_all() {
    let (addr, _, _shutdown) = loopback().await;
    let mut first = Client::connect(addr, "SUB jobs.* workers 1\r\n").await;
    let mut second = Client::connect(addr, "SUB jobs.* workers 1\r\n").await;
    let mut plain = Client::connect(addr, "SUB jobs.* 1\r\n").await;
    for n in 0..10 {
        plain.send(&format!("PUB jobs.run 1\r\n{n}\r\n")).await;
    }
    for n in 0..10 {
        assert_eq!(plain.line().await, "MSG jobs.run 1 1");
        assert_eq!(plain.line().await, n.to_string());
    }
    let mut jobs = Vec::new();
    for worker in [&mut first, &mut second] {
        for _ in 0..5 {
            assert_eq!(worker.line().await, "MSG jobs.run 1 1");
            jobs.push(worker.line().await);
        }
        worker.expect_no_more().await;
    }
    jobs.sort();
    assert_eq!(jobs, (0..10).map(|n| n.to_string()).collect::<Vec<_>>());
    plain.expect_no_more().await;
}

#[tokio::test]
async fn queued_and_plain_sids_on_one_connection_are_routed_independently() {
    let (addr, _, _shutdown) = loopback().await;
    let mut client = Client::connect(
        addr,
        "SUB jobs.* q a\r\nSUB jobs.* q b\r\nSUB jobs.* c\r\nSUB jobs.run d\r\n",
    )
    .await;
    let mut sids = Vec::new();
    for _ in 0..4 {
        client.send("PUB jobs.run 1\r\nx\r\n").await;
        for _ in 0..3 {
            sids.push(client.line().await);
            assert_eq!(client.line().await, "x");
        }
    }
    for (sid, expected) in [('a', 2), ('b', 2), ('c', 4), ('d', 4)] {
        let frame = format!("MSG jobs.run {sid} 1");
        assert_eq!(sids.iter().filter(|s| **s == frame).count(), expected);
    }
    client.expect_no_more().await;
}

#[tokio::test]
async fn request_reply_and_headers_survive_mqtt_routing() {
    let (addr, bridge, _shutdown) = loopback().await;
    let mut responder =
        Client::connect(addr, "CONNECT {\"headers\":true}\r\nSUB svc.ping 2\r\n").await;
    let mut requester = Client::connect(addr, "SUB _INBOX.1 1\r\n").await;
    let (tx, mut rx) = mpsc::channel(2);
    bridge
        .subscribe("svc/ping", QoS::AtMostOnce, "app", tx)
        .unwrap();
    requester.send("PUB svc.ping _INBOX.1 4\r\nping\r\n").await;
    assert_eq!(responder.line().await, "MSG svc.ping 2 _INBOX.1 4");
    assert_eq!(responder.line().await, "ping");
    assert_eq!(
        rx.recv().await.unwrap().response_topic.as_deref(),
        Some("_INBOX/1")
    );
    responder.send("PUB _INBOX.1 4\r\npong\r\n").await;
    assert_eq!(requester.line().await, "MSG _INBOX.1 1 4");
    assert_eq!(requester.line().await, "pong");

    let headers = "NATS/1.0\r\nK: A\r\nK: B\r\n\r\n";
    let h = headers.len();
    let total = h + 4;
    requester
        .send(&format!(
            "HPUB svc.ping _INBOX.1 {h} {total}\r\n{headers}ping\r\n"
        ))
        .await;
    assert_eq!(
        responder.line().await,
        format!("HMSG svc.ping 2 _INBOX.1 {h} {total}")
    );
    assert_eq!(
        read_exact_bytes(&mut responder.sock, &mut responder.buf, total + 2).await,
        format!("{headers}ping\r\n").as_bytes()
    );
    assert_eq!(
        rx.recv().await.unwrap().user_properties,
        [("K".into(), "A".into()), ("K".into(), "B".into())]
    );
    responder
        .send("HPUB _INBOX.1 18 22\r\nNATS/1.0\r\nK: V\r\n\r\npong\r\n")
        .await;
    assert_eq!(requester.line().await, "MSG _INBOX.1 1 4");
    assert_eq!(requester.line().await, "pong");
}

#[tokio::test]
async fn rejects_bad_queue_reply_and_header_blocks() {
    let (addr, bridge, _shutdown) = loopback().await;
    let mut client = Client::connect(addr, "").await;
    for group in ["", "two words", "a/b", "q+", "#", "\u{e9}"] {
        assert!(!is_valid_queue_group(group));
    }
    client.send("SUB jobs.* two words 1\r\n").await;
    assert_eq!(client.line().await, "-ERR 'Invalid Queue Group'");
    client
        .send("SUB jobs.* bad/group 1\r\nPUB jobs.run bad.* 1\r\nx\r\n")
        .await;
    assert_eq!(client.line().await, "-ERR 'Invalid Queue Group'");
    assert_eq!(client.line().await, "-ERR 'Invalid Reply Subject'");
    for block in [
        "NATS/1.1\r\n\r\n",
        "NATS/1.0\r\nK\r\n\r\n",
        "NATS/1.0\r\n",
        "NATS/1.0\r\nA: b\nC: d\r\n\r\n",
    ] {
        let len = block.len();
        client
            .send(&format!("HPUB jobs.run {len} {len}\r\n{block}\r\n"))
            .await;
        assert_eq!(client.line().await, "-ERR 'Invalid Headers'");
    }
    assert_eq!(bridge.subscription_count(), 0);
}

#[tokio::test]
async fn unsub_limit_counts_messages_already_delivered() {
    let (addr, bridge, _shutdown) = loopback().await;
    for (limit, extra) in [(5, 2), (2, 0)] {
        let mut client = Client::connect(addr, "SUB jobs.run 1\r\n").await;
        let publish = "PUB jobs.run 1\r\nx\r\n";
        client.send(&publish.repeat(3)).await;
        for _ in 0..3 {
            assert_eq!(client.line().await, "MSG jobs.run 1 1");
            assert_eq!(client.line().await, "x");
        }
        client.send(&format!("UNSUB 1 {limit}\r\nPING\r\n")).await;
        assert_eq!(client.line().await, "PONG");
        client.send(&publish.repeat(5)).await;
        for _ in 0..extra {
            assert_eq!(client.line().await, "MSG jobs.run 1 1");
            assert_eq!(client.line().await, "x");
        }
        client.expect_no_more().await;
        assert_eq!(bridge.subscription_count(), 0);
    }
}
