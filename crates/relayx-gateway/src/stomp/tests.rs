use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};
use bytes::BufMut;

async fn read_next_stomp(sock: &mut TcpStream, rbuf: &mut BytesMut) -> StompFrame {
    loop {
        if let Some(f) = decode_frame(rbuf, DEFAULT_MAX_FRAME_SIZE).unwrap() {
            return f;
        }
        let n = tokio::time::timeout(Duration::from_secs(2), sock.read_buf(rbuf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "unexpected EOF waiting for STOMP frame");
    }
}

async fn connect_stomp_client(addr: SocketAddr, client_id: &str) -> (TcpStream, BytesMut) {
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let mut rbuf = BytesMut::new();
    let conn = StompFrame::new("CONNECT")
        .with_header("accept-version", "1.2")
        .with_header("client-id", client_id);
    sock.write_all(&encode_frame(&conn)).await.unwrap();
    let resp = read_next_stomp(&mut sock, &mut rbuf).await;
    assert_eq!(resp.command, "CONNECTED");
    assert_eq!(resp.header("version"), Some("1.2"));
    (sock, rbuf)
}

#[test]
fn test_stomp_codec_binary_body_and_header_escaping() {
    let frame = StompFrame::new("SEND")
        .with_header("destination", "room:1\\main")
        .with_header("custom", "line1\nline2\r")
        .with_body(Bytes::from_static(b"bin\x00data\x00end"));

    let wire = encode_frame(&frame);
    let mut buf = BytesMut::from(&b"\n\r\n"[..]);
    buf.put_slice(&wire);

    let decoded = decode_frame(&mut buf, DEFAULT_MAX_FRAME_SIZE)
        .unwrap()
        .unwrap();
    assert_eq!(decoded.command, "SEND");
    assert_eq!(decoded.header("destination"), Some("room:1\\main"));
    assert_eq!(decoded.header("custom"), Some("line1\nline2\r"));
    assert_eq!(decoded.body, Bytes::from_static(b"bin\x00data\x00end"));
    assert!(buf.is_empty());
}

#[test]
fn test_stomp_malformed_frames_never_panic() {
    let mut b1 = BytesMut::from(&b"SEND\nbadheader\n\n\0"[..]);
    assert!(decode_frame(&mut b1, 1024).is_err());

    let mut b2 = BytesMut::from(&b"SEND\ncontent-length:abc\n\n\0"[..]);
    assert!(decode_frame(&mut b2, 1024).is_err());

    let mut b3 = BytesMut::from(&b"SEND\ncontent-length:5\n\nhelloX"[..]);
    assert!(decode_frame(&mut b3, 1024).is_err());
}

async fn spawn_test_stomp() -> (SocketAddr, Arc<InMemoryBridge>, watch::Sender<bool>) {
    let bridge = InMemoryBridge::new();
    let (tx_shut, rx_shut) = watch::channel(false);
    let (addr, _handle) = start_stomp_gateway(
        StompConfig {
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
async fn test_stomp_pubsub_tcp_loopback() {
    let (addr, bridge, tx_shut) = spawn_test_stomp().await;
    let (mut sock, mut rbuf) = connect_stomp_client(addr, "stomp-test-1").await;

    let sub = StompFrame::new("SUBSCRIBE")
        .with_header("id", "sub-1")
        .with_header("destination", "orders/#")
        .with_header("receipt", "rcpt-1");
    sock.write_all(&encode_frame(&sub)).await.unwrap();
    let rcpt = read_next_stomp(&mut sock, &mut rbuf).await;
    assert_eq!(rcpt.command, "RECEIPT");
    assert_eq!(rcpt.header("receipt-id"), Some("rcpt-1"));

    bridge
        .publish(
            "orders/new",
            Bytes::from_static(b"{\"id\":99}"),
            QoS::AtMostOnce,
            false,
            "core",
        )
        .unwrap();
    let msg = read_next_stomp(&mut sock, &mut rbuf).await;
    assert_eq!(msg.command, "MESSAGE");
    assert_eq!(msg.header("subscription"), Some("sub-1"));
    assert_eq!(msg.header("ack"), None);
    assert_eq!(msg.body, Bytes::from_static(b"{\"id\":99}"));

    let (btx, mut brx) = mpsc::channel(8);
    bridge
        .subscribe("events/app", QoS::AtLeastOnce, "mqtt-listener", btx)
        .unwrap();
    let send = StompFrame::new("SEND")
        .with_header("destination", "events/app")
        .with_header("qos", "1")
        .with_header("receipt", "rcpt-2")
        .with_body(Bytes::from_static(b"hello-stomp"));
    sock.write_all(&encode_frame(&send)).await.unwrap();
    assert_eq!(
        read_next_stomp(&mut sock, &mut rbuf)
            .await
            .header("receipt-id"),
        Some("rcpt-2")
    );
    let delivered = brx.recv().await.unwrap();
    assert_eq!(delivered.payload, Bytes::from_static(b"hello-stomp"));
    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn test_stomp_transactions_and_disconnect_loopback() {
    let (addr, bridge, tx_shut) = spawn_test_stomp().await;
    let (mut sock, mut rbuf) = connect_stomp_client(addr, "stomp-test-2").await;
    let (btx, mut brx) = mpsc::channel(8);
    bridge
        .subscribe("events/app", QoS::AtLeastOnce, "mqtt-tx-sub", btx)
        .unwrap();

    sock.write_all(&encode_frame(
        &StompFrame::new("BEGIN").with_header("transaction", "tx-1"),
    ))
    .await
    .unwrap();
    sock.write_all(&encode_frame(
        &StompFrame::new("SEND")
            .with_header("destination", "events/app")
            .with_header("transaction", "tx-1")
            .with_body(Bytes::from_static(b"tx-committed")),
    ))
    .await
    .unwrap();
    sock.write_all(&encode_frame(
        &StompFrame::new("COMMIT")
            .with_header("transaction", "tx-1")
            .with_header("receipt", "rcpt-tx1"),
    ))
    .await
    .unwrap();
    assert_eq!(
        read_next_stomp(&mut sock, &mut rbuf).await.command,
        "RECEIPT"
    );
    let got_tx = brx.recv().await.unwrap();
    assert_eq!(got_tx.payload, Bytes::from_static(b"tx-committed"));

    sock.write_all(&encode_frame(
        &StompFrame::new("UNSUBSCRIBE")
            .with_header("id", "sub-1")
            .with_header("receipt", "rcpt-unsub"),
    ))
    .await
    .unwrap();
    assert_eq!(
        read_next_stomp(&mut sock, &mut rbuf)
            .await
            .header("receipt-id"),
        Some("rcpt-unsub")
    );
    sock.write_all(&encode_frame(
        &StompFrame::new("DISCONNECT").with_header("receipt", "bye-1"),
    ))
    .await
    .unwrap();
    assert_eq!(
        read_next_stomp(&mut sock, &mut rbuf)
            .await
            .header("receipt-id"),
        Some("bye-1")
    );
    let _ = tx_shut.send(true);
}

/// Shared fault injector for gateway loopback tests. Only the selected topic prefix fails.
#[derive(Default)]
pub(crate) struct RejectingBridge {
    pub(crate) inner: InMemoryBridge,
    pub(crate) prefix: &'static str,
}

impl GatewayBridge for RejectingBridge {
    fn publish(
        &self,
        topic: &str,
        data: Bytes,
        qos: QoS,
        retain: bool,
        id: &str,
    ) -> Result<(), GatewayError> {
        if topic.starts_with(self.prefix) {
            return Err(GatewayError::BridgeUnavailable);
        }
        self.inner.publish(topic, data, qos, retain, id)
    }

    fn subscribe(
        &self,
        filter: &str,
        qos: QoS,
        id: &str,
        tx: mpsc::Sender<GatewayMessage>,
    ) -> Result<(), GatewayError> {
        self.inner.subscribe(filter, qos, id, tx)
    }
    fn unsubscribe(&self, filter: &str, id: &str) -> Result<(), GatewayError> {
        self.inner.unsubscribe(filter, id)
    }
    fn register_client(&self, info: GatewayClientInfo) -> Result<(), GatewayError> {
        self.inner.register_client(info)
    }
    fn unregister_client(&self, id: &str) {
        self.inner.unregister_client(id);
    }
}

#[tokio::test]
async fn commit_rejects_invalid_and_partial_transactions_without_receipts() {
    let bridge = Arc::new(RejectingBridge {
        prefix: "reject",
        ..Default::default()
    });
    let stats = Arc::new(GatewayStats::default());
    let (_shutdown, rx) = watch::channel(false);
    let (addr, _) = start_stomp_gateway(
        StompConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge),
        stats.clone(),
        Arc::default(),
        rx,
    )
    .await
    .unwrap();
    for (i, tail) in ["", "transaction:missing\n", "invalid/#", "reject"]
        .iter()
        .enumerate()
    {
        let (mut sock, mut buf) = connect_stomp_client(addr, &format!("commit-{i}")).await;
        let header = if i < 2 {
            *tail
        } else {
            let frames = format!("BEGIN\ntransaction:t\n\n\0SEND\ntransaction:t\ndestination:ok\n\na\0SEND\ntransaction:t\ndestination:{tail}\n\nb\0");
            sock.write_all(frames.as_bytes()).await.unwrap();
            "transaction:t\n"
        };
        sock.write_all(format!("COMMIT\n{header}receipt:r\n\n\0").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_next_stomp(&mut sock, &mut buf).await.command, "ERROR");
        assert!(buf.is_empty());
        assert_eq!(sock.read_buf(&mut buf).await.unwrap(), 0);
        assert_eq!(stats.messages_in.load(Ordering::Relaxed), u64::from(i == 3));
    }
    assert_eq!(stats.errors.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn manual_ack_modes_scope_cumulative_and_individual_removal() {
    let (addr, bridge, _stop) = spawn_test_stomp().await;
    for mode in ["client", "client-individual"] {
        let (mut sock, mut buf) = connect_stomp_client(addr, mode).await;
        for sub in ["a", "b"] {
            sock.write_all(
                format!("SUBSCRIBE\nid:{sub}\ndestination:{sub}\nack:{mode}\nreceipt:s\n\n\0")
                    .as_bytes(),
            )
            .await
            .unwrap();
            assert_eq!(
                read_next_stomp(&mut sock, &mut buf).await.command,
                "RECEIPT"
            );
        }
        let mut ids = Vec::new();
        for sub in ["a", "b", "a"] {
            bridge
                .publish(sub, Bytes::new(), QoS::AtMostOnce, false, "src")
                .unwrap();
            let frame = read_next_stomp(&mut sock, &mut buf).await;
            ids.push(frame.header("ack").unwrap().to_owned());
        }
        assert_ne!(ids[0], ids[2]);
        for (cmd, id) in [("ACK", &ids[2]), ("NACK", &ids[1]), ("ACK", &ids[0])] {
            sock.write_all(format!("{cmd}\nid:{id}\nreceipt:ack\n\n\0").as_bytes())
                .await
                .unwrap();
            assert_eq!(
                read_next_stomp(&mut sock, &mut buf).await.command,
                "RECEIPT"
            );
        }
        if mode == "client-individual" {
            sock.write_all(format!("NACK\nid:{}\nreceipt:dup\n\n\0", ids[1]).as_bytes())
                .await
                .unwrap();
            assert_eq!(read_next_stomp(&mut sock, &mut buf).await.command, "ERROR");
        }
    }
}

#[tokio::test]
async fn pipelined_ack_after_unsubscribe_is_harmless() {
    let (addr, bridge, _stop) = spawn_test_stomp().await;
    let (mut sock, mut buf) = connect_stomp_client(addr, "stale").await;
    sock.write_all(b"SUBSCRIBE\nid:s\ndestination:t\nack:client\nreceipt:s\n\n\0")
        .await
        .unwrap();
    assert_eq!(
        read_next_stomp(&mut sock, &mut buf).await.command,
        "RECEIPT"
    );
    bridge
        .publish("t", Bytes::new(), QoS::AtMostOnce, false, "src")
        .unwrap();
    let msg = read_next_stomp(&mut sock, &mut buf).await;
    let id = msg.header("ack").unwrap();
    sock.write_all(format!("UNSUBSCRIBE\nid:s\n\n\0ACK\nid:{id}\nreceipt:a\n\n\0").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        read_next_stomp(&mut sock, &mut buf).await.command,
        "RECEIPT"
    );
}

#[tokio::test]
async fn invalid_ack_frames_get_errors() {
    let (addr, _bridge, _stop) = spawn_test_stomp().await;
    for command in [
        "ACK",
        "NACK",
        "NACK\nid:bad",
        "SUBSCRIBE\nid:1\ndestination:a\nack:bad",
    ] {
        let (mut sock, mut buf) = connect_stomp_client(addr, "invalid").await;
        sock.write_all(format!("{command}\nreceipt:r\n\n\0").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_next_stomp(&mut sock, &mut buf).await.command, "ERROR");
    }
}

#[tokio::test]
async fn disconnecting_previous_stomp_connection_keeps_live_subscription() {
    let (addr, bridge, _stop) = spawn_test_stomp().await;
    let (mut old, mut old_buf) = connect_stomp_client(addr, "same").await;
    let (mut live, mut buf) = connect_stomp_client(addr, "same").await;
    live.write_all(b"SUBSCRIBE\nid:s\ndestination:live\nreceipt:sub\n\n\0")
        .await
        .unwrap();
    assert_eq!(
        read_next_stomp(&mut live, &mut buf).await.command,
        "RECEIPT"
    );
    old.write_all(b"DISCONNECT\n\n\0").await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), old.read_buf(&mut old_buf))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(bridge.client_count(), 1);
    bridge
        .publish("live", Bytes::new(), QoS::AtMostOnce, false, "src")
        .unwrap();
    assert_eq!(
        read_next_stomp(&mut live, &mut buf).await.command,
        "MESSAGE"
    );
}

#[tokio::test]
async fn connection_limit_includes_pending_handshakes() {
    let (_shutdown, rx) = watch::channel(false);
    let stats = Arc::new(GatewayStats::default());
    let (addr, _) = start_stomp_gateway(
        StompConfig {
            listen_addr: "127.0.0.1:0".into(),
            max_connections: 1,
            ..Default::default()
        },
        BridgeHandle::from_arc(InMemoryBridge::new()),
        stats.clone(),
        Arc::default(),
        rx,
    )
    .await
    .unwrap();
    let _first = TcpStream::connect(addr).await.unwrap();
    let mut second = TcpStream::connect(addr).await.unwrap();
    let read = timeout(Duration::from_secs(2), second.read_u8())
        .await
        .unwrap();
    assert!(read.is_err());
    assert_eq!(stats.errors.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn partial_connect_bytes_do_not_extend_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let deadline = Instant::now() + Duration::from_millis(400);
    let mut buf = BytesMut::new();
    let stats = GatewayStats::default();
    let read = read_connect_frame(
        &mut server,
        &mut buf,
        DEFAULT_MAX_FRAME_SIZE,
        deadline,
        &stats,
    );
    let trickle = async {
        for byte in b"CONNECT" {
            client.write_u8(*byte).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::select! {
        frame = read => assert!(frame.is_none()),
        () = trickle => panic!("partial reads extended the handshake deadline"),
    }
    assert!(Instant::now() >= deadline);
    assert!(stats.bytes_in.load(Ordering::Relaxed) > 0);
}

#[tokio::test]
async fn transaction_byte_budget_is_shared_and_released() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let br: Arc<dyn GatewayBridge> = InMemoryBridge::new();
    let (tx, _rx) = mpsc::channel(1);
    let mut ctx = StompConnCtx {
        client_id: "tx",
        br: &br,
        stream: &mut server,
        subs: HashMap::new(),
        unacked: VecDeque::new(),
        negatively_acked: 0,
        txs: HashMap::new(),
        pending_tx_bytes: 0,
        tx: &tx,
        stats: &Arc::default(),
    };
    let body = Bytes::from(vec![0; MAX_PENDING_TX_BYTES / 2 - 1]);
    let command = |cmd: &str, id: &str| StompFrame::new(cmd).with_header("transaction", id);
    let send = |id: &str| {
        command("SEND", id)
            .with_header("destination", "t")
            .with_body(body.clone())
    };
    for id in ["a", "b"] {
        assert!(ctx.process_frame(command("BEGIN", id)).await);
        assert!(ctx.process_frame(send(id)).await);
    }
    assert_eq!(ctx.pending_tx_bytes, MAX_PENDING_TX_BYTES);
    assert!(ctx.process_frame(command("ABORT", "a")).await);
    assert_eq!(ctx.pending_tx_bytes, MAX_PENDING_TX_BYTES / 2);
    assert!(ctx.process_frame(command("COMMIT", "b")).await);
    assert_eq!(ctx.pending_tx_bytes, 0);
    for id in ["c", "d"] {
        assert!(ctx.process_frame(command("BEGIN", id)).await);
        assert!(ctx.process_frame(send(id)).await);
    }
    assert!(!ctx.process_frame(send("c")).await);
    let response = read_next_stomp(&mut client, &mut BytesMut::new()).await;
    assert_eq!(response.command, "ERROR");
    assert_eq!(ctx.pending_tx_bytes, MAX_PENDING_TX_BYTES);
}

#[tokio::test]
async fn subscription_limit_rejects_the_next_id() {
    let (addr, bridge, _shutdown) = spawn_test_stomp().await;
    let (mut sock, mut buf) = connect_stomp_client(addr, "subscriptions").await;
    let mut frames = BytesMut::new();
    for id in 0..MAX_SUBSCRIPTIONS {
        frames.extend_from_slice(format!("SUBSCRIBE\nid:{id}\ndestination:{id}\n\n\0").as_bytes());
    }
    frames.extend_from_slice(b"BEGIN\ntransaction:sync\nreceipt:ready\n\n\0");
    sock.write_all(&frames).await.unwrap();
    assert_eq!(
        read_next_stomp(&mut sock, &mut buf).await.command,
        "RECEIPT"
    );
    assert_eq!(bridge.subscription_count(), MAX_SUBSCRIPTIONS);
    sock.write_all(b"SUBSCRIBE\nid:extra\ndestination:extra\nreceipt:overflow\n\n\0")
        .await
        .unwrap();
    assert_eq!(read_next_stomp(&mut sock, &mut buf).await.command, "ERROR");
}

pub(crate) async fn assert_downlinks_do_not_extend_idle(
    mut sock: TcpStream,
    bridge: &InMemoryBridge,
    topic: &str,
) {
    let mut buf = [0; 1024];
    let mut delivered = false;
    let mut send = tokio::time::interval(Duration::from_millis(100));
    timeout(Duration::from_secs(3), async {
        loop {
            tokio::select! {
                _ = send.tick() => {
                    bridge.publish(topic, Bytes::from_static(b"idle"), QoS::AtMostOnce, false, "source").unwrap();
                }
                result = sock.read(&mut buf) => {
                    if result.unwrap() == 0 {
                        break;
                    }
                    delivered = true;
                }
            }
        }
    }).await.unwrap();
    assert!(delivered);
    assert_eq!(bridge.client_count(), 0);
}

#[tokio::test]
async fn downlinks_do_not_extend_stomp_uplink_deadline() {
    let (_shutdown, rx) = watch::channel(false);
    let bridge = InMemoryBridge::new();
    let (addr, _) = start_stomp_gateway(
        StompConfig {
            listen_addr: "127.0.0.1:0".into(),
            idle_timeout_secs: 1,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        Arc::default(),
        Arc::default(),
        rx,
    )
    .await
    .unwrap();
    let (mut sock, mut buf) = connect_stomp_client(addr, "idle").await;
    sock.write_all(b"SUBSCRIBE\nid:sub\ndestination:idle\nreceipt:ready\n\n\0")
        .await
        .unwrap();
    assert_eq!(
        read_next_stomp(&mut sock, &mut buf).await.command,
        "RECEIPT"
    );
    assert_downlinks_do_not_extend_idle(sock, &bridge, "idle").await;
}

#[test]
fn incremental_decoder_trickle_and_pipeline() {
    let mut decoder = StompDecoder::new(80);
    let mut buf = BytesMut::new();
    for wire in [
        &b"\r\n\nSEND\r\ncontent-length:3\r\n\r\na\0b\0"[..],
        b"\nSEND\r\ndestination:test\r\n\r\nabc\0",
    ] {
        for &byte in &wire[..wire.len() - 1] {
            buf.put_u8(byte);
            assert_eq!(decoder.decode(&mut buf).unwrap(), None);
        }
        assert_eq!(buf.len(), 3, "headers already consumed");
        buf.put_slice(b"\0\nDISCONNECT\n\n\0");
        let ptr = buf.as_ptr();
        let frame = decoder.decode(&mut buf).unwrap().unwrap();
        assert_eq!(frame.body.as_ptr(), ptr);
        if frame.header("content-length").is_some() {
            assert_eq!(&frame.body[..], b"a\0b");
        } else {
            assert_eq!(frame.header("destination"), Some("test"));
            assert_eq!(&frame.body[..], b"abc");
        }
        assert_eq!(
            decoder.decode(&mut buf).unwrap().unwrap().command,
            "DISCONNECT"
        );
        assert!(buf.is_empty());
    }
}

#[test]
fn incremental_decoder_enforces_wire_budget() {
    for wire in [
        &b"SEND\nlong:incomplete"[..],
        b"SEND\n\nabc",
        b"SEND\n\nabc\0",
        b"SEND\n\nabcde\0",
    ] {
        assert!(StompDecoder::new(9)
            .decode(&mut BytesMut::from(wire))
            .is_err());
    }
    let mut buf = BytesMut::from("SEND\ncontent-length:4\n\n");
    assert!(StompDecoder::new(buf.len() + 4).decode(&mut buf).is_err());
    buf.extend_from_slice(b"abcdX");
    assert!(StompDecoder::new(80).decode(&mut buf).is_err());
    let mut exact = BytesMut::from(&b"SEND\n\nab\0"[..]);
    assert!(StompDecoder::new(9).decode(&mut exact).unwrap().is_some());
}

#[test]
fn stateless_decoder_preserves_partial_frame_and_shares_body() {
    let mut buf = BytesMut::from("\n\r\nSEND\ncontent-length:3\n\nabc");
    let before = buf.clone();
    assert_eq!(decode_frame(&mut buf, 64).unwrap(), None);
    assert_eq!(buf, before);
    buf.put_u8(0);
    let ptr = buf[buf.len() - 4..].as_ptr();
    assert_eq!(
        decode_frame(&mut buf, 64).unwrap().unwrap().body.as_ptr(),
        ptr
    );
}
