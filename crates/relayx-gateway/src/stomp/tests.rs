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
