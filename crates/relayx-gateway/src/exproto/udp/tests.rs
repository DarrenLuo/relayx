use super::*;
use crate::bridge::InMemoryBridge;
use crate::exproto::{start_exproto_gateway, ExProtoTransport};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn next_rpc(listener: &TcpListener) -> (TcpStream, Value) {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let (socket, _) = listener.accept().await.unwrap();
    let mut stream = BufReader::new(socket);
    let mut len = None;
    loop {
        let mut line = String::new();
        assert!(stream.read_line(&mut line).await.unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        if let Some(size) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            len = Some(size.trim().parse().unwrap());
        }
    }
    let mut body = vec![0; len.unwrap()];
    stream.read_exact(&mut body).await.unwrap();
    (stream.into_inner(), serde_json::from_slice(&body).unwrap())
}

async fn respond_rpc(mut socket: TcpStream, commands: Value) {
    let body = json!({ "commands": commands }).to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    socket.write_all(response.as_bytes()).await.unwrap();
}

#[tokio::test]
async fn udp_workers_isolate_slow_peers_preserve_fifo_and_cancel_rpc() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let (shutdown, rx) = watch::channel(false);
    let (addr, task) = start_exproto_gateway(
        ExProtoConfig {
            listen_addr: "127.0.0.1:0".into(),
            transport: ExProtoTransport::Udp,
            handler_url: format!("http://{}", listener.local_addr().unwrap()),
            handler_timeout_ms: 60_000,
            udp_workers: 4,
            udp_worker_queue_capacity: 1,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats.clone(),
        Arc::default(),
        rx,
    )
    .await
    .unwrap();
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = loop {
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        if worker_index(a.local_addr().unwrap(), 4) != worker_index(b.local_addr().unwrap(), 4) {
            break b;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        a.send_to(b"one", addr).await.unwrap();
        let (created, info) = next_rpc(&listener).await;
        assert_eq!(info["conninfo"]["peername"], a.local_addr().unwrap().to_string());
        respond_rpc(created, json!([])).await;
        let (slow, first) = next_rpc(&listener).await;
        assert_eq!(first["bytes_b64"], BASE64.encode(b"one"));
        a.send_to(b"two", addr).await.unwrap();
        a.send_to(b"dropped", addr).await.unwrap();
        b.send_to(b"other", addr).await.unwrap();
        let (created, info) = next_rpc(&listener).await;
        assert_eq!(info["conninfo"]["peername"], b.local_addr().unwrap().to_string());
        respond_rpc(created, json!([])).await;
        let (reply, other) = next_rpc(&listener).await;
        assert_eq!(other["bytes_b64"], BASE64.encode(b"other"));
        respond_rpc(reply, json!([{"cmd":"send","bytes_b64":BASE64.encode(b"ok")}])).await;
        let mut buf = [0; 2];
        b.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        assert_eq!(stats.snapshot().errors, 1);

        respond_rpc(slow, json!([{"cmd":"authenticate", "client_id":"fifo"}, {"cmd":"subscribe","topic":"fifo/#"}])).await;
        let (hung, second) = next_rpc(&listener).await;
        assert_eq!(second["conn"], first["conn"]);
        assert_eq!(second["bytes_b64"], BASE64.encode(b"two"));
        assert!(bridge.clients.contains_key("fifo"));
        assert_eq!(bridge.subscription_count(), 1);
        shutdown.send(true).unwrap();
        task.await.unwrap();
        drop(hung);
    }).await.unwrap();
    assert_eq!(bridge.client_count(), 0);
    assert_eq!(bridge.subscription_count(), 0);
    assert_eq!(stats.snapshot().connections_active, 0);
}

#[tokio::test]
async fn idle_reap_during_rpc_rolls_back_late_registration() {
    let bridge = InMemoryBridge::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = ExProtoConfig {
        handler_url: format!("http://{}", listener.local_addr().unwrap()),
        ..Default::default()
    };
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let ctx = ExProtoUdpCtx {
        local_addr: socket.local_addr().unwrap(),
        socket,
        rpc: Arc::new(ExProtoRpcClient::new(config.clone())),
        config,
        bridge: BridgeHandle::from_arc(bridge.clone()),
        stats: Arc::default(),
        clients_registry: Arc::default(),
        peers: DashMap::new(),
        admission: parking_lot::Mutex::new(()),
        guard: UdpPeerGuard::new(Default::default()),
        buf_cap: 1024,
    };
    let peer = "127.0.0.1:1234".parse().unwrap();
    for commands in [
        json!([{"cmd":"authenticate", "client_id":"late"}, {"cmd":"subscribe","topic":"late/#"}]),
        json!([{"cmd":"subscribe", "topic":"late/#"}]),
    ] {
        let handler = async {
            let (socket, _) = next_rpc(&listener).await;
            respond_rpc(socket, json!([])).await;
            let (socket, req) = next_rpc(&listener).await;
            assert_eq!(req["bytes_b64"], BASE64.encode(b"request"));
            ctx.peers.get_mut(&peer).unwrap().last_seen -= Duration::from_secs(180);
            ctx.reap_idle();
            assert!(ctx.peers.is_empty());
            respond_rpc(socket, commands).await;
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(ctx.handle_datagram(peer, b"request"), handler);
        })
        .await
        .unwrap();
        assert_eq!(ctx.stats.snapshot().errors, 0);
        assert!(ctx.clients_registry.is_empty());
        assert_eq!(bridge.client_count(), 0);
        assert_eq!(bridge.subscription_count(), 0);
    }
}
