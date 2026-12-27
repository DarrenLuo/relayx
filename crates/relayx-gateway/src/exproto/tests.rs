use super::grpc::{ProtoExProtoCommand, ProtoExProtoRequest, ProtoExProtoResponse};
use super::rpc::ExProtoRpcClient;
use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use relayx_proto::QoS;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tonic::body::BoxBody;
use tonic::codec::ProstCodec;
use tonic::codegen::{http, Service};
use tonic::server::{Grpc, NamedService, UnaryService};
use tonic::transport::server::TcpIncoming;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

/// Minimal HTTP/1.1 mock ExProto external handler server (zero extra dev-dependencies).
async fn spawn_mock_exproto_handler() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_str.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("");
                    let body_str = req_str
                        .split_once("\r\n\r\n")
                        .map(|(_, b)| b)
                        .unwrap_or("{}");
                    let body_val: Value =
                        serde_json::from_str(body_str).unwrap_or_else(|_| json!({}));

                    let resp_json = if path.contains("on_socket_created") {
                        json!({ "commands": [] })
                    } else if path.contains("on_received_bytes") {
                        let raw_b64 = body_val["bytes_b64"].as_str().unwrap_or("");
                        let raw = BASE64.decode(raw_b64).unwrap_or_default();
                        // Custom proprietary binary protocol:
                        // [0xAA, payload_len, payload...] -> authenticate, subscribe, publish, send [0x55, 0x00] ACK
                        if raw.len() >= 2 && raw[0] == 0xAA {
                            let payload_len = raw[1] as usize;
                            let payload = raw.get(2..2 + payload_len).unwrap_or(&[]);
                            json!({
                                "commands": [
                                    {
                                        "cmd": "authenticate",
                                        "client_id": "custom-dev-1",
                                        "username": "proto_user"
                                    },
                                    {
                                        "cmd": "subscribe",
                                        "topic": "custom/dev1/dn",
                                        "qos": 0
                                    },
                                    {
                                        "cmd": "publish",
                                        "topic": "custom/dev1/up",
                                        "payload_b64": BASE64.encode(payload),
                                        "qos": 1,
                                        "retain": false
                                    },
                                    {
                                        "cmd": "send",
                                        "bytes_b64": BASE64.encode([0x55u8, 0x00u8])
                                    }
                                ]
                            })
                        } else {
                            json!({ "commands": [{ "cmd": "close", "reason": "bad_magic" }] })
                        }
                    } else if path.contains("on_received_messages") {
                        let msgs = body_val["messages"].as_array().cloned().unwrap_or_default();
                        let mut cmds = Vec::new();
                        for m in msgs {
                            let p = BASE64
                                .decode(m["payload_b64"].as_str().unwrap_or(""))
                                .unwrap_or_default();
                            let mut frame = vec![0xBBu8, p.len() as u8];
                            frame.extend_from_slice(&p);
                            cmds.push(json!({
                                "cmd": "send",
                                "bytes_b64": BASE64.encode(&frame),
                            }));
                        }
                        json!({ "commands": cmds })
                    } else {
                        json!({ "commands": [] })
                    };

                    let body_bytes = resp_json.to_string();
                    let http_resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        body_bytes.len(),
                        body_bytes
                    );
                    if sock.write_all(http_resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (addr, handle)
}

struct ExProtoUnaryFn<F>(F);

impl<Req, Resp, F, Fut> UnaryService<Req> for ExProtoUnaryFn<F>
where
    F: Fn(Request<Req>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<Response<Resp>, Status>> + Send + 'static,
{
    type Response = Resp;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Resp>, Status>> + Send>>;

    fn call(&mut self, req: Request<Req>) -> Self::Future {
        Box::pin((self.0)(req))
    }
}

#[derive(Clone)]
struct MockTonicExProtoService {
    closed_calls: Arc<AtomicUsize>,
}

impl NamedService for MockTonicExProtoService {
    const NAME: &'static str = "emqx.exproto.v1.ConnectionHandler";
}

fn build_grpc_received_bytes_cmds(raw: &[u8]) -> Vec<ProtoExProtoCommand> {
    if raw.len() >= 2 && raw[0] == 0xAA {
        let plen = raw[1] as usize;
        let payload = raw.get(2..2 + plen).unwrap_or(&[]).to_vec();
        vec![
            ProtoExProtoCommand {
                cmd: "authenticate".into(),
                client_id: "grpc-dev-1".into(),
                username: Some("grpc_user".into()),
                ..Default::default()
            },
            ProtoExProtoCommand {
                cmd: "subscribe".into(),
                topic: "custom/grpc/dn".into(),
                qos: 0,
                ..Default::default()
            },
            ProtoExProtoCommand {
                cmd: "publish".into(),
                topic: "custom/grpc/up".into(),
                payload,
                qos: 1,
                ..Default::default()
            },
            ProtoExProtoCommand {
                cmd: "send".into(),
                bytes: vec![0x55, 0x00],
                ..Default::default()
            },
        ]
    } else {
        vec![ProtoExProtoCommand {
            cmd: "close".into(),
            reason: Some("bad_magic".into()),
            ..Default::default()
        }]
    }
}

impl Service<http::Request<BoxBody>> for MockTonicExProtoService {
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let path = req.uri().path().to_string();
        let closed = Arc::clone(&self.closed_calls);
        Box::pin(async move {
            let mut grpc =
                Grpc::new(ProstCodec::<ProtoExProtoResponse, ProtoExProtoRequest>::default());
            let resp = match path.as_str() {
                "/emqx.exproto.v1.ConnectionHandler/OnSocketCreated" => {
                    grpc.unary(
                        ExProtoUnaryFn(|_r: Request<ProtoExProtoRequest>| async {
                            Ok(Response::new(ProtoExProtoResponse { commands: vec![] }))
                        }),
                        req,
                    )
                    .await
                }
                "/emqx.exproto.v1.ConnectionHandler/OnReceivedBytes" => {
                    grpc.unary(
                        ExProtoUnaryFn(|r: Request<ProtoExProtoRequest>| async move {
                            let cmds = build_grpc_received_bytes_cmds(&r.into_inner().bytes);
                            Ok(Response::new(ProtoExProtoResponse { commands: cmds }))
                        }),
                        req,
                    )
                    .await
                }
                "/emqx.exproto.v1.ConnectionHandler/OnReceivedMessages" => {
                    grpc.unary(
                        ExProtoUnaryFn(|r: Request<ProtoExProtoRequest>| async move {
                            let cmds = r
                                .into_inner()
                                .messages
                                .into_iter()
                                .map(|m| {
                                    let mut frame = vec![0xBBu8, m.payload.len() as u8];
                                    frame.extend_from_slice(&m.payload);
                                    ProtoExProtoCommand {
                                        cmd: "send".into(),
                                        bytes: frame,
                                        ..Default::default()
                                    }
                                })
                                .collect();
                            Ok(Response::new(ProtoExProtoResponse { commands: cmds }))
                        }),
                        req,
                    )
                    .await
                }
                "/emqx.exproto.v1.ConnectionHandler/OnSocketClosed" => {
                    grpc.unary(
                        ExProtoUnaryFn(move |_r: Request<ProtoExProtoRequest>| {
                            let c = Arc::clone(&closed);
                            async move {
                                c.fetch_add(1, Ordering::SeqCst);
                                Ok(Response::new(ProtoExProtoResponse { commands: vec![] }))
                            }
                        }),
                        req,
                    )
                    .await
                }
                _ => Status::unimplemented(path).into_http(),
            };
            Ok(resp)
        })
    }
}

#[tokio::test]
async fn test_exproto_tcp_tonic_grpc_handler_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = listener.local_addr().unwrap();
    let incoming = TcpIncoming::from_listener(listener, true, None).unwrap();
    let closed_calls = Arc::new(AtomicUsize::new(0));
    let svc = MockTonicExProtoService {
        closed_calls: Arc::clone(&closed_calls),
    };
    let srv_handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(svc)
            .serve_with_incoming(incoming)
            .await;
    });

    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let (gw_addr, gw_handle) = start_exproto_gateway(
        ExProtoConfig {
            listen_addr: "127.0.0.1:0".into(),
            transport: ExProtoTransport::Tcp,
            handler_url: format!("http://{}", grpc_addr),
            handler_protocol: ExProtoHandlerProtocol::GrpcCompat,
            max_buffer_bytes: 4096,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats,
        clients,
        rx_shut,
    )
    .await
    .unwrap();

    let (btx, mut brx) = mpsc::channel(8);
    bridge
        .subscribe("custom/grpc/up", QoS::AtLeastOnce, "mqtt-grpc-app", btx)
        .unwrap();

    let mut dev = TcpStream::connect(gw_addr).await.unwrap();
    dev.write_all(&[0xAA, 4, b'G', b'R', b'P', b'C'])
        .await
        .unwrap();

    let msg = tokio::time::timeout(Duration::from_secs(3), brx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(msg.topic, "custom/grpc/up");
    assert_eq!(&msg.payload[..], b"GRPC");

    let mut ack = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), dev.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ack, [0x55, 0x00]);

    bridge
        .publish(
            "custom/grpc/dn",
            Bytes::from_static(b"CMD"),
            QoS::AtMostOnce,
            false,
            "mqtt-grpc-app",
        )
        .unwrap();
    let mut dn = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(3), dev.read_exact(&mut dn))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&dn, &[0xBB, 3, b'C', b'M', b'D']);

    drop(dev);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(closed_calls.load(Ordering::SeqCst), 1);

    let _ = tx_shut.send(true);
    let _ = gw_handle.await;
    srv_handle.abort();
}

#[tokio::test]
async fn test_exproto_tcp_binary_handler_publish_and_downlink_loopback() {
    let (handler_addr, handler_task) = spawn_mock_exproto_handler().await;
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let cfg = ExProtoConfig {
        listen_addr: "127.0.0.1:0".into(),
        transport: ExProtoTransport::Tcp,
        handler_url: format!("http://{}", handler_addr),
        handler_protocol: ExProtoHandlerProtocol::HttpJson,
        max_buffer_bytes: 4096,
        ..Default::default()
    };
    let (gw_addr, _gw_handle) = start_exproto_gateway(
        cfg,
        BridgeHandle::from_arc(bridge.clone()),
        stats.clone(),
        clients.clone(),
        rx_shut,
    )
    .await
    .unwrap();

    // MQTT subscriber listens on custom/dev1/up
    let (btx, mut brx) = mpsc::channel(8);
    bridge
        .subscribe("custom/dev1/up", QoS::AtLeastOnce, "mqtt-app", btx)
        .unwrap();

    // Custom binary device connects over TCP and sends [0xAA, 5, b"HELLO"]
    let mut dev = TcpStream::connect(gw_addr).await.unwrap();
    dev.write_all(&[0xAA, 5, b'H', b'E', b'L', b'L', b'O'])
        .await
        .unwrap();

    // 1. Device receives binary ACK [0x55, 0x00] from handler's `send` command
    let mut ack = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), dev.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ack, [0x55, 0x00]);

    // 2. MQTT broker received decoded publish on custom/dev1/up
    let delivered = tokio::time::timeout(Duration::from_secs(3), brx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(delivered.topic, "custom/dev1/up");
    assert_eq!(delivered.payload, Bytes::from_static(b"HELLO"));
    assert!(clients.contains_key("custom-dev-1"));

    // 3. Downlink MQTT publish to custom/dev1/dn -> handler encodes [0xBB, 2, b"OK"] -> device receives it
    bridge
        .publish(
            "custom/dev1/dn",
            Bytes::from_static(b"OK"),
            QoS::AtMostOnce,
            false,
            "cloud",
        )
        .unwrap();
    let mut dn = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(3), dev.read_exact(&mut dn))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dn, [0xBB, 2, b'O', b'K']);

    let _ = tx_shut.send(true);
    handler_task.abort();
}

async fn spawn_udp_and_chunked_mock_handler() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h_addr = listener.local_addr().unwrap();
    let h_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("");
                let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("{}");
                let val: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));

                if path.contains("oversized_chunked") {
                    let hdr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n";
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let chunk_data = vec![b'A'; 4096];
                    let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
                    for _ in 0..4 {
                        if sock.write_all(chunk_hdr.as_bytes()).await.is_err()
                            || sock.write_all(&chunk_data).await.is_err()
                            || sock.write_all(b"\r\n").await.is_err()
                        {
                            return;
                        }
                    }
                    let _ = sock.write_all(b"0\r\n\r\n").await;
                    return;
                }

                let resp_json = if path.contains("on_received_bytes") {
                    let raw = BASE64
                        .decode(val["bytes_b64"].as_str().unwrap_or(""))
                        .unwrap_or_default();
                    match raw.first().copied() {
                        Some(1) => json!({
                            "commands": [
                                { "cmd": "subscribe", "topic": "udp/t1", "qos": 0 },
                                { "cmd": "send", "bytes_b64": BASE64.encode([1u8]) }
                            ]
                        }),
                        Some(2) => json!({
                            "commands": [
                                { "cmd": "authenticate", "client_id": "udp-cid-1" },
                                { "cmd": "authenticate", "client_id": "udp-cid-2" },
                                { "cmd": "subscribe", "topic": "udp/t2", "qos": 0 },
                                { "cmd": "send", "bytes_b64": BASE64.encode([2u8]) }
                            ]
                        }),
                        Some(3) => json!({ "commands": [{ "cmd": "close" }] }),
                        _ => json!({ "commands": [] }),
                    }
                } else {
                    json!({ "commands": [] })
                };

                let s = resp_json.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    s.len(),
                    s
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (h_addr, h_task)
}

#[tokio::test]
async fn test_exproto_udp_subscription_cleanup_and_chunked_response_cap() {
    let (h_addr, h_task) = spawn_udp_and_chunked_mock_handler().await;

    let rpc = ExProtoRpcClient::new(ExProtoConfig {
        handler_url: format!("http://{}", h_addr),
        max_buffer_bytes: 2048,
        ..Default::default()
    });
    let err = rpc
        .call("/oversized_chunked", "Oversized", &json!({}))
        .await
        .expect_err("chunked oversized response must be rejected");
    assert!(err.to_string().contains("exceeded max allowed size"));

    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let (gw_addr, _gw) = start_exproto_gateway(
        ExProtoConfig {
            listen_addr: "127.0.0.1:0".into(),
            transport: ExProtoTransport::Udp,
            handler_url: format!("http://{}", h_addr),
            max_buffer_bytes: 4096,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats,
        clients.clone(),
        rx_shut,
    )
    .await
    .unwrap();

    let dev = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut rbuf = [0u8; 64];

    dev.send_to(&[1u8], gw_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), dev.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..n], &[1u8]);
    assert_eq!(bridge.client_count(), 1);
    assert_eq!(bridge.subscription_count(), 1);

    dev.send_to(&[2u8], gw_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), dev.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..n], &[2u8]);
    assert_eq!(bridge.client_count(), 1);
    assert!(clients.contains_key("udp-cid-2"));
    assert!(!clients.contains_key("udp-cid-1"));

    dev.send_to(&[3u8], gw_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(bridge.client_count(), 0);
    assert_eq!(bridge.subscription_count(), 0);
    assert!(clients.is_empty());

    let _ = tx_shut.send(true);
    h_task.abort();
}
