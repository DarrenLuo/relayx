//! Phase 9 integration tests:
//! 1. Automatic `Broker::new` wiring of `ConnectorPluginRegistry` -> `SecurityEngine::set_plugin_auth_hook`
//!    with live HTTP/2 `Authenticate` and `Authorize` RPC evaluation (both direct engine calls and
//!    end-to-end TCP MQTT 5.0 clients).
//! 2. Clean `AuditExporter` flush & shutdown via `Broker::shutdown_subsystems()` without hanging.

use relayx_core::{Broker, BrokerConfig};
use relayx_security::AuditExportConfig;
use serde_json::json;
use std::time::Duration;
use tokio::net::UdpSocket;

#[cfg(any(feature = "full", feature = "grpc"))]
use {
    bytes::{Bytes, BytesMut},
    relayx_bridges::{
        AuthenticateRequest, AuthenticateResponse, AuthorizeRequest, AuthorizeResponse,
        ConnectorPluginSpec, DescribeRequest, DescribeResponse, PluginAuthDecision,
        PluginCapability, GRPC_PATH_AUTHENTICATE, GRPC_PATH_AUTHORIZE, GRPC_PATH_DESCRIBE,
        GRPC_SERVICE_NAME,
    },
    relayx_core::connection::{bind_listener, serve},
    relayx_proto::{
        decode_packet, encode_packet, ConnectPacket, DecodeOptions, DisconnectPacket, MqttStr,
        Packet, ProtocolVersion, PublishPacket, QoS, ReasonCode, SubOptions, SubscribePacket,
    },
    relayx_security::{
        AclAction, AuthRequest, AuthResult, AuthnSource, AuthzSource, ClientSecurityCtx,
        SecurityConfig, AUTHN_SRC_GRPC_PLUGIN, AUTHZ_SRC_GRPC_PLUGIN,
    },
    serde_json::Value,
    std::convert::Infallible,
    std::future::Future,
    std::net::SocketAddr,
    std::pin::Pin,
    std::sync::atomic::{AtomicU64, Ordering},
    std::sync::Arc,
    std::task::{Context, Poll},
    tokio::io::{AsyncReadExt, AsyncWriteExt},
    tokio::net::{TcpListener, TcpStream},
    tokio::sync::watch,
    tonic::body::BoxBody,
    tonic::codec::ProstCodec,
    tonic::codegen::{http, Service},
    tonic::server::{Grpc, NamedService, UnaryService},
    tonic::transport::server::TcpIncoming,
    tonic::transport::Server,
    tonic::{Request, Response, Status},
};

#[cfg(any(feature = "full", feature = "grpc"))]
struct UnaryFn<F>(F);

#[cfg(any(feature = "full", feature = "grpc"))]
impl<Req, Resp, F, Fut> UnaryService<Req> for UnaryFn<F>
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

#[cfg(any(feature = "full", feature = "grpc"))]
#[derive(Clone, Default)]
struct AuthPluginService {
    authn_calls: Arc<AtomicU64>,
    authz_calls: Arc<AtomicU64>,
}

#[cfg(any(feature = "full", feature = "grpc"))]
impl NamedService for AuthPluginService {
    const NAME: &'static str = GRPC_SERVICE_NAME;
}

#[cfg(any(feature = "full", feature = "grpc"))]
impl Service<http::Request<BoxBody>> for AuthPluginService {
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let path = req.uri().path().to_string();
        let st = self.clone();
        Box::pin(async move {
            let resp = match path.as_str() {
                GRPC_PATH_DESCRIBE => serve_describe(req).await,
                GRPC_PATH_AUTHENTICATE => serve_authn(req, st).await,
                GRPC_PATH_AUTHORIZE => serve_authz(req, st).await,
                _ => Status::unimplemented(path).into_http(),
            };
            Ok(resp)
        })
    }
}

#[cfg(any(feature = "full", feature = "grpc"))]
async fn serve_describe(req: http::Request<BoxBody>) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<DescribeResponse, DescribeRequest>::default());
    grpc.unary(
        UnaryFn(|_r: Request<DescribeRequest>| async move {
            Ok(Response::new(DescribeResponse {
                plugin_id: "erp-iam".into(),
                display_name: "ERP IAM gRPC Plugin".into(),
                version: "1.0.0".into(),
                description: "Live HTTP/2 AuthN/AuthZ test plugin".into(),
                capabilities: vec![
                    PluginCapability::Authn.to_proto_i32(),
                    PluginCapability::Authz.to_proto_i32(),
                ],
                config_schema_json: json!({
                    "type": "object",
                    "properties": {
                        "tenant": { "type": "string" },
                        "allowed_prefix": { "type": "string" }
                    }
                })
                .to_string(),
            }))
        }),
        req,
    )
    .await
}

#[cfg(any(feature = "full", feature = "grpc"))]
async fn serve_authn(
    req: http::Request<BoxBody>,
    st: AuthPluginService,
) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<AuthenticateResponse, AuthenticateRequest>::default());
    grpc.unary(
        UnaryFn(move |r: Request<AuthenticateRequest>| {
            let calls = Arc::clone(&st.authn_calls);
            async move {
                calls.fetch_add(1, Ordering::Relaxed);
                let inner = r.into_inner();
                let cfg: Value = serde_json::from_str(&inner.config_json).unwrap_or_default();
                let tenant = cfg.get("tenant").and_then(Value::as_str).unwrap_or("");
                if tenant != "acme" {
                    return Ok(Response::new(AuthenticateResponse {
                        decision: PluginAuthDecision::Ignore.to_proto_i32(),
                        is_superuser: false,
                        reason: "wrong tenant".into(),
                    }));
                }
                let (decision, is_superuser, reason) =
                    match (inner.username.as_str(), inner.password.as_str()) {
                        ("alice", "s3cr3t") => (PluginAuthDecision::Allow, false, "ok"),
                        ("root", "adminpass") => (PluginAuthDecision::Allow, true, "superuser"),
                        ("alice", _) => (PluginAuthDecision::Deny, false, "bad password"),
                        _ => (PluginAuthDecision::Ignore, false, "unknown user"),
                    };
                Ok(Response::new(AuthenticateResponse {
                    decision: decision.to_proto_i32(),
                    is_superuser,
                    reason: reason.into(),
                }))
            }
        }),
        req,
    )
    .await
}

#[cfg(any(feature = "full", feature = "grpc"))]
async fn serve_authz(
    req: http::Request<BoxBody>,
    st: AuthPluginService,
) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<AuthorizeResponse, AuthorizeRequest>::default());
    grpc.unary(
        UnaryFn(move |r: Request<AuthorizeRequest>| {
            let calls = Arc::clone(&st.authz_calls);
            async move {
                calls.fetch_add(1, Ordering::Relaxed);
                let inner = r.into_inner();
                let cfg: Value = serde_json::from_str(&inner.config_json).unwrap_or_default();
                if inner.topic == "erp/unavailable" {
                    return Err(Status::unavailable("authorization backend offline"));
                }
                let prefix = cfg
                    .get("allowed_prefix")
                    .and_then(Value::as_str)
                    .unwrap_or("erp/");
                let decision = if inner.username == "alice" && inner.topic.starts_with(prefix) {
                    PluginAuthDecision::Allow
                } else if inner.topic.starts_with("secret/") {
                    PluginAuthDecision::Deny
                } else {
                    PluginAuthDecision::Ignore
                };
                Ok(Response::new(AuthorizeResponse {
                    decision: decision.to_proto_i32(),
                    reason: String::new(),
                }))
            }
        }),
        req,
    )
    .await
}

#[cfg(any(feature = "full", feature = "grpc"))]
async fn spawn_mock_plugin() -> (String, AuthPluginService, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind grpc");
    let addr = listener.local_addr().expect("grpc local addr");
    let incoming = TcpIncoming::from_listener(listener, true, None).expect("tcp incoming");
    let svc = AuthPluginService::default();
    let svc_c = svc.clone();
    let (sd_tx, mut sd_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(svc_c)
            .serve_with_incoming_shutdown(incoming, async move {
                while !*sd_rx.borrow() {
                    if sd_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
    });
    (format!("http://{addr}"), svc, sd_tx)
}

#[cfg(any(feature = "full", feature = "grpc"))]
struct MqttClient {
    stream: TcpStream,
    rbuf: BytesMut,
}

#[cfg(any(feature = "full", feature = "grpc"))]
impl MqttClient {
    async fn connect(
        addr: SocketAddr,
        client_id: &str,
        username: &str,
        password: &str,
    ) -> (Self, ReasonCode) {
        let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
        let _ = stream.set_nodelay(true);
        let pkt = ConnectPacket {
            protocol_version: ProtocolVersion::V5,
            client_id: MqttStr::from(client_id),
            clean_start: true,
            keep_alive: 30,
            username: Some(MqttStr::from(username)),
            password: Some(Bytes::from(password.as_bytes().to_vec())),
            will: None,
            properties: None,
        };
        let mut wbuf = BytesMut::new();
        encode_packet(&Packet::Connect(pkt), ProtocolVersion::V5, &mut wbuf);
        stream.write_all(&wbuf).await.expect("write connect");

        let mut cli = Self {
            stream,
            rbuf: BytesMut::with_capacity(1024),
        };
        let ack = cli.recv(Duration::from_secs(3)).await.expect("CONNACK");
        let rc = match ack {
            Packet::ConnAck(c) => c.reason_code,
            other => panic!("expected CONNACK, got {other:?}"),
        };
        (cli, rc)
    }

    async fn send(&mut self, pkt: Packet) {
        let mut wbuf = BytesMut::new();
        encode_packet(&pkt, ProtocolVersion::V5, &mut wbuf);
        self.stream.write_all(&wbuf).await.expect("write packet");
    }

    async fn recv(&mut self, dur: Duration) -> Option<Packet> {
        let opts = DecodeOptions {
            protocol_version: ProtocolVersion::V5,
            max_packet_size: 1024 * 1024,
        };
        tokio::time::timeout(dur, async {
            loop {
                if let Some(pkt) = decode_packet(&mut self.rbuf, opts).expect("decode packet") {
                    return Some(pkt);
                }
                let n = self.stream.read_buf(&mut self.rbuf).await.unwrap_or(0);
                if n == 0 {
                    return None;
                }
            }
        })
        .await
        .unwrap_or(None)
    }

    async fn disconnect_clean(mut self) {
        self.send(Packet::Disconnect(DisconnectPacket {
            reason_code: ReasonCode::Success,
            properties: None,
        }))
        .await;
        let _ = self.stream.shutdown().await;
    }
}

#[cfg(any(feature = "full", feature = "grpc"))]
#[tokio::test]
async fn test_broker_wires_grpc_plugin_authn_and_authz_live_http2() {
    let (endpoint, svc, plugin_sd) = spawn_mock_plugin().await;

    let cfg = BrokerConfig {
        listen_addr: "127.0.0.1:0".into(),
        security: SecurityConfig {
            allow_anonymous: false,
            acl_nomatch_allow: false,
            ..SecurityConfig::default()
        },
        ..BrokerConfig::default()
    };
    let broker = Broker::new(cfg);

    let info = broker
        .bridges
        .plugin_registry()
        .register(ConnectorPluginSpec {
            endpoint,
            tls_ca_pem: None,
            timeout_ms: 5_000,
        })
        .await
        .expect("register gRPC plugin");
    assert_eq!(info.plugin_id, "erp-iam");

    configure_grpc_auth_chains(&broker);
    verify_direct_security_calls(&broker).await;
    let before = svc.authz_calls.load(Ordering::Relaxed);
    let ctx = ClientSecurityCtx {
        client_id: "rpc-error".into(),
        username: Some("alice".into()),
        peer_ip: "127.0.0.1".into(),
        is_superuser: false,
    };
    for _ in 0..2 {
        assert!(
            !broker
                .security
                .authorize_async(&ctx, AclAction::Publish, "erp/unavailable")
                .await
        );
    }
    // A transient RPC failure must not be cached as a normal no-match decision.
    assert_eq!(svc.authz_calls.load(Ordering::Relaxed), before + 2);
    verify_live_mqtt_clients(&broker).await;

    assert_eq!(svc.authn_calls.load(Ordering::Relaxed), 3);
    assert!(svc.authz_calls.load(Ordering::Relaxed) >= 6);

    broker.shutdown_subsystems();
    let _ = plugin_sd.send(true);
}

#[cfg(any(feature = "full", feature = "grpc"))]
fn configure_grpc_auth_chains(broker: &Broker) {
    broker
        .security
        .authn_chain
        .add_source(AuthnSource {
            id: AUTHN_SRC_GRPC_PLUGIN.into(),
            mechanism: "password_based".into(),
            backend: AUTHN_SRC_GRPC_PLUGIN.into(),
            enable: true,
            config: json!({
                "plugin_id": "erp-iam",
                "config": { "tenant": "acme" }
            }),
        })
        .expect("add grpc_plugin authn source");

    broker
        .security
        .authz_chain
        .add_source(AuthzSource {
            id: AUTHZ_SRC_GRPC_PLUGIN.into(),
            kind: AUTHZ_SRC_GRPC_PLUGIN.into(),
            enable: true,
            config: json!({
                "plugin_id": "erp-iam",
                "config": { "allowed_prefix": "erp/" }
            }),
        })
        .expect("add grpc_plugin authz source");
}

#[cfg(any(feature = "full", feature = "grpc"))]
async fn verify_direct_security_calls(broker: &Broker) {
    let ok = broker
        .security
        .authenticate(&AuthRequest {
            client_id: "c-root",
            username: Some("root"),
            password: Some(b"adminpass"),
            peer_ip: "127.0.0.1",
        })
        .await;
    assert_eq!(ok, AuthResult::Allow { is_superuser: true });

    let ctx = ClientSecurityCtx {
        client_id: "c-alice".into(),
        username: Some("alice".into()),
        peer_ip: "127.0.0.1".into(),
        is_superuser: false,
    };
    assert!(
        broker
            .security
            .authorize_async(&ctx, AclAction::Publish, "erp/orders/1")
            .await
    );
    assert!(
        !broker
            .security
            .authorize_async(&ctx, AclAction::Publish, "secret/payroll")
            .await
    );
}

#[cfg(any(feature = "full", feature = "grpc"))]
async fn verify_live_mqtt_clients(broker: &Arc<Broker>) {
    let listener = bind_listener(broker).expect("bind listener");
    let addr = listener.local_addr().expect("local addr");
    let (sd_tx, sd_rx) = watch::channel(false);
    let b = Arc::clone(broker);
    tokio::spawn(async move {
        let _ = serve(b, listener, sd_rx).await;
    });

    // Wrong password rejected via live gRPC Authenticate RPC
    let (_, bad_rc) = MqttClient::connect(addr, "cli-bad", "alice", "wrong").await;
    assert_eq!(bad_rc, ReasonCode::BadUserNameOrPassword);

    // Valid credentials accepted via live gRPC Authenticate RPC
    let (mut alice, ok_rc) = MqttClient::connect(addr, "cli-alice", "alice", "s3cr3t").await;
    assert_eq!(ok_rc, ReasonCode::Success);

    // Subscribe to allowed `erp/#` succeeds; denied `secret/#` gets NotAuthorized
    alice
        .send(Packet::Subscribe(SubscribePacket {
            packet_id: 1,
            filters: vec![
                (MqttStr::from("erp/#"), SubOptions::default()),
                (MqttStr::from("secret/#"), SubOptions::default()),
            ],
            properties: None,
        }))
        .await;
    match alice.recv(Duration::from_secs(3)).await {
        Some(Packet::SubAck(sa)) => {
            assert_eq!(
                sa.return_codes,
                vec![ReasonCode::Success, ReasonCode::NotAuthorized]
            );
        }
        other => panic!("expected SUBACK, got {other:?}"),
    }

    // Publish to denied topic gets NotAuthorized; allowed topic gets Success + delivery
    alice
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: MqttStr::from("secret/keys"),
            packet_id: Some(10),
            payload: Bytes::from_static(b"nope"),
            properties: None,
        }))
        .await;
    match alice.recv(Duration::from_secs(3)).await {
        Some(Packet::PubAck(pa)) => assert_eq!(pa.reason_code, ReasonCode::NotAuthorized),
        other => panic!("expected PUBACK(NotAuthorized), got {other:?}"),
    }

    alice
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: MqttStr::from("erp/jobs/42"),
            packet_id: Some(11),
            payload: Bytes::from_static(b"ok-payload"),
            properties: None,
        }))
        .await;
    let mut got_puback = false;
    let mut got_delivery = false;
    for _ in 0..2 {
        match alice.recv(Duration::from_secs(3)).await {
            Some(Packet::PubAck(pa)) if pa.packet_id == 11 => {
                assert_eq!(pa.reason_code, ReasonCode::Success);
                got_puback = true;
            }
            Some(Packet::Publish(p)) if p.topic.as_str() == "erp/jobs/42" => {
                assert_eq!(p.payload.as_ref(), b"ok-payload");
                got_delivery = true;
            }
            other => panic!("unexpected packet: {other:?}"),
        }
    }
    assert!(got_puback && got_delivery);

    alice.disconnect_clean().await;
    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn test_broker_shutdown_flushes_and_stops_audit_exporter_cleanly() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let udp_addr = udp.local_addr().expect("udp local addr").to_string();

    let broker = Broker::new(BrokerConfig::default());
    let st = broker
        .security
        .audit
        .configure_export(AuditExportConfig {
            enabled: true,
            syslog_udp_addr: Some(udp_addr.clone()),
            syslog_facility: 16,
            syslog_app_name: "relayx".into(),
            batch_size: 32,
            flush_interval_ms: 5_000,
            ..AuditExportConfig::default()
        })
        .expect("configure audit export");
    assert!(st.enabled);

    // Record one audit entry while flush_interval_ms is 5s, then call shutdown_subsystems()
    // immediately: dropping the sender must flush the buffered entry promptly without waiting 5s!
    broker.security.audit.record(
        "admin",
        "plugin.register",
        "connector_plugins/erp-iam",
        "success",
        Some("127.0.0.1".into()),
        json!({ "endpoint": "http://127.0.0.1:50051" }),
    );
    broker.shutdown_subsystems();

    let after = broker.security.audit.export_status();
    assert!(!after.enabled);
    assert_eq!(after.syslog_udp_addr.as_deref(), Some(udp_addr.as_str()));

    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buf))
        .await
        .expect("shutdown_subsystems must flush pending audit event before 5s timer")
        .expect("udp recv");
    let line = std::str::from_utf8(&buf[..n]).expect("utf8 syslog");
    assert!(
        line.contains("plugin.register") && line.contains("connector_plugins/erp-iam"),
        "expected flushed RFC 5424 syslog record, got: {line}"
    );
}
