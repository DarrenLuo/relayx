//! Phase 9 live HTTP/2 gRPC integration tests for `relayx.connector.v1.ConnectorPlugin`:
//! `Describe`, `Probe`, `SendBatch`, server-streaming `Subscribe`, `Authenticate`, `Authorize`,
//! `ConnectorPluginRegistry`, `ConnectorKind::GrpcPlugin`, `BridgeManager`, and `ResourceRegistry`.

use futures_util::{stream, Stream};
use parking_lot::Mutex;
use relayx_bridges::{
    ActionConfig, AuthenticateRequest, AuthenticateResponse, AuthorizeRequest, AuthorizeResponse,
    BridgeManager, BridgeMessage, ConnectorConfig, ConnectorKind, ConnectorPluginSpec,
    ConnectorStatus, DescribeRequest, DescribeResponse, PluginAuthDecision, PluginAuthRequest,
    PluginAuthzRequest, PluginCapability, ProbeRequest, ProbeResponse, SendBatchRequest,
    SendBatchResponse, SourceConfig, SourceMessage, SubscribeRequest, GRPC_PATH_AUTHENTICATE,
    GRPC_PATH_AUTHORIZE, GRPC_PATH_DESCRIBE, GRPC_PATH_PROBE, GRPC_PATH_SEND_BATCH,
    GRPC_PATH_SUBSCRIBE, GRPC_SERVICE_NAME,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpListener;
use tonic::body::BoxBody;
use tonic::codec::ProstCodec;
use tonic::codegen::{http, Service};
use tonic::server::{Grpc, NamedService, ServerStreamingService, UnaryService};
use tonic::transport::server::TcpIncoming;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

struct UnaryFn<F>(F);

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

struct SourceIterStream {
    delay: Pin<Box<tokio::time::Sleep>>,
    messages: stream::Iter<std::vec::IntoIter<Result<SourceMessage, Status>>>,
}

impl Stream for SourceIterStream {
    type Item = Result<SourceMessage, Status>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        std::task::ready!(self.delay.as_mut().poll(cx));
        Pin::new(&mut self.messages).poll_next(cx)
    }
}

struct StreamFn<F>(F);

impl<Req, F, Fut> ServerStreamingService<Req> for StreamFn<F>
where
    F: Fn(Request<Req>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<Response<SourceIterStream>, Status>> + Send + 'static,
{
    type Response = SourceMessage;
    type ResponseStream = SourceIterStream;
    type Future = Pin<Box<dyn Future<Output = Result<Response<SourceIterStream>, Status>> + Send>>;

    fn call(&mut self, req: Request<Req>) -> Self::Future {
        Box::pin((self.0)(req))
    }
}

#[derive(Clone)]
struct MockPluginState {
    describe_calls: Arc<AtomicU64>,
    batches: Arc<Mutex<Vec<SendBatchRequest>>>,
    schema_override: Arc<Mutex<Option<String>>>,
}

impl Default for MockPluginState {
    fn default() -> Self {
        Self {
            describe_calls: Arc::new(AtomicU64::new(0)),
            batches: Arc::new(Mutex::new(Vec::new())),
            schema_override: Arc::new(Mutex::new(None)),
        }
    }
}

impl NamedService for MockPluginState {
    const NAME: &'static str = GRPC_SERVICE_NAME;
}

fn demo_schema_json() -> String {
    json!({
        "type": "object",
        "required": ["host", "port", "password"],
        "properties": {
            "host": { "type": "string", "title": "Host", "default": "oracle.local" },
            "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 1521 },
            "password": { "type": "string", "format": "password" },
            "tls": { "type": "boolean", "default": false },
            "mode": { "type": "string", "enum": ["insert", "upsert"] }
        }
    })
    .to_string()
}

impl Service<http::Request<BoxBody>> for MockPluginState {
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
                GRPC_PATH_DESCRIBE => serve_describe(req, st).await,
                GRPC_PATH_PROBE => serve_probe(req).await,
                GRPC_PATH_SEND_BATCH => serve_send_batch(req, st).await,
                GRPC_PATH_SUBSCRIBE => serve_subscribe(req).await,
                GRPC_PATH_AUTHENTICATE => serve_authn(req).await,
                GRPC_PATH_AUTHORIZE => serve_authz(req).await,
                _ => Status::unimplemented(path).into_http(),
            };
            Ok(resp)
        })
    }
}

async fn serve_describe(
    req: http::Request<BoxBody>,
    st: MockPluginState,
) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<DescribeResponse, DescribeRequest>::default());
    grpc.unary(
        UnaryFn(move |_r: Request<DescribeRequest>| {
            let st_c = st.clone();
            async move {
                let n = st_c.describe_calls.fetch_add(1, Ordering::SeqCst) + 1;
                let schema = st_c
                    .schema_override
                    .lock()
                    .clone()
                    .unwrap_or_else(demo_schema_json);
                Ok(Response::new(DescribeResponse {
                    plugin_id: "oracle-erp".into(),
                    display_name: "Oracle ERP Plugin".into(),
                    version: format!("1.0.{n}"),
                    description: "Mock gRPC connector plugin".into(),
                    capabilities: vec![
                        PluginCapability::Sink.to_proto_i32(),
                        PluginCapability::Source.to_proto_i32(),
                        PluginCapability::Authn.to_proto_i32(),
                        PluginCapability::Authz.to_proto_i32(),
                    ],
                    config_schema_json: schema,
                }))
            }
        }),
        req,
    )
    .await
}

async fn serve_probe(req: http::Request<BoxBody>) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<ProbeResponse, ProbeRequest>::default());
    grpc.unary(
        UnaryFn(|r: Request<ProbeRequest>| async move {
            let inner = r.into_inner();
            let cfg: Value = serde_json::from_str(&inner.config_json).unwrap_or_default();
            if cfg.get("fail_probe").and_then(Value::as_bool) == Some(true) {
                return Ok(Response::new(ProbeResponse {
                    ok: false,
                    latency_ms: 3,
                    message: "bad downstream credentials".into(),
                }));
            }
            Ok(Response::new(ProbeResponse {
                ok: true,
                latency_ms: 4,
                message: format!("oracle probe ok for {}", inner.connector_name),
            }))
        }),
        req,
    )
    .await
}

async fn serve_send_batch(
    req: http::Request<BoxBody>,
    st: MockPluginState,
) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<SendBatchResponse, SendBatchRequest>::default());
    grpc.unary(
        UnaryFn(move |r: Request<SendBatchRequest>| {
            let batches = Arc::clone(&st.batches);
            async move {
                let inner = r.into_inner();
                let count = inner.messages.len() as u64;
                let (accepted, failed) = match inner.connector_name.as_str() {
                    "deadline" => return Err(Status::deadline_exceeded("deadline")),
                    "hung" => std::future::pending().await,
                    "zero" => (0, 0),
                    "extra" => (count + 1, 0),
                    "filtered" => (1, 0),
                    "partial" => (1, 1),
                    "failed" => (0, count),
                    _ => (count, 0),
                };
                batches.lock().push(inner);
                Ok(Response::new(SendBatchResponse {
                    accepted,
                    failed,
                    error_message: String::new(),
                }))
            }
        }),
        req,
    )
    .await
}

async fn serve_subscribe(req: http::Request<BoxBody>) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<SourceMessage, SubscribeRequest>::default());
    grpc.server_streaming(
        StreamFn(|r: Request<SubscribeRequest>| async move {
            let inner = r.into_inner();
            let cfg: Value = serde_json::from_str(&inner.config_json).unwrap_or_default();
            let topic = cfg
                .get("mqtt_topic")
                .and_then(Value::as_str)
                .unwrap_or("erp/inbound")
                .to_string();
            let slow = inner.source_name == "slow";
            if inner.source_name == "hung" {
                std::future::pending::<()>().await;
            }
            let mut hdrs = HashMap::new();
            hdrs.insert("x-src".into(), inner.source_name);
            let msgs = vec![
                Ok(SourceMessage {
                    id: if slow { String::new() } else { "s-1".into() },
                    topic: topic.clone(),
                    payload: br#"{"order":101}"#.to_vec(),
                    qos: 1,
                    retain: false,
                    timestamp_ms: 1_700_000_100_000,
                    headers: hdrs.clone(),
                }),
                Ok(SourceMessage {
                    id: if slow { String::new() } else { "s-2".into() },
                    topic,
                    payload: br#"{"order":102}"#.to_vec(),
                    qos: 0,
                    retain: true,
                    timestamp_ms: if slow {
                        1_700_000_100_000
                    } else {
                        1_700_000_200_000
                    },
                    headers: hdrs,
                }),
            ];
            let stream = SourceIterStream {
                delay: Box::pin(tokio::time::sleep(Duration::from_millis(if slow {
                    450
                } else {
                    0
                }))),
                messages: stream::iter(msgs),
            };
            Ok(Response::new(stream))
        }),
        req,
    )
    .await
}

async fn serve_authn(req: http::Request<BoxBody>) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<AuthenticateResponse, AuthenticateRequest>::default());
    grpc.unary(
        UnaryFn(|r: Request<AuthenticateRequest>| async move {
            let inner = r.into_inner();
            let (decision, is_superuser, reason) = match inner.username.as_str() {
                "erp_admin" if inner.password == "s3cr3t" => {
                    (PluginAuthDecision::Allow.to_proto_i32(), true, "ok".into())
                }
                "banned" => (
                    PluginAuthDecision::Deny.to_proto_i32(),
                    false,
                    "revoked".into(),
                ),
                _ => (
                    PluginAuthDecision::Ignore.to_proto_i32(),
                    false,
                    "unknown user".into(),
                ),
            };
            Ok(Response::new(AuthenticateResponse {
                decision,
                is_superuser,
                reason,
            }))
        }),
        req,
    )
    .await
}

async fn serve_authz(req: http::Request<BoxBody>) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<AuthorizeResponse, AuthorizeRequest>::default());
    grpc.unary(
        UnaryFn(|r: Request<AuthorizeRequest>| async move {
            let inner = r.into_inner();
            let (decision, reason) = if inner.topic.starts_with("erp/secret/") {
                (PluginAuthDecision::Deny.to_proto_i32(), "forbidden".into())
            } else if inner.topic.starts_with("erp/") && inner.action == "publish" {
                (PluginAuthDecision::Allow.to_proto_i32(), "permitted".into())
            } else {
                (PluginAuthDecision::Ignore.to_proto_i32(), "pass".into())
            };
            Ok(Response::new(AuthorizeResponse { decision, reason }))
        }),
        req,
    )
    .await
}

async fn spawn_mock_plugin() -> (SocketAddr, MockPluginState) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = MockPluginState::default();
    let svc = st.clone();
    let incoming = TcpIncoming::from_listener(listener, true, None).unwrap();
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(svc)
            .serve_with_incoming(incoming)
            .await;
    });
    (addr, st)
}

#[tokio::test]
async fn test_grpc_plugin_register_describe_refresh_and_validation() {
    let (addr, st) = spawn_mock_plugin().await;
    let mgr = BridgeManager::new();
    let reg = mgr.plugin_registry();

    // Non-HTTP endpoint is rejected immediately.
    assert!(reg
        .register(ConnectorPluginSpec {
            endpoint: "ftp://127.0.0.1:50051".into(),
            tls_ca_pem: None,
            timeout_ms: 2_000,
        })
        .await
        .is_err());

    // Live Describe discovery populates capabilities and JSON Schema.
    let info = reg
        .register(ConnectorPluginSpec {
            endpoint: format!("http://{addr}"),
            tls_ca_pem: None,
            timeout_ms: 3_000,
        })
        .await
        .unwrap();
    assert_eq!(info.plugin_id, "oracle-erp");
    assert_eq!(info.version, "1.0.1");
    assert!(info.healthy);
    assert_eq!(info.capabilities.len(), 4);
    assert_eq!(
        info.config_schema_json["properties"]["port"]["default"],
        1521
    );
    assert_eq!(
        info.config_schema_json["properties"]["password"]["format"],
        "password"
    );
    assert_eq!(reg.list().len(), 1);
    assert!(reg.get("oracle-erp").is_some());

    let batch = [
        BridgeMessage::new("t", vec![]),
        BridgeMessage::new("t", vec![]),
    ];
    for (name, healthy) in [("extra", false), ("filtered", false), ("exact", true)] {
        reg.send_batch("oracle-erp", name, &json!({}), &batch)
            .await
            .unwrap();
        assert_eq!(reg.get("oracle-erp").unwrap().healthy, healthy);
    }

    // Refresh re-runs Describe and updates version.
    let refreshed = reg.refresh("oracle-erp").await.unwrap();
    assert_eq!(refreshed.version, "1.0.2");

    // Non-object schema returned by a misbehaving plugin is rejected.
    *st.schema_override.lock() = Some("[1, 2, 3]".into());
    assert!(reg.refresh("oracle-erp").await.is_err());
    *st.schema_override.lock() = None;

    assert!(reg.unregister("oracle-erp"));
    assert!(reg.is_empty());
}

#[tokio::test]
async fn test_grpc_plugin_connector_probe_and_send_batch_via_bridge_manager() {
    let (addr, st) = spawn_mock_plugin().await;
    let mgr = BridgeManager::new();
    mgr.plugin_registry()
        .register(ConnectorPluginSpec {
            endpoint: format!("http://{addr}"),
            tls_ca_pem: None,
            timeout_ms: 3_000,
        })
        .await
        .unwrap();

    let resources = mgr.resources();
    resources
        .create_connector(ConnectorConfig {
            name: "oracle_prod".into(),
            kind: ConnectorKind::GrpcPlugin,
            enabled: true,
            config: json!({
                "plugin_id": "oracle-erp",
                "config": { "host": "ora01.local", "port": 1521, "password": "pw" }
            }),
            oauth2: None,
            description: "External Oracle plugin".into(),
        })
        .unwrap();

    let ok_probe = resources.probe_connector("oracle_prod").await.unwrap();
    assert!(ok_probe.ok, "probe failed: {}", ok_probe.message);
    assert_eq!(ok_probe.status, ConnectorStatus::Connected);

    // Failing probe reports Disconnected cleanly.
    resources
        .create_connector(ConnectorConfig {
            name: "oracle_bad".into(),
            kind: ConnectorKind::GrpcPlugin,
            enabled: true,
            config: json!({
                "plugin_id": "oracle-erp",
                "config": { "fail_probe": true }
            }),
            oauth2: None,
            description: String::new(),
        })
        .unwrap();
    let bad_probe = resources.probe_connector("oracle_bad").await.unwrap();
    assert!(!bad_probe.ok);
    assert_eq!(bad_probe.status, ConnectorStatus::Disconnected);

    // Action bound to GrpcPlugin routes live MQTT publishes through HybridBuffer -> SendBatch RPC.
    let act = resources
        .create_action(ActionConfig {
            name: "erp_sync".into(),
            connector: "oracle_prod".into(),
            enabled: true,
            parameters: json!({}),
            topics: vec!["erp/orders/#".into()],
            description: "Sync orders to Oracle".into(),
        })
        .unwrap();
    assert_eq!(act.bridge_id.as_deref(), Some("action:erp_sync"));

    let mut msg = BridgeMessage::new("erp/orders/42", br#"{"amount":99.5}"#.to_vec());
    msg.client_id = "pos-7".into();
    msg.headers.push(("x-trace".into(), "abc".into()));
    mgr.on_publish(&msg);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        if !st.batches.lock().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let batches = st.batches.lock().clone();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].messages.len(), 1);
    assert_eq!(batches[0].messages[0].topic, "erp/orders/42");
    assert_eq!(batches[0].messages[0].client_id, "pos-7");
    assert_eq!(
        batches[0].messages[0]
            .headers
            .get("x-trace")
            .map(String::as_str),
        Some("abc")
    );
    assert!(resources.get_action("erp_sync").unwrap().metrics.success >= 1);
}

#[tokio::test]
async fn test_grpc_plugin_source_streaming_subscribe_e2e() {
    let (addr, _st) = spawn_mock_plugin().await;
    let mgr = BridgeManager::new();
    mgr.plugin_registry()
        .register(ConnectorPluginSpec {
            endpoint: format!("http://{addr}"),
            tls_ca_pem: None,
            timeout_ms: 3_000,
        })
        .await
        .unwrap();

    let received = Arc::new(Mutex::new(Vec::<BridgeMessage>::new()));
    let rec_c = Arc::clone(&received);
    mgr.set_ingress_callback(Arc::new(move |msg| {
        rec_c.lock().push(msg);
    }));

    let resources = mgr.resources();
    resources
        .create_connector(ConnectorConfig {
            name: "oracle_src_conn".into(),
            kind: ConnectorKind::GrpcPlugin,
            enabled: true,
            config: json!({
                "plugin_id": "oracle-erp",
                "config": { "mqtt_topic": "erp/inbound/orders" }
            }),
            oauth2: None,
            description: String::new(),
        })
        .unwrap();

    let src = resources
        .create_source(SourceConfig {
            name: "erp_order_stream".into(),
            connector: "oracle_src_conn".into(),
            enabled: true,
            parameters: json!({}),
            description: "Inbound gRPC plugin stream".into(),
        })
        .unwrap();
    assert_eq!(src.bridge_id.as_deref(), Some("source:erp_order_stream"));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        if received.lock().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let got = received.lock().clone();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].id, "s-1");
    assert_eq!(got[1].id, "s-2");
    assert_eq!(got[0].topic, "erp/inbound/orders");
    assert_eq!(got[0].payload, br#"{"order":101}"#);
    assert_eq!(got[1].payload, br#"{"order":102}"#);
    assert!(got[1].retain);
    mgr.shutdown_all();
}

#[tokio::test]
async fn test_grpc_plugin_authenticate_and_authorize_rpcs() {
    let (addr, _st) = spawn_mock_plugin().await;
    let mgr = BridgeManager::new();
    let reg = mgr.plugin_registry();
    reg.register(ConnectorPluginSpec {
        endpoint: format!("http://{addr}"),
        tls_ca_pem: None,
        timeout_ms: 3_000,
    })
    .await
    .unwrap();

    let cfg = json!({ "host": "ora01.local" });
    let allow = reg
        .authenticate(
            "oracle-erp",
            &cfg,
            &PluginAuthRequest {
                client_id: "c1".into(),
                username: Some("erp_admin".into()),
                password: Some("s3cr3t".into()),
                peer_host: "10.0.0.5".into(),
                cert_cn: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(allow.decision, PluginAuthDecision::Allow);
    assert!(allow.is_superuser);

    let deny = reg
        .authenticate(
            "oracle-erp",
            &cfg,
            &PluginAuthRequest {
                client_id: "c2".into(),
                username: Some("banned".into()),
                password: Some("pw".into()),
                peer_host: "10.0.0.6".into(),
                cert_cn: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(deny.decision, PluginAuthDecision::Deny);

    let ign = reg
        .authenticate(
            "oracle-erp",
            &cfg,
            &PluginAuthRequest {
                client_id: "c3".into(),
                username: Some("other".into()),
                password: None,
                peer_host: "10.0.0.7".into(),
                cert_cn: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(ign.decision, PluginAuthDecision::Ignore);

    let z_allow = reg
        .authorize(
            "oracle-erp",
            &cfg,
            &PluginAuthzRequest {
                client_id: "c1".into(),
                username: Some("erp_admin".into()),
                peer_host: "10.0.0.5".into(),
                cert_cn: None,
                action: "publish".into(),
                topic: "erp/orders/1".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(z_allow.decision, PluginAuthDecision::Allow);

    let z_deny = reg
        .authorize(
            "oracle-erp",
            &cfg,
            &PluginAuthzRequest {
                client_id: "c1".into(),
                username: Some("erp_admin".into()),
                peer_host: "10.0.0.5".into(),
                cert_cn: None,
                action: "subscribe".into(),
                topic: "erp/secret/keys".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(z_deny.decision, PluginAuthDecision::Deny);
}

#[tokio::test]
async fn plugin_checks_counts_without_timing_out_a_long_lived_subscription() {
    use relayx_bridges::{
        BridgeError, GrpcPluginSink, GrpcPluginSinkConfig, GrpcPluginSource, Sink, Source,
    };
    let (addr, _) = spawn_mock_plugin().await;
    let cfg = GrpcPluginSinkConfig {
        plugin_id: "demo".into(),
        endpoint: Some(format!("http://{addr}")),
        tls_ca_pem: None,
        timeout_ms: 250,
        config: json!({}),
    };
    let msg = BridgeMessage::new("topic", vec![1]);
    GrpcPluginSink::new("exact", cfg.clone())
        .unwrap()
        .send_batch(&[msg.clone(), msg.clone()])
        .await
        .unwrap();
    for name in ["deadline", "hung"] {
        let sink = GrpcPluginSink::new(name, cfg.clone()).unwrap();
        let error = sink.send_one(&msg).await.unwrap_err();
        assert!(matches!(error, BridgeError::Timeout), "{name}: {error:?}");
    }
    for name in ["extra", "filtered"] {
        let sink = GrpcPluginSink::new(name, cfg.clone()).unwrap();
        assert!(matches!(
            sink.send_batch(&[msg.clone(), msg.clone()]).await,
            Err(BridgeError::Protocol(_))
        ));
    }
    for name in ["zero", "failed", "partial"] {
        let sink = GrpcPluginSink::new(name, cfg.clone()).unwrap();
        let err = sink.send_one(&msg).await.unwrap_err();
        assert!(
            matches!(err,BridgeError::Protocol(ref reason) if reason.contains("accepted") && reason.contains("failed"))
        );
    }
    let hung = GrpcPluginSource::new("hung", cfg.clone()).unwrap();
    let (_stop, rx) = tokio::sync::watch::channel(false);
    assert!(matches!(
        hung.start_ingress(Arc::new(|_| {}), rx).await,
        Err(BridgeError::Timeout)
    ));
    let source = GrpcPluginSource::new("slow", cfg).unwrap();
    let (_stop, rx) = tokio::sync::watch::channel(false);
    let received = Arc::new(Mutex::new(Vec::new()));
    let capture = received.clone();
    tokio::time::timeout(
        Duration::from_secs(4),
        source.start_ingress(Arc::new(move |msg| capture.lock().push(msg)), rx),
    )
    .await
    .unwrap()
    .unwrap();
    let messages = received.lock();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].timestamp_ms, messages[1].timestamp_ms);
    assert_ne!(messages[0].id, messages[1].id);
}
