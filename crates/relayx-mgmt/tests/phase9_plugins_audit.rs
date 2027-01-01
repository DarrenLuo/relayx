//! Phase 9 end-to-end integration tests:
//! - Live HTTP/2 gRPC Connector Plugin REST lifecycle (`/api/v5/connector_plugins*`),
//!   `ConnectorKind::GrpcPlugin` connector creation + live `Probe`, and `relayx-ctl connector-plugins`
//! - Live SIEM Audit Export (`/api/v5/audit/export*`) with real loopback UDP RFC 5424 Syslog +
//!   HTTP Webhook delivery, secret redaction, RBAC enforcement, and `relayx-ctl audit-export`
//! - Wasmtime Pooling & Latency Telemetry (`GET /api/v5/plugins` -> `avg_exec_us` & `pooling_enabled`)

use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use clap::Parser;
use parking_lot::Mutex;
use relayx_core::{Broker, BrokerConfig};
use relayx_ctl::cli::Cli;
#[cfg(any(feature = "full", feature = "wasm"))]
use relayx_exhook::HookMessage;
use relayx_mgmt::{serve_mgmt_with_state, MgmtAuthConfig, MgmtState};
use reqwest::Client;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

#[cfg(any(feature = "full", feature = "grpc"))]
use {
    relayx_bridges::{
        DescribeRequest, DescribeResponse, PluginCapability, ProbeRequest, ProbeResponse,
        GRPC_PATH_DESCRIBE, GRPC_PATH_PROBE, GRPC_SERVICE_NAME,
    },
    std::convert::Infallible,
    std::future::Future,
    std::pin::Pin,
    std::sync::atomic::{AtomicU64, Ordering},
    std::task::{Context, Poll},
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
struct MockGrpcPlugin {
    describe_calls: Arc<AtomicU64>,
    probe_calls: Arc<AtomicU64>,
}

#[cfg(any(feature = "full", feature = "grpc"))]
impl NamedService for MockGrpcPlugin {
    const NAME: &'static str = GRPC_SERVICE_NAME;
}

#[cfg(any(feature = "full", feature = "grpc"))]
impl Service<http::Request<BoxBody>> for MockGrpcPlugin {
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
                GRPC_PATH_DESCRIBE => {
                    let mut grpc =
                        Grpc::new(ProstCodec::<DescribeResponse, DescribeRequest>::default());
                    grpc.unary(
                        UnaryFn(move |_r: Request<DescribeRequest>| {
                            let st_c = st.clone();
                            async move {
                                let n = st_c.describe_calls.fetch_add(1, Ordering::SeqCst) + 1;
                                let schema = json!({
                                    "type": "object",
                                    "required": ["host", "port", "password"],
                                    "properties": {
                                        "host": { "type": "string", "title": "Host", "default": "db.internal" },
                                        "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 1521 },
                                        "password": { "type": "string", "format": "password" },
                                        "tls": { "type": "boolean", "default": true }
                                    }
                                })
                                .to_string();
                                Ok(Response::new(DescribeResponse {
                                    plugin_id: "oracle-erp".to_string(),
                                    display_name: "Oracle ERP Connector".to_string(),
                                    version: format!("1.0.{n}"),
                                    description: "Live mock gRPC connector plugin".to_string(),
                                    capabilities: vec![
                                        PluginCapability::Sink as i32,
                                        PluginCapability::Source as i32,
                                        PluginCapability::Authn as i32,
                                    ],
                                    config_schema_json: schema,
                                }))
                            }
                        }),
                        req,
                    )
                    .await
                }
                GRPC_PATH_PROBE => {
                    let mut grpc = Grpc::new(ProstCodec::<ProbeResponse, ProbeRequest>::default());
                    grpc.unary(
                        UnaryFn(move |r: Request<ProbeRequest>| {
                            let st_c = st.clone();
                            async move {
                                st_c.probe_calls.fetch_add(1, Ordering::SeqCst);
                                let cfg: Value = serde_json::from_str(&r.into_inner().config_json)
                                    .unwrap_or(Value::Null);
                                let ok = cfg["host"].as_str().is_some_and(|s| !s.is_empty());
                                Ok(Response::new(ProbeResponse {
                                    ok,
                                    message: if ok {
                                        "probe ok".to_string()
                                    } else {
                                        "missing host".to_string()
                                    },
                                    latency_ms: 2,
                                }))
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

#[cfg(any(feature = "full", feature = "grpc"))]
async fn start_mock_grpc_plugin() -> (String, MockGrpcPlugin, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpIncoming::from_listener(listener, true, None).unwrap();
    let plugin = MockGrpcPlugin::default();
    let svc = plugin.clone();
    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(svc)
            .serve_with_incoming(incoming)
            .await;
    });
    (format!("http://{addr}"), plugin, handle)
}

async fn start_mgmt(enforced: bool) -> (String, Client, Arc<MgmtState>, watch::Sender<bool>) {
    let broker = Broker::new(BrokerConfig::default());
    let auth = MgmtAuthConfig {
        enforce_auth: enforced,
        ..MgmtAuthConfig::default()
    };
    let state = MgmtState::new(broker, auth);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let addr = serve_mgmt_with_state(Arc::clone(&state), "127.0.0.1:0", shutdown_rx)
        .await
        .expect("bind mgmt server");
    (format!("http://{addr}"), Client::new(), state, shutdown_tx)
}

async fn login_jwt(base: &str, http: &Client, user: &str, pass: &str) -> String {
    let resp: Value = http
        .post(format!("{base}/api/v5/login"))
        .json(&json!({ "username": user, "password": pass }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    resp["token"].as_str().expect("jwt token").to_string()
}

async fn run_ctl_json(base: &str, token: Option<&str>, args: &[&str]) -> Value {
    let mut full = vec!["relayx-ctl", "--url", base, "--json"];
    if let Some(tok) = token {
        full.push("--token");
        full.push(tok);
    }
    full.extend_from_slice(args);
    let cli = Cli::try_parse_from(full).expect("parse relayx-ctl args");
    let out = relayx_ctl::execute(cli).await.expect("execute relayx-ctl");
    serde_json::from_str(&out).expect("parse ctl JSON output")
}

#[cfg(any(feature = "full", feature = "grpc"))]
#[tokio::test]
async fn test_phase9_connector_plugins_rest_probe_and_cli() {
    let (grpc_url, mock_plugin, grpc_handle) = start_mock_grpc_plugin().await;
    let (base, http, _state, shutdown_tx) = start_mgmt(false).await;

    // Invalid endpoint URL -> 400 BAD_REQUEST
    let bad = http
        .post(format!("{base}/api/v5/connector_plugins"))
        .json(&json!({ "endpoint": "ftp://invalid.local" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status().as_u16(), 400);

    // Register via live HTTP/2 Describe()
    let reg = http
        .post(format!("{base}/api/v5/connector_plugins"))
        .json(&json!({ "endpoint": grpc_url, "timeout_ms": 3000 }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status().as_u16(), 201);
    let info: Value = reg.json().await.unwrap();
    assert_eq!(info["plugin_id"], "oracle-erp");
    assert_eq!(info["healthy"], true);
    assert_eq!(info["version"], "1.0.1");
    assert!(info["config_schema_json"]["properties"]["host"].is_object());

    // GET list & GET single & POST refresh
    let list: Value = http
        .get(format!("{base}/api/v5/connector_plugins"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["meta"]["count"], 1);
    assert_eq!(list["data"][0]["plugin_id"], "oracle-erp");

    let refreshed: Value = http
        .post(format!(
            "{base}/api/v5/connector_plugins/oracle-erp/refresh"
        ))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(refreshed["version"], "1.0.2");

    // Create a ConnectorKind::GrpcPlugin connector and run live Probe RPC
    let conn = http
        .post(format!("{base}/api/v5/connectors"))
        .json(&json!({
            "name": "erp_prod",
            "kind": "grpc_plugin",
            "enabled": true,
            "config": {
                "plugin_id": "oracle-erp",
                "config": { "host": "db.internal", "port": 1521, "password": "secret" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(conn.status().as_u16(), 201);

    let probe: Value = http
        .post(format!("{base}/api/v5/connectors/erp_prod/probe"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(probe["ok"], true);
    assert!(mock_plugin.probe_calls.load(Ordering::SeqCst) >= 1);

    verify_connector_plugin_cli(&base, &http).await;
    grpc_handle.abort();
    let _ = shutdown_tx.send(true);
}

#[cfg(any(feature = "full", feature = "grpc"))]
async fn verify_connector_plugin_cli(base: &str, http: &Client) {
    let ctl_list = run_ctl_json(base, None, &["connector-plugins", "list"]).await;
    assert_eq!(ctl_list["meta"]["count"], 1);
    let ctl_ref = run_ctl_json(base, None, &["connector-plugins", "refresh", "oracle-erp"]).await;
    assert_eq!(ctl_ref["version"], "1.0.3");
    let _ = run_ctl_json(base, None, &["connector-plugins", "delete", "oracle-erp"]).await;
    assert_eq!(
        http.get(format!("{base}/api/v5/connector_plugins/oracle-erp"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
}

#[tokio::test]
async fn test_phase9_siem_audit_export_live_udp_webhook_rbac_and_cli() {
    let (base, http, state, shutdown_tx) = start_mgmt(true).await;
    let admin_jwt = login_jwt(&base, &http, "admin", "public").await;
    state
        .auth
        .upsert_dashboard_user("ops-p9", "ops-pass", "operator", "Ops")
        .unwrap();
    let op_jwt = login_jwt(&base, &http, "ops-p9", "ops-pass").await;

    // RBAC: Operator can read redacted status (200) but is denied PUT/POST (403)
    assert_eq!(
        http.get(format!("{base}/api/v5/audit/export"))
            .bearer_auth(&op_jwt)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        http.put(format!("{base}/api/v5/audit/export"))
            .bearer_auth(&op_jwt)
            .json(&json!({ "enabled": true }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        http.post(format!("{base}/api/v5/audit/export/test"))
            .bearer_auth(&op_jwt)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );

    verify_live_siem_udp_and_webhook(&base, &http, &admin_jwt).await;
    let _ = shutdown_tx.send(true);
}

type WebhookHits = Arc<Mutex<Vec<(Option<String>, Value)>>>;

async fn verify_live_siem_udp_and_webhook(base: &str, http: &Client, admin_jwt: &str) {
    let udp_rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_rx.local_addr().unwrap().to_string();

    let webhook_hits: WebhookHits = Arc::new(Mutex::new(Vec::new()));
    let hits_c = Arc::clone(&webhook_hits);
    let webhook_app = Router::new().route(
        "/ingest",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let h = Arc::clone(&hits_c);
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                h.lock().push((auth, body));
                Json(json!({ "accepted": true }))
            }
        }),
    );
    let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_url = format!("http://{}/ingest", wh_listener.local_addr().unwrap());
    let wh_handle = tokio::spawn(async move {
        let _ = axum::serve(wh_listener, webhook_app).await;
    });

    // Configure both UDP Syslog + Webhook with secret Authorization header
    let upd: Value = http
        .put(format!("{base}/api/v5/audit/export"))
        .bearer_auth(admin_jwt)
        .json(&json!({
            "enabled": true,
            "syslog_udp_addr": udp_addr,
            "syslog_facility": 16,
            "syslog_app_name": "relayx",
            "webhook_url": wh_url,
            "webhook_auth_header": "Bearer siem-top-secret",
            "batch_size": 10,
            "flush_interval_ms": 200
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upd["enabled"], true);
    assert_eq!(upd["has_webhook_auth_header"], true);
    assert!(upd.get("webhook_auth_header").is_none());

    // Live self-test sends real RFC 5424 UDP datagram + authenticated HTTP webhook
    let test_res = run_ctl_json(base, Some(admin_jwt), &["audit-export", "test"]).await;
    assert_eq!(test_res["ok"], true);
    assert_eq!(test_res["syslog_udp_ok"], true);
    assert_eq!(test_res["webhook_ok"], true);

    let mut udp_buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp_rx.recv_from(&mut udp_buf))
        .await
        .expect("timed out waiting for RFC 5424 UDP packet")
        .unwrap();
    let syslog_line = String::from_utf8_lossy(&udp_buf[..n]);
    assert!(syslog_line.starts_with("<134>1 "), "got: {syslog_line}");
    assert!(syslog_line.contains("relayx"), "got: {syslog_line}");

    {
        let hits = webhook_hits.lock();
        assert!(!hits.is_empty(), "expected at least one webhook hit");
        assert_eq!(hits[0].0.as_deref(), Some("Bearer siem-top-secret"));
    }

    let status_ctl = run_ctl_json(base, Some(admin_jwt), &["audit-export", "status"]).await;
    assert_eq!(status_ctl["enabled"], true);
    assert_eq!(status_ctl["has_webhook_auth_header"], true);
    assert!(status_ctl.get("webhook_auth_header").is_none());

    wh_handle.abort();
}

#[cfg(any(feature = "full", feature = "wasm"))]
#[tokio::test]
async fn test_phase9_wasm_plugins_pooling_and_latency_telemetry() {
    let (base, http, state, shutdown_tx) = start_mgmt(false).await;
    let wat = r#"(module
        (memory (export "memory") 1)
        (func (export "on_hook") (param i32) (result i32)
            i32.const 0)
    )"#;

    let install = http
        .post(format!("{base}/api/v5/plugins/vm"))
        .json(&json!({
            "manifest": {
                "name": "p9-pool-probe",
                "version": "1.0.0",
                "description": "Pooling telemetry check",
                "hooks": ["message.publish"]
            },
            "source": wat,
            "auto_start": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(install.status().as_u16(), 201);

    // Execute the installed pooled Wasm plugin via the broker's ExHook chain
    let _ = state
        .exhook
        .on_message_publish(HookMessage {
            topic: "p9/pool/test".to_string(),
            payload: b"hello".to_vec(),
            ..Default::default()
        })
        .await;

    let listed: Value = http
        .get(format!("{base}/api/v5/plugins"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let row = &listed["data"][0];
    assert_eq!(row["name"], "p9-pool-probe");
    assert!(row["metrics"]["avg_exec_us"].as_f64().is_some());
    assert!(row["metrics"]["pooling_enabled"].is_boolean());
    assert_eq!(row["metrics"]["pooling_enabled"], true);
    assert!(row["metrics"]["executions"].as_u64().unwrap() >= 1);

    let _ = shutdown_tx.send(true);
}
