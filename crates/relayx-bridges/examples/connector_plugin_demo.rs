//! Runnable reference external gRPC Connector Plugin (`relayx.connector.v1.ConnectorPlugin`).
//!
//! Demonstrates all 6 RPCs (`Describe`, `Probe`, `SendBatch`, `Subscribe`, `Authenticate`, `Authorize`)
//! over HTTP/2 `tonic` + `prost` with a rich Draft-07 JSON Schema rendered dynamically by RelayX Console.
//!
//! Usage:
//! ```text
//! cargo run --example connector_plugin_demo -p relayx-bridges -- --bind 127.0.0.1:50051
//! ```

use futures_util::stream;
use relayx_bridges::{
    AuthenticateRequest, AuthenticateResponse, AuthorizeRequest, AuthorizeResponse,
    DescribeRequest, DescribeResponse, PluginAuthDecision, PluginCapability, ProbeRequest,
    ProbeResponse, SendBatchRequest, SendBatchResponse, SourceMessage, SubscribeRequest,
    GRPC_PATH_AUTHENTICATE, GRPC_PATH_AUTHORIZE, GRPC_PATH_DESCRIBE, GRPC_PATH_PROBE,
    GRPC_PATH_SEND_BATCH, GRPC_PATH_SUBSCRIBE, GRPC_SERVICE_NAME,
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
use tonic::body::BoxBody;
use tonic::codec::ProstCodec;
use tonic::codegen::{http, Service};
use tonic::server::{Grpc, NamedService, ServerStreamingService, UnaryService};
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

type SourceIterStream = stream::Iter<std::vec::IntoIter<Result<SourceMessage, Status>>>;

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

#[derive(Clone, Default)]
struct DemoConnectorPlugin {
    batches_received: Arc<AtomicU64>,
    messages_received: Arc<AtomicU64>,
}

impl NamedService for DemoConnectorPlugin {
    const NAME: &'static str = GRPC_SERVICE_NAME;
}

impl DemoConnectorPlugin {
    fn describe_response() -> DescribeResponse {
        let schema = json!({
            "type": "object",
            "title": "Enterprise ERP / Oracle Connector",
            "required": ["host", "port", "service_name", "password"],
            "properties": {
                "host": {
                    "type": "string",
                    "title": "Database Host",
                    "description": "Hostname or IP of the downstream enterprise database",
                    "default": "db.internal.local"
                },
                "port": {
                    "type": "integer",
                    "title": "Port",
                    "description": "TCP listener port",
                    "minimum": 1,
                    "maximum": 65535,
                    "default": 1521
                },
                "service_name": {
                    "type": "string",
                    "title": "Service / Schema Name",
                    "description": "Target Oracle service or Dameng schema",
                    "default": "IOT_PROD"
                },
                "password": {
                    "type": "string",
                    "title": "Secret Password",
                    "format": "password",
                    "description": "Credential encrypted at rest by RelayX SecretVault"
                },
                "tls_enabled": {
                    "type": "boolean",
                    "title": "Enable TLS",
                    "description": "Require encrypted transport to the downstream service",
                    "default": false
                },
                "write_mode": {
                    "type": "string",
                    "title": "Write Mode",
                    "description": "How incoming MQTT batches are persisted",
                    "enum": ["insert", "upsert", "merge"],
                    "default": "upsert"
                }
            }
        });
        DescribeResponse {
            plugin_id: "demo-enterprise-db".into(),
            display_name: "Demo Enterprise DB (Oracle/Dameng/SAP)".into(),
            version: "1.0.0".into(),
            description: "Reference RelayX gRPC ConnectorPlugin implementing all 6 RPCs".into(),
            capabilities: vec![
                PluginCapability::Sink.to_proto_i32(),
                PluginCapability::Source.to_proto_i32(),
                PluginCapability::Authn.to_proto_i32(),
                PluginCapability::Authz.to_proto_i32(),
            ],
            config_schema_json: schema.to_string(),
        }
    }
}

impl Service<http::Request<BoxBody>> for DemoConnectorPlugin {
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let path = req.uri().path().to_string();
        let batches = Arc::clone(&self.batches_received);
        let msgs = Arc::clone(&self.messages_received);

        Box::pin(async move {
            let resp = match path.as_str() {
                GRPC_PATH_DESCRIBE => {
                    let mut grpc =
                        Grpc::new(ProstCodec::<DescribeResponse, DescribeRequest>::default());
                    grpc.unary(
                        UnaryFn(|_r: Request<DescribeRequest>| async {
                            Ok(Response::new(DemoConnectorPlugin::describe_response()))
                        }),
                        req,
                    )
                    .await
                }
                GRPC_PATH_PROBE => handle_probe(req).await,
                GRPC_PATH_SEND_BATCH => handle_send_batch(req, batches, msgs).await,
                GRPC_PATH_SUBSCRIBE => handle_subscribe(req).await,
                GRPC_PATH_AUTHENTICATE => handle_authenticate(req).await,
                GRPC_PATH_AUTHORIZE => handle_authorize(req).await,
                _ => Status::unimplemented(path).into_http(),
            };
            Ok(resp)
        })
    }
}

async fn handle_probe(req: http::Request<BoxBody>) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<ProbeResponse, ProbeRequest>::default());
    grpc.unary(
        UnaryFn(|r: Request<ProbeRequest>| async move {
            let inner = r.into_inner();
            let cfg: Value = serde_json::from_str(&inner.config_json).unwrap_or_default();
            let host = cfg.get("host").and_then(Value::as_str).unwrap_or("");
            if host.trim().is_empty() {
                return Ok(Response::new(ProbeResponse {
                    ok: false,
                    latency_ms: 1,
                    message: "missing required 'host' field in connector config".into(),
                }));
            }
            Ok(Response::new(ProbeResponse {
                ok: true,
                latency_ms: 2,
                message: format!(
                    "connected to {} ({})",
                    host,
                    cfg.get("service_name")
                        .and_then(Value::as_str)
                        .unwrap_or("default")
                ),
            }))
        }),
        req,
    )
    .await
}

async fn handle_send_batch(
    req: http::Request<BoxBody>,
    batches: Arc<AtomicU64>,
    msgs: Arc<AtomicU64>,
) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<SendBatchResponse, SendBatchRequest>::default());
    grpc.unary(
        UnaryFn(move |r: Request<SendBatchRequest>| {
            let b = Arc::clone(&batches);
            let m = Arc::clone(&msgs);
            async move {
                let inner = r.into_inner();
                let count = inner.messages.len() as u64;
                let total_b = b.fetch_add(1, Ordering::Relaxed) + 1;
                let total_m = m.fetch_add(count, Ordering::Relaxed) + count;
                eprintln!(
                    "[demo-plugin] SendBatch connector={} count={} (totals: batches={}, msgs={})",
                    inner.connector_name, count, total_b, total_m
                );
                Ok(Response::new(SendBatchResponse {
                    accepted: count,
                    failed: 0,
                    error_message: String::new(),
                }))
            }
        }),
        req,
    )
    .await
}

async fn handle_subscribe(req: http::Request<BoxBody>) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<SourceMessage, SubscribeRequest>::default());
    grpc.server_streaming(
        StreamFn(|r: Request<SubscribeRequest>| async move {
            let inner = r.into_inner();
            let cfg: Value = serde_json::from_str(&inner.config_json).unwrap_or_default();
            let topic = cfg
                .get("mqtt_topic")
                .and_then(Value::as_str)
                .unwrap_or("plugin/demo/events")
                .to_string();
            let mut headers = HashMap::new();
            headers.insert("x-plugin-source".into(), inner.source_name);
            let items = vec![
                Ok(SourceMessage {
                    id: "demo-src-1".into(),
                    topic: topic.clone(),
                    payload: br#"{"event":"sync_started"}"#.to_vec(),
                    qos: 1,
                    retain: false,
                    timestamp_ms: 1_700_000_000_000,
                    headers: headers.clone(),
                }),
                Ok(SourceMessage {
                    id: "demo-src-2".into(),
                    topic,
                    payload: br#"{"event":"sync_ready"}"#.to_vec(),
                    qos: 0,
                    retain: false,
                    timestamp_ms: 1_700_000_001_000,
                    headers,
                }),
            ];
            Ok(Response::new(stream::iter(items)))
        }),
        req,
    )
    .await
}

async fn handle_authenticate(req: http::Request<BoxBody>) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<AuthenticateResponse, AuthenticateRequest>::default());
    grpc.unary(
        UnaryFn(|r: Request<AuthenticateRequest>| async move {
            let inner = r.into_inner();
            let (decision, is_superuser, reason) = match inner.username.as_str() {
                "admin" if inner.password == "demo-pass" => (
                    PluginAuthDecision::Allow.to_proto_i32(),
                    true,
                    "demo plugin admin authenticated".into(),
                ),
                "device" if inner.password == "demo-pass" => (
                    PluginAuthDecision::Allow.to_proto_i32(),
                    false,
                    "demo plugin device authenticated".into(),
                ),
                "blocked" => (
                    PluginAuthDecision::Deny.to_proto_i32(),
                    false,
                    "explicitly blocked by demo plugin".into(),
                ),
                _ => (
                    PluginAuthDecision::Ignore.to_proto_i32(),
                    false,
                    "delegate to next authn provider".into(),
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

async fn handle_authorize(req: http::Request<BoxBody>) -> http::Response<BoxBody> {
    let mut grpc = Grpc::new(ProstCodec::<AuthorizeResponse, AuthorizeRequest>::default());
    grpc.unary(
        UnaryFn(|r: Request<AuthorizeRequest>| async move {
            let inner = r.into_inner();
            let (decision, reason) = if inner.topic.starts_with("erp/restricted/") {
                (
                    PluginAuthDecision::Deny.to_proto_i32(),
                    "restricted ERP namespace".into(),
                )
            } else if inner.topic.starts_with("erp/") {
                (
                    PluginAuthDecision::Allow.to_proto_i32(),
                    "allowed ERP topic".into(),
                )
            } else {
                (
                    PluginAuthDecision::Ignore.to_proto_i32(),
                    "not managed by demo plugin".into(),
                )
            };
            Ok(Response::new(AuthorizeResponse { decision, reason }))
        }),
        req,
    )
    .await
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let bind_str = args
        .windows(2)
        .find(|w| w[0] == "--bind")
        .map(|w| w[1].clone())
        .or_else(|| std::env::var("RELAYX_PLUGIN_BIND").ok())
        .unwrap_or_else(|| "127.0.0.1:50051".into());
    let addr: SocketAddr = bind_str.parse()?;
    eprintln!(
        "RelayX ConnectorPlugin demo listening on http://{addr} ({})",
        GRPC_SERVICE_NAME
    );
    Server::builder()
        .add_service(DemoConnectorPlugin::default())
        .serve(addr)
        .await?;
    Ok(())
}
