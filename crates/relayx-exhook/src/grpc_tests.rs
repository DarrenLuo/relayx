//! Real in-process HTTP/2 `tonic::transport::Server` integration tests for ExHook gRPC.

use crate::manager::grpc::{
    ProtoEmptySuccess, ProtoHookRequest, ProtoHookSpec, ProtoLoadedResponse,
    ProtoProviderLoadedRequest, ProtoProviderUnloadedRequest, ProtoValuedResponse,
};
use crate::*;
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::net::TcpListener;
use tonic::body::BoxBody;
use tonic::codec::ProstCodec;
use tonic::codegen::{http, Service};
use tonic::server::{Grpc, NamedService, UnaryService};
use tonic::transport::server::TcpIncoming;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

struct UnaryHandler<F>(F);

impl<Req, Resp, F, Fut> UnaryService<Req> for UnaryHandler<F>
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
struct MockExHookGrpcService {
    unloaded_calls: Arc<AtomicUsize>,
    tag: String,
    delay_ms: u64,
}

impl NamedService for MockExHookGrpcService {
    const NAME: &'static str = "emqx.exhook.v2.HookProvider";
}

impl Service<http::Request<BoxBody>> for MockExHookGrpcService {
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let path = req.uri().path().to_string();
        let unloaded = Arc::clone(&self.unloaded_calls);
        let tag = self.tag.clone();
        let delay_ms = self.delay_ms;

        Box::pin(async move {
            let resp = match path.as_str() {
                "/emqx.exhook.v2.HookProvider/OnProviderLoaded" => {
                    let mut grpc = Grpc::new(ProstCodec::<
                        ProtoLoadedResponse,
                        ProtoProviderLoadedRequest,
                    >::default());
                    grpc.unary(
                        UnaryHandler(|_r: Request<ProtoProviderLoadedRequest>| async {
                            Ok(Response::new(ProtoLoadedResponse {
                                hooks: vec![
                                    ProtoHookSpec {
                                        name: "message.publish".into(),
                                        topics: vec!["iot/#".into()],
                                        request_timeout_ms: None,
                                    },
                                    ProtoHookSpec {
                                        name: "client.authorize".into(),
                                        topics: vec![],
                                        request_timeout_ms: None,
                                    },
                                ],
                            }))
                        }),
                        req,
                    )
                    .await
                }
                "/emqx.exhook.v2.HookProvider/OnProviderUnloaded" => {
                    let mut grpc = Grpc::new(ProstCodec::<
                        ProtoEmptySuccess,
                        ProtoProviderUnloadedRequest,
                    >::default());
                    grpc.unary(
                        UnaryHandler(move |_r: Request<ProtoProviderUnloadedRequest>| {
                            let u = Arc::clone(&unloaded);
                            async move {
                                u.fetch_add(1, Ordering::SeqCst);
                                Ok(Response::new(ProtoEmptySuccess {}))
                            }
                        }),
                        req,
                    )
                    .await
                }
                "/emqx.exhook.v2.HookProvider/OnMessagePublish" => {
                    let mut grpc =
                        Grpc::new(ProstCodec::<ProtoValuedResponse, ProtoHookRequest>::default());
                    grpc.unary(
                        UnaryHandler(move |r: Request<ProtoHookRequest>| {
                            let t = tag.clone();
                            async move {
                                if delay_ms > 0 {
                                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms))
                                        .await;
                                }
                                let mut msg = r.into_inner().message.unwrap_or_default();
                                msg.payload.extend_from_slice(t.as_bytes());
                                Ok(Response::new(ProtoValuedResponse {
                                    resp_type: 0, // CONTINUE
                                    bool_result: None,
                                    message: Some(msg),
                                    props: HashMap::new(),
                                    drop: None,
                                }))
                            }
                        }),
                        req,
                    )
                    .await
                }
                "/emqx.exhook.v2.HookProvider/OnClientAuthorize" => {
                    let mut grpc =
                        Grpc::new(ProstCodec::<ProtoValuedResponse, ProtoHookRequest>::default());
                    grpc.unary(
                        UnaryHandler(|r: Request<ProtoHookRequest>| async move {
                            let allow = r.into_inner().topic.as_deref() != Some("grpc-deny/topic");
                            Ok(Response::new(ProtoValuedResponse {
                                resp_type: 1, // STOP_AND_RETURN
                                bool_result: Some(allow),
                                message: None,
                                props: HashMap::new(),
                                drop: None,
                            }))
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

async fn spawn_tonic_exhook_server(
    tag: &str,
    delay_ms: u64,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpIncoming::from_listener(listener, true, None).unwrap();
    let unloaded = Arc::new(AtomicUsize::new(0));
    let svc = MockExHookGrpcService {
        unloaded_calls: Arc::clone(&unloaded),
        tag: tag.to_string(),
        delay_ms,
    };
    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(svc)
            .serve_with_incoming(incoming)
            .await;
    });
    (format!("http://{}", addr), unloaded, handle)
}

#[tokio::test]
async fn enabling_disabled_server_discovers_hooks_and_disable_unloads() {
    let (url, unloaded, server) = spawn_tonic_exhook_server(":enabled", 0).await;
    let mgr = ExHookManager::default();
    let initial = mgr
        .register_server(ExHookServerConfig {
            name: "deferred".into(),
            url,
            enable: false,
            protocol: ExHookProtocol::GrpcCompat,
            request_timeout_ms: 2_000,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(initial.hooks.is_empty());
    assert!(!mgr.has_any_hooks());
    let enabled = mgr.set_server_enabled("deferred", true).await.unwrap();
    assert!(enabled.enable);
    assert_eq!(enabled.status, "connected");
    assert_eq!(enabled.hooks.len(), 2);
    assert!(mgr.has_hook(HookPoint::MessagePublish));
    let result = mgr
        .on_message_publish(HookMessage {
            topic: "iot/temp".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(result.payload, b":enabled");
    let disabled = mgr.set_server_enabled("deferred", false).await.unwrap();
    assert!(!disabled.enable);
    assert_eq!(disabled.status, "stopped");
    assert!(!mgr.has_any_hooks());
    assert_eq!(unloaded.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn failed_enable_reports_discovery_error_and_stays_disabled() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let mgr = ExHookManager::default();
    mgr.register_server(ExHookServerConfig {
        name: "unreachable".into(),
        url: format!("http://{addr}"),
        enable: false,
        protocol: ExHookProtocol::GrpcCompat,
        request_timeout_ms: 250,
        ..Default::default()
    })
    .await
    .unwrap();
    let error = mgr
        .set_server_enabled("unreachable", true)
        .await
        .unwrap_err();
    let view = mgr.get_server("unreachable").unwrap();
    assert_eq!(view.status, format!("error: {error}"));
    assert!(!view.enable);
    assert!(!mgr.get_server_config("unreachable").unwrap().enable);
    assert!(!mgr.has_any_hooks());
}

#[tokio::test]
async fn test_tonic_http2_grpc_exhook_discovery_priority_authz_and_unload() {
    let (grpc_url_a, unloaded_a, h_a) = spawn_tonic_exhook_server(":grpc-A", 0).await;
    let (grpc_url_b, unloaded_b, h_b) = spawn_tonic_exhook_server(":grpc-B", 0).await;

    let mgr = ExHookManager::new("grpc-test-node");
    let view_a = mgr
        .register_server(ExHookServerConfig {
            name: "grpc-a".into(),
            url: grpc_url_a,
            protocol: ExHookProtocol::GrpcCompat,
            priority: 100,
            request_timeout_ms: 2_000,
            failed_action: FailedAction::Deny,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(view_a.status, "connected");
    assert_eq!(view_a.hooks.len(), 2);

    let view_b = mgr
        .register_server(ExHookServerConfig {
            name: "grpc-b".into(),
            url: grpc_url_b,
            protocol: ExHookProtocol::GrpcCompat,
            priority: 50,
            request_timeout_ms: 2_000,
            failed_action: FailedAction::Ignore,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(view_b.hooks.len(), 2);

    let out = mgr
        .on_message_publish(HookMessage {
            topic: "iot/temp".into(),
            payload: b"22C".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(out.payload, b"22C:grpc-A:grpc-B");

    mgr.move_server("grpc-b", "front").unwrap();
    let out2 = mgr
        .on_message_publish(HookMessage {
            topic: "iot/temp".into(),
            payload: b"23C".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(out2.payload, b"23C:grpc-B:grpc-A");

    assert_eq!(
        mgr.on_client_authorize(
            HookClientInfo::default(),
            HookAuthzAction::Publish,
            "grpc-deny/topic"
        )
        .await,
        Some(false)
    );
    assert_eq!(
        mgr.on_client_authorize(
            HookClientInfo::default(),
            HookAuthzAction::Publish,
            "grpc-ok/topic"
        )
        .await,
        Some(true)
    );

    // gRPC TLS validation fails closed on invalid CA PEM and insecure_skip_verify
    assert!(mgr
        .register_server_sync(ExHookServerConfig {
            name: "bad-grpc-tls".into(),
            url: "https://127.0.0.1:4443".into(),
            protocol: ExHookProtocol::GrpcCompat,
            tls: Some(ExHookTlsConfig {
                enable: true,
                ca_cert_pem: Some("NOT A PEM".into()),
                ..Default::default()
            }),
            ..Default::default()
        })
        .is_err());

    mgr.unregister_server("grpc-a").await.unwrap();
    mgr.unregister_server("grpc-b").await.unwrap();
    assert_eq!(unloaded_a.load(Ordering::SeqCst), 1);
    assert_eq!(unloaded_b.load(Ordering::SeqCst), 1);
    assert!(!mgr.has_any_hooks());

    h_a.abort();
    h_b.abort();
}

#[tokio::test]
async fn test_tonic_grpc_exhook_timeout_records_timeout_metric() {
    let (slow_url, _, h_slow) = spawn_tonic_exhook_server(":slow", 250).await;
    let mgr = ExHookManager::new("grpc-timeout-node");
    mgr.register_server_sync(ExHookServerConfig {
        name: "slow-grpc".into(),
        url: slow_url,
        protocol: ExHookProtocol::GrpcCompat,
        request_timeout_ms: 60,
        failed_action: FailedAction::Ignore,
        hooks: vec![HookSpec {
            name: "message.publish".into(),
            topics: vec![],
            request_timeout_ms: Some(60),
        }],
        ..Default::default()
    })
    .unwrap();

    let out = mgr
        .on_message_publish(HookMessage {
            topic: "iot/slow".into(),
            payload: b"keep".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(out.payload, b"keep");
    let metrics = mgr.get_server_metrics("slow-grpc").unwrap();
    assert_eq!(metrics.timeouts, 1);
    assert_eq!(metrics.failed, 1);
    h_slow.abort();
}

#[tokio::test]
async fn disabling_by_update_unloads_the_previous_grpc_provider() {
    let (url, unloaded, server) = spawn_tonic_exhook_server(":updated", 0).await;
    let mgr = ExHookManager::default();
    mgr.register_server(ExHookServerConfig {
        name: "live".into(),
        url,
        protocol: ExHookProtocol::GrpcCompat,
        request_timeout_ms: u64::MAX,
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(mgr.has_hook(HookPoint::MessagePublish));
    let updated = mgr
        .update_server(
            "live",
            ExHookServerConfig {
                enable: false,
                url: "http://127.0.0.1:1".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.status, "stopped");
    assert_eq!(unloaded.load(Ordering::SeqCst), 1);
    assert!(!mgr.has_any_hooks());
    server.abort();
}
