use crate::*;
use async_trait::async_trait;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct AppendTagHook {
    tag: String,
    stop: bool,
}

#[async_trait]
impl HookCallback for AppendTagHook {
    async fn on_hook(&self, _hook: HookPoint, req: &HookRequest) -> HookOutcome {
        let mut msg = req.message.clone().unwrap_or_default();
        msg.payload.extend_from_slice(self.tag.as_bytes());
        if self.stop {
            HookOutcome::StopAndReturn {
                value: HookValue::Message(msg),
            }
        } else {
            HookOutcome::Continue {
                value: HookValue::Message(msg),
            }
        }
    }
}

struct DenyAuthHook;

#[async_trait]
impl HookCallback for DenyAuthHook {
    async fn on_hook(&self, _hook: HookPoint, _req: &HookRequest) -> HookOutcome {
        HookOutcome::StopAndReturn {
            value: HookValue::Bool(false),
        }
    }
}

#[tokio::test]
async fn test_local_priority_chain_and_stop_and_enable_disable() {
    let mgr = ExHookManager::new("node1@127.0.0.1");
    assert!(!mgr.has_any_hooks());
    assert!(!mgr.has_hook(HookPoint::MessagePublish));

    let id_low = mgr.add_local_hook(
        "plugin_low",
        HookPoint::MessagePublish,
        priority::LOW,
        vec!["sensors/#".into()],
        Arc::new(AppendTagHook {
            tag: "-LOW".into(),
            stop: false,
        }),
    );
    let id_high = mgr.add_local_hook(
        "plugin_high",
        HookPoint::MessagePublish,
        priority::HIGH,
        vec!["sensors/#".into()],
        Arc::new(AppendTagHook {
            tag: "-HIGH".into(),
            stop: false,
        }),
    );
    let id_mid = mgr.add_local_hook(
        "plugin_mid",
        HookPoint::MessagePublish,
        priority::DEFAULT,
        vec!["sensors/#".into()],
        Arc::new(AppendTagHook {
            tag: "-MID".into(),
            stop: true,
        }),
    );

    assert!(mgr.has_hook(HookPoint::MessagePublish));
    assert!(!mgr.has_hook(HookPoint::ClientConnect));

    let msg = HookMessage {
        topic: "sensors/room1".into(),
        payload: b"init".to_vec(),
        ..Default::default()
    };
    let out = mgr.on_message_publish(msg).await.unwrap();
    assert_eq!(out.payload, b"init-HIGH-MID");

    let msg2 = HookMessage {
        topic: "other/topic".into(),
        payload: b"raw".to_vec(),
        ..Default::default()
    };
    let out2 = mgr.on_message_publish(msg2).await.unwrap();
    assert_eq!(out2.payload, b"raw");

    assert!(mgr.set_local_hook_enabled(&id_mid, false));
    let msg3 = HookMessage {
        topic: "sensors/room1".into(),
        payload: b"go".to_vec(),
        ..Default::default()
    };
    let out3 = mgr.on_message_publish(msg3).await.unwrap();
    assert_eq!(out3.payload, b"go-HIGH-LOW");

    assert!(mgr.remove_local_hook(&id_high));
    assert!(mgr.remove_local_hook(&id_mid));
    assert!(mgr.remove_local_hook(&id_low));
    assert!(!mgr.has_any_hooks());
}

#[tokio::test]
async fn test_all_14_hook_points_roundtrip() {
    assert_eq!(HookPoint::ALL.len(), 14);
    for hp in HookPoint::ALL {
        let s = hp.as_str();
        let parsed: HookPoint = s.parse().unwrap();
        assert_eq!(parsed, hp);
        let grpc_parsed: HookPoint = hp.grpc_method().parse().unwrap();
        assert_eq!(grpc_parsed, hp);
    }

    let mgr = ExHookManager::new("node1");
    mgr.add_local_hook(
        "auth-deny",
        HookPoint::ClientAuthenticate,
        priority::HIGH,
        vec![],
        Arc::new(DenyAuthHook),
    );
    let auth = mgr
        .on_client_authenticate(HookClientInfo {
            clientid: "c1".into(),
            ..Default::default()
        })
        .await;
    assert_eq!(auth, Some(false));
}

async fn spawn_http_exhook_server() -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/v1/provider/loaded",
            post(|| async {
                Json(serde_json::json!({
                    "hooks": [
                        { "name": "message.publish", "topics": ["iot/#"] },
                        { "name": "client.authorize", "topics": [] }
                    ]
                }))
            }),
        )
        .route("/v1/provider/unloaded", post(|| async { StatusCode::OK }))
        .route(
            "/v1/hooks/message.publish",
            post(|Json(req): Json<HookRequest>| async move {
                let mut msg = req.message.unwrap_or_default();
                msg.payload.extend_from_slice(b":http-enriched");
                Json(RemoteHookResponse {
                    resp_type: "CONTINUE".into(),
                    message: Some(msg),
                    ..Default::default()
                })
            }),
        )
        .route(
            "/v1/hooks/client.authorize",
            post(|Json(req): Json<HookRequest>| async move {
                let allow = req.topic.as_deref() != Some("forbidden/topic");
                Json(RemoteHookResponse {
                    resp_type: "STOP_AND_RETURN".into(),
                    bool_result: Some(allow),
                    ..Default::default()
                })
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{}", addr), srv_handle)
}

#[tokio::test]
async fn test_remote_http_json_exhook_server_lifecycle_and_authz() {
    let (base_url, srv_handle) = spawn_http_exhook_server().await;
    let mgr = ExHookManager::new("test-node");

    let v_http = mgr
        .register_server(ExHookServerConfig {
            name: "http-ext".into(),
            url: base_url,
            protocol: ExHookProtocol::HttpJson,
            enable: true,
            priority: 100,
            request_timeout_ms: 2000,
            failed_action: FailedAction::Deny,
            auto_reconnect_secs: None,
            hooks: vec![],
            headers: HashMap::new(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(v_http.hooks.len(), 2);
    assert_eq!(v_http.status, "connected");

    let out = mgr
        .on_message_publish(HookMessage {
            topic: "iot/temp".into(),
            payload: b"22C".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(out.payload, b"22C:http-enriched");

    assert_eq!(
        mgr.on_client_authorize(
            HookClientInfo::default(),
            HookAuthzAction::Publish,
            "forbidden/topic"
        )
        .await,
        Some(false)
    );
    assert_eq!(
        mgr.on_client_authorize(
            HookClientInfo::default(),
            HookAuthzAction::Publish,
            "allowed/topic"
        )
        .await,
        Some(true)
    );

    let http_view = mgr.get_server("http-ext").unwrap();
    assert_eq!(http_view.metrics.succeed, 3);
    assert_eq!(http_view.metrics.failed, 0);

    mgr.unregister_server("http-ext").await.unwrap();
    assert!(!mgr.has_any_hooks());

    srv_handle.abort();
}

async fn spawn_flaky_auth_server(
    should_fail: Arc<AtomicBool>,
    hit_count: Arc<AtomicUsize>,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new().route(
        "/v1/hooks/client.authenticate",
        post(move || {
            let sf = Arc::clone(&should_fail);
            let hc = Arc::clone(&hit_count);
            async move {
                hc.fetch_add(1, Ordering::SeqCst);
                if sf.load(Ordering::SeqCst) {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({})),
                    )
                } else {
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "type": "STOP_AND_RETURN",
                            "bool_result": true
                        })),
                    )
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{}", addr), handle)
}

#[tokio::test]
async fn test_exhook_circuit_breaker_open_half_open_close() {
    let should_fail = Arc::new(AtomicBool::new(true));
    let hit_count = Arc::new(AtomicUsize::new(0));
    let (url, srv_handle) =
        spawn_flaky_auth_server(Arc::clone(&should_fail), Arc::clone(&hit_count)).await;

    let mgr = ExHookManager::new("cb-node");
    mgr.register_server_sync(ExHookServerConfig {
        name: "flaky-deny".into(),
        url,
        protocol: ExHookProtocol::HttpJson,
        enable: true,
        request_timeout_ms: 1000,
        failed_action: FailedAction::Deny,
        failure_threshold: 2,
        reset_timeout_ms: 120,
        hooks: vec![HookSpec {
            name: "client.authenticate".into(),
            topics: vec![],
            request_timeout_ms: Some(500),
        }],
        ..Default::default()
    })
    .unwrap();

    assert_eq!(
        mgr.on_client_authenticate(HookClientInfo::default()).await,
        Some(false)
    );
    assert_eq!(
        mgr.get_server_metrics("flaky-deny").unwrap().circuit_state,
        CircuitState::Closed
    );

    assert_eq!(
        mgr.on_client_authenticate(HookClientInfo::default()).await,
        Some(false)
    );
    assert_eq!(
        mgr.get_server_metrics("flaky-deny").unwrap().circuit_state,
        CircuitState::Open
    );
    assert_eq!(hit_count.load(Ordering::SeqCst), 2);

    assert_eq!(
        mgr.on_client_authenticate(HookClientInfo::default()).await,
        Some(false)
    );
    assert_eq!(hit_count.load(Ordering::SeqCst), 2);
    assert_eq!(
        mgr.get_server_metrics("flaky-deny")
            .unwrap()
            .circuit_rejected,
        1
    );

    tokio::time::sleep(Duration::from_millis(160)).await;
    assert_eq!(
        mgr.get_server_metrics("flaky-deny").unwrap().circuit_state,
        CircuitState::HalfOpen
    );
    should_fail.store(false, Ordering::SeqCst);

    assert_eq!(
        mgr.on_client_authenticate(HookClientInfo::default()).await,
        Some(true)
    );
    let m4 = mgr.get_server_metrics("flaky-deny").unwrap();
    assert_eq!(m4.circuit_state, CircuitState::Closed);
    assert_eq!(m4.consecutive_failures, 0);
    assert_eq!(m4.succeed, 1);

    should_fail.store(true, Ordering::SeqCst);
    let _ = mgr.on_client_authenticate(HookClientInfo::default()).await;
    let _ = mgr.on_client_authenticate(HookClientInfo::default()).await;
    assert_eq!(
        mgr.get_server_metrics("flaky-deny").unwrap().circuit_state,
        CircuitState::Open
    );
    tokio::time::sleep(Duration::from_millis(160)).await;
    let _ = mgr.on_client_authenticate(HookClientInfo::default()).await;
    assert_eq!(
        mgr.get_server_metrics("flaky-deny").unwrap().circuit_state,
        CircuitState::Open
    );
    mgr.reset_circuit_breaker("flaky-deny").unwrap();
    assert_eq!(
        mgr.get_server_metrics("flaky-deny").unwrap().circuit_state,
        CircuitState::Closed
    );
    srv_handle.abort();
}

#[tokio::test]
async fn test_exhook_timeout_failed_action_and_tls_validation() {
    let slow_app = Router::new().route(
        "/v1/hooks/message.publish",
        post(|| async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            Json(RemoteHookResponse {
                resp_type: "CONTINUE".into(),
                ..Default::default()
            })
        }),
    );
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let slow_handle = tokio::spawn(async move {
        let _ = axum::serve(slow_listener, slow_app).await;
    });

    let mgr_ignore = ExHookManager::new("timeout-node");
    mgr_ignore
        .register_server_sync(ExHookServerConfig {
            name: "slow-ignore".into(),
            url: format!("http://{}", slow_addr),
            protocol: ExHookProtocol::HttpJson,
            enable: true,
            request_timeout_ms: 5000,
            failed_action: FailedAction::Ignore,
            failure_threshold: 3,
            reset_timeout_ms: 1000,
            hooks: vec![HookSpec {
                name: "message.publish".into(),
                topics: vec![],
                request_timeout_ms: Some(60),
            }],
            ..Default::default()
        })
        .unwrap();

    let pub_res = mgr_ignore
        .on_message_publish(HookMessage {
            topic: "t/1".into(),
            payload: b"keep-me".to_vec(),
            ..Default::default()
        })
        .await;
    assert_eq!(pub_res.unwrap().payload, b"keep-me");
    let tm = mgr_ignore.get_server_metrics("slow-ignore").unwrap();
    assert_eq!(tm.timeouts, 1);
    assert_eq!(tm.failed, 1);

    let bad_tls = mgr_ignore.register_server_sync(ExHookServerConfig {
        name: "bad-tls".into(),
        url: "https://127.0.0.1:4443".into(),
        tls: Some(ExHookTlsConfig {
            enable: true,
            ca_cert_pem: Some("NOT A VALID PEM".into()),
            ..Default::default()
        }),
        ..Default::default()
    });
    assert!(bad_tls.is_err());

    let ok_tls = mgr_ignore.register_server_sync(ExHookServerConfig {
        name: "https-ok".into(),
        url: "https://127.0.0.1:4443".into(),
        tls: Some(ExHookTlsConfig {
            enable: true,
            insecure_skip_verify: true,
            ..Default::default()
        }),
        ..Default::default()
    });
    assert!(ok_tls.is_ok());
    slow_handle.abort();
}

#[tokio::test]
async fn test_exhook_body_read_timeout_and_oversized_response_cap() {
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let stall_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = stall_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let req = String::from_utf8_lossy(&buf);
                if req.contains("client.authenticate") {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50000000\r\n\r\n";
                    let _ = sock.write_all(hdr.as_bytes()).await;
                } else {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"ty";
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            });
        }
    });

    let mgr = ExHookManager::new("body-timeout-node");
    mgr.register_server_sync(ExHookServerConfig {
        name: "stall-srv".into(),
        url: format!("http://{}", stall_addr),
        protocol: ExHookProtocol::HttpJson,
        enable: true,
        request_timeout_ms: 80,
        failed_action: FailedAction::Ignore,
        failure_threshold: 10,
        hooks: vec![
            HookSpec {
                name: "message.publish".into(),
                topics: vec![],
                request_timeout_ms: Some(80),
            },
            HookSpec {
                name: "client.authenticate".into(),
                topics: vec![],
                request_timeout_ms: Some(500),
            },
        ],
        ..Default::default()
    })
    .unwrap();

    let _ = mgr
        .on_message_publish(HookMessage {
            topic: "t/stall".into(),
            payload: b"ok".to_vec(),
            ..Default::default()
        })
        .await;
    let m1 = mgr.get_server_metrics("stall-srv").unwrap();
    assert_eq!(
        m1.timeouts, 1,
        "mid-body read timeout must increment timeouts metric"
    );

    let auth = mgr.on_client_authenticate(HookClientInfo::default()).await;
    assert_eq!(auth, None);
    let m2 = mgr.get_server_metrics("stall-srv").unwrap();
    assert_eq!(m2.failed, 2);
    assert!(m2
        .last_error
        .as_deref()
        .unwrap_or("")
        .contains("exceeds max allowed size"));

    stall_task.abort();
}

#[tokio::test]
async fn failed_provider_discovery_leaves_registration_and_live_hooks_untouched() {
    let (url, server) = spawn_http_exhook_server().await;
    let mgr = ExHookManager::default();
    let mut cfg = ExHookServerConfig {
        name: "policy".into(),
        url: format!("{url}/missing"),
        request_timeout_ms: u64::MAX,
        ..Default::default()
    };
    assert!(mgr.register_server(cfg.clone()).await.is_err());
    assert!(mgr.get_server("policy").is_none());
    assert!(!mgr.has_any_hooks());

    mgr.register_server(ExHookServerConfig {
        url: url.clone(),
        ..cfg.clone()
    })
    .await
    .unwrap();
    assert!(mgr.update_server("policy", cfg.clone()).await.is_err());
    let live = mgr.get_server("policy").unwrap();
    assert_eq!(live.url, url);
    assert_eq!(live.status, "connected");
    assert_eq!(live.hooks.len(), 2);
    assert_eq!(
        mgr.on_client_authorize(
            HookClientInfo::default(),
            HookAuthzAction::Publish,
            "forbidden/topic"
        )
        .await,
        Some(false)
    );

    cfg.url = "file:///tmp/invalid".into();
    assert!(mgr
        .register_server_sync(ExHookServerConfig {
            name: "invalid".into(),
            ..cfg
        })
        .is_err());
    server.abort();
}

#[tokio::test]
async fn http_discovery_rejects_redirects() {
    let (url, destination) = spawn_http_exhook_server().await;
    let app = Router::new().route(
        "/v1/provider/loaded",
        post(move || async move {
            axum::response::Redirect::temporary(&format!("{url}/v1/provider/loaded"))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let redirect = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mgr = ExHookManager::default();
    let error = mgr
        .register_server(ExHookServerConfig {
            name: "redirect".into(),
            url: format!("http://{addr}"),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(error.to_string().contains("307"));
    assert!(!mgr.has_any_hooks());
    redirect.abort();
    destination.abort();
}

#[tokio::test]
async fn concurrent_writers_publish_consistent_masks_and_chains() {
    let mgr = Arc::new(ExHookManager::default());
    let start = Arc::new(std::sync::Barrier::new(3));
    let writers = [HookPoint::ClientAuthenticate, HookPoint::ClientAuthorize].map(|hook| {
        let mgr = mgr.clone();
        let start = start.clone();
        std::thread::spawn(move || {
            let id = mgr.add_local_hook("security", hook, 1, vec![], Arc::new(DenyAuthHook));
            start.wait();
            for _ in 0..500 {
                assert!(mgr.set_local_hook_enabled(&id, false));
                assert!(!mgr.has_hook(hook));
                assert!(mgr.set_local_hook_enabled(&id, true));
                assert!(mgr.has_hook(hook));
            }
        })
    });
    let fixed = HookPoint::MessagePublish;
    mgr.add_local_hook("fixed", fixed, 1, vec![], Arc::new(DenyAuthHook));
    start.wait();
    for _ in 0..2000 {
        assert!(mgr.has_hook(fixed));
        assert_eq!(
            mgr.run_hook(fixed, HookRequest::for_hook(fixed))
                .await
                .executed_count,
            1
        );
    }
    for writer in writers {
        writer.join().unwrap();
    }
    for hook in HookPoint::ALL {
        let result = mgr.run_hook(hook, HookRequest::for_hook(hook)).await;
        assert_eq!(mgr.has_hook(hook), result.executed_count == 1);
    }
}

struct PauseHook {
    entered: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

#[async_trait]
impl HookCallback for PauseHook {
    async fn on_hook(&self, _: HookPoint, _: &HookRequest) -> HookOutcome {
        self.entered.notify_one();
        self.resume.notified().await;
        HookOutcome::Ignore
    }
}

#[tokio::test]
async fn in_flight_hook_uses_original_remote_generation() {
    let (url, server) = spawn_http_exhook_server().await;
    let mgr = Arc::new(ExHookManager::default());
    let pause = Arc::new(PauseHook {
        entered: Default::default(),
        resume: Default::default(),
    });
    mgr.add_local_hook(
        "pause",
        HookPoint::MessagePublish,
        priority::HIGH,
        vec![],
        pause.clone(),
    );
    mgr.register_server(ExHookServerConfig {
        name: "old".into(),
        url: url.clone(),
        ..Default::default()
    })
    .await
    .unwrap();
    let worker = mgr.clone();
    let running = tokio::spawn(async move {
        worker
            .on_message_publish(HookMessage {
                topic: "iot/temp".into(),
                ..Default::default()
            })
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), pause.entered.notified())
        .await
        .unwrap();
    mgr.update_server(
        "old",
        ExHookServerConfig {
            url: format!("{url}/different"),
            hooks: vec![HookSpec {
                name: "client.authenticate".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    pause.resume.notify_one();
    assert_eq!(running.await.unwrap().unwrap().payload, b":http-enriched");
    mgr.remove_local_hooks_by_owner("pause");
    assert!(!mgr.has_hook(HookPoint::MessagePublish));
    assert!(mgr.has_hook(HookPoint::ClientAuthenticate));
    server.abort();
}

#[tokio::test]
async fn delayed_discovery_cannot_update_a_replacement_server() {
    let gate = Arc::new(PauseHook {
        entered: Default::default(),
        resume: Default::default(),
    });
    let handler = gate.clone();
    let app = Router::new().route(
        "/v1/provider/loaded",
        post(move || async move {
            handler.entered.notify_one();
            handler.resume.notified().await;
            Json(serde_json::json!({"hooks": [{"name": "client.authenticate"}]}))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mgr = Arc::new(ExHookManager::default());
    let cfg = ExHookServerConfig {
        name: "deferred".into(),
        url: format!("http://{addr}"),
        enable: false,
        ..Default::default()
    };
    mgr.register_server(cfg.clone()).await.unwrap();
    for enable_only in [true, false] {
        let worker = mgr.clone();
        let mut update = cfg.clone();
        update.enable = true;
        let pending = tokio::spawn(async move {
            if enable_only {
                worker.set_server_enabled("deferred", true).await
            } else {
                worker.update_server("deferred", update).await
            }
        });
        tokio::time::timeout(Duration::from_secs(2), gate.entered.notified())
            .await
            .unwrap();
        mgr.unregister_server("deferred").await.unwrap();
        mgr.register_server(cfg.clone()).await.unwrap();
        gate.resume.notify_one();
        assert!(matches!(
            pending.await.unwrap(),
            Err(ExHookError::NotFound(_))
        ));
        assert!(!mgr.get_server("deferred").unwrap().enable);
        assert!(!mgr.has_any_hooks());
    }
    server.abort();
}

#[cfg(not(feature = "grpc"))]
#[test]
fn grpc_registration_requires_feature() {
    let manager = ExHookManager::new("test-node");
    let result = manager.register_server_sync(ExHookServerConfig {
        name: "grpc".into(),
        url: "http://127.0.0.1:9000".into(),
        protocol: ExHookProtocol::GrpcCompat,
        ..Default::default()
    });
    assert!(matches!(result, Err(ExHookError::RemoteRpc(message))
        if message == "ExHook gRPC transport requires the `grpc` feature of `relayx-exhook`"));
}
