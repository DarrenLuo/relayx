//! Phase 7A integration tests: Three-layer Connector / Action / Source ResourceRegistry,
//! OAuth 2.0 `client_credentials` token provider, live connectivity probes, referential
//! integrity, and end-to-end `BridgeManager` interop.

use parking_lot::Mutex;
use relayx_bridges::{
    ActionConfig, BridgeConfig, BridgeError, BridgeManager, BridgeMessage, ConnectorConfig,
    ConnectorKind, ConnectorStatus, OAuth2Config, OAuth2TokenProvider, ResourceRegistry,
    SourceConfig,
};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone)]
struct CapturedHttpRequest {
    method_line: String,
    authorization: Option<String>,
    body: String,
}

async fn read_http_request(stream: &mut TcpStream) -> Option<CapturedHttpRequest> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let method_line = lines.next().unwrap_or_default().to_string();
    let mut content_len: usize = 0;
    let mut authorization = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            } else if key == "authorization" {
                authorization = Some(val);
            }
        }
    }

    while buf.len() < header_end + content_len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body =
        String::from_utf8_lossy(&buf[header_end..buf.len().min(header_end + content_len)]).into();
    Some(CapturedHttpRequest {
        method_line,
        authorization,
        body,
    })
}

async fn write_http_response(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn spawn_mock_oauth2_server(
    expires_in: u64,
    reject_secret: &'static str,
) -> (
    SocketAddr,
    Arc<AtomicU64>,
    Arc<Mutex<Vec<CapturedHttpRequest>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let log = Arc::new(Mutex::new(Vec::new()));
    let hits_c = Arc::clone(&hits);
    let log_c = Arc::clone(&log);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits_i = Arc::clone(&hits_c);
            let log_i = Arc::clone(&log_c);
            tokio::spawn(async move {
                let Some(req) = read_http_request(&mut stream).await else {
                    return;
                };
                log_i.lock().push(req.clone());
                if req.body.contains(reject_secret) {
                    write_http_response(
                        &mut stream,
                        "401 Unauthorized",
                        r#"{"error":"invalid_client"}"#,
                    )
                    .await;
                    return;
                }
                let seq = hits_i.fetch_add(1, Ordering::SeqCst) + 1;
                let payload = json!({
                    "access_token": format!("tok-{seq}"),
                    "token_type": "Bearer",
                    "expires_in": expires_in
                })
                .to_string();
                write_http_response(&mut stream, "200 OK", &payload).await;
            });
        }
    });

    (addr, hits, log)
}

async fn spawn_mock_webhook_server(
    required_bearer: Option<String>,
) -> (SocketAddr, Arc<Mutex<Vec<CapturedHttpRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_c = Arc::clone(&log);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log_i = Arc::clone(&log_c);
            let req_auth = required_bearer.clone();
            tokio::spawn(async move {
                let Some(req) = read_http_request(&mut stream).await else {
                    return;
                };
                log_i.lock().push(req.clone());
                if let Some(expected) = req_auth {
                    let expected_hdr = format!("Bearer {expected}");
                    if req.authorization.as_deref() != Some(expected_hdr.as_str()) {
                        write_http_response(
                            &mut stream,
                            "401 Unauthorized",
                            r#"{"error":"missing or invalid bearer token"}"#,
                        )
                        .await;
                        return;
                    }
                }
                write_http_response(&mut stream, "200 OK", r#"{"ok":true}"#).await;
            });
        }
    });

    (addr, log)
}

async fn read_resp_command(reader: &mut BufReader<TcpStream>) -> Option<Vec<String>> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.ok()?;
    if n == 0 || !line.starts_with('*') {
        return None;
    }
    let argc: usize = line[1..].trim().parse().ok()?;
    let mut args = Vec::with_capacity(argc);
    for _ in 0..argc {
        line.clear();
        reader.read_line(&mut line).await.ok()?;
        let len: usize = line.strip_prefix('$')?.trim().parse().ok()?;
        let mut buf = vec![0u8; len + 2];
        reader.read_exact(&mut buf).await.ok()?;
        args.push(String::from_utf8_lossy(&buf[..len]).into_owned());
    }
    Some(args)
}

async fn spawn_mock_redis_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                while let Some(cmd) = read_resp_command(&mut reader).await {
                    let is_ping = cmd
                        .first()
                        .map(|c| c.eq_ignore_ascii_case("PING"))
                        .unwrap_or(false);
                    let reply: &[u8] = if is_ping { b"+PONG\r\n" } else { b"+OK\r\n" };
                    if reader.get_mut().write_all(reply).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn oauth2_cfg(addr: SocketAddr, secret: &str, margin: u64, basic: bool) -> OAuth2Config {
    OAuth2Config {
        token_url: format!("http://{addr}/oauth/token"),
        client_id: "emqx-client".into(),
        client_secret: secret.into(),
        scopes: vec!["write:telemetry".into(), "read:devices".into()],
        audience: Some("https://iot.example.com".into()),
        refresh_margin_secs: margin,
        timeout_ms: 3_000,
        use_basic_auth: basic,
        extra_params: vec![("tenant".into(), "acme".into())],
    }
}

#[tokio::test]
async fn test_oauth2_token_provider_caching_refresh_basic_and_errors() {
    let (addr, hits, log) = spawn_mock_oauth2_server(3_600, "bad-secret").await;
    let cfg = oauth2_cfg(addr, "super-secret-value", 60, false);
    assert!(!format!("{cfg:?}").contains("super-secret-value"));

    let provider = Arc::new(OAuth2TokenProvider::new(cfg).unwrap());
    // Concurrent callers coalesce into a single upstream fetch via single-flight lock.
    let (r1, r2, r3) = tokio::join!(
        provider.get_token(),
        provider.get_token(),
        provider.get_authorization_header(),
    );
    let t1 = r1.unwrap();
    assert_eq!(t1.access_token, "tok-1");
    assert_eq!(r2.unwrap().access_token, "tok-1");
    assert_eq!(r3.unwrap(), "Bearer tok-1");
    assert_eq!(provider.fetch_count(), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(!format!("{t1:?}").contains("tok-1"));

    let body = log.lock()[0].body.clone();
    assert!(body.contains("grant_type=client_credentials"));
    assert!(body.contains("client_id=emqx-client"));
    assert!(body.contains("audience=https%3A%2F%2Fiot.example.com"));
    assert!(body.contains("tenant=acme"));

    // Explicit invalidation forces a new upstream fetch.
    provider.invalidate().await;
    assert_eq!(provider.get_access_token().await.unwrap(), "tok-2");
    assert_eq!(provider.fetch_count(), 2);

    // Proactive refresh margin >= expires_in forces immediate refresh on next call.
    let (short_addr, short_hits, _) = spawn_mock_oauth2_server(2, "bad-secret").await;
    let short_provider =
        OAuth2TokenProvider::new(oauth2_cfg(short_addr, "good-secret", 5, false)).unwrap();
    assert_eq!(short_provider.get_access_token().await.unwrap(), "tok-1");
    assert_eq!(short_provider.get_access_token().await.unwrap(), "tok-2");
    assert_eq!(short_hits.load(Ordering::SeqCst), 2);

    // Basic auth header mode omits client_secret from form body.
    let (basic_addr, _, basic_log) = spawn_mock_oauth2_server(3_600, "bad-secret").await;
    let basic_provider =
        OAuth2TokenProvider::new(oauth2_cfg(basic_addr, "s3cr3t", 60, true)).unwrap();
    assert_eq!(basic_provider.get_access_token().await.unwrap(), "tok-1");
    let captured = basic_log.lock()[0].clone();
    assert!(captured
        .authorization
        .as_deref()
        .unwrap_or_default()
        .starts_with("Basic "));
    assert!(!captured.body.contains("s3cr3t"));

    // Upstream HTTP 401 surfaces as BridgeError::Http { status: 401, .. }.
    let bad_provider = OAuth2TokenProvider::new(oauth2_cfg(addr, "bad-secret", 60, false)).unwrap();
    let err = bad_provider.get_token().await.unwrap_err();
    assert!(matches!(err, BridgeError::Http { status: 401, .. }));
}

#[tokio::test]
async fn test_resource_registry_crud_referential_integrity_and_cascade() {
    let reg = ResourceRegistry::new();

    let c_http = reg
        .create_connector(ConnectorConfig {
            name: "corp_webhook".into(),
            kind: ConnectorKind::Webhook,
            enabled: true,
            config: json!({ "url": "http://127.0.0.1:18080/ingest" }),
            oauth2: None,
            description: "Primary webhook".into(),
        })
        .unwrap();
    assert_eq!(c_http.kind, ConnectorKind::Webhook);
    assert_eq!(c_http.status, ConnectorStatus::Connecting);

    reg.create_connector(ConnectorConfig {
        name: "events_kafka".into(),
        kind: ConnectorKind::Kafka,
        enabled: true,
        config: json!({ "brokers": ["127.0.0.1:9092"] }),
        oauth2: None,
        description: "Kafka cluster".into(),
    })
    .unwrap();
    assert_eq!(reg.list_connectors().len(), 2);

    // Webhook does not support ingress sources.
    let bad_src = reg.create_source(SourceConfig {
        name: "bad_webhook_src".into(),
        connector: "corp_webhook".into(),
        enabled: true,
        parameters: json!({}),
        description: String::new(),
    });
    assert!(bad_src.is_err());

    // Create valid Action on Webhook and valid Source on Kafka.
    let act = reg
        .create_action(ActionConfig {
            name: "forward_alerts".into(),
            connector: "corp_webhook".into(),
            enabled: true,
            parameters: json!({ "method": "POST" }),
            topics: vec!["alerts/#".into()],
            description: "Forward alerts".into(),
        })
        .unwrap();
    assert_eq!(act.connector_kind, ConnectorKind::Webhook);

    let src = reg
        .create_source(SourceConfig {
            name: "consume_cmds".into(),
            connector: "events_kafka".into(),
            enabled: true,
            parameters: json!({ "topic": "device-cmds", "mqtt_topic": "cmds/in" }),
            description: "Kafka ingress".into(),
        })
        .unwrap();
    assert_eq!(src.connector_kind, ConnectorKind::Kafka);

    // Connector view reports dependent actions/sources.
    assert_eq!(
        reg.get_connector("corp_webhook").unwrap().dependent_actions,
        vec!["forward_alerts"]
    );
    assert_eq!(
        reg.get_connector("events_kafka").unwrap().dependent_sources,
        vec!["consume_cmds"]
    );

    // Kind mutation is blocked while dependents exist.
    let kind_change = reg.update_connector(
        "corp_webhook",
        ConnectorConfig {
            name: "corp_webhook".into(),
            kind: ConnectorKind::Redis,
            enabled: true,
            config: json!({ "server": "127.0.0.1:6379" }),
            oauth2: None,
            description: String::new(),
        },
    );
    assert!(kind_change.is_err());

    // Referential integrity blocks force=false delete while dependents exist.
    assert!(reg.delete_connector("corp_webhook", false).is_err());
    assert!(reg.get_connector("corp_webhook").is_some());
    assert!(reg.get_action("forward_alerts").is_some());

    // force=true cascades deletion cleanly to actions/sources.
    assert!(reg.delete_connector("corp_webhook", true).unwrap());
    assert!(reg.get_connector("corp_webhook").is_none());
    assert!(reg.get_action("forward_alerts").is_none());

    assert!(reg.delete_connector("events_kafka", false).is_err());
    assert!(reg.delete_connector("events_kafka", true).unwrap());
    assert!(reg.get_source("consume_cmds").is_none());
}

#[tokio::test]
async fn test_connector_live_probe_http_oauth2_redis_and_failure() {
    let (oauth_addr, _, _) = spawn_mock_oauth2_server(3_600, "bad-secret").await;
    let (hook_addr, hook_log) = spawn_mock_webhook_server(Some("tok-1".into())).await;
    let redis_addr = spawn_mock_redis_server().await;

    let reg = ResourceRegistry::new();

    // 1. OAuth2-protected HTTP Webhook probe succeeds and transmits Bearer token.
    reg.create_connector(ConnectorConfig {
        name: "secure_hook".into(),
        kind: ConnectorKind::Webhook,
        enabled: true,
        config: json!({ "url": format!("http://{hook_addr}/health"), "timeout_ms": 2000 }),
        oauth2: Some(oauth2_cfg(oauth_addr, "valid-secret", 60, false)),
        description: "OAuth2 webhook".into(),
    })
    .unwrap();
    let res = reg.probe_connector("secure_hook").await.unwrap();
    assert!(res.ok, "expected OAuth2 probe ok, got: {}", res.message);
    assert_eq!(res.status, ConnectorStatus::Connected);
    assert_eq!(reg.get_connector("secure_hook").unwrap().metrics.success, 1);
    let view_json = serde_json::to_value(reg.get_connector("secure_hook").unwrap()).unwrap();
    assert_eq!(view_json["oauth2"]["client_id"], "emqx-client");
    assert!(!view_json.to_string().contains("valid-secret"));
    assert_eq!(
        hook_log.lock()[0].authorization.as_deref(),
        Some("Bearer tok-1")
    );

    // 2. Unauthenticated probe against the same 401-protected endpoint fails cleanly.
    reg.create_connector(ConnectorConfig {
        name: "unauth_hook".into(),
        kind: ConnectorKind::Webhook,
        enabled: true,
        config: json!({ "url": format!("http://{hook_addr}/health"), "timeout_ms": 2000 }),
        oauth2: None,
        description: "Missing auth".into(),
    })
    .unwrap();
    let unauth = reg.probe_connector("unauth_hook").await.unwrap();
    assert!(!unauth.ok);
    assert_eq!(unauth.status, ConnectorStatus::Disconnected);
    assert_eq!(reg.get_connector("unauth_hook").unwrap().metrics.failed, 1);

    // 3. Live Redis RESP probe succeeds against mock Redis server.
    reg.create_connector(ConnectorConfig {
        name: "cache_redis".into(),
        kind: ConnectorKind::Redis,
        enabled: true,
        config: json!({ "server": redis_addr.to_string(), "timeout_ms": 2000 }),
        oauth2: None,
        description: "Mock Redis".into(),
    })
    .unwrap();
    let redis_res = reg.probe_connector("cache_redis").await.unwrap();
    assert!(
        redis_res.ok,
        "expected Redis probe ok, got: {}",
        redis_res.message
    );
    assert_eq!(redis_res.status, ConnectorStatus::Connected);

    // 4. Unreachable endpoint reports Disconnected and increments failure metrics.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    reg.create_connector(ConnectorConfig {
        name: "dead_redis".into(),
        kind: ConnectorKind::Redis,
        enabled: true,
        config: json!({ "server": closed_addr.to_string(), "timeout_ms": 500 }),
        oauth2: None,
        description: "Closed port".into(),
    })
    .unwrap();
    let dead_res = reg.probe_connector("dead_redis").await.unwrap();
    assert!(!dead_res.ok);
    assert_eq!(dead_res.status, ConnectorStatus::Disconnected);
    assert_eq!(reg.get_connector("dead_redis").unwrap().metrics.failed, 1);
}

#[tokio::test]
async fn test_resource_registry_bridge_manager_e2e_interop() {
    let (oauth_addr, _, _) = spawn_mock_oauth2_server(3_600, "bad-secret").await;
    let (hook_addr, hook_log) = spawn_mock_webhook_server(None).await;

    let mgr = BridgeManager::new();
    let res = mgr.resources();
    assert!(!mgr.has_active_bridges());

    res.create_connector(ConnectorConfig {
        name: "corp_http".into(),
        kind: ConnectorKind::Webhook,
        enabled: true,
        config: json!({ "url": format!("http://{hook_addr}/events"), "timeout_ms": 2000 }),
        oauth2: Some(oauth2_cfg(oauth_addr, "ok-secret", 60, false)),
        description: "Corporate event endpoint".into(),
    })
    .unwrap();

    let act = res
        .create_action(ActionConfig {
            name: "push_temp".into(),
            connector: "corp_http".into(),
            enabled: true,
            parameters: json!({ "method": "POST", "body_template": "{\"t\":${payload}}" }),
            topics: vec!["factory/+/temp".into()],
            description: "Forward temperature".into(),
        })
        .unwrap();
    assert_eq!(act.bridge_id.as_deref(), Some("action:push_temp"));
    assert!(mgr.has_active_bridges());
    assert!(mgr.get("action:push_temp").is_some());

    // Async OAuth2 BridgeSpec compilation injects Authorization: Bearer header.
    let compiled = res
        .compile_action_bridge_spec_with_oauth2("push_temp")
        .await
        .unwrap();
    match compiled.config {
        BridgeConfig::Webhook(w) => {
            assert!(w
                .headers
                .iter()
                .any(|(k, v)| k == "Authorization" && v == "Bearer tok-1"));
        }
        other => panic!("expected Webhook BridgeConfig, got {other:?}"),
    }

    // Publish through BridgeManager and verify live delivery to the loopback HTTP sink.
    mgr.on_publish(&BridgeMessage::new("factory/line1/temp", b"42.5".to_vec()));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let delivered_ok = !hook_log.lock().is_empty();
        let metrics_ok = res
            .get_action("push_temp")
            .is_some_and(|v| v.metrics.success >= 1);
        if delivered_ok && metrics_ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let delivered = hook_log.lock().clone();
    assert_eq!(delivered.len(), 1);
    assert!(delivered[0].method_line.starts_with("POST /events"));
    assert_eq!(delivered[0].body, r#"{"t":42.5}"#);

    let act_view = res.get_action("push_temp").unwrap();
    assert!(act_view.metrics.success >= 1);

    // Cascade-deleting connector tears down the linked runtime bridge in BridgeManager.
    assert!(res.delete_connector("corp_http", true).unwrap());
    assert!(mgr.get("action:push_temp").is_none());
    assert!(!mgr.has_active_bridges());
}
