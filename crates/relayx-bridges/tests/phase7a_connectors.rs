//! Phase 7A integration tests: Three-layer Connector / Action / Source ResourceRegistry,
//! OAuth 2.0 `client_credentials` token provider, live connectivity probes, referential
//! integrity, and end-to-end `BridgeManager` interop.

use parking_lot::Mutex;
use relayx_bridges::{
    ActionConfig, BridgeConfig, BridgeError, BridgeHealth, BridgeManager, BridgeMessage, Connector,
    ConnectorConfig, ConnectorKind, ConnectorStatus, OAuth2Config, OAuth2TokenProvider,
    ResourceRegistry, Sink, SourceConfig, WebhookSink,
};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;
#[cfg(feature = "db")]
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    required_bearer: impl Fn() -> Option<String> + Send + 'static,
) -> (SocketAddr, Arc<Mutex<Vec<CapturedHttpRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_c = Arc::clone(&log);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log_i = Arc::clone(&log_c);
            let req_auth = required_bearer();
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

#[cfg(feature = "db")]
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

#[cfg(feature = "db")]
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
async fn oauth2_and_http_probes_validate_urls_and_refuse_redirects() {
    use relayx_bridges::connector::probe::probe_connector_live;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cfg = oauth2_cfg(addr, "sensitive", 60, false);
    cfg.token_url = format!("http://user:password@{addr}/token?key=private");
    let debug = format!("{cfg:?}");
    for value in ["sensitive", "password", "private", "acme"] {
        assert!(!debug.contains(value));
    }
    for invalid in ["https:///no-host", "http://127.0.0.1/unsafe path"] {
        cfg.token_url = invalid.into();
        assert!(cfg.validate().is_err());
        let probe = probe_connector_live(
            "test",
            ConnectorKind::Webhook,
            &json!({"url":invalid}),
            None,
        )
        .await;
        assert!(!probe.ok);
        assert!(probe.message.contains("probe URL"));
    }
    let redirect = tokio::spawn(async move {
        for code in [
            "307 Temporary Redirect",
            "308 Permanent Redirect",
            "307 Temporary Redirect",
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_http_request(&mut stream).await.unwrap();
            let status = format!("{code}\r\nLocation: http://{addr}/other");
            write_http_response(&mut stream, &status, "").await;
        }
    });
    cfg.token_url = format!("http://{addr}/token");
    let provider = OAuth2TokenProvider::new(cfg).unwrap();
    assert!(matches!(
        provider.get_token().await,
        Err(BridgeError::Http { status: 307, .. })
    ));
    let config = json!({"url":format!("http://{addr}/probe")});
    let probe = probe_connector_live("test", ConnectorKind::Webhook, &config, None).await;
    assert!(!probe.ok);
    assert!(probe.message.contains("308"));
    let config = json!({"endpoint":format!("http://{addr}")});
    let native = probe_connector_live("test", ConnectorKind::ClickHouse, &config, None).await;
    assert!(!native.ok);
    assert!(native.message.contains("307"));
    redirect.await.unwrap();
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
        config: json!({ "broker": "127.0.0.1:9092" }),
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
            parameters: json!({ "topic": "device-cmds", "topic_template": "cmds/in" }),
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
async fn test_connector_live_probe_http_oauth2_and_failure() {
    let (oauth_addr, _, _) = spawn_mock_oauth2_server(3_600, "bad-secret").await;
    let (hook_addr, hook_log) = spawn_mock_webhook_server(|| Some("tok-1".into())).await;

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
}

#[cfg(feature = "db")]
#[tokio::test]
async fn test_connector_live_probe_redis_and_failure() {
    let redis_addr = spawn_mock_redis_server().await;
    let reg = ResourceRegistry::new();
    // Live Redis RESP probe succeeds against mock Redis server.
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
    let (hook_addr, hook_log) = spawn_mock_webhook_server(|| None).await;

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

fn webhook_connector(url: &str) -> ConnectorConfig {
    ConnectorConfig {
        name: "hook".into(),
        kind: ConnectorKind::Webhook,
        enabled: true,
        config: json!({ "url": url }),
        oauth2: None,
        description: String::new(),
    }
}

fn webhook_action(name: &str) -> ActionConfig {
    ActionConfig {
        name: name.into(),
        connector: "hook".into(),
        enabled: true,
        parameters: json!({}),
        topics: vec![],
        description: String::new(),
    }
}

#[test]
fn racing_action_and_connector_deletion_never_orphans_a_bridge() {
    let mgr = BridgeManager::new();
    let reg = mgr.resources();
    let start = Barrier::new(2);
    let names: Vec<_> = (0..100).map(|i| format!("hook{i}")).collect();
    for name in &names {
        let mut connector = webhook_connector("http://localhost");
        connector.name = name.clone();
        reg.create_connector(connector).unwrap();
    }
    let (created, deleted) = std::thread::scope(|scope| {
        let creator = scope.spawn(|| {
            names
                .iter()
                .map(|name| {
                    let mut action = webhook_action(name);
                    action.connector = name.clone();
                    start.wait();
                    reg.create_action(action)
                })
                .collect::<Vec<_>>()
        });
        let deleted = names
            .iter()
            .map(|name| {
                start.wait();
                reg.delete_connector(name, false)
            })
            .collect::<Vec<_>>();
        (creator.join().unwrap(), deleted)
    });
    for ((name, child), deletion) in names.iter().zip(created).zip(deleted) {
        let exists = reg.get_connector(name).is_some();
        assert_eq!(deletion.is_err(), exists);
        assert_eq!(child.is_ok(), exists);
        assert_eq!(reg.get_action(name).is_some(), exists);
        assert_eq!(mgr.get(&format!("action:{name}")).is_some(), exists);
    }
}

async fn wait_for_delivery(reg: &ResourceRegistry, name: &str, count: u64) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while reg.get_action(name).unwrap().metrics.success < count {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_updates_preserve_action_config_and_restore_prior_bridges() {
    let (addr, log) = spawn_mock_webhook_server(|| None).await;
    let mgr = BridgeManager::new();
    let reg = mgr.resources();
    let original = webhook_connector(&format!("http://{addr}/original"));
    reg.create_connector(original.clone()).unwrap();
    let mut first = webhook_action("first");
    first.parameters = json!({"method": "POST"});
    reg.create_action(first.clone()).unwrap();
    reg.create_action(webhook_action("last")).unwrap();

    for method in [json!(42), json!("invalid method")] {
        let mut bad = first.clone();
        bad.parameters["method"] = method.clone();
        assert!(reg.update_action("first", bad).is_err());
        assert_eq!(
            reg.get_action("first").unwrap().parameters,
            first.parameters
        );
        assert!(mgr.get("action:first").unwrap().enable);

        // The first action overrides method, so only the second fails.
        let mut candidate = webhook_connector(&format!("http://{addr}/replacement"));
        candidate.config["method"] = method;
        assert!(reg.update_connector("hook", candidate).is_err());
        assert_eq!(reg.get_connector("hook").unwrap().config, original.config);
    }
    for name in ["first", "last"] {
        mgr.send_to_bridge(&format!("action:{name}"), BridgeMessage::new("t", vec![]))
            .unwrap();
        wait_for_delivery(reg, name, 1).await;
    }
    let log = log.lock();
    assert_eq!(log.len(), 2);
    assert!(log
        .iter()
        .all(|req| req.method_line.starts_with("POST /original ")));
}

#[test]
fn standalone_registry_validates_actions_and_sources_before_commit() {
    let reg = ResourceRegistry::new();
    let mut connector = webhook_connector("http://localhost");
    connector.kind = ConnectorKind::Kafka;
    connector.config = json!({"broker":"localhost:9092"});
    reg.create_connector(connector).unwrap();
    assert!(reg.create_action(webhook_action("missing_topic")).is_err());
    assert!(reg.list_actions().is_empty());
    let mut source = SourceConfig {
        name: "input".into(),
        connector: "hook".into(),
        enabled: true,
        parameters: json!({"topic": "events"}),
        description: String::new(),
    };
    reg.create_source(source.clone()).unwrap();
    source.parameters = json!({"topic": 123});
    assert!(reg.update_source("input", source).is_err());
    assert_eq!(
        reg.get_source("input").unwrap().parameters["topic"],
        "events"
    );
}

#[tokio::test]
async fn webhook_action_refreshes_oauth2_during_live_delivery() {
    let (auth, hits, _) = spawn_mock_oauth2_server(1, "bad-secret").await;
    let issued = Arc::clone(&hits);
    let (addr, log) =
        spawn_mock_webhook_server(move || Some(format!("tok-{}", issued.load(Ordering::SeqCst))))
            .await;
    let mgr = BridgeManager::new();
    let reg = mgr.resources();
    let mut connector = webhook_connector(&format!("http://{addr}/events"));
    connector.oauth2 = Some(oauth2_cfg(auth, "secret", 0, false));
    reg.create_connector(connector).unwrap();
    reg.create_action(webhook_action("live")).unwrap();
    for count in 1..=2 {
        if count == 2 {
            tokio::time::sleep(Duration::from_millis(1050)).await;
        }
        mgr.send_to_bridge("action:live", BridgeMessage::new("t", vec![1]))
            .unwrap();
        wait_for_delivery(reg, "live", count).await;
    }
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let log = log.lock();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].authorization.as_deref(), Some("Bearer tok-1"));
    assert_eq!(log[1].authorization.as_deref(), Some("Bearer tok-2"));
}

#[cfg(feature = "mq")]
#[test]
fn failed_kafka_source_build_rolls_back_the_action_and_connector() {
    let mgr = BridgeManager::new();
    let reg = mgr.resources();
    let mut connector = ConnectorConfig {
        name: "kafka".into(),
        kind: ConnectorKind::Kafka,
        enabled: true,
        config: json!({"broker": "localhost:9092"}),
        oauth2: None,
        description: String::new(),
    };
    reg.upsert_connector(connector.clone()).unwrap();
    reg.upsert_action(ActionConfig {
        name: "out".into(),
        connector: "kafka".into(),
        enabled: true,
        parameters: json!({"broker":"localhost:9093", "topic":"out"}),
        topics: vec![],
        description: String::new(),
    })
    .unwrap();
    let mut source = SourceConfig {
        name: "in".into(),
        connector: "kafka".into(),
        enabled: true,
        parameters: json!({"topic":"in"}),
        description: String::new(),
    };
    reg.upsert_source(source.clone()).unwrap();
    source.parameters = json!({"topic":""});
    assert!(reg.upsert_source(source).is_err());
    assert_eq!(reg.get_source("in").unwrap().parameters["topic"], "in");

    connector.enabled = false;
    connector.config["broker"] = json!("");
    assert!(reg.upsert_connector(connector).is_err());
    assert!(reg.get_connector("kafka").unwrap().enabled);
    assert!(mgr.get("action:out").unwrap().enable);
    assert!(mgr.get("source:in").unwrap().enable);
    for enabled in [false, true] {
        reg.set_connector_enabled("kafka", enabled).unwrap();
        assert_eq!(mgr.get("action:out").unwrap().enable, enabled);
        assert_eq!(mgr.get("source:in").unwrap().enable, enabled);
    }
    reg.delete_connector("kafka", true).unwrap();
    assert!(mgr.list().is_empty());
}

#[test]
fn cloud_actions_inherit_oauth2_unless_overridden() {
    let auth = oauth2_cfg("127.0.0.1:8080".parse().unwrap(), "secret", 10, false);
    for (kind, config) in [
        (
            ConnectorKind::GcpPubSub,
            json!({"project_id":"p","topic":"t"}),
        ),
        (
            ConnectorKind::AzureEventHubs,
            json!({"endpoint":"http://localhost","event_hub":"t"}),
        ),
    ] {
        let reg = ResourceRegistry::new();
        reg.create_connector(ConnectorConfig {
            name: "cloud".into(),
            kind,
            enabled: true,
            config,
            oauth2: Some(auth.clone()),
            description: String::new(),
        })
        .unwrap();
        let mut action = webhook_action("publish");
        action.connector = "cloud".into();
        let mut custom = auth.clone();
        custom.client_id = "custom".into();
        for (parameters, expected) in [
            (json!({}), "emqx-client"),
            (json!({"oauth2":custom}), "custom"),
        ] {
            action.parameters = parameters;
            reg.upsert_action(action.clone()).unwrap();
            let config = reg.compile_action_bridge_spec("publish").unwrap().config;
            let provider = match config {
                BridgeConfig::GcpPubsub(cfg) => cfg.oauth2,
                BridgeConfig::AzureEventHubs(cfg) => cfg.oauth2,
                _ => panic!("unexpected cloud connector"),
            };
            assert_eq!(provider.unwrap().client_id, expected);
        }
    }
}

#[tokio::test]
async fn webhook_batch_and_probe_share_token_and_respect_explicit_auth() {
    let (auth, hits, _) = spawn_mock_oauth2_server(3600, "bad-secret").await;
    for explicit in [false, true] {
        let expected = if explicit { "custom" } else { "tok-1" };
        let (addr, log) = spawn_mock_webhook_server(move || Some(expected.into())).await;
        let reg = ResourceRegistry::new();
        let mut connector = webhook_connector(&format!("http://{addr}/events"));
        connector.oauth2 = Some(oauth2_cfg(auth, "secret", 0, false));
        reg.create_connector(connector).unwrap();
        let mut action = webhook_action("batch");
        if explicit {
            action.parameters = json!({"headers": [["aUtHoRiZaTiOn", "Bearer custom"]]});
        }
        reg.create_action(action).unwrap();
        let BridgeConfig::Webhook(config) = reg.compile_action_bridge_spec("batch").unwrap().config
        else {
            panic!("expected webhook")
        };
        let sink = WebhookSink::new("batch", config).unwrap();
        assert_eq!(sink.health_check().await, BridgeHealth::Connected);
        let msg = BridgeMessage::new("t", vec![1]);
        sink.send_batch(&[msg.clone(), msg]).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let log = log.lock();
        assert_eq!(log.len(), 2);
        assert!(log[0].method_line.starts_with("HEAD "));
        assert!(log[1].body.starts_with('['));
        for req in log.iter() {
            assert_eq!(req.authorization, Some(format!("Bearer {expected}")));
        }
    }
}
