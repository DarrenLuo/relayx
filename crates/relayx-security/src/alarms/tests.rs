use super::*;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Mutex as AsyncMutex;

#[test]
fn test_alarm_lifecycle_and_audit_query() {
    let alarms = AlarmManager::new("relayx@127.0.0.1", HashMap::new(), vec![], None);
    let a = alarms.activate("high_memory", "RAM > 85%", serde_json::json!({"pct": 88}));
    assert!(a.active);
    assert_eq!(alarms.active_count(), 1);
    assert!(alarms.list_history().is_empty());

    let deact = alarms.deactivate("high_memory").unwrap();
    assert!(!deact.active);
    assert!(deact.deactivated_at_ms.is_some());
    assert_eq!(alarms.active_count(), 0);
    assert_eq!(alarms.list_history().len(), 1);

    let audit = AuditLogger::new(vec![], None);
    audit.record(
        "admin",
        "ban_client",
        "clientid:bot1",
        "success",
        Some("10.0.0.2".into()),
        serde_json::json!({"reason": "flapping"}),
    );
    audit.record(
        "api-key-1",
        "delete_rule",
        "rules/r1",
        "deny",
        None,
        serde_json::json!({}),
    );

    let denied = audit.query(&AuditFilter {
        result: Some("deny".into()),
        ..Default::default()
    });
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].action, "delete_rule");
}

#[test]
fn test_rfc5424_format_and_injection_sanitization() {
    let entry = StoredAuditEntry {
        id: 42,
        timestamp_ms: 1_700_000_000_123,
        actor: "admin\r\n<134>1 forged".into(),
        action: "ban_client".into(),
        resource: "client]\"\\x\nline2".into(),
        result: "deny".into(),
        source_ip: Some("10.0.0.9".into()),
        details: serde_json::json!({"note": "evil\r\nentry"}),
    };
    let line = format_rfc5424(&entry, 16, "broker-1", "relayx");
    // facility 16 * 8 + severity 4 (warning for deny) = 132
    assert!(line.starts_with("<132>1 2023-11-14T22:13:20.123Z broker-1 relayx - ban_client "));
    assert!(
        !line.contains('\r'),
        "CR must be stripped from RFC 5424 line"
    );
    assert!(
        !line.contains('\n'),
        "LF must be stripped from RFC 5424 line"
    );
    assert!(
        line.contains(r#"resource="client\]\"\\x line2""#),
        "SD-PARAM escapes must protect ], \", and \\: {line}"
    );
}

#[test]
fn test_audit_export_validation_and_secret_redaction() {
    let audit = AuditLogger::new(vec![], None);
    assert!(audit
        .configure_export(AuditExportConfig {
            syslog_facility: 24,
            ..Default::default()
        })
        .is_err());
    assert!(audit
        .configure_export(AuditExportConfig {
            webhook_url: Some("javascript:alert(1)".into()),
            ..Default::default()
        })
        .is_err());
    assert!(audit
        .configure_export(AuditExportConfig {
            syslog_udp_addr: Some("bad-no-port".into()),
            ..Default::default()
        })
        .is_err());
    assert!(audit
        .configure_export(AuditExportConfig {
            webhook_auth_header: Some("Bearer bad\r\nX-Injected: 1".into()),
            ..Default::default()
        })
        .is_err());

    let st = audit
        .configure_export(AuditExportConfig {
            enabled: false,
            webhook_url: Some("https://siem.example.com/ingest".into()),
            webhook_auth_header: Some("Bearer top-secret-token".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(st.has_webhook_auth_header);
    let json = serde_json::to_string(&st).unwrap();
    assert!(!json.contains("top-secret-token"));

    // Blank webhook_auth_header preserves stored secret
    let st2 = audit
        .configure_export(AuditExportConfig {
            enabled: false,
            webhook_url: Some("https://siem.example.com/ingest".into()),
            webhook_auth_header: Some(String::new()),
            ..Default::default()
        })
        .unwrap();
    assert!(st2.has_webhook_auth_header);
}

async fn spawn_mock_webhook_server(
    captured: Arc<AsyncMutex<Vec<(String, serde_json::Value)>>>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cap = Arc::clone(&captured);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = sock.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let content_len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let Ok(n) = sock.read(&mut chunk).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]);
                let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                cap.lock().await.push((head, parsed));
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            });
        }
    });
    (addr, handle)
}

async fn spawn_mock_udp_syslog(
    captured: Arc<AsyncMutex<Vec<String>>>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, _)) = sock.recv_from(&mut buf).await {
            captured
                .lock()
                .await
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
    });
    (addr, handle)
}

async fn spawn_mock_tcp_syslog(
    captured: Arc<AsyncMutex<Vec<String>>>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let store = Arc::clone(&captured);
            tokio::spawn(async move {
                let mut lines = BufReader::new(sock).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    store.lock().await.push(line);
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn test_audit_exporter_live_udp_tcp_and_webhook_delivery() {
    let udp_msgs = Arc::new(AsyncMutex::new(Vec::new()));
    let (udp_addr, udp_task) = spawn_mock_udp_syslog(Arc::clone(&udp_msgs)).await;

    let tcp_msgs = Arc::new(AsyncMutex::new(Vec::new()));
    let (tcp_addr, tcp_task) = spawn_mock_tcp_syslog(Arc::clone(&tcp_msgs)).await;

    let webhook_caps = Arc::new(AsyncMutex::new(Vec::new()));
    let (wh_addr, wh_task) = spawn_mock_webhook_server(Arc::clone(&webhook_caps)).await;

    let audit = AuditLogger::with_hostname("broker-p9", vec![], None);
    let st = audit
        .configure_export(AuditExportConfig {
            enabled: true,
            syslog_udp_addr: Some(udp_addr.to_string()),
            syslog_tcp_addr: Some(tcp_addr.to_string()),
            syslog_facility: 16,
            syslog_app_name: "relayx-p9".into(),
            webhook_url: Some(format!("http://{wh_addr}/siem")),
            webhook_auth_header: Some("Bearer siem-secret-key".into()),
            batch_size: 2,
            flush_interval_ms: 50,
        })
        .unwrap();
    assert!(st.enabled && st.has_webhook_auth_header);

    // 1. Live self-test delivers directly to UDP, TCP, and Webhook
    let test_res = audit.test_export().await;
    assert!(
        test_res.ok && test_res.passed,
        "test_export failed: {test_res:?}"
    );
    assert_eq!(test_res.syslog_ok, Some(true));
    assert_eq!(test_res.syslog_udp_ok, Some(true));
    assert_eq!(test_res.syslog_tcp_ok, Some(true));
    assert_eq!(test_res.webhook_ok, Some(true));

    // 2. Non-blocking AuditLogger::record dispatches a batch of 2 events
    audit.record(
        "admin",
        "create_user",
        "users/alice",
        "success",
        Some("10.0.0.5".into()),
        serde_json::json!({"role": "device"}),
    );
    audit.record(
        "admin",
        "ban_client",
        "clientid/rogue",
        "deny",
        Some("10.0.0.6".into()),
        serde_json::json!({"reason": "abuse"}),
    );

    // Wait briefly for bounded async worker to flush
    for _ in 0..40 {
        let s = audit.export_status();
        if s.exported_syslog >= 4 && s.exported_webhook >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let final_status = audit.export_status();
    assert!(final_status.exported_syslog >= 4, "status={final_status:?}");
    assert!(
        final_status.exported_webhook >= 2,
        "status={final_status:?}"
    );
    assert_eq!(final_status.export_errors, 0);
    assert_eq!(final_status.dropped_queue_full, 0);

    let udp_rec = udp_msgs.lock().await;
    assert!(udp_rec
        .iter()
        .any(|m| m.contains("relayx-p9") && m.contains("create_user")));
    let tcp_rec = tcp_msgs.lock().await;
    assert!(tcp_rec
        .iter()
        .any(|m| m.contains("<132>1") && m.contains("ban_client")));

    let wh_rec = webhook_caps.lock().await;
    assert!(wh_rec.iter().any(|(hdrs, body)| {
        hdrs.to_ascii_lowercase()
            .contains("authorization: bearer siem-secret-key")
            && body["count"].as_u64().unwrap_or(0) >= 1
    }));

    udp_task.abort();
    tcp_task.abort();
    wh_task.abort();
}

#[tokio::test]
async fn enabled_without_a_destination_starts_no_workers() {
    let audit = AuditLogger::new(vec![], None);
    let status = audit
        .configure_export(AuditExportConfig {
            enabled: true,
            ..Default::default()
        })
        .unwrap();
    assert!(status.enabled && !status.active && !status.worker_running);
}

#[test]
fn export_requires_runtime_and_matching_secret_origin() {
    let audit = AuditLogger::new(vec![], None);
    let cfg = AuditExportConfig {
        enabled: true,
        webhook_url: Some("https://audit.example.com/old".into()),
        webhook_auth_header: Some("Bearer secret".into()),
        ..Default::default()
    };
    let status = audit.configure_export(cfg.clone()).unwrap();
    assert!(status.enabled && status.has_webhook_auth_header);
    assert!(!status.worker_running && !status.active);
    for (url, keep) in [
        ("https://AUDIT.example.com:443/new?q=1", true),
        ("http://audit.example.com/old", false),
        ("https://audit.example.com:8443/old", false),
        ("https://other.example.com/old", false),
    ] {
        audit.configure_export(cfg.clone()).unwrap();
        let new = audit
            .configure_export(AuditExportConfig {
                webhook_url: Some(url.into()),
                webhook_auth_header: None,
                ..cfg.clone()
            })
            .unwrap();
        assert_eq!(new.has_webhook_auth_header, keep);
    }
    audit.record(
        "user",
        "event",
        "object",
        "ok",
        None,
        serde_json::Value::Null,
    );
    assert_eq!(audit.export_status().dropped_queue_full, 0);
}

#[test]
fn stopped_runtime_is_reported_as_closed_not_full() {
    let audit = AuditLogger::new(vec![], None);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let st = audit
            .configure_export(AuditExportConfig {
                enabled: true,
                syslog_udp_addr: Some("127.0.0.1:514".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(st.active && st.worker_running);
    });
    drop(runtime);
    audit.record(
        "user",
        "event",
        "object",
        "ok",
        None,
        serde_json::Value::Null,
    );
    let status = audit.export_status();
    assert!(!status.active && !status.worker_running);
    assert_eq!(status.dropped_queue_closed, 1);
    assert_eq!(status.export_errors, 1);
    assert_eq!(status.dropped_queue_full, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_configuration_matches_real_delivery() {
    let audit = Arc::new(AuditLogger::new(vec![], None));
    for _ in 0..8 {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap().to_string();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let change = |enabled| {
            let logger = audit.clone();
            let barrier = barrier.clone();
            let addr = addr.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                logger
                    .configure_export(AuditExportConfig {
                        enabled,
                        syslog_udp_addr: Some(addr),
                        batch_size: 1,
                        ..Default::default()
                    })
                    .unwrap();
            })
        };
        let (a, b) = tokio::join!(change(true), change(false));
        a.unwrap();
        b.unwrap();
        let status = audit.export_status();
        assert_eq!(status.enabled, status.active);
        assert_eq!(status.active, audit.export_active.load(Ordering::Acquire));
        audit.record(
            "admin",
            "concurrent",
            "object",
            "ok",
            None,
            serde_json::Value::Null,
        );
        let mut buf = [0u8; 2048];
        let deadline = if status.active { 1500 } else { 50 };
        let got =
            tokio::time::timeout(Duration::from_millis(deadline), udp.recv_from(&mut buf)).await;
        assert_eq!(matches!(got, Ok(Ok(_))), status.active);
    }
}

#[tokio::test]
async fn unhealthy_udp_does_not_delay_webhook_batches() {
    let captured = Arc::new(AsyncMutex::new(Vec::new()));
    let (addr, server) = spawn_mock_webhook_server(captured.clone()).await;
    let audit = AuditLogger::new(vec![], None);
    audit
        .configure_export(AuditExportConfig {
            enabled: true,
            syslog_udp_addr: Some("unresolvable.invalid:514".into()),
            webhook_url: Some(format!("http://{addr}/audit")),
            batch_size: 1,
            ..Default::default()
        })
        .unwrap();
    for _ in 0..3 {
        audit.record(
            "actor",
            "action",
            "object",
            "ok",
            None,
            serde_json::Value::Null,
        );
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while captured.lock().await.len() < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("webhook stalled behind syslog");
    server.abort();
}

#[tokio::test]
async fn udp_datagrams_share_a_socket_within_a_batch() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap().to_string();
    syslog::send_syslog_udp(&addr, &["one".into(), "two".into()])
        .await
        .unwrap();
    let mut buf = [0; 16];
    let (_, first) = udp.recv_from(&mut buf).await.unwrap();
    let (_, second) = udp.recv_from(&mut buf).await.unwrap();
    assert_eq!(first, second);
}

#[test]
fn audit_and_alarm_ingestion_limit_utf8_and_details() {
    let large = "abc".to_owned() + &"\u{1f525}".repeat(524288);
    let audit = AuditLogger::new(vec![], None);
    let entry = audit.record(
        &large,
        &large,
        &large,
        &large,
        Some(large.clone()),
        serde_json::json!({"data": large}),
    );
    assert!(entry.actor.len() <= 256 && entry.action.len() <= 256);
    assert!(entry.resource.len() <= 512 && entry.result.len() <= 64);
    assert!(entry.source_ip.unwrap().len() <= 64);
    assert_eq!(entry.details["truncated"], true);
    let alarms = AlarmManager::new("node", HashMap::new(), vec![], None);
    let alarm = alarms.activate(&large, &large, serde_json::json!([large]));
    assert!(alarm.name.len() <= MAX_ALARM_NAME && alarm.message.len() <= 1024);
    assert_eq!(alarm.details["truncated"], true);
    assert!(alarms.deactivate(&large).is_some());
}

#[test]
fn active_alarm_limit_evicts_oldest_even_when_timestamps_tie() {
    let alarms = AlarmManager::new("node", HashMap::new(), vec![], None);
    for n in 0..DEFAULT_MAX_ACTIVE_ALARMS {
        alarms.activate(n.to_string(), "active", serde_json::Value::Null);
    }
    alarms.activate("0", "updated", serde_json::Value::Null);
    assert!(alarms.list_history().is_empty());
    alarms.activate("next", "new", serde_json::Value::Null);
    assert_eq!(alarms.active_count(), DEFAULT_MAX_ACTIVE_ALARMS);
    assert_eq!(alarms.list_history()[0].name, "0");
}

#[tokio::test]
async fn webhook_status_and_transport_errors_omit_credentials() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let audit = AuditLogger::new(vec![], None);
    let cfg = AuditExportConfig {
        enabled: true,
        webhook_url: Some(format!(
            "http://alice:password@{addr}/path?token=secret#hidden"
        )),
        batch_size: 1,
        ..Default::default()
    };
    assert!(!format!("{cfg:?}").contains("password"));
    let status = audit.configure_export(cfg).unwrap();
    assert_eq!(status.webhook_url.unwrap(), format!("http://{addr}/path"));
    audit.record(
        "user",
        "event",
        "resource",
        "failure",
        None,
        serde_json::Value::Null,
    );
    let error = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            if let Some(error) = audit.export_status().last_error {
                break error;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    for secret in ["alice", "password", "secret", "hidden"] {
        assert!(!error.contains(secret));
    }
}

#[tokio::test]
async fn webhook_reports_redirect_without_forwarding_batch() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/ingest", server.local_addr().unwrap());
    let audit = AuditLogger::new(vec![], None);
    audit
        .configure_export(AuditExportConfig {
            webhook_url: Some(endpoint.clone()),
            webhook_auth_header: Some("Bearer secret".into()),
            ..Default::default()
        })
        .unwrap();
    let (result, ()) = tokio::join!(audit.test_export(), async {
        let (mut sock, _) = server.accept().await.unwrap();
        let mut request = [0; 4096];
        sock.read_exact(&mut request[..4]).await.unwrap();
        let response = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {endpoint}/new\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        sock.write_all(response.as_bytes()).await.unwrap();
        sock.shutdown().await.unwrap();
        sock.read_to_end(&mut Vec::new()).await.unwrap();
    });
    assert_eq!(result.webhook_ok, Some(false));
    assert!(result.error.unwrap().contains("307"));
}

#[test]
fn transient_alarm_expiry_overflow_and_pages_preserve_permanent_alarms() {
    let alarms = AlarmManager::new("test", HashMap::new(), vec![], None);
    alarms.activate("disk", "full", serde_json::Value::Null);
    alarms.activate_with_ttl("expired", "expired", serde_json::Value::Null, now_ms() - 1);
    assert_eq!(alarms.active_count(), 1);
    assert_eq!(alarms.list_page(Some(false), 0, 1).0[0].name, "expired");
    for i in 0..(MAX_TRANSIENT_ALARMS + 10) {
        alarms.activate_with_ttl(
            format!("flapping_detected:{i}"),
            "transient",
            serde_json::Value::Null,
            now_ms() + 60_000,
        );
    }
    let (first, total) = alarms.list_page(None, 0, 1);
    assert_eq!(first[0].name, "flapping_detected");
    assert_eq!(total, MAX_TRANSIENT_ALARMS + 2);
    assert_eq!(
        alarms.list_page(Some(true), MAX_TRANSIENT_ALARMS, 1).0[0].name,
        "disk"
    );
    assert_eq!(alarms.list_page(None, total, 1).0.len(), 0);
}

#[test]
fn audit_pages_filter_before_slicing_and_ring_enforces_byte_budget() {
    let audit = AuditLogger::new(vec![], None);
    for actor in ["alice", "bob", "alice", "alice"] {
        audit.record(
            actor,
            "login",
            "mqtt",
            "success",
            None,
            serde_json::Value::Null,
        );
    }
    let filter = AuditFilter {
        actor: Some("alice".into()),
        ..Default::default()
    };
    let (page, total) = audit.query_page(&filter, 1, 1);
    assert_eq!(total, 3);
    assert_eq!(page[0].id, 3);
    assert!(audit.query_page(&filter, 0, 0).0.is_empty());
    let mut entry = page[0].clone();
    entry.resource = "x".repeat(1024 * 1024);
    let restored = AuditLogger::new(vec![entry; 33], None);
    assert!(restored.len() < 32);
    assert!(restored.entries.read().bytes <= DEFAULT_MAX_AUDIT_BYTES);
}
