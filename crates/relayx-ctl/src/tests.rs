use crate::cli::{Cli, Commands};
use crate::client::{CtlClient, CtlError};
use crate::{execute, run_operator_with_shutdown};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use clap::Parser;
use serde_json::{json, Value};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;

#[test]
fn test_cli_subcommands_parse() {
    let cases: &[&[&str]] = &[
        &["relayx-ctl", "status"],
        &["relayx-ctl", "nodes"],
        &["relayx-ctl", "cluster", "status"],
        &["relayx-ctl", "cluster", "join", "127.0.0.1:5369"],
        &["relayx-ctl", "cluster", "leave"],
        &["relayx-ctl", "clients", "list"],
        &["relayx-ctl", "clients", "show", "dev1"],
        &["relayx-ctl", "clients", "kick", "dev1"],
        &["relayx-ctl", "subscriptions", "list", "--topic", "a/#"],
        &["relayx-ctl", "routes", "list"],
        &[
            "relayx-ctl",
            "publish",
            "t/1",
            "hello",
            "--qos",
            "1",
            "--retain",
        ],
        &["relayx-ctl", "rules", "list"],
        &[
            "relayx-ctl",
            "rules",
            "create",
            "--id",
            "r1",
            "--name",
            "Rule1",
            "--sql",
            "SELECT * FROM \"t/#\"",
        ],
        &["relayx-ctl", "rules", "delete", "r1"],
        &["relayx-ctl", "users", "list"],
        &[
            "relayx-ctl",
            "users",
            "add",
            "alice",
            "secret",
            "--superuser",
        ],
        &["relayx-ctl", "users", "delete", "alice"],
        &["relayx-ctl", "acl", "list"],
        &[
            "relayx-ctl",
            "acl",
            "add",
            "--id",
            "a1",
            "--permission",
            "allow",
            "--action",
            "publish",
            "--topic",
            "iot/#",
        ],
        &["relayx-ctl", "acl", "delete", "a1"],
        &["relayx-ctl", "banned", "list"],
        &[
            "relayx-ctl",
            "banned",
            "add",
            "clientid",
            "bad1",
            "--reason",
            "spam",
        ],
        &["relayx-ctl", "banned", "delete", "clientid", "bad1"],
        &["relayx-ctl", "alarms", "list"],
        &["relayx-ctl", "metrics"],
        &["relayx-ctl", "stats"],
        &["relayx-ctl", "trace", "list"],
        &[
            "relayx-ctl",
            "trace",
            "start",
            "tr1",
            "--type",
            "clientid",
            "--value",
            "dev1",
        ],
        &["relayx-ctl", "trace", "stop", "tr1"],
        &["relayx-ctl", "gateways", "list"],
        &["relayx-ctl", "bridges", "list"],
        &["relayx-ctl", "operator", "--poll-interval-secs", "10"],
        &[
            "relayx-ctl",
            "operator",
            "--namespace",
            "relayx-system",
            "--api-server",
            "http://127.0.0.1:8001",
            "--once",
        ],
    ];

    for args in cases {
        Cli::try_parse_from(*args).unwrap_or_else(|e| panic!("failed to parse {:?}: {}", args, e));
    }
}

#[test]
fn test_cli_enterprise_subcommands_parse() {
    let cases: &[&[&str]] = &[
        &["relayx-ctl", "api-keys", "list"],
        &[
            "relayx-ctl",
            "api-keys",
            "create",
            "ci",
            "--role",
            "read_only",
        ],
        &["relayx-ctl", "api-keys", "delete", "ci"],
        &["relayx-ctl", "backup", "export"],
        &["relayx-ctl", "backup", "import", "--input", "bk.json"],
        &[
            "relayx-ctl",
            "migrate-config",
            "--input",
            "emqx.conf",
            "--dry-run",
        ],
        &["relayx-ctl", "monitor"],
        &["relayx-ctl", "health"],
        &["relayx-ctl", "cluster", "raft"],
        &["relayx-ctl", "cluster", "link", "list"],
        &[
            "relayx-ctl",
            "cluster",
            "link",
            "add",
            "eu-west",
            "--remote-addr",
            "10.0.2.1:1883",
            "--topic",
            "telemetry/#",
        ],
        &["relayx-ctl", "cluster", "link", "delete", "eu-west"],
        &["relayx-ctl", "rebalance", "status"],
        &[
            "relayx-ctl",
            "rebalance",
            "start",
            "--conn-evict-rate",
            "200",
        ],
        &["relayx-ctl", "rebalance", "stop"],
        &["relayx-ctl", "namespaces", "list"],
        &[
            "relayx-ctl",
            "namespaces",
            "create",
            "tenant-a",
            "--max-sessions",
            "5000",
        ],
        &["relayx-ctl", "namespaces", "delete", "tenant-a"],
        &["relayx-ctl", "plugins", "list"],
        &["relayx-ctl", "plugins", "start", "demo"],
        &["relayx-ctl", "plugins", "stop", "demo"],
        &["relayx-ctl", "plugins", "uninstall", "demo"],
        &["relayx-ctl", "otel", "status"],
        &["relayx-ctl", "sso", "status"],
    ];

    for args in cases {
        Cli::try_parse_from(*args).unwrap_or_else(|e| panic!("failed to parse {:?}: {}", args, e));
    }
}

#[test]
fn test_cli_phase8_kms_and_pipelines_parse() {
    let cases: &[&[&str]] = &[
        &["relayx-ctl", "kms", "status"],
        &["relayx-ctl", "kms", "test"],
        &[
            "relayx-ctl",
            "kms",
            "configure",
            "--provider",
            "local",
            "--active-key-id",
            "k1",
        ],
        &["relayx-ctl", "pipelines", "list-validations"],
        &["relayx-ctl", "pipelines", "show-validation", "val1"],
        &[
            "relayx-ctl",
            "pipelines",
            "test-validation",
            "--rule",
            "val1",
            "--topic",
            "sensors/1",
            "--payload",
            "{}",
        ],
        &["relayx-ctl", "pipelines", "delete-validation", "val1"],
        &["relayx-ctl", "pipelines", "list-transforms"],
        &["relayx-ctl", "pipelines", "show-transform", "tx1"],
        &[
            "relayx-ctl",
            "pipelines",
            "test-transform",
            "--rule",
            "tx1",
            "--topic",
            "sensors/1",
            "--payload",
            "{}",
            "--qos",
            "1",
        ],
        &["relayx-ctl", "pipelines", "delete-transform", "tx1"],
    ];

    for args in cases {
        Cli::try_parse_from(*args).unwrap_or_else(|e| panic!("failed to parse {:?}: {}", args, e));
    }
}

#[test]
fn test_cli_phase9_connector_plugins_and_audit_export_parse() {
    let cases: &[&[&str]] = &[
        &["relayx-ctl", "connector-plugins", "list"],
        &["relayx-ctl", "connector-plugins", "show", "oracle-demo"],
        &[
            "relayx-ctl",
            "connector-plugins",
            "register",
            "http://127.0.0.1:50051",
            "--timeout-ms",
            "3000",
        ],
        &["relayx-ctl", "connector-plugins", "refresh", "oracle-demo"],
        &["relayx-ctl", "connector-plugins", "delete", "oracle-demo"],
        &["relayx-ctl", "audit-export", "status"],
        &[
            "relayx-ctl",
            "audit-export",
            "configure",
            "--syslog-udp-addr",
            "127.0.0.1:514",
            "--webhook-url",
            "http://127.0.0.1:8088/audit",
            "--webhook-auth-header",
            "Bearer token123",
        ],
        &["relayx-ctl", "audit-export", "test"],
    ];

    for args in cases {
        Cli::try_parse_from(*args).unwrap_or_else(|e| panic!("failed to parse {:?}: {}", args, e));
    }
}

async fn mock_api(app: Router) -> std::io::Result<(String, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((format!("http://{addr}"), handle))
}

#[tokio::test]
async fn operator_continuous_shutdown_respects_output_format() {
    let app = Router::new().route(
        "/apis/apps.relayx.io/v1alpha1/relayxclusters",
        get(|| async { Json(json!({ "items": [] })) }),
    );
    let (url, server) = mock_api(app).await.unwrap();
    let cli = Cli::parse_from(["relayx-ctl", "operator", "--api-server", &url]);
    let Commands::Operator(args) = cli.command else {
        panic!("expected operator command");
    };
    let message = "RelayX Kubernetes operator stopped cleanly.";
    for as_json in [false, true] {
        let (tx, rx) = watch::channel(false);
        tx.send(true).unwrap();
        let output = run_operator_with_shutdown(args.clone(), None, 2, as_json, rx)
            .await
            .unwrap();
        if as_json {
            assert_eq!(
                serde_json::from_str::<Value>(&output).unwrap(),
                json!({ "status": "stopped", "message": message })
            );
        } else {
            assert_eq!(output, message);
        }
    }
    server.abort();
}

#[tokio::test]
async fn operator_once_returns_reconciliation_reports() {
    let app = Router::new().route(
        "/apis/apps.relayx.io/v1alpha1/relayxclusters",
        get(|| async { Json(json!({ "items": [] })) }),
    );
    let (url, server) = mock_api(app).await.unwrap();
    let cli = Cli::parse_from([
        "relayx-ctl",
        "--json",
        "operator",
        "--api-server",
        &url,
        "--once",
    ]);
    assert_eq!(execute(cli).await.unwrap(), "[]");
    let cli = Cli::parse_from(["relayx-ctl", "operator", "--api-server", &url, "--once"]);
    assert_eq!(
        execute(cli).await.unwrap(),
        "Reconciled 0 RelayXCluster resource(s)."
    );
    server.abort();
}

#[tokio::test]
async fn test_ctl_end_to_end_against_mock_api() -> std::io::Result<()> {
    let app = Router::new()
        .route(
            "/api/v5/status",
            get(|| async { Json(json!({ "node": "n1", "status": "running", "uptime_secs": 42 })) }),
        )
        .route(
            "/api/v5/publish",
            post(|Json(body): Json<Value>| async move {
                Json(json!({ "delivered_local": 1, "topic": body["topic"] }))
            }),
        )
        .route(
            "/api/v5/trace/{name}/stop",
            put(|| async { Json(json!({ "stopped": true })) }),
        )
        .route(
            "/api/v5/clients/{clientid}",
            delete(|| async { axum::http::StatusCode::NO_CONTENT }),
        );

    let (url, h) = mock_api(app).await?;
    let cli = Cli::try_parse_from(["relayx-ctl", "--url", &url, "status"]).unwrap();
    let out = execute(cli).await.unwrap();
    assert!(out.contains("running"));

    let cli_pub = Cli::try_parse_from([
        "relayx-ctl",
        "--url",
        &url,
        "publish",
        "sensors/1",
        "ok",
        "--qos",
        "1",
    ])
    .unwrap();
    let out_pub = execute(cli_pub).await.unwrap();
    assert!(out_pub.contains("delivered_local"));

    let cli_stop =
        Cli::try_parse_from(["relayx-ctl", "--url", &url, "trace", "stop", "t1"]).unwrap();
    let out_stop = execute(cli_stop).await.unwrap();
    assert!(out_stop.contains("stopped"));

    let cli_kick =
        Cli::try_parse_from(["relayx-ctl", "--url", &url, "clients", "kick", "c1"]).unwrap();
    let out_kick = execute(cli_kick).await.unwrap();
    assert!(out_kick.contains("kicked"));

    h.abort();
    Ok(())
}

fn backup_test_dir(case: &str) -> std::io::Result<std::path::PathBuf> {
    let dir = std::env::temp_dir().join(format!("relayx-ctl-{case}-{}", std::process::id()));
    fs::create_dir(&dir)?;
    Ok(dir)
}

fn backup_cli(url: &str, action: &str, path: &std::path::Path) -> Result<Cli, clap::Error> {
    let flag = if action == "export" {
        "--output"
    } else {
        "--input"
    };
    Cli::try_parse_from([
        "relayx-ctl",
        "--url",
        url,
        "backup",
        action,
        flag,
        &path.to_string_lossy(),
    ])
}

#[tokio::test]
async fn backup_export_preserves_file_on_bad_response() -> Result<(), Box<dyn std::error::Error>> {
    let dir = backup_test_dir("bad-export")?;
    let path = dir.join("backup.json");
    let original = br#"{"users":[]}"#;
    fs::write(&path, original)?;
    for body in [
        "<html>maintenance</html>",
        "",
        r#"{"unrelated":true}"#,
        r#"{"ok":true}"#,
        "{}",
        "[]",
        r#"{"format":"relayx_backup_v2","users":[]}"#,
        r#"{"format":null,"users":[]}"#,
        r#"{"users":{}}"#,
        r#"{"snapshot":{},"crc32":"123"}"#,
    ] {
        let app = Router::new().route("/api/v5/data/export", post(move || async move { body }));
        let (url, server) = mock_api(app).await?;
        let result = execute(backup_cli(&url, "export", &path)?).await;
        server.abort();
        assert!(
            matches!(result, Err(CtlError::InvalidArg(_))),
            "{body:?}: {result:?}"
        );
        assert_eq!(fs::read(&path)?, original);
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
    }
    fs::remove_file(path)?;
    fs::remove_dir(dir)?;
    Ok(())
}

#[tokio::test]
async fn backup_posts_require_json_and_keep_auth() -> Result<(), Box<dyn std::error::Error>> {
    let app = Router::new()
        .route("/empty", post(|| async { "" }))
        .route("/html", post(|| async { "<html>maintenance</html>" }))
        .route(
            "/auth",
            post(|headers: axum::http::HeaderMap| async move {
                if headers
                    .get("authorization")
                    .is_some_and(|v| v == "Bearer test")
                {
                    axum::http::StatusCode::FORBIDDEN
                } else {
                    axum::http::StatusCode::UNAUTHORIZED
                }
            }),
        );
    let (url, server) = mock_api(app).await?;
    let client = CtlClient::new(url, Some("test".into()), None, 5)?;
    for path in ["/empty", "/html"] {
        let result = client.post_json_strict(path, json!({})).await;
        assert!(matches!(result, Err(CtlError::InvalidArg(_))));
    }
    let result = client.post_json_strict("/auth", json!({})).await;
    assert!(matches!(result, Err(CtlError::Api { status: 403, .. })));
    assert_eq!(client.post("/empty", json!({})).await?["ok"], true);
    assert_eq!(
        client.post("/html", json!({})).await?["raw"],
        "<html>maintenance</html>"
    );
    server.abort();
    Ok(())
}

#[tokio::test]
async fn backup_export_replaces_file_atomically() -> Result<(), Box<dyn std::error::Error>> {
    let bundle = json!({
        "format": "relayx_backup_v1", "version": "0.2.0", "node": "n1", "exported_at_ms": 1,
        "users": [], "acl_rules": [], "banned": [], "rules": [], "auto_subscribe": [],
        "topic_rewrite": [], "schemas": [], "retained": [], "future": {"enabled": true}
    });
    let response = bundle.clone();
    let app = Router::new().route(
        "/api/v5/data/export",
        post(move || async move { Json(response) }),
    );
    let (url, server) = mock_api(app).await?;
    let dir = backup_test_dir("good-export")?;
    let path = dir.join("backup.json");
    let previous = dir.join("previous.json");
    let original = br#"{"users":[]}"#;
    fs::write(&path, original)?;
    // A direct write would also overwrite this link to the previous file.
    fs::hard_link(&path, &previous)?;
    execute(backup_cli(&url, "export", &path)?).await?;
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(&path)?)?, bundle);
    assert_eq!(fs::read(&previous)?, original);
    fs::remove_file(previous)?;
    fs::remove_file(&path)?;

    // A destination directory forces the final rename to fail.
    fs::create_dir(&path)?;
    assert!(execute(backup_cli(&url, "export", &path)?).await.is_err());
    server.abort();
    fs::remove_dir(path)?;
    fs::remove_dir(dir)?;
    Ok(())
}

#[tokio::test]
async fn backup_import_validates_before_posting() -> Result<(), Box<dyn std::error::Error>> {
    let calls = Arc::new(AtomicUsize::new(0));
    let received = Arc::clone(&calls);
    let app = Router::new().route(
        "/api/v5/data/import",
        post(move || async move {
            received.fetch_add(1, Ordering::Relaxed);
            Json(json!({"imported": {}, "errors": []}))
        }),
    );
    let (url, server) = mock_api(app).await?;
    let dir = backup_test_dir("import")?;
    let path = dir.join("backup.json");
    let import = || backup_cli(&url, "import", &path);
    for invalid in [
        json!({"raw":"<html>maintenance</html>"}),
        json!({"version": "0.2.0"}),
        json!({"snapshot": [], "crc32": 123}),
    ] {
        fs::write(&path, invalid.to_string())?;
        assert!(matches!(
            execute(import()?).await,
            Err(CtlError::InvalidArg(_))
        ));
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    for valid in [
        json!({"version": "0.2.0", "node": "n1"}),
        json!({"retained": [], "unknown": true}),
        json!({"format": "relayx_backup_v1", "future_section": []}),
        json!({"version": 1, "created_at_ms": 1, "snapshot": {}, "crc32": 123}),
    ] {
        fs::write(&path, valid.to_string())?;
        execute(import()?).await?;
    }
    assert_eq!(calls.load(Ordering::Relaxed), 4);
    server.abort();
    fs::remove_file(path)?;
    fs::remove_dir(dir)?;
    Ok(())
}

#[tokio::test]
async fn partial_import_returns_failure_with_complete_diagnostics(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = backup_test_dir("partial")?;
    let path = dir.join("backup.json");
    fs::write(&path, r#"{"retained":[]}"#)?;
    for (status, errors) in [
        ("partial", json!([])),
        ("failed", json!([])),
        ("ok", json!([{"row": 5, "message": "invalid record"}])),
    ] {
        let result =
            json!({"status": status, "errors": errors, "imported": {"users": 19, "retained": 11}});
        let response = result.clone();
        let app = Router::new().route(
            "/api/v5/data/import",
            post(move || async move { Json(response) }),
        );
        let (url, server) = mock_api(app).await?;
        for json in [false, true] {
            let mut cli = backup_cli(&url, "import", &path)?;
            cli.json = json;
            let error = execute(cli).await.unwrap_err();
            assert!(
                matches!(error, CtlError::CommandFailed { json, text, .. } if json == result && !text.is_empty())
            );
        }
        server.abort();
    }
    fs::remove_file(path)?;
    fs::remove_dir(dir)?;
    Ok(())
}

#[tokio::test]
async fn failed_audit_test_returns_failure_with_sink_diagnostics(
) -> Result<(), Box<dyn std::error::Error>> {
    for key in ["ok", "passed"] {
        let result = json!({(key): false, "webhook_ok": true, "syslog_udp_ok": false,
            "latency_ms": 3000, "error": "syslog_udp: dns lookup timed out"});
        let response = result.clone();
        let app = Router::new().route(
            "/api/v5/audit/export/test",
            post(move || async move { Json(response) }),
        );
        let (url, server) = mock_api(app).await?;
        for json in [false, true] {
            let mut cli =
                Cli::try_parse_from(["relayx-ctl", "--url", &url, "audit-export", "test"])?;
            cli.json = json;
            let error = execute(cli).await.unwrap_err();
            assert!(
                matches!(error, CtlError::CommandFailed { json, text, .. } if json == result && !text.is_empty())
            );
        }
        server.abort();
    }
    Ok(())
}
