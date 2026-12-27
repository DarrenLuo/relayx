use crate::cli::Cli;
use crate::execute;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use clap::Parser;
use serde_json::{json, Value};
use tokio::net::TcpListener;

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

#[tokio::test]
async fn test_ctl_end_to_end_against_mock_api() {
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

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let h = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let url = format!("http://{}", addr);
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
}
