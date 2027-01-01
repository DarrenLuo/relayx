//! Phase 8 end-to-end integration tests:
//! - Topic-Level Schema Validation REST API + `relayx-ctl pipelines`
//! - Message Transformation Pipeline REST API + `relayx-ctl pipelines`
//! - External KMS Vault REST API (Local AES-256-GCM + Mock HashiCorp Vault Transit) + RBAC + `relayx-ctl kms`
//! - Historical Telemetry Ring-Buffer (`GET /api/v5/metrics/history`) & Cluster Multi-Raft / Compression Telemetry

use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use clap::Parser;
use relayx_core::{Broker, BrokerConfig};
use relayx_ctl::cli::Cli;
use relayx_mgmt::{serve_mgmt_with_state, MgmtAuthConfig, MgmtState};
use reqwest::Client;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;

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

async fn get_json(http: &Client, url: &str) -> Value {
    http.get(url).send().await.unwrap().json().await.unwrap()
}

async fn post_json(http: &Client, url: &str, body: &Value) -> Value {
    http.post(url)
        .json(body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn put_json(http: &Client, url: &str, body: &Value) -> Value {
    http.put(url)
        .json(body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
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

#[tokio::test]
async fn test_phase8_schema_validation_rest_and_cli() {
    let (base, http, _state, shutdown_tx) = start_mgmt(false).await;

    // Register a JSON Schema first
    let schema_src = r#"{"type":"object","required":["temp"],"properties":{"temp":{"type":"number","minimum":-40,"maximum":150}}}"#;
    let sc = http
        .post(format!("{base}/api/v5/schemas"))
        .json(&json!({ "name": "sensor_v1", "type": "json", "source": schema_src }))
        .send()
        .await
        .unwrap();
    assert_eq!(sc.status().as_u16(), 201);

    // Create two validation rules (exact frontend payload shape)
    let r1 = json!({
        "name": "val_sensor",
        "description": "Validate temperature telemetry",
        "enable": true,
        "topics": ["sensors/#"],
        "strategy": "all_pass",
        "failure_action": "drop",
        "log_failure": true,
        "checks": [
            { "type": "schema", "schema_name": "sensor_v1" },
            { "type": "sql", "expression": "payload.temp >= -40" }
        ]
    });
    assert_eq!(
        http.post(format!("{base}/api/v5/schema_validation"))
            .json(&r1)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    // Duplicate creation returns 409 CONFLICT
    assert_eq!(
        http.post(format!("{base}/api/v5/schema_validation"))
            .json(&r1)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        409
    );

    let r2 = json!({
        "name": "val_alerts",
        "enable": true,
        "topics": ["alerts/#"],
        "strategy": "any_pass",
        "failure_action": "disconnect",
        "checks": [{ "kind": { "type": "sql", "value": "payload.level = 'critical'" } }]
    });
    assert_eq!(
        http.post(format!("{base}/api/v5/schema_validation"))
            .json(&r2)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );

    verify_schema_validation_ops(&base, &http).await;
    let _ = shutdown_tx.send(true);
}

async fn verify_schema_validation_ops(base: &str, http: &Client) {
    let reordered = post_json(
        http,
        &format!("{base}/api/v5/schema_validation/reorder"),
        &json!({ "order": ["val_alerts", "val_sensor"] }),
    )
    .await;
    assert_eq!(reordered["data"][0]["name"], "val_alerts");

    let moved = post_json(
        http,
        &format!("{base}/api/v5/schema_validation/val_sensor/move"),
        &json!({ "position": "front" }),
    )
    .await;
    assert_eq!(moved["data"][0]["name"], "val_sensor");

    let disabled = put_json(
        http,
        &format!("{base}/api/v5/schema_validation/val_sensor/enable"),
        &json!({ "enable": false }),
    )
    .await;
    assert_eq!(disabled["enable"], false);

    let pass_res = post_json(
        http,
        &format!("{base}/api/v5/schema_validation/test"),
        &json!({ "rule_name": "val_sensor", "topic": "sensors/r1", "payload": r#"{"temp": 23.5}"# }),
    )
    .await;
    assert_eq!(pass_res["passed"], true);

    let fail_res = post_json(
        http,
        &format!("{base}/api/v5/schema_validation/test"),
        &json!({ "rule_name": "val_sensor", "topic": "sensors/r1", "payload": r#"{"temp": -999}"# }),
    )
    .await;
    assert_eq!(fail_res["passed"], false);

    let m = get_json(
        http,
        &format!("{base}/api/v5/schema_validation/val_sensor/metrics"),
    )
    .await;
    assert_eq!(m["matched"], 0);

    let listed = run_ctl_json(base, None, &["pipelines", "list-validations"]).await;
    assert_eq!(listed["meta"]["count"], 2);
    let cli_test = run_ctl_json(
        base,
        None,
        &[
            "pipelines",
            "test-validation",
            "--rule",
            "val_sensor",
            "--topic",
            "sensors/r1",
            "--payload",
            r#"{"temp": 42}"#,
        ],
    )
    .await;
    assert_eq!(cli_test["passed"], true);
    let _ = run_ctl_json(
        base,
        None,
        &["pipelines", "delete-validation", "val_alerts"],
    )
    .await;
    assert_eq!(
        http.get(format!("{base}/api/v5/schema_validation/val_alerts"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
}

#[tokio::test]
async fn test_phase8_message_transformation_rest_and_cli() {
    let (base, http, _state, shutdown_tx) = start_mgmt(false).await;

    let tx1 = json!({
        "name": "tx_normalize",
        "description": "Enrich and clean sensor payload",
        "enable": true,
        "topics": ["sensors/#"],
        "failure_action": "drop",
        "operations": [
            { "op": "decode_json" },
            { "op": "copy_field", "from": "temp", "to": "temp_raw" },
            { "op": "rename_field", "from": "temp", "to": "temperature" },
            { "op": "drop_field", "path": "debug" },
            { "op": "set_field", "path": "processed", "value": true },
            { "op": "set_topic", "template": "v2/${topic}" },
            { "op": "set_qos", "qos": 1 },
            { "op": "set_retain", "retain": true },
            { "op": "set_user_prop", "key": "pipeline", "value_template": "norm-v2" },
            { "op": "encode_json" }
        ]
    });
    assert_eq!(
        http.post(format!("{base}/api/v5/message_transformation"))
            .json(&tx1)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );

    let tx2 = json!({
        "name": "tx_passthrough",
        "enable": true,
        "topics": ["raw/#"],
        "failure_action": "ignore",
        "operations": [{ "op": "set_qos", "qos": 0 }]
    });
    assert_eq!(
        http.post(format!("{base}/api/v5/message_transformation"))
            .json(&tx2)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );

    verify_message_transform_ops(&base, &http, &tx1).await;
    let _ = shutdown_tx.send(true);
}

async fn verify_message_transform_ops(base: &str, http: &Client, tx1: &Value) {
    let reordered = post_json(
        http,
        &format!("{base}/api/v5/message_transformation/reorder"),
        &json!({ "order": ["tx_passthrough", "tx_normalize"] }),
    )
    .await;
    assert_eq!(reordered["data"][0]["name"], "tx_passthrough");

    let moved = post_json(
        http,
        &format!("{base}/api/v5/message_transformation/tx_normalize/move"),
        &json!({ "position": "front" }),
    )
    .await;
    assert_eq!(moved["data"][0]["name"], "tx_normalize");

    let dry = post_json(
        http,
        &format!("{base}/api/v5/message_transformation/test"),
        &json!({
            "rule": tx1,
            "message": {
                "topic": "sensors/room1",
                "payload": r#"{"temp": 24.5, "debug": true}"#,
                "qos": 0,
                "retain": false,
                "user_props": { "source": "edge-gw" }
            }
        }),
    )
    .await;
    assert_eq!(dry["ok"], true);
    assert_eq!(dry["transformed"]["topic"], "v2/sensors/room1");
    assert_eq!(dry["transformed"]["qos"], 1);
    assert_eq!(dry["transformed"]["retain"], true);
    let body_json: Value = serde_json::from_str(dry["payload_utf8"].as_str().unwrap()).unwrap();
    assert_eq!(body_json["temperature"], 24.5);
    assert_eq!(body_json["temp_raw"], 24.5);
    assert_eq!(body_json["processed"], true);
    assert!(body_json.get("debug").is_none());

    let toggled = put_json(
        http,
        &format!("{base}/api/v5/message_transformation/tx_normalize/enable"),
        &json!({ "enable": false }),
    )
    .await;
    assert_eq!(toggled["enable"], false);

    let m = get_json(
        http,
        &format!("{base}/api/v5/message_transformation/tx_normalize/metrics"),
    )
    .await;
    assert_eq!(m["matched"], 0);

    let listed = run_ctl_json(base, None, &["pipelines", "list-transforms"]).await;
    assert_eq!(listed["meta"]["count"], 2);
    let cli_tx = run_ctl_json(
        base,
        None,
        &[
            "pipelines",
            "test-transform",
            "--rule",
            "tx_normalize",
            "--topic",
            "sensors/r2",
            "--payload",
            r#"{"temp": 18}"#,
            "--qos",
            "0",
        ],
    )
    .await;
    assert_eq!(cli_tx["ok"], true);
    assert_eq!(cli_tx["transformed"]["topic"], "v2/sensors/r2");
    let _ = run_ctl_json(
        base,
        None,
        &["pipelines", "delete-transform", "tx_passthrough"],
    )
    .await;
}

async fn start_mock_vault_transit() -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/v1/transit/encrypt/relayx-k",
            post(|Json(body): Json<Value>| async move {
                let pt = body["plaintext"].as_str().unwrap_or_default();
                Json(json!({ "data": { "ciphertext": format!("vault:v1:{pt}") } }))
            }),
        )
        .route(
            "/v1/transit/decrypt/relayx-k",
            post(|Json(body): Json<Value>| async move {
                let ct = body["ciphertext"].as_str().unwrap_or_default();
                let pt = ct.strip_prefix("vault:v1:").unwrap_or(ct);
                Json(json!({ "data": { "plaintext": pt } }))
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn test_phase8_kms_vault_rest_rbac_and_cli() {
    let (base, http, state, shutdown_tx) = start_mgmt(true).await;
    let admin_jwt = login_jwt(&base, &http, "admin", "public").await;

    state
        .auth
        .upsert_dashboard_user("ops-user", "ops-pass", "operator", "Test operator")
        .unwrap();
    let op_jwt = login_jwt(&base, &http, "ops-user", "ops-pass").await;

    // Operator can inspect redacted KMS status (GET) but CANNOT mutate or run self-test (403)
    assert_eq!(
        http.get(format!("{base}/api/v5/vault/kms"))
            .bearer_auth(&op_jwt)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        http.put(format!("{base}/api/v5/vault/kms"))
            .bearer_auth(&op_jwt)
            .json(&json!({ "provider": "local" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        http.post(format!("{base}/api/v5/vault/kms/test"))
            .bearer_auth(&op_jwt)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );

    verify_kms_local_and_vault_roundtrip(&base, &http, &admin_jwt).await;
    let _ = shutdown_tx.send(true);
}

async fn verify_kms_local_and_vault_roundtrip(base: &str, http: &Client, admin_jwt: &str) {
    // Admin configures local AES-256-GCM key and self-tests
    let key_b64 = BASE64_STD.encode([0x42u8; 32]);
    let local_status: Value = http
        .put(format!("{base}/api/v5/vault/kms"))
        .bearer_auth(admin_jwt)
        .json(&json!({
            "provider": "local",
            "backend": "local",
            "active_key_id": "p8-local",
            "master_key": key_b64
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(local_status["provider"], "local");
    assert_eq!(local_status["enabled"], true);
    assert_eq!(local_status["active_key_id"], "p8-local");
    assert!(local_status.get("master_key").is_none());

    let local_test: Value = http
        .post(format!("{base}/api/v5/vault/kms/test"))
        .bearer_auth(admin_jwt)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(local_test["ok"], true);
    assert_eq!(local_test["passed"], true);
    assert_eq!(local_test["provider"], "local");

    // Admin switches to HashiCorp Vault Transit against mock server and runs live roundtrip self-test
    let (vault_url, vault_handle) = start_mock_vault_transit().await;
    let vault_status: Value = http
        .put(format!("{base}/api/v5/vault/kms"))
        .bearer_auth(admin_jwt)
        .json(&json!({
            "provider": "vault",
            "backend": "vault",
            "vault_addr": vault_url,
            "vault_mount": "transit",
            "vault_key_name": "relayx-k",
            "vault_token": "hvs.secret-token-never-returned"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(vault_status["provider"], "vault");
    assert_eq!(vault_status["enabled"], true);
    assert_eq!(vault_status["has_vault_token"], true);
    assert!(vault_status.get("vault_token").is_none());

    let ctl_test = run_ctl_json(base, Some(admin_jwt), &["kms", "test"]).await;
    assert_eq!(ctl_test["ok"], true);
    assert_eq!(ctl_test["provider"], "vault");

    let ctl_status = run_ctl_json(base, Some(admin_jwt), &["kms", "status"]).await;
    assert_eq!(ctl_status["provider"], "vault");
    assert_eq!(ctl_status["has_vault_token"], true);

    vault_handle.abort();
}

#[tokio::test]
async fn test_phase8_metrics_history_and_cluster_raft_telemetry() {
    let (base, http, state, shutdown_tx) = start_mgmt(false).await;

    // Fresh boot MUST already have the seeded telemetry point
    for win in ["15m", "1h", "6h", "24h"] {
        let hist: Value = http
            .get(format!("{base}/api/v5/metrics/history?window={win}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(hist["window"], win);
        let pts = hist["points"].as_array().expect("points array");
        assert!(!pts.is_empty(), "empty history for window={win}");
        assert!(pts[0]["ts"].as_u64().unwrap() > 0);
        assert!(pts[0].get("in_rate").is_some());
        assert!(pts[0].get("out_rate").is_some());
        assert!(pts[0].get("connections").is_some());
        assert!(pts[0].get("bytes_in_rate").is_some());
        assert!(pts[0].get("bytes_out_rate").is_some());
    }

    // Invalid window -> 400 BAD_REQUEST
    assert_eq!(
        http.get(format!("{base}/api/v5/metrics/history?window=99y"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );

    // Sampling adds points cleanly
    state.record_history_sample();
    let hist2: Value = http
        .get(format!("{base}/api/v5/metrics/history?window=15m"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(hist2["count"].as_u64().unwrap() >= 2);

    // GET /api/v5/cluster/raft exposes multi_raft_shards + sync_compression + bpapi v2
    let raft: Value = http
        .get(format!("{base}/api/v5/cluster/raft"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raft["protocol_version"], 2);
    assert_eq!(raft["multi_raft_shards"], json!([]));
    assert!(raft["sync_compression"].is_object());
    assert!(raft["sync_compression"]
        .get("compressed_frames_sent")
        .is_some());
    assert!(raft["sync_compression"]
        .get("decompressed_frames_received")
        .is_some());
    let caps = raft["capabilities"]["active_capability_names"]
        .as_array()
        .expect("active_capability_names");
    assert!(caps.iter().any(|c| c == "COMPRESSED_SYNC"));

    let _ = shutdown_tx.send(true);
}
