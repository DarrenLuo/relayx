//! End-to-end live HTTP & CLI integration tests for Phase 4/5 Enterprise Management APIs:
//! Cluster Links, Rebalance, Raft §6 Voters, Namespaces, Sandboxed Plugins, OpenTelemetry OTLP,
//! MQTT File Transfer stats, X.509 CRL reload, Phase 4 Gateways, Modular Dashboard Assets, and
//! Prometheus metric parity with Grafana & Alert rules.

use clap::Parser;
use relayx_core::{Broker, BrokerConfig};
use relayx_ctl::cli::Cli;
use relayx_mgmt::{serve_mgmt_with_config, MgmtAuthConfig};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::watch;

async fn spawn_enterprise_mgmt() -> (String, Arc<Broker>, watch::Sender<bool>, Client) {
    let broker = Broker::new(BrokerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        ..BrokerConfig::default()
    });
    let (tx, rx) = watch::channel(false);
    let addr = serve_mgmt_with_config(
        Arc::clone(&broker),
        MgmtAuthConfig {
            enforce_auth: false,
            ..MgmtAuthConfig::default()
        },
        "127.0.0.1:0",
        rx,
    )
    .await
    .expect("bind mgmt server");
    let base = format!("http://{}", addr);
    let client = Client::new();
    (base, broker, tx, client)
}

#[tokio::test]
async fn test_phase4_stage_b_enterprise_endpoints_and_cli() {
    let (base, broker, tx, client) = spawn_enterprise_mgmt().await;

    verify_cluster_links_rebalance_and_raft(&client, &base).await;
    verify_namespaces_and_plugins(&client, &base).await;
    #[cfg(any(feature = "full", feature = "wasm"))]
    verify_wasm_plugin_api(&client, &base).await;
    verify_otel_api(&client, &broker, &base).await;
    verify_file_transfer_crl_and_gateways(&client, &base).await;
    verify_modular_dashboard_assets(&client, &base).await;
    verify_prometheus_grafana_parity(&client, &base).await;
    cleanup_enterprise_fixtures(&client, &base).await;

    let _ = tx.send(true);
}

async fn verify_cluster_links_rebalance_and_raft(client: &Client, base: &str) {
    let create_link = client
        .post(format!("{}/api/v5/cluster/links", base))
        .json(&json!({
            "name": "eu-west",
            "remote_addr": "127.0.0.1:19999",
            "topics": ["factory/#"],
            "password": "link-secret-password"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_link.status(), 201);
    let created_link: Value = create_link.json().await.unwrap();
    assert_eq!(created_link["name"], "eu-west");
    assert_eq!(created_link["config"]["password"], "******");

    let list_links: Value = client
        .get(format!("{}/api/v5/cluster/links", base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_links["data"].as_array().unwrap().len(), 1);

    let link_metrics = client
        .get(format!("{}/api/v5/cluster/links/eu-west/metrics", base))
        .send()
        .await
        .unwrap();
    assert_eq!(link_metrics.status(), 200);

    let update_link = client
        .put(format!("{}/api/v5/cluster/links/eu-west", base))
        .json(&json!({
            "remote_addr": "127.0.0.1:19998",
            "topics": ["factory/#", "alerts/#"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(update_link.status(), 200);

    let cli =
        Cli::try_parse_from(["relayx-ctl", "--url", base, "cluster", "link", "list"]).unwrap();
    let rendered = relayx_ctl::execute(cli).await.unwrap();
    assert!(rendered.contains("eu-west"));

    let reb_status: Value = client
        .get(format!("{}/api/v5/load_rebalance/status", base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reb_status["phase"], "idle");

    let reb_start = client
        .post(format!("{}/api/v5/load_rebalance/start", base))
        .json(&json!({ "conn_evict_rate": 250, "sess_evict_rate": 250 }))
        .send()
        .await
        .unwrap();
    assert_eq!(reb_start.status(), 200);

    let reb_stop = client
        .post(format!("{}/api/v5/load_rebalance/stop", base))
        .send()
        .await
        .unwrap();
    assert_eq!(reb_stop.status(), 200);

    let cli_reb =
        Cli::try_parse_from(["relayx-ctl", "--url", base, "rebalance", "status"]).unwrap();
    assert!(relayx_ctl::execute(cli_reb)
        .await
        .unwrap()
        .contains("phase"));

    let bad_voter = client
        .post(format!("{}/api/v5/cluster/raft/voters", base))
        .json(&json!({ "node_id": "", "cluster_addr": "127.0.0.1:5369" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_voter.status(), 400);
}

async fn verify_namespaces_and_plugins(client: &Client, base: &str) {
    let create_ns = client
        .post(format!("{}/api/v5/namespaces", base))
        .json(&json!({
            "name": "tenant-alpha",
            "enabled": true,
            "mountpoint_prefix": "alpha/",
            "max_sessions": 50,
            "max_messages_per_sec": 200
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_ns.status(), 201);
    let ns_body: Value = create_ns.json().await.unwrap();
    assert_eq!(ns_body["name"], "tenant-alpha");
    assert_eq!(ns_body["max_sessions"], 50);

    let ns_metrics = client
        .get(format!("{}/api/v5/namespaces/tenant-alpha/metrics", base))
        .send()
        .await
        .unwrap();
    assert_eq!(ns_metrics.status(), 200);

    let cli_ns = Cli::try_parse_from(["relayx-ctl", "--url", base, "namespaces", "list"]).unwrap();
    assert!(relayx_ctl::execute(cli_ns)
        .await
        .unwrap()
        .contains("tenant-alpha"));

    let install_pl = client
        .post(format!("{}/api/v5/plugins", base))
        .json(&json!({
            "manifest": {
                "name": "tag-telemetry",
                "version": "1.0.0",
                "description": "Prefix telemetry messages",
                "hooks": ["message.publish"]
            },
            "script": { "rules": [] },
            "auto_start": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(install_pl.status(), 201);
    let pl_view: Value = install_pl.json().await.unwrap();
    assert_eq!(pl_view["status"], "installed");

    let start_pl: Value = client
        .put(format!("{}/api/v5/plugins/tag-telemetry/start", base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(start_pl["status"], "running");

    let reload_pl: Value = client
        .put(format!("{}/api/v5/plugins/tag-telemetry/reload", base))
        .json(&json!({
            "manifest": {
                "name": "tag-telemetry",
                "version": "1.1.0",
                "description": "Reloaded",
                "hooks": ["message.publish"]
            },
            "script": { "rules": [] }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reload_pl["version"], "1.1.0");
    assert_eq!(reload_pl["status"], "running");

    let cli_pl = Cli::try_parse_from(["relayx-ctl", "--url", base, "plugins", "list"]).unwrap();
    assert!(relayx_ctl::execute(cli_pl)
        .await
        .unwrap()
        .contains("tag-telemetry"));

    let stop_pl: Value = client
        .put(format!("{}/api/v5/plugins/tag-telemetry/stop", base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stop_pl["status"], "stopped");
}

#[cfg(any(feature = "full", feature = "wasm"))]
const SAMPLE_WAT_ALERT_TAGGER: &str = r#"
(module
  (import "env" "get_topic" (func $get_topic (param i32 i32) (result i32)))
  (import "env" "topic_matches" (func $topic_matches (param i32 i32 i32 i32) (result i32)))
  (import "env" "kv_incr" (func $kv_incr (param i32 i32 i64) (result i64)))
  (import "env" "add_prop" (func $add_prop (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0)  "seen")
  (data (i32.const 16) "alerts/#")
  (data (i32.const 32) "priority")
  (data (i32.const 48) "high")
  (func (export "on_hook") (param i32) (result i32)
    (local $tlen i32)
    (drop (call $kv_incr (i32.const 0) (i32.const 4) (i64.const 1)))
    (local.set $tlen (call $get_topic (i32.const 256) (i32.const 256)))
    (if (call $topic_matches (i32.const 256) (local.get $tlen) (i32.const 16) (i32.const 8))
      (then (drop (call $add_prop (i32.const 32) (i32.const 8) (i32.const 48) (i32.const 4))))
    )
    (i32.const 0)
  )
)
"#;

#[cfg(any(feature = "full", feature = "wasm"))]
const SAMPLE_WAT_RELOAD_V2: &str = r#"
(module
  (import "env" "kv_incr" (func $kv_incr (param i32 i32 i64) (result i64)))
  (import "env" "add_prop" (func $add_prop (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0)  "seen_v2")
  (data (i32.const 16) "ver")
  (data (i32.const 32) "2")
  (func (export "on_hook") (param i32) (result i32)
    (drop (call $kv_incr (i32.const 0) (i32.const 7) (i64.const 1)))
    (drop (call $add_prop (i32.const 16) (i32.const 3) (i32.const 32) (i32.const 1)))
    (i32.const 0)
  )
)
"#;

#[cfg(any(feature = "full", feature = "wasm"))]
async fn verify_wasm_plugin_api(client: &Client, base: &str) {
    // Reject missing source & program and reject legacy non-Wasm source cleanly
    for body in [
        json!({
            "manifest": { "name": "vm-bad", "version": "1.0.0", "hooks": ["message.publish"] }
        }),
        json!({
            "manifest": { "name": "vm-legacy", "version": "1.0.0", "hooks": ["message.publish"] },
            "source": "let c = state.incr(\"seen\")"
        }),
    ] {
        let resp = client
            .post(format!("{}/api/v5/plugins/vm", base))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
    }

    // Compile Wasmtime .wat module, auto-start, verify running, hot-reload, then uninstall
    let install_vm = client
        .post(format!("{}/api/v5/plugins/vm", base))
        .json(&json!({
            "manifest": {
                "name": "vm-alert-tagger",
                "version": "1.0.0",
                "description": "Stateful Wasmtime plugin",
                "hooks": ["message.publish"]
            },
            "source": SAMPLE_WAT_ALERT_TAGGER,
            "auto_start": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(install_vm.status(), 201);
    let vm_view: Value = install_vm.json().await.unwrap();
    assert_eq!(vm_view["name"], "vm-alert-tagger");
    assert_eq!(vm_view["status"], "running");

    let reload_vm: Value = client
        .put(format!("{}/api/v5/plugins/vm-alert-tagger/reload", base))
        .json(&json!({
            "manifest": {
                "name": "vm-alert-tagger",
                "version": "1.1.0",
                "hooks": ["message.publish"]
            },
            "source": SAMPLE_WAT_RELOAD_V2
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reload_vm["version"], "1.1.0");
    assert_eq!(reload_vm["status"], "running");

    assert_eq!(
        client
            .delete(format!("{}/api/v5/plugins/vm-alert-tagger", base))
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
}

async fn verify_otel_api(client: &Client, broker: &Broker, base: &str) {
    let bad_otel = client
        .put(format!("{}/api/v5/telemetry/otel", base))
        .json(&json!({
            "enabled": true,
            "endpoint": "file:///etc/passwd",
            "sample_ratio": 1.0
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_otel.status(), 400);

    let ok_otel: Value = client
        .put(format!("{}/api/v5/telemetry/otel", base))
        .json(&json!({
            "enabled": false,
            "endpoint": "http://127.0.0.1:4318/v1/traces",
            "service_name": "edge-broker-test",
            "sample_ratio": 0.5,
            "headers": { "Authorization": "Bearer otel-secret" },
            "batch_size": 256,
            "flush_interval_ms": 2500
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_otel["service_name"], "edge-broker-test");
    assert_eq!(ok_otel["sample_ratio"], 0.5);

    let partial_otel: Value = client
        .put(format!("{}/api/v5/telemetry/otel", base))
        .json(&json!({ "sample_ratio": 0.25 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(partial_otel["sample_ratio"], 0.25);
    let preserved = broker.otel.config();
    assert_eq!(
        preserved.headers.get("Authorization").map(String::as_str),
        Some("Bearer otel-secret")
    );
    assert_eq!(preserved.batch_size, 256);
    assert_eq!(preserved.flush_interval_ms, 2500);

    let bad_metrics_ep = client
        .put(format!("{}/api/v5/telemetry/otel", base))
        .json(&json!({ "metrics_endpoint": "ftp://invalid-scheme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_metrics_ep.status(), 400);

    let clear_hdrs = client
        .put(format!("{}/api/v5/telemetry/otel", base))
        .json(&json!({
            "headers": {},
            "metrics_enabled": false,
            "metrics_endpoint": "http://127.0.0.1:4318/v1/metrics",
            "metrics_interval_ms": 5000
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(clear_hdrs.status(), 200);
    assert!(broker.otel.config().headers.is_empty());
    assert_eq!(
        broker.otel.config().metrics_endpoint.as_deref(),
        Some("http://127.0.0.1:4318/v1/metrics")
    );
    assert_eq!(broker.otel.config().metrics_interval_ms, 5000);

    let cli_otel = Cli::try_parse_from(["relayx-ctl", "--url", base, "otel", "status"]).unwrap();
    assert!(relayx_ctl::execute(cli_otel)
        .await
        .unwrap()
        .contains("edge-broker-test"));
}

async fn verify_file_transfer_crl_and_gateways(client: &Client, base: &str) {
    let ft_stats: Value = client
        .get(format!("{}/api/v5/file_transfer", base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ft_stats["completed_files"], 0);

    let crl_resp = client
        .post(format!("{}/api/v5/revocation/crl/reload", base))
        .send()
        .await
        .unwrap();
    assert!(crl_resp.status() == 200 || crl_resp.status() == 400);

    let gws: Value = client
        .get(format!("{}/api/v5/gateways", base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gw_names: Vec<&str> = gws["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|g| g["name"].as_str())
        .collect();
    assert!(gw_names.contains(&"gbt32960"));
    assert!(gw_names.contains(&"ocpp"));
    assert!(gw_names.contains(&"nats"));
}

async fn fetch_asset(client: &Client, url: &str, expected_ct: &str) -> String {
    let resp = client.get(url).send().await.unwrap();
    assert_eq!(resp.status(), 200, "asset {} status", url);
    let ct = resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        ct.contains(expected_ct),
        "asset {} content-type '{}' missing '{}'",
        url,
        ct,
        expected_ct
    );
    resp.text().await.unwrap()
}

async fn verify_modular_dashboard_assets(client: &Client, base: &str) {
    let html = fetch_asset(client, &format!("{}/", base), "text/html").await;
    for needle in [
        "RelayX Console",
        r#"id="root""#,
        "/assets/app.js",
        "/assets/app.css",
    ] {
        assert!(html.contains(needle), "missing '{}' in index.html", needle);
    }

    let css = fetch_asset(client, &format!("{}/assets/app.css", base), "text/css").await;
    for needle in ["--bg-canvas", "--accent", "data-theme"] {
        assert!(css.contains(needle), "missing '{}' in app.css", needle);
    }

    let app_js = fetch_asset(
        client,
        &format!("{}/assets/app.js", base),
        "text/javascript",
    )
    .await;
    for needle in [
        "GB/T 32960",
        "OCPP",
        "/api/v5/monitor_current",
        "/api/v5/cluster/raft",
        "/api/v5/cluster/links",
        "/api/v5/plugins/vm",
        "/api/v5/telemetry/otel",
        "/api/v5/data/export",
    ] {
        assert!(app_js.contains(needle), "missing '{}' in app.js", needle);
    }
}

async fn verify_prometheus_grafana_parity(client: &Client, base: &str) {
    let metrics_text = client
        .get(format!("{}/metrics", base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for expected_metric in [
        "emqx_cluster_links_count",
        "emqx_cluster_links_connected",
        "emqx_cluster_links_dropped_total",
        "emqx_namespaces_count",
        "emqx_namespaces_rate_limited_total",
        "emqx_plugins_active",
        "emqx_otel_spans_exported_total",
        "emqx_otel_spans_dropped_total",
        "emqx_file_transfer_completed_total",
    ] {
        assert!(
            metrics_text.contains(expected_metric),
            "missing Prometheus metric {}",
            expected_metric
        );
    }

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let grafana_raw =
        std::fs::read_to_string(repo_root.join("deploy/grafana/relayx-dashboard.json")).unwrap();
    let _grafana_json: Value =
        serde_json::from_str(&grafana_raw).expect("valid Grafana dashboard JSON");
    let alerts_raw =
        std::fs::read_to_string(repo_root.join("deploy/prometheus/alerts.yaml")).unwrap();

    for source in [&grafana_raw, &alerts_raw] {
        for metric_name in extract_emqx_metric_names(source) {
            assert!(
                metrics_text.contains(&metric_name),
                "deploy metric '{}' is not exported by /metrics",
                metric_name
            );
        }
    }
}

async fn cleanup_enterprise_fixtures(client: &Client, base: &str) {
    assert_eq!(
        client
            .delete(format!("{}/api/v5/plugins/tag-telemetry", base))
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(
        client
            .delete(format!("{}/api/v5/namespaces/tenant-alpha", base))
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(
        client
            .delete(format!("{}/api/v5/cluster/links/eu-west", base))
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
}

fn extract_emqx_metric_names(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 5 <= bytes.len() {
        if &bytes[i..i + 5] == b"emqx_" {
            let start = i;
            i += 5;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if let Ok(name) = std::str::from_utf8(&bytes[start..i]) {
                out.insert(name.to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}
