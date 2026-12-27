//! End-to-end integration tests for Phase 7A EMQX v5 Management REST APIs and `relayx-ctl`:
//! 1. Dynamic Listeners CRUD (`POST/GET/PUT/DELETE /api/v5/listeners`, `start/stop/restart`)
//! 2. AuthN & AuthZ Multi-Source Chains + Bulk CSV Credential Import
//! 3. Three-Layer Connectors / Actions / Sources + Live Probe + SecretVault encryption
//! 4. Durable MQTT Queues (`$q/`) & MQTT Streams (`$s/`) + Historical Replay + Group Offsets.

use axum::routing::get;
use axum::Router;
use bytes::BytesMut;
use clap::Parser;
use relayx_core::{Broker, BrokerConfig};
use relayx_ctl::cli::Cli;
use relayx_mgmt::serve_mgmt;
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, DecodeOptions, MqttStr, Packet, ProtocolVersion,
    ReasonCode,
};
use reqwest::Client;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

async fn start_test_mgmt() -> (Arc<Broker>, String, Client, watch::Sender<bool>) {
    let broker = Broker::new(BrokerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        ..BrokerConfig::default()
    });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mgmt_addr = serve_mgmt(Arc::clone(&broker), "127.0.0.1:0", shutdown_rx)
        .await
        .unwrap();
    (
        broker,
        format!("http://{mgmt_addr}"),
        Client::new(),
        shutdown_tx,
    )
}

async fn mqtt_connect_ok(addr: &str, client_id: &str) -> bool {
    let Ok(mut stream) = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .unwrap_or_else(|_| Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout")))
    else {
        return false;
    };
    let mut wbuf = BytesMut::new();
    encode_packet(
        &Packet::Connect(ConnectPacket {
            protocol_version: ProtocolVersion::V5,
            clean_start: true,
            keep_alive: 30,
            client_id: MqttStr::from(client_id),
            username: None,
            password: None,
            will: None,
            properties: None,
        }),
        ProtocolVersion::V5,
        &mut wbuf,
    );
    if stream.write_all(&wbuf).await.is_err() {
        return false;
    }
    let mut rbuf = BytesMut::with_capacity(256);
    let opts = DecodeOptions {
        protocol_version: ProtocolVersion::V5,
        max_packet_size: 1024 * 1024,
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let n = stream.read_buf(&mut rbuf).await.unwrap_or(0);
            if n == 0 {
                return false;
            }
            if let Ok(Some(Packet::ConnAck(ack))) = decode_packet(&mut rbuf, opts) {
                return ack.reason_code == ReasonCode::Success;
            }
        }
    })
    .await
    .unwrap_or(false)
}

async fn run_ctl(base: &str, args: &[&str]) -> Value {
    let mut argv = vec!["relayx-ctl", "--url", base, "--json"];
    argv.extend_from_slice(args);
    let cli = Cli::try_parse_from(argv).expect("ctl args should parse");
    let raw = relayx_ctl::execute(cli)
        .await
        .expect("ctl execution should succeed");
    serde_json::from_str(&raw).expect("ctl --json output should be valid JSON")
}

#[tokio::test]
async fn test_phase7a_dynamic_listeners_crud_and_cli() {
    let (broker, base, http, shutdown_tx) = start_test_mgmt().await;

    let created = http
        .post(format!("{base}/api/v5/listeners"))
        .json(&json!({
            "id": "tcp:dyn1",
            "kind": "tcp",
            "bind_addr": "127.0.0.1:0",
            "enabled": true,
            "max_connections": 500,
            "max_conn_rate": 100
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);
    let info: Value = created.json().await.unwrap();
    assert_eq!(info["id"], "tcp:dyn1");
    assert_eq!(info["running"], true);
    assert!(info["node"].as_str().is_some_and(|n| !n.is_empty()));
    let bound_addr = info["bound_addr"].as_str().unwrap().to_string();

    // Duplicate create rejected with 409 CONFLICT
    let dup = http
        .post(format!("{base}/api/v5/listeners"))
        .json(&json!({ "id": "tcp:dyn1", "kind": "tcp", "bind_addr": "127.0.0.1:0" }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status().as_u16(), 409);

    // Live MQTT 5.0 CONNECT succeeds against the dynamically bound listener
    assert!(mqtt_connect_ok(&bound_addr, "dyn-client-1").await);

    // Hot-update limits via PUT without dropping running state
    let updated: Value = http
        .put(format!("{base}/api/v5/listeners/tcp%3Adyn1"))
        .json(&json!({ "max_connections": 2048, "max_conn_rate": 250 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated["max_connections"], 2048);
    assert_eq!(updated["max_conn_rate"], 250);
    assert_eq!(updated["running"], true);

    verify_listener_lifecycle_and_ctl(&base, &http, &bound_addr).await;

    broker.listeners.shutdown_all();
    let _ = shutdown_tx.send(true);
}

async fn verify_listener_lifecycle_and_ctl(base: &str, http: &Client, bound_addr: &str) {
    // Stop -> CONNECT fails
    let stopped: Value = http
        .post(format!("{base}/api/v5/listeners/tcp%3Adyn1/stop"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stopped["running"], false);
    assert!(!mqtt_connect_ok(bound_addr, "dyn-client-stopped").await);

    // Start -> CONNECT succeeds again
    let started: Value = http
        .post(format!("{base}/api/v5/listeners/tcp%3Adyn1/start"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(started["running"], true);
    let restarted_addr = started["bound_addr"].as_str().unwrap();
    assert!(mqtt_connect_ok(restarted_addr, "dyn-client-restarted").await);

    // Restart -> still running
    let restarted: Value = http
        .post(format!("{base}/api/v5/listeners/tcp%3Adyn1/restart"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(restarted["running"], true);

    // CLI backward-compatible `listeners` + subcommands
    let list_bare = run_ctl(base, &["listeners"]).await;
    assert!(list_bare["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l["id"] == "tcp:dyn1"));
    let created_cli = run_ctl(
        base,
        &["listeners", "create", "tcp:cli2", "--bind", "127.0.0.1:0"],
    )
    .await;
    assert_eq!(created_cli["id"], "tcp:cli2");
    let _ = run_ctl(base, &["listeners", "stop", "tcp:cli2"]).await;
    let _ = run_ctl(base, &["listeners", "delete", "tcp:cli2"]).await;

    // Delete via REST -> 204, then GET -> 404
    let del = http
        .delete(format!("{base}/api/v5/listeners/tcp%3Adyn1"))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 204);
    let gone = http
        .get(format!("{base}/api/v5/listeners/tcp%3Adyn1"))
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status().as_u16(), 404);
}

#[tokio::test]
async fn test_phase7a_authn_authz_chains_and_csv_import() {
    let (broker, base, http, shutdown_tx) = start_test_mgmt().await;
    broker
        .security
        .vault
        .rotate_primary_key("k1", [0x5Au8; 32])
        .unwrap();

    verify_authn_chain_crud(&base, &http).await;
    verify_authz_chain_crud(&base, &http).await;
    verify_bulk_csv_import(&base, &http).await;

    let _ = shutdown_tx.send(true);
}

async fn verify_authn_chain_crud(base: &str, http: &Client) {
    let c1 = http
        .post(format!("{base}/api/v5/authentication"))
        .json(&json!({
            "id": "http:ext1",
            "backend": "http",
            "enabled": true,
            "config": { "url": "http://127.0.0.1:9999/auth", "secret": "s3cr3t" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(c1.status().as_u16(), 201);
    let body1: Value = c1.json().await.unwrap();
    assert_eq!(body1["enabled"], true);
    assert_eq!(body1["enable"], true);
    assert!(body1["config"]["secret"]
        .as_str()
        .unwrap()
        .starts_with("enc:v1:"));

    let c2 = http
        .post(format!("{base}/api/v5/authentication"))
        .json(&json!({ "id": "redis:ext2", "backend": "redis", "enabled": true, "config": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(c2.status().as_u16(), 201);

    // Toggle disabled via PUT
    let toggled: Value = http
        .put(format!("{base}/api/v5/authentication/http%3Aext1"))
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(toggled["enabled"], false);

    // Reorder redis:ext2 to front, then after:http:ext1
    let moved: Value = http
        .post(format!(
            "{base}/api/v5/authentication/redis%3Aext2/position"
        ))
        .json(&json!({ "position": "front" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(moved["position"], 0);
    assert_eq!(moved["data"][0]["id"], "redis:ext2");

    let moved2: Value = http
        .post(format!(
            "{base}/api/v5/authentication/redis%3Aext2/position"
        ))
        .json(&json!({ "position": "before:http:ext1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ids: Vec<&str> = moved2["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap())
        .collect();
    let pos_redis = ids.iter().position(|x| *x == "redis:ext2").unwrap();
    let pos_http = ids.iter().position(|x| *x == "http:ext1").unwrap();
    assert_eq!(pos_redis + 1, pos_http);

    // Delete
    assert_eq!(
        http.delete(format!("{base}/api/v5/authentication/http%3Aext1"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        204
    );
}

async fn verify_authz_chain_crud(base: &str, http: &Client) {
    let az1 = http
        .post(format!("{base}/api/v5/authorization/sources"))
        .json(&json!({ "id": "http_acl", "type": "http", "enabled": true, "config": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(az1.status().as_u16(), 201);
    let az2 = http
        .post(format!("{base}/api/v5/authorization/sources"))
        .json(&json!({ "id": "pg_acl", "backend": "postgresql", "enabled": true, "config": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(az2.status().as_u16(), 201);

    let moved: Value = http
        .post(format!(
            "{base}/api/v5/authorization/sources/pg_acl/position"
        ))
        .json(&json!({ "position": "front" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(moved["position"], 0);

    let upd: Value = http
        .put(format!("{base}/api/v5/authorization/sources/pg_acl"))
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upd["enabled"], false);
    assert_eq!(upd["backend"], "postgresql");

    assert_eq!(
        http.delete(format!("{base}/api/v5/authorization/sources/pg_acl"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        204
    );
}

async fn verify_bulk_csv_import(base: &str, http: &Client) {
    let report: Value = http
        .post(format!("{base}/api/v5/authentication/users/import_csv"))
        .json(&json!({
            "csv": "username,password,is_superuser\nalice_csv,pass1,false\nbob_csv,pass2,true\n"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(report["imported"], 2);
    assert_eq!(report["failed"], 0);

    // Also verify raw text/csv upload
    let raw_report: Value = http
        .post(format!("{base}/api/v5/authentication/users/import_csv"))
        .header("content-type", "text/csv")
        .body("carol_csv,pass3,false\n")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raw_report["imported"], 1);

    let users: Value = http
        .get(format!("{base}/api/v5/authentication/users"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names: Vec<&str> = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["user_id"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"alice_csv"));
    assert!(names.contains(&"bob_csv"));
    assert!(names.contains(&"carol_csv"));
}

#[tokio::test]
async fn test_phase7a_connectors_actions_sources_probe_and_vault() {
    let (broker, base, http, shutdown_tx) = start_test_mgmt().await;
    broker
        .security
        .vault
        .rotate_primary_key("k1", [0x42u8; 32])
        .unwrap();

    // Start local HTTP probe target
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_addr = probe_listener.local_addr().unwrap();
    let probe_app = Router::new().route("/ingest", get(|| async { "ok" }));
    tokio::spawn(async move {
        let _ = axum::serve(probe_listener, probe_app).await;
    });
    let probe_url = format!("http://{probe_addr}/ingest");

    let created: Value = http
        .post(format!("{base}/api/v5/connectors"))
        .json(&json!({
            "name": "wh_prod",
            "kind": "webhook",
            "enabled": true,
            "description": "Primary webhook",
            "config": { "url": probe_url, "api_key": "top-secret-key" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created["name"], "wh_prod");
    assert_eq!(created["kind"], "webhook");
    let enc_key = created["config"]["api_key"].as_str().unwrap();
    assert!(enc_key.starts_with("enc:v1:"));
    assert_eq!(
        broker
            .security
            .vault
            .decrypt(enc_key, "connector:wh_prod:api_key")
            .unwrap(),
        "top-secret-key"
    );

    // Live connectivity probe
    let probed: Value = http
        .post(format!("{base}/api/v5/connectors/wh_prod/probe"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(probed["ok"], true);
    assert_eq!(probed["status"], "connected");

    verify_actions_sources_and_cli(&base, &http).await;
    let _ = shutdown_tx.send(true);
}

async fn verify_actions_sources_and_cli(base: &str, http: &Client) {
    // Action bound to wh_prod
    let act = http
        .post(format!("{base}/api/v5/actions"))
        .json(&json!({
            "name": "sink_wh",
            "connector": "wh_prod",
            "enabled": true,
            "topics": ["telemetry/#"],
            "parameters": { "path": "/ingest" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(act.status().as_u16(), 201);

    // Referential integrity blocks non-force connector delete
    let blocked = http
        .delete(format!("{base}/api/v5/connectors/wh_prod"))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status().as_u16(), 409);

    // Force delete cascades dependent actions
    let forced = http
        .delete(format!("{base}/api/v5/connectors/wh_prod?force=true"))
        .send()
        .await
        .unwrap();
    assert_eq!(forced.status().as_u16(), 204);
    assert_eq!(
        http.get(format!("{base}/api/v5/actions/sink_wh"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );

    // Ingress-capable connector + Source CRUD + CLI
    let _ = run_ctl(
        base,
        &[
            "connectors",
            "create",
            "mqtt_in",
            "--kind",
            "mqtt",
            "--config",
            r#"{"server":"127.0.0.1:1883"}"#,
        ],
    )
    .await;
    let src = http
        .post(format!("{base}/api/v5/sources"))
        .json(&json!({
            "name": "src_events",
            "connector": "mqtt_in",
            "enabled": true,
            "parameters": { "topic": "events/#" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(src.status().as_u16(), 201);
    let srcs: Value = http
        .get(format!("{base}/api/v5/sources"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(srcs["meta"]["count"], 1);

    let _ = run_ctl(base, &["connectors", "delete", "mqtt_in", "--force"]).await;
}

#[tokio::test]
async fn test_phase7a_queues_streams_replay_and_cli() {
    let (broker, base, http, shutdown_tx) = start_test_mgmt().await;

    verify_queues_dlq_and_cli(&broker, &base, &http).await;
    verify_streams_replay_offsets_and_cli(&base, &http).await;

    let _ = shutdown_tx.send(true);
}

async fn verify_queues_dlq_and_cli(broker: &Arc<Broker>, base: &str, http: &Client) {
    let created: Value = http
        .post(format!("{base}/api/v5/queues"))
        .json(&json!({
            "name": "orders",
            "topic_filter": "orders/#",
            "dispatch_strategy": "round_robin",
            "max_len": 1000,
            "ttl_secs": 3600,
            "max_retries": 1,
            "dlq_topic": "dlq/orders"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created["name"], "orders");
    assert_eq!(created["metrics"]["depth"], 0);

    // Publish matching topic via HTTP publish -> durably enqueued in $q/orders
    let pub_resp = http
        .post(format!("{base}/api/v5/publish"))
        .json(&json!({ "topic": "orders/42", "payload": "order-payload", "qos": 1 }))
        .send()
        .await
        .unwrap();
    assert!(pub_resp.status().is_success());

    let q_view: Value = http
        .get(format!("{base}/api/v5/queues/orders"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_view["metrics"]["depth"], 1);
    assert_eq!(q_view["metrics"]["enqueued"], 1);

    // Exhaust retries (max_retries=1) -> routed to DLQ
    let lease1 = broker
        .cluster
        .mq
        .poll_lease("orders", "worker-1", 30_000)
        .unwrap()
        .unwrap();
    let _ = broker.cluster.mq.nack("orders", lease1.msg_id).unwrap();
    let lease2 = broker
        .cluster
        .mq
        .poll_lease("orders", "worker-1", 30_000)
        .unwrap()
        .unwrap();
    let _ = broker.cluster.mq.nack("orders", lease2.msg_id).unwrap();

    let dlq: Value = http
        .get(format!("{base}/api/v5/queues/orders/dlq?limit=10"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dlq["meta"]["count"], 1);
    assert_eq!(dlq["data"][0]["topic"], "orders/42");
    assert_eq!(dlq["data"][0]["payload"], "order-payload");

    // CLI create + list + delete
    let _ = run_ctl(
        base,
        &["queues", "create", "jobs", "--topic-filter", "jobs/#"],
    )
    .await;
    let q_list = run_ctl(base, &["queues", "list"]).await;
    assert_eq!(q_list["meta"]["count"], 2);
    let _ = run_ctl(base, &["queues", "delete", "jobs"]).await;
    assert_eq!(
        http.delete(format!("{base}/api/v5/queues/orders"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        204
    );
}

async fn get_json(http: &Client, url: &str) -> Value {
    http.get(url).send().await.unwrap().json().await.unwrap()
}

async fn verify_streams_replay_offsets_and_cli(base: &str, http: &Client) {
    let created: Value = http
        .post(format!("{base}/api/v5/streams"))
        .json(&json!({
            "name": "telemetry",
            "topic_filter": "sensors/#",
            "retention_secs": 86400,
            "max_bytes": 1048576,
            "max_records": 1000
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created["name"], "telemetry");

    for msg in ["m1", "m2", "m3"] {
        let resp = http
            .post(format!("{base}/api/v5/publish"))
            .json(&json!({ "topic": "sensors/t1", "payload": msg, "qos": 1 }))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
    }

    let s_view = get_json(http, &format!("{base}/api/v5/streams/telemetry")).await;
    assert_eq!(s_view["metrics"]["record_count"], 3);
    assert_eq!(s_view["metrics"]["earliest_offset"], 1);
    assert_eq!(s_view["metrics"]["latest_offset"], 3);

    verify_stream_replay_cursors(base, http).await;
    verify_stream_offsets_and_cli(base, http).await;
}

async fn verify_stream_replay_cursors(base: &str, http: &Client) {
    let earliest = get_json(
        http,
        &format!("{base}/api/v5/streams/telemetry/replay?cursor=earliest&limit=10"),
    )
    .await;
    assert_eq!(earliest["count"], 3);
    assert_eq!(earliest["data"][0]["payload"], "m1");
    let ts_m2 = earliest["data"][1]["timestamp_ms"].as_u64().unwrap();

    let by_offset = get_json(
        http,
        &format!("{base}/api/v5/streams/telemetry/replay?offset=2&limit=10"),
    )
    .await;
    assert_eq!(by_offset["count"], 2);
    assert_eq!(by_offset["data"][0]["payload"], "m2");

    let by_latest = get_json(
        http,
        &format!("{base}/api/v5/streams/telemetry/replay?cursor=latest&limit=2"),
    )
    .await;
    assert_eq!(by_latest["count"], 2);
    assert_eq!(by_latest["data"][1]["payload"], "m3");

    let by_ts = get_json(
        http,
        &format!("{base}/api/v5/streams/telemetry/replay?timestamp_ms={ts_m2}&limit=10"),
    )
    .await;
    assert!(by_ts["count"].as_u64().unwrap() >= 2);
}

async fn verify_stream_offsets_and_cli(base: &str, http: &Client) {
    let g0 = get_json(
        http,
        &format!("{base}/api/v5/streams/telemetry/groups/analytics/offset"),
    )
    .await;
    assert!(g0["offset"].is_null());

    let g1: Value = http
        .put(format!(
            "{base}/api/v5/streams/telemetry/groups/analytics/offset"
        ))
        .json(&json!({ "offset": 2 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(g1["offset"], 2);

    let cli_rep = run_ctl(
        base,
        &[
            "streams",
            "replay",
            "telemetry",
            "--offset",
            "2",
            "--limit",
            "5",
        ],
    )
    .await;
    assert_eq!(cli_rep["count"], 2);
    let _ = run_ctl(base, &["streams", "delete", "telemetry"]).await;
}
