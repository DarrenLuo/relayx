//! End-to-end integration tests for Phase 7A EMQX v5 Management REST APIs and `relayx-ctl`:
//! 1. Dynamic Listeners CRUD (`POST/GET/PUT/DELETE /api/v5/listeners`, `start/stop/restart`)
//! 2. AuthN & AuthZ Multi-Source Chains + Bulk CSV Credential Import
//! 3. Three-Layer Connectors / Actions / Sources + Live Probe + SecretVault encryption
//! 4. Durable MQTT Queues (`$q/`) & MQTT Streams (`$s/`) + Historical Replay + Group Offsets.

use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::BytesMut;
use clap::Parser;
use relayx_core::{Broker, BrokerConfig};
use relayx_ctl::cli::Cli;
use relayx_mgmt::{serve_mgmt, serve_mgmt_with_state, MgmtAuthConfig, MgmtState, RbacRole};
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, DecodeOptions, MqttStr, Packet, ProtocolVersion,
    ReasonCode,
};
use relayx_security::{KmsConfig, KmsProvider};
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

#[tokio::test]
async fn viewer_gets_redacted_chain_and_connector_configs_without_changing_storage() {
    let broker = Broker::new(BrokerConfig::default());
    let state = MgmtState::new(
        Arc::clone(&broker),
        MgmtAuthConfig {
            enforce_auth: true,
            ..Default::default()
        },
    );
    let admin = state
        .auth
        .mint_sso_token("manager", RbacRole::Administrator)
        .unwrap();
    let viewer = state
        .auth
        .mint_sso_token("reader", RbacRole::Viewer)
        .unwrap();
    let (_tx, rx) = watch::channel(false);
    let addr = serve_mgmt_with_state(state, "127.0.0.1:0", rx)
        .await
        .unwrap();
    let http = Client::new();
    let config = json!({
        "url": "https://user:sensitive@example.com/api?token=sensitive",
        "password": "sensitive",
        "nested": [{"Authorization":"sensitive", "PrIvAtE_KeY": "sensitive", "sas_key":"sensitive"}],
        "secret": "enc:v1:sealed", "api_key": "enc:vault:v1:sealed", "token":"enc:awskms:v1:sealed"
    });
    for (path, mut body) in [
        (
            "authentication",
            json!({"id":"grpc_plugin:sample", "backend":"http"}),
        ),
        (
            "authorization/sources",
            json!({"id":"grpc_plugin:sample", "type":"http"}),
        ),
        ("connectors", json!({"name":"sample", "kind":"webhook"})),
    ] {
        body["config"] = config.clone();
        let url = format!("http://{addr}/api/v5/{path}");
        let created = http
            .post(&url)
            .bearer_auth(&admin)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), 201);
        assert!(!created.text().await.unwrap().contains("sensitive"));
        let list = http.get(&url).bearer_auth(&viewer).send().await.unwrap();
        assert_eq!(list.status(), 200);
        assert!(!list.text().await.unwrap().contains("sensitive"));
        let id = body["id"].as_str().unwrap_or("sample");
        let item: Value = http
            .get(format!("{url}/{id}"))
            .bearer_auth(&viewer)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let view = &item["config"];
        assert_eq!(view["password"], "******");
        assert_eq!(view["url"], "https://example.com/api");
        assert_eq!(view["nested"][0]["Authorization"], "******");
        assert!(!view.to_string().contains("sensitive"));
        for key in ["secret", "token", "api_key"] {
            assert_eq!(view[key], config[key]);
        }
    }
    let authn = broker
        .security
        .authn_chain
        .get("grpc_plugin:sample")
        .unwrap();
    let authz = broker
        .security
        .authz_chain
        .get("grpc_plugin:sample")
        .unwrap();
    assert_eq!(authn.source.config, config);
    assert_eq!(authz.source.config, config);
    assert_eq!(
        broker
            .bridges
            .resources()
            .get_connector_raw("sample")
            .unwrap()
            .config,
        config
    );
}

#[tokio::test]
async fn chain_put_preserves_redacted_urls_and_masked_secrets() {
    let (broker, base, http, _tx) = start_test_mgmt().await;
    let mut config = json!({
        "url":"https://user:pwd@example.com/auth?sig=secret", "password":"original",
        "headers":[["Authorization","Bearer secret"]], "nested":{"api_key":"key"},
        "timeout_ms":100
    });
    for path in ["authentication", "authorization/sources"] {
        let url = format!("{base}/api/v5/{path}");
        let created = http
            .post(&url)
            .json(&json!({"id":"grpc_plugin:sample", "type":"http", "config":config}))
            .send()
            .await
            .unwrap();
        assert_eq!(created.status(), 201);
        let url = format!("{url}/grpc_plugin:sample");
        let mut view = get_json(&http, &url).await;
        let patch = &mut view["config"];
        assert_eq!(patch["password"], "******");
        assert_eq!(patch["headers"][0][1], "******");
        assert_eq!(patch["url"], "https://example.com/auth");
        patch["timeout_ms"] = json!(250);
        let updated = http
            .put(&url)
            .json(&json!({"config":patch}))
            .send()
            .await
            .unwrap();
        assert_eq!(updated.status(), 200);
    }
    config["timeout_ms"] = json!(250);
    let authn = broker
        .security
        .authn_chain
        .get("grpc_plugin:sample")
        .unwrap();
    let authz = broker
        .security
        .authz_chain
        .get("grpc_plugin:sample")
        .unwrap();
    assert_eq!(authn.source.config, config);
    assert_eq!(authz.source.config, config);
}

#[tokio::test]
async fn connector_partial_put_preserves_masked_omitted_and_oauth2_secrets() {
    let (broker, base, http, _tx) = start_test_mgmt().await;
    let url = format!("{base}/api/v5/connectors");
    let config = json!({
        "url": "http://user:pwd@127.0.0.1/test?sig=hidden", "password":"original",
        "nested":[{"api_key":"key", "secret":"omitted"}]
    });
    let oauth2 = json!({
        "token_url":"http://127.0.0.1/token?sig=hidden", "client_id":"test",
        "client_secret":"credential", "extra_params":[["param","hidden"]]
    });
    let created: Value = http
        .post(&url)
        .json(&json!({"name":"partial", "kind":"webhook", "config":config, "oauth2":oauth2}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!created.to_string().contains("hidden"));
    let url = format!("{url}/partial");
    for patch in [
        json!({"config":{"password":"******","nested":[{"api_key":"******"}],"timeout_ms":250}}),
        json!({"description":"updated","config":{"url":created["config"]["url"]},"oauth2":created["oauth2"]}),
        json!({"oauth2":{"client_secret":"******"}}),
    ] {
        let updated = http.put(&url).json(&patch).send().await.unwrap();
        assert_eq!(updated.status(), 200);
        let raw = broker
            .bridges
            .resources()
            .get_connector_raw("partial")
            .unwrap();
        assert_eq!(raw.config["timeout_ms"], 250);
        for key in ["password", "nested", "url"] {
            assert_eq!(raw.config[key], config[key]);
        }
        let stored = raw.oauth2.unwrap();
        assert_eq!(stored.client_secret, "credential");
        assert_eq!(stored.token_url, oauth2["token_url"]);
        assert_eq!(stored.extra_params[0].1, "hidden");
    }
}

#[tokio::test]
async fn external_vault_seals_chain_and_connector_secrets_and_fails_closed() {
    let (broker, base, http, _tx) = start_test_mgmt().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let app = Router::new().route(
        "/v1/transit/encrypt/relayx",
        post(move |Json(body): Json<Value>| async move {
            let bytes = STANDARD
                .decode(body["plaintext"].as_str().unwrap())
                .unwrap();
            let envelope: Value = serde_json::from_slice(&bytes).unwrap();
            tx.send(envelope["aad"].as_str().unwrap().to_owned())
                .unwrap();
            Json(json!({"data":{"ciphertext":"vault:v1:test"}}))
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let vault = &broker.security.vault;
    let kms = KmsConfig {
        provider: KmsProvider::Vault,
        vault_addr: Some(format!("http://{addr}")),
        vault_key_name: Some("relayx".into()),
        vault_token: Some("test".into()),
        ..Default::default()
    };
    vault.configure_kms(kms.clone()).unwrap();
    for (path, mut body, prefix) in [
        (
            "authentication",
            json!({"id":"grpc_plugin:kms", "backend":"http"}),
            "authn",
        ),
        (
            "authorization/sources",
            json!({"id":"grpc_plugin:kms", "type":"http"}),
            "authz",
        ),
        (
            "connectors",
            json!({"name":"kms", "kind":"webhook",
                "oauth2":{"token_url":"http://127.0.0.1/token","client_id":"test","client_secret":"oauth"}
            }),
            "connector",
        ),
    ] {
        body["config"] = json!({
            "nested":[{"Password":"sensitive"}],
            "headers":[["Authorization","Bearer secret"]]
        });
        let url = format!("{base}/api/v5/{path}");
        let created = http.post(&url).json(&body).send().await.unwrap();
        assert_eq!(created.status(), 201);
        let response: Value = created.json().await.unwrap();
        let id = body["id"].as_str().unwrap_or("kms");
        verify_sealed_config_update(&http, &format!("{url}/{id}"), &response["config"]).await;
        let mut contexts = [rx.try_recv().unwrap(), rx.try_recv().unwrap()];
        contexts.sort();
        assert_eq!(
            contexts,
            [
                format!("{prefix}:{id}:headers[0][1]"),
                format!("{prefix}:{id}:nested[0].Password")
            ]
        );
    }
    assert_eq!(rx.try_recv().unwrap(), "connector:kms:oauth2:client_secret");
    let connector = broker.bridges.resources().get_connector_raw("kms").unwrap();
    assert!(connector
        .oauth2
        .unwrap()
        .client_secret
        .starts_with("enc:vault:v1:"));
    vault
        .configure_kms(KmsConfig {
            vault_key_name: Some("unavailable".into()),
            ..kms
        })
        .unwrap();
    for path in ["authentication", "authorization/sources", "connectors"] {
        let id = if path == "connectors" {
            "kms"
        } else {
            "grpc_plugin:kms"
        };
        let url = format!("{base}/api/v5/{path}/{id}");
        let failed = http
            .put(&url)
            .json(&json!({"config":{"password":"new"}}))
            .send()
            .await
            .unwrap();
        assert_eq!(failed.status(), 500);
        let view = get_json(&http, &url).await;
        assert!(view["config"]["nested"][0]["Password"]
            .as_str()
            .unwrap()
            .starts_with("enc:vault:v1:"));
    }
    server.abort();
}

async fn verify_sealed_config_update(http: &Client, url: &str, config: &Value) {
    for secret in [&config["nested"][0]["Password"], &config["headers"][0][1]] {
        assert!(secret.as_str().unwrap().starts_with("enc:vault:v1:"));
    }
    let updated = http
        .put(url)
        .json(&json!({"config":{"headers":[["Authorization","******"]],"timeout_ms":250}}))
        .send()
        .await
        .unwrap();
    assert_eq!(updated.status(), 200);
    let updated: Value = updated.json().await.unwrap();
    assert_eq!(updated["config"]["timeout_ms"], 250);
    assert_eq!(updated["config"]["headers"], config["headers"]);
    assert_eq!(updated["config"]["nested"], config["nested"]);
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
            "id": "grpc_plugin:ext1",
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
        .json(
            &json!({ "id": "grpc_plugin:ext2", "backend": "redis", "enabled": true, "config": {} }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(c2.status().as_u16(), 201);

    // Toggle disabled via PUT
    let toggled: Value = http
        .put(format!("{base}/api/v5/authentication/grpc_plugin%3Aext1"))
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(toggled["enabled"], false);

    // Reorder grpc_plugin:ext2 to front, then after:grpc_plugin:ext1
    let moved: Value = http
        .post(format!(
            "{base}/api/v5/authentication/grpc_plugin%3Aext2/position"
        ))
        .json(&json!({ "position": "front" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(moved["position"], 0);
    assert_eq!(moved["data"][0]["id"], "grpc_plugin:ext2");

    let moved2: Value = http
        .post(format!(
            "{base}/api/v5/authentication/grpc_plugin%3Aext2/position"
        ))
        .json(&json!({ "position": "before:grpc_plugin:ext1" }))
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
    let pos_redis = ids.iter().position(|x| *x == "grpc_plugin:ext2").unwrap();
    let pos_http = ids.iter().position(|x| *x == "grpc_plugin:ext1").unwrap();
    assert_eq!(pos_redis + 1, pos_http);

    // Delete
    assert_eq!(
        http.delete(format!("{base}/api/v5/authentication/grpc_plugin%3Aext1"))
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
        .json(
            &json!({ "id": "grpc_plugin:http_acl", "type": "http", "enabled": true, "config": {} }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(az1.status().as_u16(), 201);
    let az2 = http
        .post(format!("{base}/api/v5/authorization/sources"))
        .json(&json!({ "id": "grpc_plugin:pg_acl", "backend": "postgresql", "enabled": true, "config": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(az2.status().as_u16(), 201);

    let moved: Value = http
        .post(format!(
            "{base}/api/v5/authorization/sources/grpc_plugin:pg_acl/position"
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
        .put(format!(
            "{base}/api/v5/authorization/sources/grpc_plugin:pg_acl"
        ))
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
        http.delete(format!(
            "{base}/api/v5/authorization/sources/grpc_plugin:pg_acl"
        ))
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
    // Only the full management profile includes the MQTT bridge driver.
    let expected_count = if cfg!(feature = "full") {
        assert_eq!(src.status(), 201);
        1
    } else {
        assert_eq!(src.status(), 400);
        let error: Value = src.json().await.unwrap();
        assert!(error["message"]
            .as_str()
            .unwrap()
            .contains("requires the `mq` feature on `relayx-bridges`"));
        0
    };
    let srcs: Value = http
        .get(format!("{base}/api/v5/sources"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(srcs["meta"]["count"], expected_count);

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

#[tokio::test]
async fn chain_creation_rejects_unknown_and_unconfigured_backends() {
    let (broker, base, http, _tx) = start_test_mgmt().await;
    for (path, id) in [
        ("authentication", "sample"),
        ("authentication", "password_based:redis"),
        ("authorization/sources", "http_acl"),
        ("authorization/sources", "http"),
    ] {
        let res = http
            .post(format!("{base}/api/v5/{path}"))
            .json(&json!({"id":id,"type":"http"}))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400, "{path}/{id}");
        assert!(broker.security.authn_chain.get(id).is_none());
        assert!(broker.security.authz_chain.get(id).is_none());
    }
}
