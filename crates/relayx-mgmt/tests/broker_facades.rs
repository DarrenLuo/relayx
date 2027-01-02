//! Exercise the public HTTP routes against a live broker.

use relayx_core::{Broker, BrokerConfig};
use relayx_mgmt::{serve_mgmt_with_config, MgmtAuthConfig};
use relayx_proto::SubOptions;
use reqwest::{Client, RequestBuilder};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

async fn serve(config: BrokerConfig) -> (Arc<Broker>, Client, String, watch::Sender<bool>) {
    let broker = Broker::new(config);
    let (tx, rx) = watch::channel(false);
    let auth = MgmtAuthConfig {
        enforce_auth: false,
        ..Default::default()
    };
    let addr = serve_mgmt_with_config(broker.clone(), auth, "127.0.0.1:0", rx)
        .await
        .unwrap();
    (broker, Client::new(), format!("http://{addr}/api/v5"), tx)
}

async fn response(request: RequestBuilder, status: u16) -> Value {
    let res = request.send().await.unwrap();
    let actual = res.status();
    let body: Value = res.json().await.unwrap();
    assert_eq!(actual, status, "{body}");
    body
}

#[tokio::test]
async fn redacted_config_round_trip_preserves_credentials_and_rejects_startup_edits() {
    let config: BrokerConfig = serde_json::from_value(json!({
        "security": {
            "jwt_secret": "secret-jwt",
            "redis_auth_url": "redis://:secret-url@localhost:6379/0",
            "redis_auth": {"password": "secret-redis"},
            "pg_auth": {"password": "secret-postgres"},
            "mysql_auth": {"password": "secret-mysql"},
            "ldap_auth": {
                "bind_password": "secret-ldap",
                "tls": {"client_key_pem": "-----BEGIN PRIVATE KEY-----\nsecret-pem\n-----END PRIVATE KEY-----"}
            }
        },
        "cluster": {"links": [{
            "name": "remote", "remote_addr": "127.0.0.1:1883",
            "client_id": "relay", "password": "secret-link", "topics": ["work/#"]
        }]},
        "gateways": {"exproto": {
            "bind_addr": "127.0.0.1:7993",
            "handler_headers": {"X-Handler-Key": "secret-exproto"}
        }},
        "otel": {"headers": {"Authorization": "Bearer secret-auth", "x-collector": "secret-header"}}
    }))
    .unwrap();
    let (broker, http, base, _tx) = serve(config).await;
    let original = json!(broker.get_config());
    let url = format!("{base}/configs");
    let mut view = response(http.get(&url), 200).await;
    assert!(!view.to_string().contains("secret-"));
    for path in [
        "/security/jwt_secret",
        "/security/redis_auth_url",
        "/security/redis_auth/password",
        "/security/pg_auth/password",
        "/security/mysql_auth/password",
        "/security/ldap_auth/bind_password",
        "/security/ldap_auth/tls/client_key_pem",
        "/cluster/links/0/password",
        "/gateways/exproto/handler_headers/X-Handler-Key",
        "/otel/headers/Authorization",
        "/otel/headers/x-collector",
    ] {
        assert_eq!(view.pointer(path).unwrap(), "******", "{path}");
    }
    // Simulate JavaScript JSON.stringify normalizing `1.0` -> `1` on startup-only `otel.sample_ratio`.
    view["otel"]["sample_ratio"] = json!(1);
    view["max_inflight"] = json!(723);
    view["tls_cert_path"] = json!("local.crt");
    let mut updated = response(http.put(&url).json(&view), 200).await;
    assert_eq!(updated["max_inflight"], 723);
    assert_eq!(updated["tls_cert_path"], "local.crt");
    assert_eq!(updated["cluster_config"], json!({"max_inflight": "723"}));
    assert!(!updated.to_string().contains("secret-"));
    assert!(!broker.security.audit.recent(1)[0]
        .details
        .to_string()
        .contains("secret-"));
    let current = json!(broker.get_config());
    for key in ["security", "cluster", "otel"] {
        assert_eq!(current[key], original[key]);
    }
    assert_eq!(response(http.put(&url).json(&updated), 200).await, updated);
    let snapshot = broker.config_snapshot();
    let unchanged = json!({"max_inflight": 723, "tls_cert_path": "local.crt"});
    response(http.put(&url).json(&unchanged), 200).await;
    assert!(Arc::ptr_eq(&snapshot, &broker.config_snapshot()));
    updated["security"]["allow_anonymous"] = json!(false);
    updated["max_inflight"] = json!(724);
    let err = response(http.put(&url).json(&updated), 400).await;
    assert_eq!(
        err,
        json!({"code": "BAD_CONFIG", "message": "changing security requires a restart"})
    );
    assert_eq!(broker.get_config().max_inflight, 723);
    assert_eq!(broker.cluster_config()["max_inflight"], "723");
}

#[tokio::test]
async fn slow_subscriptions_stay_in_sync_through_both_settings_routes() {
    let (_broker, http, base, _tx) = serve(BrokerConfig::default()).await;
    let url = format!("{base}/configs");
    let settings = json!({"enabled": true, "top_k": 42, "threshold_ms": 37});
    response(
        http.put(&url)
            .json(&json!({"slow_subscriptions": settings})),
        200,
    )
    .await;
    let view = response(http.get(&url), 200).await;
    assert_eq!(view["slow_subscriptions"]["top_k"], 42);
    assert_eq!(view["slow_subscriptions"], view["security"]["slow_subs"]);
    response(
        http.put(format!("{base}/slow_subscriptions/settings"))
            .json(&json!({"top_k": 17})),
        200,
    )
    .await;
    let view = response(http.get(&url), 200).await;
    assert_eq!(view["slow_subscriptions"]["top_k"], 17);
    assert_eq!(view["slow_subscriptions"], view["security"]["slow_subs"]);
}

#[tokio::test]
async fn status_reports_the_effective_build_profile_and_sorted_features() {
    let (_broker, http, base, _tx) = serve(BrokerConfig::default()).await;
    let status = response(http.get(format!("{base}/status")), 200).await;
    let full = [
        "bridges",
        "grpc",
        "ocpp",
        "otel",
        "quic",
        "schemas",
        "security-backends",
        "sso",
        "wasm",
    ];
    let mut features = relayx_core::compiled_features();
    if cfg!(feature = "sso") {
        features.push("sso");
    }
    features.sort_unstable();
    assert_eq!(status["features"], json!(features));
    if features == full {
        assert_eq!(status["features"], json!(full));
        assert_eq!(status["profile"], "full");
    } else if features.is_empty() {
        assert_eq!(status["features"], json!([]));
        assert_eq!(status["profile"], "lean-edge");
    } else {
        assert_eq!(status["profile"], "custom");
    }
}

#[tokio::test]
async fn acl_replacement_is_ordered_and_rejects_invalid_batches_atomically() {
    let (_broker, http, base, _tx) = serve(BrokerConfig::default()).await;
    let url = format!("{base}/authorization/rules");
    let mut rules = json!([
        {"id":"first","action":"publish","topic":"work/private","permission":"deny"},
        {"id":"second","action":"publish","topic":"work/#","permission":"allow"}
    ]);
    assert_eq!(
        http.put(&url).json(&rules).send().await.unwrap().status(),
        204
    );
    rules[0]["id"] = json!("new");
    rules[1]["action"] = json!("invalid");
    response(http.put(&url).json(&rules), 400).await;
    let current = response(http.get(&url), 200).await;
    assert_eq!(current["data"][0]["id"], "first");
    assert_eq!(current["data"][1]["id"], "second");
}

#[tokio::test]
async fn gateway_start_uses_node_defaults_and_decodes_protocol_overrides() {
    let config = serde_json::from_value(json!({
        "gateways": {"mqttsn": {"listen_addr":"127.0.0.1:0"}}
    }))
    .unwrap();
    let (_broker, http, base, _tx) = serve(config).await;
    let url = format!("{base}/gateways/mqttsn");
    let started = response(
        http.post(format!("{url}/enable"))
            .json(&json!({"gateway_id": 42})),
        200,
    )
    .await;
    assert_eq!(started["status"], "running");
    assert!(started["listen_addr"]
        .as_str()
        .unwrap()
        .starts_with("127.0.0.1:"));
    let stopped = response(http.post(format!("{url}/disable")), 200).await;
    assert_eq!(stopped["status"], "stopped");
    let err = response(
        http.put(&url)
            .json(&json!({"enable":true, "gateway_id": 256})),
        400,
    )
    .await;
    assert_eq!(err["code"], "GATEWAY_START_FAILED");
}

#[tokio::test]
async fn deleting_a_queue_detaches_its_consumers() {
    let (broker, http, base, _tx) = serve(BrokerConfig::default()).await;
    response(
        http.post(format!("{base}/queues"))
            .json(&json!({"name":"jobs", "topic_filter":"work/#"})),
        201,
    )
    .await;
    let (tx, _rx) = mpsc::channel(1);
    broker
        .subscribe_client(
            &"worker".into(),
            &"$q/jobs".into(),
            1,
            SubOptions::default(),
            tx,
        )
        .unwrap();
    assert_eq!(broker.list_subscriptions().len(), 1);
    let url = format!("{base}/queues/jobs");
    assert_eq!(http.delete(&url).send().await.unwrap().status(), 204);
    assert!(broker.list_subscriptions().is_empty());
    assert_eq!(
        broker.metrics.subscriptions_active.load(Ordering::Relaxed),
        0
    );
    response(http.delete(&url), 404).await;
}

#[tokio::test]
async fn restoring_retained_messages_does_not_publish_to_live_subscribers() {
    let (broker, http, base, _tx) = serve(BrokerConfig::default()).await;
    let (tx, mut rx) = mpsc::channel(1);
    broker
        .subscribe_client(
            &"observer".into(),
            &"readings/#".into(),
            1,
            SubOptions::default(),
            tx,
        )
        .unwrap();
    let backup = json!({"retained": [{"topic": "readings/temp", "payload": "28", "qos": 1}]});
    let result = response(http.post(format!("{base}/data/import")).json(&backup), 200).await;
    assert_eq!(result["status"], "ok");
    assert_eq!(result["imported"]["retained"], 1);
    assert_eq!(result["errors"], json!([]));
    let retained = response(
        http.get(format!("{base}/retainer/messages/readings/temp")),
        200,
    )
    .await;
    assert_eq!(retained["payload"], "28");
    assert_eq!(retained["qos"], 1);
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(broker.metrics.messages_received.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn concurrent_delayed_publishes_return_their_own_ids_and_cancel_by_topic() {
    let (_broker, http, base, _tx) = serve(BrokerConfig::default()).await;
    let requests = (0..16).map(|index| {
        let payload = index.to_string();
        let req = http.post(format!("{base}/publish/delayed")).json(&json!({
            "topic": "timers/same", "payload": payload, "delay_interval": 600, "qos": 1
        }));
        async move { (payload, response(req, 201).await) }
    });
    let created = futures_util::future::join_all(requests).await;
    let url = format!("{base}/delayed/messages");
    let list = response(http.get(format!("{url}?limit=32")), 200).await;
    let pending = list["data"].as_array().unwrap();
    assert_eq!(pending.len(), created.len());
    for (payload, msg) in created {
        let row = pending
            .iter()
            .find(|row| row["payload"] == payload)
            .unwrap();
        assert_eq!(msg["msgid"], row["msgid"]);
        assert_eq!(msg["id"], row["msgid"].to_string());
        assert_eq!(msg["payload"], payload);
    }
    assert_eq!(
        http.delete(format!("{url}/timers/same"))
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(response(http.get(&url), 200).await["data"], json!([]));
}

#[tokio::test]
async fn rest_agent_registration_and_both_deletion_routes_publish_retained_presence() {
    let (_broker, http, base, _tx) = serve(BrokerConfig::default()).await;
    let agents = format!("{base}/a2a/agents");
    let presence = format!("{base}/retainer/messages/$a2a/v1/presence/factory/worker");
    for delete in [
        "/worker?namespace=factory",
        "?namespace=factory&agent_id=worker",
    ] {
        let card = json!({"namespace":"factory", "agent_id":"worker", "name":"Worker"});
        response(http.post(&agents).json(&card), 201).await;
        let online = response(http.get(&presence), 200).await;
        let payload: Value = serde_json::from_str(online["payload"].as_str().unwrap()).unwrap();
        assert_eq!(payload["status"], "online");
        assert_eq!(payload["agent_id"], "worker");
        assert_eq!(
            http.delete(format!("{agents}{delete}"))
                .send()
                .await
                .unwrap()
                .status(),
            204
        );
        let offline = response(http.get(&presence), 200).await;
        let payload: Value = serde_json::from_str(offline["payload"].as_str().unwrap()).unwrap();
        assert_eq!(payload, json!({"status":"offline"}));
    }
}
