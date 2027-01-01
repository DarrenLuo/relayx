//! Integration tests for EMQX v5 compatible REST API (`/api/v5/*`), Embedded Web Dashboard (`GET /` + `/assets/*`),
//! JWT & API Key auth middleware, Prometheus `/metrics`, and `relayx-ctl` CLI against a live Broker.

mod common;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::BytesMut;
use clap::Parser;
use relayx_cluster::NodeRole;
use relayx_common::jwt::sign_hs256;
use relayx_common::time::now_epoch_secs;
use relayx_core::connection::{bind_listener, serve};
use relayx_core::{Broker, BrokerConfig};
use relayx_ctl::cli::Cli;
use relayx_mgmt::{
    serve_mgmt, serve_mgmt_with_config, serve_mgmt_with_state, MgmtAuthConfig, MgmtState,
};
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, DecodeOptions, MqttStr, Packet, ProtocolVersion,
    ReasonCode, SubOptions, SubscribePacket,
};
use reqwest::Client;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

fn test_broker_config() -> BrokerConfig {
    BrokerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        ..BrokerConfig::default()
    }
}

#[tokio::test]
async fn non_loopback_management_requires_authentication() {
    let (_tx, rx) = watch::channel(false);
    let config = MgmtAuthConfig {
        enforce_auth: false,
        ..Default::default()
    };
    let err = serve_mgmt_with_config(Broker::new(test_broker_config()), config, "0.0.0.0:0", rx)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("RELAYX_DASHBOARD_AUTH=1"));
}

async fn get_json(http: &Client, url: &str) -> Value {
    http.get(url).send().await.unwrap().json().await.unwrap()
}

async fn post_json(http: &Client, url: &str, body: Value) -> Value {
    http.post(url)
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn connect_and_subscribe(mqtt_addr: SocketAddr, client_id: &str, topic: &str) -> TcpStream {
    let mut stream = TcpStream::connect(mqtt_addr).await.unwrap();
    let mut wbuf = BytesMut::new();
    encode_packet(
        &Packet::Connect(ConnectPacket {
            protocol_version: ProtocolVersion::V5,
            clean_start: true,
            keep_alive: 60,
            client_id: MqttStr::from(client_id),
            username: None,
            password: None,
            will: None,
            properties: None,
        }),
        ProtocolVersion::V5,
        &mut wbuf,
    );
    encode_packet(
        &Packet::Subscribe(SubscribePacket {
            packet_id: 1,
            filters: vec![(MqttStr::from(topic), SubOptions::default())],
            properties: None,
        }),
        ProtocolVersion::V5,
        &mut wbuf,
    );
    stream.write_all(&wbuf).await.unwrap();

    let mut rbuf = BytesMut::with_capacity(1024);
    let opts = DecodeOptions {
        protocol_version: ProtocolVersion::V5,
        max_packet_size: 1024 * 1024,
    };
    let mut got_suback = false;
    for _ in 0..10 {
        let _ = stream.read_buf(&mut rbuf).await.unwrap();
        while let Some(p) = decode_packet(&mut rbuf, opts).unwrap() {
            if matches!(p, Packet::SubAck(_)) {
                got_suback = true;
            }
        }
        if got_suback {
            break;
        }
    }
    assert!(got_suback);
    stream
}

#[tokio::test]
async fn test_emqx_v5_rest_api_and_prometheus() {
    let broker = Broker::new(test_broker_config());
    let listener = bind_listener(&broker).unwrap();
    let mqtt_addr = listener.local_addr().unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mgmt_addr = serve_mgmt(Arc::clone(&broker), "127.0.0.1:0", shutdown_rx.clone())
        .await
        .unwrap();
    let b = Arc::clone(&broker);
    let rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve(b, listener, rx).await;
    });

    let mut stream = connect_and_subscribe(mqtt_addr, "mgmt-test-client", "api/test").await;
    let http = Client::new();
    let base = format!("http://{}", mgmt_addr);

    verify_basic_core_endpoints(&http, &base).await;
    verify_http_publish_and_kick(&http, &base, &mut stream).await;

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn paths_decode_once_and_subscription_filters_match_concrete_topics() {
    let broker = Broker::new(test_broker_config());
    let listener = bind_listener(&broker).unwrap();
    let mqtt = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let addr = serve_mgmt(Arc::clone(&broker), "127.0.0.1:0", rx.clone())
        .await
        .unwrap();
    tokio::spawn(serve(broker, listener, rx));
    let _literal = connect_and_subscribe(mqtt, "a%2Fb", "literal/+").await;
    let _slash = connect_and_subscribe(mqtt, "a/b", "slash/#").await;
    let http = Client::new();
    let base = format!("http://{addr}/api/v5");
    for (id, path, filter) in [
        ("a%2Fb", "a%252Fb", "literal/+"),
        ("a/b", "a%2Fb", "slash/#"),
    ] {
        let client = format!("{base}/clients/{path}");
        assert_eq!(get_json(&http, &client).await["clientid"], id);
        let subs = get_json(&http, &format!("{client}/subscriptions")).await;
        assert_eq!(subs["data"][0]["topic"], filter);
        post_json(
            &http,
            &format!("{base}/publish"),
            json!({
                "topic": id, "payload": id, "retain": true
            }),
        )
        .await;
    }
    let subs = get_json(&http, &format!("{base}/subscriptions?topic=literal/test")).await;
    assert_eq!(subs["data"][0]["clientid"], "a%2Fb");
    for (route, field) in [("clients", "clientid"), ("retainer/messages", "topic")] {
        let literal = format!("{base}/{route}/a%252Fb");
        assert_eq!(get_json(&http, &literal).await[field], "a%2Fb");
        assert_eq!(http.delete(&literal).send().await.unwrap().status(), 204);
        assert_eq!(
            get_json(&http, &format!("{base}/{route}/a%2Fb")).await[field],
            "a/b"
        );
    }
    let _ = tx.send(true);
}

async fn verify_basic_core_endpoints(http: &Client, base: &str) {
    let status = get_json(http, &format!("{}/api/v5/status", base)).await;
    assert_eq!(status["status"], "running");
    assert_eq!(status["sso_enabled"], false);

    let nodes = get_json(http, &format!("{}/api/v5/nodes", base)).await;
    assert_eq!(nodes.as_array().unwrap().len(), 1);

    let clients = get_json(http, &format!("{}/api/v5/clients", base)).await;
    assert_eq!(clients["meta"]["count"], 1);
    assert_eq!(clients["data"][0]["clientid"], "mgmt-test-client");

    let subs = get_json(
        http,
        &format!("{}/api/v5/subscriptions?topic=api/test", base),
    )
    .await;
    assert_eq!(subs["meta"]["count"], 1);
    assert_eq!(subs["data"][0]["clientid"], "mgmt-test-client");
    assert_eq!(subs["data"][0]["topic"], "api/test");

    let prom = http
        .get(format!("{}/api/v5/prometheus/stats", base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(prom.contains("emqx_connections_count"));
    assert!(prom.contains("emqx_messages_received_total"));
}

async fn verify_http_publish_and_kick(http: &Client, base: &str, stream: &mut TcpStream) {
    let opts = DecodeOptions {
        protocol_version: ProtocolVersion::V5,
        max_packet_size: 1024 * 1024,
    };
    let mut rbuf = BytesMut::with_capacity(1024);

    let pub_resp = http
        .post(format!("{}/api/v5/publish", base))
        .json(&json!({ "topic": "api/test", "payload": "from-rest-api", "qos": 0 }))
        .send()
        .await
        .unwrap();
    assert!(pub_resp.status().is_success());

    let mut received_msg = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(Packet::Publish(p)) = decode_packet(&mut rbuf, opts).unwrap() {
                if p.payload.as_ref() == b"from-rest-api" {
                    received_msg = true;
                    break;
                }
            }
            let _ = stream.read_buf(&mut rbuf).await.unwrap();
        }
    })
    .await;
    assert!(received_msg);

    let kick_resp = http
        .delete(format!("{}/api/v5/clients/mgmt-test-client", base))
        .send()
        .await
        .unwrap();
    assert_eq!(kick_resp.status().as_u16(), 204);

    let mut kicked = false;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(Packet::Disconnect(d)) = decode_packet(&mut rbuf, opts).unwrap() {
                if d.reason_code == ReasonCode::AdministrativeAction {
                    kicked = true;
                    break;
                }
            }
            if stream.read_buf(&mut rbuf).await.unwrap_or(0) == 0 {
                kicked = true;
                break;
            }
        }
    })
    .await;
    assert!(kicked);
}

#[tokio::test]
async fn test_embedded_dashboard_and_full_v5_endpoints() {
    let broker = Broker::new(test_broker_config());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mgmt_addr = serve_mgmt(Arc::clone(&broker), "127.0.0.1:0", shutdown_rx)
        .await
        .unwrap();
    let http = Client::new();
    let base = format!("http://{}", mgmt_addr);

    verify_dashboard_and_cluster_messaging(&http, &base).await;
    verify_alarms_routing_and_trace(&http, &base).await;
    verify_extensions_and_hot_configs(&http, &broker, &base).await;

    let _ = shutdown_tx.send(true);
}

async fn verify_dashboard_and_cluster_messaging(http: &Client, base: &str) {
    let html = http
        .get(format!("{}/", base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.contains("RelayX Console"));
    assert!(html.contains("/assets/app.js"));
    assert!(html.contains("/assets/app.css"));
    assert!(html.contains(r#"id="root""#));

    let cluster = get_json(http, &format!("{}/api/v5/cluster", base)).await;
    assert_eq!(cluster["role"], "core");
    assert!(cluster["raft"].is_object());
    assert!(http
        .post(format!("{}/api/v5/cluster/leave", base))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    assert_eq!(
        http.post(format!("{}/api/v5/cluster/join", base))
            .json(&json!({ "addr": "127.0.0.1:1" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        502
    );
    let listeners = get_json(http, &format!("{}/api/v5/listeners", base)).await;
    assert!(listeners["meta"]["count"].as_u64().unwrap() >= 1);

    let bulk = post_json(
        http,
        &format!("{}/api/v5/publish/bulk", base),
        json!([
            { "topic": "plant/line1/status", "payload": "ok", "qos": 1, "retain": true },
            { "topic": "plant/line2/status", "payload": "warm", "qos": 0, "retain": true }
        ]),
    )
    .await;
    assert_eq!(bulk["published"], 2);
    let retained = get_json(http, &format!("{}/api/v5/retainer/messages", base)).await;
    assert_eq!(retained["meta"]["count"], 2);
    assert_eq!(
        http.delete(format!(
            "{}/api/v5/retainer/messages/plant/line1/status",
            base
        ))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16(),
        204
    );

    let created_del = post_json(
        http,
        &format!("{}/api/v5/delayed/messages", base),
        json!({ "topic": "delayed/job1", "payload": "later", "qos": 0, "delay_interval": 60 }),
    )
    .await;
    let del_id = created_del["id"].as_str().unwrap();
    let delayed_list = get_json(http, &format!("{}/api/v5/delayed/messages", base)).await;
    assert_eq!(delayed_list["meta"]["count"], 1);
    assert_eq!(
        http.delete(format!("{}/api/v5/delayed/messages/{}", base, del_id))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        204
    );
}

async fn verify_alarms_routing_and_trace(http: &Client, base: &str) {
    assert_eq!(
        http.post(format!("{}/api/v5/alarms", base))
            .json(&json!({ "name": "high_cpu", "message": "CPU > 90%" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    let alarms = get_json(http, &format!("{}/api/v5/alarms?activated=true", base)).await;
    assert_eq!(alarms["meta"]["count"], 1);
    http.post(format!("{}/api/v5/alarms/deactivate", base))
        .json(&json!({ "name": "high_cpu" }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        http.post(format!("{}/api/v5/topic_metrics", base))
            .json(&json!({ "topic": "sensors/a" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        http.post(format!("{}/api/v5/auto_subscribe", base))
            .json(&json!({ "topic": "cmd/${clientid}/#", "qos": 1 }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        http.post(format!("{}/api/v5/topic_rewrite", base))
            .json(&json!({
                "action": "publish", "source_topic": "x/#",
                "re": "^x/(.+)$", "dest_topic": "y/$1"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );

    verify_trace_duration(http, base).await;
    http.post(format!("{}/api/v5/publish", base))
        .json(&json!({ "topic": "sensors/room9", "payload": "21.5", "qos": 0 }))
        .send()
        .await
        .unwrap();
    let trace_log = get_json(http, &format!("{}/api/v5/trace/tr-sensors/log", base)).await;
    assert_eq!(trace_log["meta"]["count"], 1);
    assert_eq!(trace_log["data"][0]["topic"], "sensors/room9");
    http.put(format!("{}/api/v5/trace/tr-sensors/stop", base))
        .send()
        .await
        .unwrap();
}

async fn verify_trace_duration(http: &Client, base: &str) {
    let url = format!("{base}/api/v5/trace");
    let create = |secs| {
        http.post(&url).json(&json!({
            "name": "tr-sensors", "type": "topic", "topic": "sensors/#", "duration_secs": secs
        }))
    };
    let invalid = create(0).send().await.unwrap();
    assert_eq!(invalid.status(), 400);
    assert_eq!(
        invalid.json::<Value>().await.unwrap()["message"],
        "duration_secs must be >= 1"
    );
    let response = create(300).send().await.unwrap();
    assert_eq!(response.status(), 201);
    let info: Value = response.json().await.unwrap();
    let deadline = info["created_at_ms"].as_u64().unwrap() + 300_000;
    assert_eq!(info["expires_at_ms"], deadline);
    assert_eq!(
        get_json(http, &url).await["data"][0]["expires_at_ms"],
        deadline
    );
}

async fn verify_extensions_and_hot_configs(http: &Client, broker: &Broker, base: &str) {
    assert_eq!(
        http.post(format!("{}/api/v5/bridges", base))
            .json(&json!({
                "id": "", "type": "webhook", "name": "alerts", "enable": true,
                "topics": ["alerts/#"], "config": { "url": "http://127.0.0.1:9999/hook" }
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(broker.bridges.list().len(), 1);

    let gw = post_json(
        http,
        &format!("{}/api/v5/gateways/mqttsn/enable", base),
        json!({ "listen_addr": "127.0.0.1:0" }),
    )
    .await;
    assert_eq!(gw["status"], "running");
    assert_eq!(
        http.post(format!("{}/api/v5/gateways/mqttsn/disable", base))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let rule_test = post_json(
        http,
        &format!("{}/api/v5/rule_test", base),
        json!({
            "sql": "SELECT payload.temp AS t, clientid FROM \"sensors/#\" WHERE payload.temp > 30",
            "context": { "topic": "sensors/r1", "clientid": "sim1", "payload": { "temp": 42.5 }, "qos": 1 }
        }),
    )
    .await;
    assert_eq!(rule_test["matched"], true);
    assert_eq!(rule_test["result"][0]["t"], 42.5);

    assert_eq!(
        http.post(format!("{}/api/v5/schemas", base))
            .json(&json!({ "name": "temp_schema", "type": "json", "source": r#"{"type":"object","required":["temp"]}"# }))
            .send().await.unwrap().status().as_u16(),
        201
    );
    let val_ok = post_json(
        http,
        &format!("{}/api/v5/schemas/validate", base),
        json!({ "schema_name": "temp_schema", "payload": { "temp": 25 } }),
    )
    .await;
    assert_eq!(val_ok["valid"], true);
    let val_bad = post_json(
        http,
        &format!("{}/api/v5/schemas/validate", base),
        json!({ "schema_name": "temp_schema", "payload": { "hum": 50 } }),
    )
    .await;
    assert_eq!(val_bad["valid"], false);

    assert_eq!(
        http.post(format!("{}/api/v5/exhook", base))
            .json(&json!({
                "name": "ext1", "url": "http://127.0.0.1:9000", "protocol": "http_json",
                "enable": true, "priority": 100,
                "hooks": [{ "name": "message.publish", "topics": ["iot/#"] }]
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    let ex_hooks = get_json(http, &format!("{}/api/v5/exhook/ext1/hooks", base)).await;
    assert_eq!(ex_hooks["meta"]["count"], 1);

    let updated_cfg: Value = http
        .put(format!("{}/api/v5/configs", base))
        .json(&json!({ "max_inflight": 2048 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated_cfg["max_inflight"], 2048);
    assert_eq!(broker.get_config().max_inflight, 2048);

    let audit = get_json(http, &format!("{}/api/v5/audit", base)).await;
    assert!(audit["meta"]["count"].as_u64().unwrap() >= 5);
}

async fn req_status(
    http: &Client,
    method: reqwest::Method,
    url: &str,
    auth: Option<&str>,
    body: Option<Value>,
) -> u16 {
    let mut builder = http.request(method, url);
    if let Some(hdr) = auth {
        builder = builder.header("authorization", hdr);
    }
    if let Some(b) = body {
        builder = builder.json(&b);
    }
    builder.send().await.unwrap().status().as_u16()
}

#[tokio::test]
async fn browser_sessions_preserve_rbac_and_revoke_both_tokens() {
    let broker = Broker::new(test_broker_config());
    let config = MgmtAuthConfig {
        enforce_auth: true,
        admin_username: "admin".into(),
        admin_password: "test-password".into(),
        ..MgmtAuthConfig::default()
    };
    let (shutdown, rx) = watch::channel(false);
    let addr = serve_mgmt_with_config(broker, config, "127.0.0.1:0", rx)
        .await
        .unwrap();
    let base = format!("http://{addr}");
    let http = Client::new();
    let session = || http.get(format!("{base}/api/v5/session"));
    let anonymous = json!({"authenticated":false,"auth_enforced":true});
    assert_eq!(session_json(session()).await, anonymous);
    let login = http
        .post(format!("{base}/api/v5/login"))
        .header("x-forwarded-proto", "https")
        .json(&json!({"username":"admin","password":"test-password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = common::session_cookie(&login, true);
    let login: Value = login.json().await.unwrap();
    let jwt = login["token"].as_str().unwrap();
    assert_eq!(cookie, format!("relayx_session={jwt}"));
    let expected = json!({
        "authenticated":true, "username":"admin", "role":"administrator",
        "mode":"jwt", "auth_enforced":true
    });
    assert_eq!(session_json(session().bearer_auth(jwt)).await, expected);
    assert_eq!(
        session_json(session().header("cookie", &cookie)).await,
        expected
    );
    assert_eq!(
        session_json(session().header("cookie", &cookie).bearer_auth("invalid")).await,
        anonymous
    );
    let clients = || {
        http.get(format!("{base}/api/v5/clients"))
            .header("cookie", &cookie)
    };
    assert_eq!(clients().send().await.unwrap().status(), 200);
    assert_eq!(
        clients()
            .bearer_auth("invalid")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    verify_cookie_origin(&http, &base, &cookie).await;
    let scoped = verify_api_key_cookie(&http, &base, jwt).await;

    let logout = http
        .post(format!("{base}/api/v5/logout"))
        .header("cookie", &scoped)
        .header("forwarded", "for=127.0.0.1;proto=https")
        .bearer_auth(jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), 204);
    assert_eq!(
        logout.headers()["set-cookie"],
        "relayx_session=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/api/v5; Secure"
    );
    for revoked in [&cookie, &scoped] {
        assert_eq!(
            session_json(session().header("cookie", revoked)).await,
            anonymous
        );
    }
    assert_eq!(clients().send().await.unwrap().status(), 401);
    shutdown.send(true).unwrap();
}

async fn session_json(request: reqwest::RequestBuilder) -> Value {
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["cache-control"], "no-store");
    response.json().await.unwrap()
}

async fn verify_cookie_origin(http: &Client, base: &str, cookie: &str) {
    let publish = || {
        http.post(format!("{base}/api/v5/publish"))
            .header("cookie", format!("theme=light; {cookie}; other=1"))
            .json(&json!({"topic":"browser/test","payload":"test"}))
    };
    for (request, status) in [
        (publish().header("origin", base), 200),
        (
            publish().header("referer", format!("{base}/dashboard")),
            200,
        ),
        (
            publish()
                .header("origin", "https://console.test:8443")
                .header("x-forwarded-host", "console.test:8443"),
            200,
        ),
        (
            publish()
                .header("origin", "https://other.test")
                .header("referer", base),
            403,
        ),
        (publish().header("origin", "null"), 403),
        (publish().header("referer", "http://127.0.0.1:1/"), 403),
        (
            http.post(format!("{base}/api/v5/logout"))
                .header("cookie", cookie)
                .header("origin", "https://other.test"),
            403,
        ),
    ] {
        assert_eq!(request.send().await.unwrap().status(), status);
    }
}

async fn verify_api_key_cookie(http: &Client, base: &str, jwt: &str) -> String {
    let basic = create_basic_key(
        http,
        base,
        jwt,
        json!({
            "name":"client-reader", "role":"custom:scoped",
            "permissions":[{"domain":"clients","level":"read"}]
        }),
    )
    .await;
    let login = http
        .post(format!("{base}/api/v5/login/api_key"))
        .header("authorization", format!("Basic {basic}"))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = common::session_cookie(&login, false);
    assert_eq!(
        login.json::<Value>().await.unwrap(),
        json!({
            "username":"apikey:client-reader", "role":"custom:scoped", "mode":"api_key"
        })
    );
    let session = http
        .get(format!("{base}/api/v5/session"))
        .header("cookie", &cookie);
    assert_eq!(
        session_json(session).await,
        json!({
            "authenticated":true, "auth_enforced":true, "username":"apikey:client-reader",
            "role":"custom:scoped", "mode":"api_key"
        })
    );
    for (path, expected) in [("clients", 200), ("rules", 403), ("users", 403)] {
        let response = http
            .get(format!("{base}/api/v5/{path}"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    cookie
}

#[tokio::test]
async fn test_jwt_and_api_key_auth_middleware() {
    let broker = Broker::new(test_broker_config());
    let auth_cfg = MgmtAuthConfig {
        enforce_auth: true,
        admin_username: "admin".into(),
        admin_password: "secret-password".into(),
        jwt_secret: "unit-test-jwt-secret".into(),
        token_ttl_secs: 3600,
    };
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mgmt_addr =
        serve_mgmt_with_config(Arc::clone(&broker), auth_cfg, "127.0.0.1:0", shutdown_rx)
            .await
            .unwrap();
    let http = Client::new();
    let base = format!("http://{}", mgmt_addr);

    for public_path in ["/", "/assets/app.js", "/assets/app.css", "/api/v5/status"] {
        let code = req_status(
            &http,
            reqwest::Method::GET,
            &format!("{}{}", base, public_path),
            None,
            None,
        )
        .await;
        assert_eq!(code, 200, "public route {} must be 200", public_path);
    }
    assert_eq!(
        req_status(
            &http,
            reqwest::Method::GET,
            &format!("{}/api/v5/clients", base),
            None,
            None
        )
        .await,
        401
    );

    let login_res = post_json(
        &http,
        &format!("{}/api/v5/login", base),
        json!({ "username": "admin", "password": "secret-password" }),
    )
    .await;
    let bearer = format!("Bearer {}", login_res["token"].as_str().unwrap());
    verify_jwt_api_key_and_logout(&http, &base, &bearer).await;
    let _ = shutdown_tx.send(true);
}

async fn verify_jwt_api_key_and_logout(http: &Client, base: &str, bearer: &str) {
    assert_eq!(
        req_status(
            http,
            reqwest::Method::GET,
            &format!("{}/api/v5/clients", base),
            Some(bearer),
            None
        )
        .await,
        200
    );

    let ak_res: Value = http
        .post(format!("{}/api/v5/api_key", base))
        .header("authorization", bearer)
        .json(&json!({ "name": "ci-bot", "desc": "test key" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!(
            "{}:{}",
            ak_res["api_key"].as_str().unwrap(),
            ak_res["api_secret"].as_str().unwrap()
        ))
    );
    let checks = [
        (reqwest::Method::GET, "/api/v5/rules", basic.as_str(), 200),
        (reqwest::Method::POST, "/api/v5/logout", bearer, 204),
        (reqwest::Method::GET, "/api/v5/clients", bearer, 401),
    ];
    for (method, path, auth, expected) in checks {
        assert_eq!(
            req_status(http, method, &format!("{}{}", base, path), Some(auth), None).await,
            expected
        );
    }
}

#[tokio::test]
async fn test_relayx_ctl_against_live_mgmt_server() {
    let broker = Broker::new(test_broker_config());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mgmt_addr = serve_mgmt(Arc::clone(&broker), "127.0.0.1:0", shutdown_rx)
        .await
        .unwrap();
    let url = format!("http://{}", mgmt_addr);

    let run = |args: &[&str]| {
        let mut full = vec!["relayx-ctl", "--url", &url];
        full.extend_from_slice(args);
        let cli = Cli::try_parse_from(full).unwrap();
        relayx_ctl::execute(cli)
    };

    assert!(run(&["status"]).await.unwrap().contains("running"));
    assert!(run(&["nodes"]).await.unwrap().contains("core"));
    assert!(run(&["cluster", "status"])
        .await
        .unwrap()
        .contains("relayx"));
    assert!(run(&["users", "add", "bob", "pw123", "--superuser"])
        .await
        .unwrap()
        .contains("bob"));
    assert!(run(&["users", "list"]).await.unwrap().contains("bob"));
    assert!(run(&["users", "delete", "bob"])
        .await
        .unwrap()
        .contains("deleted"));
    assert!(run(&[
        "rules",
        "create",
        "--id",
        "r_ctl",
        "--name",
        "CtlRule",
        "--sql",
        "SELECT * FROM \"iot/#\""
    ])
    .await
    .unwrap()
    .contains("r_ctl"));
    assert!(run(&["rules", "list"]).await.unwrap().contains("r_ctl"));
    assert!(run(&["rules", "delete", "r_ctl"])
        .await
        .unwrap()
        .contains("deleted"));
    assert!(
        run(&["trace", "start", "t_ctl", "--type", "topic", "--value", "a/#"])
            .await
            .unwrap()
            .contains("t_ctl")
    );
    assert!(run(&["trace", "list"]).await.unwrap().contains("t_ctl"));
    assert!(run(&["trace", "stop", "t_ctl"])
        .await
        .unwrap()
        .contains("stopped"));
    assert!(run(&["gateways", "list"]).await.unwrap().contains("mqttsn"));
    assert!(run(&["metrics"])
        .await
        .unwrap()
        .contains("messages.received"));
    assert!(run(&["stats"]).await.unwrap().contains("connections.count"));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_topic_validation_peerhost_net_and_cluster_rlog_replication() {
    let mut cfg_core = test_broker_config();
    cfg_core.cluster.enabled = true;
    cfg_core.cluster.node_id = "core1@127.0.0.1".to_string();
    cfg_core.cluster.role = NodeRole::Core;
    cfg_core.cluster.bind_addr = "127.0.0.1:0".to_string();
    let core_broker = Broker::new(cfg_core);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let core_cluster_addr = core_broker
        .cluster
        .start(shutdown_rx.clone())
        .await
        .unwrap();

    let mut cfg_rep = test_broker_config();
    cfg_rep.cluster.enabled = true;
    cfg_rep.cluster.node_id = "rep1@127.0.0.1".to_string();
    cfg_rep.cluster.role = NodeRole::Replicant;
    cfg_rep.cluster.bind_addr = "127.0.0.1:0".to_string();
    cfg_rep.cluster.seeds = vec![core_cluster_addr.to_string()];
    let rep_broker = Broker::new(cfg_rep);
    let _rep_cluster_addr = rep_broker.cluster.start(shutdown_rx.clone()).await.unwrap();

    for _ in 0..40 {
        if core_broker.cluster.connected_peer_count() >= 1
            && rep_broker.cluster.connected_peer_count() >= 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(core_broker.cluster.connected_peer_count() >= 1);

    let auth = MgmtAuthConfig {
        admin_username: "admin".into(),
        admin_password: "initial".into(),
        enforce_auth: false,
        ..Default::default()
    };
    let core = MgmtState::new(core_broker.clone(), auth.clone());
    let replica = MgmtState::new(rep_broker.clone(), auth);
    let mgmt_addr = serve_mgmt_with_state(core.clone(), "127.0.0.1:0", shutdown_rx.clone())
        .await
        .unwrap();
    let http = Client::new();
    let base = format!("http://{}", mgmt_addr);

    verify_topic_and_delay_validation(&http, &base).await;
    verify_cluster_rlog_replication(&http, &base, &rep_broker).await;
    verify_cluster_config_raft_replication(&http, &base, &rep_broker).await;
    verify_management_replication(&core, &replica).await;
    verify_security_import_replication(&http, &base, &rep_broker).await;

    let _ = shutdown_tx.send(true);
}

async fn verify_topic_and_delay_validation(http: &Client, base: &str) {
    for bad_topic in ["sensors/+/temp", "sensors/#"] {
        assert_eq!(
            http.post(format!("{}/api/v5/publish", base))
                .json(&json!({ "topic": bad_topic, "payload": "bad", "qos": 0 }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            400
        );
    }
    let bulk_bad = post_json(
        http,
        &format!("{}/api/v5/publish/bulk", base),
        json!([
            { "topic": "bad/+/topic", "payload": "x", "qos": 0 },
            { "topic": "good/topic", "payload": "ok", "qos": 0 }
        ]),
    )
    .await;
    assert_eq!(bulk_bad["results"][0]["status"], "error");
    assert_eq!(bulk_bad["results"][1]["status"], "ok");
    assert_eq!(bulk_bad["published"], 1);
    assert_eq!(bulk_bad["failed"], 1);
    let bad_qos = post_json(
        http,
        &format!("{base}/api/v5/publish/bulk"),
        json!({
            "messages": [{"topic":"a","qos":3,"payload":"invalid"}]
        }),
    )
    .await;
    assert_eq!(bad_qos["published"], 0);
    assert_eq!(bad_qos["failed"], 1);
    assert_eq!(bad_qos["results"][0]["status"], "error");

    assert_eq!(
        http.post(format!("{}/api/v5/delayed/messages", base))
            .json(&json!({ "topic": "$delayed/5/nested", "payload": "x", "delay_interval": 10 }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );
    assert_eq!(
        http.post(format!("{}/api/v5/delayed/messages", base))
            .json(&json!({ "topic": "valid/t", "payload": "x", "delay_interval": 9_999_999 }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );
}

async fn verify_cluster_rlog_replication(http: &Client, base: &str, rep_broker: &Broker) {
    assert_eq!(
        http.post(format!("{}/api/v5/authentication/users", base))
            .json(&json!({ "user_id": "repl_user", "password": "pw", "is_superuser": false }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        http.post(format!("{}/api/v5/authorization/rules", base))
            .json(&json!({
                "id": "repl_acl", "permission": "allow",
                "action": "publish", "topic": "iot/#"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        http.post(format!("{}/api/v5/banned", base))
            .json(&json!({ "as": "peerhost_net", "who": "10.99.0.0/16", "reason": "cidr block" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        http.post(format!("{}/api/v5/rules", base))
            .json(&json!({
                "id": "repl_rule", "name": "Replicated Rule",
                "sql": "SELECT * FROM \"iot/#\"",
                "actions": [{ "type": "console" }], "enable": true, "description": ""
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );

    for _ in 0..40 {
        let has_u = rep_broker.security.get_stored_user("repl_user").is_some();
        let has_acl = rep_broker
            .security
            .list_acl_rules()
            .iter()
            .any(|r| r.id == "repl_acl");
        let has_ban = rep_broker
            .security
            .list_banned()
            .iter()
            .any(|b| b.as_type == "peerhost_net" && b.who == "10.99.0.0/16");
        let has_rule = rep_broker
            .rules
            .list_rules()
            .iter()
            .any(|r| r.id == "repl_rule");
        if has_u && has_acl && has_ban && has_rule {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert!(rep_broker.security.get_stored_user("repl_user").is_some());
    assert!(rep_broker
        .security
        .list_acl_rules()
        .iter()
        .any(|r| r.id == "repl_acl"));
    assert!(rep_broker
        .security
        .list_banned()
        .iter()
        .any(|b| b.as_type == "peerhost_net" && b.who == "10.99.0.0/16"));
    assert!(rep_broker
        .rules
        .list_rules()
        .iter()
        .any(|r| r.id == "repl_rule"));
}

async fn verify_cluster_config_raft_replication(http: &Client, base: &str, rep_broker: &Broker) {
    let orig_rep_stats = rep_broker.get_config().stats_addr.clone();
    let orig_rep_data_dir = rep_broker.get_config().data_dir.clone();

    let invalid = http
        .put(format!("{}/api/v5/configs", base))
        .json(&json!({
            "max_inflight": 4096,
            "stats_addr": "127.0.0.1:19999",
            "data_dir": "/tmp/node-local-only"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), 400);
    let cfg_resp = http
        .put(format!("{base}/api/v5/configs"))
        .json(&json!({"max_inflight":4096}))
        .send()
        .await
        .unwrap();
    assert_eq!(cfg_resp.status().as_u16(), 200);
    let cfg_body: Value = cfg_resp.json().await.unwrap();
    assert_eq!(cfg_body["max_inflight"], 4096);
    assert_eq!(cfg_body["cluster_config"]["max_inflight"], "4096");
    // Node-local fields must stay local and must NOT be replicated via Raft cluster_config
    assert!(cfg_body["cluster_config"].get("stats_addr").is_none());
    assert!(cfg_body["cluster_config"].get("data_dir").is_none());

    for _ in 0..40 {
        if rep_broker.get_config().max_inflight == 4096 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rep_broker.get_config().max_inflight, 4096);
    assert_eq!(rep_broker.get_config().stats_addr, orig_rep_stats);
    assert_eq!(rep_broker.get_config().data_dir, orig_rep_data_dir);
}

#[tokio::test]
async fn test_k8s_probes_healthz_and_readyz_drain_and_overload() {
    let mut cfg = test_broker_config();
    cfg.security.overload.enabled = true;
    cfg.security.overload.max_connections = 1;
    let broker = Broker::new(cfg);

    let auth_cfg = MgmtAuthConfig {
        enforce_auth: true,
        admin_username: "admin".into(),
        admin_password: "secret-password".into(),
        jwt_secret: "probe-test-jwt".into(),
        token_ttl_secs: 3600,
    };
    let state = MgmtState::new(Arc::clone(&broker), auth_cfg);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mgmt_addr = serve_mgmt_with_state(Arc::clone(&state), "127.0.0.1:0", shutdown_rx)
        .await
        .unwrap();
    let http = Client::new();
    let base = format!("http://{}", mgmt_addr);

    assert_eq!(
        get_json(&http, &format!("{}/healthz", base)).await["status"],
        "ok"
    );
    assert_eq!(
        get_json(&http, &format!("{}/readyz", base)).await["status"],
        "ready"
    );

    state.set_draining(true);
    assert_eq!(
        http.get(format!("{}/healthz", base))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let r_drain = http.get(format!("{}/readyz", base)).send().await.unwrap();
    assert_eq!(r_drain.status().as_u16(), 503);
    assert_eq!(r_drain.json::<Value>().await.unwrap()["draining"], true);
    state.set_draining(false);

    broker.set_accepting(false);
    let r_acc = http.get(format!("{}/readyz", base)).send().await.unwrap();
    assert_eq!(r_acc.status().as_u16(), 503);
    assert_eq!(r_acc.json::<Value>().await.unwrap()["accepting"], false);
    broker.set_accepting(true);
    assert_eq!(
        http.get(format!("{}/readyz", base))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    broker.security.overload.inc_connections();
    broker.security.overload.inc_connections();
    let _ = broker.security.overload.check_new_connection();
    let r_ov = http.get(format!("{}/readyz", base)).send().await.unwrap();
    assert_eq!(r_ov.status().as_u16(), 503);
    assert_eq!(r_ov.json::<Value>().await.unwrap()["overloaded"], true);
    assert_eq!(
        http.get(format!("{}/healthz", base))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_scoped_api_keys_and_dashboard_password_change() {
    let broker = Broker::new(test_broker_config());
    let auth_cfg = MgmtAuthConfig {
        enforce_auth: true,
        admin_username: "admin".into(),
        admin_password: "old-password".into(),
        jwt_secret: "scoped-key-test-secret".into(),
        token_ttl_secs: 3600,
    };
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mgmt_addr =
        serve_mgmt_with_config(Arc::clone(&broker), auth_cfg, "127.0.0.1:0", shutdown_rx)
            .await
            .unwrap();
    let http = Client::new();
    let base = format!("http://{}", mgmt_addr);

    let login_res = post_json(
        &http,
        &format!("{}/api/v5/login", base),
        json!({ "username": "admin", "password": "old-password" }),
    )
    .await;
    let jwt = login_res["token"].as_str().unwrap().to_string();

    verify_scoped_api_keys(&http, &base, &jwt).await;
    verify_dashboard_password_rotation(&http, &base, &jwt).await;

    let _ = shutdown_tx.send(true);
}

async fn verify_scoped_api_keys(http: &Client, base: &str, jwt: &str) {
    let ro_resp = http
        .post(format!("{}/api/v5/api_keys", base))
        .header("authorization", format!("Bearer {}", jwt))
        .json(&json!({ "name": "prom-reader", "role": "read_only", "desc": "scrape only" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ro_resp.status().as_u16(), 201);
    let ro_key: Value = ro_resp.json().await.unwrap();
    assert_eq!(ro_key["role"], "read_only");
    let ro_basic = STANDARD.encode(format!(
        "{}:{}",
        ro_key["app_id"].as_str().unwrap(),
        ro_key["secret_key"].as_str().unwrap()
    ));
    let check = format!("{base}/api/v5/login/api_key");
    for (header, expected) in [
        (format!("Basic {ro_basic}"), 200),
        (format!("  bAsIc {ro_basic}"), 200),
        (format!("Bearer {jwt}"), 401),
        (format!("Basic {}", STANDARD.encode("未知:密钥")), 401),
    ] {
        assert_eq!(
            req_status(http, reqwest::Method::POST, &check, Some(&header), None).await,
            expected
        );
    }

    assert_eq!(
        http.get(format!("{}/api/v5/monitor_current", base))
            .header("authorization", format!("Basic {}", ro_basic))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let ro_mut = http
        .post(format!("{}/api/v5/authentication/users", base))
        .header("authorization", format!("Basic {}", ro_basic))
        .json(&json!({ "user_id": "denied", "password": "pw" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ro_mut.status().as_u16(), 403);
    assert_eq!(ro_mut.json::<Value>().await.unwrap()["code"], "FORBIDDEN");

    let adm_key: Value = http
        .post(format!("{}/api/v5/api_keys", base))
        .header("authorization", format!("Bearer {}", jwt))
        .json(&json!({ "name": "ops-admin", "role": "admin", "desc": "full ops" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let adm_basic = STANDARD.encode(format!(
        "{}:{}",
        adm_key["app_id"].as_str().unwrap(),
        adm_key["secret_key"].as_str().unwrap()
    ));
    assert_eq!(
        http.post(format!("{}/api/v5/authentication/users", base))
            .header("authorization", format!("Basic {}", adm_basic))
            .json(&json!({ "user_id": "allowed_dev", "password": "pw" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        http.put(format!("{}/api/v5/api_keys/prom-reader", base))
            .header("authorization", format!("Basic {}", adm_basic))
            .json(&json!({ "enable": false }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        http.get(format!("{}/api/v5/clients", base))
            .header("authorization", format!("Basic {}", ro_basic))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
}

async fn verify_dashboard_password_rotation(http: &Client, base: &str, jwt: &str) {
    let users: Value = http
        .get(format!("{}/api/v5/users", base))
        .header("authorization", format!("Bearer {}", jwt))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(users["data"][0]["username"], "admin");

    for payload in [
        json!({ "old_pwd": "wrong-old", "new_pwd": "new-secret-99" }),
        json!({ "old_pwd": "old-password", "new_pwd": "123" }),
    ] {
        assert_eq!(
            http.put(format!("{}/api/v5/users/admin/change_pwd", base))
                .header("authorization", format!("Bearer {}", jwt))
                .json(&payload)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            400
        );
    }

    assert_eq!(
        http.put(format!("{}/api/v5/users/admin/change_pwd", base))
            .header("authorization", format!("Bearer {}", jwt))
            .json(&json!({ "old_pwd": "old-password", "new_pwd": "new-secret-99" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        204
    );
    assert_eq!(
        http.get(format!("{}/api/v5/clients", base))
            .header("authorization", format!("Bearer {}", jwt))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        http.post(format!("{}/api/v5/login", base))
            .json(&json!({ "username": "admin", "password": "old-password" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    let new_login = post_json(
        http,
        &format!("{}/api/v5/login", base),
        json!({ "username": "admin", "password": "new-secret-99" }),
    )
    .await;
    let new_jwt = new_login["token"].as_str().unwrap();
    assert_eq!(
        http.get(format!("{}/api/v5/clients", base))
            .header("authorization", format!("Bearer {}", new_jwt))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
}

#[tokio::test]
async fn test_pagination_monitor_raft_backup_restore_and_phase2_ctl() {
    let broker_a = Broker::new(test_broker_config());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let addr_a = serve_mgmt(Arc::clone(&broker_a), "127.0.0.1:0", shutdown_rx.clone())
        .await
        .unwrap();
    let base_a = format!("http://{}", addr_a);
    let http = Client::new();

    verify_pagination_monitor_and_gateways(&http, &base_a).await;
    verify_backup_export_and_restore(&http, &base_a, shutdown_rx).await;
    verify_phase2_ctl_and_assets(&http, &base_a).await;

    let _ = shutdown_tx.send(true);
}

async fn verify_pagination_monitor_and_gateways(http: &Client, base_a: &str) {
    for i in 1..=5 {
        let code = req_status(
            http,
            reqwest::Method::POST,
            &format!("{}/api/v5/authentication/users", base_a),
            None,
            Some(json!({ "user_id": format!("u{}", i), "password": "pw", "is_superuser": i == 1 })),
        )
        .await;
        assert_eq!(code, 201);
    }
    let page1 = get_json(
        http,
        &format!("{}/api/v5/authentication/users?page=1&limit=2", base_a),
    )
    .await;
    assert_eq!(page1["meta"]["count"], 5);
    assert_eq!(page1["meta"]["hasnext"], true);
    assert_eq!(page1["data"].as_array().unwrap().len(), 2);

    let page3 = get_json(
        http,
        &format!("{}/api/v5/authentication/users?page=3&limit=2", base_a),
    )
    .await;
    assert_eq!(page3["meta"]["hasnext"], false);
    assert_eq!(page3["data"].as_array().unwrap().len(), 1);

    let mon = get_json(http, &format!("{}/api/v5/monitor_current", base_a)).await;
    assert!(mon.get("received_msg_rate").is_some() && mon.get("sent_msg_rate").is_some());

    let raft = get_json(http, &format!("{}/api/v5/cluster/raft", base_a)).await;
    assert_eq!(raft["role"], "core");
    assert!(raft["transport"].is_object());

    verify_gateways_and_prometheus_baseline(http, base_a).await;
}

async fn verify_gateways_and_prometheus_baseline(http: &Client, base_a: &str) {
    let gws = get_json(http, &format!("{}/api/v5/gateways", base_a)).await;
    let gw_names: Vec<&str> = gws["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|g| g["name"].as_str())
        .collect();
    for name in ["mqttsn", "lwm2m", "exproto"] {
        assert!(gw_names.contains(&name));
    }

    let lwm2m_on = post_json(
        http,
        &format!("{}/api/v5/gateways/lwm2m/enable", base_a),
        json!({ "listen_addr": "127.0.0.1:0" }),
    )
    .await;
    assert_eq!(lwm2m_on["status"], "running");
    assert_eq!(
        req_status(
            http,
            reqwest::Method::POST,
            &format!("{}/api/v5/gateways/lwm2m/disable", base_a),
            None,
            None
        )
        .await,
        200
    );

    let prom = http
        .get(format!("{}/metrics", base_a))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for m in [
        "emqx_cluster_raft_term",
        "emqx_cluster_forward_sent_total",
        "emqx_alarms_active",
        "emqx_overload_active",
        "emqx_bridges_circuit_open",
        "emqx_storage_disk_bytes",
        "emqx_messages_mqueue_dropped_total",
        "emqx_clients_force_shutdown_total",
    ] {
        assert!(prom.contains(m), "missing prometheus metric {}", m);
    }
    assert_eq!(
        req_status(
            http,
            reqwest::Method::POST,
            &format!("{}/api/v5/listeners/tls/reload", base_a),
            None,
            None
        )
        .await,
        400
    );
}

#[tokio::test]
async fn backup_import_rejects_unrecognized_payloads() -> Result<(), Box<dyn std::error::Error>> {
    let broker = Broker::new(test_broker_config());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let addr = serve_mgmt(broker, "127.0.0.1:0", shutdown_rx).await?;
    let url = format!("http://{addr}/api/v5/data/import");
    let http = Client::new();
    for invalid in [
        json!({"raw": "<html>maintenance</html>"}),
        json!({}),
        json!({"unrelated": 123}),
        json!({"ok": true}),
        json!([]),
        json!(null),
        json!({"format": "relayx_backup_v2", "users": []}),
        json!({"unrelated": []}),
        json!({"version": "0.2.0"}),
        json!({"node": "n1", "exported_at_ms": 1}),
        json!({"users": {}}),
    ] {
        let response = http.post(&url).json(&invalid).send().await?;
        assert_eq!(
            response.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "{invalid}"
        );
        let error = response.json::<Value>().await?;
        assert_eq!(error["code"], "BAD_BACKUP", "{invalid}");
    }
    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn backup_empty_export_and_legacy_imports() -> Result<(), Box<dyn std::error::Error>> {
    let broker = Broker::new(test_broker_config());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let addr = serve_mgmt(Arc::clone(&broker), "127.0.0.1:0", shutdown_rx).await?;
    let base = format!("http://{addr}/api/v5/data");
    let http = Client::new();
    let export = http
        .post(format!("{base}/export"))
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(export.status(), reqwest::StatusCode::OK);
    let bundle = export.json::<Value>().await?;
    assert_eq!(bundle["format"], "relayx_backup_v1");
    for section in [
        "users",
        "acl_rules",
        "banned",
        "rules",
        "auto_subscribe",
        "topic_rewrite",
        "schemas",
        "retained",
    ] {
        assert_eq!(bundle[section], json!([]), "{section}");
    }
    let url = format!("{base}/import");
    for valid in [
        bundle,
        json!({"format": "relayx_backup_v1"}),
        json!({"format": "relayx_backup_v1", "unknown": true}),
        json!({"retained": [], "annotations": ["legacy"]}),
        json!({"version": "0.2.0", "node": "n1"}),
        json!({"retained": []}),
        json!({"format": "", "rules": []}),
    ] {
        let response = http.post(&url).json(&valid).send().await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK, "{valid}");
        let result = response.json::<Value>().await?;
        assert_eq!(result["errors"], json!([]));
        assert_eq!(result["imported"]["users"], 0);
    }

    let storage: Value = serde_json::from_str(&broker.export_backup_json()?)?;
    let response = http.post(&url).json(&storage).send().await?;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let result = response.json::<Value>().await?;
    assert_eq!(result["imported"]["format"], "storage_backup_crc32");
    let _ = shutdown_tx.send(true);
    Ok(())
}

#[tokio::test]
async fn import_reports_skipped_rows_and_audits_outcome() {
    let (tx, rx) = watch::channel(false);
    let addr = serve_mgmt(Broker::new(test_broker_config()), "127.0.0.1:0", rx)
        .await
        .unwrap();
    let http = Client::new();
    let base = format!("http://{addr}/api/v5");
    let url = format!("{base}/data/import");
    let result = post_json(
        &http,
        &url,
        json!({
            "users":[null,{"username":" ","password_hash":"unused","salt":"","is_superuser":false}],
            "acl_rules":[{"id":"","topic":"test","action":"all","permission":"allow"}],
            "banned":[{"who":"","as_type":"username","reason":"test"}],
            "auto_subscribe":[{"topic":"","qos":0},{"topic":"valid","qos":3}],
            "retained":[{"topic":"good","payload":"ok"},{"topic":"bad/#","payload":"oops"},
                        {"topic":"bad-qos","payload":"oops","qos":9}]
        }),
    )
    .await;
    assert_eq!(result["status"], "partial");
    assert_eq!(result["imported"]["retained"], 1);
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 8);
    for diagnostic in [
        "users[0]: invalid type: null",
        "users[1]",
        "acl_rules[0]",
        "banned[0]",
        "auto_subscribe[0]",
        "auto_subscribe[1]",
        "bad/#",
        "QoS 9",
    ] {
        assert!(
            errors
                .iter()
                .any(|v| v.as_str().unwrap().contains(diagnostic)),
            "{diagnostic}: {errors:?}"
        );
    }
    let audit = get_json(&http, &format!("{base}/audit?action=data.import")).await;
    assert_eq!(audit["data"][0]["result"], "partial");
    let failed = post_json(
        &http,
        &url,
        json!({"retained":[{"topic":"#","payload":"bad"}]}),
    )
    .await;
    assert_eq!(failed["status"], "failed");
    assert_eq!(
        post_json(&http, &url, json!({"users":[]})).await["status"],
        "ok"
    );
    let _ = tx.send(true);
}

async fn verify_backup_export_and_restore(
    http: &Client,
    base_a: &str,
    shutdown_rx: watch::Receiver<bool>,
) {
    let seeds = [
        (
            "/api/v5/authorization/rules",
            json!({ "id": "b_acl", "permission": "allow", "action": "all", "topic": "plant/#" }),
        ),
        (
            "/api/v5/banned",
            json!({ "as": "clientid", "who": "bad-bot", "reason": "flood" }),
        ),
        (
            "/api/v5/rules",
            json!({
                "id": "b_rule", "name": "BackupRule", "sql": "SELECT * FROM \"plant/#\"",
                "actions": [{ "type": "console" }], "enable": true, "description": "backup test"
            }),
        ),
        (
            "/api/v5/schemas",
            json!({ "name": "b_schema", "type": "json", "source": r#"{"type":"object"}"# }),
        ),
        (
            "/api/v5/auto_subscribe",
            json!({ "topic": "cmd/${clientid}/#", "qos": 1 }),
        ),
        (
            "/api/v5/topic_rewrite",
            json!({ "action": "all", "source_topic": "a/#", "re": "^a/(.+)$", "dest_topic": "b/$1" }),
        ),
        (
            "/api/v5/publish",
            json!({ "topic": "plant/status", "payload": "green", "qos": 1, "retain": true }),
        ),
    ];
    for (path, body) in seeds {
        http.post(format!("{}{}", base_a, path))
            .json(&body)
            .send()
            .await
            .unwrap();
    }

    let bundle = post_json(http, &format!("{}/api/v5/data/export", base_a), json!({})).await;
    assert_eq!(bundle["users"].as_array().unwrap().len(), 5);
    assert_eq!(bundle["rules"].as_array().unwrap().len(), 1);
    assert_eq!(bundle["retained"].as_array().unwrap().len(), 1);

    let broker_b = Broker::new(test_broker_config());
    let addr_b = serve_mgmt(Arc::clone(&broker_b), "127.0.0.1:0", shutdown_rx)
        .await
        .unwrap();
    let base_b = format!("http://{}", addr_b);

    let import_res = post_json(http, &format!("{}/api/v5/data/import", base_b), bundle).await;
    assert_eq!(import_res["imported"]["users"], 5);
    assert_eq!(import_res["imported"]["acl_rules"], 1);
    assert_eq!(import_res["imported"]["banned"], 1);
    assert_eq!(import_res["imported"]["rules"], 1);
    assert_eq!(import_res["imported"]["schemas"], 1);
    assert_eq!(import_res["imported"]["auto_subscribe"], 1);
    assert_eq!(import_res["imported"]["topic_rewrite"], 1);
    assert_eq!(import_res["imported"]["retained"], 1);
    assert!(import_res["errors"].as_array().unwrap().is_empty());
    assert!(broker_b.security.get_stored_user("u1").is_some());
    assert!(broker_b.rules.list_rules().iter().any(|r| r.id == "b_rule"));
    assert_eq!(broker_b.retainer.len(), 1);
}

async fn verify_phase2_ctl_and_assets(http: &Client, base_a: &str) {
    let run = |args: &[&str]| {
        let mut full = vec!["relayx-ctl", "--url", base_a];
        full.extend_from_slice(args);
        relayx_ctl::execute(Cli::try_parse_from(full).unwrap())
    };
    let checks: [(&[&str], &str); 6] = [
        (&["health"], "ready"),
        (&["monitor"], "received_msg_rate"),
        (&["cluster", "raft"], "core"),
        (
            &[
                "api-keys",
                "create",
                "ctl-ro",
                "--role",
                "read_only",
                "--desc",
                "cli",
            ],
            "read_only",
        ),
        (&["api-keys", "list"], "ctl-ro"),
        (&["api-keys", "delete", "ctl-ro"], "deleted"),
    ];
    for (args, expected) in checks {
        assert!(run(args).await.unwrap().contains(expected));
    }

    verify_ctl_backup_and_migrate(base_a).await;
    verify_dashboard_assets_and_grafana(http, base_a).await;
}

async fn verify_ctl_backup_and_migrate(base_a: &str) {
    let run = |args: &[&str]| {
        let mut full = vec!["relayx-ctl", "--url", base_a];
        full.extend_from_slice(args);
        relayx_ctl::execute(Cli::try_parse_from(full).unwrap())
    };
    let tmp_dir = std::env::temp_dir().join(format!("relayx-phase2-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let bak_path = tmp_dir.join("backup.json");
    let bak_str = bak_path.to_str().unwrap();
    assert!(run(&["backup", "export", "--output", bak_str])
        .await
        .unwrap()
        .contains("Backup exported"));
    assert!(run(&["backup", "import", "--input", bak_str])
        .await
        .unwrap()
        .contains("users"));

    let hocon_path = tmp_dir.join("emqx.conf");
    std::fs::write(
        &hocon_path,
        r#"
        node { name = "core1@10.0.0.1" }
        cluster { name = "prod-cluster", discovery_strategy = static, static.seeds = ["core1@10.0.0.1:5369"] }
        listeners.tcp.default { bind = "0.0.0.0:1883", max_connections = 50000 }
        dashboard.listeners.http { bind = 18083 }
        "#,
    )
    .unwrap();
    let migrated = run(&[
        "migrate-config",
        "--input",
        hocon_path.to_str().unwrap(),
        "--dry-run",
    ])
    .await
    .unwrap();
    assert!(migrated.contains("prod-cluster") && migrated.contains("0.0.0.0:1883"));
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

async fn verify_dashboard_assets_and_grafana(http: &Client, base_a: &str) {
    let html = http
        .get(format!("{}/", base_a))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let app_js = http
        .get(format!("{}/assets/app.js", base_a))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let app_css = http
        .get(format!("{}/assets/app.css", base_a))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.contains("/assets/app.js") && html.contains("/assets/app.css"));
    assert!(app_js.contains("/api/v5/monitor_current"));
    assert!(app_js.contains("/api/v5/cluster/raft") && app_js.contains("/api/v5/data/export"));
    assert!(app_css.contains("--bg-canvas") && app_css.contains("--accent"));

    let grafana_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/grafana/relayx-dashboard.json");
    let grafana_raw = std::fs::read_to_string(&grafana_path).unwrap();
    let grafana_json: Value = serde_json::from_str(&grafana_raw).unwrap();
    assert!(grafana_json["panels"].as_array().unwrap().len() >= 10);
}

#[tokio::test]
async fn test_phase4_rbac_roles_and_oidc_sso_flow() {
    let broker = Broker::new(test_broker_config());
    let auth_cfg = MgmtAuthConfig {
        enforce_auth: true,
        admin_username: "admin".into(),
        admin_password: "admin-secret".into(),
        jwt_secret: "phase4-jwt-secret".into(),
        token_ttl_secs: 3600,
    };
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let addr = serve_mgmt_with_config(Arc::clone(&broker), auth_cfg, "127.0.0.1:0", shutdown_rx)
        .await
        .unwrap();
    let base = format!("http://{}", addr);
    let http = Client::new();

    let login_res = post_json(
        &http,
        &format!("{}/api/v5/login", base),
        json!({ "username": "admin", "password": "admin-secret" }),
    )
    .await;
    let admin_jwt = login_res["token"].as_str().unwrap().to_string();

    verify_rbac_api_key_roles(&http, &base, &admin_jwt).await;
    verify_oidc_sso_flow(&http, &base, &admin_jwt).await;

    let _ = shutdown_tx.send(true);
}

async fn create_basic_key(http: &Client, base: &str, jwt: &str, body: Value) -> String {
    let key: Value = http
        .post(format!("{}/api/v5/api_keys", base))
        .header("authorization", format!("Bearer {}", jwt))
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    STANDARD.encode(format!(
        "{}:{}",
        key["app_id"].as_str().unwrap(),
        key["secret_key"].as_str().unwrap()
    ))
}

async fn verify_rbac_api_key_roles(http: &Client, base: &str, admin_jwt: &str) {
    let op_hdr = format!(
        "Basic {}",
        create_basic_key(
            http,
            base,
            admin_jwt,
            json!({ "name": "ops-key", "role": "operator", "desc": "day-2 ops" }),
        )
        .await
    );
    let aud_hdr = format!(
        "Basic {}",
        create_basic_key(
            http,
            base,
            admin_jwt,
            json!({ "name": "audit-key", "role": "auditor" }),
        )
        .await
    );
    let custom_hdr = format!(
        "Basic {}",
        create_basic_key(
            http,
            base,
            admin_jwt,
            json!({
                "name": "pub-only", "role": "custom",
                "permissions": [{ "domain": "messaging", "level": "write" }]
            }),
        )
        .await
    );

    let cases = [
        (
            &op_hdr,
            reqwest::Method::POST,
            "/api/v5/publish",
            Some(json!({ "topic": "ops/ping", "payload": "ok", "qos": 0 })),
            200,
        ),
        (
            &op_hdr,
            reqwest::Method::GET,
            "/api/v5/authentication/users",
            None,
            200,
        ),
        (
            &op_hdr,
            reqwest::Method::POST,
            "/api/v5/authentication/users",
            Some(json!({ "user_id": "blocked", "password": "pw" })),
            403,
        ),
        (
            &op_hdr,
            reqwest::Method::PUT,
            "/api/v5/configs",
            Some(json!({ "max_inflight": 64 })),
            403,
        ),
        (&aud_hdr, reqwest::Method::GET, "/api/v5/audit", None, 200),
        (
            &aud_hdr,
            reqwest::Method::GET,
            "/api/v5/retainer/messages",
            None,
            403,
        ),
        (
            &custom_hdr,
            reqwest::Method::POST,
            "/api/v5/publish",
            Some(json!({ "topic": "pub/only", "payload": "hi", "qos": 0 })),
            200,
        ),
        (
            &custom_hdr,
            reqwest::Method::GET,
            "/api/v5/clients",
            None,
            403,
        ),
    ];
    for (hdr, method, path, body, expected) in cases {
        let code = req_status(http, method, &format!("{}{}", base, path), Some(hdr), body).await;
        assert_eq!(code, expected, "rbac {}", path);
    }
}

async fn verify_oidc_sso_flow(http: &Client, base: &str, admin_jwt: &str) {
    let (state_tok, id_token, sso_bearer) =
        configure_oidc_and_mint_token(http, base, admin_jwt).await;

    let checks = [
        (
            reqwest::Method::POST,
            "/api/v5/publish",
            Some(sso_bearer.as_str()),
            Some(json!({ "topic": "sso/test", "payload": "ok", "qos": 0 })),
            200,
        ),
        (
            reqwest::Method::PUT,
            "/api/v5/configs",
            Some(sso_bearer.as_str()),
            Some(json!({ "max_inflight": 32 })),
            403,
        ),
        (
            reqwest::Method::POST,
            "/api/v5/logout",
            Some(sso_bearer.as_str()),
            None,
            204,
        ),
        (
            reqwest::Method::GET,
            "/api/v5/clients",
            Some(sso_bearer.as_str()),
            None,
            401,
        ),
        (
            reqwest::Method::POST,
            "/api/v5/sso/oidc/callback",
            None,
            Some(json!({ "state": state_tok, "id_token": id_token })),
            401,
        ),
    ];
    for (method, path, auth, body, expected) in checks {
        assert_eq!(
            req_status(http, method, &format!("{}{}", base, path), auth, body).await,
            expected,
            "oidc {}",
            path
        );
    }

    let cli = Cli::try_parse_from([
        "relayx-ctl",
        "--url",
        base,
        "--token",
        admin_jwt,
        "sso",
        "status",
    ])
    .unwrap();
    assert!(relayx_ctl::execute(cli)
        .await
        .unwrap()
        .contains("sso.corp.example"));
}

async fn configure_oidc_and_mint_token(
    http: &Client,
    base: &str,
    admin_jwt: &str,
) -> (String, String, String) {
    let oidc_secret = "idp-shared-hs256-secret";
    let bearer = format!("Bearer {}", admin_jwt);
    let put_code = req_status(
        http,
        reqwest::Method::PUT,
        &format!("{}/api/v5/sso", base),
        Some(&bearer),
        Some(json!({
            "enabled": true, "issuer": "https://sso.corp.example",
            "client_id": "relayx-prod", "hs256_secret": oidc_secret,
            "role_claim": "roles", "default_role": "viewer"
        })),
    )
    .await;
    assert_eq!(put_code, 200);

    let sso_view: Value = http
        .get(format!("{}/api/v5/sso", base))
        .header("authorization", &bearer)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sso_view["enabled"], true);
    assert_eq!(sso_view["has_hs256_secret"], true);
    assert!(sso_view.get("hs256_secret").is_none());

    let public_status = get_json(http, &format!("{}/api/v5/status", base)).await;
    assert_eq!(public_status["auth_enforced"], true);
    assert_eq!(public_status["sso_enabled"], true);

    let start = get_json(http, &format!("{}/api/v5/sso/oidc/login", base)).await;
    let state_tok = start["state"].as_str().unwrap().to_string();
    let nonce_tok = start["nonce"].as_str().unwrap().to_string();
    assert!(start["authorize_url"]
        .as_str()
        .unwrap()
        .contains("https://sso.corp.example/authorize?"));

    let id_token = sign_hs256(
        &json!({
            "iss": "https://sso.corp.example", "aud": "relayx-prod",
            "sub": "sso-user-1", "preferred_username": "sre@corp.example",
            "nonce": nonce_tok, "roles": ["operator"],
            "exp": now_epoch_secs() + 600
        }),
        oidc_secret.as_bytes(),
    )
    .unwrap();

    let cb = post_json(
        http,
        &format!("{}/api/v5/sso/oidc/callback", base),
        json!({ "state": state_tok, "id_token": id_token }),
    )
    .await;
    assert_eq!(cb["role"], "operator");
    let sso_bearer = format!("Bearer {}", cb["token"].as_str().unwrap());
    (state_tok, id_token, sso_bearer)
}

async fn await_replication(ready: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("replica did not receive the credential change");
}

async fn verify_management_replication(core: &MgmtState, replica: &MgmtState) {
    use relayx_mgmt::ApiKeyRole;
    let (before, _) = core.auth.login("admin", "initial").unwrap();
    assert!(replica.auth.verify_jwt(&before).is_some());
    core.auth
        .change_password("admin", "initial", "new-password")
        .unwrap();
    await_replication(|| replica.auth.login("admin", "new-password").is_some()).await;
    assert!(replica.auth.verify_jwt(&before).is_none());
    let (revoked, _) = core.auth.login("admin", "new-password").unwrap();
    let (live, _) = replica.auth.login("admin", "new-password").unwrap();
    assert_ne!(revoked, live);
    assert!(replica.auth.verify_jwt(&revoked).is_some());
    core.auth.logout(&revoked).unwrap();
    await_replication(|| replica.auth.verify_jwt(&revoked).is_none()).await;
    assert!(core.auth.verify_jwt(&live).is_some());

    let key = core
        .auth
        .create_api_key(
            "sync".into(),
            ApiKeyRole::Operator,
            true,
            None,
            String::new(),
        )
        .unwrap();
    let verify = || replica.auth.verify_api_key(&key.app_id, &key.secret_key);
    await_replication(|| verify().is_some_and(|p| p.role == ApiKeyRole::Operator)).await;
    core.auth
        .update_api_key("sync", None, Some(ApiKeyRole::ReadOnly), None, None)
        .unwrap();
    await_replication(|| verify().is_some_and(|p| p.role == ApiKeyRole::ReadOnly)).await;
    core.auth.delete_api_key("sync").unwrap();
    await_replication(|| verify().is_none()).await;
    assert!(!serde_json::to_string(&replica.broker.cluster_config())
        .unwrap()
        .contains(&key.app_id));
}

async fn verify_security_import_replication(http: &Client, base: &str, replica: &Broker) {
    let report = post_json(
        http,
        &format!("{base}/api/v5/authentication/users/import_csv"),
        json!({"csv":"username,password,is_superuser\naccepted,pass,false\nrejected,,false\n"}),
    )
    .await;
    assert_eq!(report["imported"], 1);
    assert_eq!(report["failed"], 1);
    let restore = post_json(
        http,
        &format!("{base}/api/v5/data/import"),
        json!({"acl_rules":[
            {"id":"batch-1","permission":"DENY","action":"All","topic":"restricted/#"},
            {"id":"batch-2","permission":"Allow","action":"Subscribe","topic":"public/#"}
        ],"banned":[{"as_type":"PeerHost_Net","who":"198.51.100.58/24","reason":"test"}]}),
    )
    .await;
    assert_eq!(restore["status"], "ok");
    await_replication(|| {
        replica
            .security
            .list_banned()
            .iter()
            .any(|b| b.who == "198.51.100.0/24")
    })
    .await;
    assert!(replica.security.get_stored_user("accepted").is_some());
    assert!(replica.security.get_stored_user("rejected").is_none());
    let rules = replica.security.list_acl_rules();
    assert!(rules
        .iter()
        .any(|r| r.id == "batch-1" && r.permission == "deny" && r.action == "all"));
    assert!(rules
        .iter()
        .any(|r| r.id == "batch-2" && r.permission == "allow" && r.action == "subscribe"));
    assert!(rules.iter().any(|r| !r.id.starts_with("batch-")));
}

#[tokio::test]
async fn paging_filters_before_counting_and_reports_consistent_totals() {
    let broker = Broker::new(test_broker_config());
    let listener = bind_listener(&broker).unwrap();
    let mqtt = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let addr = serve_mgmt(broker.clone(), "127.0.0.1:0", rx.clone())
        .await
        .unwrap();
    tokio::spawn(serve(broker.clone(), listener, rx));
    let base = format!("http://{addr}/api/v5");
    let http = Client::new();
    let mut clients = Vec::new();
    for i in 0..3 {
        let topic = format!("paged/{i}");
        // Standalone MQTT subscriptions do not advertise routes to cluster peers.
        broker.cluster.routes.on_local_subscribe(&topic);
        clients.push(connect_and_subscribe(mqtt, &format!("paged-{i}"), &topic).await);
        post_json(
            &http,
            &format!("{base}/publish"),
            json!({"topic":topic,"payload":topic,"retain":true}),
        )
        .await;
        broker.security.alarms.activate(&topic, "test", json!({}));
        broker
            .security
            .audit
            .record("tester", "test.page", &topic, "ok", None, json!({}));
    }
    let metrics = get_json(&http, &format!("{base}/monitor_current")).await;
    assert_eq!(metrics["topics"], 3);
    for (path, filter) in [
        ("clients", "like_clientid=PaGeD"),
        ("subscriptions", "qos=0"),
        ("routes", ""),
        ("retainer/messages", "topic=paged%2F%23"),
        ("alarms", "activated=true"),
        ("audit", "action=test.page"),
    ] {
        for (page, len, next) in [(1, 2, true), (2, 1, false), (usize::MAX, 0, false)] {
            let result = get_json(
                &http,
                &format!("{base}/{path}?page={page}&limit=2&{filter}"),
            )
            .await;
            assert_eq!(
                result["meta"],
                json!({"page":page,"limit":2,"count":3,"hasnext":next}),
                "{path}"
            );
            assert_eq!(result["data"].as_array().unwrap().len(), len);
        }
    }
    let single = get_json(&http, &format!("{base}/retainer/messages/paged/1")).await;
    assert_eq!(single["payload"], "paged/1");
    let _ = tx.send(true);
}
