//! Management mutation, persistence, import and request attribution regressions.

use relayx_core::{Broker, BrokerConfig};
use relayx_mgmt::{serve_mgmt_with_state, ApiKeyRole, MgmtAuthConfig, MgmtState};
use relayx_security::SecurityEngine;
use relayx_storage::{apply_wal_op, StorageBackend, StorageSnapshot, WalOp};
use reqwest::{Client, Method};
use serde_json::{json, Value};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

#[derive(Default)]
struct TestWal {
    snapshot: Mutex<StorageSnapshot>,
    fail: AtomicBool,
    acl_writes: AtomicUsize,
}

impl StorageBackend for TestWal {
    fn load_snapshot(&self) -> io::Result<StorageSnapshot> {
        Ok(self.snapshot.lock().unwrap().clone())
    }

    fn append(&self, op: &WalOp) -> io::Result<()> {
        if self.fail.load(Ordering::Relaxed) {
            return Err(io::Error::other("test WAL rejected write"));
        }
        if matches!(op, WalOp::SetAclRules(_)) {
            self.acl_writes.fetch_add(1, Ordering::Relaxed);
        }
        apply_wal_op(&mut self.snapshot.lock().unwrap(), op.clone());
        Ok(())
    }

    fn compact(&self, snap: &StorageSnapshot) -> io::Result<()> {
        *self.snapshot.lock().unwrap() = snap.clone();
        Ok(())
    }
}

fn state_with_wal(wal: &Arc<TestWal>) -> Arc<MgmtState> {
    let mut broker = Arc::into_inner(Broker::new(BrokerConfig::default())).unwrap();
    broker.storage = Some(wal.clone());
    broker.security = SecurityEngine::new(
        broker.config_snapshot().security.clone(),
        broker.storage.clone(),
    );
    MgmtState::new(
        Arc::new(broker),
        MgmtAuthConfig {
            enforce_auth: false,
            jwt_secret: "test-shared-secret".into(),
            admin_username: "admin".into(),
            admin_password: "initial".into(),
            token_ttl_secs: 3600,
        },
    )
}

async fn serve(state: &Arc<MgmtState>) -> (Client, String, watch::Sender<bool>) {
    let (tx, rx) = watch::channel(false);
    let addr = serve_mgmt_with_state(state.clone(), "127.0.0.1:0", rx)
        .await
        .unwrap();
    (Client::new(), format!("http://{addr}/api/v5"), tx)
}

fn acl(id: &str) -> Value {
    json!({"id":id,"permission":"AlLoW","action":"Publish","topic":"telemetry/#","ipaddr":"192.0.2.0/24"})
}

#[tokio::test]
async fn security_writes_reject_invalid_inputs_and_normalize_before_reporting_success() {
    let state = state_with_wal(&Arc::default());
    let (http, base, _tx) = serve(&state).await;
    let mut bad_acl = acl("bad");
    bad_acl["ipaddr"] = json!("192.0.2.0/33");
    for (path, body) in [
        (
            "authentication/users",
            json!({"user_id":"empty","password":""}),
        ),
        ("authorization/rules", bad_acl),
        ("banned", json!({"as":"peerhost","who":"invalid"})),
        ("banned", json!({"as":"peerhost_net","who":"10.1.2.3/45"})),
    ] {
        let res = http
            .post(format!("{base}/{path}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400, "{path}");
    }
    assert!(state.broker.security.get_stored_user("empty").is_none());
    assert!(state.broker.security.list_acl_rules().is_empty());
    assert!(state.broker.security.list_banned().is_empty());
    let rule: Value = http
        .post(format!("{base}/authorization/rules"))
        .json(&acl("valid"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rule["permission"], "allow");
    assert_eq!(rule["action"], "publish");
    let ban: Value = http
        .post(format!("{base}/banned"))
        .json(&json!({"as":"PeerHost_Net","who":"10.1.2.3/24"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ban["as"], "peerhost_net");
    assert_eq!(ban["who"], "10.1.2.0/24");
    let res = http
        .delete(format!("{base}/banned/peerhost_net/10.1.2.3%2F24"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 204);
    assert!(state.broker.security.list_banned().is_empty());
}

#[tokio::test]
async fn wal_failures_do_not_publish_mutations_or_audit_success() {
    let wal = Arc::new(TestWal::default());
    let state = state_with_wal(&wal);
    let (http, base, _tx) = serve(&state).await;
    let security = &state.broker.security;
    security
        .try_add_user("old".into(), "password", false)
        .unwrap();
    security
        .try_add_acl_rule(serde_json::from_value(acl("old")).unwrap())
        .unwrap();
    security
        .try_ban("username".into(), "old".into(), String::new(), None)
        .unwrap();
    let key = state
        .auth
        .create_api_key(
            "old".into(),
            ApiKeyRole::Operator,
            true,
            None,
            String::new(),
        )
        .unwrap();
    let (token, _) = state.auth.login("admin", "initial").unwrap();
    wal.fail.store(true, Ordering::Relaxed);
    for (method, path, body) in [
        (
            Method::POST,
            "authentication/users",
            json!({"user_id":"new","password":"pw"}),
        ),
        (Method::POST, "authorization/rules", acl("new")),
        (Method::POST, "banned", json!({"as":"username","who":"new"})),
        (Method::DELETE, "authentication/users/old", Value::Null),
        (Method::DELETE, "authorization/rules/old", Value::Null),
        (Method::DELETE, "banned/username/old", Value::Null),
        (
            Method::POST,
            "data/import",
            json!({"acl_rules":[acl("new")]}),
        ),
        (
            Method::POST,
            "data/import",
            json!({"users":[security.get_stored_user("old").unwrap()]}),
        ),
        (
            Method::POST,
            "data/import",
            json!({"banned":[{"as_type":"username","who":"new","reason":"test"}]}),
        ),
        (
            Method::PUT,
            "users/admin/change_pwd",
            json!({"old_pwd":"initial","new_pwd":"changed"}),
        ),
        (Method::POST, "api_keys", json!({"name":"new"})),
        (Method::PUT, "api_keys/old", json!({"enable":false})),
        (Method::DELETE, "api_keys/old", Value::Null),
        (Method::POST, "logout", Value::Null),
    ] {
        let res = http
            .request(method, format!("{base}/{path}"))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 500, "{path}");
        assert_eq!(res.json::<Value>().await.unwrap()["code"], "STORAGE_ERROR");
    }
    assert!(security.get_stored_user("old").is_some());
    assert!(security.get_stored_user("new").is_none());
    assert_eq!(security.list_acl_rules()[0].id, "old");
    assert_eq!(security.list_banned()[0].who, "old");
    assert!(security.audit.recent(50).iter().all(|e| e.result != "ok"));
    assert!(state.auth.login("admin", "initial").is_some());
    assert!(state.auth.get_api_key("new").is_none());
    assert!(state
        .auth
        .verify_api_key(&key.app_id, &key.secret_key)
        .is_some());
    assert!(state
        .broker
        .cluster
        .list_replicated_dashboard_users()
        .is_empty());
    assert_eq!(state.broker.cluster.list_replicated_api_keys().len(), 1);
}

#[tokio::test]
async fn dashboard_versions_keys_and_compact_revocations_survive_restart() {
    let wal = Arc::new(TestWal::default());
    let state = state_with_wal(&wal);
    let auth = &state.auth;
    let (before, _) = auth.login("admin", "initial").unwrap();
    auth.change_password("admin", "initial", "new-password")
        .unwrap();
    let (revoked, _) = auth.login("admin", "new-password").unwrap();
    let (live, _) = auth.login("admin", "new-password").unwrap();
    auth.logout(&revoked).unwrap();
    let key = auth
        .create_api_key("ops".into(), ApiKeyRole::Admin, true, None, String::new())
        .unwrap();
    auth.update_api_key("ops", None, Some(ApiKeyRole::ReadOnly), None, None)
        .unwrap();
    let snap = wal.load_snapshot().unwrap();
    assert_eq!(snap.dashboard_users["admin"].password_version, 2);
    assert_eq!(snap.revoked_jtis.len(), 1);
    assert_eq!(snap.revoked_jtis.keys().next().unwrap().len(), 32);
    assert!(state.broker.cluster_config().is_empty());
    drop(state);
    let restored = state_with_wal(&wal);
    assert!(restored.auth.login("admin", "initial").is_none());
    assert!(restored.auth.login("admin", "new-password").is_some());
    assert!(restored.auth.verify_jwt(&before).is_none());
    assert!(restored.auth.verify_jwt(&revoked).is_none());
    assert!(restored.auth.verify_jwt(&live).is_some());
    assert_eq!(
        restored
            .auth
            .verify_api_key(&key.app_id, &key.secret_key)
            .unwrap()
            .role,
        ApiKeyRole::ReadOnly
    );
    restored.auth.delete_api_key("ops").unwrap();
    assert!(state_with_wal(&wal).auth.get_api_key("ops").is_none());
}

#[tokio::test]
async fn backup_import_over_two_mib_normalizes_rows_and_commits_the_acl_list_once() {
    let wal = Arc::new(TestWal::default());
    let state = state_with_wal(&wal);
    let (http, base, _tx) = serve(&state).await;
    let mut invalid = acl("invalid");
    invalid["ipaddr"] = json!("bad");
    let body = json!({
        "acl_rules":[acl("first"),invalid,acl("second")],
        "banned":[{"as_type":"peerhost_net","who":"10.0.0.1/8","reason":"test"},{"as_type":"peerhost","who":"invalid","reason":""}],
        "retained":[{"topic":"large","payload":"x".repeat(2 * 1024 * 1024 + 1)}]
    });
    let res = http
        .post(format!("{base}/data/import"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let report = res.json::<Value>().await.unwrap();
    assert_eq!(report["status"], "partial");
    assert_eq!(report["errors"].as_array().unwrap().len(), 2);
    assert_eq!(report["imported"]["acl_rules"], 2);
    assert_eq!(wal.acl_writes.load(Ordering::Relaxed), 1);
    let rules = state.broker.security.list_acl_rules();
    assert!(rules
        .iter()
        .all(|r| r.action == "publish" && r.permission == "allow"));
    assert_eq!(state.broker.security.list_banned()[0].who, "10.0.0.0/8");
    let export = http
        .post(format!("{base}/data/export"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(
        export["retained"][0]["payload"],
        body["retained"][0]["payload"]
    );
    assert_eq!(export["retained"][0]["qos"], 0);
    let res = http
        .post(format!("{base}/data/import"))
        .body(vec![0xff])
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 400);
    let res = http
        .post(format!("{base}/authentication/users/import_csv"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 413);
}

#[tokio::test]
async fn csv_import_limits_concurrency_and_audits_only_successfully_written_rows() {
    let wal = Arc::new(TestWal::default());
    let state = state_with_wal(&wal);
    let (http, base, _tx) = serve(&state).await;
    let url = format!("{base}/authentication/users/import_csv");
    let permits = state.csv_import_sem.acquire_many(4).await.unwrap();
    let csv = json!({"csv":"username,password,is_superuser\nok,pass,false\nbad,,false\n"});
    assert_eq!(
        http.post(&url).json(&csv).send().await.unwrap().status(),
        429
    );
    drop(permits);
    for (fail, imported, outcome) in [(false, 1, "partial"), (true, 0, "failed")] {
        wal.fail.store(fail, Ordering::Relaxed);
        let res = http
            .post(&url)
            .json(&csv)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(res["imported"], imported);
        assert_eq!(res["failed"], 2 - imported);
        assert_eq!(state.broker.security.audit.recent(1)[0].result, outcome);
    }
}

#[tokio::test]
async fn config_validates_before_replication_and_audits_redacted_changes_with_real_identity() {
    let state = state_with_wal(&Arc::default());
    let (http, base, _tx) = serve(&state).await;
    let url = format!("{base}/configs");
    let login = http
        .post(format!("{base}/login"))
        .json(&json!({"username":"admin","password":"initial"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let token = login["token"].as_str().unwrap();
    let entry = &state.broker.security.audit.recent(1)[0];
    assert_eq!(entry.actor, "admin");
    assert_eq!(entry.source_ip.as_deref(), Some("127.0.0.1"));
    for invalid in [
        json!({"max_inflight": 0}),
        json!({"cluster_config":{"max_inflight":"0"}}),
        json!({"cluster_config":{"data_dir":"other"}}),
        json!({"max_inflight":777, "dashboard":{"enforce_auth":"invalid"}}),
        json!({"max_inflight":777, "slow_subscriptions":{"top_k":-1}}),
        json!({"max_inflight": 777, "data_dir": "other"}),
        json!({"unknown_setting": 1, "cluster_config": {"must_not_commit":"1"}}),
    ] {
        let res = http
            .put(&url)
            .bearer_auth(token)
            .json(&invalid)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400);
        assert_eq!(res.json::<Value>().await.unwrap()["code"], "BAD_CONFIG");
        assert!(state.broker.cluster_config().is_empty());
    }
    let patch = json!({"max_inflight":777, "dashboard":{"password":"secret-marker","nested":[{"token":"secret-marker"}]}});
    let res = http
        .put(&url)
        .bearer_auth(token)
        .header("X-Forwarded-For", "192.0.2.1")
        .json(&patch)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let entry = &state.broker.security.audit.recent(1)[0];
    assert_eq!(entry.actor, "admin");
    assert_eq!(entry.source_ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(entry.action, "configs.hot_update");
    assert!(entry.details["keys"]
        .as_array()
        .unwrap()
        .contains(&json!("dashboard")));
    assert_eq!(entry.details["patch"]["max_inflight"], 777);
    assert_eq!(entry.details["patch"]["dashboard"]["password"], "******");
    assert!(!entry.details.to_string().contains("secret-marker"));
    let key = state
        .auth
        .create_api_key(
            "audited".into(),
            ApiKeyRole::Admin,
            true,
            None,
            String::new(),
        )
        .unwrap();
    let res = http
        .post(format!("{base}/alarms"))
        .basic_auth(key.app_id, Some(key.secret_key))
        .json(&json!({"name":"test","message":"ok"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 201);
    assert_eq!(
        state.broker.security.audit.recent(1)[0].actor,
        "apikey:audited"
    );
}

#[tokio::test]
async fn oversized_login_names_are_rejected_and_bounded_at_utf8_boundaries() {
    let state = state_with_wal(&Arc::default());
    let (http, base, _tx) = serve(&state).await;
    let prefix = "x".repeat(255);
    let username = format!("{prefix}é{}", "x".repeat(1024 * 1024));
    for path in ["login", "sso/ldap/login"] {
        let res = http
            .post(format!("{base}/{path}"))
            .json(&json!({"username":username,"password":"secret"}))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 401);
        let entry = &state.broker.security.audit.recent(1)[0];
        assert_eq!(entry.actor, prefix);
        assert_eq!(entry.resource, prefix);
        assert_eq!(entry.result, "denied");
    }
}

#[tokio::test]
async fn file_reload_results_and_errors_reach_http_handlers() {
    let state = state_with_wal(&Arc::default());
    let (http, base, _tx) = serve(&state).await;
    let file = std::env::temp_dir().join(format!("relayx-psk-{}.csv", std::process::id()));
    std::fs::write(&file, "device:hex:deadbeef\n").unwrap();
    let request = || {
        http.post(format!("{base}/psk/reload"))
            .json(&json!({"file_path":file}))
    };
    let res = request().send().await.unwrap();
    std::fs::remove_file(&file).unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.json::<Value>().await.unwrap()["reloaded"], 1);
    assert!(request().send().await.unwrap().status().is_client_error());
    let res = http
        .post(format!("{base}/revocation/crl/reload"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 400);
    assert_eq!(
        res.json::<Value>().await.unwrap()["code"],
        "CRL_RELOAD_FAILED"
    );
}

#[tokio::test]
async fn credentials_hydrate_from_cluster_and_older_versions_cannot_overwrite_them() {
    use relayx_cluster::ClusterCallbacks;
    let broker = Broker::new(BrokerConfig::default());
    let config = MgmtAuthConfig {
        admin_username: "root".into(),
        admin_password: "original".into(),
        ..Default::default()
    };
    let state = MgmtState::new(broker.clone(), config.clone());
    state
        .auth
        .change_password("root", "original", "first")
        .unwrap();
    let older = broker
        .cluster
        .list_replicated_dashboard_users()
        .pop()
        .unwrap();
    state
        .auth
        .change_password("root", "first", "second")
        .unwrap();
    let (token, _) = state.auth.login("root", "second").unwrap();
    state.auth.logout(&token).unwrap();
    let key = state
        .auth
        .create_api_key(
            "auth".into(),
            ApiKeyRole::ReadOnly,
            true,
            None,
            String::new(),
        )
        .unwrap();
    drop(state);
    let restored = MgmtState::new(broker.clone(), config);
    broker.on_remote_dashboard_user_put(older);
    assert!(restored.auth.login("root", "first").is_none());
    assert!(restored.auth.login("root", "original").is_none());
    assert!(restored.auth.login("root", "second").is_some());
    assert!(restored.auth.verify_jwt(&token).is_none());
    assert!(restored
        .auth
        .verify_api_key(&key.app_id, &key.secret_key)
        .is_some());
    broker.on_remote_dashboard_user_del("root");
    assert!(restored.auth.login("root", "second").is_none());
}

#[tokio::test]
async fn nested_hot_settings_preserve_omitted_fields_on_update() {
    let state = state_with_wal(&Arc::default());
    let (http, base, _tx) = serve(&state).await;
    for patch in [
        json!({"force_shutdown":{"max_mailbox_size":987}}),
        json!({"force_shutdown":{"enable":false}}),
    ] {
        let response = http
            .put(format!("{base}/configs"))
            .json(&patch)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
    let effective = state.broker.get_config().force_shutdown;
    assert!(!effective.enable);
    assert_eq!(effective.max_mailbox_size, 987);
    let cluster: Value =
        serde_json::from_str(&state.broker.cluster_config()["force_shutdown"]).unwrap();
    assert_eq!(cluster, json!(effective));
}
