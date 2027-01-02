use super::*;
use crate::{Position, AUTHZ_SRC_BUILTIN, AUTHZ_SRC_HTTP, AUTHZ_SRC_JWT, MASTER_KEY_ENV};
use relayx_storage::StoredAclRule;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

fn request() -> AuthRequest<'static> {
    AuthRequest {
        client_id: "device",
        username: None,
        password: None,
        peer_ip: "127.0.0.1",
    }
}

fn context() -> ClientSecurityCtx {
    ClientSecurityCtx {
        client_id: request().client_id.into(),
        username: None,
        peer_ip: request().peer_ip.into(),
        is_superuser: false,
    }
}

fn rule(permission: &str) -> StoredAclRule {
    StoredAclRule {
        id: "test".into(),
        permission: permission.into(),
        action: "PuB".into(),
        topic: "topic".into(),
        username: None,
        clientid: None,
        ipaddr: None,
    }
}

fn identity(cn: &str) -> X509CertIdentity {
    X509CertIdentity {
        common_name: Some(cn.into()),
        ..Default::default()
    }
}

fn policy(allowed: bool) -> ClientJwtPolicy {
    ClientJwtPolicy {
        rules: Vec::new(),
        nomatch: Some(allowed),
    }
}

async fn http_engine() -> (Arc<SecurityEngine>, TcpListener) {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/auth", server.local_addr().unwrap());
    let engine = SecurityEngine::new(
        SecurityConfig {
            http_auth_url: Some(url.clone()),
            http_authz_url: Some(url),
            allow_anonymous: true,
            acl_nomatch_allow: true,
            ..Default::default()
        },
        None,
    );
    (engine, server)
}

async fn receive(server: &TcpListener) -> (TcpStream, Value) {
    let (stream, _) = tokio::time::timeout(Duration::from_secs(4), server.accept())
        .await
        .unwrap()
        .unwrap();
    let mut input = BufReader::new(stream);
    let mut size = None;
    loop {
        let mut line = String::new();
        assert_ne!(input.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        if let Some(len) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            size = Some(len.trim().parse().unwrap());
        }
    }
    let mut body = vec![0; size.unwrap()];
    input.read_exact(&mut body).await.unwrap();
    (input.into_inner(), serde_json::from_slice(&body).unwrap())
}

async fn respond(mut stream: TcpStream, body: &str) {
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(reply.as_bytes()).await.unwrap();
}

async fn reply(server: &TcpListener, body: &str) -> Value {
    let (stream, request) = receive(server).await;
    respond(stream, body).await;
    request
}

#[tokio::test]
async fn malformed_auth_http_denies_without_poisoning_cache() {
    let (engine, server) = http_engine().await;
    let req = request();
    let ctx = context();
    let large = format!(r#"{{"result":"allow"}}{}"#, " ".repeat(64 * 1024));
    for body in [
        "",
        "not json",
        r#"["allow"]"#,
        r#"["allow",true]"#,
        r#"{"result":{"allow":true}}"#,
        "{}",
        "null",
        r#"{"result":true}"#,
        r#"{"result":0}"#,
        r#"{"result":"unexpected"}"#,
        r#"{"result":"allow","result":"deny"}"#,
        r#"{"result":"allow","is_superuser":"true"}"#,
        &large,
    ] {
        let (result, _) = tokio::join!(engine.authenticate(&req), reply(&server, body));
        assert_eq!(result, AuthResult::Deny);
        let (allowed, _) = tokio::join!(
            engine.authorize_async(&ctx, AclAction::Publish, "topic"),
            reply(&server, body)
        );
        assert!(!allowed);
        assert_eq!(engine.authz_cache.stats().cached_clients, 0);
    }
    let (allowed, _) = tokio::join!(
        engine.authorize_async(&ctx, AclAction::Publish, "topic"),
        reply(&server, r#"{"result":"allow"}"#)
    );
    assert!(allowed);
}

#[tokio::test]
async fn http_auth_uses_only_candidate_identity_and_explicit_decisions() {
    let (engine, server) = http_engine().await;
    let req = request();
    engine.set_client_cert_identity(req.client_id, identity("installed"));
    let (result, body) = tokio::join!(
        engine.authenticate_with_cert_identity(&req, Some(identity("candidate"))),
        reply(&server, r#"{"result":"deny"}"#)
    );
    assert_eq!(result, AuthResult::Deny);
    assert_eq!(body["cert_cn"], "candidate");
    assert_eq!(
        engine
            .get_client_cert_identity(req.client_id)
            .unwrap()
            .common_name
            .as_deref(),
        Some("installed")
    );
    let (outcome, body) = tokio::join!(
        engine.authenticate_staged(&req, None),
        reply(&server, r#"{"result":"allow","is_superuser":true}"#)
    );
    assert_eq!(body["cert_cn"], "");
    assert_eq!(outcome.result, AuthResult::Allow { is_superuser: true });
    let (outcome, _) = tokio::join!(
        engine.authenticate_staged(&req, None),
        reply(&server, r#"{"result":"ignore"}"#)
    );
    assert_eq!(
        outcome.result,
        AuthResult::Allow {
            is_superuser: false
        }
    );
    assert!(engine.get_client_cert_identity(req.client_id).is_some());
}

#[tokio::test]
async fn redirect_does_not_forward_auth_credentials() {
    let (engine, server) = http_engine().await;
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/target", other.local_addr().unwrap());
    let req = AuthRequest {
        password: Some(b"secret"),
        ..request()
    };
    let (result, ()) = tokio::join!(engine.authenticate(&req), async {
        let (mut stream, _) = receive(&server).await;
        let response = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {url}\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    assert_eq!(result, AuthResult::Deny);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), other.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn authz_honors_remote_order_and_rejects_stale_fills() {
    let (engine, server) = http_engine().await;
    let ctx = context();
    let chain = &engine.authz_chain;
    let action = AclAction::Publish;
    engine.add_acl_rule(rule("deny"));
    assert!(!engine.authorize_async(&ctx, action, "topic").await);
    chain.move_source(AUTHZ_SRC_HTTP, Position::Front).unwrap();
    let (allowed, _) = tokio::join!(
        engine.authorize_async(&ctx, action, "topic"),
        reply(&server, r#"{"result":"ignore"}"#)
    );
    assert!(!allowed);
    chain
        .update_source(AUTHZ_SRC_HTTP, None, Some(json!({"updated": true})))
        .unwrap();
    let (allowed, ()) = tokio::join!(engine.authorize_async(&ctx, action, "topic"), async {
        let (stream, _) = receive(&server).await;
        chain.set_enabled(AUTHZ_SRC_HTTP, false).unwrap();
        assert!(!engine.has_async_authz());
        assert!(!engine.authorize(&ctx, action, "topic"));
        respond(stream, r#"{"result":"allow"}"#).await;
    });
    assert!(allowed);
    assert_eq!(
        engine.authz_cache.get(&ctx.client_id, action, "topic"),
        Some(false)
    );
    assert!(!engine.authorize_async(&ctx, action, "topic").await);
    chain.set_enabled(AUTHZ_SRC_HTTP, true).unwrap();
    assert!(engine.has_async_authz());
    let (allowed, _) = tokio::join!(
        engine.authorize_async(&ctx, action, "topic"),
        reply(&server, r#"{"result":"allow"}"#)
    );
    assert!(allowed);
    chain.remove_source(AUTHZ_SRC_HTTP).unwrap();
    assert!(!engine.has_async_authz());
    assert!(!engine.authorize(&ctx, action, "topic"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_authorize_consults_external_source_before_local_allow() {
    let (engine, server) = http_engine().await;
    engine.add_acl_rule(rule("allow"));
    engine
        .authz_chain
        .move_source(AUTHZ_SRC_HTTP, Position::Front)
        .unwrap();
    let server = tokio::spawn(async move { reply(&server, r#"{"result":"deny"}"#).await });
    assert!(!engine.authorize(&context(), AclAction::Publish, "topic"));
    server.await.unwrap();
}

#[tokio::test]
async fn local_order_removal_and_readdition_invalidate_cache() {
    let engine = SecurityEngine::new(SecurityConfig::default(), None);
    let ctx = context();
    let chain = &engine.authz_chain;
    let action = AclAction::Publish;
    engine.add_acl_rule(rule("deny"));
    engine.commit_client_security_state(
        &ctx.client_id,
        1,
        PendingClientSecurityState {
            jwt_policy: Some(policy(true)),
            cert_identity: None,
        },
    );
    assert!(engine.authorize(&ctx, action, "topic"));
    chain
        .move_source(AUTHZ_SRC_BUILTIN, Position::Front)
        .unwrap();
    assert!(!engine.authorize_async(&ctx, action, "topic").await);
    let removed = chain.remove_source(AUTHZ_SRC_BUILTIN).unwrap();
    assert!(!chain.is_source_enabled(AUTHZ_SRC_BUILTIN));
    assert!(engine.authorize(&ctx, action, "topic"));
    chain.remove_source(AUTHZ_SRC_JWT).unwrap();
    assert!(!chain.is_source_enabled(AUTHZ_SRC_JWT));
    assert!(engine.authorize(&ctx, action, "topic"));
    chain.add_source(removed.source).unwrap();
    assert!(!engine.authorize(&ctx, action, "topic"));
    for name in ["ALL", "*", "pUBliSh", "PuB"] {
        assert!(action_matches(name, AclAction::Publish));
    }
    for name in ["All", "*", "SuBsCrIbE", "SUB"] {
        assert!(action_matches(name, AclAction::Subscribe));
    }
}

#[tokio::test]
async fn failed_and_staged_takeovers_preserve_installed_state() {
    let engine = SecurityEngine::new(
        SecurityConfig {
            jwt_secret: Some("secret".into()),
            acl_nomatch_allow: false,
            allow_anonymous: false,
            ..Default::default()
        },
        None,
    );
    let id = request().client_id;
    engine.commit_client_security_state(
        id,
        7,
        PendingClientSecurityState {
            cert_identity: Some(identity("old")),
            jwt_policy: Some(policy(true)),
        },
    );
    let action = AclAction::Publish;
    let ctx = context();
    assert!(engine.authorize(&ctx, action, "old"));
    let req = AuthRequest {
        password: Some(b"wrong"),
        ..request()
    };
    assert_eq!(
        engine
            .authenticate_with_cert_identity(&req, Some(identity("rejected")))
            .await,
        AuthResult::Deny
    );
    assert_eq!(
        engine
            .authenticate_with_cert(&req, Some(b"invalid DER"))
            .await,
        AuthResult::Deny
    );
    engine.ban("clientid".into(), id.into(), "test".into(), None);
    assert_eq!(engine.authenticate(&req).await, AuthResult::Banned);
    assert!(engine.unban("clientid", id));
    let token = sign_hs256_jwt(
        &json!({
            "clientid":id, "exp":9999999999_u64, "acl":{"pub":["new"]}, "acl_nomatch":"deny"
        }),
        "secret",
    );
    let req = AuthRequest {
        password: Some(token.as_bytes()),
        ..request()
    };
    let cert = rcgen::generate_simple_self_signed(vec!["new.local".into()]).unwrap();
    let outcome = engine
        .authenticate_staged(&req, Some(cert.cert.der()))
        .await;
    assert!(matches!(outcome.result, AuthResult::Allow { .. }));
    assert!(outcome.pending.cert_identity.is_some());
    assert!(outcome.pending.jwt_policy.is_some());
    assert_eq!(engine.authz_cache.get(id, action, "old"), Some(true));
    assert!(engine.authorize(&ctx, action, "previous-policy"));
    assert_eq!(
        engine
            .get_client_cert_identity(id)
            .unwrap()
            .common_name
            .as_deref(),
        Some("old")
    );

    engine.commit_client_security_state(id, 8, outcome.pending);
    assert_eq!(engine.authz_cache.get(id, action, "old"), None);
    assert!(!engine.authorize(&ctx, action, "old"));
    assert!(engine.authorize(&ctx, action, "new"));
    engine
        .rate_limiter
        .client
        .update_config(crate::ClientLimiterConfig {
            enabled: true,
            max_msg_rate: 1,
            msg_burst: 1,
            ..Default::default()
        });
    assert!(engine
        .rate_limiter
        .client
        .check_publish(id, 1, 1)
        .is_allowed());
    engine.on_client_disconnected_gen(id, 7);
    assert_eq!(engine.authz_cache.get(id, action, "new"), Some(true));
    assert_eq!(engine.rate_limiter.client.tracked_clients(), 1);
    assert!(engine.get_client_cert_identity(id).is_some());
    assert!(engine.jwt_acls.contains_key(id));
    engine.on_client_disconnected_gen(id, 8);
    assert_eq!(engine.authz_cache.get(id, action, "new"), None);
    assert_eq!(engine.rate_limiter.client.tracked_clients(), 0);
    assert!(engine.get_client_cert_identity(id).is_none());
    assert!(engine.jwt_acls.is_empty());
    assert_eq!(engine.cert_count.load(Ordering::Acquire), 0);
    assert_eq!(engine.jwt_acl_count.load(Ordering::Acquire), 0);
}

#[test]
fn only_current_disconnects_count_toward_the_returned_flapping_ban() {
    let engine = SecurityEngine::new(
        SecurityConfig {
            flapping: FlappingConfig {
                enabled: true,
                max_count: 2,
                window_time_secs: 30,
                ban_time_secs: 60,
            },
            ..Default::default()
        },
        None,
    );
    let req = request();
    let id = req.client_id;
    engine.commit_client_security_state(id, 2, PendingClientSecurityState::default());
    assert!(engine.on_client_disconnected_gen(id, 1).is_none());
    assert_eq!(engine.flapping.tracked_clients(), 0);
    assert!(engine.on_client_disconnected_gen(id, 2).is_none());
    assert!(!engine.is_banned(&req));

    engine.commit_client_security_state(id, 3, PendingClientSecurityState::default());
    let before = now_epoch_ms();
    let event = engine.on_client_disconnected_gen(id, 3).unwrap();
    assert_eq!(event.client_id, id);
    assert_eq!(event.disconnect_count, 2);
    assert_eq!(event.reason, "flapping detected: 2 disconnects in 30s");
    assert!((before + 60_000..=now_epoch_ms() + 60_000).contains(&event.ban_until_ms));
    assert!(engine.is_banned(&req));
    let bans = engine.list_banned();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].who, event.client_id);
    assert_eq!(bans[0].reason, event.reason);
    assert_eq!(bans[0].until_ms, Some(event.ban_until_ms));
}

#[tokio::test]
async fn bans_normalize_addresses_and_index_only_active_networks() {
    let engine = SecurityEngine::new(SecurityConfig::default(), None);
    let req = AuthRequest {
        peer_ip: "2001:db8::1",
        ..request()
    };
    engine.ban(
        "peerhost".into(),
        "2001:0db8:0:0::1".into(),
        "test".into(),
        None,
    );
    assert_eq!(engine.authenticate(&req).await, AuthResult::Banned);
    assert!(engine.unban("peerhost", req.peer_ip));
    for kind in ["peerhost_net", "peerhost"] {
        engine.ban(kind.into(), "2001:db8::/32".into(), "test".into(), None);
        assert_eq!(engine.authenticate(&req).await, AuthResult::Banned);
        engine.ban(
            kind.into(),
            "2001:db8::/32".into(),
            "expired".into(),
            Some(1),
        );
        assert!(!engine.is_banned(&req));
        assert_eq!(engine.cidr_count.load(Ordering::Acquire), 1);
        assert!(engine.unban(kind, "2001:db8::/32"));
        assert_eq!(engine.cidr_count.load(Ordering::Acquire), 0);
    }
    assert_eq!(engine.banned_count.load(Ordering::Acquire), 0);
}

#[test]
fn strict_engine_rejects_invalid_master_key() {
    // Isolate the environment override from tests running on other threads.
    if std::env::var(MASTER_KEY_ENV).as_deref() == Ok("invalid-test-key") {
        assert!(matches!(
            SecurityEngine::try_new(SecurityConfig::default(), None),
            Err(SecurityInitError::Vault(VaultError::InvalidKey(_)))
        ));
        return;
    }
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "engine::tests::strict_engine_rejects_invalid_master_key",
        ])
        .env(MASTER_KEY_ENV, "invalid-test-key")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
}

#[tokio::test]
async fn takeover_rejects_previous_sessions_inflight_http_decision() {
    let (engine, server) = http_engine().await;
    let ctx = context();
    let action = AclAction::Subscribe;
    engine.commit_client_security_state(&ctx.client_id, 1, PendingClientSecurityState::default());
    let (allowed, ()) = tokio::join!(engine.authorize_async(&ctx, action, "topic"), async {
        let (stream, _) = receive(&server).await;
        engine.commit_client_security_state(
            &ctx.client_id,
            2,
            PendingClientSecurityState::default(),
        );
        engine
            .authz_cache
            .put(&ctx.client_id, action, "topic", false);
        respond(stream, r#"{"result":"allow"}"#).await;
    });
    assert!(allowed);
    assert_eq!(
        engine.authz_cache.get(&ctx.client_id, action, "topic"),
        Some(false)
    );
}

#[tokio::test]
async fn untracked_takeover_retires_installed_generation() {
    let engine = SecurityEngine::new(SecurityConfig::default(), None);
    let req = request();
    engine.commit_client_security_state(req.client_id, 42, PendingClientSecurityState::default());
    let outcome = engine
        .authenticate_with_cert_identity(&req, Some(identity("legacy")))
        .await;
    assert!(matches!(outcome, AuthResult::Allow { .. }));
    engine.on_client_disconnected_gen(req.client_id, 42);
    assert!(engine.get_client_cert_identity(req.client_id).is_some());
    engine.clear_client_cert_identity(req.client_id);
    assert_eq!(engine.cert_count.load(Ordering::Acquire), 0);
}

#[test]
fn older_commit_cannot_replace_the_current_generation() {
    let engine = SecurityEngine::new(SecurityConfig::default(), None);
    let ctx = context();
    let id = &ctx.client_id;
    engine.commit_client_security_state(
        id,
        8,
        PendingClientSecurityState {
            cert_identity: Some(identity("current")),
            jwt_policy: Some(policy(false)),
        },
    );
    engine.commit_client_security_state(id, 7, PendingClientSecurityState::default());
    engine.on_client_disconnected_gen(id, 7);
    assert_eq!(
        engine
            .get_client_cert_identity(id)
            .unwrap()
            .common_name
            .as_deref(),
        Some("current")
    );
    assert!(!engine.authorize(&ctx, AclAction::Publish, "topic"));
    engine.on_client_disconnected_gen(id, 8);
    assert!(engine.get_client_cert_identity(id).is_none());
}

#[test]
fn concurrent_removals_and_replacements_keep_exact_identity_and_ban_counts() {
    let engine = SecurityEngine::new(SecurityConfig::default(), None);
    std::thread::scope(|scope| {
        for n in 0..8 {
            let engine = &engine;
            scope.spawn(move || {
                let client = n.to_string();
                let state = PendingClientSecurityState {
                    cert_identity: Some(identity(&client)),
                    jwt_policy: Some(policy(true)),
                };
                for generation in 0..50 {
                    engine.commit_client_security_state(&client, generation, state.clone());
                    engine.ban("username".into(), client.clone(), "test".into(), None);
                    if generation % 2 == 0 {
                        engine.on_client_disconnected_gen(&client, generation);
                        assert!(engine.unban("username", &client));
                    }
                }
            });
        }
    });
    assert_eq!(engine.banned_count.load(Ordering::Acquire), 8);
    assert_eq!(engine.jwt_acl_count.load(Ordering::Acquire), 8);
    assert_eq!(engine.cert_count.load(Ordering::Acquire), 8);
}

#[derive(Default)]
struct TestStorage {
    fail: AtomicBool,
    writes: AtomicUsize,
}

impl StorageBackend for TestStorage {
    fn load_snapshot(&self) -> std::io::Result<StorageSnapshot> {
        if self.fail.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("broken snapshot"));
        }
        Ok(StorageSnapshot::default())
    }

    fn append(&self, _: &relayx_storage::WalOp) -> std::io::Result<()> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        if self.fail.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("broken WAL"));
        }
        Ok(())
    }

    fn compact(&self, _: &StorageSnapshot) -> std::io::Result<()> {
        unreachable!()
    }
}

#[tokio::test]
async fn snapshot_and_wal_failures_leave_admin_state_unchanged() {
    let storage = Arc::new(TestStorage::default());
    storage.fail.store(true, Ordering::Relaxed);
    assert!(matches!(
        SecurityEngine::try_new(SecurityConfig::default(), Some(storage.clone())),
        Err(SecurityInitError::Storage(_))
    ));
    storage.fail.store(false, Ordering::Relaxed);
    let engine = SecurityEngine::try_new(SecurityConfig::default(), Some(storage.clone())).unwrap();
    engine.try_add_user("alice".into(), "pw", true).unwrap();
    engine.try_add_acl_rule(rule("deny")).unwrap();
    engine
        .try_ban("username".into(), "tom".into(), "test".into(), None)
        .unwrap();
    storage.fail.store(true, Ordering::Relaxed);
    let generation = engine.authz_cache.generation();
    assert!(matches!(
        engine.try_remove_user("alice"),
        Err(SecurityAdminError::Storage(_))
    ));
    assert!(engine.try_remove_acl_rule("test").is_err());
    assert!(engine.try_replace_acl_rules(vec![]).is_err());
    assert!(engine.try_unban("username", "tom").is_err());
    engine.add_user("alice".into(), "new", false);
    engine.add_acl_rule(rule("allow"));
    engine.ban("username".into(), "bob".into(), "test".into(), None);
    assert_eq!(engine.storage_write_errors(), 7);
    assert!(engine.get_stored_user("alice").unwrap().is_superuser);
    assert_eq!(engine.list_acl_rules()[0].permission, "deny");
    assert_eq!(engine.authz_cache.generation(), generation);
    assert_eq!(engine.list_banned().len(), 1);
    let (report, accepted) = engine
        .import_users_csv_with_users_async("username,password\nu,pw".into())
        .await
        .unwrap();
    assert_eq!((report.failed, report.imported), (1, 0));
    assert!(accepted.is_empty());
    assert!(engine.get_stored_user("u").is_none());
    engine.alarms.activate("test", "notice", Value::Null);
    engine.alarms.deactivate("test");
    engine.alarms.clear_history();
    engine
        .audit
        .record("user", "test", "test", "failure", None, Value::Null);
    assert_eq!(engine.alarms.storage_errors(), 3);
    assert_eq!(engine.audit.storage_errors(), 1);
}

#[tokio::test]
async fn async_csv_returns_replicable_users_and_empty_credentials_are_denied() {
    let engine = SecurityEngine::new(
        SecurityConfig {
            default_hash_algo: PasswordHashAlgo::Pbkdf2Sha256 { iterations: 100 },
            ..Default::default()
        },
        None,
    );
    engine.add_user("empty".into(), "", false);
    assert!(engine.get_stored_user("empty").is_none());
    assert!(engine.try_add_user("".into(), "pw", false).is_err());
    let (report, users) = engine
        .import_users_csv_with_users_async("username,password\nalice,secret\nbad,".into())
        .await
        .unwrap();
    assert_eq!((report.imported, report.failed), (1, 1));
    assert_eq!(users.len(), 1);
    assert!(crate::is_expensive_hash(&users[0].password_hash));
    assert_eq!(
        users[0].password_hash,
        engine.get_stored_user("alice").unwrap().password_hash
    );
    for password in [None, Some(&b""[..])] {
        let req = AuthRequest {
            username: Some("alice"),
            password,
            ..request()
        };
        assert_eq!(engine.authenticate(&req).await, AuthResult::Deny);
    }
    assert!(engine
        .try_upsert_stored_user(StoredUser {
            password_hash: "$plain$secret".into(),
            ..users[0].clone()
        })
        .is_err());
    let req = AuthRequest {
        username: Some("alice"),
        password: Some(b"secret"),
        ..request()
    };
    assert_eq!(
        engine.authenticate(&req).await,
        AuthResult::Allow {
            is_superuser: false
        }
    );
}

#[test]
fn batch_acl_merges_once_validates_atomically_and_preserves_old_snapshot() {
    let storage = Arc::new(TestStorage::default());
    let engine = SecurityEngine::new(SecurityConfig::default(), Some(storage.clone()));
    engine.add_acl_rule(rule("allow"));
    let before = engine.acl_rules.read().clone();
    let generation = engine.authz_cache.generation();
    let replacement = StoredAclRule {
        ipaddr: Some("127.0.0.0/8".into()),
        topic: "eq ${clientid}/+".into(),
        ..rule("DENY")
    };
    let other = StoredAclRule {
        id: "other".into(),
        ipaddr: Some("10.0.0.1".into()),
        ..rule("deny")
    };
    engine
        .try_upsert_acl_rules_batch(vec![rule("allow"), other, replacement])
        .unwrap();
    assert_eq!(storage.writes.load(Ordering::Relaxed), 2);
    assert_eq!(engine.authz_cache.generation(), generation + 1);
    assert!(before[0].allow);
    let rules = engine.list_acl_rules();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[1].permission, "deny");
    assert_eq!(rules[1].action, "pub");
    assert!(!engine.authorize(&context(), AclAction::Publish, "device/+"));
    assert!(engine.authorize(&context(), AclAction::Publish, "device/test"));
    assert!(engine.authorize(&context(), AclAction::Subscribe, "device/+"));
    for bad in [
        rule("invalid"),
        StoredAclRule {
            action: "bad".into(),
            ..rule("deny")
        },
        StoredAclRule {
            ipaddr: Some("10.0.0.1/60".into()),
            ..rule("allow")
        },
        StoredAclRule {
            id: String::new(),
            ..rule("allow")
        },
        StoredAclRule {
            topic: String::new(),
            ..rule("allow")
        },
    ] {
        assert!(engine
            .try_upsert_acl_rules_batch(vec![rule("allow"), bad])
            .is_err());
    }
    assert_eq!(storage.writes.load(Ordering::Relaxed), 2);
    assert_eq!(engine.authz_cache.generation(), generation + 1);
}

#[test]
fn admin_admits_only_valid_targets_and_configured_chain_ids() {
    let engine = SecurityEngine::new(SecurityConfig::default(), None);
    for (kind, value) in [
        ("unknown", "user"),
        ("username", ""),
        ("peerhost", "localhost"),
        ("peerhost_net", "10.1.1.2"),
        ("peerhost", "bad/24"),
    ] {
        assert!(normalize_and_validate_ban(kind, value).is_err());
    }
    assert_eq!(
        normalize_and_validate_ban("peerhost", "10.1.2.3/8")
            .unwrap()
            .1,
        "10.0.0.0/8"
    );
    let mut n = engine.authn_chain.list()[0].source.clone();
    let mut z = engine
        .authz_chain
        .list()
        .into_iter()
        .find(|v| v.source.id == AUTHZ_SRC_BUILTIN)
        .unwrap()
        .source;
    engine.validate_authn_source(&n).unwrap();
    engine.validate_authz_source(&z).unwrap();
    for id in [
        "custom",
        crate::AUTHN_SRC_REDIS,
        crate::AUTHN_SRC_HTTP,
        crate::AUTHN_SRC_JWT,
    ] {
        n.id = id.into();
        assert!(engine.validate_authn_source(&n).is_err());
    }
    for id in [
        "custom",
        crate::AUTHZ_SRC_LDAP,
        AUTHZ_SRC_HTTP,
        AUTHZ_SRC_JWT,
    ] {
        z.id = id.into();
        assert!(engine.validate_authz_source(&z).is_err());
    }
    let backed = SecurityEngine::new(
        SecurityConfig {
            http_auth_url: Some("http://127.0.0.1/authn".into()),
            http_authz_url: Some("http://127.0.0.1/authz".into()),
            jwt_secret: Some("local".into()),
            ..Default::default()
        },
        None,
    );
    for entry in backed.authn_chain.list() {
        backed.validate_authn_source(&entry.source).unwrap();
    }
    for entry in backed.authz_chain.list() {
        backed.validate_authz_source(&entry.source).unwrap();
    }
    n.id = "grpc_plugin:test".into();
    z.id = "grpc_plugin:test".into();
    engine.validate_authn_source(&n).unwrap();
    engine.validate_authz_source(&z).unwrap();
}

#[cfg(feature = "external-db")]
#[tokio::test]
async fn unavailable_external_sources_fail_closed_without_caching() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();
    drop(listener);
    let configs = [
        (
            crate::AUTHZ_SRC_POSTGRESQL,
            SecurityConfig {
                pg_auth: Some(PgAuthConfig {
                    enabled: true,
                    host: "127.0.0.1".into(),
                    port,
                    timeout_ms: 100,
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            crate::AUTHZ_SRC_MYSQL,
            SecurityConfig {
                mysql_auth: Some(MysqlAuthConfig {
                    enabled: true,
                    host: "127.0.0.1".into(),
                    port,
                    timeout_ms: 100,
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            crate::AUTHZ_SRC_MONGODB,
            SecurityConfig {
                mongo_auth: Some(MongoAuthConfig {
                    enabled: true,
                    uri: "invalid://".into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            crate::AUTHZ_SRC_LDAP,
            SecurityConfig {
                ldap_auth: Some(LdapAuthConfig {
                    enabled: true,
                    authz_enabled: true,
                    server: addr.to_string(),
                    timeout_ms: 100,
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
    ];
    for (id, cfg) in configs {
        let engine = SecurityEngine::new(cfg, None);
        engine
            .validate_authz_source(&engine.authz_chain.get(id).unwrap().source)
            .unwrap();
        engine.authz_cache.set_enabled(true);
        for _ in 0..2 {
            assert!(
                !engine
                    .authorize_async(&context(), AclAction::Publish, "topic")
                    .await,
                "{id}"
            );
        }
        assert_eq!(engine.authz_chain.metrics(id).unwrap().failed, 2, "{id}");
    }
}

#[cfg(not(feature = "external-db"))]
mod without_external_db {
    use super::*;
    use crate::ChainError;

    #[tokio::test]
    async fn unconfigured_or_disabled_providers_preserve_local_defaults() {
        let disabled = SecurityConfig {
            redis_auth_url: Some("  ".into()),
            pg_auth: Some(PgAuthConfig::default()),
            mysql_auth: Some(MysqlAuthConfig::default()),
            mongo_auth: Some(MongoAuthConfig::default()),
            ldap_auth: Some(LdapAuthConfig::default()),
            ..Default::default()
        };
        for config in [SecurityConfig::default(), disabled] {
            let engine = SecurityEngine::try_new(config, None).unwrap();
            assert_eq!(
                engine.authenticate(&request()).await,
                AuthResult::Allow {
                    is_superuser: false
                }
            );
            assert!(engine.authorize(&context(), AclAction::Publish, "topic"));
        }
    }

    fn enabled_providers() -> impl Iterator<Item = (&'static str, &'static str, SecurityConfig)> {
        [
            ("redis", AUTHN_SRC_REDIS, json!({"redis_auth": {}})),
            (
                "redis",
                AUTHN_SRC_REDIS,
                json!({"redis_auth_url": "redis://localhost"}),
            ),
            (
                "postgresql",
                AUTHN_SRC_POSTGRESQL,
                json!({"pg_auth": {"enabled": true}}),
            ),
            (
                "mysql",
                AUTHN_SRC_MYSQL,
                json!({"mysql_auth": {"enabled": true}}),
            ),
            (
                "mongodb",
                AUTHN_SRC_MONGODB,
                json!({"mongo_auth": {"enabled": true}}),
            ),
            (
                "ldap",
                AUTHN_SRC_LDAP,
                json!({"ldap_auth": {"enabled": true, "authz_enabled": true}}),
            ),
            (
                "ldap",
                AUTHN_SRC_LDAP,
                json!({"ldap_auth": {"enabled": true}}),
            ),
        ]
        .into_iter()
        .map(|(provider, id, value)| (provider, id, serde_json::from_value(value).unwrap()))
    }

    #[test]
    fn strict_initialization_names_the_unavailable_provider() {
        for (expected, _, config) in enabled_providers() {
            assert!(
                matches!(
                    SecurityEngine::try_new(config, None),
                    Err(SecurityInitError::FeatureDisabled { provider, feature: "external-db" })
                        if provider == expected
                ),
                "{expected}"
            );
        }
    }

    #[tokio::test]
    async fn unavailable_providers_deny_without_caching_or_permissive_fallback() {
        for (provider, id, config) in enabled_providers() {
            assert!(config.allow_anonymous && config.acl_nomatch_allow);
            let engine = SecurityEngine::new(config, None);
            let source = engine.authn_chain.get(id).unwrap().source;
            assert!(matches!(
                engine.validate_authn_source(&source),
                Err(ChainError::InvalidSource(_))
            ));
            assert_eq!(
                engine.authenticate(&request()).await,
                AuthResult::Deny,
                "{id}"
            );
            assert_eq!(engine.authn_chain.metrics(id).unwrap().deny, 1);
            engine.authn_chain.set_enabled(id, false).unwrap();
            assert_eq!(
                engine.authenticate(&request()).await,
                AuthResult::Deny,
                "{id}"
            );

            let ctx = context();
            engine.authz_cache.set_enabled(true);
            assert!(
                !engine
                    .authorize_async(&ctx, AclAction::Publish, "topic")
                    .await,
                "{provider}"
            );
            assert!(
                !engine.authorize(&ctx, AclAction::Publish, "topic"),
                "{provider}"
            );
            assert_eq!(
                engine
                    .authz_cache
                    .get(&ctx.client_id, AclAction::Publish, "topic"),
                None
            );
            if let Some(entry) = engine.authz_chain.get(provider) {
                assert!(matches!(
                    engine.validate_authz_source(&entry.source),
                    Err(ChainError::InvalidSource(_))
                ));
                assert_eq!(entry.metrics.failed, 2, "{provider}");
            }
        }
    }
}
