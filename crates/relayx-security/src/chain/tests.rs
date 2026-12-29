use super::*;
use crate::{
    AclAction, AuthRequest, AuthResult, ClientSecurityCtx, SecurityConfig, SecurityEngine,
};
use relayx_storage::StoredAclRule;

fn authn_src(id: &str, mech: &str, backend: &str) -> AuthnSource {
    AuthnSource {
        id: id.into(),
        mechanism: mech.into(),
        backend: backend.into(),
        enable: true,
        config: serde_json::json!({}),
    }
}

#[test]
fn test_authn_chain_crud_move_and_metrics() {
    let chain = AuthnChain::new();
    chain
        .add_source(authn_src("s1", "password_based", "built_in_database"))
        .unwrap();
    chain.add_source(authn_src("s2", "jwt", "jwt")).unwrap();
    chain
        .add_source(authn_src("s3", "password_based", "redis"))
        .unwrap();

    assert_eq!(
        chain.add_source(authn_src("s2", "jwt", "jwt")).unwrap_err(),
        ChainError::DuplicateSource("s2".into())
    );

    assert_eq!(chain.move_source("s3", Position::Front).unwrap(), 0);
    assert_eq!(chain.ordered_enabled_ids(), vec!["s3", "s1", "s2"]);

    assert_eq!(
        chain
            .move_source("s3", Position::After("s1".into()))
            .unwrap(),
        1
    );
    assert_eq!(chain.ordered_enabled_ids(), vec!["s1", "s3", "s2"]);

    assert_eq!(
        chain
            .move_source("s2", Position::Before("s3".into()))
            .unwrap(),
        1
    );
    assert_eq!(chain.ordered_enabled_ids(), vec!["s1", "s2", "s3"]);

    assert_eq!(chain.move_source("s1", Position::Rear).unwrap(), 2);
    assert_eq!(chain.ordered_enabled_ids(), vec!["s2", "s3", "s1"]);

    assert_eq!(Position::parse_str("front").unwrap(), Position::Front);
    assert_eq!(Position::parse_str("rear").unwrap(), Position::Rear);
    assert_eq!(
        Position::parse_str("before:s1").unwrap(),
        Position::Before("s1".into())
    );
    assert_eq!(
        Position::parse_str("after:s2").unwrap(),
        Position::After("s2".into())
    );
    assert!(Position::parse_str("middle").is_err());

    chain.set_enabled("s3", false).unwrap();
    assert!(!chain.is_source_enabled("s3"));
    assert_eq!(chain.ordered_enabled_ids(), vec!["s2", "s1"]);

    chain.record_outcome("s2", SourceDecision::Allow);
    chain.record_outcome("s2", SourceDecision::Deny);
    chain.record_outcome("s2", SourceDecision::Nomatch);
    chain.record_outcome("s2", SourceDecision::Failed);
    assert_eq!(
        chain.metrics("s2").unwrap(),
        SourceMetricsSnapshot {
            matched: 2,
            allow: 1,
            deny: 1,
            nomatch: 1,
            failed: 1,
        }
    );
}

#[test]
fn test_authz_chain_crud_and_move() {
    let authz = AuthzChain::new();
    authz
        .add_source(AuthzSource {
            id: "a1".into(),
            kind: "built_in_database".into(),
            enable: true,
            config: serde_json::json!({}),
        })
        .unwrap();
    authz
        .add_source(AuthzSource {
            id: "a2".into(),
            kind: "http".into(),
            enable: true,
            config: serde_json::json!({}),
        })
        .unwrap();
    assert_eq!(authz.move_source("a2", Position::Front).unwrap(), 0);
    assert_eq!(authz.ordered_enabled_ids(), vec!["a2", "a1"]);
    authz.remove_source("a2").unwrap();
    assert_eq!(authz.len(), 1);
}

#[tokio::test]
async fn test_security_engine_csv_import_and_live_chain_toggles() {
    let cfg = SecurityConfig {
        allow_anonymous: false,
        acl_nomatch_allow: false,
        ..Default::default()
    };
    let engine = SecurityEngine::new(cfg, None);

    let csv_data = "\u{feff}user_id,password,is_superuser\r\n\
alice,\"pass,with,comma\",true\r\n\
bob,\"he said \"\"hi\"\"\",false\r\n\
\r\n\
# comment line\r\n\
baduser,,false\r\n\
\"unclosed,pw,false\r\n";

    let report = engine.import_users_csv(csv_data);
    assert_eq!(report.total_rows, 4);
    assert_eq!(report.imported, 2);
    assert_eq!(report.failed, 2);
    assert_eq!(report.skipped, 2);
    assert_eq!(report.errors.len(), 2);

    let req_alice = AuthRequest {
        client_id: "c-alice",
        username: Some("alice"),
        password: Some(b"pass,with,comma"),
        peer_ip: "127.0.0.1",
    };
    assert_eq!(
        engine.authenticate(&req_alice).await,
        AuthResult::Allow { is_superuser: true }
    );
    let req_bob = AuthRequest {
        client_id: "c-bob",
        username: Some("bob"),
        password: Some(b"he said \"hi\""),
        peer_ip: "127.0.0.1",
    };
    assert_eq!(
        engine.authenticate(&req_bob).await,
        AuthResult::Allow {
            is_superuser: false
        }
    );
    let m = engine.authn_chain.metrics(AUTHN_SRC_BUILTIN).unwrap();
    assert_eq!(m.allow, 2);
    assert_eq!(m.matched, 2);

    engine
        .authn_chain
        .set_enabled(AUTHN_SRC_BUILTIN, false)
        .unwrap();
    assert_eq!(engine.authenticate(&req_alice).await, AuthResult::Deny);

    engine.add_acl_rule(StoredAclRule {
        id: "r1".into(),
        permission: "allow".into(),
        action: "publish".into(),
        username: Some("bob".into()),
        clientid: None,
        ipaddr: None,
        topic: "sensors/#".into(),
    });
    let ctx = ClientSecurityCtx {
        client_id: "c-bob".into(),
        username: Some("bob".into()),
        peer_ip: "127.0.0.1".into(),
        is_superuser: false,
    };
    assert!(engine.authorize(&ctx, AclAction::Publish, "sensors/temp"));
    assert_eq!(
        engine.authz_chain.metrics(AUTHZ_SRC_BUILTIN).unwrap().allow,
        1
    );

    engine
        .authz_chain
        .set_enabled(AUTHZ_SRC_BUILTIN, false)
        .unwrap();
    engine.authz_cache.invalidate_all();
    assert!(!engine.authorize(&ctx, AclAction::Publish, "sensors/temp"));
}

#[tokio::test]
async fn csv_authenticates_exact_multiline_password() {
    let engine = SecurityEngine::new(SecurityConfig::default(), None);
    let csv = "user_id,password,is_superuser\r\nalice,\"first\r\n# second\n\"\"last\"\"\",true\r\n";
    let report = engine.import_users_csv(csv);
    assert_eq!(report.imported, 1);
    assert_eq!(report.failed, 0);
    assert_eq!(report.skipped, 0);
    let mut req = AuthRequest {
        client_id: "csv",
        username: Some("alice"),
        password: Some(b"first\r\n# second\n\"last\""),
        peer_ip: "127.0.0.1",
    };
    assert_eq!(
        engine.authenticate(&req).await,
        AuthResult::Allow { is_superuser: true }
    );
    req.password = Some(b"first\n# second\n\"last\"");
    assert_eq!(engine.authenticate(&req).await, AuthResult::Deny);
}

#[test]
fn csv_reports_physical_start_lines_after_multiline_records() {
    let csv = concat!(
        "username,password\n",
        "alice,\"first\r\n# second\nthird\"\n",
        "  # ignored,even,\"quotes\r\n",
        " \t\n",
        "bob,\r\n",
        "carol,\"unclosed\nstill open",
    );
    let (_, report) = parse_users_csv(csv);
    assert_eq!(report.total_rows, 3);
    assert_eq!(report.imported, 1);
    assert_eq!(report.skipped, 2);
    assert_eq!(report.failed, 2);
    assert_eq!(report.errors[0].line, 7);
    assert_eq!(report.errors[0].reason, "empty password");
    assert_eq!(report.errors[1].line, 8);
    assert_eq!(report.errors[1].reason, "unclosed quoted CSV field");
}

#[tokio::test]
async fn csv_digest_formats_roundtrip_through_builtin_authentication() {
    use crate::{hash_password_with_algo, PasswordHashAlgo};
    let engine = SecurityEngine::new(
        SecurityConfig {
            allow_anonymous: false,
            ..Default::default()
        },
        None,
    );
    let hash = |algo| hash_password_with_algo(b"pw", "s", algo);
    let sha = hash(PasswordHashAlgo::Sha256);
    let sha512 = hash(PasswordHashAlgo::Sha512);
    let pb = hash(PasswordHashAlgo::Pbkdf2Sha256 { iterations: 2 });
    let derived = pb.rsplit('$').next().unwrap();
    let rows = [
        (format!("sha256:s:{sha}"), ""),
        (format!("sha256:{sha}"), "s"),
        (format!("$sha256${sha}"), "s"),
        (format!("sha512:s:{}", &sha512[8..]), ""),
        (format!("sha512:{}", &sha512[8..]), "s"),
        (sha512, "s"),
        (format!("pbkdf2_sha256:2:s:{derived}"), ""),
        (format!("pbkdf2_sha256:2:{derived}"), "s"),
        (pb.clone(), "s"),
        (pb.replace("i=", ""), "s"),
    ];
    for (idx, (digest, salt)) in rows.iter().enumerate() {
        let name = format!("user{idx}");
        let csv = format!("username,password,salt\n{name},{digest},{salt}");
        let report = engine.import_users_csv(&csv);
        assert_eq!(report.imported, 1, "{report:?}");
        let rec = engine.get_stored_user(&name).unwrap();
        assert!(rec.password_hash.starts_with('$'));
        let mut req = AuthRequest {
            client_id: "csv",
            username: Some(&name),
            password: Some(b"pw"),
            peer_ip: "127.0.0.1",
        };
        assert_eq!(
            engine.authenticate(&req).await,
            AuthResult::Allow {
                is_superuser: false
            }
        );
        req.password = Some(b"wrong");
        assert_eq!(engine.authenticate(&req).await, AuthResult::Deny);
    }
}

#[test]
fn invalid_hashed_rows_are_rejected_before_upsert() {
    let csv = "username,password_hash,salt\na,sha256:bad,s\n# comment\nb,md5:ab,s\nc,$sha512$abcd,s\nd,pbkdf2_sha256:0:s:ff,\ne,$plain$valid,";
    let mut users = Vec::new();
    let report = import_users_csv_with(csv, Default::default(), |user| users.push(user));
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].username, "e");
    assert_eq!(report.failed, 4);
    assert_eq!(
        report.errors.iter().map(|e| e.line).collect::<Vec<_>>(),
        [2, 4, 5, 6]
    );
}

#[test]
fn password_column_only_reserves_known_hash_prefixes() {
    let (rows, report) = parse_users_csv("user,password\nu1,sha256:abcd\nu2,$unsupported$deadbeef\nu3,md5:deadbeef\nu4,ordinary:password");
    assert_eq!(report.failed, 1);
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|row| !row.is_prehashed));
}

#[tokio::test]
async fn csv_hashes_literal_dollar_and_colon_passwords_for_builtin_login() {
    let engine = SecurityEngine::new(SecurityConfig::default(), None);
    for password in ["$ecret123", "$plain$pw", "bcrypt:secret", "md5:secret"] {
        let report =
            engine.import_users_csv(&format!("user_id,password,is_superuser\nu,{password},true"));
        assert_eq!(report.imported, 1, "{report:?}");
        let user = engine.get_stored_user("u").unwrap();
        assert_ne!(user.password_hash, password);
        let req = AuthRequest {
            client_id: "csv",
            username: Some("u"),
            password: Some(password.as_bytes()),
            peer_ip: "127.0.0.1",
        };
        assert_eq!(
            engine.authenticate(&req).await,
            AuthResult::Allow { is_superuser: true }
        );
    }
}
