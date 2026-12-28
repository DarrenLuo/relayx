use super::*;
use crate::rbac::RbacRole;
use relayx_common::jwt::sign_hs256;
use relayx_common::time::now_epoch_secs;
use serde_json::json;

fn sign_test_hs256(claims: &serde_json::Value, secret: &str) -> String {
    sign_hs256(claims, secret.as_bytes()).expect("sign test HS256 JWT")
}

#[test]
fn exchange_codes_expire_and_are_isolated_by_router() {
    let store = SsoExchangeStore::default();
    let code = store
        .issue(
            "jwt".into(),
            "user".into(),
            "viewer".into(),
            "saml",
            "sub".into(),
        )
        .unwrap();
    assert!(SsoExchangeStore::default().consume(&code).is_none());
    store.0.lock().get_mut(&code).unwrap().expires_at = Instant::now();
    assert!(store.consume(&code).is_none());
    assert!(store.0.lock().is_empty());
}

#[test]
fn oidc_client_secret_redaction_and_rotation() {
    let cfg = OidcSsoConfig {
        client_secret: Some("private-client-key".into()),
        hs256_secret: Some("private-hmac-key".into()),
        ..Default::default()
    };
    assert!(!format!("{cfg:?}").contains("private-"));
    let mgr = OidcSsoManager::new(cfg);
    assert!(
        mgr.update_config(Default::default())
            .unwrap()
            .has_client_secret
    );
    let view = mgr
        .update_config(OidcSsoConfig {
            client_secret: Some(String::new()),
            ..Default::default()
        })
        .unwrap();
    assert!(!view.has_client_secret);
    assert!(mgr
        .update_config(OidcSsoConfig {
            token_endpoint: Some("file:///token".into()),
            ..Default::default()
        })
        .is_err());
}

#[tokio::test]
async fn test_oidc_hs256_login_callback_role_mapping_and_replay_protection() {
    let secret = "oidc-unit-test-secret";
    let mgr = OidcSsoManager::new(OidcSsoConfig {
        enabled: true,
        issuer: "https://idp.example.com".to_string(),
        client_id: "relayx-console".to_string(),
        hs256_secret: Some(secret.to_string()),
        role_claim: "roles".to_string(),
        default_role: "viewer".to_string(),
        ..OidcSsoConfig::default()
    });

    let login = mgr.start_login().unwrap();
    assert!(login
        .authorize_url
        .starts_with("https://idp.example.com/authorize?"));
    assert!(login.authorize_url.contains("client_id=relayx-console"));

    let now = now_epoch_secs();
    let id_token = sign_test_hs256(
        &json!({
            "iss": "https://idp.example.com",
            "aud": "relayx-console",
            "sub": "user-42",
            "preferred_username": "alice@example.com",
            "nonce": login.nonce,
            "roles": ["operator"],
            "exp": now + 600,
        }),
        secret,
    );

    let ident = mgr
        .verify_callback(&OidcCallbackReq {
            state: login.state.clone(),
            id_token: id_token.clone(),
        })
        .await
        .unwrap();
    assert_eq!(ident.subject, "user-42");
    assert_eq!(ident.username, "alice@example.com");
    assert_eq!(ident.role, RbacRole::Operator);

    // Replaying the exact same state MUST fail with InvalidState
    let replay = mgr
        .verify_callback(&OidcCallbackReq {
            state: login.state,
            id_token,
        })
        .await;
    assert_eq!(replay, Err(OidcError::InvalidState));
}

#[tokio::test]
async fn test_oidc_rejects_bad_issuer_audience_nonce_and_expired() {
    let secret = "oidc-sec-secret";
    let mgr = OidcSsoManager::new(OidcSsoConfig {
        enabled: true,
        issuer: "https://idp.example.com".to_string(),
        client_id: "console".to_string(),
        hs256_secret: Some(secret.to_string()),
        ..OidcSsoConfig::default()
    });
    let now = now_epoch_secs();

    // Bad issuer
    let l1 = mgr.start_login().unwrap();
    let bad_iss = sign_test_hs256(
        &json!({ "iss": "https://evil.test", "aud": "console", "sub": "u1", "nonce": l1.nonce, "exp": now + 300 }),
        secret,
    );
    assert!(matches!(
        mgr.verify_callback(&OidcCallbackReq {
            state: l1.state,
            id_token: bad_iss
        })
        .await,
        Err(OidcError::InvalidToken(_))
    ));

    // Bad audience
    let l2 = mgr.start_login().unwrap();
    let bad_aud = sign_test_hs256(
        &json!({ "iss": "https://idp.example.com", "aud": "other-app", "sub": "u1", "nonce": l2.nonce, "exp": now + 300 }),
        secret,
    );
    assert!(matches!(
        mgr.verify_callback(&OidcCallbackReq {
            state: l2.state,
            id_token: bad_aud
        })
        .await,
        Err(OidcError::InvalidToken(_))
    ));

    // Bad nonce
    let l3 = mgr.start_login().unwrap();
    let bad_nonce = sign_test_hs256(
        &json!({ "iss": "https://idp.example.com", "aud": "console", "sub": "u1", "nonce": "wrong", "exp": now + 300 }),
        secret,
    );
    assert!(matches!(
        mgr.verify_callback(&OidcCallbackReq {
            state: l3.state,
            id_token: bad_nonce
        })
        .await,
        Err(OidcError::InvalidToken(_))
    ));

    // Expired token
    let l4 = mgr.start_login().unwrap();
    let expired = sign_test_hs256(
        &json!({ "iss": "https://idp.example.com", "aud": "console", "sub": "u1", "nonce": l4.nonce, "exp": now.saturating_sub(10) }),
        secret,
    );
    assert!(matches!(
        mgr.verify_callback(&OidcCallbackReq {
            state: l4.state,
            id_token: expired
        })
        .await,
        Err(OidcError::InvalidToken(_))
    ));

    // Missing nonce MUST be rejected (prevents replay of non-nonce tokens)
    let l5 = mgr.start_login().unwrap();
    let missing_nonce = sign_test_hs256(
        &json!({ "iss": "https://idp.example.com", "aud": "console", "sub": "u1", "exp": now + 300 }),
        secret,
    );
    assert!(matches!(
        mgr.verify_callback(&OidcCallbackReq {
            state: l5.state,
            id_token: missing_nonce
        })
        .await,
        Err(OidcError::InvalidToken(_))
    ));

    // Empty role claim MUST fall back to default_role (Viewer), never escalate to Administrator
    let l6 = mgr.start_login().unwrap();
    let empty_role_tok = sign_test_hs256(
        &json!({
            "iss": "https://idp.example.com",
            "aud": "console",
            "sub": "u2",
            "role": "",
            "nonce": l6.nonce,
            "exp": now + 300,
        }),
        secret,
    );
    let id6 = mgr
        .verify_callback(&OidcCallbackReq {
            state: l6.state,
            id_token: empty_role_tok,
        })
        .await
        .unwrap();
    assert_eq!(id6.role, RbacRole::Viewer);
}

#[test]
fn test_oidc_update_config_validates_http_schemes_and_preserves_secret() {
    let mgr = OidcSsoManager::new(OidcSsoConfig::default());

    // Reject javascript: / non-http(s) URLs in issuer, authorization_endpoint, jwks_endpoint, redirect_uri
    assert!(matches!(
        mgr.update_config(OidcSsoConfig {
            enabled: true,
            issuer: "javascript:alert(1)".to_string(),
            client_id: "console".to_string(),
            ..OidcSsoConfig::default()
        }),
        Err(OidcError::Misconfigured(_))
    ));
    assert!(matches!(
        mgr.update_config(OidcSsoConfig {
            enabled: true,
            issuer: "https://idp.example.com".to_string(),
            client_id: "console".to_string(),
            authorization_endpoint: Some("javascript:alert(1)".to_string()),
            ..OidcSsoConfig::default()
        }),
        Err(OidcError::Misconfigured(_))
    ));
    assert!(matches!(
        mgr.update_config(OidcSsoConfig {
            enabled: true,
            issuer: "https://idp.example.com".to_string(),
            client_id: "console".to_string(),
            jwks_endpoint: Some("file:///etc/passwd".to_string()),
            ..OidcSsoConfig::default()
        }),
        Err(OidcError::Misconfigured(_))
    ));
    assert!(matches!(
        mgr.update_config(OidcSsoConfig {
            enabled: true,
            issuer: "https://idp.example.com".to_string(),
            client_id: "console".to_string(),
            redirect_uri: "data:text/html,hi".to_string(),
            ..OidcSsoConfig::default()
        }),
        Err(OidcError::Misconfigured(_))
    ));

    // Set initial secret
    let v1 = mgr
        .update_config(OidcSsoConfig {
            enabled: true,
            issuer: "https://idp.example.com".to_string(),
            client_id: "console".to_string(),
            hs256_secret: Some("top-secret-key".to_string()),
            ..OidcSsoConfig::default()
        })
        .unwrap();
    assert!(v1.has_hs256_secret);

    // Subsequent PUT omitting hs256_secret (None) MUST preserve existing secret
    let v2 = mgr
        .update_config(OidcSsoConfig {
            enabled: true,
            issuer: "https://idp.example.com".to_string(),
            client_id: "console".to_string(),
            default_role: "auditor".to_string(),
            hs256_secret: None,
            ..OidcSsoConfig::default()
        })
        .unwrap();
    assert!(v2.has_hs256_secret);
    assert_eq!(v2.default_role, "auditor");

    // Explicit Some("") clears the secret
    let v3 = mgr
        .update_config(OidcSsoConfig {
            enabled: true,
            issuer: "https://idp.example.com".to_string(),
            client_id: "console".to_string(),
            hs256_secret: Some(String::new()),
            ..OidcSsoConfig::default()
        })
        .unwrap();
    assert!(!v3.has_hs256_secret);
}
