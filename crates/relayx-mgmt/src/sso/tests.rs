use super::*;
use crate::rbac::RbacRole;
use relayx_common::jwt::sign_hs256;
use relayx_common::time::now_epoch_secs;
use serde_json::json;

fn sign_test_hs256(claims: &serde_json::Value, secret: &str) -> String {
    sign_hs256(claims, secret.as_bytes()).expect("sign test HS256 JWT")
}

#[test]
fn exchange_codes_contain_only_identity_and_expire_after_sixty_seconds() {
    let auth = MgmtAuthManager::new(Default::default());
    let now = now_secs();
    let code =
        SsoExchange::issue(&auth, "user".into(), "viewer".into(), "saml", "sub".into()).unwrap();
    let key = auth.derive_ephemeral_key(EXCHANGE_DOMAIN);
    let plaintext = open_ephemeral_token(&key, EXCHANGE_AAD, &code).unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
    let exp = payload["exp"].as_u64().unwrap();
    assert!((now + 60..=now_secs() + 60).contains(&exp));
    assert_eq!(
        payload,
        json!({
            "id": payload["id"], "username":"user", "role":"viewer",
            "provider":"saml", "subject":"sub", "exp":exp
        })
    );
    assert!(SsoExchange::consume(&auth, &code).is_some());
    assert!(SsoExchange::consume(&auth, &code).is_none());
}

#[test]
fn expired_and_invalid_exchange_payloads_do_not_claim_the_id() {
    let auth = MgmtAuthManager::new(Default::default());
    let key = auth.derive_ephemeral_key(EXCHANGE_DOMAIN);
    let seal = |provider: &str, role: &str, exp: u64| {
        let payload = json!({"id":"one", "username":"user", "role":role, "provider":provider, "subject":"sub", "exp":exp});
        seal_ephemeral_token(&key, EXCHANGE_AAD, &serde_json::to_vec(&payload).unwrap()).unwrap()
    };
    let exp = now_secs() + 60;
    for code in [
        seal("oidc", "viewer", now_secs()),
        seal("ldap", "viewer", exp),
        seal("saml", "bad", exp),
    ] {
        assert!(SsoExchange::consume(&auth, &code).is_none());
    }
    assert!(SsoExchange::consume(&auth, &seal("oidc", "viewer", exp)).is_some());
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

#[test]
fn oidc_only_reuses_secrets_for_same_client_and_respective_origin() {
    let cfg = OidcSsoConfig {
        client_id: "console".into(),
        issuer: "https://IdP.example:443/a".into(),
        token_endpoint: Some("http://127.0.0.1:9000/oauth".into()),
        client_secret: Some("client".into()),
        hs256_secret: Some("signing".into()),
        ..Default::default()
    };
    for (client, issuer, endpoint, keep_client, keep_signing) in [
        (
            "console",
            "https://idp.example/b",
            Some("http://127.0.0.1:9000/new"),
            true,
            true,
        ),
        (
            "console",
            "https://idp.example/b",
            Some("http://127.0.0.1:9001/new"),
            false,
            true,
        ),
        (
            "console",
            "https://elsewhere.example",
            Some("http://127.0.0.1:9000/new"),
            true,
            false,
        ),
        ("console", "http://idp.example", None, false, false),
        (
            "other",
            "https://idp.example",
            Some("http://127.0.0.1:9000/oauth"),
            false,
            false,
        ),
    ] {
        let mgr = OidcSsoManager::new(cfg.clone());
        let view = mgr
            .update_config(OidcSsoConfig {
                client_id: client.into(),
                issuer: issuer.into(),
                token_endpoint: endpoint.map(str::to_owned),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            (view.has_client_secret, view.has_hs256_secret),
            (keep_client, keep_signing)
        );
    }
}

#[test]
fn ldap_reuses_password_only_for_same_transport_host_port_and_bind_dn() {
    let cfg = LdapSsoConfig {
        server: "ldap://Corp.Example".into(),
        bind_dn: Some("cn=service".into()),
        bind_password: Some("secret".into()),
        ..Default::default()
    };
    for (server, tls, starttls, dn, keep) in [
        ("corp.example:389", false, false, "cn=service", true),
        ("other.example:389", false, false, "cn=service", false),
        ("corp.example:389", false, false, "cn=other", false),
        ("corp.example:390", false, false, "cn=service", false),
        ("corp.example:389", true, false, "cn=service", false),
        ("corp.example:389", false, true, "cn=service", false),
    ] {
        let mgr = LdapSsoManager::new(cfg.clone());
        let view = mgr
            .update_config(LdapSsoConfig {
                server: server.into(),
                use_tls: tls,
                use_starttls: starttls,
                bind_dn: Some(dn.into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(view.has_bind_password, keep);
    }
}

#[test]
fn saml_normalizes_binding_and_optional_issuer() {
    let mgr = SamlSsoManager::new(Default::default());
    let view = mgr
        .update_config(SamlSsoConfig {
            entity_id: "  urn:relayx:test  ".into(),
            acs_url: " http://127.0.0.1/acs ".into(),
            idp_entity_id: Some("   ".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(view.entity_id, "urn:relayx:test");
    assert_eq!(view.acs_url, "http://127.0.0.1/acs");
    assert!(view.idp_entity_id.is_none());
}

#[test]
fn concurrent_exchange_redemptions_have_one_winner() {
    let auth = MgmtAuthManager::new(Default::default());
    let code =
        SsoExchange::issue(&auth, "user".into(), "viewer".into(), "oidc", "sub".into()).unwrap();
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        let attempts: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    SsoExchange::consume(&auth, &code).is_some()
                })
            })
            .collect();
        let wins = attempts
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(wins, 1);
    });
}

#[cfg(not(feature = "sso"))]
#[tokio::test]
async fn lean_build_keeps_oidc_and_rejects_ldap_and_saml_login() {
    let ldap = LdapSsoManager::new(Default::default());
    let ldap_cfg = LdapSsoConfig {
        enabled: true,
        server: "ldap.example.com".into(),
        ..Default::default()
    };
    let ldap_error =
        LdapSsoError::Misconfigured("LDAP SSO requires the `sso` feature of `relayx-mgmt`".into());
    assert_eq!(
        ldap.update_config(ldap_cfg.clone()).unwrap_err(),
        ldap_error
    );
    assert!(!ldap.config_view().enabled);
    assert_eq!(
        ldap.authenticate("alice", "pw").await,
        Err(LdapSsoError::Disabled)
    );
    let ldap = LdapSsoManager::new(ldap_cfg);
    assert_eq!(ldap.authenticate("alice", "pw").await, Err(ldap_error));

    let saml = SamlSsoManager::new(Default::default());
    let saml_cfg = SamlSsoConfig {
        enabled: true,
        ..Default::default()
    };
    let saml_error =
        SamlError::Misconfigured("SAML SSO requires the `sso` feature of `relayx-mgmt`".into());
    assert_eq!(
        saml.update_config(saml_cfg.clone()).unwrap_err(),
        saml_error
    );
    assert!(!saml.config_view().enabled);
    assert_eq!(saml.config_view().pending_states, 0);
    assert_eq!(saml.sp_metadata_xml().unwrap_err(), SamlError::Disabled);
    assert_eq!(saml.start_login().unwrap_err(), SamlError::Disabled);
    assert_eq!(
        saml.verify_acs_response("", "").unwrap_err(),
        SamlError::Disabled
    );
    let saml = SamlSsoManager::new(saml_cfg);
    assert_eq!(saml.sp_metadata_xml().unwrap_err(), saml_error);
    assert_eq!(saml.start_login().unwrap_err(), saml_error);
    assert_eq!(saml.verify_acs_response("", "").unwrap_err(), saml_error);

    let oidc = OidcSsoManager::new(OidcSsoConfig {
        enabled: true,
        issuer: "https://idp.example.com".into(),
        client_id: "relayx-console".into(),
        hs256_secret: Some("oidc-unit-test-secret".into()),
        ..Default::default()
    });
    assert!(oidc.config_view().enabled);
    assert!(oidc.start_login().is_ok());
}
