#![cfg(feature = "sso")]

//! End-to-end integration tests for Phase 7B Enterprise SSO:
//! 1. SAML 2.0 Service Provider (`GET/PUT /api/v5/sso/saml`, `/metadata`, `/login`, `/acs`)
//!    with real 2048-bit RSA-SHA256 XMLDSig (`ds:Signature`) verification, `flate2` raw-deflate
//!    `SAMLRequest` inflate roundtrip, single-use `RelayState` replay protection, condition/audience
//!    checks, XXE blocking, and both JSON and `application/x-www-form-urlencoded` ACS bindings.
//! 2. Direct LDAP v3 Dashboard SSO (`GET/PUT /api/v5/sso/ldap`, `POST /api/v5/sso/ldap/login`)
//!    against a real async TCP mock LDAP v3 server using `ldap3 0.12` (service bind -> subtree
//!    search -> user simple bind -> group-to-RBAC role mapping -> HS256 Dashboard JWT minting).

mod common;

use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::BytesMut;
use der::asn1::{BitString, Null, ObjectIdentifier};
use der::{DateTime, Encode};
use flate2::read::DeflateDecoder;
use ldap3::asn1::{
    parse_tag, parse_uint, write as ber_write, ASNTag, Enumerated, Integer, OctetString, Sequence,
    Set, StructureTag, Tag, TagClass, PL,
};
use relayx_cluster::NodeRole;
use relayx_common::time::now_epoch_secs;
use relayx_core::{Broker, BrokerConfig};
use relayx_mgmt::{
    serve_mgmt_with_config, serve_mgmt_with_state, MgmtAuthConfig, MgmtState, SamlError,
    SamlSsoConfig, SamlSsoManager,
};
use reqwest::Client;
use ring::rand::SystemRandom;
use ring::signature::{KeyPair, RsaKeyPair, RSA_PKCS1_SHA256};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate, Version as X509Version};

/// Deterministic 2048-bit RSA PKCS#8 test IdP signing keypair (test-only fixture).
const TEST_IDP_RSA_PKCS8_B64: &str = concat!(
    "MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQC76rXQkMUJ3zzg",
    "7Bnr8l7JlXkRs6uxp6Nd1pGzLWIKcD6xU/wFkDsSJWUzFaBCtf1WP6s2KboS7972",
    "GdXyBfBuCm2DaPfGmDtvaMZlE0TskRZAK5n6QQnH+Xsm9tBfMD4GXNj9zXtLHldF",
    "f4lOTdGOv118SxcrqWq9FNJOefutttef3HFrhcSeztO4Mg/oey6WmpFKdl3e3WHV",
    "iuKRNlL5BXWQY4lVlx1uIuNwpeGOVzkaHECpMaHV8b794JJ3MUeP7+9HPCx0RVq6",
    "2z4ARnxiiGz6gXo/QM41j93p9l1CTu6vYvL17PW9O5y5fLGfVZywFJdhShEANl12",
    "WvgvYGL/AgMBAAECggEAM7QwsmIi1MSHi5tqxnC5g92MokI9S3REjt0q2ZHzF8wq",
    "c8AX56/3kNaZMaURo0lPmxuJkC2K9Qrq3evd4emgbaaQ20dWZV4dfFnnvIfAvxZs",
    "eNuGUkTy3ALYz6+5RXeQmU+SpMKU2eZPPOAKd3ER56TfpANFLM5AgCXqd404omLj",
    "jRNNLIaF+2XF+WybDNVKhkJIJ46xb1sgmagNFfgS2+ImhSGVqgjZ/Nzg49hADg26",
    "TG6mcZrIfAyMZEmSOLAy3CWrBrKw6PZPKuZ97EjpdfkMtzUA9re+zpmWXjvN1hyF",
    "KBKXnJgkpBZKiuuDg29nqGSfHUV7iw5UMfTES1DAgQKBgQDr3Y0gIqOuu0pwzfL/",
    "WBU47bHYkD6+OkcCT+cHYqM9JzpFCPeJiG7lwgce9NARcUY/RWnKl2kVUV5Ml3V9",
    "COwUu+3ACPuvbJLn8saHGYlKqfmq+Pd5PLA+Anir/DF/B0BBApgIzAamC7NzitY1",
    "HWttsFhlPk4jX921AOn31kP6OwKBgQDL9VJaJWUdz9CwnMBAIcVCReqPs042C4ky",
    "7rBA+VkJRR2cjMIp4vwXyjjf9XVx+7TcYlAQTUecUk3RkJV3+4Y6Jh3Lkz0zRHii",
    "66nT7/SJpPypPioHqH0tTGmUoPX9GJxC2TRRTVa73wi/ihtDvAYxYw2jARK+01C3",
    "5qmzV60qDQKBgQDqcZ+zT3sPVU7a7XsZ3/3IRku+jTIwd1DZtX5YUu0a/gDnWdBi",
    "vmAstD3LwV+H1uYSQfazzug+rlBjJTE9BT9UJLBfbw5tAijLsP8wjmtu8aEfFrU1",
    "puMv39j+aoDwWM6/T8q7A8GgDoVi1Z+xz/pWXzCeAd49Py7qmWv2Ut3ivQKBgQCk",
    "25WGMgXKlAi+SOWIsQNN70+Kecd1Hdv3JEGpMyNJv+kQeiITU1qrLBTOygv1Zxwo",
    "qvrGQoDolQo7ox99zPwREnAw9cGZJ/ZO0igCnElP3OExN4Mnj4Qm0kXhEj3jJzpf",
    "Okv0j4vU7ZGXqN0i4d8rmkISiLKLNilfjH2M7giVHQKBgQDfBdbBnQVN7eV1mF8t",
    "zSbSp6WXd6bSPLQJ7qUzcIv+GD9Gqg9nF1u16hHBWvnamlKLhyLqaKLLbN+EXLSH",
    "EYhE6i5KoNdkX9h3sl5nLvdtT1vWd8xsKO85xjBFPXhw+7zuOTrPSWlHksfGg4CF",
    "gdl+2Hd/Nw9bIblzNlFLfmNV9w=="
);

fn load_idp_rsa_keypair() -> RsaKeyPair {
    let der = BASE64_STD.decode(TEST_IDP_RSA_PKCS8_B64).unwrap();
    RsaKeyPair::from_pkcs8(&der).unwrap()
}

fn build_idp_cert_pem(kp: &RsaKeyPair) -> String {
    let rsa_alg = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
        parameters: Some(Null.into()),
    };
    let sig_alg = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
        parameters: Some(Null.into()),
    };
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: rsa_alg,
        subject_public_key: BitString::from_bytes(kp.public_key().as_ref()).unwrap(),
    };
    let tbs = TbsCertificate {
        version: X509Version::V3,
        serial_number: SerialNumber::new(&[1u8]).unwrap(),
        signature: sig_alg.clone(),
        issuer: Name::default(),
        validity: Validity {
            not_before: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(
                DateTime::new(2025, 1, 1, 0, 0, 0).unwrap(),
            )),
            not_after: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(
                DateTime::new(2035, 1, 1, 0, 0, 0).unwrap(),
            )),
        },
        subject: Name::default(),
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    };
    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(&[0xAA, 0xBB]).unwrap(),
    };
    let cert_der = cert.to_der().unwrap();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        BASE64_STD.encode(&cert_der)
    )
}

fn iso_utc(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!(
        "{year:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn build_signed_saml_response(
    kp: &RsaKeyPair,
    in_response_to: &str,
    acs_url: &str,
    audience: &str,
    name_id: &str,
    role_val: &str,
    not_on_or_after_secs: u64,
) -> String {
    let xml = build_unsigned_saml_response(
        in_response_to,
        acs_url,
        audience,
        name_id,
        role_val,
        not_on_or_after_secs,
    );
    let signature = saml_signature(kp, "_assert_test_01", extract_assertion_slice(&xml));
    xml.replacen("</saml:Issuer>", &format!("</saml:Issuer>{signature}"), 1)
}

fn saml_signature(kp: &RsaKeyPair, id: &str, target: &str) -> String {
    let digest_b64 = BASE64_STD.encode(Sha256::digest(target.as_bytes()));
    let signed_info = format!(
        concat!(
            r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
            r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>"#,
            r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>"#,
            r##"<ds:Reference URI="#{aid}">"##,
            r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>"#,
            r#"<ds:DigestValue>{dig}</ds:DigestValue>"#,
            r#"</ds:Reference></ds:SignedInfo>"#,
        ),
        aid = id,
        dig = digest_b64,
    );

    let rng = SystemRandom::new();
    let mut sig_bytes = vec![0u8; kp.public().modulus_len()];
    kp.sign(
        &RSA_PKCS1_SHA256,
        &rng,
        signed_info.as_bytes(),
        &mut sig_bytes,
    )
    .unwrap();
    let sig_b64 = BASE64_STD.encode(&sig_bytes);

    format!(
        r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>"#
    )
}

fn build_unsigned_saml_response(
    in_response_to: &str,
    acs_url: &str,
    audience: &str,
    name_id: &str,
    role_val: &str,
    not_on_or_after_secs: u64,
) -> String {
    let now = now_epoch_secs();
    let assertion_id = "_assert_test_01";
    let not_before = iso_utc(now.saturating_sub(30));
    let not_after = iso_utc(not_on_or_after_secs);
    let instant = iso_utc(now);

    // Canonical attribute order on <saml:Assertion> (xmlns first, then alphabetical)
    let unsigned_assertion = format!(
        concat!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{aid}" IssueInstant="{inst}" Version="2.0">"#,
            r#"<saml:Issuer>https://idp.example.com</saml:Issuer>"#,
            r#"<saml:Subject><saml:NameID>{nid}</saml:NameID>"#,
            r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
            r#"<saml:SubjectConfirmationData InResponseTo="{irt}" Recipient="{acs}"></saml:SubjectConfirmationData>"#,
            r#"</saml:SubjectConfirmation></saml:Subject>"#,
            r#"<saml:Conditions NotBefore="{nb}" NotOnOrAfter="{na}">"#,
            r#"<saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction>"#,
            r#"</saml:Conditions>"#,
            r#"<saml:AttributeStatement><saml:Attribute Name="role"><saml:AttributeValue>{role}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>"#,
            r#"</saml:Assertion>"#,
        ),
        aid = assertion_id,
        inst = instant,
        nid = name_id,
        irt = in_response_to,
        acs = acs_url,
        nb = not_before,
        na = not_after,
        aud = audience,
        role = role_val,
    );

    format!(
        concat!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="{acs}" ID="_resp_01" InResponseTo="{irt}" IssueInstant="{inst}" Version="2.0">"#,
            r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></samlp:StatusCode></samlp:Status>"#,
            r#"{assertion}</samlp:Response>"#,
        ),
        acs = acs_url,
        irt = in_response_to,
        inst = instant,
        assertion = unsigned_assertion,
    )
}

fn sign_response(kp: &RsaKeyPair, xml: &str) -> String {
    let signature = saml_signature(kp, "_resp_01", xml);
    xml.replacen("<samlp:Status>", &format!("{signature}<samlp:Status>"), 1)
}

#[test]
fn saml_requires_a_trusted_signature_even_when_assertion_signing_is_disabled() {
    let kp = load_idp_rsa_keypair();
    let mut cfg = SamlSsoConfig {
        enabled: true,
        idp_sso_url: "https://idp.example.com/sso".into(),
        want_assertions_signed: false,
        ..Default::default()
    };
    assert!(cfg.validate().is_err());
    cfg.idp_cert_pem = Some("invalid".into());
    assert!(cfg.validate().is_err());
    cfg.idp_cert_pem = Some(build_idp_cert_pem(&kp));
    cfg.clock_skew_secs = u64::MAX;
    assert!(cfg.validate().is_err());
    cfg.clock_skew_secs = 60;
    let manager = SamlSsoManager::new(cfg.clone());
    let unsigned = |id: &str| {
        build_unsigned_saml_response(
            id,
            &cfg.acs_url,
            &cfg.entity_id,
            "bob",
            "viewer",
            now_epoch_secs() + 300,
        )
    };
    let login = manager.start_login().unwrap();
    let xml = unsigned(&login.request_id);
    assert!(matches!(
        manager.verify_acs_response(&BASE64_STD.encode(xml), &login.relay_state),
        Err(SamlError::SignatureVerificationFailed(_))
    ));
    let login = manager.start_login().unwrap();
    let xml = build_signed_saml_response(
        &kp,
        &login.request_id,
        &cfg.acs_url,
        &cfg.entity_id,
        "bob",
        "viewer",
        now_epoch_secs() + 300,
    );
    assert!(matches!(
        manager.verify_acs_response(&BASE64_STD.encode(xml), &login.relay_state),
        Err(SamlError::SignatureVerificationFailed(_))
    ));
    for want_assertions_signed in [false, true] {
        manager
            .update_config(SamlSsoConfig {
                want_assertions_signed,
                ..cfg.clone()
            })
            .unwrap();
        let login = manager.start_login().unwrap();
        let signed = sign_response(&kp, &unsigned(&login.request_id));
        let identity = manager
            .verify_acs_response(&BASE64_STD.encode(signed), &login.relay_state)
            .unwrap();
        assert_eq!(identity.name_id, "bob");
    }
}

#[test]
fn signed_saml_response_requires_bound_destination_subject_audience_expiry_and_issuer() {
    let kp = load_idp_rsa_keypair();
    let cfg = SamlSsoConfig {
        enabled: true,
        idp_entity_id: Some("https://idp.example.com".into()),
        idp_sso_url: "https://idp.example.com/sso".into(),
        idp_cert_pem: Some(build_idp_cert_pem(&kp)),
        clock_skew_secs: 0,
        ..Default::default()
    };
    let manager = SamlSsoManager::new(cfg.clone());
    let now = now_epoch_secs();
    let acs = &cfg.acs_url;
    let aud = &cfg.entity_id;
    let expiry = format!(r#" NotOnOrAfter="{}""#, iso_utc(now + 300));
    let recipient = format!(r#" Recipient="{acs}""#);
    let destination = format!(r#" Destination="{acs}""#);
    let expired_subject = format!(r#" NotOnOrAfter="{}"{recipient}"#, iso_utc(now - 1));
    let audience = format!("<saml:Audience>{aud}</saml:Audience>");
    for (field, replacement, error) in [
        (destination.as_str(), "", "Destination"),
        (
            &destination,
            r#" Destination="https://wrong""#,
            "Destination",
        ),
        (
            r#" Method="urn:oasis:names:tc:SAML:2.0:cm:bearer""#,
            "",
            "bearer",
        ),
        (
            "urn:oasis:names:tc:SAML:2.0:cm:bearer",
            "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key",
            "bearer",
        ),
        (&recipient, "", "Recipient"),
        (&recipient, r#" Recipient="https://wrong""#, "Recipient"),
        (&recipient, &expired_subject, "expired"),
        (&audience, "", "Audience"),
        (
            &audience,
            "<saml:Audience>wrong</saml:Audience>",
            "Audience",
        ),
        (&expiry, "", "NotOnOrAfter"),
        (
            &expiry,
            &format!(r#" NotOnOrAfter="{}""#, iso_utc(now)),
            "expired",
        ),
        ("https://idp.example.com", "https://wrong", "Issuer"),
    ] {
        let login = manager.start_login().unwrap();
        let xml =
            build_unsigned_saml_response(&login.request_id, acs, aud, "bob", "viewer", now + 300);
        let changed = xml.replacen(field, replacement, 1);
        assert_ne!(xml, changed);
        // Sign each altered document so failure tests the binding, not digest integrity.
        let signed = sign_response(&kp, &changed);
        let err = manager
            .verify_acs_response(&BASE64_STD.encode(signed), &login.relay_state)
            .unwrap_err();
        assert!(
            matches!(&err, SamlError::InvalidResponse(msg) if msg.contains(error)),
            "{field}: {err}"
        );
    }
}

async fn start_enforced_mgmt() -> (String, Client, String, watch::Sender<bool>) {
    let broker = Broker::new(BrokerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        ..BrokerConfig::default()
    });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let auth_cfg = MgmtAuthConfig {
        enforce_auth: true,
        admin_username: "admin".to_string(),
        admin_password: "public".to_string(),
        ..MgmtAuthConfig::default()
    };
    let addr = serve_mgmt_with_config(Arc::clone(&broker), auth_cfg, "127.0.0.1:0", shutdown_rx)
        .await
        .unwrap();
    let base = format!("http://{addr}");
    let http = Client::new();
    let login: Value = http
        .post(format!("{base}/api/v5/login"))
        .json(&json!({ "username": "admin", "password": "public" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_jwt = login["token"].as_str().unwrap().to_string();
    (base, http, admin_jwt, shutdown_tx)
}

#[tokio::test]
async fn test_phase7b_saml2_metadata_redirect_xmldsig_and_enforcement() {
    let (base, http, admin_jwt, shutdown_tx) = start_enforced_mgmt().await;
    let kp = load_idp_rsa_keypair();
    let cert_pem = build_idp_cert_pem(&kp);
    let entity_id = "https://relayx.example.com/saml/metadata";
    let acs_url = format!("{base}/api/v5/sso/saml/acs");

    // Status initially reports saml_enabled=false, ldap_sso_enabled=false
    let st0: Value = http
        .get(format!("{base}/api/v5/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st0["saml_enabled"], false);
    assert_eq!(st0["ldap_sso_enabled"], false);

    // Configure SAML 2.0 via admin JWT
    let upd = http
        .put(format!("{base}/api/v5/sso/saml"))
        .bearer_auth(&admin_jwt)
        .json(&json!({
            "enabled": true,
            "entity_id": entity_id,
            "idp_sso_url": "https://idp.example.com/sso/redirect",
            "acs_url": acs_url,
            "idp_cert_pem": cert_pem,
            "role_attribute": "role",
            "default_role": "viewer",
            "role_mapping": { "iot-ops": "operator" },
            "want_assertions_signed": true,
            "clock_skew_secs": 30
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(upd.status().as_u16(), 200);
    let cfg_view: Value = upd.json().await.unwrap();
    assert_eq!(cfg_view["enabled"], true);
    assert_eq!(cfg_view["has_idp_cert"], true);

    // Public status now reports saml_enabled=true
    let st1: Value = http
        .get(format!("{base}/api/v5/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st1["saml_enabled"], true);

    // Public SP Metadata XML endpoint works without auth
    let meta_resp = http
        .get(format!("{base}/api/v5/sso/saml/metadata"))
        .send()
        .await
        .unwrap();
    assert_eq!(meta_resp.status().as_u16(), 200);
    let meta_xml = meta_resp.text().await.unwrap();
    assert!(meta_xml.contains("EntityDescriptor"));
    assert!(meta_xml.contains(entity_id));
    assert!(meta_xml.contains(&acs_url));

    verify_saml_login_and_acs_cases(&base, &http, &kp, entity_id, &acs_url).await;
    let _ = shutdown_tx.send(true);
}

fn handoff_code<'a>(response: &'a reqwest::Response, provider: &str) -> &'a str {
    assert_eq!(response.status(), 303);
    let location = response.headers()["location"].to_str().unwrap();
    location
        .strip_prefix("/#sso-callback?code=")
        .unwrap()
        .strip_suffix(&format!("&provider={provider}"))
        .unwrap()
}

async fn verify_browser_exchange(
    base: &str,
    http: &Client,
    response: reqwest::Response,
    provider: &str,
    subject: &str,
) {
    let code = handoff_code(&response, provider);
    assert!(URL_SAFE_NO_PAD.decode(code).is_ok());
    let exchange = || {
        http.post(format!("{base}/api/v5/sso/exchange"))
            .json(&json!({"code":code}))
    };
    let result = exchange().send().await.unwrap();
    assert_eq!(result.status(), 200);
    let cookie = common::session_cookie(&result, false);
    let session: Value = result.json().await.unwrap();
    assert_eq!(session["provider"], provider);
    assert_eq!(session["subject"], subject);
    assert_eq!(session["role"], "operator");
    assert!(session["version"].is_string());
    assert!(session.get("token").is_none());
    let jwt = cookie.strip_prefix("relayx_session=").unwrap();
    assert_eq!(
        http.get(format!("{base}/api/v5/clients"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(!code.contains(jwt));
    assert_eq!(
        http.get(format!("{base}/api/v5/clients"))
            .bearer_auth(jwt)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_invalid_exchange(exchange()).await;
}

async fn assert_invalid_exchange(request: reqwest::RequestBuilder) {
    let replay = request.send().await.unwrap();
    assert_eq!(replay.status(), 401);
    assert_eq!(
        replay.json::<Value>().await.unwrap()["code"],
        "INVALID_SSO_CODE"
    );
}

fn browser_client() -> Client {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn oidc_token(nonce: &Value) -> String {
    relayx_common::jwt::sign_hs256(
        &json!({
            "iss":"https://idp.example","aud":"relayx","sub":"alice","role":"operator",
            "nonce":nonce,"exp":now_epoch_secs()+300
        }),
        b"oidc-test-signing-secret",
    )
    .unwrap()
}

async fn wait_for_cluster(mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("cluster did not converge");
}

async fn wait_for_claims(node: &MgmtState, prefix: &str, count: usize) {
    wait_for_cluster(|| {
        node.broker
            .cluster
            .list_replicated_revoked_jtis()
            .iter()
            .filter(|(jti, _)| jti.starts_with(prefix))
            .count()
            == count
    })
    .await;
}

async fn sso_cluster(rx: watch::Receiver<bool>) -> [Arc<MgmtState>; 3] {
    let mut cfg = BrokerConfig::default();
    cfg.cluster.enabled = true;
    cfg.cluster.bind_addr = "127.0.0.1:0".into();
    cfg.cluster.node_id = "sso-core@127.0.0.1".into();
    cfg.cluster.role = NodeRole::Core;
    let core = Broker::new(cfg.clone());
    let seed = core.cluster.start(rx.clone()).await.unwrap();
    cfg.cluster.role = NodeRole::Replicant;
    cfg.cluster.node_id = "sso-rep@127.0.0.1".into();
    cfg.cluster.seeds = vec![seed.to_string()];
    let rep = Broker::new(cfg);
    rep.cluster.start(rx).await.unwrap();
    wait_for_cluster(|| {
        core.cluster.connected_peer_count() == 1 && rep.cluster.connected_peer_count() == 1
    })
    .await;
    let shared = MgmtAuthConfig {
        enforce_auth: true,
        jwt_secret: "cluster-sso-test-secret".into(),
        ..Default::default()
    };
    [
        MgmtState::new(core, shared.clone()),
        MgmtState::new(rep, shared.clone()),
        MgmtState::new(
            Broker::new(BrokerConfig::default()),
            MgmtAuthConfig {
                jwt_secret: "wrong-sso-secret".into(),
                ..shared
            },
        ),
    ]
}

async fn serve_sso_node(state: &Arc<MgmtState>, rx: watch::Receiver<bool>) -> String {
    let addr = serve_mgmt_with_state(state.clone(), "127.0.0.1:0", rx)
        .await
        .unwrap();
    format!("http://{addr}")
}

#[tokio::test]
async fn non_sticky_sso_consumes_state_and_handoff_across_replicas() {
    let (shutdown, rx) = watch::channel(false);
    let [core, rep, wrong] = sso_cluster(rx.clone()).await;
    let a = serve_sso_node(&core, rx.clone()).await;
    let b = serve_sso_node(&rep, rx.clone()).await;
    let other = serve_sso_node(&wrong, rx).await;
    let http = browser_client();
    let kp = load_idp_rsa_keypair();
    let entity = "https://relayx.example.com/saml/metadata";
    let acs = format!("{b}/api/v5/sso/saml/acs");
    let saml = SamlSsoConfig {
        enabled: true,
        entity_id: entity.into(),
        idp_sso_url: "https://idp.example.com/login".into(),
        acs_url: acs.clone(),
        idp_cert_pem: Some(build_idp_cert_pem(&kp)),
        role_mapping: [("iot-ops".into(), "operator".into())].into(),
        ..Default::default()
    };
    for node in [&core, &rep, &wrong] {
        node.saml.update_config(saml.clone()).unwrap();
        node.sso
            .update_config(relayx_mgmt::OidcSsoConfig {
                enabled: true,
                issuer: "https://idp.example".into(),
                client_id: "relayx".into(),
                hs256_secret: Some("oidc-test-signing-secret".into()),
                ..Default::default()
            })
            .unwrap();
    }
    let login: Value = http
        .get(format!("{a}/api/v5/sso/oidc/login"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (id, relay) = start_saml_login_pair(&a, &http).await;
    assert_eq!(relay.len(), 71);
    assert!(relay.is_ascii());
    assert_eq!(core.sso.config_view().pending_states, 0);
    assert_eq!(core.saml.config_view().pending_states, 0);
    let xml = build_signed_saml_response(
        &kp,
        &id,
        &acs,
        entity,
        "alice@corp.io",
        "iot-ops",
        now_epoch_secs() + 300,
    );
    let oidc = [
        ("state", login["state"].as_str().unwrap().to_owned()),
        ("id_token", oidc_token(&login["nonce"])),
    ];
    let saml = [
        ("RelayState", relay),
        ("SAMLResponse", BASE64_STD.encode(xml)),
    ];
    for (provider, path, form, subject, prefix) in [
        ("oidc", "oidc/callback", oidc, "alice", "sso_oidc:"),
        ("saml", "saml/acs", saml, "alice@corp.io", "sso_saml:"),
    ] {
        let submit = |base: &str| http.post(format!("{base}/api/v5/sso/{path}")).form(&form);
        assert_eq!(submit(&other).send().await.unwrap().status(), 401);
        let response = submit(&b)
            .header("accept", "text/html")
            .send()
            .await
            .unwrap();
        let code = handoff_code(&response, provider).to_owned();
        assert_eq!(submit(&b).send().await.unwrap().status(), 401);
        wait_for_claims(&core, prefix, 1).await;
        assert_eq!(submit(&a).send().await.unwrap().status(), 401);
        let exchange = |base: &str| {
            http.post(format!("{base}/api/v5/sso/exchange"))
                .json(&json!({"code":code}))
        };
        assert_invalid_exchange(exchange(&other)).await;
        verify_browser_exchange(&a, &http, response, provider, subject).await;
        let expected = if provider == "oidc" { 1 } else { 2 };
        wait_for_claims(&rep, "ssox:", expected).await;
        assert_invalid_exchange(exchange(&b)).await;
    }
    shutdown.send(true).unwrap();
}

#[tokio::test]
async fn browser_oidc_code_and_form_post() {
    let (base, _, admin, shutdown) = start_enforced_mgmt().await;
    let http = browser_client();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/token", listener.local_addr().unwrap());
    let callback = format!("{base}/api/v5/sso/oidc/callback");
    let config = json!({
        "enabled":true,"issuer":"https://idp.example","client_id":"relayx",
        "hs256_secret":"oidc-test-signing-secret","redirect_uri":callback,
        "token_endpoint":endpoint,"client_secret":"secret +&"
    });
    let view: Value = http
        .put(format!("{base}/api/v5/sso"))
        .bearer_auth(admin)
        .json(&config)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(view["has_client_secret"], true);
    assert!(view.get("client_secret").is_none());
    let login = || http.get(format!("{base}/api/v5/sso/oidc/login"));
    let start: Value = login().send().await.unwrap().json().await.unwrap();
    let token = oidc_token(&start["nonce"]);
    let redirect_uri = callback.clone();
    let app = axum::Router::new().route("/token",axum::routing::post(
        move |axum::Form(form): axum::Form<std::collections::HashMap<String,String>>| async move {
            assert_eq!(form["grant_type"],"authorization_code");
            assert_eq!(form["code"],"code +&");
            assert_eq!(form["client_id"],"relayx");
            assert_eq!(form["client_secret"],"secret +&");
            assert_eq!(form["redirect_uri"],redirect_uri);
            axum::Json(json!({"id_token":token}))
        }
    ));
    let mock = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let response = http
        .get(&callback)
        .query(&[
            ("code", "code +&"),
            ("error", ""),
            ("state", start["state"].as_str().unwrap()),
        ])
        .send()
        .await
        .unwrap();
    verify_browser_exchange(&base, &http, response, "oidc", "alice").await;
    mock.abort();
    for accept in ["text/html, */*;q=0.8", "application/json"] {
        let start: Value = login().send().await.unwrap().json().await.unwrap();
        let response = http
            .post(&callback)
            .header("accept", accept)
            .form(&[
                ("state", start["state"].as_str().unwrap()),
                ("id_token", &oidc_token(&start["nonce"])),
            ])
            .send()
            .await
            .unwrap();
        if accept.starts_with("text/html") {
            verify_browser_exchange(&base, &http, response, "oidc", "alice").await;
        } else {
            assert_eq!(response.status(), 200);
            assert!(response.json::<Value>().await.unwrap()["token"].is_string());
        }
    }
    for query in [
        "error=access_denied&error_description=private",
        "state=invalid&code=private",
    ] {
        let response = http
            .get(format!("{callback}?{query}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 303);
        let location = response.headers()["location"].to_str().unwrap();
        assert!(location.starts_with("/#login?sso_error="));
        assert!(!location.contains("private"));
    }
    let _ = shutdown.send(true);
}

#[tokio::test]
async fn oidc_failures_are_audited_without_leaking_details_in_redirects() {
    let (base, _, admin, shutdown) = start_enforced_mgmt().await;
    let http = browser_client();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new()
        .route(
            "/denied",
            axum::routing::post(|| async { (axum::http::StatusCode::FORBIDDEN, "private") }),
        )
        .route("/malformed", axum::routing::post(|| async { "private" }));
    let mock = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let callback = format!("{base}/api/v5/sso/oidc/callback");
    for path in [None, Some("denied"), Some("malformed")] {
        http.put(format!("{base}/api/v5/sso"))
            .bearer_auth(&admin)
            .json(&json!({
                "enabled":true,"issuer":"https://idp.example","client_id":"relayx",
                "token_endpoint":path.map(|p| format!("{endpoint}/{p}"))
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let login: Value = http
            .get(format!("{base}/api/v5/sso/oidc/login"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let response = http
            .get(&callback)
            .query(&[
                ("code", "private"),
                ("state", login["state"].as_str().unwrap()),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 303);
        let location = response.headers()["location"].to_str().unwrap();
        assert!(location.starts_with("/#login?sso_error="));
        assert!(
            !location.contains("token_endpoint")
                && !location.contains("private")
                && !location.contains("403")
        );
    }
    for request in [
        http.get(&callback)
            .query(&[("error", "access_denied"), ("error_description", "private")]),
        http.post(&callback).form(&[
            ("error", "login_required"),
            ("error_description", "private"),
        ]),
    ] {
        let response = request.header("accept", "text/html").send().await.unwrap();
        assert_eq!(response.status(), 303);
        let location = response.headers()["location"].to_str().unwrap();
        assert!(
            !location.contains("private")
                && !location.contains("access_denied")
                && !location.contains("login_required")
        );
    }
    let audit = http
        .get(format!("{base}/api/v5/audit?action=sso.oidc.callback"))
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for reason in [
        "missing token_endpoint",
        "HTTP 403",
        "invalid token_endpoint JSON",
        "access_denied",
        "login_required",
    ] {
        assert!(audit.contains(reason), "{reason} missing from {audit}");
    }
    assert!(!audit.contains("private"));
    mock.abort();
    let _ = shutdown.send(true);
}

async fn verify_saml_browser(base: &str, kp: &RsaKeyPair, entity_id: &str, acs_url: &str) {
    let http = browser_client();
    let (id, relay) = start_saml_login_pair(base, &http).await;
    let xml = build_signed_saml_response(
        kp,
        &id,
        acs_url,
        entity_id,
        "alice@corp.io",
        "iot-ops",
        now_epoch_secs() + 300,
    );
    let form = [
        ("SAMLResponse", BASE64_STD.encode(xml)),
        ("RelayState", relay),
    ];
    let submit = || {
        http.post(acs_url)
            .header("accept", "text/html,application/xhtml+xml,*/*;q=0.8")
            .form(&form)
    };
    verify_browser_exchange(
        base,
        &http,
        submit().send().await.unwrap(),
        "saml",
        "alice@corp.io",
    )
    .await;
    let json = http
        .post(acs_url)
        .header("accept", "text/html")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(json.status(), 400);
    let preferred = http
        .post(acs_url)
        .header("accept", "application/json, text/html;q=0.2")
        .form(&form)
        .send()
        .await
        .unwrap();
    assert_eq!(preferred.status(), 401);
    let replay = submit().send().await.unwrap();
    assert_eq!(replay.status(), 303);
    assert!(replay.headers()["location"]
        .to_str()
        .unwrap()
        .starts_with("/#login?sso_error="));
}

async fn verify_saml_login_and_acs_cases(
    base: &str,
    http: &Client,
    kp: &RsaKeyPair,
    entity_id: &str,
    acs_url: &str,
) {
    verify_saml_browser(base, kp, entity_id, acs_url).await;
    // 1. Initiate SAML login and verify raw-deflated base64url SAMLRequest roundtrip
    let start: Value = http
        .get(format!("{base}/api/v5/sso/saml/login"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let redirect_url = start["redirect_url"].as_str().unwrap();
    let relay_state = start["relay_state"].as_str().unwrap();
    let request_id = start["request_id"].as_str().unwrap();

    let saml_req_b64 = redirect_url
        .split("SAMLRequest=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let deflated = URL_SAFE_NO_PAD.decode(saml_req_b64).unwrap();
    let mut inflated = String::new();
    DeflateDecoder::new(deflated.as_slice())
        .read_to_string(&mut inflated)
        .unwrap();
    assert!(inflated.contains("AuthnRequest"));
    assert!(inflated.contains(request_id));
    assert!(inflated.contains(entity_id));

    // 2. Valid signed assertion via standard application/x-www-form-urlencoded POST
    let xml = build_signed_saml_response(
        kp,
        request_id,
        acs_url,
        entity_id,
        "alice@corp.io",
        "iot-ops",
        now_epoch_secs() + 300,
    );
    let saml_b64 = BASE64_STD.encode(xml.as_bytes());
    let acs_resp = http
        .post(format!("{base}/api/v5/sso/saml/acs"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "SAMLResponse={}&RelayState={}",
            relayx_common::url::percent_encode_segment(&saml_b64),
            relayx_common::url::percent_encode_segment(relay_state)
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(acs_resp.status().as_u16(), 200);
    let acs_json: Value = acs_resp.json().await.unwrap();
    assert_eq!(acs_json["provider"], "saml");
    assert_eq!(acs_json["username"], "alice@corp.io");
    assert_eq!(acs_json["role"], "operator");
    let sso_jwt = acs_json["token"].as_str().unwrap();

    // Verify minted Operator JWT accesses operational endpoints but is denied Admin config mutation
    assert_eq!(
        http.get(format!("{base}/api/v5/clients"))
            .bearer_auth(sso_jwt)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        http.put(format!("{base}/api/v5/configs"))
            .bearer_auth(sso_jwt)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );

    // 3. Replaying the exact same RelayState MUST fail with 401
    let replay = http
        .post(format!("{base}/api/v5/sso/saml/acs"))
        .header("accept", "application/json, text/html;q=0.1")
        .json(&json!({ "saml_response": saml_b64, "relay_state": relay_state }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status().as_u16(), 401);

    verify_saml_negative_security_cases(base, http, kp, entity_id, acs_url).await;
}

async fn verify_saml_negative_security_cases(
    base: &str,
    http: &Client,
    kp: &RsaKeyPair,
    entity_id: &str,
    acs_url: &str,
) {
    // A. Tampered role inside signed assertion -> 401 XMLDSig digest failure
    let s1: Value = http
        .get(format!("{base}/api/v5/sso/saml/login"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tampered = build_signed_saml_response(
        kp,
        s1["request_id"].as_str().unwrap(),
        acs_url,
        entity_id,
        "mallory@corp.io",
        "viewer",
        now_epoch_secs() + 300,
    )
    .replace("viewer", "administrator");
    let r1 = http
        .post(format!("{base}/api/v5/sso/saml/acs"))
        .json(&json!({
            "saml_response": BASE64_STD.encode(tampered.as_bytes()),
            "relay_state": s1["relay_state"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status().as_u16(), 401);

    // B. Expired NotOnOrAfter -> 401
    let s2: Value = http
        .get(format!("{base}/api/v5/sso/saml/login"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let expired = build_signed_saml_response(
        kp,
        s2["request_id"].as_str().unwrap(),
        acs_url,
        entity_id,
        "alice@corp.io",
        "viewer",
        now_epoch_secs().saturating_sub(600),
    );
    let r2 = http
        .post(format!("{base}/api/v5/sso/saml/acs"))
        .json(&json!({
            "saml_response": BASE64_STD.encode(expired.as_bytes()),
            "relay_state": s2["relay_state"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status().as_u16(), 401);

    // C. XXE DOCTYPE declaration -> 401
    let s3: Value = http
        .get(format!("{base}/api/v5/sso/saml/login"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let xxe = r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><samlp:Response/>"#;
    let r3 = http
        .post(format!("{base}/api/v5/sso/saml/acs"))
        .json(&json!({
            "saml_response": BASE64_STD.encode(xxe.as_bytes()),
            "relay_state": s3["relay_state"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status().as_u16(), 401);
}

// ----------------------------------------------------------------------------
// Mock LDAP v3 TCP Server & Direct LDAP SSO End-to-End Tests
// ----------------------------------------------------------------------------

fn encode_ber(tag: Tag) -> Vec<u8> {
    let mut buf = BytesMut::new();
    ber_write::encode_into(&mut buf, tag.into_structure()).unwrap();
    buf.to_vec()
}

fn ldap_res_pdu(msg_id: i64, op_id: u64, code: i64) -> Vec<u8> {
    encode_ber(Tag::Sequence(Sequence {
        inner: vec![
            Tag::Integer(Integer {
                inner: msg_id,
                ..Default::default()
            }),
            Tag::Sequence(Sequence {
                id: op_id,
                class: TagClass::Application,
                inner: vec![
                    Tag::Enumerated(Enumerated {
                        inner: code,
                        ..Default::default()
                    }),
                    Tag::OctetString(OctetString {
                        inner: Vec::new(),
                        ..Default::default()
                    }),
                    Tag::OctetString(OctetString {
                        inner: Vec::new(),
                        ..Default::default()
                    }),
                ],
            }),
        ],
        ..Default::default()
    }))
}

fn ldap_entry_pdu(msg_id: i64, dn: &str, group_dn: &str) -> Vec<u8> {
    encode_ber(Tag::Sequence(Sequence {
        inner: vec![
            Tag::Integer(Integer {
                inner: msg_id,
                ..Default::default()
            }),
            Tag::Sequence(Sequence {
                id: 4,
                class: TagClass::Application,
                inner: vec![
                    Tag::OctetString(OctetString {
                        inner: dn.as_bytes().to_vec(),
                        ..Default::default()
                    }),
                    Tag::Sequence(Sequence {
                        inner: vec![Tag::Sequence(Sequence {
                            inner: vec![
                                Tag::OctetString(OctetString {
                                    inner: b"memberOf".to_vec(),
                                    ..Default::default()
                                }),
                                Tag::Set(Set {
                                    inner: vec![Tag::OctetString(OctetString {
                                        inner: group_dn.as_bytes().to_vec(),
                                        ..Default::default()
                                    })],
                                    ..Default::default()
                                }),
                            ],
                            ..Default::default()
                        })],
                        ..Default::default()
                    }),
                ],
            }),
        ],
        ..Default::default()
    }))
}

fn collect_strings(tag: &StructureTag, out: &mut String) {
    match &tag.payload {
        PL::P(b) => {
            out.push_str(&String::from_utf8_lossy(b));
            out.push(' ');
        }
        PL::C(items) => {
            for item in items {
                collect_strings(item, out);
            }
        }
    }
}

async fn handle_mock_ldap_conn(mut stream: tokio::net::TcpStream) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let msg = loop {
            if !buf.is_empty() {
                if let Ok((rest, tag)) = parse_tag(&buf) {
                    let consumed = buf.len() - rest.len();
                    buf.drain(..consumed);
                    break Some(tag);
                }
            }
            let Ok(n) = stream.read(&mut chunk).await else {
                break None;
            };
            if n == 0 {
                break None;
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let Some(tag) = msg else { break };
        let PL::C(children) = tag.payload else { break };
        if children.len() < 2 {
            break;
        }
        let PL::P(id_bytes) = &children[0].payload else {
            break;
        };
        let msg_id = parse_uint(id_bytes).map(|(_, v)| v).unwrap_or(1) as i64;
        let op = &children[1];
        match op.id {
            0 => {
                // BindRequest: verify either service account or alice
                let mut text = String::new();
                collect_strings(op, &mut text);
                let ok = (text.contains("cn=svc,dc=corp,dc=io") && text.contains("svc-secret"))
                    || (text.contains("uid=alice,ou=users,dc=corp,dc=io")
                        && text.contains("alice-pass"));
                let rc = if ok { 0 } else { 49 };
                let _ = stream.write_all(&ldap_res_pdu(msg_id, 1, rc)).await;
            }
            3 => {
                // The fourth field of the RFC 4511 SearchRequest is sizeLimit.
                let PL::C(fields) = &op.payload else {
                    panic!("malformed search")
                };
                assert!(matches!(&fields[3].payload, PL::P(bytes) if bytes == &[2]));
                let mut text = String::new();
                collect_strings(op, &mut text);
                if text.contains("alice") {
                    let _ = stream
                        .write_all(&ldap_entry_pdu(
                            msg_id,
                            "uid=alice,ou=users,dc=corp,dc=io",
                            "cn=relayx-admins,ou=groups,dc=corp,dc=io",
                        ))
                        .await;
                }
                if text.contains("alice-ambiguous") {
                    stream
                        .write_all(&ldap_entry_pdu(
                            msg_id,
                            "uid=second,ou=users,dc=corp,dc=io",
                            "cn=others",
                        ))
                        .await
                        .unwrap();
                }
                let _ = stream.write_all(&ldap_res_pdu(msg_id, 5, 0)).await;
            }
            2 => break, // UnbindRequest
            _ => break,
        }
    }
}

async fn start_mock_ldap_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(handle_mock_ldap_conn(stream));
        }
    });
    addr
}

#[tokio::test]
async fn test_phase7b_direct_ldap_sso_login_and_rbac() {
    let ldap_addr = start_mock_ldap_server().await;
    let (base, http, admin_jwt, shutdown_tx) = start_enforced_mgmt().await;

    // Configure Direct LDAP SSO
    let upd = http
        .put(format!("{base}/api/v5/sso/ldap"))
        .bearer_auth(&admin_jwt)
        .json(&json!({
            "enabled": true,
            "server": ldap_addr.to_string(),
            "bind_dn": "cn=svc,dc=corp,dc=io",
            "bind_password": "svc-secret",
            "base_dn": "ou=users,dc=corp,dc=io",
            "filter": "(uid=${username})",
            "group_attribute": "memberOf",
            "role_mapping": { "relayx-admins": "administrator" },
            "default_role": "viewer",
            "timeout_ms": 3000
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(upd.status().as_u16(), 200);
    let view: Value = upd.json().await.unwrap();
    assert_eq!(view["enabled"], true);
    assert_eq!(view["has_bind_password"], true);
    assert!(view.get("bind_password").is_none());

    // Public status reflects ldap_sso_enabled=true
    let st: Value = http
        .get(format!("{base}/api/v5/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st["ldap_sso_enabled"], true);

    let ambiguous = http
        .post(format!("{base}/api/v5/sso/ldap/login"))
        .json(&json!({"username":"alice-ambiguous","password":"alice-pass"}))
        .send()
        .await
        .unwrap();
    assert_eq!(ambiguous.status(), 401);

    // Valid LDAP login mints administrator Dashboard JWT
    let login_ok = http
        .post(format!("{base}/api/v5/sso/ldap/login"))
        .json(&json!({ "username": "alice", "password": "alice-pass" }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_ok.status().as_u16(), 200);
    let cookie = common::session_cookie(&login_ok, false);
    let ok_json: Value = login_ok.json().await.unwrap();
    assert_eq!(ok_json["provider"], "ldap");
    assert_eq!(ok_json["username"], "alice");
    assert_eq!(ok_json["role"], "administrator");
    assert_eq!(ok_json["dn"], "uid=alice,ou=users,dc=corp,dc=io");
    let ldap_jwt = ok_json["token"].as_str().unwrap();
    assert_eq!(cookie, format!("relayx_session={ldap_jwt}"));

    // Minted Administrator JWT can read protected configs
    assert_eq!(
        http.get(format!("{base}/api/v5/configs"))
            .bearer_auth(ldap_jwt)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // Wrong password and empty password rejected with 401
    for (u, p) in [("alice", "wrong"), ("alice", ""), ("unknown", "pass")] {
        let bad = http
            .post(format!("{base}/api/v5/sso/ldap/login"))
            .json(&json!({ "username": u, "password": p }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status().as_u16(), 401, "expected 401 for user={u}");
    }

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_phase7c_psk_a2a_and_extsub_endpoints() {
    let (base, http, admin_jwt, shutdown_tx) = start_enforced_mgmt().await;
    verify_psk_rest_api(&base, &http, &admin_jwt).await;
    verify_a2a_rest_api(&base, &http, &admin_jwt).await;
    verify_extsub_rest_api(&base, &http, &admin_jwt).await;
    verify_cluster_bpapi_capabilities(&base, &http, &admin_jwt).await;
    let _ = shutdown_tx.send(true);
}

async fn verify_cluster_bpapi_capabilities(base: &str, http: &Client, jwt: &str) {
    for path in ["/api/v5/cluster", "/api/v5/cluster/raft"] {
        let resp: Value = http
            .get(format!("{base}{path}"))
            .bearer_auth(jwt)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp["protocol_version"], 2, "path={path}");
        assert_eq!(
            resp["capabilities"]["active_protocol_version"], 2,
            "path={path}"
        );
        let names = resp["capabilities"]["active_capability_names"]
            .as_array()
            .expect("active_capability_names array");
        assert!(
            names.iter().any(|v| v == "ROLLING_UPGRADE"),
            "missing ROLLING_UPGRADE in {path}"
        );
    }
}

async fn verify_psk_rest_api(base: &str, http: &Client, jwt: &str) {
    let up = http
        .post(format!("{base}/api/v5/psk"))
        .bearer_auth(jwt)
        .json(&json!({ "id": "nbiot-01", "secret_hex": "00112233445566778899aabbccddeeff" }))
        .send()
        .await
        .unwrap();
    assert_eq!(up.status().as_u16(), 201);
    let view: Value = up.json().await.unwrap();
    assert_eq!(view["id"], "nbiot-01");
    assert_eq!(view["secret_len"], 16);
    assert!(view.get("secret").is_none());

    let reloaded: Value = http
        .post(format!("{base}/api/v5/psk/reload"))
        .bearer_auth(jwt)
        .json(&json!({ "csv": "devA:secretA\ndevB:hex:deadbeef\n" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reloaded["reloaded"], 2);

    let list: Value = http
        .get(format!("{base}/api/v5/psk"))
        .bearer_auth(jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["meta"]["count"], 2);

    assert_eq!(
        http.delete(format!("{base}/api/v5/psk/devA"))
            .bearer_auth(jwt)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        204
    );
}

async fn verify_a2a_rest_api(base: &str, http: &Client, jwt: &str) {
    let reg = http
        .post(format!("{base}/api/v5/a2a/agents"))
        .bearer_auth(jwt)
        .json(&json!({
            "agent_id": "planner-1",
            "namespace": "factory",
            "name": "Factory Planner",
            "capabilities": ["mqtt-rpc", "planning"],
            "skills": [{ "id": "schedule", "name": "Schedule", "tags": ["ops"] }],
            "ttl_secs": 120
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status().as_u16(), 201);

    let disc: Value = http
        .get(format!(
            "{base}/api/v5/a2a/discover?namespace=factory&capability=planning&skill=schedule"
        ))
        .bearer_auth(jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(disc["meta"]["count"], 1);
    assert_eq!(disc["data"][0]["agent_id"], "planner-1");

    let hb = http
        .post(format!("{base}/api/v5/a2a/agents/planner-1/heartbeat"))
        .bearer_auth(jwt)
        .json(&json!({ "namespace": "factory", "ttl_secs": 240 }))
        .send()
        .await
        .unwrap();
    assert_eq!(hb.status().as_u16(), 200);
    let hb_json: Value = hb.json().await.unwrap();
    assert_eq!(hb_json["ttl_secs"], 240);

    assert_eq!(
        http.delete(format!(
            "{base}/api/v5/a2a/agents/planner-1?namespace=factory"
        ))
        .bearer_auth(jwt)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16(),
        204
    );
}

async fn verify_extsub_rest_api(base: &str, http: &Client, jwt: &str) {
    let created = http
        .post(format!("{base}/api/v5/extsub"))
        .bearer_auth(jwt)
        .json(&json!({
            "name": "kafka-orders",
            "source_type": "kafka",
            "remote_endpoint": "127.0.0.1:9092",
            "remote_topic": "orders",
            "local_topic_prefix": "ext/orders/",
            "qos": 1,
            "enabled": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);
    let v0: Value = created.json().await.unwrap();
    assert_eq!(v0["status"], "running");

    let stopped: Value = http
        .post(format!("{base}/api/v5/extsub/kafka-orders/stop"))
        .bearer_auth(jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stopped["status"], "stopped");

    let updated: Value = http
        .put(format!("{base}/api/v5/extsub/kafka-orders"))
        .bearer_auth(jwt)
        .json(&json!({ "qos": 2 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated["spec"]["qos"], 2);

    let started: Value = http
        .post(format!("{base}/api/v5/extsub/kafka-orders/start"))
        .bearer_auth(jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(started["status"], "running");

    assert_eq!(
        http.delete(format!("{base}/api/v5/extsub/kafka-orders"))
            .bearer_auth(jwt)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        204
    );
}

#[tokio::test]
async fn test_saml_rejects_xml_signature_wrapping_xsw() {
    let (base, http, admin_jwt, shutdown_tx) = start_enforced_mgmt().await;
    let kp = load_idp_rsa_keypair();
    let cert_pem = build_idp_cert_pem(&kp);
    let entity_id = "https://relayx.example.com/saml/metadata";
    let acs_url = format!("{base}/api/v5/sso/saml/acs");

    let upd = http
        .put(format!("{base}/api/v5/sso/saml"))
        .bearer_auth(&admin_jwt)
        .json(&json!({
            "enabled": true,
            "entity_id": entity_id,
            "idp_sso_url": "https://idp.example.com/sso/redirect",
            "acs_url": acs_url,
            "idp_cert_pem": cert_pem,
            "role_attribute": "role",
            "default_role": "viewer",
            "want_assertions_signed": true,
            "clock_skew_secs": 30
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(upd.status().as_u16(), 200);

    // Helper: start login and extract (request_id, relay_state)
    let now = now_epoch_secs();
    let nb = iso_utc(now.saturating_sub(30));
    let na = iso_utc(now + 300);
    let inst = iso_utc(now);

    // XSW #1: Forged unsigned top-level <Assertion> (admin) + real signed <Assertion> wrapped in <Extensions>
    let (req1, rs1) = start_saml_login_pair(&base, &http).await;
    let legit_xml =
        build_signed_saml_response(&kp, &req1, &acs_url, entity_id, "bob", "viewer", now + 300);
    let signed_assertion = extract_assertion_slice(&legit_xml);
    let forged_admin = build_unsigned_forged_assertion(
        "_forged_admin_01",
        &req1,
        &acs_url,
        entity_id,
        &inst,
        &nb,
        &na,
    );
    let xsw1 = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="{acs_url}" ID="_resp_xsw1" InResponseTo="{req1}" IssueInstant="{inst}" Version="2.0"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><samlp:Extensions>{signed_assertion}</samlp:Extensions>{forged_admin}</samlp:Response>"#
    );
    assert_eq!(post_saml_acs(&base, &http, &xsw1, &rs1).await, 401);

    // XSW #2: Two sibling top-level <Assertion> elements (forged unsigned admin + real signed viewer)
    let (req2, rs2) = start_saml_login_pair(&base, &http).await;
    let legit2 =
        build_signed_saml_response(&kp, &req2, &acs_url, entity_id, "bob", "viewer", now + 300);
    let signed_a2 = extract_assertion_slice(&legit2);
    let forged2 = build_unsigned_forged_assertion(
        "_forged_admin_02",
        &req2,
        &acs_url,
        entity_id,
        &inst,
        &nb,
        &na,
    );
    let xsw2 = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="{acs_url}" ID="_resp_xsw2" InResponseTo="{req2}" IssueInstant="{inst}" Version="2.0"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{forged2}{signed_a2}</samlp:Response>"#
    );
    assert_eq!(post_saml_acs(&base, &http, &xsw2, &rs2).await, 401);

    // XSW #3: Duplicate ID attribute collision (_assert_test_01) inside <Extensions>
    let (req3, rs3) = start_saml_login_pair(&base, &http).await;
    let legit3 =
        build_signed_saml_response(&kp, &req3, &acs_url, entity_id, "bob", "viewer", now + 300);
    let xsw3 = legit3.replacen(
        "<saml:Assertion",
        r#"<samlp:Extensions><Dummy ID="_assert_test_01"/></samlp:Extensions><saml:Assertion"#,
        1,
    );
    assert_eq!(post_saml_acs(&base, &http, &xsw3, &rs3).await, 401);

    // XSW #4: Assertion-level ds:Signature referencing a different non-assertion element ID
    let (req4, rs4) = start_saml_login_pair(&base, &http).await;
    let legit4 =
        build_signed_saml_response(&kp, &req4, &acs_url, entity_id, "bob", "viewer", now + 300);
    let xsw4 = legit4.replacen(r#"ID="_assert_test_01""#, r#"ID="_different_id""#, 1);
    assert_eq!(post_saml_acs(&base, &http, &xsw4, &rs4).await, 401);

    // CVE-2017-11427 XML comment/PI truncation + InResponseTo shadowing regression checks
    verify_saml_comment_and_irt_hardening(&base, &http, &kp, &acs_url, entity_id, now).await;

    // Control: legitimate single top-level signed assertion still succeeds (200 OK)
    let (req5, rs5) = start_saml_login_pair(&base, &http).await;
    let legit5 =
        build_signed_saml_response(&kp, &req5, &acs_url, entity_id, "bob", "viewer", now + 300);
    assert_eq!(post_saml_acs(&base, &http, &legit5, &rs5).await, 200);

    let _ = shutdown_tx.send(true);
}

async fn verify_saml_comment_and_irt_hardening(
    base: &str,
    http: &Client,
    kp: &RsaKeyPair,
    acs_url: &str,
    entity_id: &str,
    now: u64,
) {
    // CVE-2017-11427 #1: XML comment injected inside validly signed <saml:NameID> after signing
    // (C14N strips comments so signature would still verify without comment rejection!)
    let (req_c1, rs_c1) = start_saml_login_pair(base, http).await;
    let signed_c1 = build_signed_saml_response(
        kp,
        &req_c1,
        acs_url,
        entity_id,
        "admin@evil.com",
        "viewer",
        now + 300,
    );
    let comment_nameid = signed_c1.replacen(
        "<saml:NameID>admin@evil.com</saml:NameID>",
        "<saml:NameID>admin<!--x-->@evil.com</saml:NameID>",
        1,
    );
    assert_eq!(
        post_saml_acs(base, http, &comment_nameid, &rs_c1).await,
        401
    );

    // CVE-2017-11427 #2: XML comment injected inside validly signed <saml:AttributeValue> after signing
    let (req_c2, rs_c2) = start_saml_login_pair(base, http).await;
    let signed_c2 = build_signed_saml_response(
        kp,
        &req_c2,
        acs_url,
        entity_id,
        "bob",
        "administrator_guest",
        now + 300,
    );
    let comment_attr = signed_c2.replacen(
        "<saml:AttributeValue>administrator_guest</saml:AttributeValue>",
        "<saml:AttributeValue>administrator<!--x-->_guest</saml:AttributeValue>",
        1,
    );
    assert_eq!(post_saml_acs(base, http, &comment_attr, &rs_c2).await, 401);

    // CVE-2017-11427 #3: XML Processing Instruction injected inside signed <saml:NameID>
    let (req_c3, rs_c3) = start_saml_login_pair(base, http).await;
    let signed_c3 = build_signed_saml_response(
        kp,
        &req_c3,
        acs_url,
        entity_id,
        "admin@evil.com",
        "viewer",
        now + 300,
    );
    let pi_nameid = signed_c3.replacen(
        "<saml:NameID>admin@evil.com</saml:NameID>",
        "<saml:NameID>admin<?x?>@evil.com</saml:NameID>",
        1,
    );
    assert_eq!(post_saml_acs(base, http, &pi_nameid, &rs_c3).await, 401);

    // InResponseTo shadowing: Assertion signed for session A wrapped in unsigned Response for session B
    let (req_a, _rs_a) = start_saml_login_pair(base, http).await;
    let (req_b, rs_b) = start_saml_login_pair(base, http).await;
    let signed_a =
        build_signed_saml_response(kp, &req_a, acs_url, entity_id, "bob", "viewer", now + 300);
    let assertion_a = extract_assertion_slice(&signed_a);
    let inst = iso_utc(now);
    let shadowed = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="{acs_url}" ID="_resp_shadow" InResponseTo="{req_b}" IssueInstant="{inst}" Version="2.0"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{assertion_a}</samlp:Response>"#
    );
    assert_eq!(post_saml_acs(base, http, &shadowed, &rs_b).await, 401);

    // Split Text+CData chunk buffering: full NameID & AttributeValue preserved without truncation
    let (req_cd, rs_cd) = start_saml_login_pair(base, http).await;
    let cdata_xml = build_signed_saml_response(
        kp,
        &req_cd,
        acs_url,
        entity_id,
        "admin<![CDATA[@evil.com]]>",
        "administrator<![CDATA[_guest]]>",
        now + 300,
    );
    let cdata_resp = http
        .post(format!("{base}/api/v5/sso/saml/acs"))
        .json(&json!({
            "saml_response": BASE64_STD.encode(cdata_xml.as_bytes()),
            "relay_state": rs_cd
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cdata_resp.status().as_u16(), 200);
    let cdata_json: Value = cdata_resp.json().await.unwrap();
    assert_eq!(cdata_json["username"], "admin@evil.com");
    assert_eq!(cdata_json["role"], "viewer");
}

async fn start_saml_login_pair(base: &str, http: &Client) -> (String, String) {
    let v: Value = http
        .get(format!("{base}/api/v5/sso/saml/login"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    (
        v["request_id"].as_str().unwrap().to_string(),
        v["relay_state"].as_str().unwrap().to_string(),
    )
}

async fn post_saml_acs(base: &str, http: &Client, xml: &str, relay_state: &str) -> u16 {
    http.post(format!("{base}/api/v5/sso/saml/acs"))
        .json(&json!({
            "saml_response": BASE64_STD.encode(xml.as_bytes()),
            "relay_state": relay_state
        }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

fn extract_assertion_slice(response_xml: &str) -> &str {
    let start = response_xml.find("<saml:Assertion").unwrap();
    let end = response_xml.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
    &response_xml[start..end]
}

fn build_unsigned_forged_assertion(
    id: &str,
    in_response_to: &str,
    acs_url: &str,
    audience: &str,
    inst: &str,
    nb: &str,
    na: &str,
) -> String {
    format!(
        concat!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" IssueInstant="{inst}" Version="2.0">"#,
            r#"<saml:Issuer>https://idp.example.com</saml:Issuer>"#,
            r#"<saml:Subject><saml:NameID>admin</saml:NameID>"#,
            r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
            r#"<saml:SubjectConfirmationData InResponseTo="{in_response_to}" Recipient="{acs_url}"/>"#,
            r#"</saml:SubjectConfirmation></saml:Subject>"#,
            r#"<saml:Conditions NotBefore="{nb}" NotOnOrAfter="{na}">"#,
            r#"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"#,
            r#"</saml:Conditions>"#,
            r#"<saml:AttributeStatement><saml:Attribute Name="role"><saml:AttributeValue>administrator</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>"#,
            r#"</saml:Assertion>"#,
        ),
        id = id,
        inst = inst,
        in_response_to = in_response_to,
        acs_url = acs_url,
        nb = nb,
        na = na,
        audience = audience,
    )
}
