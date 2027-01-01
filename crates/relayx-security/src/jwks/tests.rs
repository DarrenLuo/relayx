use super::*;
use crate::auth_ext::sign_jwt;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Deterministic 2048-bit RSA PKCS#8 keypair #1 (test-only fixture).
const TEST_RSA_K1_N_B64: &str = "u-q10JDFCd884OwZ6_JeyZV5EbOrsaejXdaRsy1iCnA-sVP8BZA7EiVlMxWgQrX9Vj-rNim6Eu_e9hnV8gXwbgptg2j3xpg7b2jGZRNE7JEWQCuZ-kEJx_l7JvbQXzA-BlzY_c17Sx5XRX-JTk3Rjr9dfEsXK6lqvRTSTnn7rbbXn9xxa4XEns7TuDIP6HsulpqRSnZd3t1h1YrikTZS-QV1kGOJVZcdbiLjcKXhjlc5GhxAqTGh1fG-_eCSdzFHj-_vRzwsdEVauts-AEZ8Yohs-oF6P0DONY_d6fZdQk7ur2Ly9ez1vTucuXyxn1WcsBSXYUoRADZddlr4L2Bi_w";
const TEST_RSA_K1_E_B64: &str = "AQAB";
pub(crate) const TEST_RSA_K1_PKCS8_B64: &str = concat!(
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

/// Deterministic 2048-bit RSA PKCS#8 keypair #2 (test-only fixture for JWKS rotation).
const TEST_RSA_K2_N_B64: &str = "vt8H6z3TJe_aVE5Om9X0knV5G4WyVUu2m03kJucKu9DqNl6Dt08i8N1MUobUlQJICliAYMf-iAAHo-c6qpQWf0LJ5mWLmFCToMMb9hWHhgktztUCLwIlCDLPHd9IHZESaKIWojzdA9RLLqpDcbdmb6c2IOfASuHDyIlommAcyUjch75sdCKXZyAznvd-j00O1_ikgWhYBZ6O6Xrgy6zgH1qe_Uz0XkJr26_UBCQyr6zWWAVVGC8Rb2xbQE5TMeppu6Xd7hPFbTe8nR8ScMn29_rKuiYfFt_1jp9JYKbN_jOAwyvyRZmbvRZKXgyCJ-qLRVdSMdoYNc0848hpvJU7kQ";
const TEST_RSA_K2_E_B64: &str = "AQAB";
const TEST_RSA_K2_PKCS8_B64: &str = concat!(
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC+3wfrPdMl79pU",
    "Tk6b1fSSdXkbhbJVS7abTeQm5wq70Oo2XoO3TyLw3UxShtSVAkgKWIBgx/6IAAej",
    "5zqqlBZ/QsnmZYuYUJOgwxv2FYeGCS3O1QIvAiUIMs8d30gdkRJoohaiPN0D1Esu",
    "qkNxt2ZvpzYg58BK4cPIiWiaYBzJSNyHvmx0IpdnIDOe936PTQ7X+KSBaFgFno7p",
    "euDLrOAfWp79TPReQmvbr9QEJDKvrNZYBVUYLxFvbFtATlMx6mm7pd3uE8VtN7yd",
    "HxJwyfb3+sq6Jh8W3/WOn0lgps3+M4DDK/JFmZu9FkpeDIIn6otFV1Ix2hg1zTzj",
    "yGm8lTuRAgMBAAECggEBAJ7O8sfHqObnqcB7ZuxCGDvDggBkPPy7AjQ1mp7DnSqn",
    "qDeUbAMY1PmTJu2DQVy5iTcSa74aqKx/WdwFh8plbFJ2P4Zy9rLEWBBqRdl6EEh1",
    "Wqe8kxSJtEYeADXakSYIjkiAlFRoT3vgJq2s/HChJ5m+hkraiCPFtCAmM+I+FbVi",
    "eBoScRHy5Ec0vSx7I0uDS1us0oXQ2dbZy9fwSqVDgm+zJMSRo2dpqzynWXx+u5wj",
    "yn5U3+D43z1npHXL5PWP42nLD5Xn154nRBYQdl8T47F031OjuMDB4jndnISXP6lI",
    "fNBh/k0dXL6oLA1HiJUW3+A96MDDmvcJjjzsRqd5tAECgYEAxlpyBJRTxbCpPN5T",
    "F2DE2Zc08Sly1lpXvSKyGYHcrMYGY/jhCIvYzcv0u4GtAoAc0p7OUS9CZ5q0/VZl",
    "QC4Zqb2+cUR3wlWrblcE9NJ3wbI6tFjZS+AaWm4R/vpLD6serCjndzfklaFLOMMi",
    "xCMxV5WojFVwTfnV24HZJ5BUkKcCgYEA9lfqZoBj5d82CrpeUdE0kfPhh9aXT5rP",
    "Edft39NcokhATa9vCebIem0W73o9PBQSiZKbh90XB1KUp2P5eXfZWKj0E0SxIbYz",
    "gaqproWia6HhD23nzyL3UdUihNSwJ8ltlzCod9PjGYHuBe+0J/MmBg59wQ9I6JtY",
    "G1e+kM2aYQcCgYBuxeQXGp8OMHLTQ3Y0AB7vRbqTVAqGGz4UqmO8SwHqm0zGWB+U",
    "nkUd6WFrtifg1ZtDJN0kCbiUE5owQSeaiCRc31KT/yDCrwVmQcLK1x96VQbj4Rq5",
    "fRY6mm4Cb9Wrkm02yEE8G0LVLZbMxG2OC/lqaHIQrUZixbvhMssLhVc00QKBgB07",
    "h4xMVg50M3SIcyLgYY2kVDILa/89Tq8+YXL7IPX8/ux5EgMpyMaGZX9bkSKs+xoq",
    "NJylxtLOoOdQPM2GRFt6CSS0NRTcCzaq6uHT59c/6XYsQ6LX8mNamHMMzi6af4++",
    "bW9yzHM9cOJxdH59Ixj65T9gsfUwYf80pV+HlndHAoGAUSL8fhZN/AbqqsTFvnsE",
    "d6/73Zzdf7slNdFBclhMURYHrcsP8IT1lnPlZ6mL3Od8SW5n3qSe37hxyQfVCmdX",
    "7omJgIM97tDtT4uV947A8OsQo6YDZkCVZoeaRjG7EB9ro4p6TJXi/BXTDXvXFpBr",
    "NmRSdxEpan7ZbOPZ2X/Rqto="
);

fn load_ring_rsa_keypair(pkcs8_b64: &str) -> RsaKeyPair {
    let der = BASE64_STD.decode(pkcs8_b64).expect("decode test PKCS#8");
    RsaKeyPair::from_pkcs8(&der).expect("load 2048-bit RsaKeyPair")
}

fn sign_rs256_ring(kp: &RsaKeyPair, message: &[u8]) -> Vec<u8> {
    let rng = SystemRandom::new();
    let mut sig = vec![0u8; kp.public().modulus_len()];
    kp.sign(&RSA_PKCS1_SHA256, &rng, message, &mut sig)
        .expect("ring RSA PKCS1 SHA256 sign");
    sig
}

fn sign_rs256_jwt_for_test(kid: &str, claims: &serde_json::Value, kp: &RsaKeyPair) -> String {
    let header = URL_SAFE_NO_PAD
        .encode(serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": kid}).to_string());
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let signing_input = format!("{}.{}", header, payload);
    let sig = sign_rs256_ring(kp, signing_input.as_bytes());
    format!("{}.{}", signing_input, URL_SAFE_NO_PAD.encode(sig))
}

#[test]
fn test_rs256_real_2048bit_sign_verify_and_tamper_rejection() {
    let kp = load_ring_rsa_keypair(TEST_RSA_K1_PKCS8_B64);
    let key = RsaPublicKey::from_jwk_b64(Some("k1".into()), TEST_RSA_K1_N_B64, TEST_RSA_K1_E_B64)
        .expect("valid 2048-bit JWK");
    assert_eq!(key.n_bytes.len(), 256);

    let msg = b"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0";
    let sig = sign_rs256_ring(&kp, msg);
    assert_eq!(sig.len(), 256);
    assert!(key.verify_rs256(msg, &sig));
    assert!(verify_rs256_signature(
        &key.n_bytes,
        &key.e_bytes,
        msg,
        &sig
    ));

    // Single-bit signature tamper must fail
    let mut bad_sig = sig.clone();
    bad_sig[128] ^= 0x01;
    assert!(!verify_rs256_signature(
        &key.n_bytes,
        &key.e_bytes,
        msg,
        &bad_sig
    ));

    // Message tamper must fail
    assert!(!verify_rs256_signature(
        &key.n_bytes,
        &key.e_bytes,
        b"tampered",
        &sig
    ));

    // Direct call with e == 1 or even e == 2 must be rejected (prevents trivial forgery)
    assert!(!verify_rs256_signature(&key.n_bytes, &[0x01], msg, &sig));
    assert!(!verify_rs256_signature(&key.n_bytes, &[0x02], msg, &sig));

    // Moduli below 2048 bits (e.g. 1024-bit / 128 bytes) must be rejected by ring verifier
    let small_n = vec![0xFFu8; 128];
    assert!(RsaPublicKey::from_raw_bytes(None, small_n.clone(), vec![0x01, 0x00, 0x01]).is_err());
    assert!(!verify_rs256_signature(
        &small_n,
        &[0x01, 0x00, 0x01],
        msg,
        &sig[..128]
    ));

    // Negative, float, or non-numeric `exp` / `nbf` claims must be rejected strictly
    assert!(validate_jwt_claims(&serde_json::json!({"exp": -1}), "c1", None).is_none());
    assert!(validate_jwt_claims(&serde_json::json!({"exp": "9999999999"}), "c1", None).is_none());
    assert!(validate_jwt_claims(&serde_json::json!({"exp": 9999999999.5}), "c1", None).is_none());
    assert!(validate_jwt_claims(&serde_json::json!({"nbf": -10}), "c1", None).is_none());
    assert!(validate_jwt_claims(&serde_json::json!({"nbf": "bad"}), "c1", None).is_none());
    assert!(validate_jwt_claims(&serde_json::json!({"exp": 9999999999u64}), "c1", None).is_some());
}

#[tokio::test]
async fn test_jwks_rejects_alg_none_and_alg_confusion() {
    let cache = JwksCache::new(JwksConfig::default());
    let key = RsaPublicKey::from_jwk_b64(Some("k1".into()), TEST_RSA_K1_N_B64, TEST_RSA_K1_E_B64)
        .expect("valid 2048-bit key");
    cache.add_static_key(key);

    // Reject alg: "none"
    let alg_none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhbGljZSJ9.";
    assert!(cache.verify_rs256_jwt(alg_none, "c1", None).await.is_none());

    // Reject HS256 token submitted to RS256 JWKS verifier (algorithm confusion)
    let hs_tok = sign_jwt(
        &serde_json::json!({"clientid": "c1", "exp": 9999999999u64}),
        TEST_RSA_K1_N_B64,
        JwtAlgorithm::Hs256,
    );
    assert!(cache.verify_rs256_jwt(&hs_tok, "c1", None).await.is_none());
}

#[tokio::test]
async fn test_jwks_streaming_aborts_oversized_chunked_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(hdr.as_bytes()).await;
            let chunk = vec![b'A'; 512];
            for _ in 0..20 {
                let prefix = format!("{:x}\r\n", chunk.len());
                if sock.write_all(prefix.as_bytes()).await.is_err() {
                    break;
                }
                if sock.write_all(&chunk).await.is_err() {
                    break;
                }
                if sock.write_all(b"\r\n").await.is_err() {
                    break;
                }
            }
            let _ = sock.write_all(b"0\r\n\r\n").await;
        }
    });

    let cache = JwksCache::new(JwksConfig {
        jwks_endpoint: Some(format!("http://{}/jwks.json", addr)),
        max_jwks_bytes: 1024,
        request_timeout_ms: 2000,
        ..Default::default()
    });

    let err = cache.refresh().await.unwrap_err();
    assert!(err.contains("max_jwks_bytes"), "unexpected err: {}", err);
    assert_eq!(cache.stats().fetch_errors, 1);
}

fn jwks_json_for_keys(entries: &[(&str, &str, &str)]) -> String {
    let keys: Vec<serde_json::Value> = entries
        .iter()
        .map(|(kid, n_b64, e_b64)| {
            serde_json::json!({
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": kid,
                "n": n_b64,
                "e": e_b64,
            })
        })
        .collect();
    serde_json::json!({ "keys": keys }).to_string()
}

async fn spawn_mock_jwks_server(
    current_jwks: Arc<RwLock<String>>,
    hit_counter: Arc<AtomicUsize>,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let b = Arc::clone(&current_jwks);
            let h = Arc::clone(&hit_counter);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                h.fetch_add(1, Ordering::Relaxed);
                let json = b.read().clone();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    json.len(),
                    json
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn test_jwks_kid_lookup_auto_rotation_and_negative_cache_throttling() {
    let kp1 = load_ring_rsa_keypair(TEST_RSA_K1_PKCS8_B64);
    let kp2 = load_ring_rsa_keypair(TEST_RSA_K2_PKCS8_B64);

    let jwks_v1 = jwks_json_for_keys(&[("k1", TEST_RSA_K1_N_B64, TEST_RSA_K1_E_B64)]);
    let jwks_v2 = jwks_json_for_keys(&[
        ("k1", TEST_RSA_K1_N_B64, TEST_RSA_K1_E_B64),
        ("k2", TEST_RSA_K2_N_B64, TEST_RSA_K2_E_B64),
    ]);
    let current_jwks = Arc::new(RwLock::new(jwks_v1));
    let hit_counter = Arc::new(AtomicUsize::new(0));
    let addr = spawn_mock_jwks_server(Arc::clone(&current_jwks), Arc::clone(&hit_counter)).await;

    let auth = JwtAuthenticator::new(
        None,
        Some(JwksConfig {
            jwks_endpoint: Some(format!("http://{}/jwks.json", addr)),
            refresh_interval_secs: 300,
            negative_cache_ttl_secs: 60,
            min_refresh_gap_secs: 0,
            request_timeout_ms: 2000,
            max_jwks_bytes: 1024 * 1024,
            ..Default::default()
        }),
    );

    let claims = serde_json::json!({
        "clientid": "rs-dev",
        "username": "rs-user",
        "is_superuser": true,
        "exp": 9999999999u64,
        "acl": { "pub": ["rs/ok/#"] }
    });

    let tok1 = sign_rs256_jwt_for_test("k1", &claims, &kp1);
    let res1 = auth
        .verify(&tok1, "rs-dev", Some("rs-user"))
        .await
        .expect("k1 should verify");
    assert!(res1.is_superuser);
    assert_eq!(res1.acl_rules.len(), 1);
    assert_eq!(hit_counter.load(Ordering::Relaxed), 1);

    assert!(auth
        .verify(&tok1, "rs-dev", Some("rs-user"))
        .await
        .is_some());
    assert_eq!(hit_counter.load(Ordering::Relaxed), 1);

    *current_jwks.write() = jwks_v2;
    let tok2 = sign_rs256_jwt_for_test("k2", &claims, &kp2);
    let res2 = auth
        .verify(&tok2, "rs-dev", Some("rs-user"))
        .await
        .expect("k2 should auto-rotate and verify");
    assert!(res2.is_superuser);
    assert_eq!(hit_counter.load(Ordering::Relaxed), 2);

    let bad_tok = sign_rs256_jwt_for_test("bogus", &claims, &kp2);
    assert!(auth
        .verify(&bad_tok, "rs-dev", Some("rs-user"))
        .await
        .is_none());
    let fetches_after_first_miss = hit_counter.load(Ordering::Relaxed);
    for _ in 0..10 {
        assert!(auth
            .verify(&bad_tok, "rs-dev", Some("rs-user"))
            .await
            .is_none());
    }
    assert_eq!(
        hit_counter.load(Ordering::Relaxed),
        fetches_after_first_miss,
        "negative cache must throttle repeated unknown kid fetches"
    );
    assert!(auth.jwks.as_ref().unwrap().stats().negative_cache_hits >= 10);
}

#[tokio::test]
async fn successful_rotation_never_revives_a_removed_key() {
    let old = jwks_json_for_keys(&[("removed", TEST_RSA_K1_N_B64, TEST_RSA_K1_E_B64)]);
    let body = Arc::new(RwLock::new(jwks_json_for_keys(&[])));
    let addr = spawn_mock_jwks_server(body, Arc::new(AtomicUsize::new(0))).await;
    let cache = JwksCache::new(JwksConfig {
        jwks_endpoint: Some(format!("http://{addr}/jwks")),
        refresh_interval_secs: 1,
        min_refresh_gap_secs: 0,
        ..Default::default()
    });
    cache.load_jwks_json(&old).unwrap();
    cache.state.write().last_refresh = Some(Instant::now() - Duration::from_secs(3));
    assert!(cache.resolve_keys(Some("removed")).await.is_empty());
    assert!(cache.resolve_keys(Some("removed")).await.is_empty());
    assert_eq!(cache.stats().negative_cache_hits, 1);
    assert_eq!(cache.stats().key_count, 0);
    assert!(cache.resolve_keys(None).await.is_empty());
}

#[tokio::test]
async fn failed_and_throttled_refresh_obey_stale_limits() {
    let old = jwks_json_for_keys(&[("k", TEST_RSA_K1_N_B64, TEST_RSA_K1_E_B64)]);
    let body = Arc::new(RwLock::new("not json".into()));
    let addr = spawn_mock_jwks_server(body, Arc::new(AtomicUsize::new(0))).await;
    let cache = JwksCache::new(JwksConfig {
        jwks_endpoint: Some(format!("http://{addr}/jwks")),
        refresh_interval_secs: 5,
        max_stale_secs: 10,
        min_refresh_gap_secs: 30,
        ..Default::default()
    });
    cache.load_jwks_json(&old).unwrap();
    for (age, expected) in [(4, 1), (12, 1), (20, 0)] {
        {
            let mut st = cache.state.write();
            st.last_refresh = Some(Instant::now() - Duration::from_secs(age));
            st.last_fetch_attempt = None;
        }
        assert_eq!(cache.resolve_keys(Some("k")).await.len(), expected);
        assert_eq!(cache.resolve_keys(None).await.len(), expected);
        assert!(cache.stats().stale_age_secs.unwrap() >= age);
    }
    assert_eq!(cache.stats().fetch_errors, 2);
}
