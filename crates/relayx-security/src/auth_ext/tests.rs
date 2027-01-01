use super::*;
#[cfg(feature = "external-db")]
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
#[cfg(feature = "external-db")]
use tokio::net::TcpListener;

#[cfg(feature = "external-db")]
async fn read_mock_resp_command<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Vec<String>> {
    let mut header = String::new();
    if reader.read_line(&mut header).await? == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "eof",
        ));
    }
    let count: usize = header
        .trim()
        .strip_prefix('*')
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad resp array"))?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let mut len_line = String::new();
        reader.read_line(&mut len_line).await?;
        let len: usize = len_line
            .trim()
            .strip_prefix('$')
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad bulk len"))?;
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        args.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Ok(args)
}

#[test]
fn test_pbkdf2_rfc6070_vector_and_multi_algo_hashing() {
    let dk = pbkdf2_hmac_sha256(b"password", b"salt", 1, 32);
    assert_eq!(
        hex::encode(&dk),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
    let dk2 = pbkdf2_hmac_sha256(b"password", b"salt", 2, 32);
    assert_eq!(
        hex::encode(&dk2),
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
    );

    let salt = generate_salt();
    assert_eq!(salt.len(), 32);

    for algo in [
        PasswordHashAlgo::Sha256,
        PasswordHashAlgo::Sha512,
        PasswordHashAlgo::Pbkdf2Sha256 { iterations: 2048 },
    ] {
        let h = hash_password_with_algo(b"my-secret-pw", &salt, algo);
        assert!(verify_password(b"my-secret-pw", &salt, &h));
        assert!(!verify_password(b"wrong-pw", &salt, &h));
    }
}

#[test]
fn test_jwt_hs256_hs384_hs512_and_acl_claims() {
    let claims = serde_json::json!({
        "clientid": "dev-42",
        "username": "bob",
        "is_superuser": false,
        "exp": 9999999999u64,
        "acl": {
            "pub": ["telemetry/dev-42/#"],
            "sub": ["cmd/dev-42/+"],
            "all": ["eq status/dev-42"]
        }
    });

    for alg in [
        JwtAlgorithm::Hs256,
        JwtAlgorithm::Hs384,
        JwtAlgorithm::Hs512,
    ] {
        let tok = sign_jwt(&claims, "top-secret-key", alg);
        let res = verify_jwt(&tok, "top-secret-key", "dev-42", Some("bob")).expect("valid jwt");
        assert_eq!(res.algorithm, alg);
        assert!(!res.is_superuser);
        assert_eq!(res.acl_rules.len(), 3);
        assert!(verify_jwt(&tok, "bad-key", "dev-42", Some("bob")).is_none());
        assert!(verify_jwt(&tok, "top-secret-key", "other", Some("bob")).is_none());
    }
}

#[test]
fn test_x509_cn_and_san_extraction_real_rcgen_cert() {
    let mut params = rcgen::CertificateParams::new(vec![
        "device-01.iot.local".to_string(),
        "10.20.30.40".to_string(),
    ])
    .unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "device-01-cn");
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "AcmeIoT");
    params.subject_alt_names.push(rcgen::SanType::Rfc822Name(
        "ops@iot.local".try_into().unwrap(),
    ));
    params.subject_alt_names.push(rcgen::SanType::URI(
        "spiffe://cluster.local/ns/iot/sa/dev1".try_into().unwrap(),
    ));

    let kp = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let pem = cert.pem();
    let der = cert.der();

    let id_der = extract_x509_identity_der(der.as_ref()).unwrap();
    let id_pem = extract_x509_identity_pem(&pem).unwrap();
    assert_eq!(id_der, id_pem);
    assert_eq!(id_der.common_name.as_deref(), Some("device-01-cn"));
    assert_eq!(id_der.organization.as_deref(), Some("AcmeIoT"));
    assert!(id_der
        .dns_names
        .contains(&"device-01.iot.local".to_string()));
    assert!(id_der.ip_addresses.contains(&"10.20.30.40".to_string()));
    assert!(id_der.emails.contains(&"ops@iot.local".to_string()));
    assert!(id_der
        .uris
        .contains(&"spiffe://cluster.local/ns/iot/sa/dev1".to_string()));

    assert!(extract_x509_identity_der(&[]).is_err());
    assert!(extract_x509_identity_der(&[0x30, 0x82, 0xFF, 0xFF, 0x01]).is_err());
    assert!(extract_x509_identity_pem("not a pem").is_err());
}

#[cfg(feature = "external-db")]
#[tokio::test]
async fn test_redis_select_error_fails_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((socket, _)) = listener.accept().await {
            let (r, mut w) = socket.into_split();
            let mut reader = BufReader::new(r);
            while let Ok(args) = read_mock_resp_command(&mut reader).await {
                let cmd = args
                    .first()
                    .map(|s| s.to_ascii_uppercase())
                    .unwrap_or_default();
                match cmd.as_str() {
                    "AUTH" | "CLIENT" => {
                        let _ = w.write_all(b"+OK\r\n").await;
                    }
                    "SELECT" => {
                        let _ = w.write_all(b"-ERR DB index is out of range\r\n").await;
                    }
                    _ => panic!("must not issue {cmd} after failed SELECT"),
                }
            }
        }
    });

    let cfg = RedisAuthConfig::from_url(&format!("redis://:secret@{addr}/9")).unwrap();
    let auth = RedisAuthenticator::new(cfg);
    let err = auth
        .authenticate_strict("alice", b"redis-pass")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[cfg(feature = "external-db")]
#[tokio::test]
async fn test_redis_resp_authn_backend() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let stored_salt = "somesalt";
    let stored_hash = hash_password_with_algo(
        b"redis-pass",
        stored_salt,
        PasswordHashAlgo::Pbkdf2Sha256 { iterations: 1000 },
    );
    let hash_clone = stored_hash.clone();

    tokio::spawn(async move {
        if let Ok((socket, _)) = listener.accept().await {
            let hc = hash_clone.clone();
            tokio::spawn(async move {
                let (r, mut w) = socket.into_split();
                let mut reader = BufReader::new(r);
                while let Ok(args) = read_mock_resp_command(&mut reader).await {
                    let cmd = args
                        .first()
                        .map(|s| s.to_ascii_uppercase())
                        .unwrap_or_default();
                    match cmd.as_str() {
                        "AUTH" | "SELECT" | "CLIENT" => {
                            let _ = w.write_all(b"+OK\r\n").await;
                        }
                        "HMGET" => {
                            let key = args.get(1).map(String::as_str).unwrap_or("");
                            if key == "mqtt_user:alice" {
                                let resp = format!(
                                    "*3\r\n${}\r\n{}\r\n${}\r\n{}\r\n$1\r\n1\r\n",
                                    hc.len(),
                                    hc,
                                    stored_salt.len(),
                                    stored_salt
                                );
                                let _ = w.write_all(resp.as_bytes()).await;
                            } else {
                                let _ = w.write_all(b"*3\r\n$-1\r\n$-1\r\n$-1\r\n").await;
                            }
                        }
                        _ => {
                            let _ = w.write_all(b"-ERR unknown\r\n").await;
                        }
                    }
                }
            });
        }
    });

    let cfg = RedisAuthConfig::from_url(&format!("redis://:secret@{addr}/1")).unwrap();
    let auth = RedisAuthenticator::new(cfg);

    assert_eq!(
        auth.authenticate("alice", b"redis-pass").await,
        RedisAuthOutcome::Allow { is_superuser: true }
    );
    assert_eq!(
        auth.clone().authenticate("alice", b"wrong").await,
        RedisAuthOutcome::Deny
    );
    assert_eq!(
        auth.authenticate("alice", b"").await,
        RedisAuthOutcome::Deny
    );
    assert!(!format!("{auth:?}").contains("secret"));
    assert_eq!(
        auth.authenticate("ghost", b"any").await,
        RedisAuthOutcome::Ignore
    );
}

#[test]
fn migration_digests_require_exact_lengths_and_bounded_iterations() {
    use super::password::parse_digest;
    let hex = "00".repeat(32);
    assert!(parse_digest(&format!("$pbkdf2-sha256$i=1000000${hex}"), "s").is_ok());
    for bad in [
        format!("$pbkdf2-sha256$i=1000001${hex}"),
        format!("pbkdf2_sha256:0:s:{hex}"),
        format!("pbkdf2_sha256:+1:s:{hex}"),
        format!("pbkdf2_sha256:2:{hex}"),
        format!("sha512:{hex}"),
        format!("sha256:{hex}00"),
        format!("$sha256${}", "z".repeat(64)),
        "$pbkdf2-sha256$i=2$".into(),
        "$pbkdf2-sha256$2$aaa".into(),
        format!("$pbkdf2-sha256$i=2${}", "aa".repeat(129)),
        format!("$pbkdf2-sha256$i=2${}", "aa".repeat(15)),
    ] {
        assert!(parse_digest(&bad, "").is_err());
        assert!(!verify_password(b"pw", "", &bad));
    }
    assert!(parse_digest(&format!("sha256:a:{hex}"), "b").is_err());
}

#[test]
fn pbkdf2_supports_legacy_iterations_and_variable_key_sizes() {
    for len in [16, 20, 32, 128] {
        let hex = hex::encode(pbkdf2_hmac_sha256(b"pw", b"s", 1000, len));
        for stored in [
            format!("$pbkdf2-sha256$1000${hex}"),
            format!("$pbkdf2-sha256$i=1000${hex}"),
            format!("pbkdf2_sha256:1000:s:{hex}"),
        ] {
            assert!(verify_password(b"pw", "s", &stored));
            assert!(!verify_password(b"wrong", "s", &stored));
        }
    }
}

#[tokio::test]
async fn empty_credentials_and_plain_digests_are_denied_by_both_verifiers() {
    for algo in [
        PasswordHashAlgo::Sha256,
        PasswordHashAlgo::Sha512,
        PasswordHashAlgo::Pbkdf2Sha256 { iterations: 2 },
    ] {
        let hash = hash_password_with_algo(b"", "salt", algo);
        assert!(!verify_password(b"", "salt", &hash));
        assert!(!verify_password_async(b"", "salt", &hash).await);
        assert_eq!(
            is_expensive_hash(&hash),
            matches!(algo, PasswordHashAlgo::Pbkdf2Sha256 { .. })
        );
    }
    assert!(!verify_password(b"secret", "", "$plain$secret"));
    assert!(is_expensive_hash("pbkdf2_sha256:2:s:abcd"));
    let current = std::thread::current().id();
    assert_ne!(
        password::run_password_work(|| std::thread::current().id()).await,
        current
    );
}
