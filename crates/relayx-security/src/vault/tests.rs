use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn test_vault_encrypt_decrypt_aad_binding_and_tamper_rejection() {
    let key = [0x42u8; 32];
    let vault = SecretVault::from_master_key(key).unwrap();
    assert!(vault.is_enabled());
    assert_eq!(vault.active_key_id().as_deref(), Some("default"));

    let c1 = vault.encrypt("super-secret-pw", "pg:password").unwrap();
    let c2 = vault.encrypt("super-secret-pw", "pg:password").unwrap();
    assert!(SecretVault::is_encrypted(&c1));
    assert_ne!(c1, c2, "fresh 96-bit nonces must randomize ciphertext");

    assert_eq!(
        vault.decrypt(&c1, "pg:password").unwrap(),
        "super-secret-pw"
    );
    assert_eq!(
        vault.decrypt(&c1, "mysql:password"),
        Err(VaultError::CryptoError),
        "wrong AAD context must fail authentication"
    );

    let mut raw = BASE64_STD
        .decode(c1.strip_prefix(VAULT_PREFIX_V1).unwrap())
        .unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xFF;
    let tampered = format!("{VAULT_PREFIX_V1}{}", BASE64_STD.encode(&raw));
    assert_eq!(
        vault.decrypt(&tampered, "pg:password"),
        Err(VaultError::CryptoError)
    );
}

#[test]
fn test_vault_key_rotation_reencrypt_and_encoding() {
    let k1_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let k1 = decode_master_key(k1_hex).unwrap();
    let k2 = [0x99u8; 32];
    assert_eq!(decode_master_key(&BASE64_STD.encode(k2)).unwrap(), k2);

    let vault = SecretVault::from_key_with_id("k1", k1).unwrap();
    let old_ct = vault.encrypt("token-abc", "bridge:kafka").unwrap();

    vault.rotate_primary_key("k2", k2).unwrap();
    assert_eq!(vault.active_key_id().as_deref(), Some("k2"));
    assert_eq!(vault.key_ids(), vec!["k1".to_string(), "k2".to_string()]);

    assert_eq!(vault.decrypt(&old_ct, "bridge:kafka").unwrap(), "token-abc");
    let new_ct = vault.reencrypt(&old_ct, "bridge:kafka").unwrap();
    assert_eq!(vault.decrypt(&new_ct, "bridge:kafka").unwrap(), "token-abc");

    let k2_only = SecretVault::from_key_with_id("k2", k2).unwrap();
    assert_eq!(
        k2_only.decrypt(&new_ct, "bridge:kafka").unwrap(),
        "token-abc"
    );
    assert_eq!(
        k2_only.decrypt(&old_ct, "bridge:kafka"),
        Err(VaultError::UnknownKeyId("k1".to_string()))
    );
}

#[test]
fn test_vault_disabled_passthrough_and_json_fields() {
    let disabled = SecretVault::disabled();
    assert!(!disabled.is_enabled());
    assert_eq!(disabled.encrypt("plain", "ctx").unwrap(), "plain");
    assert_eq!(disabled.decrypt("plain", "ctx").unwrap(), "plain");

    let active = SecretVault::from_master_key([0x77u8; 32]).unwrap();
    let sealed = active.encrypt("secret", "ctx").unwrap();
    assert_eq!(
        disabled.decrypt(&sealed, "ctx"),
        Err(VaultError::NotConfigured)
    );

    let mut cfg = serde_json::json!({
        "host": "127.0.0.1",
        "password": "db-password",
        "token": "api-token"
    });
    active
        .encrypt_json_fields(&mut cfg, &["password", "token"], "conn:pg")
        .unwrap();
    assert!(SecretVault::is_encrypted(cfg["password"].as_str().unwrap()));
    assert!(SecretVault::is_encrypted(cfg["token"].as_str().unwrap()));
    assert_eq!(cfg["host"], "127.0.0.1");

    active
        .decrypt_json_fields(&mut cfg, &["password", "token"], "conn:pg")
        .unwrap();
    assert_eq!(cfg["password"], "db-password");
    assert_eq!(cfg["token"], "api-token");
}

async fn read_http_request(sock: &mut tokio::net::TcpStream) -> Option<(String, String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let req_line = head.lines().next().unwrap_or("").to_string();
    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]).into_owned();
    Some((req_line, head, body))
}

async fn write_http_json(sock: &mut tokio::net::TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = sock.write_all(resp.as_bytes()).await;
}

async fn spawn_mock_vault_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Some((req_line, headers, body)) = read_http_request(&mut sock).await else {
                    return;
                };
                let lower = headers.to_ascii_lowercase();
                if !lower.contains("x-vault-token: s.good-token")
                    || !lower.contains("x-vault-namespace: prod-ns")
                {
                    write_http_json(
                        &mut sock,
                        "403 Forbidden",
                        r#"{"errors":["permission denied"]}"#,
                    )
                    .await;
                    return;
                }
                let json: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                if req_line.contains("/v1/transit/encrypt/relayx") {
                    let pt = json["plaintext"].as_str().unwrap_or("");
                    let ct = format!("vault:v1:{pt}");
                    let reply = serde_json::json!({ "data": { "ciphertext": ct } }).to_string();
                    write_http_json(&mut sock, "200 OK", &reply).await;
                } else if req_line.contains("/v1/transit/decrypt/relayx") {
                    let ct = json["ciphertext"].as_str().unwrap_or("");
                    let pt = ct.strip_prefix("vault:v1:").unwrap_or("");
                    let reply = serde_json::json!({ "data": { "plaintext": pt } }).to_string();
                    write_http_json(&mut sock, "200 OK", &reply).await;
                } else {
                    write_http_json(&mut sock, "404 Not Found", r#"{"errors":["not found"]}"#)
                        .await;
                }
            });
        }
    });
    (addr, srv)
}

async fn spawn_mock_aws_kms_server(
    dek_bytes: [u8; 32],
    gen_calls: Arc<AtomicUsize>,
    dec_calls: Arc<AtomicUsize>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let gc = Arc::clone(&gen_calls);
            let dc = Arc::clone(&dec_calls);
            tokio::spawn(async move {
                let Some((_, headers, body)) = read_http_request(&mut sock).await else {
                    return;
                };
                let lower = headers.to_ascii_lowercase();
                let has_sigv4 = lower
                    .contains("authorization: aws4-hmac-sha256 credential=akia_test/")
                    && lower.contains("/us-east-1/kms/aws4_request")
                    && lower.contains("x-amz-date:")
                    && lower.contains("x-amz-content-sha256:");
                if !has_sigv4 {
                    write_http_json(&mut sock, "403 Forbidden", r#"{"message":"bad sigv4"}"#).await;
                    return;
                }
                let json: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                if lower.contains("x-amz-target: trentservice.generatedatakey") {
                    gc.fetch_add(1, Ordering::Relaxed);
                    let aad = json["EncryptionContext"]["relayx_aad"]
                        .as_str()
                        .unwrap_or("");
                    let edek = format!("wrapped:{aad}");
                    let reply = serde_json::json!({
                        "Plaintext": BASE64_STD.encode(dek_bytes),
                        "CiphertextBlob": BASE64_STD.encode(edek.as_bytes()),
                    })
                    .to_string();
                    write_http_json(&mut sock, "200 OK", &reply).await;
                } else if lower.contains("x-amz-target: trentservice.decrypt") {
                    dc.fetch_add(1, Ordering::Relaxed);
                    let aad = json["EncryptionContext"]["relayx_aad"]
                        .as_str()
                        .unwrap_or("");
                    let blob = BASE64_STD
                        .decode(json["CiphertextBlob"].as_str().unwrap_or(""))
                        .unwrap_or_default();
                    if blob != format!("wrapped:{aad}").as_bytes() {
                        write_http_json(
                            &mut sock,
                            "400 Bad Request",
                            r#"{"__type":"InvalidCiphertextException"}"#,
                        )
                        .await;
                        return;
                    }
                    let reply = serde_json::json!({
                        "Plaintext": BASE64_STD.encode(dek_bytes),
                    })
                    .to_string();
                    write_http_json(&mut sock, "200 OK", &reply).await;
                }
            });
        }
    });
    (addr, srv)
}

#[tokio::test]
async fn test_hashicorp_vault_transit_encrypt_decrypt_aad_and_error() {
    let (addr, srv) = spawn_mock_vault_server().await;

    let vault = SecretVault::disabled();
    // Deserialize the exact JSON payload shape emitted by KmsVaultPanel.tsx (both provider + backend)
    let cfg: KmsConfig = serde_json::from_value(serde_json::json!({
        "provider": "vault",
        "backend": "vault",
        "vault_addr": format!("http://{addr}"),
        "vault_mount": "transit",
        "vault_key_name": "relayx",
        "vault_namespace": "prod-ns",
        "vault_token": "s.good-token",
    }))
    .unwrap();
    let status = vault.configure_kms(cfg).unwrap();
    assert!(status.enabled);
    assert!(status.has_vault_token);
    assert_eq!(status.provider, KmsProvider::Vault);

    assert_eq!(
        vault.encrypt("db-secret", "conn:pg"),
        Err(VaultError::KmsConfig(
            "external KMS requires encrypt_async".into()
        ))
    );
    check_nested_fields(&vault, VAULT_TRANSIT_PREFIX_V1).await;
    let ct = vault.encrypt_async("db-secret", "conn:pg").await.unwrap();
    assert!(ct.starts_with(VAULT_TRANSIT_PREFIX_V1));
    assert!(SecretVault::is_encrypted(&ct));
    assert_eq!(
        vault.decrypt_async(&ct, "conn:pg").await.unwrap(),
        "db-secret"
    );
    assert_eq!(
        vault.decrypt_async(&ct, "conn:wrong").await,
        Err(VaultError::CryptoError)
    );

    let test_res = vault.self_test_kms().await;
    assert!(test_res.ok && test_res.passed);
    assert_eq!(test_res.provider, "vault");

    // Wrong token produces KmsBackend error
    vault
        .configure_kms(KmsConfig {
            provider: KmsProvider::Vault,
            vault_token: Some("s.bad-token".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(matches!(
        vault.encrypt_async("x", "y").await,
        Err(VaultError::KmsBackend(_))
    ));

    srv.abort();
}

#[tokio::test]
async fn test_aws_kms_sigv4_envelope_encryption_dek_cache_and_errors() {
    let gen_calls = Arc::new(AtomicUsize::new(0));
    let dec_calls = Arc::new(AtomicUsize::new(0));
    let (addr, srv) =
        spawn_mock_aws_kms_server([0xA5u8; 32], Arc::clone(&gen_calls), Arc::clone(&dec_calls))
            .await;

    let aws_cfg = KmsConfig {
        provider: KmsProvider::AwsKms,
        aws_region: Some("us-east-1".into()),
        aws_key_id: Some("alias/relayx".into()),
        aws_endpoint: Some(format!("http://{addr}")),
        access_key_id: Some("AKIA_TEST".into()),
        secret_access_key: Some("secret-key-test".into()),
        cache_ttl_secs: Some(300),
        ..Default::default()
    };

    let vault = SecretVault::disabled();
    let status = vault.configure_kms(aws_cfg.clone()).unwrap();
    assert!(status.enabled && status.has_aws_credentials);
    assert_eq!(status.provider, KmsProvider::AwsKms);

    // Two encrypts under same AAD hit GenerateDataKey ONCE thanks to TTL DEK cache
    let c1 = vault.encrypt_async("aws-pw-1", "bridge:s3").await.unwrap();
    let c2 = vault.encrypt_async("aws-pw-2", "bridge:s3").await.unwrap();
    assert!(c1.starts_with(AWS_KMS_PREFIX_V1));
    assert_ne!(c1, c2);
    assert_eq!(gen_calls.load(Ordering::Relaxed), 1);

    assert_eq!(
        vault.decrypt_async(&c1, "bridge:s3").await.unwrap(),
        "aws-pw-1"
    );
    assert_eq!(
        vault.decrypt_async(&c2, "bridge:s3").await.unwrap(),
        "aws-pw-2"
    );
    assert_eq!(dec_calls.load(Ordering::Relaxed), 0);

    // Fresh backend with cold cache calls TrentService.Decrypt once and caches
    let cold = SecretVault::disabled();
    cold.configure_kms(aws_cfg).unwrap();
    assert_eq!(
        cold.decrypt_async(&c1, "bridge:s3").await.unwrap(),
        "aws-pw-1"
    );
    assert_eq!(
        cold.decrypt_async(&c2, "bridge:s3").await.unwrap(),
        "aws-pw-2"
    );
    assert_eq!(dec_calls.load(Ordering::Relaxed), 1);
    assert!(cold.decrypt_async(&c1, "bridge:wrong").await.is_err());

    assert!(matches!(
        vault.encrypt("x", "bridge:s3"),
        Err(VaultError::KmsConfig(_))
    ));
    check_nested_fields(&vault, AWS_KMS_PREFIX_V1).await;
    let self_test = vault.self_test_kms().await;
    assert!(self_test.ok && self_test.passed);
    assert_eq!(self_test.provider, "aws_kms");

    srv.abort();
}

#[tokio::test]
async fn test_kms_url_path_traversal_and_dek_cache_bound() {
    let base_vault = HashiCorpVaultConfig {
        addr: "https://vault.internal:8200".into(),
        mount: "transit".into(),
        key_name: "relayx".into(),
        token: "s.token".into(),
        namespace: None,
        timeout_ms: 1_000,
    };
    assert!(HashiCorpVaultKms::new(base_vault.clone()).is_ok());

    for bad_addr in [
        "http://vault.internal:8200/a b",
        "http://vault.internal:8200\r\nX-Injected: 1",
        "https://vault.internal:8200?foo=bar",
        "javascript:alert(1)",
        "https:///no-host",
    ] {
        let mut cfg = base_vault.clone();
        cfg.addr = bad_addr.into();
        assert!(
            matches!(HashiCorpVaultKms::new(cfg), Err(VaultError::KmsConfig(_))),
            "expected bad vault_addr rejected: {bad_addr:?}"
        );
    }

    for bad_mount in [
        "../secret",
        "transit?x=1",
        "transit#frag",
        "bad mount",
        "a//b",
    ] {
        let mut cfg = base_vault.clone();
        cfg.mount = bad_mount.into();
        assert!(
            matches!(HashiCorpVaultKms::new(cfg), Err(VaultError::KmsConfig(_))),
            "expected bad vault_mount rejected: {bad_mount:?}"
        );
    }

    for bad_key in ["../other", "k/sub", "key?raw=1", "key#1", "key\nnext"] {
        let mut cfg = base_vault.clone();
        cfg.key_name = bad_key.into();
        assert!(
            matches!(HashiCorpVaultKms::new(cfg), Err(VaultError::KmsConfig(_))),
            "expected bad vault_key_name rejected: {bad_key:?}"
        );
    }

    // AWS endpoint + region validation
    for bad_ep in [
        "http://127.0.0.1:4566/bad space",
        "http://127.0.0.1:4566\n",
        "file:///etc/passwd",
        "https:///missing-host",
    ] {
        let res = AwsKmsBackend::new(AwsKmsConfig {
            region: "us-east-1".into(),
            key_id: "alias/relayx".into(),
            endpoint: Some(bad_ep.into()),
            access_key_id: "AKIA_TEST".into(),
            secret_access_key: "secret".into(),
            session_token: None,
            cache_ttl_secs: 60,
            timeout_ms: 1_000,
        });
        assert!(
            matches!(res, Err(VaultError::KmsConfig(_))),
            "expected bad aws_endpoint rejected: {bad_ep:?}"
        );
    }

    // AWS KMS encrypt with 270 distinct AADs must bound BOTH encrypt and decrypt caches <= 256
    let gen_calls = Arc::new(AtomicUsize::new(0));
    let dec_calls = Arc::new(AtomicUsize::new(0));
    let (addr, srv) =
        spawn_mock_aws_kms_server([0x5Au8; 32], Arc::clone(&gen_calls), Arc::clone(&dec_calls))
            .await;
    let backend = AwsKmsBackend::new(AwsKmsConfig {
        region: "us-east-1".into(),
        key_id: "alias/relayx".into(),
        endpoint: Some(format!("http://{addr}")),
        access_key_id: "AKIA_TEST".into(),
        secret_access_key: "secret-key-test".into(),
        session_token: None,
        cache_ttl_secs: 300,
        timeout_ms: 5_000,
    })
    .unwrap();
    for i in 0..270usize {
        let _ = backend
            .encrypt("val", &format!("distinct-aad-{i}"))
            .await
            .unwrap();
    }
    let (enc_len, dec_len) = backend.dek_cache_sizes();
    assert!(enc_len <= 256, "encrypt cache exceeded bound: {enc_len}");
    assert!(dec_len <= 256, "decrypt cache exceeded bound: {dec_len}");
    srv.abort();
}

async fn check_nested_fields(vault: &SecretVault, prefix: &str) {
    let mut obj = serde_json::json!({
        "api_key": "root",
        "config": {"api_key": "nested", "list": [{"password": "array"}]},
        "headers": [["Authorization", "Bearer secret"], ["Accept", "text/plain"], ["X-API-Key", "key"]],
        "name": "plain"
    });
    let original = obj.clone();
    let fields = ["api_key", "password", "Authorization", "X-API-Key"];
    let aad = "connector:wh_prod";
    vault
        .encrypt_json_fields_async(&mut obj, &fields, aad)
        .await
        .unwrap();
    let sealed = obj.clone();
    vault
        .encrypt_json_fields_async(&mut obj, &fields, aad)
        .await
        .unwrap();
    assert_eq!(obj, sealed);
    assert_eq!(obj["name"], "plain");
    assert_eq!(obj["headers"][1], original["headers"][1]);
    for (field, path, value) in [
        (&obj["headers"][0][1], "headers[0][1]", "Bearer secret"),
        (&obj["headers"][2][1], "headers[2][1]", "key"),
        (&obj["api_key"], "api_key", "root"),
        (&obj["config"]["api_key"], "config.api_key", "nested"),
        (
            &obj["config"]["list"][0]["password"],
            "config.list[0].password",
            "array",
        ),
    ] {
        let ct = field.as_str().unwrap();
        assert!(ct.starts_with(prefix));
        assert_eq!(
            vault
                .decrypt_async(ct, &format!("{aad}:{path}"))
                .await
                .unwrap(),
            value
        );
    }
    vault
        .decrypt_json_fields_async(&mut obj, &fields, aad)
        .await
        .unwrap();
    assert_eq!(obj, original);
}

#[tokio::test]
async fn local_nested_fields_preserve_top_level_aad() {
    let vault = SecretVault::from_master_key([7; 32]).unwrap();
    check_nested_fields(&vault, VAULT_PREFIX_V1).await;
}

#[tokio::test]
async fn kms_clients_reject_redirects_and_oversized_responses() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let vault = SecretVault::disabled();
    for config in [
        KmsConfig {
            provider: KmsProvider::Vault,
            vault_addr: Some(endpoint.clone()),
            vault_key_name: Some("test".into()),
            vault_token: Some("token".into()),
            ..Default::default()
        },
        KmsConfig {
            provider: KmsProvider::AwsKms,
            aws_region: Some("us-east-1".into()),
            aws_key_id: Some("alias/test".into()),
            aws_endpoint: Some(endpoint.clone()),
            access_key_id: Some("test".into()),
            secret_access_key: Some("test".into()),
            ..Default::default()
        },
    ] {
        vault.configure_kms(config).unwrap();
        for (response, expected) in [
            (
                format!(
                    "307 Temporary Redirect\r\nLocation: {endpoint}/other\r\nContent-Length: 0"
                ),
                "307",
            ),
            ("200 OK\r\nContent-Length: 1048577".into(), "1048576"),
        ] {
            let (result, ()) = tokio::join!(vault.encrypt_async("secret", "test"), async {
                let (mut sock, _) = listener.accept().await.unwrap();
                read_http_request(&mut sock).await.unwrap();
                let response = format!("HTTP/1.1 {response}\r\nConnection: close\r\n\r\n");
                sock.write_all(response.as_bytes()).await.unwrap();
            });
            let error = result.unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }
}

#[test]
fn kms_reuses_secrets_only_for_the_same_origin_and_identity() {
    let mut state = KmsState::default();
    let base = KmsConfig {
        provider: KmsProvider::Vault,
        vault_addr: Some("http://localhost:80".into()),
        vault_namespace: Some("tenant".into()),
        vault_key_name: Some("relayx".into()),
        ..Default::default()
    };
    state
        .apply_config(KmsConfig {
            vault_token: Some("private".into()),
            ..base.clone()
        })
        .unwrap();
    state
        .apply_config(KmsConfig {
            vault_addr: Some("http://LOCALHOST/".into()),
            ..base.clone()
        })
        .unwrap();
    for cfg in [
        KmsConfig {
            vault_addr: Some("https://localhost".into()),
            ..base.clone()
        },
        KmsConfig {
            vault_addr: Some("http://127.0.0.1:8080".into()),
            ..base.clone()
        },
        KmsConfig {
            vault_namespace: Some("other".into()),
            ..base
        },
    ] {
        assert!(state.apply_config(cfg).is_err());
    }
    let aws = KmsConfig {
        provider: KmsProvider::AwsKms,
        aws_region: Some("us-east-1".into()),
        aws_key_id: Some("alias/relayx".into()),
        access_key_id: Some("id".into()),
        ..Default::default()
    };
    state
        .apply_config(KmsConfig {
            secret_access_key: Some("secret".into()),
            session_token: Some("session".into()),
            ..aws.clone()
        })
        .unwrap();
    state
        .apply_config(KmsConfig {
            aws_endpoint: Some("https://kms.us-east-1.amazonaws.com:443".into()),
            ..aws.clone()
        })
        .unwrap();
    for cfg in [
        KmsConfig {
            aws_region: Some("us-east-2".into()),
            ..aws.clone()
        },
        KmsConfig {
            access_key_id: Some("other".into()),
            ..aws.clone()
        },
        KmsConfig {
            aws_endpoint: Some("http://127.0.0.1:9000".into()),
            ..aws.clone()
        },
    ] {
        assert!(state.apply_config(cfg).is_err());
    }
    state
        .apply_config(KmsConfig {
            secret_access_key: Some("new".into()),
            aws_endpoint: Some("http://127.0.0.1:9000".into()),
            ..aws
        })
        .unwrap();
    assert!(state.aws_kms.unwrap().config().session_token.is_none());
}
