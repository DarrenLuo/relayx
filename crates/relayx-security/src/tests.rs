use super::*;
use relayx_storage::StoredAclRule;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn test_auth_multi_algo_and_jwt_acl_claims() {
    let sec = SecurityEngine::new(
        SecurityConfig {
            allow_anonymous: false,
            jwt_secret: Some("supersecret".into()),
            acl_nomatch_allow: false,
            ..Default::default()
        },
        None,
    );
    sec.add_user("alice".into(), "pass123", false);
    sec.add_user_with_algo(
        "bob".into(),
        "pbkdf2pw",
        false,
        PasswordHashAlgo::Pbkdf2Sha256 { iterations: 2048 },
    );
    sec.add_user_with_algo("carol".into(), "sha512pw", true, PasswordHashAlgo::Sha512);

    for (u, pw, expected_super) in [
        ("alice", b"pass123".as_slice(), false),
        ("bob", b"pbkdf2pw".as_slice(), false),
        ("carol", b"sha512pw".as_slice(), true),
    ] {
        let res = sec
            .authenticate(&AuthRequest {
                client_id: "dev1",
                username: Some(u),
                password: Some(pw),
                peer_ip: "127.0.0.1",
            })
            .await;
        assert_eq!(
            res,
            AuthResult::Allow {
                is_superuser: expected_super
            }
        );
    }

    let token = sign_jwt(
        &serde_json::json!({
            "clientid": "jwt-dev",
            "exp": 9999999999u64,
            "acl": {
                "pub": ["jwt/${clientid}/#"],
                "sub": ["eq exact/+/topic"]
            }
        }),
        "supersecret",
        JwtAlgorithm::Hs512,
    );
    let res = sec
        .authenticate(&AuthRequest {
            client_id: "jwt-dev",
            username: None,
            password: Some(token.as_bytes()),
            peer_ip: "127.0.0.1",
        })
        .await;
    assert_eq!(
        res,
        AuthResult::Allow {
            is_superuser: false
        }
    );

    let jwt_ctx = ClientSecurityCtx {
        client_id: "jwt-dev".into(),
        username: None,
        peer_ip: "127.0.0.1".into(),
        is_superuser: false,
    };
    assert!(sec.authorize(&jwt_ctx, AclAction::Publish, "jwt/jwt-dev/a"));
    assert!(!sec.authorize(&jwt_ctx, AclAction::Publish, "jwt/other/a"));
    assert!(sec.authorize(&jwt_ctx, AclAction::Subscribe, "exact/+/topic"));
    assert!(!sec.authorize(&jwt_ctx, AclAction::Subscribe, "exact/foo/topic"));
}

#[test]
fn test_static_acl_cidr_placeholders_and_cache() {
    let sec = SecurityEngine::new(
        SecurityConfig {
            allow_anonymous: false,
            acl_nomatch_allow: false,
            ..Default::default()
        },
        None,
    );
    sec.add_acl_rule(StoredAclRule {
        id: "r1".into(),
        permission: "allow".into(),
        action: "publish".into(),
        username: None,
        clientid: None,
        ipaddr: Some("10.0.0.0/8".into()),
        topic: "org/${cert_cn}/ip/${peerhost}/${clientid}/#".into(),
    });
    sec.set_client_cert_identity(
        "dev1",
        X509CertIdentity {
            common_name: Some("acme-corp".into()),
            ..Default::default()
        },
    );
    let ctx_in_cidr = ClientSecurityCtx {
        client_id: "dev1".into(),
        username: Some("alice".into()),
        peer_ip: "10.42.1.9".into(),
        is_superuser: false,
    };
    let ctx_out_cidr = ClientSecurityCtx {
        client_id: "dev1".into(),
        username: Some("alice".into()),
        peer_ip: "192.168.1.9".into(),
        is_superuser: false,
    };
    assert!(sec.authorize(
        &ctx_in_cidr,
        AclAction::Publish,
        "org/acme-corp/ip/10.42.1.9/dev1/temp"
    ));
    assert!(!sec.authorize(
        &ctx_out_cidr,
        AclAction::Publish,
        "org/acme-corp/ip/192.168.1.9/dev1/temp"
    ));

    let hits_before = sec.authz_cache.stats().hits;
    assert!(sec.authorize(
        &ctx_in_cidr,
        AclAction::Publish,
        "org/acme-corp/ip/10.42.1.9/dev1/temp"
    ));
    assert!(sec.authz_cache.stats().hits > hits_before);
}

#[tokio::test]
async fn test_http_authz_webhook_and_flapping_autoban() {
    // Minimal loopback HTTP AuthZ webhook server
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 1024];
                let mut expected_total: Option<usize> = None;
                loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            raw.extend_from_slice(&tmp[..n]);
                            if expected_total.is_none() {
                                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                    let hdrs = String::from_utf8_lossy(&raw[..pos]);
                                    let cl = hdrs
                                        .lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            if k.eq_ignore_ascii_case("content-length") {
                                                v.trim().parse::<usize>().ok()
                                            } else {
                                                None
                                            }
                                        })
                                        .unwrap_or(0);
                                    expected_total = Some(pos + 4 + cl);
                                }
                            }
                            if let Some(tot) = expected_total {
                                if raw.len() >= tot {
                                    break;
                                }
                            }
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&raw);
                let body = if req_str.contains("\"allowed/topic\"") {
                    r#"{"result":"allow"}"#
                } else {
                    r#"{"result":"deny"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let sec = SecurityEngine::new(
        SecurityConfig {
            allow_anonymous: true,
            acl_nomatch_allow: false,
            http_authz_url: Some(format!("http://{}/authz", addr)),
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

    let ctx = ClientSecurityCtx {
        client_id: "wh-cli".into(),
        username: Some("u1".into()),
        peer_ip: "127.0.0.1".into(),
        is_superuser: false,
    };
    assert!(
        sec.authorize_async(&ctx, AclAction::Publish, "allowed/topic")
            .await
    );
    assert!(
        !sec.authorize_async(&ctx, AclAction::Publish, "blocked/topic")
            .await
    );

    // Flapping auto-ban on 2nd disconnect + alarm + audit entry
    assert!(!sec.on_client_disconnected("flapper"));
    assert!(sec.on_client_disconnected("flapper"));
    let auth = sec
        .authenticate(&AuthRequest {
            client_id: "flapper",
            username: None,
            password: None,
            peer_ip: "127.0.0.1",
        })
        .await;
    assert_eq!(auth, AuthResult::Banned);
    assert_eq!(sec.alarms.active_count(), 1);
    assert!(!sec.audit.is_empty());
}

fn seed_enterprise_security_state(
    dir: &std::path::Path,
    ds_cfg: &relayx_storage::DurableStorageConfig,
) {
    use relayx_storage::{
        SegmentedDurableStorage, StoredAutoSubscribeRule, StoredTopicRewriteRule,
    };
    let store = Arc::new(SegmentedDurableStorage::open_with_config(dir, ds_cfg.clone()).unwrap());
    let sec = SecurityEngine::new(
        SecurityConfig {
            allow_anonymous: false,
            acl_nomatch_allow: false,
            ..Default::default()
        },
        Some(store.clone()),
    );
    sec.add_user_with_algo(
        "persist-u".into(),
        "p@ss",
        false,
        PasswordHashAlgo::Pbkdf2Sha256 { iterations: 1000 },
    );
    sec.add_acl_rule(StoredAclRule {
        id: "p1".into(),
        permission: "allow".into(),
        action: "all".into(),
        username: Some("persist-u".into()),
        clientid: None,
        ipaddr: Some("10.0.0.0/8".into()),
        topic: "eq literal/+/topic".into(),
    });
    sec.auto_subscribe.add_rule(StoredAutoSubscribeRule {
        topic: "auto/${clientid}".into(),
        qos: 1,
        rh: 0,
        rap: false,
        nl: false,
    });
    sec.topic_rewrite
        .add_rule(StoredTopicRewriteRule {
            action: "publish".into(),
            source_topic: "old/#".into(),
            re: r"^old/(.+)$".into(),
            dest_topic: "new/$1".into(),
        })
        .unwrap();
    sec.alarms
        .activate("disk_full", "Disk > 95%", serde_json::json!({"pct": 96}));
    sec.audit.record(
        "admin",
        "add_user",
        "persist-u",
        "success",
        Some("127.0.0.1".into()),
        serde_json::json!({}),
    );
    store.compact_now().unwrap();
}

#[tokio::test]
async fn test_security_with_segmented_durable_storage_restart_and_scram() {
    use relayx_storage::{DurableStorageConfig, SegmentedDurableStorage};

    let dir = std::env::temp_dir().join(format!("relayx-sec-ds-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ds_cfg = DurableStorageConfig {
        group_commit_interval_ms: 0,
        sync_on_commit: false,
        enable_background_compaction: false,
        ..Default::default()
    };
    seed_enterprise_security_state(&dir, &ds_cfg);

    let store2 = Arc::new(SegmentedDurableStorage::open_with_config(&dir, ds_cfg).unwrap());
    let sec2 = SecurityEngine::new(
        SecurityConfig {
            allow_anonymous: false,
            acl_nomatch_allow: false,
            ..Default::default()
        },
        Some(store2),
    );
    let auth = sec2
        .authenticate(&AuthRequest {
            client_id: "c1",
            username: Some("persist-u"),
            password: Some(b"p@ss"),
            peer_ip: "10.1.2.3",
        })
        .await;
    assert_eq!(
        auth,
        AuthResult::Allow {
            is_superuser: false
        }
    );

    let ctx = ClientSecurityCtx {
        client_id: "c1".into(),
        username: Some("persist-u".into()),
        peer_ip: "10.1.2.3".into(),
        is_superuser: false,
    };
    assert!(sec2.authorize(&ctx, AclAction::Publish, "literal/+/topic"));
    assert!(!sec2.authorize(&ctx, AclAction::Publish, "literal/foo/topic"));
    assert_eq!(sec2.auto_subscribe.list_rules().len(), 1);
    assert_eq!(
        sec2.topic_rewrite
            .rewrite(AclAction::Publish, "old/a/b", "c1", None)
            .as_deref(),
        Some("new/a/b")
    );
    assert_eq!(sec2.alarms.active_count(), 1);
    assert_eq!(sec2.audit.recent(10).len(), 1);

    sec2.add_scram_user("scram-u".into(), "scram-pw", 4096, true);
    let mut client = ScramClientState::new("scram-u", b"scram-pw".to_vec());
    let mut server = ScramServerState::new();
    let c1 = client.client_first_message();
    let ScramStepResult::Continue { auth_data: s1 } =
        sec2.scram_step(&mut server, &c1, "scram-c1", "10.1.2.3")
    else {
        panic!("expected SCRAM Continue");
    };
    let c2 = client.handle_server_first(&s1).unwrap();
    let ScramStepResult::Success {
        username,
        is_superuser,
        server_final_data: s2,
    } = sec2.scram_step(&mut server, &c2, "scram-c1", "10.1.2.3")
    else {
        panic!("expected SCRAM Success");
    };
    assert_eq!(username, "scram-u");
    assert!(is_superuser);
    client.verify_server_final(&s2).unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_session_takeover_invalidates_authz_cache_and_stale_cert() {
    let sec = SecurityEngine::new(
        SecurityConfig {
            allow_anonymous: true,
            acl_nomatch_allow: false,
            ..Default::default()
        },
        None,
    );
    sec.add_acl_rule(StoredAclRule {
        id: "mtls-cidr".into(),
        permission: "allow".into(),
        action: "publish".into(),
        username: None,
        clientid: None,
        ipaddr: Some("10.0.0.0/8".into()),
        topic: "tenant/${cert_cn}/#".into(),
    });

    let res1 = sec
        .authenticate_with_cert_identity(
            &AuthRequest {
                client_id: "shared-cid",
                username: None,
                password: None,
                peer_ip: "10.1.1.1",
            },
            Some(X509CertIdentity {
                common_name: Some("acme".into()),
                ..Default::default()
            }),
        )
        .await;
    assert_eq!(
        res1,
        AuthResult::Allow {
            is_superuser: false
        }
    );

    let ctx1 = ClientSecurityCtx {
        client_id: "shared-cid".into(),
        username: None,
        peer_ip: "10.1.1.1".into(),
        is_superuser: false,
    };
    assert!(sec.authorize(&ctx1, AclAction::Publish, "tenant/acme/data"));

    let res2 = sec
        .authenticate(&AuthRequest {
            client_id: "shared-cid",
            username: None,
            password: None,
            peer_ip: "192.168.1.50",
        })
        .await;
    assert_eq!(
        res2,
        AuthResult::Allow {
            is_superuser: false
        }
    );
    assert!(
        sec.get_client_cert_identity("shared-cid").is_none(),
        "stale mTLS cert must be cleared on non-mTLS takeover"
    );

    let ctx2 = ClientSecurityCtx {
        client_id: "shared-cid".into(),
        username: None,
        peer_ip: "192.168.1.50".into(),
        is_superuser: false,
    };
    assert!(!sec.authorize(&ctx2, AclAction::Publish, "tenant/acme/data"));

    let ctx3 = ClientSecurityCtx {
        client_id: "shared-cid".into(),
        username: None,
        peer_ip: "10.1.1.2".into(),
        is_superuser: false,
    };
    assert!(!sec.authorize(&ctx3, AclAction::Publish, "tenant/acme/data"));
}

#[tokio::test]
async fn test_cluster_rlog_user_and_acl_replication_helpers() {
    let sec = SecurityEngine::new(SecurityConfig::default(), None);
    sec.add_user_with_algo(
        "repl-user".into(),
        "repl-pw",
        false,
        PasswordHashAlgo::Sha512,
    );
    let stored = sec.get_stored_user("repl-user").expect("stored user");
    let sec_replica = SecurityEngine::new(
        SecurityConfig {
            allow_anonymous: false,
            acl_nomatch_allow: false,
            ..Default::default()
        },
        None,
    );
    sec_replica.upsert_stored_user(stored);
    let repl_auth = sec_replica
        .authenticate(&AuthRequest {
            client_id: "r1",
            username: Some("repl-user"),
            password: Some(b"repl-pw"),
            peer_ip: "127.0.0.1",
        })
        .await;
    assert_eq!(
        repl_auth,
        AuthResult::Allow {
            is_superuser: false
        }
    );

    sec_replica.replace_acl_rules(vec![StoredAclRule {
        id: "repl-acl".into(),
        permission: "allow".into(),
        action: "publish".into(),
        username: Some("repl-user".into()),
        clientid: None,
        ipaddr: None,
        topic: "replicated/#".into(),
    }]);
    let repl_ctx = ClientSecurityCtx {
        client_id: "r1".into(),
        username: Some("repl-user".into()),
        peer_ip: "127.0.0.1".into(),
        is_superuser: false,
    };
    assert!(sec_replica.authorize(&repl_ctx, AclAction::Publish, "replicated/ok"));
    assert!(!sec_replica.authorize(&repl_ctx, AclAction::Publish, "other/no"));
}

#[tokio::test]
async fn test_security_engine_rate_limiter_integration() {
    let sec = SecurityManager::new(
        SecurityConfig {
            rate_limit: RateLimitConfig {
                listener: ListenerLimiterConfig {
                    enabled: true,
                    max_conn_rate: 10,
                    burst: 2,
                },
                client: ClientLimiterConfig {
                    enabled: true,
                    max_msg_rate: 10,
                    msg_burst: 2,
                    max_byte_rate: 1000,
                    byte_burst: 100,
                    max_tracked_clients: 100,
                },
            },
            ..Default::default()
        },
        None,
    );
    assert!(sec.rate_limiter.is_enabled());
    assert!(sec.check_conn_rate());
    assert!(sec.check_conn_rate());
    assert!(!sec.check_conn_rate()); // throttled after burst=2

    assert!(sec
        .rate_limiter
        .client
        .check_publish("c1", 1, 60)
        .is_allowed());
    assert!(!sec
        .rate_limiter
        .client
        .check_publish("c1", 1, 60)
        .is_allowed()); // exceeds 100B burst
    sec.on_client_disconnected("c1");
    assert_eq!(sec.rate_limiter.client.tracked_clients(), 0);
}

#[test]
fn subscription_identity_values_cannot_inject_levels_or_wildcards() {
    assert!(matches!(
        expand_client_placeholders("fixed/#", "", None, "", None),
        std::borrow::Cow::Borrowed("fixed/#")
    ));
    for value in ["", "bad/level", "abc+", "bad#", "a\0b"] {
        assert_eq!(
            expand_auto_subscribe_placeholders("${clientid}/#", value, None, None, None),
            None
        );
        assert_eq!(
            expand_auto_subscribe_placeholders("${username}/+", "id", Some(value), None, None),
            None
        );
        assert_eq!(
            expand_auto_subscribe_placeholders("${cert_cn}", "id", None, None, Some(value)),
            None
        );
        assert_eq!(
            expand_auto_subscribe_placeholders("${peerhost}", "id", None, Some(value), None),
            None
        );
    }
    let manager = AutoSubscribeManager::new(
        vec![
            relayx_storage::StoredAutoSubscribeRule {
                topic: "devices/${clientid}/+/#".into(),
                qos: 1,
                rh: 0,
                rap: false,
                nl: false,
            },
            relayx_storage::StoredAutoSubscribeRule {
                topic: "${username}/#".into(),
                qos: 1,
                rh: 0,
                rap: false,
                nl: false,
            },
        ],
        None,
    );
    let topics = manager.expand_for_client("id", Some("#"), "invalid/ip", None);
    assert_eq!(topics.len(), 1);
    assert_eq!(topics[0].topic, "devices/id/+/#");
    assert_eq!(
        expand_auto_subscribe_placeholders("${clientid}", "${username}", Some("#"), None, None)
            .as_deref(),
        Some("${username}")
    );
}
