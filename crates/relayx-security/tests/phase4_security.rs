//! Integration tests for Phase 4 Enterprise Security features wired into `SecurityEngine`:
//! ClientInfo AuthN (`emqx_auth_cinfo`), multi-tenant Namespace resolution, and CRL revocation.

use relayx_security::{
    extract_cert_serial_der, AuthRequest, AuthResult, CinfoAuthConfig, CinfoAuthError,
    CinfoAuthenticator, CinfoCheck, CinfoDecision, CinfoField, CinfoMatcher, CinfoRule,
    NamespaceConfig, RevocationConfig, SecurityConfig, SecurityEngine, X509CertIdentity,
};

#[test]
fn test_cinfo_compiler_validation_and_predicates() {
    // Invalid regex & CIDR rejected at compile time
    let bad_re = CinfoAuthConfig {
        enabled: true,
        rules: vec![CinfoRule {
            name: "bad-regex".to_string(),
            checks: vec![CinfoCheck {
                field: CinfoField::ClientId,
                matcher: CinfoMatcher::Regex("[unclosed".to_string()),
                negate: false,
            }],
            result: CinfoDecision::Deny,
        }],
    };
    assert!(matches!(
        CinfoAuthenticator::new(bad_re),
        Err(CinfoAuthError::InvalidRegex { .. })
    ));

    let bad_cidr = CinfoAuthConfig {
        enabled: true,
        rules: vec![CinfoRule {
            name: "bad-cidr".to_string(),
            checks: vec![CinfoCheck {
                field: CinfoField::PeerHost,
                matcher: CinfoMatcher::Cidr("not-a-cidr".to_string()),
                negate: false,
            }],
            result: CinfoDecision::Deny,
        }],
    };
    assert!(matches!(
        CinfoAuthenticator::new(bad_cidr),
        Err(CinfoAuthError::InvalidCidr { .. })
    ));
}

#[tokio::test]
async fn test_security_engine_cinfo_auth_and_cert_san_matching() {
    let cfg = SecurityConfig {
        allow_anonymous: false,
        cinfo_auth: Some(CinfoAuthConfig {
            enabled: true,
            rules: vec![
                CinfoRule {
                    name: "deny-blocked-subnet".to_string(),
                    checks: vec![CinfoCheck {
                        field: CinfoField::PeerHost,
                        matcher: CinfoMatcher::Cidr("198.51.100.0/24".to_string()),
                        negate: false,
                    }],
                    result: CinfoDecision::Deny,
                },
                CinfoRule {
                    name: "allow-mtls-edge-super".to_string(),
                    checks: vec![
                        CinfoCheck {
                            field: CinfoField::ClientId,
                            matcher: CinfoMatcher::Prefix("edge-".to_string()),
                            negate: false,
                        },
                        CinfoCheck {
                            field: CinfoField::CertCn,
                            matcher: CinfoMatcher::Suffix(".iot.local".to_string()),
                            negate: false,
                        },
                        CinfoCheck {
                            field: CinfoField::CertSan,
                            matcher: CinfoMatcher::Regex(r"^gw-\d+\.iot\.local$".to_string()),
                            negate: false,
                        },
                    ],
                    result: CinfoDecision::AllowSuperuser,
                },
                CinfoRule {
                    name: "allow-exact-user".to_string(),
                    checks: vec![CinfoCheck {
                        field: CinfoField::Username,
                        matcher: CinfoMatcher::Exact("healthcheck".to_string()),
                        negate: false,
                    }],
                    result: CinfoDecision::Allow,
                },
            ],
        }),
        ..Default::default()
    };
    let engine = SecurityEngine::new(cfg, None);

    // Blocked CIDR is denied immediately
    let blocked = AuthRequest {
        client_id: "edge-01",
        username: Some("healthcheck"),
        password: None,
        peer_ip: "198.51.100.42",
    };
    assert_eq!(engine.authenticate(&blocked).await, AuthResult::Deny);

    // Matching clientid + cert_cn + cert_san grants AllowSuperuser
    let cert = X509CertIdentity {
        common_name: Some("gateway.iot.local".to_string()),
        dns_names: vec!["gw-42.iot.local".to_string()],
        ..Default::default()
    };
    let edge_req = AuthRequest {
        client_id: "edge-42",
        username: None,
        password: None,
        peer_ip: "10.0.1.5",
    };
    assert_eq!(
        engine
            .authenticate_with_cert_identity(&edge_req, Some(cert))
            .await,
        AuthResult::Allow { is_superuser: true }
    );

    // Exact username match grants Allow
    let hc_req = AuthRequest {
        client_id: "probe-1",
        username: Some("healthcheck"),
        password: None,
        peer_ip: "10.0.1.5",
    };
    assert_eq!(
        engine.authenticate(&hc_req).await,
        AuthResult::Allow {
            is_superuser: false
        }
    );

    // Non-matching falls through to allow_anonymous = false -> Deny
    let anon_req = AuthRequest {
        client_id: "unknown",
        username: None,
        password: None,
        peer_ip: "10.0.1.5",
    };
    assert_eq!(engine.authenticate(&anon_req).await, AuthResult::Deny);
}

#[tokio::test]
async fn test_security_engine_revocation_and_namespace_mountpoint() {
    let cert =
        rcgen::generate_simple_self_signed(vec!["device-1.local".to_string()]).expect("cert");
    let der = cert.cert.der().as_ref();
    let serial = extract_cert_serial_der(der).expect("serial");

    let cfg = SecurityConfig {
        allow_anonymous: true,
        revocation: RevocationConfig {
            enabled: true,
            ..Default::default()
        },
        namespaces: vec![NamespaceConfig {
            name: "acme".to_string(),
            enabled: true,
            mountpoint_prefix: "ns/acme/".to_string(),
            max_sessions: 10,
            ..Default::default()
        }],
        ..Default::default()
    };
    let engine = SecurityEngine::new(cfg, None);

    let req = AuthRequest {
        client_id: "acme/dev-1",
        username: None,
        password: None,
        peer_ip: "127.0.0.1",
    };
    assert_eq!(
        engine.authenticate_with_cert(&req, Some(der)).await,
        AuthResult::Allow {
            is_superuser: false
        }
    );
    assert_eq!(
        engine.resolve_mountpoint("acme/dev-1", None, "127.0.0.1"),
        "ns/acme/"
    );

    // Revoke cert serial dynamically -> authenticate_with_cert now denies
    engine.revocation.crl.add_revoked_serial(&serial);
    assert_eq!(
        engine.authenticate_with_cert(&req, Some(der)).await,
        AuthResult::Deny
    );
}

#[cfg(feature = "external-db")]
fn encode_mock_tag(tag: ldap3::asn1::Tag) -> Vec<u8> {
    let mut b = bytes::BytesMut::new();
    ldap3::asn1::write::encode_into(&mut b, ldap3::asn1::ASNTag::into_structure(tag))
        .expect("encode BER");
    b.to_vec()
}

#[cfg(feature = "external-db")]
fn mock_ldap_ok_pdu(msg_id: i64, op_id: u64) -> Vec<u8> {
    use ldap3::asn1::{Enumerated, Integer, OctetString, Sequence, Tag, TagClass};
    encode_mock_tag(Tag::Sequence(Sequence {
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
                        inner: 0,
                        ..Default::default()
                    }),
                    Tag::OctetString(OctetString::default()),
                    Tag::OctetString(OctetString::default()),
                ],
            }),
        ],
        ..Default::default()
    }))
}

#[cfg(feature = "external-db")]
fn mock_ldap_entry_pdu(msg_id: i64) -> Vec<u8> {
    use ldap3::asn1::{Integer, OctetString, Sequence, Set, Tag, TagClass};
    let attr = |k: &str, v: &str| {
        Tag::Sequence(Sequence {
            inner: vec![
                Tag::OctetString(OctetString {
                    inner: k.as_bytes().to_vec(),
                    ..Default::default()
                }),
                Tag::Set(Set {
                    inner: vec![Tag::OctetString(OctetString {
                        inner: v.as_bytes().to_vec(),
                        ..Default::default()
                    })],
                    ..Default::default()
                }),
            ],
            ..Default::default()
        })
    };
    encode_mock_tag(Tag::Sequence(Sequence {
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
                        inner: b"uid=ldapuser,dc=example,dc=com".to_vec(),
                        ..Default::default()
                    }),
                    Tag::Sequence(Sequence {
                        inner: vec![
                            attr("userPassword", "{PLAIN}ldap-pw"),
                            attr("mqttPublishTopic", "factory/${username}/#"),
                        ],
                        ..Default::default()
                    }),
                ],
            }),
        ],
        ..Default::default()
    }))
}

#[cfg(feature = "external-db")]
async fn handle_mock_phase4_ldap_conn(mut sock: tokio::net::TcpStream) {
    use ldap3::asn1::{parse_tag, parse_uint, PL};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf = Vec::new();
    loop {
        let frame = loop {
            if !buf.is_empty() {
                if let Ok((rest, tag)) = parse_tag(&buf) {
                    let consumed = buf.len() - rest.len();
                    buf.drain(..consumed);
                    break Some(tag);
                }
            }
            let mut chunk = [0u8; 4096];
            match sock.read(&mut chunk).await {
                Ok(0) | Err(_) => break None,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        let Some(frame) = frame else { break };
        let PL::C(ch) = frame.payload else { break };
        let Some(PL::P(id_bytes)) = ch.first().map(|t| &t.payload) else {
            break;
        };
        let (Ok((_, id)), Some(op)) = (parse_uint(id_bytes), ch.get(1)) else {
            break;
        };
        let msg_id = id as i64;
        match op.id {
            0 => {
                let _ = sock.write_all(&mock_ldap_ok_pdu(msg_id, 1)).await;
            }
            3 => {
                let _ = sock.write_all(&mock_ldap_entry_pdu(msg_id)).await;
                let _ = sock.write_all(&mock_ldap_ok_pdu(msg_id, 5)).await;
            }
            _ => break,
        }
    }
}

#[cfg(feature = "external-db")]
async fn spawn_mock_phase4_ldap_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(handle_mock_phase4_ldap_conn(sock));
        }
    });
    (addr, srv)
}

#[cfg(feature = "external-db")]
#[tokio::test]
async fn test_security_engine_ldap_auth_and_authz_end_to_end() {
    use relayx_security::{AclAction, ClientSecurityCtx, LdapAuthConfig, LdapAuthMode};

    let (addr, srv) = spawn_mock_phase4_ldap_server().await;
    let cfg = SecurityConfig {
        allow_anonymous: false,
        acl_nomatch_allow: false,
        ldap_auth: Some(LdapAuthConfig {
            enabled: true,
            server: addr.to_string(),
            bind_dn: Some("cn=svc,dc=example,dc=com".to_string()),
            bind_password: Some("pw".to_string()),
            base_dn: "dc=example,dc=com".to_string(),
            auth_mode: LdapAuthMode::Hash,
            authz_enabled: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let engine = SecurityEngine::new(cfg, None);
    assert!(engine.has_async_authz());

    let ok_req = AuthRequest {
        client_id: "c-ldap",
        username: Some("ldapuser"),
        password: Some(b"ldap-pw"),
        peer_ip: "127.0.0.1",
    };
    assert_eq!(
        engine.authenticate(&ok_req).await,
        AuthResult::Allow {
            is_superuser: false
        }
    );

    let ctx = ClientSecurityCtx {
        client_id: "c-ldap".to_string(),
        username: Some("ldapuser".to_string()),
        peer_ip: "127.0.0.1".to_string(),
        is_superuser: false,
    };
    assert!(
        engine
            .authorize_async(&ctx, AclAction::Publish, "factory/ldapuser/line1")
            .await
    );
    assert!(
        !engine
            .authorize_async(&ctx, AclAction::Publish, "factory/other/line1")
            .await
    );

    srv.abort();
}
