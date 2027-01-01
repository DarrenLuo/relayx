use super::*;
use bytes::BytesMut;
use ldap3::asn1::{
    parse_tag, parse_uint, write, ASNTag, Enumerated, Integer, OctetString, Sequence, Set,
    StructureTag, Tag, TagClass, PL,
};
use ldap3::controls::{ControlParser, PagedResults, RawControl};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const OP_BIND_REQUEST: u64 = 0;
const OP_BIND_RESPONSE: u64 = 1;
const OP_UNBIND_REQUEST: u64 = 2;
const OP_SEARCH_REQUEST: u64 = 3;
const OP_SEARCH_RESULT_ENTRY: u64 = 4;
const OP_SEARCH_RESULT_DONE: u64 = 5;
const OP_EXTENDED_REQUEST: u64 = 23;
const OP_EXTENDED_RESPONSE: u64 = 24;

fn encode_tag(tag: Tag) -> Vec<u8> {
    let mut buf = BytesMut::new();
    write::encode_into(&mut buf, tag.into_structure()).expect("encode BER");
    buf.to_vec()
}

async fn read_ldap_message<S>(stream: &mut S, buf: &mut Vec<u8>) -> Option<StructureTag>
where
    S: tokio::io::AsyncRead + Unpin,
{
    loop {
        if !buf.is_empty() {
            if let Ok((rest, tag)) = parse_tag(buf) {
                let consumed = buf.len() - rest.len();
                buf.drain(..consumed);
                return Some(tag);
            }
        }
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn tag_bytes(tag: &StructureTag) -> Option<&[u8]> {
    match &tag.payload {
        PL::P(b) => Some(b.as_slice()),
        PL::C(_) => None,
    }
}

fn tag_children(tag: &StructureTag) -> Option<&[StructureTag]> {
    match &tag.payload {
        PL::C(v) => Some(v.as_slice()),
        PL::P(_) => None,
    }
}

fn collect_primitive_strings(tag: &StructureTag, out: &mut String) {
    match &tag.payload {
        PL::P(b) => {
            out.push_str(&String::from_utf8_lossy(b));
            out.push(' ');
        }
        PL::C(items) => {
            for item in items {
                collect_primitive_strings(item, out);
            }
        }
    }
}

fn ldap_result_pdu(msg_id: i64, op_id: u64, code: i64, controls: Option<Vec<Tag>>) -> Vec<u8> {
    let mut inner = vec![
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
    ];
    if let Some(ctrls) = controls {
        inner.push(Tag::Sequence(Sequence {
            id: 0,
            class: TagClass::Context,
            inner: ctrls,
        }));
    }
    encode_tag(Tag::Sequence(Sequence {
        inner,
        ..Default::default()
    }))
}

fn mock_entry_pdu(msg_id: i64, dn: &str, attrs: &[(&str, &[&str])]) -> Vec<u8> {
    let partial_attrs = attrs
        .iter()
        .map(|(k, vs)| {
            Tag::Sequence(Sequence {
                inner: vec![
                    Tag::OctetString(OctetString {
                        inner: k.as_bytes().to_vec(),
                        ..Default::default()
                    }),
                    Tag::Set(Set {
                        inner: vs
                            .iter()
                            .map(|v| {
                                Tag::OctetString(OctetString {
                                    inner: v.as_bytes().to_vec(),
                                    ..Default::default()
                                })
                            })
                            .collect(),
                        ..Default::default()
                    }),
                ],
                ..Default::default()
            })
        })
        .collect();
    encode_tag(Tag::Sequence(Sequence {
        inner: vec![
            Tag::Integer(Integer {
                inner: msg_id,
                ..Default::default()
            }),
            Tag::Sequence(Sequence {
                id: OP_SEARCH_RESULT_ENTRY,
                class: TagClass::Application,
                inner: vec![
                    Tag::OctetString(OctetString {
                        inner: dn.as_bytes().to_vec(),
                        ..Default::default()
                    }),
                    Tag::Sequence(Sequence {
                        inner: partial_attrs,
                        ..Default::default()
                    }),
                ],
            }),
        ],
        ..Default::default()
    }))
}

fn extract_paged_cookie(msg_children: &[StructureTag]) -> Vec<u8> {
    let Some(ctrls_tag) = msg_children.get(2) else {
        return Vec::new();
    };
    let Some(ctrls) = tag_children(ctrls_tag) else {
        return Vec::new();
    };
    for ctrl in ctrls {
        let Some(parts) = tag_children(ctrl) else {
            continue;
        };
        let oid = parts
            .first()
            .and_then(tag_bytes)
            .map(|b| String::from_utf8_lossy(b).into_owned());
        if oid.as_deref() == Some(LDAP_PAGED_RESULTS_OID) {
            if let Some(val) = parts.last().and_then(tag_bytes) {
                return PagedResults::parse(val).cookie;
            }
        }
    }
    Vec::new()
}

fn paged_results_control_tag(size: i32, cookie: &[u8]) -> Tag {
    let raw: RawControl = PagedResults {
        size,
        cookie: cookie.to_vec(),
    }
    .into();
    let mut seq = vec![Tag::OctetString(OctetString {
        inner: raw.ctype.into_bytes(),
        ..Default::default()
    })];
    if let Some(val) = raw.val {
        seq.push(Tag::OctetString(OctetString {
            inner: val,
            ..Default::default()
        }));
    }
    Tag::Sequence(Sequence {
        inner: seq,
        ..Default::default()
    })
}

#[test]
fn test_ldap_escaping_and_filter_expansion() {
    // Filter parser via ldap3 handles compound, substring, >=, <=, ~=, and embedded >=
    assert!(
        ldap3::parse_filter("(&(uid=alice)(|(role=admin)(!(disabled=*))(dept=eng*01)))").is_ok()
    );
    assert!(ldap3::parse_filter("(uid=alice>=admin)").is_ok());
    assert!(ldap3::parse_filter("(age>=21)").is_ok());
    assert!(ldap3::parse_filter("(age<=65)").is_ok());
    assert!(ldap3::parse_filter("(cn~=alice)").is_ok());

    assert_eq!(
        escape_ldap_filter_value("a)(uid=*\\0"),
        "a\\29\\28uid=\\2a\\5c0"
    );
    assert_eq!(
        escape_ldap_dn_value(" #alice,ou=evil "),
        "\\20#alice\\2cou\\3devil\\20"
    );
    assert_eq!(escape_ldap_dn_value("#root"), "\\23root");

    // Regression: single-pass placeholder expansion prevents second-order expansion
    let expanded = expand_ldap_filter(
        "(&(uid=${username})(cn=${clientid})(ip=${peerhost}))",
        "real-client",
        Some("${clientid}"),
        "10.0.0.1",
        None,
    );
    assert_eq!(
        expanded,
        "(&(uid=${clientid})(cn=real-client)(ip=10.0.0.1))"
    );
}

#[test]
fn test_verify_ldap_password_formats() {
    assert!(verify_ldap_password(b"$ecret123", "$ecret123"));
    assert!(!verify_ldap_password(b"wrong", "$ecret123"));
    let sha_hash = format!("{{SHA256}}{}", BASE64_STD.encode(Sha256::digest(b"s3cr3t")));
    assert!(verify_ldap_password(b"s3cr3t", &sha_hash));
    assert!(!verify_ldap_password(b"wrong", &sha_hash));

    let salt = b"salt1234";
    let mut h = Sha256::new();
    h.update(b"hunter2");
    h.update(salt);
    let mut combined = h.finalize().to_vec();
    combined.extend_from_slice(salt);
    let ssha = format!("{{SSHA256}}{}", BASE64_STD.encode(combined));
    assert!(verify_ldap_password(b"hunter2", &ssha));
    assert!(!verify_ldap_password(b"hunter3", &ssha));

    assert!(verify_ldap_password(b"plainpw", "{PLAIN}plainpw"));
    assert!(!verify_ldap_password(b"other", "{PLAIN}plainpw"));
}

async fn handle_mock_ldap_conn<S>(mut stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let alice_sha = format!(
        "{{SHA256}}{}",
        BASE64_STD.encode(Sha256::digest(b"alice-pass"))
    );
    let mut buf = Vec::new();
    while let Some(frame) = read_ldap_message(&mut stream, &mut buf).await {
        let Some(children) = tag_children(&frame) else {
            break;
        };
        if children.len() < 2 {
            break;
        }
        let Some(id_bytes) = tag_bytes(&children[0]) else {
            break;
        };
        let Ok((_, msg_id)) = parse_uint(id_bytes) else {
            break;
        };
        let msg_id = msg_id as i64;
        let op = &children[1];
        match op.id {
            OP_BIND_REQUEST => {
                let Some(parts) = tag_children(op) else {
                    break;
                };
                let dn = parts
                    .get(1)
                    .and_then(tag_bytes)
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .unwrap_or_default();
                let pw = parts
                    .get(2)
                    .and_then(tag_bytes)
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .unwrap_or_default();
                let code = if (dn == "cn=service,dc=example,dc=com" && pw == "svc-secret")
                    || (dn == "uid=bob,ou=users,dc=example,dc=com" && pw == "bob-pass")
                {
                    0
                } else {
                    49
                };
                let resp = ldap_result_pdu(msg_id, OP_BIND_RESPONSE, code, None);
                let _ = stream.write_all(&resp).await;
            }
            OP_SEARCH_REQUEST => {
                let mut filter_text = String::new();
                if let Some(filter_tag) = tag_children(op).and_then(|c| c.get(6)) {
                    collect_primitive_strings(filter_tag, &mut filter_text);
                }
                if filter_text.contains("alice") {
                    let entry = mock_entry_pdu(
                        msg_id,
                        "uid=alice,ou=users,dc=example,dc=com",
                        &[
                            ("userPassword", &[alice_sha.as_str()]),
                            ("isSuperuser", &["true"]),
                            ("mqttPublishTopic", &["sensors/alice/#"]),
                            ("mqttSubscribeTopic", &["commands/alice/+"]),
                            ("mqttAcl", &["deny:publish:sensors/alice/secret"]),
                        ],
                    );
                    let _ = stream.write_all(&entry).await;
                } else if filter_text.contains("bob") {
                    let entry = mock_entry_pdu(
                        msg_id,
                        "uid=bob,ou=users,dc=example,dc=com",
                        &[
                            ("isSuperuser", &["false"]),
                            ("mqttAllTopic", &["devices/bob/#"]),
                        ],
                    );
                    let _ = stream.write_all(&entry).await;
                }
                let done = ldap_result_pdu(msg_id, OP_SEARCH_RESULT_DONE, 0, None);
                let _ = stream.write_all(&done).await;
            }
            OP_UNBIND_REQUEST => break,
            _ => break,
        }
    }
}

#[tokio::test]
async fn test_ldap_v3_tcp_hash_bind_and_authz() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(handle_mock_ldap_conn(sock));
        }
    });

    // 1. Hash mode AuthN + AuthZ
    let hash_cfg = LdapAuthConfig {
        enabled: true,
        server: addr.to_string(),
        bind_dn: Some("cn=service,dc=example,dc=com".to_string()),
        bind_password: Some("svc-secret".to_string()),
        base_dn: "ou=users,dc=example,dc=com".to_string(),
        auth_mode: LdapAuthMode::Hash,
        authz_enabled: true,
        ..Default::default()
    };
    let provider = LdapAuthProvider::new(hash_cfg);
    assert_eq!(
        provider.authenticate("alice", b"alice-pass").await,
        DbAuthOutcome::Allow { is_superuser: true }
    );
    assert_eq!(
        provider.authenticate("alice", b"wrong-pass").await,
        DbAuthOutcome::Deny
    );
    assert_eq!(
        provider.authenticate("ghost", b"any").await,
        DbAuthOutcome::Ignore
    );

    // AuthZ: explicit deny overrides wildcard allow
    assert_eq!(
        provider
            .authorize(
                "c1",
                Some("alice"),
                "127.0.0.1",
                None,
                AclAction::Publish,
                "sensors/alice/temp"
            )
            .await,
        Some(true)
    );
    assert_eq!(
        provider
            .authorize(
                "c1",
                Some("alice"),
                "127.0.0.1",
                None,
                AclAction::Publish,
                "sensors/alice/secret"
            )
            .await,
        Some(false)
    );
    assert_eq!(
        provider
            .authorize(
                "c1",
                Some("alice"),
                "127.0.0.1",
                None,
                AclAction::Subscribe,
                "commands/alice/reboot"
            )
            .await,
        Some(true)
    );

    // 2. Bind mode AuthN (search-then-bind + empty password rejected)
    let bind_cfg = LdapAuthConfig {
        enabled: true,
        server: addr.to_string(),
        bind_dn: Some("cn=service,dc=example,dc=com".to_string()),
        bind_password: Some("svc-secret".to_string()),
        base_dn: "ou=users,dc=example,dc=com".to_string(),
        auth_mode: LdapAuthMode::Bind,
        ..Default::default()
    };
    let bind_provider = LdapAuthProvider::new(bind_cfg);
    assert_eq!(
        bind_provider.authenticate("bob", b"bob-pass").await,
        DbAuthOutcome::Allow {
            is_superuser: false
        }
    );
    assert_eq!(
        bind_provider.authenticate("bob", b"").await,
        DbAuthOutcome::Deny
    );
    assert_eq!(
        bind_provider.authenticate("bob", b"wrong").await,
        DbAuthOutcome::Deny
    );

    server.abort();
}

#[tokio::test]
async fn test_ldaps_tls_bind_and_search() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let certs = relayx_common::tls::load_pem_certs_from_str(&cert_pem).expect("certs");
    let key = relayx_common::tls::load_pem_key_from_str(&key_pem).expect("key");
    let srv_cfg = rustls::ServerConfig::builder_with_provider(relayx_common::tls::ring_provider())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ldaps");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(sock).await {
                    handle_mock_ldap_conn(tls).await;
                }
            });
        }
    });

    let cfg = LdapAuthConfig {
        enabled: true,
        server: addr.to_string(),
        use_tls: true,
        tls: Some(ClientTlsConfig {
            ca_cert_pem: Some(cert_pem),
            server_name: Some("localhost".to_string()),
            ..Default::default()
        }),
        user_dn_template: Some("uid=${username},ou=users,dc=example,dc=com".to_string()),
        auth_mode: LdapAuthMode::Bind,
        ..Default::default()
    };
    let provider = LdapAuthProvider::new(cfg);
    assert_eq!(
        provider.authenticate("bob", b"bob-pass").await,
        DbAuthOutcome::Allow {
            is_superuser: false
        }
    );
    assert_eq!(
        provider.authenticate("bob", b"bad").await,
        DbAuthOutcome::Deny
    );

    server.abort();
}

#[tokio::test]
async fn test_ldap_connection_pool_reuse() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let accepts = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind pool");
    let addr = listener.local_addr().expect("addr");
    let accepts_srv = Arc::clone(&accepts);
    let server = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            accepts_srv.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(handle_mock_ldap_conn(sock));
        }
    });

    let cfg = LdapAuthConfig {
        enabled: true,
        server: addr.to_string(),
        bind_dn: Some("cn=service,dc=example,dc=com".to_string()),
        bind_password: Some("svc-secret".to_string()),
        base_dn: "ou=users,dc=example,dc=com".to_string(),
        auth_mode: LdapAuthMode::Hash,
        authz_enabled: true,
        pool_size: 4,
        ..Default::default()
    };
    let provider = LdapAuthProvider::new(cfg);

    for _ in 0..4 {
        assert_eq!(
            provider.authenticate("alice", b"alice-pass").await,
            DbAuthOutcome::Allow { is_superuser: true }
        );
    }
    let stats = provider.pool_stats();
    assert_eq!(stats.misses, 1);
    assert_eq!(stats.hits, 3);
    assert_eq!(stats.idle_connections, 1);
    assert_eq!(accepts.load(Ordering::Relaxed), 1);

    server.abort();
}

async fn handle_stalling_first_search_conn(
    mut sock: tokio::net::TcpStream,
    search_arrived: Arc<tokio::sync::Notify>,
) {
    let mut buf = Vec::new();
    while let Some(frame) = read_ldap_message(&mut sock, &mut buf).await {
        let Some(children) = tag_children(&frame) else {
            break;
        };
        let Some(id_bytes) = tag_bytes(&children[0]) else {
            break;
        };
        let Ok((_, msg_id)) = parse_uint(id_bytes) else {
            break;
        };
        let msg_id = msg_id as i64;
        match children[1].id {
            OP_BIND_REQUEST => {
                let resp = ldap_result_pdu(msg_id, OP_BIND_RESPONSE, 0, None);
                let _ = sock.write_all(&resp).await;
            }
            OP_SEARCH_REQUEST => {
                search_arrived.notify_one();
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                let done = ldap_result_pdu(msg_id, OP_SEARCH_RESULT_DONE, 0, None);
                let _ = sock.write_all(&done).await;
            }
            _ => break,
        }
    }
}

#[tokio::test]
async fn test_ldap_pool_cancel_safety_discards_in_flight_conn() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let accepts = Arc::new(AtomicUsize::new(0));
    let search_arrived = Arc::new(tokio::sync::Notify::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accepts_srv = Arc::clone(&accepts);
    let arrived_srv = Arc::clone(&search_arrived);

    let server = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let n = accepts_srv.fetch_add(1, Ordering::Relaxed);
            if n == 0 {
                tokio::spawn(handle_stalling_first_search_conn(
                    sock,
                    Arc::clone(&arrived_srv),
                ));
            } else {
                tokio::spawn(handle_mock_ldap_conn(sock));
            }
        }
    });

    let provider = LdapAuthProvider::new(LdapAuthConfig {
        enabled: true,
        server: addr.to_string(),
        bind_dn: Some("cn=service,dc=example,dc=com".to_string()),
        bind_password: Some("svc-secret".to_string()),
        base_dn: "ou=users,dc=example,dc=com".to_string(),
        auth_mode: LdapAuthMode::Hash,
        pool_size: 2,
        timeout_ms: 2000,
        ..Default::default()
    });

    // Drop in-flight authenticate future right after SearchRequest hits the wire
    let arrived = search_arrived.notified();
    tokio::select! {
        _ = provider.authenticate("alice", b"alice-pass") => panic!("first call should stall"),
        _ = arrived => {}
    }

    let stats_after_cancel = provider.pool_stats();
    assert_eq!(stats_after_cancel.idle_connections, 0);
    assert_eq!(stats_after_cancel.discarded, 1);

    // Subsequent call must dial a clean connection #2 rather than reusing poisoned conn #1
    assert_eq!(
        provider.authenticate("alice", b"alice-pass").await,
        DbAuthOutcome::Allow { is_superuser: true }
    );
    assert_eq!(accepts.load(Ordering::Relaxed), 2);
    assert_eq!(provider.pool_stats().idle_connections, 1);

    server.abort();
}

async fn handle_mock_starttls_paged_conn(
    mut sock: tokio::net::TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
) {
    let mut buf = Vec::new();
    let Some(frame) = read_ldap_message(&mut sock, &mut buf).await else {
        return;
    };
    let Some(ch) = tag_children(&frame) else {
        return;
    };
    let Some(id_bytes) = tag_bytes(&ch[0]) else {
        return;
    };
    let Ok((_, msg_id)) = parse_uint(id_bytes) else {
        return;
    };
    if ch[1].id != OP_EXTENDED_REQUEST {
        return;
    }
    let ext_resp = ldap_result_pdu(msg_id as i64, OP_EXTENDED_RESPONSE, 0, None);
    if sock.write_all(&ext_resp).await.is_err() {
        return;
    }
    let Ok(mut tls) = acceptor.accept(sock).await else {
        return;
    };
    serve_paged_ldap_session(&mut tls).await;
}

async fn serve_paged_ldap_session<S>(tls: &mut S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf = Vec::new();
    while let Some(req) = read_ldap_message(tls, &mut buf).await {
        let Some(parts) = tag_children(&req) else {
            break;
        };
        let Some(id_bytes) = tag_bytes(&parts[0]) else {
            break;
        };
        let Ok((_, id)) = parse_uint(id_bytes) else {
            break;
        };
        let id = id as i64;
        match parts[1].id {
            OP_BIND_REQUEST => {
                let resp = ldap_result_pdu(id, OP_BIND_RESPONSE, 0, None);
                let _ = tls.write_all(&resp).await;
            }
            OP_SEARCH_REQUEST => {
                let cookie = extract_paged_cookie(parts);
                let (entry, next_cookie): (Vec<u8>, &[u8]) = if cookie.is_empty() {
                    (
                        mock_entry_pdu(
                            id,
                            "uid=p1,dc=example,dc=com",
                            &[("mqttPublishTopic", &["page1/#"])],
                        ),
                        b"pg2",
                    )
                } else {
                    (
                        mock_entry_pdu(
                            id,
                            "uid=p2,dc=example,dc=com",
                            &[("mqttPublishTopic", &["page2/#"])],
                        ),
                        b"",
                    )
                };
                let done_ctrl = paged_results_control_tag(1, next_cookie);
                let done = ldap_result_pdu(id, OP_SEARCH_RESULT_DONE, 0, Some(vec![done_ctrl]));
                let _ = tls.write_all(&entry).await;
                let _ = tls.write_all(&done).await;
            }
            _ => break,
        }
    }
}

#[tokio::test]
async fn test_ldap_starttls_upgrade_and_rfc2696_paged_search() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let certs = relayx_common::tls::load_pem_certs_from_str(&cert_pem).expect("certs");
    let key = relayx_common::tls::load_pem_key_from_str(&key_pem).expect("key");
    let srv_cfg = rustls::ServerConfig::builder_with_provider(relayx_common::tls::ring_provider())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(handle_mock_starttls_paged_conn(sock, acceptor.clone()));
        }
    });

    let cfg = LdapAuthConfig {
        enabled: true,
        server: addr.to_string(),
        use_starttls: true,
        tls: Some(ClientTlsConfig {
            ca_cert_pem: Some(cert_pem),
            server_name: Some("localhost".to_string()),
            ..Default::default()
        }),
        bind_dn: Some("cn=svc,dc=example,dc=com".to_string()),
        bind_password: Some("pw".to_string()),
        base_dn: "dc=example,dc=com".to_string(),
        authz_enabled: true,
        page_size: 1,
        ..Default::default()
    };
    let provider = LdapAuthProvider::new(cfg);

    assert_eq!(
        provider
            .authorize(
                "c1",
                Some("alice"),
                "127.0.0.1",
                None,
                AclAction::Publish,
                "page2/telemetry"
            )
            .await,
        Some(true)
    );
    assert_eq!(
        provider
            .authorize(
                "c1",
                Some("alice"),
                "127.0.0.1",
                None,
                AclAction::Publish,
                "page1/telemetry"
            )
            .await,
        Some(true)
    );

    server.abort();
}

#[test]
fn ldap_verifies_canonical_and_migration_digests() {
    use crate::{hash_password_with_algo, PasswordHashAlgo};
    let sha = hex::encode(Sha256::digest(b"pw"));
    let sha512 = hex::encode(sha2::Sha512::digest(b"pw"));
    let pb = hash_password_with_algo(b"pw", "", PasswordHashAlgo::Pbkdf2Sha256 { iterations: 2 });
    let derived = hex::encode(crate::pbkdf2_hmac_sha256(b"pw", b"salt", 2, 32));
    for digest in [
        format!("sha256:{sha}"),
        format!("$sha256${sha}"),
        format!("sha512:{sha512}"),
        format!("$sha512${sha512}"),
        format!("pbkdf2_sha256:2:salt:{derived}"),
        pb,
    ] {
        assert!(verify_ldap_password(b"pw", &digest));
        assert!(!verify_ldap_password(b"wrong", &digest));
        assert!(!verify_ldap_password(digest.as_bytes(), &digest));
    }
    assert!(!verify_ldap_password(b"pw", "$plain$pw"));
    assert!(!verify_ldap_password(b"$plain$pw", "$plain$pw"));
    assert!(!verify_ldap_password(b"$sha256$bad", "$sha256$bad"));
}
