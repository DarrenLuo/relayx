//! Regression tests for Phase 4 Stage B security & session audit fixes (`#133`):
//! 1. Rejected persistent-session CONNECT never parks/leaks sessions or fires Will, and
//!    resumed sessions clear stale namespace leases when no longer in a namespace.
//! 2. Multi-tenant Last Will topics are mounted inside the client's namespace/mountpoint
//!    before authorization and storage so tenants cannot escape isolation via Will messages.
//! 3. mTLS peer certificate identity is registered during Enhanced Auth (`CHALLENGE-PLAIN` /
//!    `SCRAM-SHA-256`) for X.509 namespace resolution & mountpoints, and cleared on plain-TCP
//!    takeover.
//! 4. `$file/{id}/init` prefers the authenticated MQTT `client_id` over untrusted JSON payload.

use bytes::{Bytes, BytesMut};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use relayx_common::tls::{build_tls_connector, ClientTlsConfig};
use relayx_core::connection::{bind_addr, serve, serve_tls_reloadable};
use relayx_core::{Broker, BrokerConfig, ReloadableTlsAcceptor};
use relayx_proto::{
    decode_packet, encode_packet, AuthPacket, AuthProperties, ConnectPacket, ConnectProperties,
    DecodeOptions, DisconnectPacket, MqttStr, Packet, ProtocolVersion, PublishPacket, QoS,
    ReasonCode, SubOptions, SubscribePacket, WillMessage,
};
use relayx_security::{sign_hs256_jwt, NamespaceConfig};
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

struct StreamClient<S> {
    stream: S,
    rbuf: BytesMut,
    next_pid: u16,
}

impl<S: AsyncRead + AsyncWrite + Unpin> StreamClient<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            rbuf: BytesMut::with_capacity(4096),
            next_pid: 1,
        }
    }

    async fn send(&mut self, pkt: &Packet) {
        let mut wbuf = BytesMut::new();
        encode_packet(pkt, ProtocolVersion::V5, &mut wbuf);
        self.stream.write_all(&wbuf).await.expect("write packet");
    }

    async fn read_packet(&mut self) -> Packet {
        let opts = DecodeOptions {
            protocol_version: ProtocolVersion::V5,
            max_packet_size: 1024 * 1024,
        };
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(pkt) = decode_packet(&mut self.rbuf, opts).expect("decode packet") {
                return pkt;
            }
            let n = tokio::time::timeout(Duration::from_secs(3), self.stream.read(&mut tmp))
                .await
                .expect("read timeout")
                .expect("read io");
            assert!(n > 0, "unexpected EOF");
            self.rbuf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn connect_pkt(&mut self, pkt: ConnectPacket) -> (bool, ReasonCode) {
        self.send(&Packet::Connect(pkt)).await;
        match self.read_packet().await {
            Packet::ConnAck(a) => (a.session_present, a.reason_code),
            other => panic!("expected CONNACK, got {:?}", other),
        }
    }

    async fn subscribe(&mut self, filter: &str) {
        let pid = self.next_pid;
        self.next_pid = self.next_pid.wrapping_add(1).max(1);
        self.send(&Packet::Subscribe(SubscribePacket {
            packet_id: pid,
            filters: vec![(MqttStr::from(filter), SubOptions::default())],
            properties: None,
        }))
        .await;
        match self.read_packet().await {
            Packet::SubAck(a) => assert_eq!(a.packet_id, pid),
            other => panic!("expected SUBACK, got {:?}", other),
        }
    }

    async fn publish_qos1(&mut self, topic: &str) -> ReasonCode {
        self.send(&Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: topic.into(),
            packet_id: Some(1),
            properties: None,
            payload: Bytes::new(),
        }))
        .await;
        let Packet::PubAck(ack) = self.read_packet().await else {
            panic!("expected PUBACK")
        };
        ack.reason_code
    }

    async fn expect_publish(&mut self) -> PublishPacket {
        loop {
            match self.read_packet().await {
                Packet::Publish(p) => return p,
                Packet::PubAck(_) | Packet::PingResp => continue,
                other => panic!("expected PUBLISH, got {:?}", other),
            }
        }
    }

    async fn connect_challenge_plain(
        &mut self,
        client_id: &str,
        creds: &'static [u8],
    ) -> ReasonCode {
        let mut conn = simple_connect(client_id, true, Some(0));
        conn.properties = Some(Box::new(ConnectProperties {
            authentication_method: Some(MqttStr::from("CHALLENGE-PLAIN")),
            ..Default::default()
        }));
        self.send(&Packet::Connect(conn)).await;
        assert!(matches!(
            self.read_packet().await,
            Packet::Auth(a) if a.reason_code == ReasonCode::ContinueAuthentication
        ));
        self.send(&Packet::Auth(AuthPacket {
            reason_code: ReasonCode::ContinueAuthentication,
            properties: Some(Box::new(AuthProperties {
                authentication_method: Some(MqttStr::from("CHALLENGE-PLAIN")),
                authentication_data: Some(Bytes::from_static(creds)),
                ..Default::default()
            })),
        }))
        .await;
        match self.read_packet().await {
            Packet::ConnAck(a) => a.reason_code,
            other => panic!("expected CONNACK, got {:?}", other),
        }
    }

    async fn disconnect(mut self) {
        self.send(&Packet::Disconnect(DisconnectPacket {
            reason_code: ReasonCode::Success,
            properties: None,
        }))
        .await;
    }

    async fn expect_no_packet(&mut self, wait: Duration) {
        let mut tmp = [0u8; 128];
        let res = tokio::time::timeout(wait, self.stream.read(&mut tmp)).await;
        assert!(res.is_err(), "unexpected packet received within {:?}", wait);
    }
}

fn simple_connect(client_id: &str, clean_start: bool, expiry: Option<u32>) -> ConnectPacket {
    ConnectPacket {
        protocol_version: ProtocolVersion::V5,
        clean_start,
        keep_alive: 60,
        client_id: MqttStr::from(client_id),
        username: None,
        password: None,
        will: None,
        properties: expiry.map(|e| {
            Box::new(ConnectProperties {
                session_expiry_interval: Some(e),
                ..Default::default()
            })
        }),
    }
}

async fn start_tcp_broker(cfg: BrokerConfig) -> (Arc<Broker>, SocketAddr, watch::Sender<bool>) {
    let broker = Broker::new(cfg);
    let listener = bind_addr("127.0.0.1:0", 128).expect("bind tcp");
    let addr = listener.local_addr().expect("local addr");
    let (tx, rx) = watch::channel(false);
    let b = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve(b, listener, rx).await;
    });
    (broker, addr, tx)
}

async fn wait_until(mut cond: impl FnMut() -> bool) {
    for _ in 0..40 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("relayx-{}-{}-{}", tag, std::process::id(), nanos))
}

#[tokio::test]
async fn test_rejected_persistent_connect_no_parked_leak_and_stale_lease_cleared() {
    let mut cfg = BrokerConfig::default();
    cfg.security.namespaces = vec![NamespaceConfig {
        name: "acme".to_string(),
        mountpoint_prefix: "tenants/acme/".to_string(),
        max_sessions: 1,
        ..NamespaceConfig::default()
    }];
    let (broker, addr, shutdown_tx) = start_tcp_broker(cfg).await;

    // Client 1 holds the single acme slot and subscribes to the Will target.
    let mut c1 = StreamClient::new(TcpStream::connect(addr).await.expect("tcp"));
    assert_eq!(
        c1.connect_pkt(simple_connect("acme/dev1", true, Some(0)))
            .await,
        (false, ReasonCode::Success)
    );
    c1.subscribe("should/not/fire").await;

    // Client 2 attempts persistent CONNECT with a Will -> rejected with QuotaExceeded.
    let mut c2_pkt = simple_connect("acme/dev2", false, Some(3600));
    c2_pkt.will = Some(Box::new(WillMessage {
        topic: MqttStr::from("should/not/fire"),
        payload: Bytes::from_static(b"ghost-will"),
        qos: QoS::AtMostOnce,
        retain: false,
        properties: None,
    }));
    let mut c2 = StreamClient::new(TcpStream::connect(addr).await.expect("tcp"));
    assert_eq!(
        c2.connect_pkt(c2_pkt).await,
        (false, ReasonCode::QuotaExceeded)
    );

    // Rejected brand-new persistent session must NOT be parked, must NOT leak counters, and must NOT publish Will.
    assert_eq!(
        broker.metrics.sessions_persistent.load(Ordering::Relaxed),
        0
    );
    assert_eq!(broker.metrics.sessions_active.load(Ordering::Relaxed), 1);
    c1.expect_no_packet(Duration::from_millis(120)).await;

    // Disconnect c1 so persistent c3 can connect, park, have namespace removed, and resume cleanly without stale lease.
    c1.disconnect().await;
    wait_until(|| {
        broker
            .security
            .namespaces
            .metrics("acme")
            .is_some_and(|m| m.active_sessions == 0)
    })
    .await;

    let mut c3 = StreamClient::new(TcpStream::connect(addr).await.expect("tcp"));
    assert_eq!(
        c3.connect_pkt(simple_connect("acme/dev3", false, Some(3600)))
            .await,
        (false, ReasonCode::Success)
    );
    c3.disconnect().await;
    wait_until(|| broker.metrics.sessions_persistent.load(Ordering::Relaxed) == 1).await;
    assert_eq!(
        broker.metrics.sessions_persistent.load(Ordering::Relaxed),
        1
    );

    // Delete namespace `acme`, then resume c3 -> stale lease must be cleared so re-adding `acme` starts at 0.
    assert!(broker.security.namespaces.remove("acme"));
    let mut c3_resumed = StreamClient::new(TcpStream::connect(addr).await.expect("tcp"));
    assert_eq!(
        c3_resumed
            .connect_pkt(simple_connect("acme/dev3", false, Some(3600)))
            .await,
        (true, ReasonCode::Success)
    );
    broker
        .security
        .namespaces
        .upsert(NamespaceConfig {
            name: "acme".to_string(),
            enabled: true,
            mountpoint_prefix: "tenants/acme/".to_string(),
            max_sessions: 1,
            ..NamespaceConfig::default()
        })
        .expect("re-create acme");
    assert_eq!(
        broker
            .security
            .namespaces
            .metrics("acme")
            .expect("acme metrics")
            .active_sessions,
        0
    );

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_namespace_last_will_mounted_prevents_cross_tenant_escape() {
    let mut cfg = BrokerConfig::default();
    cfg.security.namespaces = vec![
        NamespaceConfig {
            name: "tenant-a".to_string(),
            enabled: true,
            mountpoint_prefix: "tenants/tenant-a/".to_string(),
            ..NamespaceConfig::default()
        },
        NamespaceConfig {
            name: "tenant-b".to_string(),
            enabled: true,
            mountpoint_prefix: "tenants/tenant-b/".to_string(),
            ..NamespaceConfig::default()
        },
    ];
    let (broker, addr, shutdown_tx) = start_tcp_broker(cfg).await;

    let mut sub_b = StreamClient::new(TcpStream::connect(addr).await.expect("tcp"));
    assert_eq!(
        sub_b
            .connect_pkt(simple_connect("tenant-b/sub", true, Some(0)))
            .await,
        (false, ReasonCode::Success)
    );
    sub_b.subscribe("secret/alert").await;

    let mut sub_a = StreamClient::new(TcpStream::connect(addr).await.expect("tcp"));
    assert_eq!(
        sub_a
            .connect_pkt(simple_connect("tenant-a/sub", true, Some(0)))
            .await,
        (false, ReasonCode::Success)
    );
    sub_a.subscribe("#").await;

    // Tenant A sets a Will attempting to target Tenant B's mounted topic and disconnects abruptly.
    let mut pub_a_pkt = simple_connect("tenant-a/pub", true, Some(0));
    pub_a_pkt.will = Some(Box::new(WillMessage {
        topic: MqttStr::from("tenants/tenant-b/secret/alert"),
        payload: Bytes::from_static(b"escape-attempt"),
        qos: QoS::AtMostOnce,
        retain: false,
        properties: None,
    }));
    let mut pub_a = StreamClient::new(TcpStream::connect(addr).await.expect("tcp"));
    assert_eq!(
        pub_a.connect_pkt(pub_a_pkt).await,
        (false, ReasonCode::Success)
    );
    drop(pub_a);

    // Tenant A subscriber receives the Will isolated inside tenant-a; Tenant B receives NOTHING.
    let will_for_a = sub_a.expect_publish().await;
    assert_eq!(will_for_a.topic.as_str(), "tenants/tenant-b/secret/alert");
    assert_eq!(&will_for_a.payload[..], b"escape-attempt");
    sub_b.expect_no_packet(Duration::from_millis(150)).await;

    drop(broker);
    let _ = shutdown_tx.send(true);
}

struct MtlsTestBundle {
    ca_pem: String,
    cli_cert_pem: String,
    cli_key_pem: String,
    acceptor: ReloadableTlsAcceptor,
}

fn generate_mtls_bundle(dir: &std::path::Path) -> MtlsTestBundle {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "test-ca");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).expect("srv params");
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().expect("srv key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_cert, &ca_key)
        .expect("srv cert");

    let mut cli_params = CertificateParams::default();
    cli_params.distinguished_name = DistinguishedName::new();
    cli_params
        .distinguished_name
        .push(DnType::CommonName, "cert-tenant");
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().expect("cli key");
    let cli_cert = cli_params
        .signed_by(&cli_key, &ca_cert, &ca_key)
        .expect("cli cert");

    let (ca_path, srv_cert_path, srv_key_path) =
        (dir.join("ca.crt"), dir.join("srv.crt"), dir.join("srv.key"));
    std::fs::write(&ca_path, ca_cert.pem()).expect("write ca");
    std::fs::write(&srv_cert_path, srv_cert.pem()).expect("write srv cert");
    std::fs::write(&srv_key_path, srv_key.serialize_pem()).expect("write srv key");

    let acceptor = ReloadableTlsAcceptor::from_paths(
        srv_cert_path.to_str().expect("utf8"),
        srv_key_path.to_str().expect("utf8"),
        Some(ca_path.to_str().expect("utf8")),
    )
    .expect("mtls acceptor");

    MtlsTestBundle {
        ca_pem: ca_cert.pem(),
        cli_cert_pem: cli_cert.pem(),
        cli_key_pem: cli_key.serialize_pem(),
        acceptor,
    }
}

#[tokio::test]
async fn test_mtls_enhanced_auth_registers_peer_cert_and_clears_on_plain_takeover() {
    let dir = unique_dir("p4-mtls-ea");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let bundle = generate_mtls_bundle(&dir);

    let mut cfg = BrokerConfig::default();
    cfg.security.allow_anonymous = false;
    cfg.security.namespaces = vec![NamespaceConfig {
        name: "cert-tenant".to_string(),
        mountpoint_prefix: "mtls/cert-tenant/".to_string(),
        max_sessions: 2,
        ..NamespaceConfig::default()
    }];
    let broker = Broker::new(cfg);
    broker.security.add_user("alice".into(), "secret123", false);

    let tls_listener = bind_addr("127.0.0.1:0", 128).expect("bind tls");
    let tls_addr = tls_listener.local_addr().expect("tls addr");
    let tcp_listener = bind_addr("127.0.0.1:0", 128).expect("bind tcp");
    let tcp_addr = tcp_listener.local_addr().expect("tcp addr");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let b1 = Arc::clone(&broker);
    let rx1 = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_tls_reloadable(b1, tls_listener, bundle.acceptor, rx1).await;
    });
    let b2 = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve(b2, tcp_listener, shutdown_rx).await;
    });

    let connector = build_tls_connector(&ClientTlsConfig {
        ca_cert_pem: Some(bundle.ca_pem),
        client_cert_pem: Some(bundle.cli_cert_pem),
        client_key_pem: Some(bundle.cli_key_pem),
        ..ClientTlsConfig::default()
    })
    .expect("mtls connector");
    let raw_tls = TcpStream::connect(tls_addr).await.expect("tls tcp");
    let tls_stream = connector
        .connect(ServerName::try_from("localhost").expect("sni"), raw_tls)
        .await
        .expect("mtls handshake");
    let mut mtls_cli = StreamClient::new(tls_stream);
    assert_eq!(
        mtls_cli
            .connect_challenge_plain("device-01", b"\0alice\0secret123")
            .await,
        ReasonCode::Success
    );
    assert_eq!(
        broker
            .security
            .get_client_cert_identity("device-01")
            .and_then(|c| c.common_name)
            .as_deref(),
        Some("cert-tenant")
    );
    assert_eq!(
        broker
            .security
            .namespaces
            .metrics("cert-tenant")
            .expect("metrics")
            .active_sessions,
        1
    );

    check_mtls_reauthentication(&broker, tcp_addr, &mut mtls_cli).await;
    let mut plain_cli = StreamClient::new(TcpStream::connect(tcp_addr).await.expect("tcp"));
    assert_eq!(
        plain_cli
            .connect_challenge_plain("device-01", b"\0alice\0secret123")
            .await,
        ReasonCode::Success
    );
    assert_eq!(
        broker
            .security
            .get_client_cert_identity("device-01")
            .and_then(|c| c.common_name),
        None
    );

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

async fn check_mtls_reauthentication<S: AsyncRead + AsyncWrite + Unpin>(
    broker: &Broker,
    tcp_addr: SocketAddr,
    mtls_cli: &mut StreamClient<S>,
) {
    broker.security.add_user("mallory".into(), "other", false);
    let mut intruder = StreamClient::new(TcpStream::connect(tcp_addr).await.unwrap());
    assert_eq!(
        intruder
            .connect_challenge_plain("device-01", b"\0mallory\0other")
            .await,
        ReasonCode::NotAuthorized
    );
    mtls_cli.send(&Packet::PingReq).await;
    assert!(matches!(mtls_cli.read_packet().await, Packet::PingResp));
    for (reason_code, data, expected) in [
        (
            ReasonCode::ReAuthenticate,
            None,
            ReasonCode::ContinueAuthentication,
        ),
        (
            ReasonCode::ContinueAuthentication,
            Some(Bytes::from_static(b"\0alice\0secret123")),
            ReasonCode::Success,
        ),
    ] {
        mtls_cli
            .send(&Packet::Auth(AuthPacket {
                reason_code,
                properties: Some(Box::new(AuthProperties {
                    authentication_method: Some("CHALLENGE-PLAIN".into()),
                    authentication_data: data,
                    ..Default::default()
                })),
            }))
            .await;
        assert!(
            matches!(mtls_cli.read_packet().await, Packet::Auth(a) if a.reason_code == expected)
        );
    }
    assert_eq!(
        broker
            .security
            .get_client_cert_identity("device-01")
            .unwrap()
            .common_name
            .as_deref(),
        Some("cert-tenant")
    );
}

fn will(topic: &str) -> Box<WillMessage> {
    Box::new(WillMessage {
        topic: topic.into(),
        payload: Bytes::from_static(b"will"),
        qos: QoS::AtLeastOnce,
        retain: false,
        properties: None,
    })
}

#[tokio::test]
async fn delayed_publish_and_will_authorize_the_mounted_target() {
    let mut cfg = BrokerConfig::default();
    cfg.security.mountpoint = Some("tenant/".into());
    let (broker, addr, shutdown) = start_tcp_broker(cfg).await;
    broker.security.add_acl_rule(relayx_storage::StoredAclRule {
        id: "deny".into(),
        permission: "deny".into(),
        action: "publish".into(),
        username: None,
        clientid: None,
        ipaddr: None,
        topic: "tenant/private/#".into(),
    });
    let mut client = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(
        client
            .connect_pkt(simple_connect("sender", true, None))
            .await
            .1,
        ReasonCode::Success
    );
    for topic in [
        "$delayed/0/private/a",
        "$delayed/1/private/a",
        "$SYS/forged",
        "$delayed/1/$SYS/forged",
        "$delayed/0/$file/t/init",
    ] {
        assert_eq!(
            client.publish_qos1(topic).await,
            ReasonCode::NotAuthorized,
            "{topic}"
        );
        let mut candidate = StreamClient::new(TcpStream::connect(addr).await.unwrap());
        let mut pkt = simple_connect("will", true, None);
        pkt.will = Some(will(topic));
        assert_eq!(
            candidate.connect_pkt(pkt).await.1,
            ReasonCode::NotAuthorized,
            "{topic}"
        );
    }
    assert!(broker.delayed.is_empty());
    let mut candidate = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    let mut pkt = simple_connect("will", true, None);
    pkt.will = Some(will("$file/id/init"));
    assert_eq!(
        candidate.connect_pkt(pkt).await.1,
        ReasonCode::NotAuthorized
    );
    let mut sub = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(
        sub.connect_pkt(simple_connect("sub", true, None)).await.1,
        ReasonCode::Success
    );
    sub.subscribe("ok").await;
    for topic in ["$delayed/0/ok", "$delayed/1/ok"] {
        assert_eq!(client.publish_qos1(topic).await, ReasonCode::Success);
        assert_eq!(sub.expect_publish().await.topic.as_str(), "ok");
    }
    shutdown.send(true).unwrap();
}

#[tokio::test]
async fn jwt_reauthentication_drops_superuser_and_applies_new_acl() {
    let mut cfg = BrokerConfig::default();
    cfg.security.jwt_secret = Some("secret".into());
    let (_broker, addr, _shutdown) = start_tcp_broker(cfg).await;
    let mut client = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    let mut conn = simple_connect("device", true, None);
    conn.properties = Some(Box::new(ConnectProperties {
        authentication_method: Some("JWT".into()),
        authentication_data: Some(jwt_token(true, "old")),
        ..Default::default()
    }));
    assert_eq!(client.connect_pkt(conn).await.1, ReasonCode::Success);
    assert_eq!(
        client.publish_qos1("other").await,
        ReasonCode::NoMatchingSubscribers
    );

    client
        .send(&Packet::Auth(AuthPacket {
            reason_code: ReasonCode::ReAuthenticate,
            properties: Some(Box::new(AuthProperties {
                authentication_method: Some("JWT".into()),
                authentication_data: Some(jwt_token(false, "new")),
                ..Default::default()
            })),
        }))
        .await;
    assert!(
        matches!(client.read_packet().await, Packet::Auth(a) if a.reason_code == ReasonCode::Success)
    );
    assert_eq!(client.publish_qos1("old").await, ReasonCode::NotAuthorized);
    assert_eq!(
        client.publish_qos1("new").await,
        ReasonCode::NoMatchingSubscribers
    );
}

fn jwt_token(is_superuser: bool, topic: &str) -> Bytes {
    sign_hs256_jwt(
        &serde_json::json!({
            "clientid":"device", "exp":9999999999_u64, "is_superuser":is_superuser,
            "acl":{"pub":[topic]}, "acl_nomatch":"deny"
        }),
        "secret",
    )
    .into()
}

#[tokio::test]
async fn rapid_takeovers_keep_jwt_policy_and_only_count_real_disconnects() {
    let mut cfg = BrokerConfig::default();
    cfg.security.jwt_secret = Some("secret".into());
    cfg.security.flapping.enabled = true;
    cfg.security.flapping.max_count = 1;
    cfg.security.rate_limit.client.enabled = true;
    cfg.security.rate_limit.client.max_msg_rate = 100;
    let (broker, addr, _shutdown) = start_tcp_broker(cfg).await;
    let mut previous: Option<StreamClient<TcpStream>> = None;
    for topic in ["first", "second", "third", "fourth"] {
        let mut client = StreamClient::new(TcpStream::connect(addr).await.unwrap());
        let mut conn = simple_connect("device", false, Some(60));
        conn.password = Some(jwt_token(false, topic));
        assert_eq!(client.connect_pkt(conn).await.1, ReasonCode::Success);
        if let Some(mut old) = previous {
            assert!(
                matches!(old.read_packet().await, Packet::Disconnect(d) if d.reason_code == ReasonCode::SessionTakenOver)
            );
            assert_eq!(broker.security.rate_limiter.client.tracked_clients(), 1);
        }
        assert_eq!(
            client.publish_qos1("other").await,
            ReasonCode::NotAuthorized
        );
        assert_eq!(
            client.publish_qos1(topic).await,
            ReasonCode::NoMatchingSubscribers
        );
        assert!(broker.security.list_banned().is_empty());
        previous = Some(client);
    }
    previous.unwrap().disconnect().await;
    wait_until(|| !broker.security.list_banned().is_empty()).await;
    assert_eq!(broker.security.list_banned().len(), 1);
    assert_eq!(broker.security.rate_limiter.client.tracked_clients(), 0);
}

#[tokio::test]
async fn rejected_takeover_preserves_active_security_state_without_flapping() {
    use relayx_security::{AclAction, ClientSecurityCtx};

    let mut cfg = BrokerConfig::default();
    cfg.security.jwt_secret = Some("secret".into());
    cfg.security.flapping.enabled = true;
    let (broker, addr, _shutdown) = start_tcp_broker(cfg).await;
    let mut conn = simple_connect("device", true, None);
    conn.password = Some(jwt_token(false, "allowed"));
    let mut client = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(
        client.connect_pkt(conn.clone()).await.1,
        ReasonCode::Success
    );
    assert_eq!(
        client.publish_qos1("other").await,
        ReasonCode::NotAuthorized
    );

    let namespaces = &broker.security.namespaces;
    namespaces
        .upsert(NamespaceConfig {
            name: "full".into(),
            max_sessions: 1,
            ..Default::default()
        })
        .unwrap();
    namespaces.try_acquire_session("full").unwrap();
    namespaces.bind_client_id("device", "full").unwrap();
    let mut next = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(next.connect_pkt(conn).await.1, ReasonCode::QuotaExceeded);
    let ctx = ClientSecurityCtx {
        client_id: "device".into(),
        username: None,
        peer_ip: "127.0.0.1".into(),
        is_superuser: false,
    };
    assert!(!broker.security.authorize(&ctx, AclAction::Publish, "other"));
    assert_eq!(
        client.publish_qos1("other").await,
        ReasonCode::NotAuthorized
    );
    assert!(broker.cm.get_client("device").is_some());
    assert_eq!(broker.security.flapping.tracked_clients(), 0);
}

#[tokio::test]
async fn takeover_checks_owner_before_disconnect_will_or_resume() {
    let (broker, addr, shutdown) = start_tcp_broker(Default::default()).await;
    broker.security.add_user("alice".into(), "secret", false);
    broker.security.add_user("bob".into(), "secret", false);
    let connect = |user: &str, clean| {
        let mut pkt = simple_connect("shared", clean, Some(60));
        pkt.username = Some(user.into());
        pkt.password = Some(Bytes::from_static(b"secret"));
        pkt
    };
    let mut listener = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(
        listener
            .connect_pkt(simple_connect("listener", true, None))
            .await
            .1,
        ReasonCode::Success
    );
    listener.subscribe("will").await;
    let mut first = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    let mut pkt = connect("alice", true);
    pkt.will = Some(will("will"));
    assert_eq!(first.connect_pkt(pkt).await.1, ReasonCode::Success);
    for clean in [false, true] {
        let mut intruder = StreamClient::new(TcpStream::connect(addr).await.unwrap());
        assert_eq!(
            intruder.connect_pkt(connect("bob", clean)).await.1,
            ReasonCode::NotAuthorized
        );
    }
    first.send(&Packet::PingReq).await;
    assert!(matches!(first.read_packet().await, Packet::PingResp));
    listener.expect_no_packet(Duration::from_millis(100)).await;
    first.disconnect().await;
    wait_until(|| broker.cm.get_client("shared").is_none()).await;
    let mut intruder = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(
        intruder.connect_pkt(connect("bob", false)).await.1,
        ReasonCode::NotAuthorized
    );
    let mut resumed = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(
        resumed.connect_pkt(connect("alice", false)).await,
        (true, ReasonCode::Success)
    );
    shutdown.send(true).unwrap();
}

#[tokio::test]
async fn mounted_file_commands_and_ordinary_file_topics_are_isolated() {
    let root = unique_dir("file-isolation");
    let mut cfg = BrokerConfig::default();
    cfg.file_transfer.enabled = true;
    cfg.file_transfer.root_dir = root.clone();
    cfg.security.namespaces = ["a", "b"]
        .map(|tenant| NamespaceConfig {
            name: tenant.into(),
            mountpoint_prefix: format!("tenants/{tenant}/"),
            ..Default::default()
        })
        .into();
    let (broker, addr, shutdown) = start_tcp_broker(cfg).await;
    let mut a = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    let mut b = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(
        a.connect_pkt(simple_connect("a/user", true, None)).await.1,
        ReasonCode::Success
    );
    assert_eq!(
        b.connect_pkt(simple_connect("b/user", true, None)).await.1,
        ReasonCode::Success
    );
    b.subscribe("$file/#").await;
    assert_eq!(
        a.publish_qos1("$file/test/ordinary").await,
        ReasonCode::NoMatchingSubscribers
    );
    for topic in ["$file/test/init", "$file/test/fin/0"] {
        assert_eq!(a.publish_qos1(topic).await, ReasonCode::Success);
        assert_eq!(b.publish_qos1(topic).await, ReasonCode::Success);
    }
    assert_eq!(broker.file_transfer.status_snapshot().completed_files, 2);
    assert_eq!(
        std::fs::read_dir(root.join("completed")).unwrap().count(),
        4
    );
    shutdown.send(true).unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn exhook_receives_final_delayed_destination_and_cannot_override_its_acl() {
    use relayx_exhook::{priority, HookCallback, HookOutcome, HookPoint, HookRequest, HookValue};

    struct Authorize;
    #[async_trait::async_trait]
    impl HookCallback for Authorize {
        async fn on_hook(&self, _: HookPoint, req: &HookRequest) -> HookOutcome {
            HookOutcome::StopAndReturn {
                value: HookValue::Bool(req.topic.as_deref() != Some("tenant/hook-denied")),
            }
        }
    }

    let mut cfg = BrokerConfig::default();
    cfg.security.mountpoint = Some("tenant/".into());
    let (broker, addr, shutdown) = start_tcp_broker(cfg).await;
    broker.exhook.add_local_hook(
        "targets",
        HookPoint::ClientAuthorize,
        priority::HIGH,
        vec![],
        Arc::new(Authorize),
    );
    broker.security.add_acl_rule(relayx_storage::StoredAclRule {
        id: "deny".into(),
        permission: "deny".into(),
        action: "publish".into(),
        username: None,
        clientid: None,
        ipaddr: None,
        topic: "tenant/acl-denied".into(),
    });
    broker
        .security
        .topic_rewrite
        .add_rule(relayx_storage::StoredTopicRewriteRule {
            action: "publish".into(),
            source_topic: "alias".into(),
            re: "^alias$".into(),
            dest_topic: "hook-denied".into(),
        })
        .unwrap();
    let mut client = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(
        client
            .connect_pkt(simple_connect("sender", true, None))
            .await
            .1,
        ReasonCode::Success
    );
    for topic in ["$delayed/0/hook-denied", "$delayed/1/acl-denied", "alias"] {
        assert_eq!(client.publish_qos1(topic).await, ReasonCode::NotAuthorized);
        let mut candidate = StreamClient::new(TcpStream::connect(addr).await.unwrap());
        let mut pkt = simple_connect("will", true, None);
        pkt.will = Some(will(topic));
        assert_eq!(
            candidate.connect_pkt(pkt).await.1,
            ReasonCode::NotAuthorized
        );
    }
    assert!(broker.delayed.is_empty());
    shutdown.send(true).unwrap();
}

#[tokio::test]
async fn mounted_filter_over_depth_limit_is_rejected() {
    let mut cfg = BrokerConfig::default();
    cfg.security.mountpoint = Some("tenant/".into());
    let (_broker, addr, shutdown) = start_tcp_broker(cfg).await;
    let mut sub = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(
        sub.connect_pkt(simple_connect("sub", true, None)).await.1,
        ReasonCode::Success
    );
    let raw = format!("{}#", "a/".repeat(relayx_proto::MAX_TOPIC_LEVELS - 1));
    assert!(relayx_proto::is_valid_topic_filter(&raw));
    sub.send(&Packet::Subscribe(SubscribePacket {
        packet_id: 1,
        filters: vec![(raw.into(), SubOptions::default())],
        properties: None,
    }))
    .await;
    assert!(
        matches!(sub.read_packet().await, Packet::SubAck(ack) if ack.return_codes == [ReasonCode::TopicFilterInvalid])
    );
    shutdown.send(true).unwrap();
}

#[tokio::test]
async fn authorized_superuser_delayed_system_will_keeps_its_privilege() {
    let (broker, addr, shutdown) = start_tcp_broker(Default::default()).await;
    broker.security.add_user("admin".into(), "secret", true);
    let mut listener = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(
        listener
            .connect_pkt(simple_connect("listener", true, None))
            .await
            .1,
        ReasonCode::Success
    );
    listener.subscribe("$SYS/notice").await;
    let mut sender = StreamClient::new(TcpStream::connect(addr).await.unwrap());
    let mut pkt = simple_connect("admin", true, None);
    pkt.username = Some("admin".into());
    pkt.password = Some(Bytes::from_static(b"secret"));
    pkt.will = Some(will("$delayed/0/$SYS/notice"));
    assert_eq!(sender.connect_pkt(pkt).await.1, ReasonCode::Success);
    drop(sender);
    assert_eq!(listener.expect_publish().await.payload.as_ref(), b"will");
    shutdown.send(true).unwrap();
}

#[tokio::test]
async fn staged_will_decisions_use_candidate_cert_and_jwt_without_polluting_live_cache() {
    use relayx_security::{
        AclAction, ClientJwtPolicy, ClientSecurityCtx, PendingClientSecurityState, X509CertIdentity,
    };
    let broker = Broker::new(Default::default());
    let engine = &broker.security;
    let ctx = ClientSecurityCtx {
        client_id: "same".into(),
        username: None,
        peer_ip: "127.0.0.1".into(),
        is_superuser: false,
    };
    let action = AclAction::Publish;
    engine.add_acl_rule(relayx_storage::StoredAclRule {
        id: "deny".into(),
        permission: "deny".into(),
        action: "publish".into(),
        username: None,
        clientid: None,
        ipaddr: None,
        topic: "block/${cert_cn}".into(),
    });
    let mut pending = PendingClientSecurityState {
        cert_identity: Some(X509CertIdentity {
            common_name: Some("new".into()),
            ..Default::default()
        }),
        jwt_policy: None,
    };
    engine.commit_client_security_state("same", 1, PendingClientSecurityState::default());
    assert!(engine.authorize(&ctx, action, "block/new"));
    assert!(
        !engine
            .authorize_staged(&ctx, action, "block/new", &pending)
            .await
    );
    pending.jwt_policy = Some(ClientJwtPolicy {
        rules: Vec::new(),
        nomatch: Some(false),
    });
    assert!(
        !engine
            .authorize_staged(&ctx, action, "other", &pending)
            .await
    );
    assert!(engine.authorize(&ctx, action, "block/new"));
    assert!(engine.authorize(&ctx, action, "other"));
}
