//! End-to-end Phase 1 platform & 3-node Core+Replicant cluster integration tests.

use bytes::{Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use relayx_cluster::{ClusterEngine, ForwardedMessage, NodeRole, SharedDispatchStrategy};
use relayx_core::config::ClusterSection;
use relayx_core::connection::{bind_addr, serve, serve_tls, serve_ws};
use relayx_core::tls::load_tls_acceptor;
use relayx_core::{Broker, BrokerConfig, ListenerError, ListenerKind, ListenerPatch, ListenerSpec};
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, ConnectProperties, DecodeOptions, MqttStr, Packet,
    ProtocolVersion, PublishPacket, QoS, ReasonCode, SubOptions, SubscribePacket,
};
use relayx_security::{sign_hs256_jwt, SecurityConfig};
use relayx_storage::{StoredAclRule, StoredApiKey, StoredDashboardUser, StoredRule};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMessage;

struct NodeHandle {
    broker: Arc<Broker>,
    mqtt_addr: SocketAddr,
    cluster_addr: SocketAddr,
    shutdown: watch::Sender<bool>,
}

impl Drop for NodeHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

async fn spawn_cluster_node(node_id: &str, role: NodeRole, seeds: Vec<String>) -> NodeHandle {
    spawn_configured_node(node_id, role, seeds, BrokerConfig::default()).await
}

async fn spawn_configured_node(
    node_id: &str,
    role: NodeRole,
    seeds: Vec<String>,
    config: BrokerConfig,
) -> NodeHandle {
    // Pick free ports by pre-binding ephemeral listeners
    let mqtt_listener = bind_addr("127.0.0.1:0", 128).unwrap();
    let mqtt_addr = mqtt_listener.local_addr().unwrap();

    // Reserve a free cluster port
    let probe_cluster = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let cluster_addr = probe_cluster.local_addr().unwrap();
    drop(probe_cluster);

    let cfg = BrokerConfig {
        listen_addr: mqtt_addr.to_string(),
        cluster: ClusterSection {
            enabled: true,
            node_id: node_id.to_string(),
            role,
            bind_addr: cluster_addr.to_string(),
            advertise_addr: cluster_addr.to_string(),
            seeds,
            heartbeat_interval_secs: 1,
            peer_timeout_secs: 8,
            ..ClusterSection::default()
        },
        ..config
    };

    let broker = Broker::new(cfg);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    broker.cluster.start(shutdown_rx.clone()).await.unwrap();

    let b = Arc::clone(&broker);
    let srx = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve(b, mqtt_listener, srx).await;
    });

    NodeHandle {
        broker,
        mqtt_addr,
        cluster_addr,
        shutdown: shutdown_tx,
    }
}

struct MqttClient<S> {
    stream: S,
    rbuf: BytesMut,
    version: ProtocolVersion,
}

impl<S: AsyncRead + AsyncWrite + Unpin> MqttClient<S> {
    async fn handshake(mut stream: S, pkt: ConnectPacket) -> (Self, Packet) {
        let version = pkt.protocol_version;
        let mut wbuf = BytesMut::new();
        encode_packet(&Packet::Connect(pkt), version, &mut wbuf);
        stream.write_all(&wbuf).await.unwrap();
        let mut c = Self {
            stream,
            rbuf: BytesMut::with_capacity(1024),
            version,
        };
        let ack = c.recv(Duration::from_secs(3)).await.expect("CONNACK");
        (c, ack)
    }

    async fn send(&mut self, pkt: Packet) {
        let mut wbuf = BytesMut::new();
        encode_packet(&pkt, self.version, &mut wbuf);
        self.stream.write_all(&wbuf).await.unwrap();
    }

    async fn recv(&mut self, dur: Duration) -> Option<Packet> {
        let opts = DecodeOptions {
            protocol_version: self.version,
            max_packet_size: 1024 * 1024,
        };
        tokio::time::timeout(dur, async {
            loop {
                if let Some(pkt) = decode_packet(&mut self.rbuf, opts).expect("decode") {
                    return Some(pkt);
                }
                let n = self.stream.read_buf(&mut self.rbuf).await.unwrap_or(0);
                if n == 0 {
                    return None;
                }
            }
        })
        .await
        .unwrap_or(None)
    }
}

async fn connect_tcp(addr: SocketAddr, pkt: ConnectPacket) -> (MqttClient<TcpStream>, Packet) {
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
    stream.set_nodelay(true).unwrap();
    MqttClient::handshake(stream, pkt).await
}

fn mk_connect(version: ProtocolVersion, client_id: &str, clean_start: bool) -> ConnectPacket {
    ConnectPacket {
        protocol_version: version,
        clean_start,
        keep_alive: 60,
        client_id: MqttStr::from(client_id),
        username: None,
        password: None,
        will: None,
        properties: None,
    }
}

#[tokio::test]
async fn cluster_unset_restores_each_nodes_startup_limits() {
    let (core, replica) = runtime_pair().await;
    let key = "max_packet_size";
    let index = core
        .broker
        .update_cluster_config([(key.to_owned(), "65536".into())].into())
        .await
        .unwrap();
    assert!(index > 0);
    wait_for(|| {
        [&core, &replica]
            .iter()
            .all(|node| node.broker.config_snapshot().max_packet_size == 65536)
    })
    .await;
    let unset_index = core
        .broker
        .unset_cluster_config(vec![key.into()])
        .await
        .unwrap();
    assert!(unset_index > index);
    wait_for(|| {
        core.broker.config_snapshot().max_packet_size == 16384
            && replica.broker.config_snapshot().max_packet_size == 32768
    })
    .await;
    for node in [&core, &replica] {
        assert!(!node.broker.cluster_config().contains_key(key));
    }
}

async fn wait_for(condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for broker state");
}

async fn runtime_pair() -> (NodeHandle, NodeHandle) {
    let mut cfg = BrokerConfig {
        max_packet_size: 16384,
        ..Default::default()
    };
    cfg.security.flapping.enabled = true;
    cfg.security.flapping.max_count = 2;
    let core = spawn_configured_node("runtime-core", NodeRole::Core, vec![], cfg).await;
    let replica = spawn_configured_node(
        "runtime-replica",
        NodeRole::Replicant,
        vec![core.cluster_addr.to_string()],
        BrokerConfig {
            max_packet_size: 32768,
            ..Default::default()
        },
    )
    .await;
    wait_for(|| {
        core.broker.cluster.is_raft_leader()
            && core.broker.cluster.connected_peer_count() == 1
            && replica.broker.cluster.connected_peer_count() == 1
    })
    .await;
    (core, replica)
}

#[tokio::test]
async fn management_writes_reach_the_replica_with_complete_records() {
    let (core, replica) = runtime_pair().await;
    let user = StoredDashboardUser {
        username: "admin".into(),
        password_hash: "hash".into(),
        salt: "salt".into(),
        role: "admin".into(),
        description: "dashboard".into(),
        password_version: 2,
    };
    let key = StoredApiKey {
        name: "dashboard".into(),
        app_id: "app".into(),
        secret_hash: "digest".into(),
        salt: "salt".into(),
        rbac_role: "reader".into(),
        permissions_json: "[]".into(),
        enable: true,
        expired_at: Some(9_999_999_999),
        desc: "policy".into(),
        created_at: 20,
    };
    core.broker
        .put_dashboard_user_replicated(user.clone())
        .unwrap();
    core.broker.put_api_key_replicated(key.clone()).unwrap();
    core.broker
        .revoke_jwt_jti_replicated("token", 9_999_999_999)
        .unwrap();
    let mirror = &replica.broker.cluster;
    wait_for(|| {
        !mirror.list_replicated_dashboard_users().is_empty()
            && !mirror.list_replicated_api_keys().is_empty()
            && !mirror.list_replicated_revoked_jtis().is_empty()
    })
    .await;
    let mirrored_user = mirror.list_replicated_dashboard_users().pop().unwrap();
    let mirrored_key = mirror.list_replicated_api_keys().pop().unwrap();
    assert_eq!(
        Broker::stored_dashboard_user_from_replicated(mirrored_user),
        user
    );
    assert_eq!(Broker::stored_api_key_from_replicated(mirrored_key), key);
    assert_eq!(
        mirror.list_replicated_revoked_jtis(),
        [("token".to_string(), 9_999_999_999)]
    );
    core.broker
        .delete_dashboard_user_replicated(&user.username)
        .unwrap();
    core.broker.delete_api_key_replicated(&key.app_id).unwrap();
    wait_for(|| {
        mirror.list_replicated_dashboard_users().is_empty()
            && mirror.list_replicated_api_keys().is_empty()
    })
    .await;
}

#[tokio::test]
async fn flapping_ban_rejects_reconnect_on_another_node() {
    let (core, replica) = runtime_pair().await;
    let connect = || mk_connect(ProtocolVersion::V5, "flapping-client", true);
    for _ in 0..2 {
        let (client, ack) = connect_tcp(core.mqtt_addr, connect()).await;
        assert!(matches!(ack, Packet::ConnAck(a) if a.reason_code == ReasonCode::Success));
        drop(client);
        wait_for(|| core.broker.metrics.snapshot().connections_active == 0).await;
    }
    wait_for(|| !replica.broker.security.list_banned().is_empty()).await;
    let local = core.broker.security.list_banned().pop().unwrap();
    let remote = replica.broker.security.list_banned().pop().unwrap();
    assert_eq!(remote.who, "flapping-client");
    assert_eq!(remote.reason, local.reason);
    assert_eq!(remote.until_ms, local.until_ms);
    let (_, ack) = connect_tcp(replica.mqtt_addr, connect()).await;
    assert!(matches!(ack, Packet::ConnAck(a) if a.reason_code == ReasonCode::Banned));
}

#[tokio::test]
async fn server_eviction_and_shutdown_do_not_record_flaps() {
    let mut cfg = BrokerConfig::default();
    cfg.security.flapping.enabled = true;
    cfg.security.flapping.max_count = 1;
    let node = spawn_configured_node("drain", NodeRole::Core, vec![], cfg).await;
    let broker = &node.broker;
    let (_evicted, ack) = connect_tcp(
        node.mqtt_addr,
        mk_connect(ProtocolVersion::V5, "evicted", true),
    )
    .await;
    assert!(matches!(ack, Packet::ConnAck(a) if a.reason_code == ReasonCode::Success));
    broker
        .cm
        .evict_local_client("evicted", None, broker)
        .await
        .unwrap();
    let (_shutdown, ack) = connect_tcp(
        node.mqtt_addr,
        mk_connect(ProtocolVersion::V5, "shutdown", true),
    )
    .await;
    assert!(matches!(ack, Packet::ConnAck(a) if a.reason_code == ReasonCode::Success));
    broker.cm.shutdown_all();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    assert_eq!(broker.cm.wait_connection_tasks_drain(deadline).await, 0);
    assert_eq!(broker.metrics.snapshot().connections_active, 0);
    assert_eq!(broker.security.flapping.tracked_clients(), 0);
    assert_eq!(
        broker
            .security
            .flapping
            .flapping_detected_cnt
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    assert!(broker.security.list_banned().is_empty());
}

#[tokio::test]
async fn test_3node_core_replicant_cluster_pubsub_retained_shared_and_takeover() {
    let core = spawn_cluster_node("core1", NodeRole::Core, vec![]).await;
    let seed = vec![core.cluster_addr.to_string()];
    let rep1 = spawn_cluster_node("rep1", NodeRole::Replicant, seed.clone()).await;
    let rep2 = spawn_cluster_node("rep2", NodeRole::Replicant, seed).await;

    let mut converged = false;
    for _ in 0..40 {
        if core.broker.cluster.connected_peer_count() == 2
            && rep1.broker.cluster.connected_peer_count() == 2
            && rep2.broker.cluster.connected_peer_count() == 2
        {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(converged, "3-node Core+Replicant mesh did not converge");

    verify_cluster_wildcard_and_retained(rep1.mqtt_addr, rep2.mqtt_addr).await;
    verify_cluster_shared_and_takeover(core.mqtt_addr, rep1.mqtt_addr, rep2.mqtt_addr).await;
}

async fn verify_cluster_wildcard_and_retained(
    rep1_addr: std::net::SocketAddr,
    rep2_addr: std::net::SocketAddr,
) {
    let (mut sub_r2, _) =
        connect_tcp(rep2_addr, mk_connect(ProtocolVersion::V5, "sub-r2", true)).await;
    sub_r2
        .send(Packet::Subscribe(SubscribePacket {
            packet_id: 1,
            filters: vec![(
                MqttStr::from("iot/+/telemetry"),
                SubOptions {
                    qos: QoS::AtLeastOnce,
                    ..Default::default()
                },
            )],
            properties: None,
        }))
        .await;
    assert!(matches!(
        sub_r2.recv(Duration::from_secs(2)).await,
        Some(Packet::SubAck(_))
    ));
    tokio::time::sleep(Duration::from_millis(150)).await;

    let (mut pub_r1, _) =
        connect_tcp(rep1_addr, mk_connect(ProtocolVersion::V5, "pub-r1", true)).await;
    pub_r1
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: MqttStr::from("iot/dev42/telemetry"),
            packet_id: Some(10),
            payload: Bytes::from_static(b"cross-node-payload"),
            properties: None,
        }))
        .await;
    assert!(matches!(
        pub_r1.recv(Duration::from_secs(2)).await,
        Some(Packet::PubAck(_))
    ));
    match sub_r2.recv(Duration::from_secs(2)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.topic, "iot/dev42/telemetry");
            assert_eq!(p.payload.as_ref(), b"cross-node-payload");
        }
        other => panic!("expected cross-node publish on rep2, got {:?}", other),
    }

    pub_r1
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: true,
            topic: MqttStr::from("cluster/config"),
            packet_id: Some(11),
            payload: Bytes::from_static(b"global-v2"),
            properties: None,
        }))
        .await;
    let _ = pub_r1.recv(Duration::from_secs(2)).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let (mut ret_sub, _) =
        connect_tcp(rep2_addr, mk_connect(ProtocolVersion::V5, "ret-r2", true)).await;
    ret_sub
        .send(Packet::Subscribe(SubscribePacket {
            packet_id: 2,
            filters: vec![(MqttStr::from("cluster/config"), SubOptions::default())],
            properties: None,
        }))
        .await;
    let _ = ret_sub.recv(Duration::from_secs(2)).await;
    match ret_sub.recv(Duration::from_secs(2)).await {
        Some(Packet::Publish(p)) => {
            assert!(p.retain);
            assert_eq!(p.payload.as_ref(), b"global-v2");
        }
        other => panic!("expected replicated retained msg on rep2, got {:?}", other),
    }
}

async fn verify_cluster_shared_and_takeover(
    core_addr: std::net::SocketAddr,
    rep1_addr: std::net::SocketAddr,
    rep2_addr: std::net::SocketAddr,
) {
    let mut core_pub = verify_cluster_shared_sub(core_addr, rep1_addr, rep2_addr).await;
    verify_cluster_cross_node_takeover(&mut core_pub, rep1_addr, rep2_addr).await;
}

async fn verify_cluster_shared_sub(
    core_addr: std::net::SocketAddr,
    rep1_addr: std::net::SocketAddr,
    rep2_addr: std::net::SocketAddr,
) -> MqttClient<TcpStream> {
    let (mut w_r1, _) =
        connect_tcp(rep1_addr, mk_connect(ProtocolVersion::V5, "sh-r1", true)).await;
    let (mut w_r2, _) =
        connect_tcp(rep2_addr, mk_connect(ProtocolVersion::V5, "sh-r2", true)).await;
    for w in [&mut w_r1, &mut w_r2] {
        w.send(Packet::Subscribe(SubscribePacket {
            packet_id: 3,
            filters: vec![(MqttStr::from("$share/pool/tasks/#"), SubOptions::default())],
            properties: None,
        }))
        .await;
        let _ = w.recv(Duration::from_secs(2)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;

    let (mut core_pub, _) =
        connect_tcp(core_addr, mk_connect(ProtocolVersion::V5, "core-pub", true)).await;
    for i in 0..4 {
        core_pub
            .send(Packet::Publish(PublishPacket {
                dup: false,
                qos: QoS::AtMostOnce,
                retain: false,
                topic: MqttStr::from(format!("tasks/{}", i)),
                packet_id: None,
                payload: Bytes::from(format!("t{}", i)),
                properties: None,
            }))
            .await;
    }
    let mut got_r1 = 0;
    let mut got_r2 = 0;
    while w_r1.recv(Duration::from_millis(250)).await.is_some() {
        got_r1 += 1;
    }
    while w_r2.recv(Duration::from_millis(250)).await.is_some() {
        got_r2 += 1;
    }
    assert_eq!(got_r1 + got_r2, 4);
    assert!(got_r1 >= 1 && got_r2 >= 1);
    core_pub
}

async fn verify_cluster_cross_node_takeover(
    core_pub: &mut MqttClient<TcpStream>,
    rep1_addr: std::net::SocketAddr,
    rep2_addr: std::net::SocketAddr,
) {
    let mut roam_pkt = mk_connect(ProtocolVersion::V5, "roaming-dev", false);
    roam_pkt.properties = Some(Box::new(ConnectProperties {
        session_expiry_interval: Some(60),
        ..Default::default()
    }));
    let (mut roam_old, ack1) = connect_tcp(rep1_addr, roam_pkt.clone()).await;
    assert!(matches!(ack1, Packet::ConnAck(a) if !a.session_present));
    roam_old
        .send(Packet::Subscribe(SubscribePacket {
            packet_id: 4,
            filters: vec![(MqttStr::from("inbox/roaming"), SubOptions::default())],
            properties: None,
        }))
        .await;
    let _ = roam_old.recv(Duration::from_secs(2)).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let (mut roam_new, ack2) = connect_tcp(rep2_addr, roam_pkt).await;
    assert!(matches!(ack2, Packet::ConnAck(a) if a.session_present));
    assert!(matches!(
        roam_old.recv(Duration::from_secs(2)).await,
        Some(Packet::Disconnect(d)) if d.reason_code == ReasonCode::SessionTakenOver
    ));
    tokio::time::sleep(Duration::from_millis(150)).await;

    core_pub
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: MqttStr::from("inbox/roaming"),
            packet_id: None,
            payload: Bytes::from_static(b"after-roam"),
            properties: None,
        }))
        .await;
    match roam_new.recv(Duration::from_secs(2)).await {
        Some(Packet::Publish(p)) => assert_eq!(p.payload.as_ref(), b"after-roam"),
        other => panic!(
            "expected message after cross-node takeover, got {:?}",
            other
        ),
    }
}

#[tokio::test]
async fn occupied_rebind_keeps_original_tcp_listener_accepting_mqtt() {
    let broker = Broker::new(Default::default());
    let listeners = &broker.listeners;
    let original = listeners
        .create(ListenerSpec::tcp("tcp:live", "127.0.0.1:0"))
        .await
        .unwrap();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let target = occupied.local_addr().unwrap().to_string();
    let patch = ListenerPatch {
        bind_addr: Some(target.clone()),
        ..Default::default()
    };
    let err = listeners.update(&original.id, patch).await.unwrap_err();
    assert!(matches!(err, ListenerError::BindFailed { addr, .. } if addr == target));
    let current = listeners.get(&original.id).unwrap();
    assert!(current.running);
    assert_eq!(current.spec, original.spec);
    assert_eq!(current.bound_addr, original.bound_addr);
    let (_, ack) = connect_tcp(
        original.bind.parse().unwrap(),
        mk_connect(ProtocolVersion::V5, "after-bind-error", true),
    )
    .await;
    assert!(matches!(ack, Packet::ConnAck(a) if a.reason_code == ReasonCode::Success));
    listeners.delete(&original.id).await.unwrap();
}

#[tokio::test]
async fn missing_cert_keeps_original_tls_listener_accepting_mqtt() {
    let dir = std::env::temp_dir().join(format!("relayx-live-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert_path, key_path) = write_test_certificate(&dir);
    let broker = Broker::new(Default::default());
    let listeners = &broker.listeners;
    let spec = ListenerSpec {
        kind: ListenerKind::Tls,
        tls_cert_path: Some(cert_path.to_string_lossy().into_owned()),
        tls_key_path: Some(key_path.to_string_lossy().into_owned()),
        ..ListenerSpec::tcp("ssl:live", "127.0.0.1:0")
    };
    let original = listeners.create(spec).await.unwrap();
    let patch = ListenerPatch {
        tls_cert_path: Some(dir.join("missing.crt").to_string_lossy().into_owned()),
        ..Default::default()
    };
    let err = listeners.update(&original.id, patch).await.unwrap_err();
    assert!(matches!(err, ListenerError::TlsFailed { .. }));
    let current = listeners.get(&original.id).unwrap();
    assert!(current.running);
    assert_eq!(current.spec, original.spec);
    assert_eq!(current.bound_addr, original.bound_addr);
    let stream = connect_tls(original.bind.parse().unwrap(), &cert_path).await;
    let (_, ack) = MqttClient::handshake(
        stream,
        mk_connect(ProtocolVersion::V5, "after-cert-error", true),
    )
    .await;
    assert!(matches!(ack, Packet::ConnAck(a) if a.reason_code == ReasonCode::Success));
    listeners.delete(&original.id).await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(any(feature = "full", feature = "quic"))]
#[tokio::test]
async fn failed_same_address_quic_restart_rolls_back_to_original_spec() {
    let broker = Broker::new(Default::default());
    let listeners = &broker.listeners;
    let spec = ListenerSpec {
        kind: ListenerKind::Quic,
        ..ListenerSpec::tcp("quic:live", "127.0.0.1:0")
    };
    let original = listeners.create(spec).await.unwrap();
    // QUIC loads its certificate when starting the endpoint, after the old one has stopped.
    let patch = ListenerPatch {
        tls_cert_path: Some("missing-quic.crt".into()),
        tls_key_path: Some("missing-quic.key".into()),
        ..Default::default()
    };
    let err = listeners.update(&original.id, patch).await.unwrap_err();
    assert!(matches!(err, ListenerError::QuicFailed { .. }));
    let current = listeners.get(&original.id).unwrap();
    assert!(current.running);
    assert_eq!(current.spec, original.spec);
    assert_eq!(current.bound_addr, original.bound_addr);
    listeners.delete(&original.id).await.unwrap();
}

fn write_test_certificate(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let cert_key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    std::fs::write(&cert_path, cert_key.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_key.key_pair.serialize_pem()).unwrap();
    (cert_path, key_path)
}

#[tokio::test]
async fn test_tls_websocket_security_sql_rules_and_wal_persistence() {
    let data_dir = std::env::temp_dir().join(format!("relayx-p1-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data_dir);
    std::fs::create_dir_all(&data_dir).unwrap();

    let (cert_path, key_path) = write_test_certificate(&data_dir);

    let tcp_listener = bind_addr("127.0.0.1:0", 64).unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tls_listener = bind_addr("127.0.0.1:0", 64).unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let ws_listener = bind_addr("127.0.0.1:0", 64).unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();

    let cfg = BrokerConfig {
        listen_addr: tcp_addr.to_string(),
        data_dir: Some(data_dir.to_string_lossy().to_string()),
        security: SecurityConfig {
            allow_anonymous: false,
            jwt_secret: Some("test-jwt-secret".into()),
            acl_nomatch_allow: false,
            ..Default::default()
        },
        ..BrokerConfig::default()
    };
    let broker = Broker::new(cfg.clone());
    seed_security_and_sql_rules(&broker);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let acceptor = load_tls_acceptor(
        cert_path.to_str().unwrap(),
        key_path.to_str().unwrap(),
        None,
    )
    .unwrap();
    spawn_multi_transport_listeners(
        &broker,
        tcp_listener,
        tls_listener,
        ws_listener,
        acceptor,
        &shutdown_rx,
    );

    verify_security_acl_and_sql_rule(tcp_addr).await;
    verify_tls_jwt_and_ws_mqtt(tls_addr, ws_addr, &cert_path).await;

    let _ = shutdown_tx.send(true);
    drop(broker);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let broker2 = Broker::new(cfg);
    assert_eq!(broker2.retainer.len(), 1);
    let matched_ret = broker2.retainer.match_filter("sensors/dev9/temp");
    assert_eq!(matched_ret.len(), 1);
    assert_eq!(matched_ret[0].payload.as_ref(), br#"{"temp":75}"#);
    assert_eq!(broker2.rules.list_rules().len(), 1);
    assert_eq!(broker2.security.list_users().len(), 2);
    let _ = std::fs::remove_dir_all(&data_dir);
}

fn seed_security_and_sql_rules(broker: &Broker) {
    broker.security.add_user("alice".into(), "s3cret", false);
    broker.security.add_user("admin".into(), "adminpw", true);
    broker.security.add_acl_rule(StoredAclRule {
        id: "acl-1".into(),
        permission: "allow".into(),
        action: "all".into(),
        username: Some("alice".into()),
        clientid: None,
        ipaddr: None,
        topic: "sensors/${clientid}/#".into(),
    });
    broker
        .security
        .ban("clientid".into(), "evil-bot".into(), "abuse".into(), None);
    broker
        .rules
        .create_or_update_rule(StoredRule {
            id: "r_temp".into(),
            name: "Temp Alert".into(),
            sql: r#"SELECT payload.temp AS t, clientid FROM "sensors/+/temp" WHERE payload.temp > 50"#.into(),
            actions: vec![serde_json::json!({
                "type": "republish",
                "topic": "alerts/${clientid}",
                "qos": 0
            })],
            enable: true,
            description: "republish high temp".into(),
        })
        .unwrap();
}

fn spawn_multi_transport_listeners(
    broker: &Arc<Broker>,
    tcp_listener: tokio::net::TcpListener,
    tls_listener: tokio::net::TcpListener,
    ws_listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let b1 = Arc::clone(broker);
    let rx1 = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve(b1, tcp_listener, rx1).await;
    });
    let b2 = Arc::clone(broker);
    let rx2 = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_tls(b2, tls_listener, acceptor, rx2).await;
    });
    let b3 = Arc::clone(broker);
    let rx3 = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_ws(b3, ws_listener, None, rx3).await;
    });
}

async fn verify_security_acl_and_sql_rule(tcp_addr: std::net::SocketAddr) {
    verify_security_auth_rejections(tcp_addr).await;
    verify_acl_and_sql_rule(tcp_addr).await;
}

async fn verify_security_auth_rejections(tcp_addr: std::net::SocketAddr) {
    let (_, bad_ack) = connect_tcp(tcp_addr, mk_connect(ProtocolVersion::V5, "anon", true)).await;
    assert!(
        matches!(bad_ack, Packet::ConnAck(a) if a.reason_code == ReasonCode::BadUserNameOrPassword)
    );

    let (_, ban_ack) =
        connect_tcp(tcp_addr, mk_connect(ProtocolVersion::V5, "evil-bot", true)).await;
    assert!(matches!(ban_ack, Packet::ConnAck(a) if a.reason_code == ReasonCode::Banned));
}

async fn verify_acl_and_sql_rule(tcp_addr: std::net::SocketAddr) {
    let mut admin_conn = mk_connect(ProtocolVersion::V5, "admin-sub", true);
    admin_conn.username = Some(MqttStr::from("admin"));
    admin_conn.password = Some(Bytes::from_static(b"adminpw"));
    let (mut admin_c, ack) = connect_tcp(tcp_addr, admin_conn).await;
    assert!(matches!(ack, Packet::ConnAck(a) if a.reason_code == ReasonCode::Success));
    admin_c
        .send(Packet::Subscribe(SubscribePacket {
            packet_id: 1,
            filters: vec![(MqttStr::from("alerts/#"), SubOptions::default())],
            properties: None,
        }))
        .await;
    let _ = admin_c.recv(Duration::from_secs(1)).await;

    let mut alice_conn = mk_connect(ProtocolVersion::V5, "dev9", true);
    alice_conn.username = Some(MqttStr::from("alice"));
    alice_conn.password = Some(Bytes::from_static(b"s3cret"));
    let (mut alice_c, aack) = connect_tcp(tcp_addr, alice_conn).await;
    assert!(matches!(aack, Packet::ConnAck(a) if a.reason_code == ReasonCode::Success));

    alice_c
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: MqttStr::from("sensors/other/temp"),
            packet_id: Some(1),
            payload: Bytes::from_static(b"1"),
            properties: None,
        }))
        .await;
    assert!(matches!(
        alice_c.recv(Duration::from_secs(1)).await,
        Some(Packet::PubAck(a)) if a.reason_code == ReasonCode::NotAuthorized
    ));

    alice_c
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: true,
            topic: MqttStr::from("sensors/dev9/temp"),
            packet_id: Some(2),
            payload: Bytes::from_static(br#"{"temp":75}"#),
            properties: None,
        }))
        .await;
    assert!(matches!(
        alice_c.recv(Duration::from_secs(1)).await,
        Some(Packet::PubAck(a)) if matches!(a.reason_code, ReasonCode::Success | ReasonCode::NoMatchingSubscribers)
    ));

    match admin_c.recv(Duration::from_secs(2)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.topic, "alerts/dev9");
            let v: serde_json::Value = serde_json::from_slice(&p.payload).unwrap();
            assert_eq!(v["t"], 75);
        }
        other => panic!("expected SQL rule alert publish, got {:?}", other),
    }
}

async fn connect_tls(
    tls_addr: SocketAddr,
    cert_path: &std::path::Path,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let connector = relayx_common::tls::build_tls_connector(&relayx_common::tls::ClientTlsConfig {
        ca_cert_path: Some(cert_path.to_string_lossy().into_owned()),
        ..relayx_common::tls::ClientTlsConfig::default()
    })
    .unwrap();
    let raw_tcp = TcpStream::connect(tls_addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    connector.connect(server_name, raw_tcp).await.unwrap()
}

async fn verify_tls_jwt_and_ws_mqtt(
    tls_addr: std::net::SocketAddr,
    ws_addr: std::net::SocketAddr,
    cert_path: &std::path::Path,
) {
    let jwt = sign_hs256_jwt(
        &serde_json::json!({"clientid": "tls-jwt-dev", "is_superuser": true, "exp": 9999999999u64}),
        "test-jwt-secret",
    );
    let tls_stream = connect_tls(tls_addr, cert_path).await;
    let mut jwt_conn = mk_connect(ProtocolVersion::V5, "tls-jwt-dev", true);
    jwt_conn.password = Some(Bytes::from(jwt.into_bytes()));
    let (mut tls_c, tack) = MqttClient::handshake(tls_stream, jwt_conn).await;
    assert!(matches!(tack, Packet::ConnAck(a) if a.reason_code == ReasonCode::Success));
    tls_c.send(Packet::PingReq).await;
    assert_eq!(
        tls_c.recv(Duration::from_secs(1)).await,
        Some(Packet::PingResp)
    );

    let mut ws_req = format!("ws://{}/mqtt", ws_addr)
        .into_client_request()
        .unwrap();
    ws_req
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", "mqtt".parse().unwrap());
    let (mut ws_stream, ws_resp) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    assert_eq!(
        ws_resp
            .headers()
            .get("sec-websocket-protocol")
            .unwrap()
            .to_str()
            .unwrap(),
        "mqtt"
    );
    let mut wbuf = BytesMut::new();
    let mut ws_conn_pkt = mk_connect(ProtocolVersion::V5, "ws-admin", true);
    ws_conn_pkt.username = Some(MqttStr::from("admin"));
    ws_conn_pkt.password = Some(Bytes::from_static(b"adminpw"));
    encode_packet(
        &Packet::Connect(ws_conn_pkt),
        ProtocolVersion::V5,
        &mut wbuf,
    );
    ws_stream
        .send(WsMessage::Binary(wbuf.freeze()))
        .await
        .unwrap();
    if let Some(Ok(WsMessage::Binary(data))) = ws_stream.next().await {
        let mut rb = BytesMut::from(&data[..]);
        let pkt = decode_packet(
            &mut rb,
            DecodeOptions {
                protocol_version: ProtocolVersion::V5,
                max_packet_size: 1024 * 1024,
            },
        )
        .unwrap()
        .unwrap();
        assert!(matches!(pkt, Packet::ConnAck(a) if a.reason_code == ReasonCode::Success));
    } else {
        panic!("expected binary CONNACK over WebSocket");
    }
}

async fn wait_for_cluster(condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(8), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cluster did not converge");
}

async fn subscribe_client(addr: SocketAddr, id: &str, filter: &str) -> MqttClient<TcpStream> {
    let (mut client, _) = connect_tcp(addr, mk_connect(ProtocolVersion::V5, id, true)).await;
    client
        .send(Packet::Subscribe(SubscribePacket {
            packet_id: 1,
            filters: vec![(MqttStr::from(filter), SubOptions::default())],
            properties: None,
        }))
        .await;
    assert!(matches!(
        client.recv(Duration::from_secs(2)).await,
        Some(Packet::SubAck(_))
    ));
    client
}

#[tokio::test]
async fn core_restart_replays_raft_snapshot_before_first_local_subscribe() {
    let dir = std::env::temp_dir().join(format!(
        "relayx-raft-replay-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let cfg = BrokerConfig {
        data_dir: None,
        cluster: ClusterSection {
            enabled: true,
            node_id: "restart".into(),
            role: NodeRole::Core,
            raft_data_dir: Some(dir.to_string_lossy().into_owned()),
            bind_addr: "127.0.0.1:0".into(),
            advertise_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    // Seed an actual on-disk OpenRaft snapshot with a low compaction threshold.
    let mut opts = cfg.to_cluster_options();
    opts.raft.snapshot_threshold = 2;
    let core = ClusterEngine::open_with_options(cfg.to_cluster_config(), opts).unwrap();
    let (tx, rx) = watch::channel(false);
    core.start(rx).await.unwrap();
    wait_for_cluster(|| {
        core.is_raft_leader()
            && core
                .raft_status()
                .is_some_and(|s| s.last_applied >= 1 && s.snapshot_last_index >= 1)
    })
    .await;
    let before = core.raft_status().unwrap().last_applied;
    for _ in 0..4 {
        core.replicate_retained_put(ForwardedMessage {
            topic: "boot/state".into(),
            payload: b"recovered".to_vec(),
            qos: 0,
            retain: true,
            sender_node: "restart".into(),
            sender_client_id: None,
            message_expiry_interval: None,
            content_type: None,
            response_topic: None,
            correlation_data: None,
            user_properties: vec![],
        });
    }
    wait_for_cluster(|| {
        core.raft_status()
            .is_some_and(|s| s.snapshot_index > before && s.snapshot_last_index > before)
    })
    .await;
    tx.send(true).unwrap();
    wait_for_cluster(|| !core.is_raft_leader()).await;
    drop(core);

    let broker = Broker::try_new(cfg.clone()).unwrap();
    assert_eq!(broker.retainer.len(), 1);
    assert_eq!(broker.metrics.snapshot().retained_count, 1);
    // The listener can serve immediately, even before cluster.start() replays the WAL.
    let listener = bind_addr("127.0.0.1:0", 128).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = tokio::spawn(serve(Arc::clone(&broker), listener, rx));
    let mut sub = subscribe_client(addr, "first-local", "boot/state").await;
    let Some(Packet::Publish(msg)) = sub.recv(Duration::from_secs(2)).await else {
        panic!("missing recovered retained publish");
    };
    assert!(msg.retain);
    assert_eq!(msg.payload.as_ref(), b"recovered");
    drop(sub);
    stop.send(true).unwrap();
    server.await.unwrap().unwrap();
    drop(broker);
    check_newer_broker_wal(cfg, &dir);
    std::fs::remove_dir_all(dir).unwrap();
}

fn check_newer_broker_wal(mut cfg: BrokerConfig, dir: &std::path::Path) {
    use relayx_storage::{SegmentedDurableStorage, StorageBackend, StoredRetained, WalOp};
    let data = dir.join("broker");
    cfg.data_dir = Some(data.to_string_lossy().into_owned());
    let storage = SegmentedDurableStorage::open(&data).unwrap();
    let modified = std::fs::metadata(dir.join("raft.snap"))
        .unwrap()
        .modified()
        .unwrap();
    storage
        .append(&WalOp::PutRetained(StoredRetained {
            topic: "boot/state".into(),
            payload: b"newer".to_vec(),
            qos: 0,
            message_expiry_interval: None,
            content_type: None,
            stored_at_ms: modified
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
                + 1,
        }))
        .unwrap();
    drop(storage);
    let broker = Broker::try_new(cfg).unwrap();
    assert_eq!(
        broker.retainer.match_filter("boot/state")[0]
            .payload
            .as_ref(),
        b"newer"
    );
    assert_eq!(broker.metrics.snapshot().retained_count, 1);
}

async fn collect_shared_deliveries(
    a: &mut MqttClient<TcpStream>,
    b: &mut MqttClient<TcpStream>,
    total: usize,
) -> Vec<usize> {
    let mut owners = vec![None; total];
    for _ in 0..total {
        let (node, packet) = tokio::select! {
            p = a.recv(Duration::from_secs(3)) => (0, p),
            p = b.recv(Duration::from_secs(3)) => (1, p),
        };
        let Some(Packet::Publish(msg)) = packet else {
            panic!("missing shared delivery");
        };
        let id = msg.payload[0] as usize;
        assert!(owners[id].replace(node).is_none(), "duplicate message {id}");
    }
    let quiet = Duration::from_millis(150);
    let extra = tokio::join!(a.recv(quiet), b.recv(quiet));
    assert!(
        extra.0.is_none() && extra.1.is_none(),
        "extra delivery after batch"
    );
    owners.into_iter().map(Option::unwrap).collect()
}

async fn send_job(publisher: &mut MqttClient<TcpStream>, topic: &str, id: usize) {
    publisher
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: MqttStr::from(topic),
            packet_id: None,
            payload: Bytes::from(vec![id as u8]),
            properties: None,
        }))
        .await;
}

#[tokio::test]
async fn shared_publish_selects_one_winner_across_local_and_remote_members() {
    use SharedDispatchStrategy::*;
    let a = spawn_cluster_node("a", NodeRole::Core, vec![]).await;
    let b = spawn_cluster_node("b", NodeRole::Replicant, vec![a.cluster_addr.to_string()]).await;
    wait_for_cluster(|| {
        a.broker.cluster.connected_peer_count() == 1 && b.broker.cluster.connected_peer_count() == 1
    })
    .await;
    let mut sub_a = subscribe_client(a.mqtt_addr, "member-a", "$share/g/jobs").await;
    let mut sub_b = subscribe_client(b.mqtt_addr, "member-b", "$share/g/jobs").await;
    wait_for_cluster(|| {
        a.broker
            .cluster
            .routes
            .match_remote("jobs")
            .is_some_and(|m| !m.shared_groups.is_empty())
    })
    .await;
    let (p1, _) = connect_tcp(a.mqtt_addr, mk_connect(ProtocolVersion::V5, "p1", true)).await;
    let (p2, _) = connect_tcp(a.mqtt_addr, mk_connect(ProtocolVersion::V5, "p2", true)).await;
    let mut publishers = [p1, p2];
    const TOTAL: usize = 48;
    for strategy in [
        RoundRobin,
        HashTopic,
        Random,
        Sticky,
        Local,
        RoundRobinPerGroup,
        HashClientId,
    ] {
        a.broker.cluster.set_shared_dispatch_strategy(strategy);
        wait_for_cluster(|| {
            a.broker.cluster.shared_dispatch_strategy() == strategy
                && b.broker.cluster.shared_dispatch_strategy() == strategy
        })
        .await;
        for i in 0..TOTAL {
            send_job(&mut publishers[i % 2], "jobs", i).await;
        }
        let owners = collect_shared_deliveries(&mut sub_a, &mut sub_b, TOTAL).await;
        let local = owners.iter().filter(|n| **n == 0).count();
        match strategy {
            Local => assert_eq!(local, TOTAL),
            // A single hash key must stay on one node. Two publisher keys
            // exercise distribution for both per-client strategies.
            HashTopic => {
                assert!(local == TOTAL || local == 0);
                // Adjacent keys hash to opposite nodes in a two-member set.
                let mut wa = subscribe_client(a.mqtt_addr, "wild-a", "$share/g/work/+").await;
                let mut wb = subscribe_client(b.mqtt_addr, "wild-b", "$share/g/work/+").await;
                wait_for_cluster(|| a.broker.cluster.routes.match_remote("work/0").is_some()).await;
                for i in 0..TOTAL {
                    send_job(&mut publishers[0], ["work/0", "work/1"][i % 2], i).await;
                }
                let by_topic = collect_shared_deliveries(&mut wa, &mut wb, TOTAL).await;
                assert_ne!(by_topic[0], by_topic[1]);
                for i in 2..TOTAL {
                    assert_eq!(by_topic[i], by_topic[i % 2]);
                }
            }
            Random => assert!((1..TOTAL).contains(&local)),
            RoundRobin | RoundRobinPerGroup => assert_eq!(local, TOTAL / 2),
            Sticky | HashClientId => {
                assert_eq!(local, TOTAL / 2);
                for i in 2..TOTAL {
                    assert_eq!(owners[i], owners[i % 2]);
                }
            }
        }
    }
}
