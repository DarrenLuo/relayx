//! Phase 2 Stage B Integration Tests:
//! 1. Hot-path per-client token-bucket `RateLimiter` enforcement + disconnect cleanup.
//! 2. Durable storage `SyncMode` / disk quota wiring + `Broker::storage_stats`,
//!    `Broker::export_backup_json`, `Broker::import_backup_json` (including CRC32 tamper rejection).
//! 3. Full TOML configuration parsing for `[cluster]` (Raft WAL + mTLS), `[storage]`,
//!    `[security]` (PG/MySQL/JWKS/RateLimit), and `[gateways]` / `[gateway]` (`lwm2m`, `exproto`, `quic`).

use bytes::{Bytes, BytesMut};
use relayx_core::connection::{bind_addr, serve};
use relayx_core::{Broker, BrokerConfig};
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, DecodeOptions, MqttStr, Packet, ProtocolVersion,
    PublishPacket, QoS, ReasonCode,
};
use relayx_security::ClientLimiterConfig;
use relayx_storage::{
    SegmentedDurableStorage, StorageBackend, StorageBackup, StorageSnapshot, StoredAclRule,
    StoredRetained, StoredRule, SyncMode, WalOp,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "relayx_stage_b_{}_{}_{}",
        prefix,
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("create temp dir");
    p
}

struct SimpleClient {
    stream: TcpStream,
    rbuf: BytesMut,
    version: ProtocolVersion,
}

impl SimpleClient {
    async fn connect(addr: SocketAddr, client_id: &str) -> Self {
        let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
        let _ = stream.set_nodelay(true);
        let version = ProtocolVersion::V5;
        let mut wbuf = BytesMut::new();
        encode_packet(
            &Packet::Connect(ConnectPacket {
                protocol_version: version,
                clean_start: true,
                keep_alive: 60,
                client_id: MqttStr::from(client_id),
                username: None,
                password: None,
                will: None,
                properties: None,
            }),
            version,
            &mut wbuf,
        );
        stream.write_all(&wbuf).await.unwrap();
        let mut c = Self {
            stream,
            rbuf: BytesMut::with_capacity(1024),
            version,
        };
        assert!(matches!(
            c.recv(Duration::from_secs(2)).await,
            Some(Packet::ConnAck(_))
        ));
        c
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

#[tokio::test]
async fn test_stage_b_client_rate_limiter_hot_path_throttling_and_cleanup() {
    let listener = bind_addr("127.0.0.1:0", 128).unwrap();
    let addr = listener.local_addr().unwrap();

    let mut cfg = BrokerConfig {
        listen_addr: addr.to_string(),
        ..BrokerConfig::default()
    };
    cfg.security.rate_limit.client = ClientLimiterConfig {
        enabled: true,
        max_msg_rate: 1,
        msg_burst: 3,
        max_byte_rate: 0,
        byte_burst: 0,
        max_tracked_clients: 1000,
    };

    let broker = Broker::try_new(cfg).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let b = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve(b, listener, shutdown_rx).await;
    });

    let mut pubc = SimpleClient::connect(addr, "rate-limited-pub").await;
    let mut allowed = 0usize;
    let mut throttled = 0usize;
    for i in 1..=8u16 {
        pubc.send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: MqttStr::from("rl/test"),
            packet_id: Some(i),
            payload: Bytes::from_static(b"hello"),
            properties: None,
        }))
        .await;
        match pubc.recv(Duration::from_secs(2)).await {
            Some(Packet::PubAck(ack)) => {
                if ack.reason_code == ReasonCode::QuotaExceeded {
                    throttled += 1;
                } else {
                    allowed += 1;
                }
            }
            other => panic!("expected PUBACK, got {:?}", other),
        }
    }
    assert_eq!(allowed, 3, "burst of 3 should be allowed");
    assert_eq!(
        throttled, 5,
        "remaining 5 publishes should return QuotaExceeded"
    );
    assert!(broker.metrics.messages_dropped.load(Ordering::Relaxed) >= 5);
    assert_eq!(broker.security.rate_limiter.client.tracked_clients(), 1);

    // Disconnect client -> rate limiter bucket must be cleaned up automatically
    drop(pubc);
    for _ in 0..20 {
        if broker.security.rate_limiter.client.tracked_clients() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        broker.security.rate_limiter.client.tracked_clients(),
        0,
        "client rate limiter entry must be removed on disconnect"
    );
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_stage_b_storage_stats_and_crc32_backup_export_import() {
    let dir1 = temp_dir("backup_src");
    let dir2 = temp_dir("backup_dst");

    let mut cfg1 = BrokerConfig {
        data_dir: Some(dir1.to_string_lossy().to_string()),
        ..BrokerConfig::default()
    };
    cfg1.storage.sync_mode = SyncMode::Always;
    cfg1.storage.max_disk_bytes = 32 * 1024 * 1024;
    let broker1 = Broker::try_new(cfg1).unwrap();

    // Populate retained, user, ACL, and SQL rule
    broker1.publish(Arc::new(relayx_core::router::Message {
        topic: MqttStr::from("backup/retained"),
        payload: Bytes::from_static(b"snap-v1"),
        qos: QoS::AtLeastOnce,
        retain: true,
        sender_session_id: 0,
        properties: None,
        created_at: std::time::Instant::now(),
    }));
    broker1
        .security
        .add_user("alice".to_string(), "s3cr3t", true);
    broker1.security.add_acl_rule(StoredAclRule {
        id: "acl-1".to_string(),
        permission: "allow".to_string(),
        action: "publish".to_string(),
        username: Some("alice".to_string()),
        clientid: None,
        ipaddr: None,
        topic: "backup/#".to_string(),
    });
    broker1
        .rules
        .create_or_update_rule(StoredRule {
            id: "rule-1".to_string(),
            name: "r1".to_string(),
            sql: "SELECT payload FROM \"backup/#\"".to_string(),
            actions: vec![],
            enable: true,
            description: "backup test".to_string(),
        })
        .unwrap();

    let stats = broker1.storage_stats().expect("durable storage stats");
    assert_eq!(stats.max_disk_bytes, 32 * 1024 * 1024);
    assert_eq!(stats.sync_mode, SyncMode::Always);

    let backup_json = broker1.export_backup_json().expect("export backup JSON");
    assert!(backup_json.contains("backup/retained"));

    // Restore into a completely fresh broker instance
    let cfg2 = BrokerConfig {
        data_dir: Some(dir2.to_string_lossy().to_string()),
        ..BrokerConfig::default()
    };
    let broker2 = Broker::try_new(cfg2).unwrap();

    // Tampered backup MUST fail CRC32 validation
    let tampered = backup_json.replace("backup/retained", "backup/tampered");
    assert!(
        broker2.import_backup_json(&tampered).is_err(),
        "tampered backup JSON must fail CRC32 verification"
    );

    // Valid backup MUST hydrate retained, users, ACLs, and rules live!
    let restored = broker2
        .import_backup_json(&backup_json)
        .expect("import valid backup");
    assert_eq!(restored.retained.len(), 1);
    let ret = broker2.retainer.match_filter("backup/retained");
    assert_eq!(ret.len(), 1);
    assert_eq!(ret[0].payload.as_ref(), b"snap-v1");
    assert!(broker2
        .security
        .list_users()
        .iter()
        .any(|u| u.get("user_id").and_then(|v| v.as_str()) == Some("alice")));
    assert_eq!(broker2.security.list_acl_rules().len(), 1);
    assert!(broker2.rules.list_rules().iter().any(|r| r.id == "rule-1"));
    broker2
        .security
        .ban("clientid".into(), "old".into(), "old".into(), None);
    let empty = relayx_storage::StorageBackup::from_snapshot(Default::default())
        .to_json()
        .unwrap();
    broker2.import_backup_json(&empty).unwrap();
    assert!(broker2.retainer.is_empty());
    assert!(broker2.security.list_users().is_empty());
    assert!(broker2.security.list_acl_rules().is_empty());
    assert!(broker2.security.list_banned().is_empty());
    assert!(broker2.rules.list_rules().is_empty());

    drop((broker1, broker2));
    let _ = std::fs::remove_dir_all(&dir1);
    let _ = std::fs::remove_dir_all(&dir2);
}

#[tokio::test]
async fn shared_sys_subscription_receives_completed_file_transfer() {
    let dir = temp_dir("shared_ft");
    let mut cfg = BrokerConfig::default();
    cfg.file_transfer.enabled = true;
    cfg.file_transfer.root_dir = dir.clone();
    let broker = Broker::try_new(cfg).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    assert!(broker.subscribe(&"$share/g/$SYS/#".into(), 1, Default::default(), tx));
    let files = &broker.file_transfer;
    files.init("upload", Default::default()).unwrap();
    files.write_chunk("upload", 0, b"data").unwrap();
    files.finalize("upload", Some(4), None).unwrap();
    let notification = rx.try_recv().unwrap().msg;
    assert_eq!(
        notification.topic.as_str(),
        format!(
            "$SYS/brokers/{}/file_transfer/completed",
            broker.cluster.config.node_id
        )
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn retained_expiry_survives_wal_restart_and_backup_import() {
    let dir = temp_dir("expiry");
    let mut snap = StorageSnapshot::default();
    let stored_at_ms = relayx_core::cm::now_epoch_ms() - 30_500;
    for (topic, ttl) in [("expired", 30), ("valid", 90)] {
        snap.retained.insert(
            topic.into(),
            StoredRetained {
                topic: topic.into(),
                payload: b"data".to_vec(),
                qos: 1,
                message_expiry_interval: Some(ttl),
                content_type: None,
                stored_at_ms,
            },
        );
    }
    let storage = SegmentedDurableStorage::open(&dir).unwrap();
    for r in snap.retained.values() {
        storage.append(&WalOp::PutRetained(r.clone())).unwrap();
    }
    drop(storage);
    let broker = Broker::try_new(BrokerConfig {
        data_dir: Some(dir.to_string_lossy().into_owned()),
        ..Default::default()
    })
    .unwrap();
    let check_retained = || {
        assert_eq!(broker.metrics.snapshot().retained_count, 1);
        assert!(broker.retainer.match_filter("expired").is_empty());
        let valid = broker.retainer.match_filter("valid");
        let props = valid[0].properties.as_ref().unwrap();
        assert!((1..=60).contains(&props.message_expiry_interval.unwrap()));
        let persisted = broker.storage.as_ref().unwrap().load_snapshot().unwrap();
        assert_eq!(persisted.retained.len(), 1);
        assert_eq!(persisted.retained["valid"].stored_at_ms, stored_at_ms);
    };
    check_retained();
    assert!(broker.delete_retained("valid"));
    let backup = StorageBackup::from_snapshot(snap).to_json().unwrap();
    let restored = broker.import_backup_json(&backup).unwrap();
    assert_eq!(restored.retained.len(), 1);
    check_retained();
    drop(broker);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sys_tick_purges_retained_expiry_from_memory_metrics_and_wal() {
    let dir = temp_dir("expiry_tick");
    let broker = Broker::try_new(BrokerConfig {
        data_dir: Some(dir.to_string_lossy().into_owned()),
        sys_interval_secs: 60,
        ..Default::default()
    })
    .unwrap();
    for topic in ["lazy", "periodic"] {
        broker.publish(Arc::new(relayx_core::router::Message {
            topic: topic.into(),
            payload: Bytes::from_static(b"expired"),
            qos: QoS::AtMostOnce,
            retain: true,
            sender_session_id: 0,
            properties: Some(Box::new(relayx_proto::PublishProperties {
                message_expiry_interval: Some(0),
                ..Default::default()
            })),
            created_at: std::time::Instant::now(),
        }));
    }
    assert!(broker.retainer.match_filter("lazy").is_empty());
    assert_eq!(broker.retainer.len(), 1);
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    assert!(broker.subscribe(&"$SYS/brokers/+/uptime".into(), 1, Default::default(), tx));
    let (stop, shutdown) = watch::channel(false);
    broker.spawn_sys_publisher(shutdown);
    tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(broker.retainer.is_empty());
    assert_eq!(broker.metrics.snapshot().retained_count, 0);
    let persisted = broker.storage.as_ref().unwrap().load_snapshot().unwrap();
    assert!(persisted.retained.is_empty());
    stop.send(true).unwrap();
    stop.closed().await;
    drop(broker);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn test_stage_b_in_memory_backup_export_import_roundtrips_users() {
    // Both brokers run purely in-memory (`data_dir = None`)
    let mut cfg1 = BrokerConfig::default();
    cfg1.security.allow_anonymous = false;
    let broker1 = Broker::try_new(cfg1).unwrap();

    broker1
        .security
        .add_user("bob".to_string(), "p@ssw0rd!", true);
    broker1.publish(Arc::new(relayx_core::router::Message {
        topic: MqttStr::from("mem/retained"),
        payload: Bytes::from_static(&[0xff, 0, 0x80]),
        qos: QoS::AtMostOnce,
        retain: true,
        sender_session_id: 0,
        properties: Some(Box::new(relayx_proto::PublishProperties {
            content_type: Some(MqttStr::from("application/octet-stream")),
            message_expiry_interval: Some(300),
            ..Default::default()
        })),
        created_at: std::time::Instant::now() - Duration::from_secs(30),
    }));

    let json = broker1
        .export_backup_json()
        .expect("in-memory export backup");
    assert!(
        json.contains("\"bob\""),
        "in-memory backup must include users"
    );

    let mut cfg2 = BrokerConfig::default();
    cfg2.security.allow_anonymous = false;
    let broker2 = Broker::try_new(cfg2).unwrap();
    let snap = broker2
        .import_backup_json(&json)
        .expect("in-memory import backup");
    assert!(snap.users.contains_key("bob"));

    // Verify restored user actually authenticates with original salted password hash!
    let auth = broker2
        .security
        .authenticate(&relayx_security::AuthRequest {
            client_id: "bob-client",
            username: Some("bob"),
            password: Some(b"p@ssw0rd!"),
            peer_ip: "127.0.0.1",
        })
        .await;
    assert!(
        matches!(
            auth,
            relayx_security::AuthResult::Allow { is_superuser: true }
        ),
        "restored in-memory user must authenticate cleanly, got {:?}",
        auth
    );
    let ret = broker2.retainer.match_filter("mem/retained");
    assert_eq!(ret.len(), 1);
    assert_eq!(ret[0].payload.as_ref(), &[0xff, 0, 0x80]);
    let props = ret[0].properties.as_ref().unwrap();
    assert_eq!(
        props.content_type.as_ref().unwrap().as_str(),
        "application/octet-stream"
    );
    assert!((1..=270).contains(&props.message_expiry_interval.unwrap()));
}

#[test]
fn test_stage_b_toml_config_cluster_tls_storage_security_and_gateways() {
    let toml_str = r#"
listen_addr = "0.0.0.0:1883"
mqueue_store_qos0 = false
graceful_shutdown_timeout_secs = 45

[force_shutdown]
enable = true
max_mailbox_size = 2048
max_heap_size = 16777216

[storage]
sync_mode = { periodic_ms = 250 }
max_disk_bytes = 536870912
stream_retention_ms = 86400000

[cluster]
enabled = true
node_id = "relayx@core1"
role = "core"
raft_data_dir = "/var/lib/relayx/raft"
raft_fsync = true

[cluster.tls]
cert_path = "/certs/node.crt"
key_path = "/certs/node.key"
ca_cert_path = "/certs/ca.crt"
verify_peer = true
server_name = "cluster.local"

[security.rate_limit.listener]
enabled = true
max_conn_rate = 500
burst = 1000

[security.rate_limit.client]
enabled = true
max_msg_rate = 50
msg_burst = 100

[gateway.lwm2m]
listen_addr = "0.0.0.0:5684"
mountpoint = "lwm2m/"

[gateway.exproto]
listen_addr = "0.0.0.0:7993"
handler_url = "http://127.0.0.1:9001/exproto"
"#;

    let cfg: BrokerConfig = toml::from_str(toml_str).expect("parse full Stage B TOML");
    assert!(!cfg.mqueue_store_qos0);
    assert_eq!(cfg.graceful_shutdown_timeout_secs, 45);
    assert_eq!(cfg.force_shutdown.max_mailbox_size, 2048);
    assert_eq!(cfg.storage.sync_mode, SyncMode::PeriodicMs(250));
    assert_eq!(cfg.storage.max_disk_bytes, 536_870_912);
    assert_eq!(cfg.storage.stream_retention_ms, 86_400_000);

    let opts = cfg.to_cluster_options();
    assert_eq!(
        opts.raft_data_dir.as_deref(),
        Some(std::path::Path::new("/var/lib/relayx/raft"))
    );
    assert!(opts.raft_fsync);
    let tls = opts.tls.expect("cluster TLS config");
    assert_eq!(tls.cert_path, "/certs/node.crt");
    assert!(tls.verify_peer);
    assert_eq!(tls.server_name.as_deref(), Some("cluster.local"));

    assert!(cfg.security.rate_limit.listener.enabled);
    assert!(cfg.security.rate_limit.client.enabled);
    assert_eq!(
        cfg.gateways.lwm2m.as_ref().unwrap().listen_addr,
        "0.0.0.0:5684"
    );
    assert_eq!(
        cfg.gateways.exproto.as_ref().unwrap().listen_addr,
        "0.0.0.0:7993"
    );
}
