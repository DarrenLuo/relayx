//! Phase 4 Stage B Integration Tests:
//! 1. MQTT `$file/{id}/{init|offset|fin}` chunked file upload + SHA-256 verification.
//! 2. Multi-Tenant Hard Namespace Isolation (`max_sessions`, RAII lease release, rate limits).
//! 3. Safe In-Process Sandboxed Script Plugin (`MessagePublish` topic rewrite & drop).
//! 4. Multi-Cluster Link live WAN-style MQTT 5.0 message forwarding across two brokers.

use bytes::{Bytes, BytesMut};
use relayx_cluster::ClusterLinkConfig;
use relayx_core::connection::{bind_addr, serve};
use relayx_core::{Broker, BrokerConfig};
use relayx_exhook::{
    HookPoint, MatchField, MatchOp, PluginManifest, RuleCondition, SandboxRule, SandboxScript,
    ScriptAction,
};
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, DecodeOptions, MqttStr, Packet, ProtocolVersion,
    PublishPacket, QoS, ReasonCode, SubOptions, SubscribePacket,
};
use relayx_security::NamespaceConfig;
use relayx_storage::FileTransferConfig;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

struct TestMqttClient {
    stream: TcpStream,
    rbuf: BytesMut,
    next_pid: u16,
}

impl TestMqttClient {
    async fn try_connect(addr: SocketAddr, client_id: &str) -> (Self, ReasonCode) {
        let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
        let _ = stream.set_nodelay(true);
        let mut wbuf = BytesMut::new();
        encode_packet(
            &Packet::Connect(ConnectPacket {
                protocol_version: ProtocolVersion::V5,
                clean_start: true,
                keep_alive: 60,
                client_id: MqttStr::from(client_id),
                username: None,
                password: None,
                will: None,
                properties: None,
            }),
            ProtocolVersion::V5,
            &mut wbuf,
        );
        stream.write_all(&wbuf).await.expect("write CONNECT");

        let mut client = Self {
            stream,
            rbuf: BytesMut::with_capacity(4096),
            next_pid: 1,
        };
        let rc = match client.read_packet().await {
            Packet::ConnAck(ack) => ack.reason_code,
            other => panic!("expected CONNACK, got {:?}", other),
        };
        (client, rc)
    }

    async fn connect(addr: SocketAddr, client_id: &str) -> Self {
        let (client, rc) = Self::try_connect(addr, client_id).await;
        assert_eq!(rc, ReasonCode::Success, "connect {client_id} must succeed");
        client
    }

    async fn subscribe(&mut self, filter: &str) {
        let pid = self.alloc_pid();
        let mut wbuf = BytesMut::new();
        encode_packet(
            &Packet::Subscribe(SubscribePacket {
                packet_id: pid,
                filters: vec![(
                    MqttStr::from(filter),
                    SubOptions {
                        qos: QoS::AtLeastOnce,
                        no_local: false,
                        retain_as_published: false,
                        retain_handling: 0,
                        sub_id: None,
                    },
                )],
                properties: None,
            }),
            ProtocolVersion::V5,
            &mut wbuf,
        );
        self.stream.write_all(&wbuf).await.expect("write SUBSCRIBE");
        match self.read_packet().await {
            Packet::SubAck(ack) => assert_eq!(ack.packet_id, pid),
            other => panic!("expected SUBACK, got {:?}", other),
        }
    }

    async fn publish_qos1(&mut self, topic: &str, payload: &[u8]) -> ReasonCode {
        let pid = self.alloc_pid();
        let mut wbuf = BytesMut::new();
        encode_packet(
            &Packet::Publish(PublishPacket {
                dup: false,
                qos: QoS::AtLeastOnce,
                retain: false,
                topic: MqttStr::from(topic),
                packet_id: Some(pid),
                payload: Bytes::copy_from_slice(payload),
                properties: None,
            }),
            ProtocolVersion::V5,
            &mut wbuf,
        );
        self.stream.write_all(&wbuf).await.expect("write PUBLISH");
        loop {
            match self.read_packet().await {
                Packet::PubAck(ack) if ack.packet_id == pid => return ack.reason_code,
                Packet::Publish(_) => continue,
                other => panic!("expected PUBACK, got {:?}", other),
            }
        }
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
                .expect("socket read");
            assert!(n > 0, "unexpected EOF while reading packet");
            self.rbuf.extend_from_slice(&tmp[..n]);
        }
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

    async fn expect_no_packet(&mut self, wait: Duration) {
        let mut tmp = [0u8; 256];
        let res = tokio::time::timeout(wait, self.stream.read(&mut tmp)).await;
        assert!(res.is_err(), "expected no packet within {:?}", wait);
    }

    fn alloc_pid(&mut self) -> u16 {
        let pid = self.next_pid;
        self.next_pid = self.next_pid.wrapping_add(1).max(1);
        pid
    }
}

async fn start_broker(cfg: BrokerConfig) -> (Arc<Broker>, SocketAddr, watch::Sender<bool>) {
    let broker = Broker::new(cfg);
    let listener = bind_addr("127.0.0.1:0", 128).expect("bind mqtt");
    let addr = listener.local_addr().expect("local addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let b = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve(b, listener, shutdown_rx).await;
    });
    (broker, addr, shutdown_tx)
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("relayx-{}-{}-{}", tag, std::process::id(), nanos))
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn test_phase4_mqtt_file_transfer_e2e() {
    let dir = unique_temp_dir("p4-ft");
    let cfg = BrokerConfig {
        file_transfer: FileTransferConfig {
            enabled: true,
            root_dir: dir.clone(),
            max_file_size_bytes: 1024 * 1024,
            max_concurrent_transfers: 8,
            transfer_ttl_secs: 60,
        },
        ..BrokerConfig::default()
    };

    let (broker, addr, shutdown_tx) = start_broker(cfg).await;
    let mut client = TestMqttClient::connect(addr, "ft-uploader").await;

    let full_payload = b"hello-phase4-ft!";
    let digest = sha256_hex(full_payload);

    assert_eq!(
        client
            .publish_qos1("$file/fw-v1/init", br#"{"name":"firmware.bin","size":16}"#)
            .await,
        ReasonCode::Success
    );
    assert_eq!(
        client.publish_qos1("$file/fw-v1/0", b"hello-").await,
        ReasonCode::Success
    );
    assert_eq!(
        client.publish_qos1("$file/fw-v1/6", b"phase4-ft!").await,
        ReasonCode::Success
    );
    let fin_topic = format!("$file/fw-v1/fin/{}/{}", full_payload.len(), digest);
    assert_eq!(
        client.publish_qos1(&fin_topic, b"").await,
        ReasonCode::Success
    );

    let stats = broker.file_transfer_stats();
    assert!(stats.enabled);
    assert_eq!(stats.completed_files, 1);
    assert_eq!(stats.active_transfers, 0);
    assert_eq!(stats.bytes_written, full_payload.len() as u64);

    let completed = broker
        .file_transfer
        .completed_path("fw-v1")
        .expect("completed path");
    assert_eq!(std::fs::read(&completed).expect("read file"), full_payload);

    // Corrupted SHA-256 finalization must fail cleanly and increment failed_transfers.
    assert_eq!(
        client.publish_qos1("$file/fw-bad/init", b"{}").await,
        ReasonCode::Success
    );
    assert_eq!(
        client.publish_qos1("$file/fw-bad/0", b"corrupt").await,
        ReasonCode::Success
    );
    let bad_fin = format!("$file/fw-bad/fin/7/{}", "0".repeat(64));
    assert_eq!(
        client.publish_qos1(&bad_fin, b"").await,
        ReasonCode::ImplementationSpecificError
    );
    assert_eq!(broker.file_transfer_stats().failed_transfers, 1);

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_phase4_multi_tenant_namespace_isolation_and_raii_release() {
    let mut cfg = BrokerConfig::default();
    cfg.security.namespaces = vec![NamespaceConfig {
        name: "acme".to_string(),
        enabled: true,
        mountpoint_prefix: "tenants/acme/".to_string(),
        max_sessions: 1,
        max_messages_per_sec: 2,
        max_bytes_per_sec: 0,
        allow_anonymous: true,
    }];

    let (broker, addr, shutdown_tx) = start_broker(cfg).await;

    let mut c1 = TestMqttClient::connect(addr, "acme/dev1").await;
    assert_eq!(
        broker
            .security
            .namespaces
            .metrics("acme")
            .expect("acme metrics")
            .active_sessions,
        1
    );

    // Second client in same namespace exceeds max_sessions=1 -> QuotaExceeded.
    let (_c2_rejected, rc) = TestMqttClient::try_connect(addr, "acme/dev2").await;
    assert_eq!(rc, ReasonCode::QuotaExceeded);

    // Subscribe + publish inside namespace: first 2 succeed, 3rd hits max_messages_per_sec=2.
    c1.subscribe("sensors/temp").await;
    assert_eq!(
        c1.publish_qos1("sensors/temp", b"21.0").await,
        ReasonCode::Success
    );
    assert_eq!(
        c1.publish_qos1("sensors/temp", b"22.0").await,
        ReasonCode::Success
    );
    assert_eq!(
        c1.publish_qos1("sensors/temp", b"23.0").await,
        ReasonCode::QuotaExceeded
    );

    // Disconnect c1 and verify RAII lease frees the session slot so acme/dev2 can connect.
    drop(c1);
    for _ in 0..40 {
        if broker
            .security
            .namespaces
            .metrics("acme")
            .map(|m| m.active_sessions)
            == Some(0)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let m = broker.security.namespaces.metrics("acme").expect("metrics");
    assert_eq!(m.active_sessions, 0);
    assert!(m.messages_in >= 2);
    assert!(m.messages_out >= 1);

    let _c2 = TestMqttClient::connect(addr, "acme/dev2").await;
    assert_eq!(
        broker
            .security
            .namespaces
            .metrics("acme")
            .expect("metrics")
            .active_sessions,
        1
    );

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_phase4_sandboxed_plugin_publish_rewrite_and_drop() {
    let (broker, addr, shutdown_tx) = start_broker(BrokerConfig::default()).await;

    let manifest = PluginManifest {
        name: "telemetry_guard".to_string(),
        version: "1.0.0".to_string(),
        description: "Rewrite raw/temp and drop forbidden payloads".to_string(),
        hooks: vec![HookPoint::MessagePublish],
        ..PluginManifest::default()
    };
    let script = SandboxScript {
        rules: vec![
            SandboxRule {
                name: "rewrite_temp".to_string(),
                hooks: vec![HookPoint::MessagePublish],
                conditions: vec![RuleCondition {
                    field: MatchField::Topic,
                    op: MatchOp::Equals("raw/temp".to_string()),
                }],
                actions: vec![ScriptAction::RewriteTopic {
                    topic: "processed/temp".to_string(),
                }],
                stop_on_match: true,
            },
            SandboxRule {
                name: "drop_blocked".to_string(),
                hooks: vec![HookPoint::MessagePublish],
                conditions: vec![RuleCondition {
                    field: MatchField::Payload,
                    op: MatchOp::Contains("BLOCKME".to_string()),
                }],
                actions: vec![ScriptAction::Drop],
                stop_on_match: true,
            },
        ],
        max_fuel: Some(10_000),
    };

    broker
        .plugins
        .install_script(manifest, script)
        .expect("install plugin");
    broker
        .plugins
        .start("telemetry_guard")
        .expect("start plugin");
    assert!(broker.plugins.has_active_plugins());

    let mut sub = TestMqttClient::connect(addr, "plugin-sub").await;
    sub.subscribe("processed/temp").await;
    sub.subscribe("raw/#").await;

    let mut pubc = TestMqttClient::connect(addr, "plugin-pub").await;
    assert_eq!(
        pubc.publish_qos1("raw/temp", b"22.5C").await,
        ReasonCode::Success
    );
    let delivered = sub.expect_publish().await;
    assert_eq!(delivered.topic.as_str(), "processed/temp");
    assert_eq!(&delivered.payload[..], b"22.5C");

    // Payload matching drop rule must never reach subscriber.
    assert_eq!(
        pubc.publish_qos1("raw/alerts", b"urgent BLOCKME payload")
            .await,
        ReasonCode::Success
    );
    sub.expect_no_packet(Duration::from_millis(150)).await;

    broker.plugins.stop("telemetry_guard").expect("stop plugin");
    broker
        .plugins
        .uninstall("telemetry_guard")
        .expect("uninstall plugin");
    assert!(!broker.plugins.has_active_plugins());
    assert!(!broker.exhook.has_hook(HookPoint::MessagePublish));

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn test_phase4_multi_cluster_link_live_forwarding() {
    let mut cfg_a = BrokerConfig::default();
    cfg_a.cluster.cluster_name = "cluster-a".to_string();
    let (broker_a, addr_a, shutdown_a) = start_broker(cfg_a).await;

    let mut cfg_b = BrokerConfig::default();
    cfg_b.cluster.cluster_name = "cluster-b".to_string();
    let (broker_b, addr_b, shutdown_b) = start_broker(cfg_b).await;

    let mut sub_b = TestMqttClient::connect(addr_b, "sub-on-b").await;
    sub_b.subscribe("factory/#").await;

    broker_a
        .add_cluster_link(ClusterLinkConfig {
            name: "to-cluster-b".to_string(),
            remote_addr: addr_b.to_string(),
            topics: vec!["factory/#".to_string()],
            client_id: "link-a-to-b".to_string(),
            username: None,
            password: None,
            tls: None,
            reconnect_ms: 100,
            ..ClusterLinkConfig::default()
        })
        .expect("add cluster link");

    for _ in 0..60 {
        if broker_a
            .cluster_link_metrics("to-cluster-b")
            .is_some_and(|m| m.connected)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        broker_a
            .cluster_link_metrics("to-cluster-b")
            .is_some_and(|m| m.connected),
        "cluster link must connect to remote broker"
    );

    let mut pub_a = TestMqttClient::connect(addr_a, "pub-on-a").await;
    let _ = pub_a
        .publish_qos1("factory/line1/status", b"line1-ok")
        .await;

    let forwarded = sub_b.expect_publish().await;
    assert_eq!(forwarded.topic.as_str(), "factory/line1/status");
    assert_eq!(&forwarded.payload[..], b"line1-ok");
    // The subscriber can receive the message before the link processes its PUBACK.
    tokio::time::timeout(Duration::from_secs(2), async {
        while broker_a
            .cluster_link_metrics("to-cluster-b")
            .expect("link metrics")
            .sent
            == 0
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cluster link must record the acknowledged publish");
    assert_eq!(broker_a.list_cluster_links().len(), 1);

    broker_a
        .remove_cluster_link("to-cluster-b")
        .expect("remove link");
    broker_a.shutdown_subsystems();
    broker_b.shutdown_subsystems();
    let _ = shutdown_a.send(true);
    let _ = shutdown_b.send(true);
}

#[tokio::test]
async fn test_phase5_cluster_config_and_file_transfer_sys_hook() {
    let dir = unique_temp_dir("p5-ft-cfg");
    let cfg = BrokerConfig {
        file_transfer: FileTransferConfig {
            enabled: true,
            root_dir: dir.clone(),
            max_file_size_bytes: 1024 * 1024,
            max_concurrent_transfers: 4,
            transfer_ttl_secs: 60,
        },
        ..BrokerConfig::default()
    };
    let (broker, addr, shutdown_tx) = start_broker(cfg).await;

    let startup = broker.config_snapshot();
    // 1. Live cluster config patch updates Raft/cluster KV store AND matching BrokerConfig fields.
    let mut patch = std::collections::BTreeMap::new();
    patch.insert("max_packet_size".to_string(), "131072".to_string());
    patch.insert("sys_interval_secs".to_string(), "15".to_string());
    patch.insert("custom.cluster.flag".to_string(), "enabled".to_string());
    // A restart-only broker key rejects the complete proposal before it reaches Raft.
    assert!(matches!(
        broker.update_cluster_config(patch.clone()).await,
        Err(relayx_cluster::ClusterError::InvalidConfig(_))
    ));
    assert!(broker.cluster_config().is_empty());
    assert_eq!(
        broker.config_snapshot().max_packet_size,
        startup.max_packet_size
    );
    patch.remove("sys_interval_secs");
    let _idx = broker
        .update_cluster_config(patch)
        .await
        .expect("update_cluster_config");
    let stored = broker.cluster_config();
    assert_eq!(
        stored.get("max_packet_size").map(String::as_str),
        Some("131072")
    );
    assert_eq!(
        stored.get("custom.cluster.flag").map(String::as_str),
        Some("enabled")
    );
    let runtime = broker.get_config();
    assert_eq!(runtime.max_packet_size, 131_072);
    assert!(!stored.contains_key("sys_interval_secs"));
    assert_eq!(runtime.sys_interval_secs, startup.sys_interval_secs);

    // 2. Completing a `$file/` upload emits `$SYS/brokers/{node}/file_transfer/completed`.
    let mut sub = TestMqttClient::connect(addr, "ft-sys-listener").await;
    sub.subscribe("$SYS/brokers/+/file_transfer/completed")
        .await;
    let mut uploader = TestMqttClient::connect(addr, "ft-sys-uploader").await;
    let payload = b"phase5-completed-hook-payload";
    let digest = sha256_hex(payload);
    assert_eq!(
        uploader
            .publish_qos1("$file/p5-fw/init", br#"{"name":"p5.bin","size":29}"#)
            .await,
        ReasonCode::Success
    );
    assert_eq!(
        uploader.publish_qos1("$file/p5-fw/0", payload).await,
        ReasonCode::Success
    );
    let fin_topic = format!("$file/p5-fw/fin/{}/{}", payload.len(), digest);
    assert_eq!(
        uploader.publish_qos1(&fin_topic, b"").await,
        ReasonCode::Success
    );

    let sys_event = sub.expect_publish().await;
    assert!(
        sys_event
            .topic
            .as_str()
            .ends_with("/file_transfer/completed"),
        "unexpected topic: {}",
        sys_event.topic.as_str()
    );
    let body: serde_json::Value =
        serde_json::from_slice(&sys_event.payload).expect("valid JSON completion payload");
    assert_eq!(body["file_id"].as_str(), Some("p5-fw"));
    assert_eq!(body["size_bytes"].as_u64(), Some(payload.len() as u64));
    assert_eq!(body["sha256_hex"].as_str(), Some(digest.as_str()));

    broker.shutdown_subsystems();
    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}
