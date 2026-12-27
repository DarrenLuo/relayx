//! Phase 8 integration tests:
//! 1. Pure-Rust `fjall` `LsmDurableStore` wired on `Broker` (`<data_dir>/lsm`) with restart durability.
//! 2. `ClusterOptions::{multi_raft_ds_dir, multi_raft_ds_shards}` auto-wired via `BrokerConfig`
//!    (`<data_dir>/multi_raft_ds`) and exposed via `broker.cluster.multi_raft_ds()`.
//! 3. Live MQTT 5.0 client disconnect enforcement on `ValidationOutcome::Disconnect` and
//!    `TransformOutcome::Disconnect` (both wire connection path and direct `publish_from_client`).

use bytes::{Bytes, BytesMut};
use relayx_cluster::NodeRole;
use relayx_core::config::ClusterSection;
use relayx_core::connection::{bind_listener, serve};
use relayx_core::router::Message;
use relayx_core::{Broker, BrokerConfig};
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, DecodeOptions, DisconnectPacket, MqttStr, Packet,
    ProtocolVersion, PublishPacket, QoS, ReasonCode, SubOptions, SubscribePacket,
};
use relayx_rule_engine::{
    MessageTransformRule, TransformFailureAction, TransformOperation, ValidationCheck,
    ValidationFailureAction, ValidationRule, ValidationStrategy,
};
use relayx_storage::LsmStreamInput;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("relayx_p8_{prefix}_{}_{}", std::process::id(), seq));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path_str(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct MqttClient {
    stream: TcpStream,
    rbuf: BytesMut,
}

impl MqttClient {
    async fn connect(addr: SocketAddr, client_id: &str) -> Self {
        let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
        let _ = stream.set_nodelay(true);
        let pkt = ConnectPacket {
            protocol_version: ProtocolVersion::V5,
            client_id: MqttStr::from(client_id),
            clean_start: true,
            keep_alive: 30,
            username: None,
            password: None,
            will: None,
            properties: None,
        };
        let mut wbuf = BytesMut::new();
        encode_packet(&Packet::Connect(pkt), ProtocolVersion::V5, &mut wbuf);
        stream.write_all(&wbuf).await.expect("write connect");

        let mut cli = Self {
            stream,
            rbuf: BytesMut::with_capacity(1024),
        };
        let ack = cli.recv(Duration::from_secs(2)).await.expect("CONNACK");
        assert!(matches!(
            ack,
            Packet::ConnAck(c) if c.reason_code == ReasonCode::Success
        ));
        cli
    }

    async fn send(&mut self, pkt: Packet) {
        let mut wbuf = BytesMut::new();
        encode_packet(&pkt, ProtocolVersion::V5, &mut wbuf);
        self.stream.write_all(&wbuf).await.expect("write packet");
    }

    async fn recv(&mut self, dur: Duration) -> Option<Packet> {
        let opts = DecodeOptions {
            protocol_version: ProtocolVersion::V5,
            max_packet_size: 1024 * 1024,
        };
        tokio::time::timeout(dur, async {
            loop {
                if let Some(pkt) = decode_packet(&mut self.rbuf, opts).expect("decode packet") {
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

    async fn disconnect_clean(mut self) {
        self.send(Packet::Disconnect(DisconnectPacket {
            reason_code: ReasonCode::Success,
            properties: None,
        }))
        .await;
        let _ = self.stream.shutdown().await;
    }
}

#[tokio::test]
async fn test_lsm_durable_store_wired_and_survives_restart() {
    let mem_broker = Broker::new(BrokerConfig::default());
    assert!(mem_broker.lsm_store().is_none());
    assert!(mem_broker.cluster.options.multi_raft_ds_dir.is_none());

    let dir = TempDirGuard::new("lsm_restart");
    let cfg = BrokerConfig {
        data_dir: Some(dir.path_str()),
        ..BrokerConfig::default()
    };
    let b1 = Broker::try_new(cfg.clone()).expect("open broker with data_dir");
    let lsm = b1
        .lsm_store()
        .expect("lsm_store must be opened at <data_dir>/lsm");
    assert_eq!(lsm.dir(), dir.0.join("lsm"));

    let off1 = lsm
        .append_stream(
            "telemetry",
            LsmStreamInput {
                timestamp_ms: 1_000,
                topic: "sensors/a".into(),
                payload: b"v1".to_vec(),
                qos: 1,
            },
        )
        .expect("append stream record 1");
    let off2 = lsm
        .append_stream(
            "telemetry",
            LsmStreamInput {
                timestamp_ms: 2_000,
                topic: "sensors/b".into(),
                payload: b"v2".to_vec(),
                qos: 1,
            },
        )
        .expect("append stream record 2");
    assert_eq!((off1, off2), (1, 2));
    drop(lsm);

    b1.shutdown_subsystems();
    drop(b1);

    let b2 = Broker::try_new(cfg).expect("reopen broker on same data_dir");
    let lsm2 = b2.lsm_store().expect("reopened lsm_store");
    let rows = lsm2
        .query_stream_offset_range("telemetry", 1, 10, 10)
        .expect("query_stream_offset_range");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].payload, b"v1");
    assert_eq!(rows[1].payload, b"v2");
    let timed = lsm2
        .query_stream_time_range("telemetry", 1_500, 2_500, 10)
        .expect("query_stream_time_range");
    assert_eq!(timed.len(), 1);
    assert_eq!(timed[0].offset, 2);

    drop(lsm2);
    b2.shutdown_subsystems();
}

#[tokio::test]
async fn test_cluster_multi_raft_ds_wired_via_broker_config() {
    let dir = TempDirGuard::new("multi_raft_ds");
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let cluster_addr = probe.local_addr().expect("local addr").to_string();
    drop(probe);

    let cfg = BrokerConfig {
        listen_addr: "127.0.0.1:0".into(),
        data_dir: Some(dir.path_str()),
        cluster: ClusterSection {
            enabled: true,
            node_id: "relayx@p8-core".into(),
            role: NodeRole::Core,
            bind_addr: cluster_addr.clone(),
            advertise_addr: cluster_addr,
            multi_raft_ds_shards: 2,
            ..ClusterSection::default()
        },
        ..BrokerConfig::default()
    };

    let broker = Broker::try_new(cfg).expect("open clustered broker");
    assert_eq!(
        broker.cluster.options.multi_raft_ds_dir.as_deref(),
        Some(dir.0.join("multi_raft_ds").as_path())
    );
    assert_eq!(broker.cluster.options.multi_raft_ds_shards, 2);

    let (sd_tx, sd_rx) = watch::channel(false);
    broker.cluster.start(sd_rx).await.expect("start cluster");

    let ds = broker
        .cluster
        .multi_raft_ds()
        .expect("multi_raft_ds auto-opened");
    assert_eq!(ds.shard_count(), 2);
    let seq = ds
        .append("$s:p8-events", b"payload-1".to_vec(), 42_000)
        .await
        .expect("append to multi_raft_ds");
    assert_eq!(seq, 1);
    assert_eq!(ds.shard_metrics().len(), 2);
    drop(ds);

    broker.shutdown_subsystems();
    let _ = sd_tx.send(true);
    for _ in 0..40 {
        if broker.cluster.multi_raft_ds().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(broker.cluster.multi_raft_ds().is_none());
}

#[tokio::test]
async fn test_schema_validation_and_transform_disconnect_active_clients() {
    let cfg = BrokerConfig {
        listen_addr: "127.0.0.1:0".into(),
        ..BrokerConfig::default()
    };
    let broker = Broker::new(cfg);
    install_disconnect_pipeline_rules(&broker);

    let listener = bind_listener(&broker).expect("bind listener");
    let addr = listener.local_addr().expect("local addr");
    let (sd_tx, sd_rx) = watch::channel(false);
    let b = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve(b, listener, sd_rx).await;
    });

    let mut obs = MqttClient::connect(addr, "p8-obs").await;
    obs.send(Packet::Subscribe(SubscribePacket {
        packet_id: 1,
        filters: vec![(MqttStr::from("strict/#"), SubOptions::default())],
        properties: None,
    }))
    .await;
    assert!(matches!(
        obs.recv(Duration::from_secs(2)).await,
        Some(Packet::SubAck(_))
    ));

    // 1. Wire publish failing Schema Validation with failure_action = Disconnect (QoS 1)
    let mut val_cli = MqttClient::connect(addr, "p8-val-bad").await;
    val_cli
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: MqttStr::from("strict/val/sensor1"),
            packet_id: Some(7),
            payload: Bytes::from_static(br#"{"wrong":true}"#),
            properties: None,
        }))
        .await;
    assert_disconnected_with_payload_invalid(&mut val_cli, &broker, "p8-val-bad").await;

    // 2. Wire publish failing Message Transform with failure_action = Disconnect (QoS 0)
    let mut tx_cli = MqttClient::connect(addr, "p8-tx-bad").await;
    tx_cli
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: MqttStr::from("strict/tx/sensor2"),
            packet_id: None,
            payload: Bytes::from_static(b"not-valid-json"),
            properties: None,
        }))
        .await;
    assert_disconnected_with_payload_invalid(&mut tx_cli, &broker, "p8-tx-bad").await;

    // 3. Direct broker.publish_from_client(...) path also actively kicks connected client
    let mut direct_cli = MqttClient::connect(addr, "p8-direct-bad").await;
    let res = broker.publish_from_client(
        Arc::new(Message {
            topic: MqttStr::from("strict/val/direct"),
            payload: Bytes::from_static(br#"{"missing_temp":1}"#),
            qos: QoS::AtMostOnce,
            retain: false,
            sender_session_id: 0,
            properties: None,
            created_at: Instant::now(),
        }),
        "p8-direct-bad",
        None,
    );
    assert_eq!(res.delivered, 0);
    assert_eq!(res.dropped, 1);
    let kicked_pkt = direct_cli
        .recv(Duration::from_secs(2))
        .await
        .expect("kicked client must receive DISCONNECT");
    assert!(matches!(
        kicked_pkt,
        Packet::Disconnect(d) if d.reason_code == ReasonCode::AdministrativeAction
    ));
    wait_client_removed(&broker, "p8-direct-bad").await;

    // Observer must NOT have received any of the rejected messages
    assert!(obs.recv(Duration::from_millis(120)).await.is_none());

    obs.disconnect_clean().await;
    let _ = sd_tx.send(true);
    broker.shutdown_subsystems();
}

fn install_disconnect_pipeline_rules(broker: &Broker) {
    broker
        .rules
        .schemas
        .create_validation(ValidationRule {
            name: "strict_temp_val".into(),
            enable: true,
            description: "require numeric temp".into(),
            topics: vec!["strict/val/#".into()],
            checks: vec![ValidationCheck::InlineJsonSchema {
                schema: json!({
                    "type": "object",
                    "required": ["temp"],
                    "properties": { "temp": { "type": "number" } }
                }),
            }],
            strategy: ValidationStrategy::AllPass,
            failure_action: ValidationFailureAction::Disconnect,
        })
        .expect("create validation rule");

    broker
        .rules
        .transforms
        .create_rule(MessageTransformRule {
            name: "strict_json_tx".into(),
            enable: true,
            description: "must decode JSON".into(),
            topics: vec!["strict/tx/#".into()],
            operations: vec![TransformOperation::DecodeJson],
            failure_action: TransformFailureAction::Disconnect,
            log_failure: false,
        })
        .expect("create transform rule");
}

async fn assert_disconnected_with_payload_invalid(
    client: &mut MqttClient,
    broker: &Broker,
    client_id: &str,
) {
    let pkt = client
        .recv(Duration::from_secs(2))
        .await
        .expect("expected MQTT 5.0 DISCONNECT");
    assert!(
        matches!(pkt, Packet::Disconnect(ref d) if d.reason_code == ReasonCode::PayloadFormatInvalid),
        "expected DISCONNECT(PayloadFormatInvalid), got {pkt:?}"
    );
    assert!(
        client.recv(Duration::from_secs(1)).await.is_none(),
        "connection must close after DISCONNECT"
    );
    wait_client_removed(broker, client_id).await;
}

async fn wait_client_removed(broker: &Broker, client_id: &str) {
    for _ in 0..40 {
        if broker.cm.get_client(client_id).is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        broker.cm.get_client(client_id).is_none(),
        "client '{client_id}' must be removed from ConnectionManager"
    );
}
