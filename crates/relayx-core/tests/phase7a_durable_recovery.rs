//! Phase 7A end-to-end restart-recovery tests for [`DurableTimerStore`] (`$delayed/`)
//! and [`DurableSessionStore`] (`session_expiry_interval > 0` offline mqueue spill).

use bytes::{Bytes, BytesMut};
use relayx_core::connection::{bind_listener, serve};
use relayx_core::{Broker, BrokerConfig};
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, ConnectProperties, DecodeOptions,
    DisconnectPacket, MqttStr, Packet, ProtocolVersion, PubAckPacket, PublishPacket,
    PublishProperties, QoS, ReasonCode, SubOptions, SubscribePacket,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "relayx_p7a_{prefix}_{}_{}",
            std::process::id(),
            seq
        ));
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

struct RunningBroker {
    broker: Arc<Broker>,
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
}

impl RunningBroker {
    async fn start(data_dir: String) -> Self {
        let cfg = BrokerConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            stats_addr: None,
            data_dir: Some(data_dir),
            ..BrokerConfig::default()
        };
        let broker = Broker::try_new(cfg).expect("open broker with data_dir");
        let listener = bind_listener(&broker).expect("bind test listener");
        let addr = listener.local_addr().expect("local addr");
        let (shutdown, rx) = watch::channel(false);
        let b = Arc::clone(&broker);
        tokio::spawn(async move {
            let _ = serve(b, listener, rx).await;
        });
        Self {
            broker,
            addr,
            shutdown,
        }
    }

    async fn stop(self) {
        let _ = self.shutdown.send(true);
        self.broker.shutdown_subsystems();
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

struct MqttClient {
    stream: TcpStream,
    rbuf: BytesMut,
}

impl MqttClient {
    async fn connect(
        addr: SocketAddr,
        client_id: &str,
        clean_start: bool,
        session_expiry_interval: Option<u32>,
    ) -> (Self, bool) {
        Self::connect_with_limits(
            addr,
            client_id,
            clean_start,
            session_expiry_interval,
            None,
            None,
        )
        .await
    }

    async fn connect_with_limits(
        addr: SocketAddr,
        client_id: &str,
        clean_start: bool,
        session_expiry_interval: Option<u32>,
        receive_maximum: Option<u16>,
        maximum_packet_size: Option<u32>,
    ) -> (Self, bool) {
        let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
        let _ = stream.set_nodelay(true);
        let props = session_expiry_interval.map(|sei| {
            Box::new(ConnectProperties {
                session_expiry_interval: Some(sei),
                receive_maximum,
                maximum_packet_size,
                ..Default::default()
            })
        });
        let pkt = ConnectPacket {
            protocol_version: ProtocolVersion::V5,
            client_id: MqttStr::from(client_id),
            clean_start,
            keep_alive: 30,
            username: None,
            password: None,
            will: None,
            properties: props,
        };
        let mut wbuf = BytesMut::new();
        encode_packet(&Packet::Connect(pkt), ProtocolVersion::V5, &mut wbuf);
        stream.write_all(&wbuf).await.expect("write connect");

        let mut client = Self {
            stream,
            rbuf: BytesMut::with_capacity(1024),
        };
        let ack = client
            .recv(Duration::from_secs(2))
            .await
            .expect("expected CONNACK");
        match ack {
            Packet::ConnAck(c) => {
                assert_eq!(c.reason_code, ReasonCode::Success);
                (client, c.session_present)
            }
            other => panic!("expected CONNACK, got {other:?}"),
        }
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
async fn test_delayed_publish_survives_broker_restart_with_mqtt5_properties() {
    let dir = TempDirGuard::new("delayed_restart");

    // 1. Broker 1 schedules a 2-second delayed publish with MQTT 5.0 properties
    let b1 = RunningBroker::start(dir.path_str()).await;
    let (mut pub_c, _) = MqttClient::connect(b1.addr, "delay-pub", true, None).await;
    pub_c
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: MqttStr::from("$delayed/2/alerts/restart"),
            packet_id: Some(1),
            payload: Bytes::from_static(b"delayed-after-restart"),
            properties: Some(Box::new(PublishProperties {
                message_expiry_interval: Some(60),
                content_type: Some(MqttStr::from("text/plain")),
                user_properties: vec![(MqttStr::from("origin"), MqttStr::from("broker1"))],
                ..Default::default()
            })),
        }))
        .await;
    let puback = pub_c.recv(Duration::from_secs(2)).await.expect("PUBACK");
    assert!(matches!(puback, Packet::PubAck(_)));
    assert_eq!(b1.broker.delayed.len(), 1);
    assert_eq!(
        b1.broker
            .durable_timers
            .as_ref()
            .expect("durable_timers")
            .stats()
            .pending_count,
        1
    );
    pub_c.disconnect_clean().await;

    // 2. Shut down Broker 1 cleanly (must NOT delete persisted timer!) and start Broker 2
    b1.stop().await;
    let b2 = RunningBroker::start(dir.path_str()).await;
    assert_eq!(b2.broker.delayed.len(), 1);

    // 3. Subscriber connects to Broker 2 and receives the recovered delayed message when due
    let (mut sub_c, _) = MqttClient::connect(b2.addr, "delay-sub", true, None).await;
    sub_c
        .send(Packet::Subscribe(SubscribePacket {
            packet_id: 10,
            filters: vec![(
                MqttStr::from("alerts/restart"),
                SubOptions {
                    qos: QoS::AtLeastOnce,
                    ..Default::default()
                },
            )],
            properties: None,
        }))
        .await;
    assert!(matches!(
        sub_c.recv(Duration::from_secs(2)).await,
        Some(Packet::SubAck(_))
    ));

    let delivered = sub_c
        .recv(Duration::from_secs(4))
        .await
        .expect("recovered delayed PUBLISH must fire after restart");
    match delivered {
        Packet::Publish(p) => {
            assert_eq!(p.topic.as_str(), "alerts/restart");
            assert_eq!(p.payload.as_ref(), b"delayed-after-restart");
            let props = p.properties.expect("preserved MQTT 5.0 properties");
            assert!(props
                .message_expiry_interval
                .is_some_and(|ttl| ttl > 0 && ttl <= 58));
            assert_eq!(
                props.content_type.as_ref().map(|s| s.as_str()),
                Some("text/plain")
            );
            assert!(props
                .user_properties
                .iter()
                .any(|(k, v)| k.as_str() == "origin" && v.as_str() == "broker1"));
        }
        other => panic!("expected PUBLISH, got {other:?}"),
    }
    assert_eq!(
        b2.broker
            .durable_timers
            .as_ref()
            .expect("durable_timers")
            .stats()
            .pending_count,
        0
    );

    sub_c.disconnect_clean().await;
    b2.stop().await;
}

#[tokio::test]
async fn test_persistent_session_offline_spill_survives_broker_restart() {
    let dir = TempDirGuard::new("session_spill_restart");

    // 1. Start Broker 1; persistent client subscribes to `orders/#` and goes offline
    let b1 = RunningBroker::start(dir.path_str()).await;
    let (mut sub_c, session_present) =
        MqttClient::connect(b1.addr, "persist-sub", false, Some(300)).await;
    assert!(!session_present);
    subscribe_orders(&mut sub_c, 1).await;
    sub_c.disconnect_clean().await;
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 2. Publisher sends 3 QoS 1 messages while `persist-sub` is offline
    publish_offline_orders(b1.addr).await;
    let spill_stats = b1
        .broker
        .durable_sessions
        .as_ref()
        .expect("durable_sessions")
        .stats();
    assert_eq!(spill_stats.clients, 1);
    assert_eq!(spill_stats.total_queued_messages, 3);

    // 3. Restart broker on the SAME data_dir and verify FIFO recovery + live delivery
    b1.stop().await;
    let b2 = RunningBroker::start(dir.path_str()).await;
    let (mut resumed, resumed_present) =
        MqttClient::connect(b2.addr, "persist-sub", false, Some(300)).await;
    assert!(
        resumed_present,
        "persisted session must resume after restart"
    );
    assert_eq!(
        recv_and_ack_publishes(&mut resumed, 3).await,
        vec![
            ("orders/1".to_string(), "m1".to_string()),
            ("orders/2".to_string(), "m2".to_string()),
            ("orders/3".to_string(), "m3".to_string()),
        ]
    );

    let (mut pub2, _) = MqttClient::connect(b2.addr, "orders-pub-2", true, None).await;
    pub2.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtLeastOnce,
        retain: false,
        topic: MqttStr::from("orders/4"),
        packet_id: Some(4),
        payload: Bytes::from_static(b"m4"),
        properties: None,
    }))
    .await;
    let live = resumed
        .recv(Duration::from_secs(2))
        .await
        .expect("live publish on recovered subscription");
    assert!(matches!(
        live,
        Packet::Publish(p) if p.topic.as_str() == "orders/4" && p.payload.as_ref() == b"m4"
    ));

    pub2.disconnect_clean().await;
    resumed.disconnect_clean().await;
    b2.stop().await;
}

async fn subscribe_orders(client: &mut MqttClient, packet_id: u16) {
    client
        .send(Packet::Subscribe(SubscribePacket {
            packet_id,
            filters: vec![(
                MqttStr::from("orders/#"),
                SubOptions {
                    qos: QoS::AtLeastOnce,
                    ..Default::default()
                },
            )],
            properties: None,
        }))
        .await;
    assert!(matches!(
        client.recv(Duration::from_secs(2)).await,
        Some(Packet::SubAck(_))
    ));
}

async fn publish_offline_orders(addr: SocketAddr) {
    let (mut pub_c, _) = MqttClient::connect(addr, "orders-pub", true, None).await;
    for (idx, body) in [(1u16, "m1"), (2u16, "m2"), (3u16, "m3")] {
        pub_c
            .send(Packet::Publish(PublishPacket {
                dup: false,
                qos: QoS::AtLeastOnce,
                retain: false,
                topic: MqttStr::from(format!("orders/{idx}")),
                packet_id: Some(idx),
                payload: Bytes::from(body),
                properties: None,
            }))
            .await;
        assert!(matches!(
            pub_c.recv(Duration::from_secs(2)).await,
            Some(Packet::PubAck(_))
        ));
    }
    pub_c.disconnect_clean().await;
}

async fn recv_and_ack_publishes(client: &mut MqttClient, count: usize) -> Vec<(String, String)> {
    let mut received = Vec::with_capacity(count);
    for _ in 0..count {
        let pkt = client
            .recv(Duration::from_secs(2))
            .await
            .expect("expected spilled offline PUBLISH");
        match pkt {
            Packet::Publish(p) => {
                if let Some(pid) = p.packet_id {
                    client
                        .send(Packet::PubAck(PubAckPacket {
                            packet_id: pid,
                            reason_code: ReasonCode::Success,
                            properties: None,
                        }))
                        .await;
                }
                received.push((
                    p.topic.as_str().to_string(),
                    String::from_utf8(p.payload.to_vec()).expect("utf8"),
                ));
            }
            other => panic!("expected PUBLISH, got {other:?}"),
        }
    }
    received
}

#[tokio::test]
async fn disk_backlog_refills_beyond_ram_and_keeps_unacked_packets_recoverable() {
    let dir = TempDirGuard::new("multi-page");
    let server = RunningBroker::start(dir.path_str()).await;
    let ds = server.broker.durable_sessions.as_ref().unwrap();
    let cid = "paged";
    let now = relayx_core::cm::now_epoch_ms();
    let deadline = Some(now + 90_000);
    ds.upsert_session_meta(
        cid,
        300,
        deadline,
        vec![relayx_storage::StoredSub {
            filter: "orders/#".into(),
            qos: 1,
            no_local: false,
            retain_as_published: false,
            retain_handling: 0,
            sub_id: None,
        }],
    )
    .unwrap();
    for idx in 0..1005 {
        ds.enqueue(
            cid,
            relayx_storage::SessionSpillMessage {
                queue_lease: None,
                seq: 0,
                topic: "orders/offline".into(),
                payload: idx.to_string().into_bytes(),
                qos: 1,
                retain: false,
                sub_id: None,
                sub_ids: Vec::new(),
                properties: None,
                enqueued_at_ms: now,
                expiry_at_ms: (idx == 999).then_some(now),
            },
        )
        .unwrap();
    }
    server
        .broker
        .cm
        .hydrate_durable_sessions(ds, &server.broker);
    server
        .broker
        .cm
        .flush_all_parked_to_durable(ds, &server.broker.metrics);
    assert_eq!(ds.get_session_meta(cid).unwrap().expires_at_ms, deadline);
    let (mut sub, present) = MqttClient::connect(server.addr, cid, false, Some(300)).await;
    assert!(present);
    let Some(Packet::Publish(first)) = sub.recv(Duration::from_secs(2)).await else {
        panic!("missing first record")
    };
    assert_eq!(first.payload.as_ref(), b"0");
    let unacked = ds.load_inflight(cid);
    assert_eq!(unacked.len() as u64, ds.cursor(cid));
    // Hydration purges the expired record without renumbering the cursor.
    assert_eq!(unacked.len() + ds.drain_since(cid, 0, 2000).len(), 1004);
    assert!(unacked.iter().any(|p| Some(p.packet_id) == first.packet_id));
    let (mut resumed, present) = MqttClient::connect(server.addr, cid, false, Some(300)).await;
    assert!(present);
    let Some(Packet::Publish(again)) = resumed.recv(Duration::from_secs(2)).await else {
        panic!("missing duplicate")
    };
    assert!(again.dup && again.packet_id == first.packet_id && again.payload == first.payload);
    publish_offline_orders(server.addr).await;
    resumed
        .send(Packet::PubAck(PubAckPacket {
            packet_id: again.packet_id.unwrap(),
            reason_code: ReasonCode::Success,
            properties: None,
        }))
        .await;
    let all = recv_and_ack_publishes(&mut resumed, 1006).await;
    let expected: Vec<_> = (1..1005)
        .filter(|&i| i != 999)
        .map(|i| i.to_string())
        .chain(["m1".into(), "m2".into(), "m3".into()])
        .collect();
    assert_eq!(
        all.into_iter().map(|(_, body)| body).collect::<Vec<_>>(),
        expected
    );
    resumed.send(Packet::PingReq).await;
    assert!(matches!(
        resumed.recv(Duration::from_secs(2)).await,
        Some(Packet::PingResp)
    ));
    assert!(ds.load_inflight(cid).is_empty());
    assert_eq!(ds.cursor(cid), 1005);
    resumed.disconnect_clean().await;
    server.stop().await;
}

#[tokio::test]
async fn inbound_qos2_survives_restart_and_zero_expiry_deletes_resumed_state() {
    let dir = TempDirGuard::new("inbound-rel");
    let first = RunningBroker::start(dir.path_str()).await;
    let cid = "inbound";
    let (mut sender, _) = MqttClient::connect(first.addr, cid, true, Some(300)).await;
    let mut pkt = PublishPacket {
        dup: false,
        qos: QoS::ExactlyOnce,
        retain: false,
        topic: MqttStr::from("orders/q2"),
        payload: Bytes::from_static(b"once"),
        packet_id: Some(17),
        properties: None,
    };
    sender.send(Packet::Publish(pkt.clone())).await;
    assert!(matches!(
        sender.recv(Duration::from_secs(2)).await,
        Some(Packet::PubRec(_))
    ));
    assert_eq!(
        first
            .broker
            .durable_sessions
            .as_ref()
            .unwrap()
            .load_inbound_qos2(cid),
        [17]
    );
    first
        .broker
        .begin_graceful_shutdown(Duration::from_secs(3))
        .await;
    first.stop().await;
    let second = RunningBroker::start(dir.path_str()).await;
    let (mut sub, _) = MqttClient::connect(second.addr, "observer", true, None).await;
    subscribe_orders(&mut sub, 1).await;
    let (mut sender, present) = MqttClient::connect(second.addr, cid, false, Some(0)).await;
    assert!(present);
    pkt.dup = true;
    sender.send(Packet::Publish(pkt)).await;
    assert!(matches!(
        sender.recv(Duration::from_secs(2)).await,
        Some(Packet::PubRec(_))
    ));
    assert!(sub.recv(Duration::from_millis(100)).await.is_none());
    sender
        .send(Packet::PubRel(relayx_proto::PubRelPacket {
            packet_id: 17,
            reason_code: ReasonCode::Success,
            properties: None,
        }))
        .await;
    assert!(
        matches!(sender.recv(Duration::from_secs(2)).await, Some(Packet::PubComp(p)) if p.reason_code == ReasonCode::Success)
    );
    let ds = second.broker.durable_sessions.as_ref().unwrap();
    assert!(ds.load_inbound_qos2(cid).is_empty());
    sender.disconnect_clean().await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while ds.get_session_meta(cid).is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    second.stop().await;
}

#[tokio::test]
async fn expired_timer_is_settled_without_publishing() {
    let dir = TempDirGuard::new("timer-expiry");
    let server = RunningBroker::start(dir.path_str()).await;
    let timers = server.broker.durable_timers.as_ref().unwrap();
    let now = relayx_core::cm::now_epoch_ms();
    let record = relayx_storage::TimerRecord {
        id: 99,
        deliver_at_ms: now,
        topic: "expired".into(),
        payload: vec![1],
        qos: 1,
        retain: true,
        properties: Some(relayx_storage::TimerProperties {
            message_expiry_interval: Some(1),
            ..Default::default()
        }),
        username: None,
        from_client_id: "sender".into(),
        publish_at_ms: now - 2000,
        delay_interval_secs: 2,
    };
    timers.schedule(record.clone()).unwrap();
    server.broker.delayed.hydrate_timer_record(
        record,
        Arc::downgrade(&server.broker),
        "local".into(),
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while !server.broker.delayed.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(server.broker.retainer.match_filter("expired").is_empty());
    assert_eq!(timers.stats().pending_count, 0);
    assert_eq!(timers.stats().total_delivered, 1);
    server.stop().await;
}

#[tokio::test]
async fn restart_smaller_receive_maximum_discards_oversize_and_settles_one_id_at_a_time() {
    use relayx_storage::{StoredInflightPacket, StoredInflightPhase};
    let dir = TempDirGuard::new("receive-maximum");
    let first = RunningBroker::start(dir.path_str()).await;
    let cid = "quota";
    let ds = first.broker.durable_sessions.as_ref().unwrap();
    ds.upsert_session_meta(cid, 600, None, vec![]).unwrap();
    let packets = (1..=3)
        .map(|packet_id| StoredInflightPacket {
            queue_lease: None,
            packet_id,
            phase: StoredInflightPhase::PubAck,
            topic: "quota".into(),
            payload: vec![1; if packet_id == 1 { 1024 } else { 8 }],
            qos: 1,
            retain: false,
            sub_id: None,
            sub_ids: Vec::new(),
            properties: None,
            expiry_at_ms: None,
            sent_at_ms: relayx_core::cm::now_epoch_ms(),
        })
        .collect();
    ds.replace_inflight(cid, packets).unwrap();
    first.stop().await;
    let server = RunningBroker::start(dir.path_str()).await;
    let ds = server.broker.durable_sessions.as_ref().unwrap();
    let (mut client, present) =
        MqttClient::connect_with_limits(server.addr, cid, false, Some(600), Some(1), Some(256))
            .await;
    assert!(present);
    for id in [2, 3] {
        let Some(Packet::Publish(p)) = client.recv(Duration::from_secs(2)).await else {
            panic!("missing replay")
        };
        assert!(p.dup && p.packet_id == Some(id));
        assert!(client.recv(Duration::from_millis(50)).await.is_none());
        assert_eq!(
            ds.load_inflight(cid)
                .iter()
                .map(|p| p.packet_id)
                .collect::<Vec<_>>(),
            (id..=3).collect::<Vec<_>>()
        );
        client
            .send(Packet::PubAck(PubAckPacket {
                packet_id: id,
                reason_code: ReasonCode::Success,
                properties: None,
            }))
            .await;
    }
    client.send(Packet::PingReq).await;
    assert!(matches!(
        client.recv(Duration::from_secs(2)).await,
        Some(Packet::PingResp)
    ));
    assert!(ds.load_inflight(cid).is_empty());
    client
        .send(Packet::Disconnect(DisconnectPacket {
            reason_code: ReasonCode::Success,
            properties: Some(Box::new(relayx_proto::DisconnectProperties {
                session_expiry_interval: Some(0),
                ..Default::default()
            })),
        }))
        .await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while ds.get_session_meta(cid).is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    server.stop().await;
}

#[tokio::test]
async fn restart_preserves_merged_ids_forwarding_properties_and_absolute_expiry() {
    let dir = TempDirGuard::new("publish-properties");
    let cid = "metadata";
    let first = RunningBroker::start(dir.path_str()).await;
    let (mut sub, _) = MqttClient::connect(first.addr, cid, true, Some(300)).await;
    for (pid, filter) in [(1, "orders/1"), (2, "orders/#")] {
        sub.send(Packet::Subscribe(SubscribePacket {
            packet_id: pid,
            filters: vec![(
                filter.into(),
                SubOptions {
                    qos: QoS::AtLeastOnce,
                    ..Default::default()
                },
            )],
            properties: Some(Box::new(relayx_proto::SubscribeProperties {
                subscription_identifier: Some(u32::from(pid)),
                ..Default::default()
            })),
        }))
        .await;
        assert!(matches!(
            sub.recv(Duration::from_secs(2)).await,
            Some(Packet::SubAck(_))
        ));
    }
    sub.disconnect_clean().await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while first.broker.metrics.snapshot().sessions_persistent != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let props = PublishProperties {
        payload_format_indicator: Some(1),
        message_expiry_interval: Some(120),
        content_type: Some("text/plain".into()),
        response_topic: Some("response".into()),
        correlation_data: Some(Bytes::from_static(&[0, 255])),
        user_properties: vec![("k".into(), "a".into()), ("k".into(), "b".into())],
        ..Default::default()
    };
    first.broker.publish(Arc::new(relayx_core::router::Message {
        topic: "orders/1".into(),
        qos: QoS::AtLeastOnce,
        payload: Bytes::from_static(b"original"),
        retain: false,
        sender_session_id: 0,
        properties: Some(Box::new(props.clone())),
        created_at: std::time::Instant::now() - Duration::from_millis(5500),
    }));
    let store = first.broker.durable_sessions.as_ref().unwrap();
    let spill = store.drain_since(cid, 0, 1).pop().unwrap();
    let deadline = spill.expiry_at_ms.unwrap();
    assert_eq!(spill.sub_ids, [1, 2]);
    first.stop().await;
    for duplicate in [false, true] {
        let server = RunningBroker::start(dir.path_str()).await;
        let (mut client, present) = MqttClient::connect(server.addr, cid, false, Some(300)).await;
        assert!(present);
        let Some(Packet::Publish(packet)) = client.recv(Duration::from_secs(2)).await else {
            panic!("missing recovered PUBLISH");
        };
        assert_eq!(packet.dup, duplicate);
        let mut actual = *packet.properties.unwrap();
        assert!(matches!(actual.message_expiry_interval, Some(1..=115)));
        assert_eq!(actual.subscription_identifiers, [1, 2]);
        actual.subscription_identifiers.clear();
        actual.message_expiry_interval = props.message_expiry_interval;
        assert_eq!(actual, props);
        let store = server.broker.durable_sessions.as_ref().unwrap();
        let saved = store.load_inflight(cid).pop().unwrap();
        assert!(saved.expiry_at_ms.unwrap().abs_diff(deadline) <= 5);
        assert_eq!(saved.sub_ids, [1, 2]);
        if duplicate {
            client
                .send(Packet::PubAck(PubAckPacket {
                    packet_id: packet.packet_id.unwrap(),
                    reason_code: ReasonCode::Success,
                    properties: None,
                }))
                .await;
        }
        client.disconnect_clean().await;
        server.stop().await;
    }
}
