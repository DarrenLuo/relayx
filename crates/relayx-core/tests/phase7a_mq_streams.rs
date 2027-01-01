//! Phase 7A end-to-end integration tests for MQTT Queues (`$q/{name}`) and MQTT Streams (`$s/{name}`)
//! wired through `Broker` publish/subscribe paths to `ClusterEngine.{mq, streams}`.

use bytes::{Bytes, BytesMut};
use relayx_cluster::{QueueConfig, QueueDispatchStrategy, StreamConfig};
use relayx_core::connection::{bind_listener, serve};
use relayx_core::{Broker, BrokerConfig};
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, DecodeOptions, MqttStr, Packet, ProtocolVersion,
    PubAckPacket, PublishPacket, QoS, ReasonCode, SubOptions, SubscribePacket, SubscribeProperties,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

struct TestBroker {
    broker: Arc<Broker>,
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
}

impl Drop for TestBroker {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

async fn start_broker() -> TestBroker {
    let broker = Broker::new(BrokerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        stats_addr: None,
        ..BrokerConfig::default()
    });
    let listener = bind_listener(&broker).expect("bind listener");
    let addr = listener.local_addr().expect("local addr");
    let (shutdown, rx) = watch::channel(false);
    let b = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve(b, listener, rx).await;
    });
    TestBroker {
        broker,
        addr,
        shutdown,
    }
}

struct Client {
    stream: TcpStream,
    rbuf: BytesMut,
}

impl Client {
    async fn connect(addr: SocketAddr, id: &str) -> Self {
        Self::connect_with_limit(addr, id, None).await
    }

    async fn connect_with_limit(addr: SocketAddr, id: &str, limit: Option<u32>) -> Self {
        let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
        let _ = stream.set_nodelay(true);
        let pkt = ConnectPacket {
            protocol_version: ProtocolVersion::V5,
            client_id: MqttStr::from(id),
            clean_start: true,
            keep_alive: 30,
            username: None,
            password: None,
            will: None,
            properties: limit.map(|limit| {
                Box::new(relayx_proto::ConnectProperties {
                    maximum_packet_size: Some(limit),
                    ..Default::default()
                })
            }),
        };
        let mut wbuf = BytesMut::new();
        encode_packet(&Packet::Connect(pkt), ProtocolVersion::V5, &mut wbuf);
        stream.write_all(&wbuf).await.expect("write connect");
        let mut c = Self {
            stream,
            rbuf: BytesMut::with_capacity(1024),
        };
        let ack = c.recv(Duration::from_secs(2)).await.expect("CONNACK");
        assert!(matches!(
            ack,
            Packet::ConnAck(a) if a.reason_code == ReasonCode::Success
        ));
        c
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

    async fn subscribe(
        &mut self,
        packet_id: u16,
        filter: &str,
        props: Option<SubscribeProperties>,
    ) -> ReasonCode {
        self.send(Packet::Subscribe(SubscribePacket {
            packet_id,
            filters: vec![(
                MqttStr::from(filter),
                SubOptions {
                    qos: QoS::AtLeastOnce,
                    ..Default::default()
                },
            )],
            properties: props.map(Box::new),
        }))
        .await;
        match self.recv(Duration::from_secs(2)).await.expect("SUBACK") {
            Packet::SubAck(sa) => sa.return_codes[0],
            other => panic!("expected SUBACK, got {other:?}"),
        }
    }

    async fn publish_qos1(&mut self, packet_id: u16, topic: &str, payload: &str) {
        self.send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: MqttStr::from(topic),
            packet_id: Some(packet_id),
            payload: Bytes::from(payload.to_string()),
            properties: None,
        }))
        .await;
        assert!(matches!(
            self.recv(Duration::from_secs(2)).await,
            Some(Packet::PubAck(_))
        ));
    }
}

fn user_prop<'a>(pkt: &'a PublishPacket, key: &str) -> Option<&'a str> {
    pkt.properties
        .as_deref()?
        .user_properties
        .iter()
        .find(|(k, _)| k.as_str() == key)
        .map(|(_, v)| v.as_str())
}

#[tokio::test]
async fn test_mqtt_queue_publish_lease_puback_and_dlq_e2e() {
    let tb = start_broker().await;
    tb.broker
        .cluster
        .mq
        .create_queue(QueueConfig {
            name: "jobs".to_string(),
            topic_filter: "jobs/#".to_string(),
            dispatch_strategy: QueueDispatchStrategy::RoundRobin,
            max_len: 1000,
            ttl_secs: 0,
            max_retries: 1,
            dlq_topic: Some("dlq/jobs".to_string()),
        })
        .expect("create queue");

    // 1. Producer publishes before any consumer is subscribed (via topic_filter & direct $q/)
    let mut prod = Client::connect(tb.addr, "q-prod").await;
    prod.publish_qos1(1, "jobs/alpha", "job-1").await;
    prod.publish_qos1(2, "$q/jobs", "job-2").await;
    let m0 = tb.broker.cluster.mq.queue_metrics("jobs").expect("metrics");
    assert_eq!(m0.pending, 2);

    // 2. Unknown queue subscribe returns TopicFilterInvalid
    let mut cons = Client::connect(tb.addr, "q-cons").await;
    assert_eq!(
        cons.subscribe(10, "$q/missing", None).await,
        ReasonCode::TopicFilterInvalid
    );

    // 3. Valid `$q/jobs` subscribe drains backlog immediately and ACKs leases on PUBACK
    assert_eq!(
        cons.subscribe(11, "$q/jobs", None).await,
        ReasonCode::GrantedQoS1
    );
    let mut payloads = Vec::new();
    for _ in 0..2 {
        let Packet::Publish(p) = cons.recv(Duration::from_secs(2)).await.expect("queue msg") else {
            panic!("expected queue PUBLISH");
        };
        assert_eq!(p.topic.as_str(), "$q/jobs");
        assert_eq!(user_prop(&p, "x-queue-name"), Some("jobs"));
        assert!(user_prop(&p, "x-queue-msg-id").is_some());
        if let Some(pid) = p.packet_id {
            cons.send(Packet::PubAck(PubAckPacket {
                packet_id: pid,
                reason_code: ReasonCode::Success,
                properties: None,
            }))
            .await;
        }
        payloads.push(String::from_utf8(p.payload.to_vec()).expect("utf8"));
    }
    assert_eq!(payloads, vec!["job-1", "job-2"]);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let m1 = tb.broker.cluster.mq.queue_metrics("jobs").expect("metrics");
    assert_eq!(m1.acked_total, 2);
    assert_eq!(m1.inflight, 0);
    assert_eq!(m1.pending, 0);

    // 4. Verify DLQ callback publishes dead-lettered messages to `dlq/jobs` live
    let mut dlq_sub = Client::connect(tb.addr, "dlq-mon").await;
    assert_eq!(
        dlq_sub.subscribe(20, "dlq/jobs", None).await,
        ReasonCode::GrantedQoS1
    );
    let enq =
        tb.broker
            .cluster
            .mq
            .enqueue_for_topic("$q/jobs", b"poison".to_vec(), 1, BTreeMap::new());
    let msg_id = enq[0].1;
    let _ = tb.broker.cluster.mq.poll_lease("jobs", "worker-x", 30_000);
    let _ = tb.broker.cluster.mq.nack("jobs", msg_id);
    let _ = tb.broker.cluster.mq.poll_lease("jobs", "worker-x", 30_000);
    let _ = tb.broker.cluster.mq.nack("jobs", msg_id);

    let dlq_pkt = dlq_sub
        .recv(Duration::from_secs(2))
        .await
        .expect("DLQ PUBLISH must arrive on dlq/jobs");
    assert!(matches!(
        dlq_pkt,
        Packet::Publish(p) if p.topic.as_str() == "dlq/jobs" && p.payload.as_ref() == b"poison"
    ));
}

#[tokio::test]
async fn test_mqtt_stream_ingest_replay_cursor_and_live_tail_e2e() {
    let tb = start_broker().await;
    tb.broker
        .cluster
        .streams
        .create_stream(StreamConfig {
            name: "telemetry".to_string(),
            topic_filter: "sensors/+/temp".to_string(),
            retention_secs: 3600,
            max_bytes: 1024 * 1024,
            max_records: 10_000,
        })
        .expect("create stream");

    // 1. Ingest 3 historical records before subscribers connect
    let mut prod = Client::connect(tb.addr, "s-prod").await;
    prod.publish_qos1(1, "sensors/1/temp", "t1").await;
    prod.publish_qos1(2, "sensors/2/temp", "t2").await;
    prod.publish_qos1(3, "$s/telemetry", "t3").await;

    // 2. Unknown stream subscribe returns TopicFilterInvalid
    let mut cons_a = Client::connect(tb.addr, "s-cons-a").await;
    assert_eq!(
        cons_a.subscribe(10, "$s/unknown", None).await,
        ReasonCode::TopicFilterInvalid
    );

    // 3. Subscribe with `stream-offset = 2` -> replays offsets 2 and 3 in order
    let replay_props = SubscribeProperties {
        subscription_identifier: None,
        user_properties: vec![(MqttStr::from("stream-offset"), MqttStr::from("2"))],
    };
    assert_eq!(
        cons_a
            .subscribe(11, "$s/telemetry", Some(replay_props))
            .await,
        ReasonCode::GrantedQoS1
    );
    let mut replayed = Vec::new();
    for _ in 0..2 {
        let Packet::Publish(p) = cons_a.recv(Duration::from_secs(2)).await.expect("replay") else {
            panic!("expected stream replay PUBLISH");
        };
        replayed.push((
            user_prop(&p, "x-stream-offset").unwrap_or("").to_string(),
            String::from_utf8(p.payload.to_vec()).expect("utf8"),
        ));
    }
    assert_eq!(
        replayed,
        vec![
            ("2".to_string(), "t2".to_string()),
            ("3".to_string(), "t3".to_string()),
        ]
    );

    // 4. Live tailing delivers offset 4 to Consumer A
    prod.publish_qos1(4, "sensors/3/temp", "t4").await;
    let Packet::Publish(live_a) = cons_a.recv(Duration::from_secs(2)).await.expect("live t4")
    else {
        panic!("expected live stream PUBLISH");
    };
    assert_eq!(live_a.payload.as_ref(), b"t4");
    assert_eq!(user_prop(&live_a, "x-stream-offset"), Some("4"));

    // 5. Subscribe with `stream-cursor = latest` skips history and receives only new live tail
    let mut cons_b = Client::connect(tb.addr, "s-cons-b").await;
    let latest_props = SubscribeProperties {
        subscription_identifier: None,
        user_properties: vec![(MqttStr::from("stream-cursor"), MqttStr::from("latest"))],
    };
    assert_eq!(
        cons_b
            .subscribe(21, "$s/telemetry", Some(latest_props))
            .await,
        ReasonCode::GrantedQoS1
    );
    assert!(
        cons_b.recv(Duration::from_millis(120)).await.is_none(),
        "cursor=latest must not replay historical records"
    );
    prod.publish_qos1(5, "sensors/4/temp", "t5").await;
    let Packet::Publish(live_b) = cons_b.recv(Duration::from_secs(2)).await.expect("live t5")
    else {
        panic!("expected live t5");
    };
    assert_eq!(live_b.payload.as_ref(), b"t5");
    assert_eq!(user_prop(&live_b, "x-stream-offset"), Some("5"));
}

fn replay_group(name: &str) -> SubscribeProperties {
    SubscribeProperties {
        subscription_identifier: None,
        user_properties: vec![(MqttStr::from("stream-group"), MqttStr::from(name))],
    }
}

#[tokio::test]
async fn replay_group_waits_for_contiguous_terminal_acks_and_flushed_qos0() {
    let tb = start_broker().await;
    let streams = &tb.broker.cluster.streams;
    streams
        .create_stream(StreamConfig {
            name: "events".into(),
            topic_filter: "event".into(),
            retention_secs: 3600,
            max_bytes: 1024 * 1024,
            max_records: 100,
        })
        .unwrap();
    for (qos, len) in [(1, 512), (1, 1), (0, 1)] {
        streams.append_for_topic("event", vec![1; len], qos);
    }
    let mut c = Client::connect(tb.addr, "group-sub").await;
    c.subscribe(1, "$s/events", Some(replay_group("g"))).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        let Some(Packet::Publish(p)) = c.recv(Duration::from_secs(2)).await else {
            panic!("expected replay")
        };
        assert!(user_prop(&p, "stream-group").is_none());
        if let Some(id) = p.packet_id {
            ids.push(id);
        }
    }
    assert_eq!(ids.len(), 2);
    assert_eq!(streams.get_group_offset("events", "g").unwrap(), None);
    for (id, expected) in [(ids[1], None), (ids[0], Some(3))] {
        c.send(Packet::PubAck(PubAckPacket {
            packet_id: id,
            reason_code: ReasonCode::Success,
            properties: None,
        }))
        .await;
        c.send(Packet::PingReq).await;
        assert!(matches!(
            c.recv(Duration::from_secs(2)).await,
            Some(Packet::PingResp)
        ));
        assert_eq!(streams.get_group_offset("events", "g").unwrap(), expected);
    }

    let mut small = Client::connect_with_limit(tb.addr, "limited", Some(256)).await;
    small
        .subscribe(1, "$s/events", Some(replay_group("limited")))
        .await;
    let Some(Packet::Publish(p)) = small.recv(Duration::from_secs(2)).await else {
        panic!("expected second record")
    };
    assert_eq!(user_prop(&p, "x-stream-offset"), Some("2"));
    small
        .send(Packet::PubAck(PubAckPacket {
            packet_id: p.packet_id.unwrap(),
            reason_code: ReasonCode::Success,
            properties: None,
        }))
        .await;
    small.send(Packet::PingReq).await;
    assert!(matches!(
        small.recv(Duration::from_secs(2)).await,
        Some(Packet::Publish(_))
    ));
    assert!(matches!(
        small.recv(Duration::from_secs(2)).await,
        Some(Packet::PingResp)
    ));
    assert_eq!(streams.get_group_offset("events", "limited").unwrap(), None);
}

#[tokio::test]
async fn qos2_replay_group_waits_for_pubcomp() {
    let tb = start_broker().await;
    let streams = &tb.broker.cluster.streams;
    streams
        .create_stream(StreamConfig {
            name: "jobs".into(),
            topic_filter: "job".into(),
            retention_secs: 3600,
            max_bytes: 1024 * 1024,
            max_records: 100,
        })
        .unwrap();
    streams.append_for_topic("job", vec![42], 2);
    let mut c = Client::connect(tb.addr, "group-q2").await;
    c.send(Packet::Subscribe(SubscribePacket {
        packet_id: 1,
        filters: vec![(
            MqttStr::from("$s/jobs"),
            SubOptions {
                qos: QoS::ExactlyOnce,
                ..Default::default()
            },
        )],
        properties: Some(Box::new(replay_group("g"))),
    }))
    .await;
    assert!(matches!(
        c.recv(Duration::from_secs(2)).await,
        Some(Packet::SubAck(_))
    ));
    let Some(Packet::Publish(p)) = c.recv(Duration::from_secs(2)).await else {
        panic!("expected replay")
    };
    let packet_id = p.packet_id.unwrap();
    c.send(Packet::PubRec(relayx_proto::PubRecPacket {
        packet_id,
        reason_code: ReasonCode::Success,
        properties: None,
    }))
    .await;
    assert!(matches!(
        c.recv(Duration::from_secs(2)).await,
        Some(Packet::PubRel(_))
    ));
    assert_eq!(streams.get_group_offset("jobs", "g").unwrap(), None);
    c.send(Packet::PubComp(relayx_proto::PubCompPacket {
        packet_id,
        reason_code: ReasonCode::Success,
        properties: None,
    }))
    .await;
    c.send(Packet::PingReq).await;
    assert!(matches!(
        c.recv(Duration::from_secs(2)).await,
        Some(Packet::PingResp)
    ));
    assert_eq!(streams.get_group_offset("jobs", "g").unwrap(), Some(1));
}

#[tokio::test]
async fn qos0_queue_continues_after_burst_and_when_mailbox_capacity_returns() {
    for capacity in [512, 1] {
        let broker = Broker::new(Default::default());
        let mq = &broker.cluster.mq;
        mq.create_queue(QueueConfig {
            name: "batch".into(),
            topic_filter: "work".into(),
            max_len: 1024,
            max_retries: 0,
            ..Default::default()
        })
        .unwrap();
        for n in 0..300u16 {
            mq.enqueue_for_topic("work", n.to_be_bytes().to_vec(), 0, BTreeMap::new());
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(capacity);
        broker
            .subscribe_client(
                &"worker".into(),
                &"$q/batch".into(),
                1,
                SubOptions::default(),
                tx,
            )
            .unwrap();
        assert_eq!(rx.len(), capacity.min(256));
        tokio::time::timeout(Duration::from_secs(3), async {
            for n in 0..300u16 {
                let d = rx.recv().await.unwrap();
                assert_eq!(d.qos, QoS::AtMostOnce);
                assert_eq!(d.msg.payload.as_ref(), n.to_be_bytes());
            }
        })
        .await
        .expect("queue stalled without a new publish or ACK");
        let stats = mq.queue_metrics("batch").unwrap();
        assert_eq!((stats.pending, stats.inflight, stats.dlq_count), (0, 0, 0));
        assert_eq!(stats.acked_total, 300);
    }
}

#[tokio::test]
async fn stream_replay_reads_pages_only_as_receive_quota_returns() {
    let tb = start_broker().await;
    let streams = &tb.broker.cluster.streams;
    streams
        .create_stream(StreamConfig {
            name: "pages".into(),
            topic_filter: "page".into(),
            ..Default::default()
        })
        .unwrap();
    let window = tb.broker.config_snapshot().max_inflight;
    let count = window + 5;
    for i in 1..=count {
        streams.append_for_topic("page", i.to_be_bytes().to_vec(), 1);
    }
    let mut c = Client::connect(tb.addr, "paged-replay").await;
    assert_eq!(
        c.subscribe(1, "$s/pages", Some(replay_group("readers")))
            .await,
        ReasonCode::GrantedQoS1
    );
    let mut ids = Vec::new();
    for i in 1..=window {
        let Some(Packet::Publish(packet)) = c.recv(Duration::from_secs(2)).await else {
            panic!("missing record {i}")
        };
        assert_eq!(packet.payload.as_ref(), i.to_be_bytes());
        ids.push(packet.packet_id.unwrap());
    }
    c.send(Packet::PingReq).await;
    assert!(matches!(
        c.recv(Duration::from_secs(2)).await,
        Some(Packet::PingResp)
    ));
    assert_eq!(
        streams.stream_metrics("pages").unwrap().replayed_total,
        u64::from(window)
    );
    for (i, id) in (window + 1..=count).zip(ids) {
        c.send(Packet::PubAck(PubAckPacket {
            packet_id: id,
            reason_code: ReasonCode::Success,
            properties: None,
        }))
        .await;
        let Some(Packet::Publish(packet)) = c.recv(Duration::from_secs(2)).await else {
            panic!("missing record {i}")
        };
        assert_eq!(packet.payload.as_ref(), i.to_be_bytes());
    }
    assert_eq!(tb.broker.metrics.snapshot().messages_mqueue_dropped, 0);
}
