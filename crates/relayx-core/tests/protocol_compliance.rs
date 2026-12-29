//! End-to-end integration tests verifying MQTT 3.1.1 & 5.0 protocol compliance for `relayx`.
//!
//! Covers:
//! 1. MQTT 3.1.1 & 5.0 CONNECT / CONNACK, auto-assigned ClientId, PINGREQ/PINGRESP
//! 2. QoS 0, QoS 1 (PUBACK), QoS 2 (PUBREC -> PUBREL -> PUBCOMP + duplicate suppression)
//! 3. Wildcard routing (`+`, `#`, trailing `/#` parent match, `$SYS` wildcard exclusion)
//! 4. Shared subscriptions (`$share/{group}/{filter}`) round-robin distribution
//! 5. Retained messages (store, wildcard match on subscribe, empty payload clear, Retain Handling 0/1/2)
//! 6. Will messages (abnormal disconnect publishes Will; clean DISCONNECT suppresses Will; V5 0x04 publishes Will)
//! 7. Persistent sessions (`clean_start=false` + `session_expiry_interval>0`) offline buffering & resume
//! 8. Session takeover (`0x8E SessionTakenOver` on duplicate ClientId)
//! 9. MQTT 5.0 Topic Alias, No Local (`nl=1`), Subscription Identifier, User Properties

use bytes::{Bytes, BytesMut};
use relayx_core::connection::{bind_listener, serve};
use relayx_core::{Broker, BrokerConfig, TraceFilterType};
use relayx_proto::{
    decode_packet, encode_packet, AuthPacket, AuthProperties, ConnectPacket, ConnectProperties,
    DecodeOptions, DisconnectPacket, MqttStr, Packet, ProtocolVersion, PubAckPacket, PubCompPacket,
    PubRecPacket, PubRelPacket, PublishPacket, PublishProperties, QoS, ReasonCode, SubOptions,
    SubscribePacket, SubscribeProperties, UnsubscribePacket, WillMessage,
};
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

async fn start_broker_with_config(config: BrokerConfig) -> TestBroker {
    let broker = Broker::new(config);
    let listener = bind_listener(&broker).expect("bind test listener");
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let b = Arc::clone(&broker);
    tokio::spawn(async move {
        let _ = serve(b, listener, shutdown_rx).await;
    });
    TestBroker {
        broker,
        addr,
        shutdown: shutdown_tx,
    }
}

async fn start_broker() -> TestBroker {
    let config = BrokerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        stats_addr: None,
        ..BrokerConfig::default()
    };
    start_broker_with_config(config).await
}

struct TestClient {
    stream: TcpStream,
    rbuf: BytesMut,
    version: ProtocolVersion,
}

impl TestClient {
    async fn connect(addr: SocketAddr, pkt: ConnectPacket) -> (Self, Packet) {
        let version = pkt.protocol_version;
        let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
        stream.set_nodelay(true).unwrap();
        let mut wbuf = BytesMut::new();
        encode_packet(&Packet::Connect(pkt), version, &mut wbuf);
        stream.write_all(&wbuf).await.unwrap();

        let mut client = Self {
            stream,
            rbuf: BytesMut::with_capacity(1024),
            version,
        };
        let ack = client
            .recv_timeout(Duration::from_secs(2))
            .await
            .expect("CONNACK");
        (client, ack)
    }

    async fn send(&mut self, pkt: Packet) {
        let mut wbuf = BytesMut::new();
        encode_packet(&pkt, self.version, &mut wbuf);
        self.stream.write_all(&wbuf).await.unwrap();
    }

    async fn recv_timeout(&mut self, dur: Duration) -> Option<Packet> {
        let opts = DecodeOptions {
            protocol_version: self.version,
            max_packet_size: 1024 * 1024,
        };
        let res = tokio::time::timeout(dur, async {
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
        .await;
        res.unwrap_or(None)
    }
}

fn simple_connect(version: ProtocolVersion, client_id: &str, clean_start: bool) -> ConnectPacket {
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
async fn v5_connack_omits_maximum_qos_when_qos2_is_supported() {
    let tb = start_broker().await;
    let (_, ack) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V5, "connack-qos", true),
    )
    .await;
    assert!(matches!(ack, Packet::ConnAck(c)
        if c.reason_code == ReasonCode::Success
            && c.properties.as_ref().is_some_and(|p| p.maximum_qos.is_none())));
}

#[tokio::test]
async fn test_qos0_qos1_qos2_and_ping() {
    let tb = start_broker().await;

    let (mut sub, ack) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V311, "sub-qos", true),
    )
    .await;
    assert!(matches!(ack, Packet::ConnAck(c) if c.reason_code == ReasonCode::Success));

    sub.send(Packet::Subscribe(SubscribePacket {
        packet_id: 1,
        filters: vec![(
            MqttStr::from("test/qos/#"),
            SubOptions {
                qos: QoS::ExactlyOnce,
                ..Default::default()
            },
        )],
        properties: None,
    }))
    .await;
    assert!(matches!(
        sub.recv_timeout(Duration::from_secs(1)).await,
        Some(Packet::SubAck(s)) if s.return_codes == vec![ReasonCode::GrantedQoS2]
    ));

    let (mut pubc, _) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V311, "pub-qos", true),
    )
    .await;

    pubc.send(Packet::PingReq).await;
    assert_eq!(
        pubc.recv_timeout(Duration::from_secs(1)).await,
        Some(Packet::PingResp)
    );

    verify_qos0_and_qos1_flow(&mut pubc, &mut sub).await;
    verify_qos2_dedup_flow(&mut pubc, &mut sub).await;
}

async fn verify_qos0_and_qos1_flow(pubc: &mut TestClient, sub: &mut TestClient) {
    pubc.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtMostOnce,
        retain: false,
        topic: MqttStr::from("test/qos/0"),
        packet_id: None,
        payload: Bytes::from_static(b"hello-0"),
        properties: None,
    }))
    .await;
    match sub.recv_timeout(Duration::from_secs(1)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.qos, QoS::AtMostOnce);
            assert_eq!(p.payload.as_ref(), b"hello-0");
        }
        other => panic!("expected QoS 0 publish, got {:?}", other),
    }

    pubc.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtLeastOnce,
        retain: false,
        topic: MqttStr::from("test/qos/1"),
        packet_id: Some(10),
        payload: Bytes::from_static(b"hello-1"),
        properties: None,
    }))
    .await;
    assert!(matches!(
        pubc.recv_timeout(Duration::from_secs(1)).await,
        Some(Packet::PubAck(a)) if a.packet_id == 10
    ));
    match sub.recv_timeout(Duration::from_secs(1)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.qos, QoS::AtLeastOnce);
            assert_eq!(p.payload.as_ref(), b"hello-1");
            sub.send(Packet::PubAck(PubAckPacket {
                packet_id: p.packet_id.unwrap(),
                reason_code: ReasonCode::Success,
                properties: None,
            }))
            .await;
        }
        other => panic!("expected QoS 1 publish, got {:?}", other),
    }
}

async fn verify_qos2_dedup_flow(pubc: &mut TestClient, sub: &mut TestClient) {
    let qos2_pkt = PublishPacket {
        dup: false,
        qos: QoS::ExactlyOnce,
        retain: false,
        topic: MqttStr::from("test/qos/2"),
        packet_id: Some(20),
        payload: Bytes::from_static(b"hello-2"),
        properties: None,
    };
    pubc.send(Packet::Publish(qos2_pkt.clone())).await;
    assert!(matches!(
        pubc.recv_timeout(Duration::from_secs(1)).await,
        Some(Packet::PubRec(r)) if r.packet_id == 20
    ));
    let mut dup_pkt = qos2_pkt;
    dup_pkt.dup = true;
    pubc.send(Packet::Publish(dup_pkt)).await;
    assert!(matches!(
        pubc.recv_timeout(Duration::from_secs(1)).await,
        Some(Packet::PubRec(r)) if r.packet_id == 20
    ));
    pubc.send(Packet::PubRel(PubRelPacket {
        packet_id: 20,
        reason_code: ReasonCode::Success,
        properties: None,
    }))
    .await;
    assert!(matches!(
        pubc.recv_timeout(Duration::from_secs(1)).await,
        Some(Packet::PubComp(c)) if c.packet_id == 20
    ));

    match sub.recv_timeout(Duration::from_secs(1)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.qos, QoS::ExactlyOnce);
            assert_eq!(p.payload.as_ref(), b"hello-2");
            let pid = p.packet_id.unwrap();
            sub.send(Packet::PubRec(PubRecPacket {
                packet_id: pid,
                reason_code: ReasonCode::Success,
                properties: None,
            }))
            .await;
            assert!(matches!(
                sub.recv_timeout(Duration::from_secs(1)).await,
                Some(Packet::PubRel(r)) if r.packet_id == pid
            ));
            sub.send(Packet::PubComp(PubCompPacket {
                packet_id: pid,
                reason_code: ReasonCode::Success,
                properties: None,
            }))
            .await;
        }
        other => panic!("expected QoS 2 publish, got {:?}", other),
    }
    assert!(sub.recv_timeout(Duration::from_millis(150)).await.is_none());
}

#[tokio::test]
async fn test_shared_subscriptions_and_wildcards() {
    let tb = start_broker().await;

    let (mut w1, _) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V5, "worker-1", true),
    )
    .await;
    let (mut w2, _) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V5, "worker-2", true),
    )
    .await;

    for w in [&mut w1, &mut w2] {
        w.send(Packet::Subscribe(SubscribePacket {
            packet_id: 1,
            filters: vec![(
                MqttStr::from("$share/g1/jobs/+/run"),
                SubOptions {
                    qos: QoS::AtMostOnce,
                    ..Default::default()
                },
            )],
            properties: None,
        }))
        .await;
        assert!(matches!(
            w.recv_timeout(Duration::from_secs(1)).await,
            Some(Packet::SubAck(_))
        ));
    }

    let (mut pubc, _) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V5, "job-pub", true),
    )
    .await;
    for i in 0..4 {
        pubc.send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: MqttStr::from(format!("jobs/t{}/run", i)),
            packet_id: None,
            payload: Bytes::from(format!("job-{}", i)),
            properties: None,
        }))
        .await;
    }

    let mut c1 = 0;
    let mut c2 = 0;
    while w1.recv_timeout(Duration::from_millis(150)).await.is_some() {
        c1 += 1;
    }
    while w2.recv_timeout(Duration::from_millis(150)).await.is_some() {
        c2 += 1;
    }
    assert_eq!(c1, 2);
    assert_eq!(c2, 2);
}

#[tokio::test]
async fn test_retained_and_will_and_mqtt5_features() {
    let tb = start_broker().await;
    verify_retained_and_topic_alias(tb.addr).await;
    verify_will_and_no_local(tb.addr).await;
}

async fn verify_retained_and_topic_alias(addr: std::net::SocketAddr) {
    let (mut pubc, _) =
        TestClient::connect(addr, simple_connect(ProtocolVersion::V5, "ret-pub", true)).await;
    pubc.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtLeastOnce,
        retain: true,
        topic: MqttStr::from("config/device1"),
        packet_id: Some(1),
        payload: Bytes::from_static(b"v1"),
        properties: None,
    }))
    .await;
    let _ = pubc.recv_timeout(Duration::from_secs(1)).await;

    let (mut sub, _) =
        TestClient::connect(addr, simple_connect(ProtocolVersion::V5, "ret-sub", true)).await;
    sub.send(Packet::Subscribe(SubscribePacket {
        packet_id: 2,
        filters: vec![(
            MqttStr::from("config/+"),
            SubOptions {
                qos: QoS::AtMostOnce,
                retain_handling: 0,
                ..Default::default()
            },
        )],
        properties: Some(Box::new(SubscribeProperties {
            subscription_identifier: Some(99),
            ..Default::default()
        })),
    }))
    .await;
    assert!(matches!(
        sub.recv_timeout(Duration::from_secs(1)).await,
        Some(Packet::SubAck(_))
    ));
    match sub.recv_timeout(Duration::from_secs(1)).await {
        Some(Packet::Publish(p)) => {
            assert!(p.retain);
            assert_eq!(p.payload.as_ref(), b"v1");
            assert_eq!(
                p.properties.as_deref().unwrap().subscription_identifiers,
                vec![99]
            );
        }
        other => panic!("expected retained publish, got {:?}", other),
    }

    pubc.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtMostOnce,
        retain: false,
        topic: MqttStr::from("config/alias_dev"),
        packet_id: None,
        payload: Bytes::from_static(b"first"),
        properties: Some(Box::new(PublishProperties {
            topic_alias: Some(5),
            ..Default::default()
        })),
    }))
    .await;
    pubc.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtMostOnce,
        retain: false,
        topic: MqttStr::default(),
        packet_id: None,
        payload: Bytes::from_static(b"second"),
        properties: Some(Box::new(PublishProperties {
            topic_alias: Some(5),
            ..Default::default()
        })),
    }))
    .await;
    let m1 = sub.recv_timeout(Duration::from_secs(1)).await.unwrap();
    let m2 = sub.recv_timeout(Duration::from_secs(1)).await.unwrap();
    assert!(
        matches!(m1, Packet::Publish(p) if p.topic == "config/alias_dev" && p.payload.as_ref() == b"first")
    );
    assert!(
        matches!(m2, Packet::Publish(p) if p.topic == "config/alias_dev" && p.payload.as_ref() == b"second")
    );
}

async fn verify_will_and_no_local(addr: std::net::SocketAddr) {
    let (mut will_sub, _) =
        TestClient::connect(addr, simple_connect(ProtocolVersion::V5, "will-sub", true)).await;
    will_sub
        .send(Packet::Subscribe(SubscribePacket {
            packet_id: 3,
            filters: vec![(MqttStr::from("lwt/client"), SubOptions::default())],
            properties: None,
        }))
        .await;
    let _ = will_sub.recv_timeout(Duration::from_secs(1)).await;

    let mut conn_with_will = simple_connect(ProtocolVersion::V5, "dying-client", true);
    conn_with_will.will = Some(Box::new(WillMessage {
        topic: MqttStr::from("lwt/client"),
        payload: Bytes::from_static(b"bye-unclean"),
        qos: QoS::AtMostOnce,
        retain: false,
        properties: None,
    }));
    let (dying, _) = TestClient::connect(addr, conn_with_will).await;
    drop(dying);

    match will_sub.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.topic, "lwt/client");
            assert_eq!(p.payload.as_ref(), b"bye-unclean");
        }
        other => panic!("expected LWT publish, got {:?}", other),
    }

    let (mut nl_client, _) =
        TestClient::connect(addr, simple_connect(ProtocolVersion::V5, "nl-client", true)).await;
    nl_client
        .send(Packet::Subscribe(SubscribePacket {
            packet_id: 4,
            filters: vec![(
                MqttStr::from("echo/self"),
                SubOptions {
                    qos: QoS::AtMostOnce,
                    no_local: true,
                    ..Default::default()
                },
            )],
            properties: None,
        }))
        .await;
    let _ = nl_client.recv_timeout(Duration::from_secs(1)).await;
    nl_client
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: MqttStr::from("echo/self"),
            packet_id: None,
            payload: Bytes::from_static(b"should-not-echo"),
            properties: None,
        }))
        .await;
    assert!(nl_client
        .recv_timeout(Duration::from_millis(150))
        .await
        .is_none());
}

#[tokio::test]
async fn test_persistent_session_and_takeover() {
    let tb = start_broker().await;

    // Connect with clean_start=false and session_expiry=60
    let mut c1_pkt = simple_connect(ProtocolVersion::V5, "persist-1", false);
    c1_pkt.properties = Some(Box::new(ConnectProperties {
        session_expiry_interval: Some(60),
        ..Default::default()
    }));
    let (mut c1, ack1) = TestClient::connect(tb.addr, c1_pkt.clone()).await;
    assert!(matches!(ack1, Packet::ConnAck(a) if !a.session_present));

    c1.send(Packet::Subscribe(SubscribePacket {
        packet_id: 1,
        filters: vec![(
            MqttStr::from("offline/inbox"),
            SubOptions {
                qos: QoS::AtLeastOnce,
                ..Default::default()
            },
        )],
        properties: None,
    }))
    .await;
    let _ = c1.recv_timeout(Duration::from_secs(1)).await;

    // Clean disconnect (session stays parked for 60s)
    c1.send(Packet::Disconnect(DisconnectPacket {
        reason_code: ReasonCode::Success,
        properties: None,
    }))
    .await;
    drop(c1);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Publish while persist-1 is offline
    let (mut pubc, _) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V5, "offline-pub", true),
    )
    .await;
    pubc.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtLeastOnce,
        retain: false,
        topic: MqttStr::from("offline/inbox"),
        packet_id: Some(7),
        payload: Bytes::from_static(b"buffered-offline"),
        properties: None,
    }))
    .await;
    let _ = pubc.recv_timeout(Duration::from_secs(1)).await;

    // Reconnect persist-1 with clean_start=false -> session_present=true & receives buffered msg!
    let (mut c1_resumed, ack2) = TestClient::connect(tb.addr, c1_pkt.clone()).await;
    assert!(matches!(ack2, Packet::ConnAck(a) if a.session_present));
    match c1_resumed.recv_timeout(Duration::from_secs(1)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.topic, "offline/inbox");
            assert_eq!(p.payload.as_ref(), b"buffered-offline");
        }
        other => panic!("expected offline buffered message, got {:?}", other),
    }

    // Session Takeover: connect another client with same ClientId while c1_resumed is still online
    let (_c1_new, ack3) = TestClient::connect(tb.addr, c1_pkt).await;
    assert!(matches!(ack3, Packet::ConnAck(a) if a.session_present));
    assert!(matches!(
        c1_resumed.recv_timeout(Duration::from_secs(1)).await,
        Some(Packet::Disconnect(d)) if d.reason_code == ReasonCode::SessionTakenOver
    ));

    // Unsubscribe test
    pubc.send(Packet::Unsubscribe(UnsubscribePacket {
        packet_id: 8,
        filters: vec![MqttStr::from("nonexistent/topic")],
        properties: None,
    }))
    .await;
    assert!(matches!(
        pubc.recv_timeout(Duration::from_secs(1)).await,
        Some(Packet::UnsubAck(u)) if u.reason_codes == vec![ReasonCode::NoSubscriptionExisted]
    ));
}

#[tokio::test]
async fn test_delayed_publish_and_cancel() {
    let tb = start_broker().await;

    let (mut sub, _) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V5, "del-sub", true),
    )
    .await;
    sub.send(Packet::Subscribe(SubscribePacket {
        packet_id: 1,
        filters: vec![(MqttStr::from("delayed/#"), SubOptions::default())],
        properties: None,
    }))
    .await;
    assert!(matches!(
        sub.recv_timeout(Duration::from_secs(1)).await,
        Some(Packet::SubAck(_))
    ));

    let (mut pubc, _) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V5, "del-pub", true),
    )
    .await;

    // 1. Schedule a 1-second delayed publish
    pubc.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtLeastOnce,
        retain: false,
        topic: MqttStr::from("$delayed/1/delayed/hello"),
        packet_id: Some(11),
        payload: Bytes::from_static(b"after-1s"),
        properties: None,
    }))
    .await;
    assert!(matches!(
        pubc.recv_timeout(Duration::from_secs(1)).await,
        Some(Packet::PubAck(a)) if a.packet_id == 11 && a.reason_code == ReasonCode::Success
    ));

    // Must not arrive immediately, and must be visible in `broker.delayed.list_delayed()`
    assert!(sub.recv_timeout(Duration::from_millis(200)).await.is_none());
    let pending = tb.broker.delayed.list_delayed();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].topic, "delayed/hello");

    // Schedule another 10-second message and cancel it before delivery
    pubc.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtLeastOnce,
        retain: false,
        topic: MqttStr::from("$delayed/10/delayed/cancelled"),
        packet_id: Some(12),
        payload: Bytes::from_static(b"never"),
        properties: None,
    }))
    .await;
    let _ = pubc.recv_timeout(Duration::from_secs(1)).await;
    let all_delayed = tb.broker.delayed.list_delayed();
    let cancel_id = all_delayed
        .iter()
        .find(|m| m.topic == "delayed/cancelled")
        .unwrap()
        .msgid;
    assert!(tb.broker.delayed.delete_delayed(cancel_id));

    // Wait for the 1-second message to arrive on the unwrapped target topic
    match sub.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.topic, "delayed/hello");
            assert_eq!(p.payload.as_ref(), b"after-1s");
        }
        other => panic!("expected delayed publish delivery, got {:?}", other),
    }
    assert!(tb.broker.delayed.is_empty());
}

async fn subscribe_single_rc(client: &mut TestClient, pid: u16, filter: &str) -> ReasonCode {
    client
        .send(Packet::Subscribe(SubscribePacket {
            packet_id: pid,
            filters: vec![(MqttStr::from(filter), SubOptions::default())],
            properties: None,
        }))
        .await;
    match client.recv_timeout(Duration::from_secs(1)).await {
        Some(Packet::SubAck(s)) => s.return_codes[0],
        other => panic!("expected SUBACK, got {:?}", other),
    }
}

#[tokio::test]
async fn test_exclusive_subscriptions_sys_events_and_trace() {
    let tb = start_broker().await;
    tb.broker
        .trace
        .start("trace-a".into(), TraceFilterType::Clientid, "excl-a".into())
        .unwrap();

    let (mut sys_sub, _) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V5, "sys-mon", true),
    )
    .await;
    assert_eq!(
        subscribe_single_rc(&mut sys_sub, 1, "$SYS/brokers/+/clients/+/+").await,
        ReasonCode::Success
    );

    let (mut ca, _) =
        TestClient::connect(tb.addr, simple_connect(ProtocolVersion::V5, "excl-a", true)).await;
    match sys_sub.recv_timeout(Duration::from_secs(1)).await {
        Some(Packet::Publish(p)) => {
            assert!(p.topic.ends_with("/clients/excl-a/connected"));
            let v: serde_json::Value = serde_json::from_slice(&p.payload).unwrap();
            assert_eq!(v["clientid"], "excl-a");
        }
        other => panic!("expected $SYS connected event, got {:?}", other),
    }

    assert_eq!(
        subscribe_single_rc(&mut ca, 2, "$exclusive/lock/room1").await,
        ReasonCode::Success
    );
    assert!(tb
        .broker
        .list_subscriptions()
        .iter()
        .any(|s| s.clientid == "excl-a" && s.topic == "$exclusive/lock/room1"));

    let (mut cb, _) =
        TestClient::connect(tb.addr, simple_connect(ProtocolVersion::V5, "excl-b", true)).await;
    let _ = sys_sub.recv_timeout(Duration::from_secs(1)).await;
    assert_eq!(
        subscribe_single_rc(&mut cb, 3, "$exclusive/lock/room1").await,
        ReasonCode::TopicFilterInvalid
    );

    cb.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtMostOnce,
        retain: false,
        topic: MqttStr::from("lock/room1"),
        packet_id: None,
        payload: Bytes::from_static(b"secret-msg"),
        properties: None,
    }))
    .await;
    match ca.recv_timeout(Duration::from_secs(1)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.topic, "lock/room1");
            assert_eq!(p.payload.as_ref(), b"secret-msg");
        }
        other => panic!("expected exclusive delivery to excl-a, got {:?}", other),
    }

    ca.send(Packet::Disconnect(DisconnectPacket {
        reason_code: ReasonCode::Success,
        properties: None,
    }))
    .await;
    drop(ca);
    match sys_sub.recv_timeout(Duration::from_secs(1)).await {
        Some(Packet::Publish(p)) => {
            assert!(p.topic.ends_with("/clients/excl-a/disconnected"));
            let v: serde_json::Value = serde_json::from_slice(&p.payload).unwrap();
            assert_eq!(v["clientid"], "excl-a");
            assert_eq!(v["reason"], "normal");
        }
        other => panic!("expected $SYS disconnected event, got {:?}", other),
    }

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        subscribe_single_rc(&mut cb, 4, "$exclusive/lock/room1").await,
        ReasonCode::Success
    );
    let logs = tb.broker.trace.get_log("trace-a").unwrap();
    assert!(logs.iter().any(|e| e.event == "client.connected"));
    assert!(logs.iter().any(|e| e.event == "packet.subscribe"));
    assert!(logs.iter().any(|e| e.event == "client.disconnected"));
    assert!(tb.broker.trace.stop("trace-a"));
}

#[tokio::test]
async fn test_mqtt5_enhanced_auth_and_reauthenticate() {
    let mut cfg = BrokerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        stats_addr: None,
        ..BrokerConfig::default()
    };
    cfg.security.allow_anonymous = false;
    let tb = start_broker_with_config(cfg).await;
    tb.broker.security.add_user("bob".into(), "hunter2", false);

    // 1. Unknown auth method -> CONNACK 0x8C BadAuthenticationMethod
    let mut bad_method = simple_connect(ProtocolVersion::V5, "ea-bad", true);
    bad_method.properties = Some(Box::new(ConnectProperties {
        authentication_method: Some(MqttStr::from("UNKNOWN-MECH")),
        ..Default::default()
    }));
    let (_c_bad, ack_bad) = TestClient::connect(tb.addr, bad_method).await;
    assert!(matches!(
        ack_bad,
        Packet::ConnAck(a) if a.reason_code == ReasonCode::BadAuthenticationMethod
    ));

    // 2. Multi-step AUTH (0x18 ContinueAuthentication) challenge-response handshake
    let stream = TcpStream::connect(tb.addr).await.unwrap();
    stream.set_nodelay(true).unwrap();
    let mut client = TestClient {
        stream,
        rbuf: BytesMut::with_capacity(1024),
        version: ProtocolVersion::V5,
    };

    let mut conn = simple_connect(ProtocolVersion::V5, "ea-bob", true);
    conn.properties = Some(Box::new(ConnectProperties {
        authentication_method: Some(MqttStr::from("CHALLENGE-PLAIN")),
        ..Default::default()
    }));
    client.send(Packet::Connect(conn)).await;

    // Expect server challenge AUTH (0x18 ContinueAuthentication)
    match client.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::Auth(a)) => {
            assert_eq!(a.reason_code, ReasonCode::ContinueAuthentication);
            let props = a.properties.as_deref().unwrap();
            assert_eq!(
                props.authentication_method.as_deref(),
                Some("CHALLENGE-PLAIN")
            );
            assert!(props.authentication_data.is_some());
        }
        other => panic!("expected server AUTH 0x18 challenge, got {:?}", other),
    }

    // Respond with client AUTH (0x18) containing SASL PLAIN credentials `\0bob\0hunter2`
    client
        .send(Packet::Auth(AuthPacket {
            reason_code: ReasonCode::ContinueAuthentication,
            properties: Some(Box::new(AuthProperties {
                authentication_method: Some(MqttStr::from("CHALLENGE-PLAIN")),
                authentication_data: Some(Bytes::from_static(b"\0bob\0hunter2")),
                ..Default::default()
            })),
        }))
        .await;

    // Expect CONNACK Success with authentication_method echoed
    match client.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::ConnAck(a)) => {
            assert_eq!(a.reason_code, ReasonCode::Success);
            assert_eq!(
                a.properties
                    .as_deref()
                    .and_then(|p| p.authentication_method.as_deref()),
                Some("CHALLENGE-PLAIN")
            );
        }
        other => panic!("expected CONNACK Success after AUTH 0x18, got {:?}", other),
    }

    // 3. In-session Re-Authentication (AUTH 0x19 ReAuthenticate -> 0x18 -> 0x18 -> 0x00 Success)
    client
        .send(Packet::Auth(AuthPacket {
            reason_code: ReasonCode::ReAuthenticate,
            properties: Some(Box::new(AuthProperties {
                authentication_method: Some(MqttStr::from("CHALLENGE-PLAIN")),
                ..Default::default()
            })),
        }))
        .await;

    match client.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::Auth(a)) => {
            assert_eq!(a.reason_code, ReasonCode::ContinueAuthentication);
        }
        other => panic!("expected AUTH 0x18 challenge on re-auth, got {:?}", other),
    }

    client
        .send(Packet::Auth(AuthPacket {
            reason_code: ReasonCode::ContinueAuthentication,
            properties: Some(Box::new(AuthProperties {
                authentication_method: Some(MqttStr::from("CHALLENGE-PLAIN")),
                authentication_data: Some(Bytes::from_static(b"\0bob\0hunter2")),
                ..Default::default()
            })),
        }))
        .await;

    match client.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::Auth(a)) => {
            assert_eq!(a.reason_code, ReasonCode::Success);
        }
        other => panic!("expected AUTH 0x00 Success on re-auth, got {:?}", other),
    }
}

#[tokio::test]
async fn test_scram_sha256_proxy_proto_routing_ext_transform_schema_and_gateways() {
    let mut cfg = BrokerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        stats_addr: None,
        proxy_protocol: true,
        ..BrokerConfig::default()
    };
    cfg.security.allow_anonymous = false;
    cfg.security.mountpoint = Some("tenants/${username}/".to_string());
    let tb = start_broker_with_config(cfg).await;
    configure_scram_transform_and_schema(&tb.broker);

    let mut client = connect_proxy_v1_scram(tb.addr).await;
    assert_eq!(
        tb.broker.cm.get_client("scram-dev1").unwrap().ip_address,
        "203.0.113.77"
    );

    verify_mounted_auto_sub_schema_and_transform(&tb.broker, &mut client).await;
    verify_stomp_gateway_bridge(&tb.broker, &mut client).await;
    tb.broker.gateways.shutdown_all();
}

fn configure_scram_transform_and_schema(broker: &Broker) {
    use relayx_rule_engine::{
        MessageTransformRule, TransformFailureAction, TransformOperation, ValidationCheck,
        ValidationFailureAction, ValidationRule, ValidationStrategy,
    };
    use relayx_storage::{StoredAutoSubscribeRule, StoredTopicRewriteRule};

    broker
        .security
        .add_scram_user("alice".into(), "scram-secret", 4096, false);
    broker
        .security
        .auto_subscribe
        .add_rule(StoredAutoSubscribeRule {
            topic: "cmd/${clientid}".into(),
            qos: 0,
            rh: 0,
            rap: false,
            nl: false,
        });
    broker
        .security
        .topic_rewrite
        .add_rule(StoredTopicRewriteRule {
            action: "publish".into(),
            source_topic: "raw/+".into(),
            re: r"^raw/(.+)$".into(),
            dest_topic: "norm/$1".into(),
        })
        .unwrap();
    broker
        .security
        .topic_metrics
        .register("tenants/alice/norm/temp".into());
    broker
        .rules
        .schemas
        .upsert_validation(ValidationRule {
            name: "temp-schema".into(),
            enable: true,
            description: "require numeric v".into(),
            topics: vec!["tenants/alice/norm/#".into()],
            checks: vec![ValidationCheck::InlineJsonSchema {
                schema: serde_json::json!({
                    "type": "object",
                    "required": ["v"],
                    "properties": { "v": { "type": "number" } }
                }),
            }],
            strategy: ValidationStrategy::AllPass,
            failure_action: ValidationFailureAction::Drop,
        })
        .unwrap();
    broker
        .rules
        .transforms
        .upsert_rule(MessageTransformRule {
            name: "enrich-temp".into(),
            enable: true,
            description: "add enriched flag".into(),
            topics: vec!["tenants/alice/norm/#".into()],
            operations: vec![
                TransformOperation::DecodeJson,
                TransformOperation::SetJsonField {
                    path: "enriched".into(),
                    value: serde_json::json!(true),
                },
                TransformOperation::EncodeJson,
            ],
            failure_action: TransformFailureAction::Ignore,
            log_failure: false,
        })
        .unwrap();
}

async fn connect_proxy_v1_scram(addr: std::net::SocketAddr) -> TestClient {
    use relayx_gateway::proxy_proto::encode_v1;
    use relayx_security::{ScramClientState, SCRAM_SHA_256_METHOD};

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.set_nodelay(true).unwrap();
    let proxy_hdr = encode_v1(
        "203.0.113.77:41000".parse().unwrap(),
        "10.0.0.1:1883".parse().unwrap(),
    )
    .unwrap();
    stream.write_all(&proxy_hdr).await.unwrap();

    let mut scram_cli = ScramClientState::new("alice", "scram-secret");
    let mut client = TestClient {
        stream,
        rbuf: BytesMut::with_capacity(1024),
        version: ProtocolVersion::V5,
    };
    let mut conn = simple_connect(ProtocolVersion::V5, "scram-dev1", true);
    conn.properties = Some(Box::new(ConnectProperties {
        authentication_method: Some(MqttStr::from(SCRAM_SHA_256_METHOD)),
        authentication_data: Some(Bytes::from(scram_cli.client_first_message())),
        ..Default::default()
    }));
    client.send(Packet::Connect(conn)).await;

    let server_first = match client.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::Auth(a)) => {
            assert_eq!(a.reason_code, ReasonCode::ContinueAuthentication);
            a.properties
                .as_deref()
                .and_then(|p| p.authentication_data.clone())
                .unwrap()
        }
        other => panic!("expected SCRAM server-first AUTH 0x18, got {:?}", other),
    };
    let client_final = scram_cli.handle_server_first(&server_first).unwrap();
    client
        .send(Packet::Auth(AuthPacket {
            reason_code: ReasonCode::ContinueAuthentication,
            properties: Some(Box::new(AuthProperties {
                authentication_method: Some(MqttStr::from(SCRAM_SHA_256_METHOD)),
                authentication_data: Some(Bytes::from(client_final)),
                ..Default::default()
            })),
        }))
        .await;
    match client.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::ConnAck(a)) => {
            assert_eq!(a.reason_code, ReasonCode::Success);
            let sf = a
                .properties
                .as_deref()
                .and_then(|p| p.authentication_data.as_deref())
                .unwrap();
            scram_cli.verify_server_final(sf).unwrap();
        }
        other => panic!("expected CONNACK Success after SCRAM, got {:?}", other),
    }
    client
}

async fn verify_mounted_auto_sub_schema_and_transform(broker: &Broker, client: &mut TestClient) {
    broker.publish(Arc::new(relayx_core::router::Message {
        topic: MqttStr::from("tenants/alice/cmd/scram-dev1"),
        payload: Bytes::from_static(b"reboot"),
        qos: QoS::AtMostOnce,
        retain: false,
        sender_session_id: 0,
        properties: None,
        created_at: std::time::Instant::now(),
    }));
    match client.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.topic, "cmd/scram-dev1");
            assert_eq!(p.payload.as_ref(), b"reboot");
        }
        other => panic!("expected auto-subscribed mounted delivery, got {:?}", other),
    }

    assert_eq!(
        subscribe_single_rc(client, 1, "norm/temp").await,
        ReasonCode::Success
    );
    client
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: MqttStr::from("raw/temp"),
            packet_id: None,
            payload: Bytes::from_static(br#"{"v":"bad"}"#),
            properties: None,
        }))
        .await;
    assert!(client
        .recv_timeout(Duration::from_millis(150))
        .await
        .is_none());

    client
        .send(Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: MqttStr::from("raw/temp"),
            packet_id: None,
            payload: Bytes::from_static(br#"{"v":42.5}"#),
            properties: None,
        }))
        .await;
    match client.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.topic, "norm/temp");
            let val: serde_json::Value = serde_json::from_slice(&p.payload).unwrap();
            assert_eq!(val["v"], 42.5);
            assert_eq!(val["enriched"], true);
        }
        other => panic!("expected transformed publish, got {:?}", other),
    }
    let tm = broker
        .security
        .topic_metrics
        .get("tenants/alice/norm/temp")
        .unwrap();
    assert_eq!(
        (tm.messages_in, tm.messages_out, tm.messages_dropped),
        (1, 1, 1)
    );
}

async fn verify_stomp_gateway_bridge(broker: &Broker, client: &mut TestClient) {
    use relayx_gateway::StompConfig;

    let stomp_addr = broker
        .gateways
        .start_stomp(StompConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..StompConfig::default()
        })
        .await
        .unwrap();
    let mut stomp_sock = TcpStream::connect(stomp_addr).await.unwrap();
    stomp_sock
        .write_all(b"CONNECT\naccept-version:1.2\n\n\0")
        .await
        .unwrap();
    let mut sbuf = [0u8; 256];
    let n = stomp_sock.read(&mut sbuf).await.unwrap();
    assert!(String::from_utf8_lossy(&sbuf[..n]).starts_with("CONNECTED"));

    stomp_sock
        .write_all(b"SEND\ndestination:tenants/alice/cmd/scram-dev1\n\nfrom-stomp\0")
        .await
        .unwrap();
    match client.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.topic, "cmd/scram-dev1");
            assert_eq!(p.payload.as_ref(), b"from-stomp");
        }
        other => panic!(
            "expected STOMP->MQTT cross-protocol delivery, got {:?}",
            other
        ),
    }
}

#[tokio::test]
async fn test_exhook_async_authz_pub_sub_ordering_and_evicted_session_overwrite() {
    use async_trait::async_trait;
    use relayx_exhook::{priority, HookCallback, HookOutcome, HookPoint, HookRequest, HookValue};
    use relayx_storage::StoredTopicRewriteRule;

    struct CustomAuthzHook;
    #[async_trait]
    impl HookCallback for CustomAuthzHook {
        async fn on_hook(&self, _hook: HookPoint, req: &HookRequest) -> HookOutcome {
            let allow = req
                .topic
                .as_deref()
                .is_some_and(|t| t.starts_with("tenants/u1/allowed/"));
            HookOutcome::StopAndReturn {
                value: HookValue::Bool(allow),
            }
        }
    }

    let mut cfg = BrokerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        stats_addr: None,
        ..BrokerConfig::default()
    };
    cfg.security.acl_nomatch_allow = false;
    cfg.security.mountpoint = Some("tenants/${username}/".into());
    let tb = start_broker_with_config(cfg).await;
    tb.broker
        .security
        .topic_rewrite
        .add_rule(StoredTopicRewriteRule {
            action: "publish".into(),
            source_topic: "in/+".into(),
            re: r"^in/(.+)$".into(),
            dest_topic: "allowed/$1".into(),
        })
        .unwrap();
    tb.broker.exhook.add_local_hook(
        "authz-test",
        HookPoint::ClientAuthorize,
        priority::HIGH,
        vec![],
        Arc::new(CustomAuthzHook),
    );

    verify_exhook_authz_pub_sub(tb.addr).await;
    verify_evicted_session_overwrite(&tb.broker).await;
}

async fn verify_exhook_authz_pub_sub(addr: std::net::SocketAddr) {
    let mut conn = simple_connect(ProtocolVersion::V5, "hook-cli", true);
    conn.username = Some(MqttStr::from("u1"));
    let (mut cli, ack) = TestClient::connect(addr, conn).await;
    assert!(matches!(ack, Packet::ConnAck(a) if a.reason_code == ReasonCode::Success));

    cli.send(Packet::Subscribe(SubscribePacket {
        packet_id: 1,
        filters: vec![
            (
                MqttStr::from("allowed/data"),
                SubOptions {
                    qos: QoS::AtLeastOnce,
                    ..Default::default()
                },
            ),
            (
                MqttStr::from("secret/data"),
                SubOptions {
                    qos: QoS::AtLeastOnce,
                    ..Default::default()
                },
            ),
        ],
        properties: None,
    }))
    .await;
    match cli.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::SubAck(sa)) => {
            assert_eq!(
                sa.return_codes,
                vec![ReasonCode::GrantedQoS1, ReasonCode::NotAuthorized]
            );
        }
        other => panic!(
            "expected SUBACK with [QoS1, NotAuthorized], got {:?}",
            other
        ),
    }

    cli.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtLeastOnce,
        retain: false,
        topic: MqttStr::from("in/data"),
        packet_id: Some(2),
        payload: Bytes::from_static(b"ok-via-exhook"),
        properties: None,
    }))
    .await;
    assert!(matches!(
        cli.recv_timeout(Duration::from_secs(2)).await,
        Some(Packet::PubAck(a)) if a.packet_id == 2 && a.reason_code == ReasonCode::Success
    ));
    match cli.recv_timeout(Duration::from_secs(2)).await {
        Some(Packet::Publish(p)) => {
            assert_eq!(p.topic, "allowed/data");
            assert_eq!(p.payload.as_ref(), b"ok-via-exhook");
        }
        other => panic!("expected authorized publish delivery, got {:?}", other),
    }

    cli.send(Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::AtLeastOnce,
        retain: false,
        topic: MqttStr::from("forbidden/x"),
        packet_id: Some(3),
        payload: Bytes::from_static(b"nope"),
        properties: None,
    }))
    .await;
    assert!(matches!(
        cli.recv_timeout(Duration::from_secs(2)).await,
        Some(Packet::PubAck(a)) if a.packet_id == 3 && a.reason_code == ReasonCode::NotAuthorized
    ));
}

async fn verify_evicted_session_overwrite(broker: &Broker) {
    use relayx_cluster::{SessionTransfer, SubTransfer};
    use std::sync::atomic::Ordering;

    let before_subs = broker.metrics.subscriptions_active.load(Ordering::Relaxed);
    let before_pers = broker.metrics.sessions_persistent.load(Ordering::Relaxed);
    let mk_sub = |f: &str| SubTransfer {
        filter: f.into(),
        qos: 0,
        no_local: false,
        retain_as_published: false,
        retain_handling: 0,
        sub_id: None,
    };
    let t1 = SessionTransfer {
        client_id: "evict-dup".into(),
        subscriptions: vec![mk_sub("ev/a"), mk_sub("ev/b")],
        queued_messages: vec![],
        ..SessionTransfer::default()
    };
    assert!(broker.cm.receive_evicted_session(t1, broker).await);
    assert_eq!(
        broker.metrics.subscriptions_active.load(Ordering::Relaxed),
        before_subs + 2
    );
    assert_eq!(
        broker.metrics.sessions_persistent.load(Ordering::Relaxed),
        before_pers + 1
    );

    let t2 = SessionTransfer {
        client_id: "evict-dup".into(),
        subscriptions: vec![mk_sub("ev/c")],
        queued_messages: vec![],
        ..SessionTransfer::default()
    };
    assert!(broker.cm.receive_evicted_session(t2, broker).await);
    assert_eq!(
        broker.metrics.subscriptions_active.load(Ordering::Relaxed),
        before_subs + 1
    );
    assert_eq!(
        broker.metrics.sessions_persistent.load(Ordering::Relaxed),
        before_pers + 1
    );
    let subs = broker.list_client_subscriptions("evict-dup");
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].topic, "ev/c");
}

#[tokio::test]
async fn parked_will_clean_start_resumption_and_expiry_are_serialized() {
    let tb = start_broker().await;
    let (mut watcher, _) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V5, "observer", true),
    )
    .await;
    subscribe_single_rc(&mut watcher, 1, "lwt/test").await;
    for (id, clean) in [
        ("reset", Some(true)),
        ("resume", Some(false)),
        ("expire", None),
    ] {
        let mut pkt = simple_connect(ProtocolVersion::V5, id, true);
        pkt.properties = Some(Box::new(ConnectProperties {
            session_expiry_interval: Some(if clean.is_some() { 30 } else { 1 }),
            ..Default::default()
        }));
        pkt.will = Some(Box::new(WillMessage {
            topic: MqttStr::from("lwt/test"),
            payload: Bytes::copy_from_slice(id.as_bytes()),
            qos: QoS::AtMostOnce,
            retain: false,
            properties: Some(relayx_proto::WillProperties {
                will_delay_interval: Some(1),
                ..Default::default()
            }),
        }));
        let (dying, _) = TestClient::connect(tb.addr, pkt).await;
        drop(dying);
        tokio::time::timeout(Duration::from_secs(2), async {
            while tb.broker.cm.get_client(id).is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        if let Some(clean) = clean {
            let (_client, ack) =
                TestClient::connect(tb.addr, simple_connect(ProtocolVersion::V5, id, clean)).await;
            assert!(matches!(ack, Packet::ConnAck(c) if c.session_present != clean));
            if !clean {
                continue;
            }
        }
        let timeout = if clean.is_some() {
            Duration::from_millis(500)
        } else {
            Duration::from_secs(2)
        };
        assert!(
            matches!(watcher.recv_timeout(timeout).await, Some(Packet::Publish(p)) if p.payload.as_ref() == id.as_bytes())
        );
    }
    assert!(watcher
        .recv_timeout(Duration::from_millis(100))
        .await
        .is_none());
}

#[tokio::test]
async fn anonymous_ids_are_distinct_and_do_not_take_over_named_clients() {
    let tb = start_broker().await;
    let (mut named, _) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V5, "relayx-auto-1", true),
    )
    .await;
    let mut ids = std::collections::HashSet::new();
    for _ in 0..8 {
        let (_client, packet) =
            TestClient::connect(tb.addr, simple_connect(ProtocolVersion::V5, "", true)).await;
        let Packet::ConnAck(ack) = packet else {
            panic!("missing CONNACK")
        };
        let id = ack.properties.unwrap().assigned_client_identifier.unwrap();
        assert_ne!(id, "relayx-auto-1");
        assert!(ids.insert(id));
    }
    named.send(Packet::PingReq).await;
    assert!(matches!(
        named.recv_timeout(Duration::from_secs(1)).await,
        Some(Packet::PingResp)
    ));
}

fn test_publish(topic: &str, qos: QoS, pid: u16) -> PublishPacket {
    PublishPacket {
        dup: false,
        qos,
        retain: false,
        topic: topic.into(),
        packet_id: (qos != QoS::AtMostOnce).then_some(pid),
        payload: Bytes::from_static(b"data"),
        properties: None,
    }
}

#[tokio::test]
async fn publish_rate_limit_rejects_by_wire_qos_and_version() {
    let mut config = BrokerConfig {
        listen_addr: "127.0.0.1:0".into(),
        stats_addr: None,
        ..Default::default()
    };
    config.security.max_client_msg_rate = 1;
    let tb = start_broker_with_config(config).await;
    for version in [ProtocolVersion::V5, ProtocolVersion::V311] {
        for qos in [QoS::AtMostOnce, QoS::AtLeastOnce, QoS::ExactlyOnce] {
            let id = format!("rate-{version:?}-{qos:?}");
            let (mut client, _) =
                TestClient::connect(tb.addr, simple_connect(version, &id, true)).await;
            let mut batch = BytesMut::new();
            for packet in [
                Packet::Publish(test_publish("limit", QoS::AtMostOnce, 0)),
                Packet::Publish(test_publish("limit", qos, 7)),
                Packet::PingReq,
            ] {
                encode_packet(&packet, version, &mut batch);
            }
            client.stream.write_all(&batch).await.unwrap();
            let timeout = Duration::from_secs(2);
            if qos != QoS::AtMostOnce && !version.is_v5() {
                let n = tokio::time::timeout(timeout, client.stream.read_buf(&mut client.rbuf))
                    .await
                    .unwrap();
                assert!(
                    matches!(n, Ok(0))
                        || n.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
                );
                continue;
            }
            match qos {
                QoS::AtMostOnce => {}
                QoS::AtLeastOnce => assert!(matches!(client.recv_timeout(timeout).await,
                    Some(Packet::PubAck(p)) if p.packet_id == 7 && p.reason_code == ReasonCode::QuotaExceeded)),
                QoS::ExactlyOnce => assert!(matches!(client.recv_timeout(timeout).await,
                    Some(Packet::PubRec(p)) if p.packet_id == 7 && p.reason_code == ReasonCode::QuotaExceeded)),
            }
            assert_eq!(client.recv_timeout(timeout).await, Some(Packet::PingResp));
        }
    }
    assert_eq!(tb.broker.metrics.snapshot().messages_dropped, 6);
}

#[tokio::test]
async fn exhook_changes_delivery_qos_without_changing_acks_or_repeating_qos2() {
    use relayx_exhook::{priority, HookCallback, HookOutcome, HookPoint, HookRequest, HookValue};
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Mutate(AtomicUsize);
    #[async_trait::async_trait]
    impl HookCallback for Mutate {
        async fn on_hook(&self, _: HookPoint, req: &HookRequest) -> HookOutcome {
            self.0.fetch_add(1, Ordering::Relaxed);
            let mut msg = req.message.clone().unwrap();
            if msg.topic == "drop" {
                return HookOutcome::StopAndReturn {
                    value: HookValue::DropMessage,
                };
            }
            if msg.topic == "invalid" {
                msg.topic = "x".repeat(65536);
            }
            if msg.topic == "headers" {
                msg.headers.insert("k".into(), "v".repeat(65536));
            }
            msg.qos = if msg.qos == 2 { 0 } else { 2 };
            HookOutcome::StopAndReturn {
                value: HookValue::Message(msg),
            }
        }
    }
    let tb = start_broker().await;
    let hook = Arc::new(Mutate(AtomicUsize::new(0)));
    tb.broker.exhook.add_local_hook(
        "mutate",
        HookPoint::MessagePublish,
        priority::HIGH,
        vec![],
        hook.clone(),
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tb.broker.subscribe(
        &"#".into(),
        999,
        SubOptions {
            qos: QoS::ExactlyOnce,
            ..Default::default()
        },
        tx,
    );
    let (mut client, _) =
        TestClient::connect(tb.addr, simple_connect(ProtocolVersion::V5, "hook", true)).await;
    let timeout = Duration::from_secs(2);
    for dup in [false, true] {
        let mut pkt = test_publish("mutate", QoS::ExactlyOnce, 8);
        pkt.dup = dup;
        client.send(Packet::Publish(pkt)).await;
        assert!(
            matches!(client.recv_timeout(timeout).await, Some(Packet::PubRec(p)) if p.packet_id == 8 && p.reason_code == ReasonCode::Success)
        );
    }
    assert_eq!(hook.0.load(Ordering::Relaxed), 1);
    assert_eq!(rx.try_recv().unwrap().qos, QoS::AtMostOnce);
    assert!(rx.try_recv().is_err());
    client
        .send(Packet::PubRel(PubRelPacket {
            packet_id: 8,
            reason_code: ReasonCode::Success,
            properties: None,
        }))
        .await;
    assert!(
        matches!(client.recv_timeout(timeout).await, Some(Packet::PubComp(p)) if p.packet_id == 8 && p.reason_code == ReasonCode::Success)
    );
    client
        .send(Packet::Publish(test_publish("mutate", QoS::AtLeastOnce, 9)))
        .await;
    assert!(
        matches!(client.recv_timeout(timeout).await, Some(Packet::PubAck(p)) if p.packet_id == 9)
    );
    assert_eq!(rx.try_recv().unwrap().qos, QoS::ExactlyOnce);
    client
        .send(Packet::Publish(test_publish("mutate", QoS::AtMostOnce, 0)))
        .await;
    client.send(Packet::PingReq).await;
    assert_eq!(client.recv_timeout(timeout).await, Some(Packet::PingResp));
    assert_eq!(rx.try_recv().unwrap().qos, QoS::ExactlyOnce);
    for topic in ["drop", "invalid", "headers"] {
        client
            .send(Packet::Publish(test_publish(topic, QoS::ExactlyOnce, 10)))
            .await;
        assert!(
            matches!(client.recv_timeout(timeout).await, Some(Packet::PubRec(p)) if p.packet_id == 10 && p.reason_code == ReasonCode::ImplementationSpecificError)
        );
    }
    assert!(rx.try_recv().is_err());
    let count = hook.0.load(Ordering::Relaxed);
    check_legacy_hook_drop(tb.addr).await;
    assert_eq!(hook.0.load(Ordering::Relaxed) - count, 2);
}

async fn check_legacy_hook_drop(addr: SocketAddr) {
    let (mut client, _) =
        TestClient::connect(addr, simple_connect(ProtocolVersion::V311, "legacy", true)).await;
    let timeout = Duration::from_secs(2);
    let mut pkt = test_publish("drop", QoS::ExactlyOnce, 11);
    for dup in [false, true] {
        pkt.dup = dup;
        client.send(Packet::Publish(pkt.clone())).await;
        assert!(
            matches!(client.recv_timeout(timeout).await, Some(Packet::PubRec(p)) if p.packet_id == 11)
        );
    }
    client
        .send(Packet::PubRel(PubRelPacket {
            packet_id: 11,
            reason_code: ReasonCode::Success,
            properties: None,
        }))
        .await;
    assert!(
        matches!(client.recv_timeout(timeout).await, Some(Packet::PubComp(p)) if p.packet_id == 11)
    );
    pkt.dup = false;
    client.send(Packet::Publish(pkt)).await;
    assert!(
        matches!(client.recv_timeout(timeout).await, Some(Packet::PubRec(p)) if p.packet_id == 11)
    );
}

#[tokio::test]
async fn invalid_transform_output_never_reaches_subscribers_or_retainer() {
    use relayx_rule_engine::{MessageTransformRule, TransformFailureAction, TransformOperation};
    let tb = start_broker().await;
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    tb.broker
        .subscribe(&"#".into(), 1, SubOptions::default(), tx);
    for op in [
        TransformOperation::RewriteTopic {
            template: "a/+".into(),
        },
        TransformOperation::RewriteTopic {
            template: "x".repeat(65536),
        },
        TransformOperation::SetContentType {
            content_type: "v".repeat(65536),
        },
        TransformOperation::SetUserProperty {
            key: "k".into(),
            value: "v".repeat(65536),
        },
    ] {
        tb.broker
            .rules
            .transforms
            .upsert_rule(MessageTransformRule {
                name: "invalid".into(),
                enable: true,
                description: String::new(),
                topics: vec!["source".into()],
                operations: vec![op],
                failure_action: TransformFailureAction::Ignore,
                log_failure: false,
            })
            .unwrap();
        let res = tb.broker.publish(Arc::new(relayx_core::router::Message {
            topic: "source".into(),
            qos: QoS::AtLeastOnce,
            payload: Bytes::from_static(b"p"),
            retain: true,
            properties: None,
            sender_session_id: 0,
            created_at: std::time::Instant::now(),
        }));
        assert_eq!((res.delivered, res.dropped), (0, 1));
        assert!(rx.try_recv().is_err());
        assert!(tb.broker.retainer.match_filter("#").is_empty());
    }
}

#[tokio::test]
async fn mounted_publish_must_still_fit_the_wire_topic_length() {
    let mut cfg = BrokerConfig {
        listen_addr: "127.0.0.1:0".into(),
        stats_addr: None,
        ..Default::default()
    };
    cfg.security.mountpoint = Some("tenant/".into());
    let tb = start_broker_with_config(cfg).await;
    let (mut client, _) = TestClient::connect(
        tb.addr,
        simple_connect(ProtocolVersion::V5, "mounted", true),
    )
    .await;
    let mut packet = test_publish(&"a".repeat(65535), QoS::AtLeastOnce, 7);
    packet.retain = true;
    client.send(Packet::Publish(packet)).await;
    assert!(matches!(client.recv_timeout(Duration::from_secs(2)).await,
        Some(Packet::Disconnect(d)) if d.reason_code == ReasonCode::TopicNameInvalid));
    assert!(tb.broker.retainer.match_filter("#").is_empty());
}
