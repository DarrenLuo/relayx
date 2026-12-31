use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};
use bytes::Bytes;
use relayx_proto::QoS;

async fn recv_sn(client: &UdpSocket) -> MqttSnPacket {
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    decode_packet(&buf[..n]).unwrap()
}

async fn send_recv_sn(client: &UdpSocket, addr: SocketAddr, pkt: &MqttSnPacket) -> MqttSnPacket {
    client
        .send_to(&encode_packet(pkt).unwrap(), addr)
        .await
        .unwrap();
    recv_sn(client).await
}

async fn connect_sn_client(addr: SocketAddr, client_id: &str) -> UdpSocket {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resp = send_recv_sn(
        &client,
        addr,
        &MqttSnPacket::Connect {
            flags: MqttSnFlags {
                clean_session: true,
                ..Default::default()
            },
            protocol_id: MQTTSN_PROTOCOL_ID,
            duration: 60,
            client_id: client_id.into(),
        },
    )
    .await;
    assert_eq!(
        resp,
        MqttSnPacket::ConnAck {
            return_code: ReturnCode::Accepted
        }
    );
    client
}

#[test]
fn test_codec_roundtrip_all_packets() {
    let packets = vec![
        MqttSnPacket::Advertise {
            gw_id: 7,
            duration: 900,
        },
        MqttSnPacket::SearchGw { radius: 1 },
        MqttSnPacket::GwInfo {
            gw_id: 7,
            gw_addr: Some(Bytes::from_static(&[127, 0, 0, 1])),
        },
        MqttSnPacket::Connect {
            flags: MqttSnFlags {
                clean_session: true,
                ..Default::default()
            },
            protocol_id: MQTTSN_PROTOCOL_ID,
            duration: 60,
            client_id: "sn-sensor-1".into(),
        },
        MqttSnPacket::ConnAck {
            return_code: ReturnCode::Accepted,
        },
        MqttSnPacket::Register {
            topic_id: 0,
            msg_id: 11,
            topic_name: "sensors/livingroom/temp".into(),
        },
        MqttSnPacket::RegAck {
            topic_id: 42,
            msg_id: 11,
            return_code: ReturnCode::Accepted,
        },
        MqttSnPacket::Publish {
            flags: MqttSnFlags {
                qos: MqttSnQoS::QoS1,
                retain: true,
                topic_id_type: TopicIdType::Normal,
                ..Default::default()
            },
            topic_id: 42,
            msg_id: 12,
            data: Bytes::from(vec![b'x'; 400]),
        },
        MqttSnPacket::PubAck {
            topic_id: 42,
            msg_id: 12,
            return_code: ReturnCode::Accepted,
        },
        MqttSnPacket::Subscribe {
            flags: MqttSnFlags {
                qos: MqttSnQoS::QoS1,
                topic_id_type: TopicIdType::Normal,
                ..Default::default()
            },
            msg_id: 13,
            topic: TopicSelector::Name("sensors/#".into()),
        },
        MqttSnPacket::SubAck {
            flags: MqttSnFlags {
                qos: MqttSnQoS::QoS1,
                ..Default::default()
            },
            topic_id: 0,
            msg_id: 13,
            return_code: ReturnCode::Accepted,
        },
        MqttSnPacket::Unsubscribe {
            flags: MqttSnFlags {
                topic_id_type: TopicIdType::Normal,
                ..Default::default()
            },
            msg_id: 14,
            topic: TopicSelector::Name("sensors/#".into()),
        },
        MqttSnPacket::UnsubAck { msg_id: 14 },
        MqttSnPacket::PingReq {
            client_id: Some("sn-sensor-1".into()),
        },
        MqttSnPacket::PingResp,
        MqttSnPacket::Disconnect { duration: Some(30) },
    ];

    for pkt in packets {
        let encoded = encode_packet(&pkt).unwrap();
        assert_eq!(decode_packet(&encoded).unwrap(), pkt);
    }
}

#[test]
fn test_malformed_inputs_never_panic() {
    assert!(decode_packet(&[]).is_err());
    assert!(decode_packet(&[0x01]).is_err());
    assert!(decode_packet(&[0x01, 0x00, 0x03, 0x04]).is_err());
    assert!(decode_packet(&[0x10, 0x04, 0x00]).is_err());
    assert!(decode_packet(&[0x02, 0xFF]).is_err());
}

async fn spawn_test_mqttsn() -> (SocketAddr, Arc<InMemoryBridge>, watch::Sender<bool>) {
    let bridge = InMemoryBridge::new();
    let (tx_shut, rx_shut) = watch::channel(false);
    let (addr, _handle) = start_mqttsn_gateway(
        MqttSnConfig {
            listen_addr: "127.0.0.1:0".into(),
            gateway_id: 3,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        Arc::new(GatewayStats::default()),
        Arc::new(DashMap::new()),
        rx_shut,
    )
    .await
    .unwrap();
    (addr, bridge, tx_shut)
}

#[tokio::test]
async fn test_mqttsn_discovery_register_and_uplink_publish_loopback() {
    let (addr, bridge, tx_shut) = spawn_test_mqttsn().await;
    let client = connect_sn_client(addr, "sn-dev-1").await;
    assert_eq!(
        send_recv_sn(&client, addr, &MqttSnPacket::SearchGw { radius: 1 }).await,
        MqttSnPacket::GwInfo {
            gw_id: 3,
            gw_addr: None
        }
    );

    let assigned_tid = match send_recv_sn(
        &client,
        addr,
        &MqttSnPacket::Register {
            topic_id: 0,
            msg_id: 2,
            topic_name: "telemetry/t1".into(),
        },
    )
    .await
    {
        MqttSnPacket::RegAck {
            topic_id,
            msg_id: 2,
            return_code: ReturnCode::Accepted,
        } => topic_id,
        other => panic!("unexpected {:?}", other),
    };
    assert!(assigned_tid > 0);

    let (btx, mut brx) = mpsc::channel(16);
    bridge
        .subscribe("telemetry/t1", QoS::AtLeastOnce, "mqtt-observer", btx)
        .unwrap();
    let puback = send_recv_sn(
        &client,
        addr,
        &MqttSnPacket::Publish {
            flags: MqttSnFlags {
                qos: MqttSnQoS::QoS1,
                topic_id_type: TopicIdType::Normal,
                ..Default::default()
            },
            topic_id: assigned_tid,
            msg_id: 3,
            data: Bytes::from_static(b"23.5C"),
        },
    )
    .await;
    assert_eq!(
        puback,
        MqttSnPacket::PubAck {
            topic_id: assigned_tid,
            msg_id: 3,
            return_code: ReturnCode::Accepted,
        }
    );
    assert_eq!(
        brx.recv().await.unwrap().payload,
        Bytes::from_static(b"23.5C")
    );
    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn test_mqttsn_subscribe_and_downlink_delivery_loopback() {
    let (addr, bridge, tx_shut) = spawn_test_mqttsn().await;
    let client = connect_sn_client(addr, "sn-dev-sub").await;
    match send_recv_sn(
        &client,
        addr,
        &MqttSnPacket::Subscribe {
            flags: MqttSnFlags {
                qos: MqttSnQoS::QoS1,
                topic_id_type: TopicIdType::Normal,
                ..Default::default()
            },
            msg_id: 1,
            topic: TopicSelector::Name("alerts/+".into()),
        },
    )
    .await
    {
        MqttSnPacket::SubAck {
            msg_id: 1,
            return_code: ReturnCode::Accepted,
            ..
        } => {}
        other => panic!("unexpected {:?}", other),
    }

    bridge
        .publish(
            "alerts/fire",
            Bytes::from_static(b"HOT"),
            QoS::AtMostOnce,
            false,
            "core",
        )
        .unwrap();
    let reg_tid = match recv_sn(&client).await {
        MqttSnPacket::Register {
            topic_id,
            topic_name,
            ..
        } => {
            assert_eq!(topic_name, "alerts/fire");
            topic_id
        }
        other => panic!("expected server REGISTER, got {:?}", other),
    };
    match recv_sn(&client).await {
        MqttSnPacket::Publish { topic_id, data, .. } => {
            assert_eq!(topic_id, reg_tid);
            assert_eq!(data, Bytes::from_static(b"HOT"));
        }
        other => panic!("expected PUBLISH, got {:?}", other),
    }
    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn test_mqttsn_unsub_ping_disconnect_and_qos3_short_topic_loopback() {
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let (addr, _handle) = start_mqttsn_gateway(
        MqttSnConfig {
            listen_addr: "127.0.0.1:0".into(),
            gateway_id: 3,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats,
        clients,
        rx_shut,
    )
    .await
    .unwrap();

    let client = connect_sn_client(addr, "sn-dev-2").await;
    assert_eq!(
        send_recv_sn(
            &client,
            addr,
            &MqttSnPacket::Unsubscribe {
                flags: MqttSnFlags {
                    topic_id_type: TopicIdType::Normal,
                    ..Default::default()
                },
                msg_id: 4,
                topic: TopicSelector::Name("alerts/+".into()),
            },
        )
        .await,
        MqttSnPacket::UnsubAck { msg_id: 4 }
    );
    assert_eq!(
        send_recv_sn(&client, addr, &MqttSnPacket::PingReq { client_id: None }).await,
        MqttSnPacket::PingResp
    );
    assert_eq!(
        send_recv_sn(&client, addr, &MqttSnPacket::Disconnect { duration: None }).await,
        MqttSnPacket::Disconnect { duration: None }
    );

    let (stx, mut srx) = mpsc::channel(8);
    bridge
        .subscribe("ab", QoS::AtMostOnce, "short-sub", stx)
        .unwrap();
    let qos3_cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let qos3_pkt = encode_packet(&MqttSnPacket::Publish {
        flags: MqttSnFlags {
            qos: MqttSnQoS::QoSNeg1,
            topic_id_type: TopicIdType::Short,
            ..Default::default()
        },
        topic_id: u16::from_be_bytes(*b"ab"),
        msg_id: 0,
        data: Bytes::from_static(b"fire-and-forget"),
    })
    .unwrap();
    qos3_cli.send_to(&qos3_pkt, addr).await.unwrap();
    let got_short = tokio::time::timeout(Duration::from_secs(2), srx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_short.topic, "ab");
    assert_eq!(got_short.payload, Bytes::from_static(b"fire-and-forget"));
    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn qos2_uplink_retries_rejections_and_deduplicates_until_release() {
    let stats = Arc::new(GatewayStats::default());
    let bridge = Arc::new(crate::stomp::tests::RejectingBridge {
        prefix: "no",
        ..Default::default()
    });
    let (_shutdown, rx) = watch::channel(false);
    let (addr, _) = start_mqttsn_gateway(
        MqttSnConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge),
        stats.clone(),
        Arc::default(),
        rx,
    )
    .await
    .unwrap();
    let sock = connect_sn_client(addr, "qos2-up").await;
    let publish = |topic, dup| MqttSnPacket::Publish {
        flags: MqttSnFlags {
            dup,
            qos: MqttSnQoS::QoS2,
            topic_id_type: TopicIdType::Short,
            ..Default::default()
        },
        topic_id: u16::from_be_bytes(topic),
        msg_id: 7,
        data: Bytes::new(),
    };
    sock.send_to(&encode_packet(&publish(*b"no", false)).unwrap(), addr)
        .await
        .unwrap();
    assert_eq!(
        send_recv_sn(&sock, addr, &MqttSnPacket::PingReq { client_id: None }).await,
        MqttSnPacket::PingResp
    );
    assert_eq!(stats.errors.load(Ordering::Relaxed), 1);
    for expected in [1, 2] {
        for dup in [false, true] {
            assert_eq!(
                send_recv_sn(&sock, addr, &publish(*b"ok", dup)).await,
                MqttSnPacket::PubRec { msg_id: 7 }
            );
            assert_eq!(stats.messages_in.load(Ordering::Relaxed), expected);
        }
        assert_eq!(
            send_recv_sn(&sock, addr, &MqttSnPacket::PubRel { msg_id: 7 }).await,
            MqttSnPacket::PubComp { msg_id: 7 }
        );
    }
    for topic in ["bad/\0", "bad/#", "+"] {
        let reg = MqttSnPacket::Register {
            topic_id: 0,
            msg_id: 8,
            topic_name: topic.into(),
        };
        assert!(matches!(
            send_recv_sn(&sock, addr, &reg).await,
            MqttSnPacket::RegAck {
                return_code: ReturnCode::RejectedInvalidTopicId,
                ..
            }
        ));
    }
}

#[tokio::test]
async fn qos2_downlink_releases_until_pubcomp() {
    let (addr, bridge, _shutdown) = spawn_test_mqttsn().await;
    let sock = connect_sn_client(addr, "qos2-down").await;
    let sub = MqttSnPacket::Subscribe {
        flags: MqttSnFlags {
            qos: MqttSnQoS::QoS2,
            ..Default::default()
        },
        msg_id: 9,
        topic: TopicSelector::Name("dn".into()),
    };
    assert!(matches!(
        send_recv_sn(&sock, addr, &sub).await,
        MqttSnPacket::SubAck {
            return_code: ReturnCode::Accepted,
            ..
        }
    ));
    bridge
        .publish("dn", Bytes::new(), QoS::ExactlyOnce, false, "src")
        .unwrap();
    let MqttSnPacket::Publish { msg_id, flags, .. } = recv_sn(&sock).await else {
        panic!()
    };
    assert_eq!(flags.qos, MqttSnQoS::QoS2);
    assert_ne!(msg_id, 0);
    let rec = MqttSnPacket::PubRec { msg_id };
    for _ in 0..2 {
        assert_eq!(
            send_recv_sn(&sock, addr, &rec).await,
            MqttSnPacket::PubRel { msg_id }
        );
    }
    for pkt in [MqttSnPacket::PubComp { msg_id }, rec] {
        sock.send_to(&encode_packet(&pkt).unwrap(), addr)
            .await
            .unwrap();
    }
    assert_eq!(
        send_recv_sn(&sock, addr, &MqttSnPacket::PingReq { client_id: None }).await,
        MqttSnPacket::PingResp
    );
}

#[tokio::test]
async fn registered_topics_are_bounded_and_existing_ids_remain_usable() {
    let (tx, _rx) = mpsc::channel(1);
    let mut session = MqttSnSession {
        client_id: "test".into(),
        peer_addr: "127.0.0.1:1".parse().unwrap(),
        keepalive_secs: 10,
        last_seen: Instant::now(),
        id_to_topic: HashMap::new(),
        topic_to_id: HashMap::new(),
        next_topic_id: 1,
        next_msg_id: 1,
        inbound_qos2: HashSet::new(),
        outbound_qos2: HashSet::new(),
        tx,
        delivery_task: tokio::spawn(async {}),
    };
    assert_eq!(session.register_topic(""), None);
    for i in 0..MAX_REGISTERED_TOPICS {
        assert_eq!(
            session.register_topic(&format!("t/{i}")),
            Some(i as u16 + 1)
        );
    }
    assert_eq!(session.register_topic("overflow"), None);
    assert_eq!(session.register_topic("t/0"), Some(1));
    assert_eq!(session.id_to_topic.len(), MAX_REGISTERED_TOPICS);
}

#[test]
fn outbound_ids_wrap_and_make_progress_after_exhaustion() {
    let mut next = u16::MAX;
    let mut outstanding = (1..=u16::MAX).collect();
    assert_eq!(
        crate::bridge::allocate_packet_id(&mut next, &mut outstanding),
        u16::MAX
    );
    assert_eq!(outstanding.len(), usize::from(u16::MAX) - 1);
    assert_eq!(next, 1);
    outstanding.remove(&2);
    assert_eq!(
        crate::bridge::allocate_packet_id(&mut next, &mut outstanding),
        2
    );
}

#[tokio::test]
async fn connectionless_qos_neg1_requires_bridge_authentication() {
    for (enabled, allowed) in [(true, false), (true, true), (false, true)] {
        let bridge = InMemoryBridge::new();
        let stats = Arc::new(GatewayStats::default());
        let (shutdown, rx) = watch::channel(false);
        let (addr, task) = start_mqttsn_gateway(
            MqttSnConfig {
                listen_addr: "127.0.0.1:0".into(),
                enable_qos3: enabled,
                ..Default::default()
            },
            BridgeHandle::from_arc(bridge.clone()),
            stats.clone(),
            Arc::default(),
            rx,
        )
        .await
        .unwrap();
        let (auth, mut calls) = mpsc::unbounded_channel();
        bridge.set_auth_validator(move |cid, username, password| {
            assert!(username.is_none() && password.is_none());
            auth.send(cid.to_owned()).unwrap();
            allowed
        });
        let (tx, mut messages) = mpsc::channel(1);
        bridge
            .subscribe("ab", QoS::AtMostOnce, "listener", tx)
            .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for name in [*b"+#", *b"ab"] {
            let pkt = MqttSnPacket::Publish {
                flags: MqttSnFlags {
                    qos: MqttSnQoS::QoSNeg1,
                    topic_id_type: TopicIdType::Short,
                    ..Default::default()
                },
                topic_id: u16::from_be_bytes(name),
                msg_id: 0,
                data: Bytes::from_static(b"data"),
            };
            client
                .send_to(&encode_packet(&pkt).unwrap(), addr)
                .await
                .unwrap();
        }
        // The receive loop processes prior publishes before replying to PING.
        assert_eq!(
            send_recv_sn(&client, addr, &MqttSnPacket::PingReq { client_id: None }).await,
            MqttSnPacket::PingResp
        );
        if enabled {
            assert_eq!(
                calls.try_recv().unwrap(),
                format!("mqttsn_qos3_{}", client.local_addr().unwrap())
            );
        }
        assert!(calls.try_recv().is_err());
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.messages_in, u64::from(enabled && allowed));
        assert_eq!(snapshot.errors, u64::from(enabled && !allowed));
        assert_eq!(messages.try_recv().is_ok(), enabled && allowed);
        shutdown.send(true).unwrap();
        task.await.unwrap();
    }
}
