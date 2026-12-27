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
