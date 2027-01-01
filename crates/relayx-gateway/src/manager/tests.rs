use super::*;
use crate::bridge::InMemoryBridge;
use bytes::Bytes;
#[cfg(all(feature = "quic", feature = "exproto", feature = "ocpp"))]
use {
    crate::coap::{self, CoapOption, CoapPacket, CoapType},
    crate::mqttsn::{self, MqttSnFlags, MqttSnPacket, MqttSnQoS, TopicIdType},
    crate::stomp::{self, StompFrame},
    bytes::BytesMut,
    std::time::Duration,
    tokio::io::{AsyncReadExt, AsyncWriteExt},
    tokio::net::{TcpStream, UdpSocket},
};

#[cfg(all(feature = "quic", feature = "exproto", feature = "ocpp"))]
struct StartedAddrs {
    sn_addr: SocketAddr,
    coap_addr: SocketAddr,
    stomp_addr: SocketAddr,
}

#[cfg(all(feature = "quic", feature = "exproto", feature = "ocpp"))]
async fn start_all_ten_gateways(mgr: &GatewayManager) -> StartedAddrs {
    let _ = mgr
        .start_quic(QuicConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let sn_addr = mgr
        .start_mqttsn(MqttSnConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let coap_addr = mgr
        .start_coap(CoapConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let stomp_addr = mgr
        .start_stomp(StompConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let _ = mgr
        .start_jt808(Jt808Config {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let _ = mgr
        .start_lwm2m(LwM2mConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let _ = mgr
        .start_exproto(ExProtoConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let _ = mgr
        .start_gbt32960(Gbt32960Config {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let _ = mgr
        .start_ocpp(OcppConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let _ = mgr
        .start_nats(NatsGatewayConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let _ = mgr
        .start_psk(crate::psk::PskGatewayConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    StartedAddrs {
        sn_addr,
        coap_addr,
        stomp_addr,
    }
}

#[cfg(all(feature = "quic", feature = "exproto", feature = "ocpp"))]
async fn setup_stomp_subscriber(stomp_addr: SocketAddr, dest: &str) -> (TcpStream, BytesMut) {
    let mut sock = TcpStream::connect(stomp_addr).await.unwrap();
    let mut buf = BytesMut::new();
    sock.write_all(&stomp::encode_frame(
        &StompFrame::new("CONNECT")
            .with_header("accept-version", "1.2")
            .with_header("client-id", "cross-stomp"),
    ))
    .await
    .unwrap();
    let _ = read_stomp(&mut sock, &mut buf).await;
    sock.write_all(&stomp::encode_frame(
        &StompFrame::new("SUBSCRIBE")
            .with_header("id", "s1")
            .with_header("destination", dest)
            .with_header("receipt", "r1"),
    ))
    .await
    .unwrap();
    let _ = read_stomp(&mut sock, &mut buf).await;
    (sock, buf)
}

#[cfg(all(feature = "quic", feature = "exproto", feature = "ocpp"))]
async fn setup_coap_observer(coap_addr: SocketAddr) -> UdpSocket {
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let obs = CoapPacket {
        msg_type: CoapType::Confirmable,
        code: coap::code::GET,
        message_id: 1,
        token: Bytes::from_static(&[0x55]),
        options: vec![
            CoapOption {
                number: coap::opt::OBSERVE,
                value: coap::encode_uint(0),
            },
            CoapOption {
                number: coap::opt::URI_PATH,
                value: Bytes::from_static(b"ps"),
            },
            CoapOption {
                number: coap::opt::URI_PATH,
                value: Bytes::from_static(b"iot"),
            },
            CoapOption {
                number: coap::opt::URI_PATH,
                value: Bytes::from_static(b"temp"),
            },
        ],
        payload: Bytes::new(),
    };
    cli.send_to(&coap::encode_packet(&obs).unwrap(), coap_addr)
        .await
        .unwrap();
    let mut ubuf = [0u8; 2048];
    let (n, _) = cli.recv_from(&mut ubuf).await.unwrap();
    assert_eq!(
        coap::decode_packet(&ubuf[..n]).unwrap().code,
        coap::code::CONTENT
    );
    cli
}

#[cfg(all(feature = "quic", feature = "exproto", feature = "ocpp"))]
async fn publish_via_mqttsn(sn_addr: SocketAddr, topic: &str, payload: &'static [u8]) {
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut ubuf = [0u8; 2048];
    cli.send_to(
        &mqttsn::encode_packet(&MqttSnPacket::Connect {
            flags: MqttSnFlags {
                clean_session: true,
                ..Default::default()
            },
            protocol_id: mqttsn::MQTTSN_PROTOCOL_ID,
            duration: 60,
            client_id: "cross-sn".into(),
        })
        .unwrap(),
        sn_addr,
    )
    .await
    .unwrap();
    let _ = cli.recv_from(&mut ubuf).await.unwrap();

    cli.send_to(
        &mqttsn::encode_packet(&MqttSnPacket::Register {
            topic_id: 0,
            msg_id: 1,
            topic_name: topic.into(),
        })
        .unwrap(),
        sn_addr,
    )
    .await
    .unwrap();
    let (n, _) = cli.recv_from(&mut ubuf).await.unwrap();
    let tid = match mqttsn::decode_packet(&ubuf[..n]).unwrap() {
        MqttSnPacket::RegAck { topic_id, .. } => topic_id,
        other => panic!("expected REGACK, got {:?}", other),
    };

    cli.send_to(
        &mqttsn::encode_packet(&MqttSnPacket::Publish {
            flags: MqttSnFlags {
                qos: MqttSnQoS::QoS0,
                topic_id_type: TopicIdType::Normal,
                ..Default::default()
            },
            topic_id: tid,
            msg_id: 0,
            data: Bytes::from_static(payload),
        })
        .unwrap(),
        sn_addr,
    )
    .await
    .unwrap();
}

#[cfg(all(feature = "quic", feature = "exproto", feature = "ocpp"))]
#[tokio::test]
async fn test_gateway_manager_cross_protocol_routing_and_lifecycle() {
    let bridge = InMemoryBridge::new();
    let mgr = GatewayManager::with_bridge(bridge);
    let addrs = start_all_ten_gateways(&mgr).await;

    let gws = mgr.list_gateways();
    assert_eq!(gws.len(), 11);
    assert!(gws.iter().all(|g| g.status == GatewayStatus::Running));
    for name in [
        "mqttsn", "quic", "lwm2m", "exproto", "gbt32960", "ocpp", "nats", "psk",
    ] {
        assert!(mgr.get_gateway(name).is_some());
    }
    assert!(mgr
        .start_coap(CoapConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        })
        .await
        .is_err());

    let (mut stomp_sock, mut stomp_buf) =
        setup_stomp_subscriber(addrs.stomp_addr, "iot/temp").await;
    let coap_cli = setup_coap_observer(addrs.coap_addr).await;
    publish_via_mqttsn(addrs.sn_addr, "iot/temp", b"28.9C").await;

    let stomp_msg = read_stomp(&mut stomp_sock, &mut stomp_buf).await;
    assert_eq!(stomp_msg.command, "MESSAGE");
    assert_eq!(stomp_msg.body, Bytes::from_static(b"28.9C"));

    let mut ubuf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), coap_cli.recv_from(&mut ubuf))
        .await
        .unwrap()
        .unwrap();
    let coap_notif = coap::decode_packet(&ubuf[..n]).unwrap();
    assert_eq!(coap_notif.payload, Bytes::from_static(b"28.9C"));
    assert_eq!(coap_notif.observe_value(), Some(1));

    assert!(mgr.list_clients(None).len() >= 3);
    assert_eq!(mgr.get_gateway("mqttsn").unwrap().messages_in, 1);
    assert_eq!(mgr.get_gateway("stomp").unwrap().messages_out, 1);
    assert_eq!(mgr.get_gateway("coap").unwrap().messages_out, 1);

    mgr.shutdown_all();
    assert!(mgr
        .list_gateways()
        .iter()
        .all(|g| g.status == GatewayStatus::Stopped));
}

#[test]
fn test_weak_bridge_has_zero_arc_cycle() {
    struct OwnerBridge {
        gateways: Arc<GatewayManager>,
        inner: Arc<InMemoryBridge>,
    }
    impl GatewayBridge for OwnerBridge {
        fn publish(
            &self,
            topic: &str,
            payload: Bytes,
            qos: relayx_proto::QoS,
            retain: bool,
            client_id: &str,
        ) -> Result<(), GatewayError> {
            self.inner.publish(topic, payload, qos, retain, client_id)
        }
        fn subscribe(
            &self,
            filter: &str,
            qos: relayx_proto::QoS,
            client_id: &str,
            tx: tokio::sync::mpsc::Sender<crate::bridge::GatewayMessage>,
        ) -> Result<(), GatewayError> {
            self.inner.subscribe(filter, qos, client_id, tx)
        }
        fn unsubscribe(&self, filter: &str, client_id: &str) -> Result<(), GatewayError> {
            self.inner.unsubscribe(filter, client_id)
        }
        fn register_client(&self, info: GatewayClientInfo) -> Result<(), GatewayError> {
            self.inner.register_client(info)
        }
        fn unregister_client(&self, client_id: &str) {
            self.inner.unregister_client(client_id)
        }
    }

    let owner = Arc::new(OwnerBridge {
        gateways: GatewayManager::new(),
        inner: InMemoryBridge::new(),
    });
    let weak_owner: Weak<dyn GatewayBridge> = Arc::downgrade(&owner) as Weak<dyn GatewayBridge>;
    owner.gateways.set_weak_bridge(weak_owner.clone());
    assert_eq!(Arc::strong_count(&owner), 1);
    drop(owner);
    assert!(weak_owner.upgrade().is_none());
}

#[cfg(all(feature = "quic", feature = "exproto", feature = "ocpp"))]
async fn read_stomp(sock: &mut TcpStream, rbuf: &mut BytesMut) -> StompFrame {
    loop {
        if let Some(f) = stomp::decode_frame(rbuf, stomp::DEFAULT_MAX_FRAME_SIZE).unwrap() {
            return f;
        }
        let n = tokio::time::timeout(Duration::from_secs(2), sock.read_buf(rbuf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
    }
}

#[cfg(not(all(feature = "quic", feature = "exproto", feature = "ocpp")))]
#[tokio::test]
async fn disabled_gateways_stay_unloaded() {
    let mgr = GatewayManager::with_bridge(InMemoryBridge::new());
    let check = |name: &str, error: GatewayError| {
        assert!(matches!(error, GatewayError::Protocol(message)
            if message.contains(&format!("requires the `{name}` feature of `relayx-gateway`"))));
        assert_eq!(
            mgr.get_gateway(name).unwrap().status,
            GatewayStatus::Unloaded
        );
    };

    #[cfg(not(feature = "quic"))]
    check(
        "quic",
        mgr.start_quic(QuicConfig::default()).await.unwrap_err(),
    );
    #[cfg(not(feature = "exproto"))]
    check(
        "exproto",
        mgr.start_exproto(ExProtoConfig::default())
            .await
            .unwrap_err(),
    );
    #[cfg(not(feature = "ocpp"))]
    check(
        "ocpp",
        mgr.start_ocpp(OcppConfig::default()).await.unwrap_err(),
    );
}
