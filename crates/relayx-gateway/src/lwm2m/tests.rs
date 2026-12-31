use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};
use crate::coap::{encode_uint, opt, CoapOption};
use relayx_proto::QoS;
use serde_json::json;
use tokio::sync::mpsc;

async fn recv_coap(sock: &UdpSocket) -> CoapPacket {
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    decode_packet(&buf[..n]).unwrap()
}

async fn register_test_device(addr: SocketAddr, ep: &str) -> (UdpSocket, String) {
    let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reg = CoapPacket {
        msg_type: CoapType::Confirmable,
        code: code::POST,
        message_id: 10,
        token: Bytes::from_static(&[0x01, 0x02]),
        options: vec![
            CoapOption {
                number: opt::URI_PATH,
                value: Bytes::from_static(b"rd"),
            },
            CoapOption {
                number: opt::URI_QUERY,
                value: Bytes::from(format!("ep={}", ep).into_bytes()),
            },
            CoapOption {
                number: opt::URI_QUERY,
                value: Bytes::from_static(b"lt=60"),
            },
            CoapOption {
                number: opt::URI_QUERY,
                value: Bytes::from_static(b"lwm2m=1.1"),
            },
        ],
        payload: Bytes::from_static(b"</1/0>,</3/0>,</3303/0>"),
    };
    device
        .send_to(&encode_packet(&reg).unwrap(), addr)
        .await
        .unwrap();
    let reg_ack = recv_coap(&device).await;
    assert_eq!(reg_ack.msg_type, CoapType::Acknowledgement);
    assert_eq!(reg_ack.code, code::CREATED);
    let loc_parts: Vec<String> = reg_ack
        .options
        .iter()
        .filter(|o| o.number == opt::LOCATION_PATH)
        .map(|o| String::from_utf8_lossy(&o.value).into_owned())
        .collect();
    assert_eq!(loc_parts.len(), 2);
    assert_eq!(loc_parts[0], "rd");
    (device, loc_parts[1].clone())
}

#[test]
fn test_parse_core_links() {
    let links = parse_core_links(b"</1/0>,</3/0>,</3303/0>;ct=11543");
    assert_eq!(links, vec!["/1/0", "/3/0", "/3303/0"]);
}

#[test]
fn test_lwm2m_endpoint_validation_blocks_wildcard_injection() {
    assert!(is_valid_endpoint_name("urn:imei:1234567890"));
    assert!(is_valid_endpoint_name("sensor-01_a.b"));
    assert!(!is_valid_endpoint_name(""));
    assert!(!is_valid_endpoint_name("+"));
    assert!(!is_valid_endpoint_name("#"));
    assert!(!is_valid_endpoint_name("dev+1"));
    assert!(!is_valid_endpoint_name("dev#1"));
    assert!(!is_valid_endpoint_name("dev/1"));
    assert!(!is_valid_endpoint_name("dev\0id"));
    assert!(!is_valid_endpoint_name("dev id"));
    assert!(!is_valid_endpoint_name("dev\nid"));
    assert!(!is_valid_endpoint_name(&"a".repeat(257)));
}

#[tokio::test]
async fn test_lwm2m_rejects_wildcard_ep_registration() {
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let (addr, _handle) = start_lwm2m_gateway(
        LwM2mConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats,
        clients.clone(),
        rx_shut,
    )
    .await
    .unwrap();

    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (mid, bad_ep) in [
        (1u16, "ep=+"),
        (2u16, "ep=#"),
        (3u16, "ep=victim/dn"),
        (4u16, "ep=bad ep"),
    ] {
        let pkt = CoapPacket {
            msg_type: CoapType::Confirmable,
            code: code::POST,
            message_id: mid,
            token: Bytes::from_static(&[0x01]),
            options: vec![
                CoapOption {
                    number: opt::URI_PATH,
                    value: Bytes::from_static(b"rd"),
                },
                CoapOption {
                    number: opt::URI_QUERY,
                    value: Bytes::from(bad_ep.as_bytes().to_vec()),
                },
            ],
            payload: Bytes::new(),
        };
        attacker
            .send_to(&encode_packet(&pkt).unwrap(), addr)
            .await
            .unwrap();
        let resp = recv_coap(&attacker).await;
        assert_eq!(resp.code, code::BAD_REQUEST, "must reject {}", bad_ep);
    }

    assert!(clients.is_empty());
    assert_eq!(bridge.subscription_count(), 0);
    let _ = tx_shut.send(true);
}

async fn spawn_test_lwm2m() -> (
    SocketAddr,
    Arc<InMemoryBridge>,
    Arc<DashMap<String, GatewayClientInfo>>,
    watch::Sender<bool>,
) {
    let bridge = InMemoryBridge::new();
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);
    let (addr, _handle) = start_lwm2m_gateway(
        LwM2mConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        Arc::new(GatewayStats::default()),
        clients.clone(),
        rx_shut,
    )
    .await
    .unwrap();
    (addr, bridge, clients, tx_shut)
}

fn publish_dn_json(bridge: &InMemoryBridge, topic: &str, body: Value) {
    bridge
        .publish(
            topic,
            Bytes::from(body.to_string().into_bytes()),
            QoS::AtMostOnce,
            false,
            "cloud",
        )
        .unwrap();
}

#[tokio::test]
async fn test_lwm2m_register_downlink_read_and_separate_write_loopback() {
    let (addr, bridge, _clients, tx_shut) = spawn_test_lwm2m().await;
    let (utx, mut urx) = mpsc::channel(32);
    bridge
        .subscribe(
            "lwm2m/urn:imei:990011/up/#",
            QoS::AtMostOnce,
            "app-sub",
            utx,
        )
        .unwrap();

    let (device, _loc_id) = register_test_device(addr, "urn:imei:990011").await;
    let reg_json: Value = serde_json::from_slice(&urx.recv().await.unwrap().payload).unwrap();
    assert_eq!(reg_json["objects"], json!(["/1/0", "/3/0", "/3303/0"]));

    publish_dn_json(
        &bridge,
        "lwm2m/urn:imei:990011/dn/read",
        json!({ "reqID": 42, "msgType": "read", "data": { "path": "/3/0/1" } }),
    );
    let read_req = recv_coap(&device).await;
    assert_eq!(read_req.code, code::GET);
    let read_resp = read_req.reply(
        CoapType::Acknowledgement,
        code::CONTENT,
        Bytes::from_static(b"RustEMQX-Sensor"),
    );
    device
        .send_to(&encode_packet(&read_resp).unwrap(), addr)
        .await
        .unwrap();
    let up_read: Value = serde_json::from_slice(&urx.recv().await.unwrap().payload).unwrap();
    assert_eq!(up_read["reqID"], 42);
    assert_eq!(up_read["data"]["value"], "RustEMQX-Sensor");

    publish_dn_json(
        &bridge,
        "lwm2m/urn:imei:990011/dn/write",
        json!({ "reqID": 43, "msgType": "write", "data": { "path": "/1/0/1", "value": "120" } }),
    );
    let write_req = recv_coap(&device).await;
    assert_eq!(write_req.code, code::PUT);
    let empty_ack = CoapPacket {
        msg_type: CoapType::Acknowledgement,
        code: code::EMPTY,
        message_id: write_req.message_id,
        token: Bytes::new(),
        options: Vec::new(),
        payload: Bytes::new(),
    };
    device
        .send_to(&encode_packet(&empty_ack).unwrap(), addr)
        .await
        .unwrap();
    let sep_resp = CoapPacket {
        msg_type: CoapType::Confirmable,
        code: code::CHANGED,
        message_id: 901,
        token: write_req.token,
        options: Vec::new(),
        payload: Bytes::new(),
    };
    device
        .send_to(&encode_packet(&sep_resp).unwrap(), addr)
        .await
        .unwrap();
    assert_eq!(recv_coap(&device).await.message_id, 901);
    let up_write: Value = serde_json::from_slice(&urx.recv().await.unwrap().payload).unwrap();
    assert_eq!(up_write["reqID"], 43);
    assert_eq!(up_write["data"]["code"], "2.04");
    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn test_lwm2m_observe_update_and_deregister_loopback() {
    let (addr, bridge, clients, tx_shut) = spawn_test_lwm2m().await;
    let (utx, mut urx) = mpsc::channel(32);
    bridge
        .subscribe(
            "lwm2m/urn:imei:990022/up/#",
            QoS::AtMostOnce,
            "app-sub",
            utx,
        )
        .unwrap();
    let (device, loc_id) = register_test_device(addr, "urn:imei:990022").await;
    let _ = urx.recv().await.unwrap();

    publish_dn_json(
        &bridge,
        "lwm2m/urn:imei:990022/dn/observe",
        json!({ "reqID": 44, "msgType": "observe", "data": { "path": "/3303/0/5700" } }),
    );
    let obs_req = recv_coap(&device).await;
    assert_eq!(obs_req.observe_value(), Some(0));

    let notify_pkt = CoapPacket {
        msg_type: CoapType::NonConfirmable,
        code: code::CONTENT,
        message_id: 902,
        token: obs_req.token,
        options: vec![CoapOption {
            number: opt::OBSERVE,
            value: encode_uint(1),
        }],
        payload: Bytes::from_static(b"24.7"),
    };
    device
        .send_to(&encode_packet(&notify_pkt).unwrap(), addr)
        .await
        .unwrap();
    let up_notify = urx.recv().await.unwrap();
    assert_eq!(up_notify.topic, "lwm2m/urn:imei:990022/up/notify");
    let notify_json: Value = serde_json::from_slice(&up_notify.payload).unwrap();
    assert_eq!(notify_json["data"]["value"], "24.7");

    let rd_opts = |extra_q: Option<&'static [u8]>| {
        let mut opts = vec![
            CoapOption {
                number: opt::URI_PATH,
                value: Bytes::from_static(b"rd"),
            },
            CoapOption {
                number: opt::URI_PATH,
                value: Bytes::from(loc_id.clone().into_bytes()),
            },
        ];
        if let Some(q) = extra_q {
            opts.push(CoapOption {
                number: opt::URI_QUERY,
                value: Bytes::from_static(q),
            });
        }
        opts
    };

    let upd = CoapPacket {
        msg_type: CoapType::Confirmable,
        code: code::POST,
        message_id: 11,
        token: Bytes::from_static(&[0x03]),
        options: rd_opts(Some(b"lt=90")),
        payload: Bytes::new(),
    };
    device
        .send_to(&encode_packet(&upd).unwrap(), addr)
        .await
        .unwrap();
    assert_eq!(recv_coap(&device).await.code, code::CHANGED);
    let _ = urx.recv().await.unwrap();

    let dereg = CoapPacket {
        msg_type: CoapType::Confirmable,
        code: code::DELETE,
        message_id: 12,
        token: Bytes::from_static(&[0x04]),
        options: rd_opts(None),
        payload: Bytes::new(),
    };
    device
        .send_to(&encode_packet(&dereg).unwrap(), addr)
        .await
        .unwrap();
    assert_eq!(recv_coap(&device).await.code, code::DELETED);
    assert!(clients.is_empty());
    let _ = tx_shut.send(true);
}

async fn rebind_device(addr: SocketAddr, location: String) -> UdpSocket {
    let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert_eq!(
        registration_request(&device, addr, &location, code::POST).await,
        code::CHANGED
    );
    device
}

async fn registration_request(
    device: &UdpSocket,
    addr: SocketAddr,
    location: &str,
    method: u8,
) -> u8 {
    let update = CoapPacket {
        msg_type: CoapType::Confirmable,
        code: method,
        message_id: 11,
        token: Bytes::from_static(b"update"),
        options: vec![
            CoapOption {
                number: opt::URI_PATH,
                value: Bytes::from_static(b"rd"),
            },
            CoapOption {
                number: opt::URI_PATH,
                value: Bytes::copy_from_slice(location.as_bytes()),
            },
        ],
        payload: Bytes::new(),
    };
    device
        .send_to(&encode_packet(&update).unwrap(), addr)
        .await
        .unwrap();
    recv_coap(device).await.code
}

#[tokio::test]
async fn locations_are_random_and_guessing_rd1_fails() {
    let (addr, _, clients, _shutdown) = spawn_test_lwm2m().await;
    let (device, first) = register_test_device(addr, "first").await;
    let (_, second) = register_test_device(addr, "second").await;
    assert_eq!(hex::decode(&first).unwrap().len(), 16);
    assert_eq!(hex::decode(&second).unwrap().len(), 16);
    assert_ne!(first, second);
    assert_eq!(
        registration_request(&device, addr, "rd1", code::DELETE).await,
        code::NOT_FOUND
    );
    assert_eq!(clients.len(), 2);
}

#[tokio::test]
async fn registration_ownership_and_authenticated_peer_migration() {
    let (addr, bridge, clients, _shutdown) = spawn_test_lwm2m().await;
    let (device, loc) = register_test_device(addr, "owner").await;
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert_eq!(
        registration_request(&other, addr, &loc, code::DELETE).await,
        code::UNAUTHORIZED
    );
    bridge.set_auth_validator(|_, _, _| false);
    assert_eq!(
        registration_request(&other, addr, &loc, code::POST).await,
        code::UNAUTHORIZED
    );
    assert_eq!(
        clients.get("owner").unwrap().peer_addr,
        device.local_addr().unwrap()
    );
    assert_eq!(
        registration_request(&device, addr, &loc, code::POST).await,
        code::CHANGED
    );
    bridge.set_auth_validator(|ep, _, _| ep == "owner");
    assert_eq!(
        registration_request(&other, addr, &loc, code::POST).await,
        code::CHANGED
    );
    assert_eq!(
        clients.get("owner").unwrap().peer_addr,
        other.local_addr().unwrap()
    );
    assert_eq!(
        registration_request(&device, addr, &loc, code::DELETE).await,
        code::UNAUTHORIZED
    );
    assert_eq!(
        registration_request(&other, addr, &loc, code::DELETE).await,
        code::DELETED
    );
    assert!(clients.is_empty());
}

#[tokio::test]
async fn cancel_observe_reuses_latest_token_and_retires_notification_correlation() {
    let (addr, bridge, _, _shutdown) = spawn_test_lwm2m().await;
    let (device, location) = register_test_device(addr, "sensor").await;
    let (tx, mut rx) = mpsc::channel(8);
    bridge
        .subscribe("lwm2m/sensor/up/+", QoS::AtMostOnce, "app", tx)
        .unwrap();
    let send = |op, id, path| {
        publish_dn_json(
            &bridge,
            "lwm2m/sensor/dn/cmd",
            json!({"msgType": op, "reqID": id, "path": path}),
        )
    };
    send("observe", 1, "/3303/0/5700");
    let old = recv_coap(&device).await;
    send("observe", 2, "3303/0/5700/");
    let current = recv_coap(&device).await;
    assert_eq!(current.observe_value(), Some(0));
    assert_ne!(current.token, old.token);
    let device = rebind_device(addr, location).await;
    assert_eq!(rx.recv().await.unwrap().topic, "lwm2m/sensor/up/update");
    let mut notification = current.reply(CoapType::NonConfirmable, code::CONTENT, Bytes::new());
    notification.options.push(CoapOption {
        number: opt::OBSERVE,
        value: encode_uint(1),
    });
    device
        .send_to(&encode_packet(&notification).unwrap(), addr)
        .await
        .unwrap();
    let data: Value = serde_json::from_slice(&rx.recv().await.unwrap().payload).unwrap();
    assert_eq!(data["reqID"], 2);

    send("cancel-observe", 3, "/3303/0/5700");
    let cancel = recv_coap(&device).await;
    assert_eq!(cancel.code, code::GET);
    assert_eq!(cancel.observe_value(), Some(1));
    assert_eq!(cancel.token, current.token);
    let ack = cancel.reply(CoapType::Acknowledgement, code::CONTENT, Bytes::new());
    device
        .send_to(&encode_packet(&ack).unwrap(), addr)
        .await
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let data: Value = serde_json::from_slice(&response.payload).unwrap();
    assert_eq!(data["reqID"], 3);
    assert_eq!(data["msgType"], "cancel-observe");

    // No retired token should resolve to an old observe command.
    for token in [old.token, current.token] {
        let late = CoapPacket {
            msg_type: CoapType::NonConfirmable,
            code: code::CONTENT,
            message_id: 990,
            token,
            options: vec![CoapOption {
                number: opt::OBSERVE,
                value: encode_uint(1),
            }],
            payload: Bytes::from_static(b"24.7"),
        };
        device
            .send_to(&encode_packet(&late).unwrap(), addr)
            .await
            .unwrap();
        let notify = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let data: Value = serde_json::from_slice(&notify.payload).unwrap();
        assert_eq!(data["msgType"], "notify");
        assert!(data.get("reqID").is_none());
    }
}

#[tokio::test]
async fn batch_expiry_preserves_only_live_commands_and_observe_tokens() {
    let bridge = InMemoryBridge::new();
    let ctx = LwM2mGatewayCtx {
        socket: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
        config: LwM2mConfig::default(),
        bridge: BridgeHandle::from_arc(bridge.clone()),
        stats: Arc::default(),
        guard: UdpPeerGuard::new(Default::default()),
        sessions_by_ep: Arc::default(),
        ep_by_loc: Arc::default(),
        ep_by_peer: Arc::default(),
        pending_by_mid: Arc::default(),
        pending_by_tok: Arc::default(),
        active_observes: Arc::default(),
        clients_registry: Arc::default(),
        next_mid: Arc::default(),
        next_tok: Arc::default(),
    };
    let mut devices = Vec::new();
    for ep in ["old-a", "old-b", "live"] {
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = device.local_addr().unwrap();
        devices.push(device);
        let pkt = CoapPacket {
            msg_type: CoapType::Confirmable,
            code: code::POST,
            message_id: 7,
            token: Bytes::new(),
            options: vec![CoapOption {
                number: opt::URI_QUERY,
                value: Bytes::from(format!("ep={ep}")),
            }],
            payload: Bytes::new(),
        };
        ctx.handle_register(&pkt, peer, CoapType::Acknowledgement)
            .await
            .unwrap();
        if ep != "live" {
            ctx.sessions_by_ep.get_mut(ep).unwrap().last_seen -= Duration::from_secs(600);
        }
        for id in 1..=3 {
            let cmd = PendingCommand {
                ep: ep.to_owned(),
                req_id: Value::Null,
                msg_type: "read".into(),
                path: "1".into(),
                token: Bytes::from(id.to_string()),
                is_observe: id == 3,
                message_id: id,
                created_at: if id == 1 {
                    Instant::now()
                } else {
                    Instant::now() - Duration::from_secs(20)
                },
            };
            if cmd.is_observe {
                ctx.active_observes
                    .insert(cmd.observe_key(), cmd.token.clone());
            }
            ctx.pending_by_mid.insert((peer, id), cmd.clone());
            ctx.pending_by_tok.insert((peer, cmd.token.clone()), cmd);
        }
    }
    ctx.reap_expired();
    let live = devices[2].local_addr().unwrap();
    assert_eq!(ctx.sessions_by_ep.len(), 1);
    assert_eq!(ctx.ep_by_loc.len(), 1);
    assert_eq!(ctx.ep_by_peer.len(), 1);
    assert_eq!(*ctx.ep_by_peer.get(&live).unwrap(), "live");
    assert_eq!(ctx.clients_registry.len(), 1);
    assert_eq!(bridge.client_count(), 1);
    assert_eq!(bridge.subscription_count(), 1);
    assert_eq!(ctx.stats.snapshot().connections_active, 1);
    assert_eq!(ctx.active_observes.len(), 1);
    assert!(ctx
        .active_observes
        .contains_key(&("live".into(), "1".into())));
    assert_eq!(ctx.pending_by_mid.len(), 1);
    assert!(ctx.pending_by_mid.contains_key(&(live, 1)));
    assert_eq!(ctx.pending_by_tok.len(), 2);
    for token in ["1", "3"] {
        assert!(ctx.pending_by_tok.contains_key(&(live, Bytes::from(token))));
    }
    ctx.shutdown_cleanup();
    assert!(ctx.sessions_by_ep.is_empty() && ctx.ep_by_loc.is_empty() && ctx.ep_by_peer.is_empty());
    assert!(ctx.pending_by_mid.is_empty() && ctx.pending_by_tok.is_empty());
    assert!(ctx.active_observes.is_empty() && ctx.clients_registry.is_empty());
    assert_eq!(bridge.client_count(), 0);
    assert_eq!(bridge.subscription_count(), 0);
}
