use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};
use tokio::io::AsyncReadExt;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

type TestWs =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn next_text_frame(ws: &mut TestWs) -> OcppFrame {
    let raw = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let WsMessage::Text(txt) = raw else {
        panic!("expected Text frame, got {:?}", raw);
    };
    decode_ocpp_frame(txt.as_str()).unwrap()
}

async fn connect_ocpp(addr: SocketAddr, cp_id: &str, proto: &str) -> (TestWs, String) {
    let mut req = format!("ws://{}/ocpp/{}", addr, cp_id)
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("Sec-WebSocket-Protocol", proto.parse().unwrap());
    let (ws, resp) = tokio_tungstenite::connect_async(req).await.unwrap();
    let negotiated = resp
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    (ws, negotiated)
}

#[test]
fn test_ocpp_codec_and_charge_point_id_validation() {
    assert_eq!(
        extract_charge_point_id("/ocpp/CP-EV-001").as_deref(),
        Some("CP-EV-001")
    );
    assert!(extract_charge_point_id("/ocpp/").is_none());
    assert!(extract_charge_point_id("/ocpp/bad+id").is_none());
    assert!(extract_charge_point_id("/ocpp/bad#id").is_none());
    assert!(extract_charge_point_id("/ocpp/a/b").is_none());
    assert!(extract_charge_point_id("/ocpp/..").is_none());
    assert!(extract_charge_point_id("/other/CP1").is_none());

    let call = OcppFrame::Call {
        unique_id: "uid-1".into(),
        action: "BootNotification".into(),
        payload: json!({ "chargePointVendor": "RustEV" }),
    };
    assert_eq!(
        decode_ocpp_frame(&encode_ocpp_frame(&call).unwrap()).unwrap(),
        call
    );

    let res = OcppFrame::CallResult {
        unique_id: "uid-1".into(),
        payload: json!({ "status": "Accepted" }),
    };
    assert_eq!(
        decode_ocpp_frame(&encode_ocpp_frame(&res).unwrap()).unwrap(),
        res
    );

    let err = OcppFrame::CallError {
        unique_id: "uid-2".into(),
        error_code: "NotImplemented".into(),
        error_description: "unknown".into(),
        error_details: json!({}),
    };
    assert_eq!(
        decode_ocpp_frame(&encode_ocpp_frame(&err).unwrap()).unwrap(),
        err
    );

    assert!(decode_ocpp_frame("not-json").is_err());
    assert!(decode_ocpp_frame("[9, \"id\", {}]").is_err());
    assert!(decode_ocpp_frame("[2, \"id\", \"bad+action\", {}]").is_err());
    assert_eq!(format_utc_rfc3339(1_767_225_600), "2026-01-01T00:00:00Z");

    assert_eq!(
        parse_csms_reply_topic("ocpp/", "CP-1", "ocpp/cp/CP-1/dn/reply/uid-7"),
        Some("uid-7")
    );
    assert!(parse_csms_reply_topic("ocpp/", "CP-1", "ocpp/cp/CP-1/dn/Reset").is_none());
}

#[tokio::test]
async fn test_ocpp_websocket_uplink_and_downlink_remote_start_loopback() {
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let (addr, _handle) = start_ocpp_gateway(
        OcppConfig {
            listen_addr: "127.0.0.1:0".into(),
            heartbeat_interval_secs: 45,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats,
        clients.clone(),
        rx_shut,
    )
    .await
    .unwrap();

    let (utx, mut urx) = mpsc::channel(32);
    bridge
        .subscribe("ocpp/cp/CP-EV-001/up/#", QoS::AtMostOnce, "csms", utx)
        .unwrap();

    let bad_req = format!("ws://{}/ocpp/bad+cp", addr)
        .into_client_request()
        .unwrap();
    assert!(tokio_tungstenite::connect_async(bad_req).await.is_err());

    let (mut ws, proto) = connect_ocpp(addr, "CP-EV-001", "ocpp1.6").await;
    assert_eq!(proto, "ocpp1.6");
    assert!(clients.contains_key("CP-EV-001"));

    let boot = encode_ocpp_frame(&OcppFrame::Call {
        unique_id: "m1".into(),
        action: "BootNotification".into(),
        payload: json!({ "chargePointVendor": "RustCharger" }),
    })
    .unwrap();
    ws.send(WsMessage::Text(boot.into())).await.unwrap();
    match next_text_frame(&mut ws).await {
        OcppFrame::CallResult { unique_id, payload } => {
            assert_eq!(unique_id, "m1");
            assert_eq!(payload["status"], "Accepted");
            assert_eq!(payload["interval"], 45);
        }
        other => panic!("expected CallResult, got {:?}", other),
    }
    let up_boot = tokio::time::timeout(Duration::from_secs(2), urx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(up_boot.topic, "ocpp/cp/CP-EV-001/up/BootNotification");

    bridge
        .publish(
            "ocpp/cp/CP-EV-001/dn/RemoteStartTransaction",
            Bytes::from(
                json!({
                    "unique_id": "cmd-99",
                    "payload": { "idTag": "RFID-7788", "connectorId": 1 }
                })
                .to_string()
                .into_bytes(),
            ),
            QoS::AtMostOnce,
            false,
            "csms",
        )
        .unwrap();
    match next_text_frame(&mut ws).await {
        OcppFrame::Call {
            unique_id,
            action,
            payload,
        } => {
            assert_eq!(unique_id, "cmd-99");
            assert_eq!(action, "RemoteStartTransaction");
            assert_eq!(payload["idTag"], "RFID-7788");
        }
        other => panic!("expected Call, got {:?}", other),
    }

    let cp_reply = encode_ocpp_frame(&OcppFrame::CallResult {
        unique_id: "cmd-99".into(),
        payload: json!({ "status": "Accepted" }),
    })
    .unwrap();
    ws.send(WsMessage::Text(cp_reply.into())).await.unwrap();
    let up_reply = tokio::time::timeout(Duration::from_secs(2), urx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(up_reply.topic, "ocpp/cp/CP-EV-001/up/reply");
    let reply_json: Value = serde_json::from_slice(&up_reply.payload).unwrap();
    assert_eq!(reply_json["unique_id"], "cmd-99");

    let _ = ws.close(None).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(clients.is_empty());
    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn test_ocpp201_negotiation_and_async_csms_reply_correlation() {
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let (addr, _handle) = start_ocpp_gateway(
        OcppConfig {
            listen_addr: "127.0.0.1:0".into(),
            csms_reply_timeout_ms: 120,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats,
        clients.clone(),
        rx_shut,
    )
    .await
    .unwrap();

    let (utx, mut urx) = mpsc::channel(16);
    bridge
        .subscribe("ocpp/cp/CP-201/up/#", QoS::AtMostOnce, "csms", utx)
        .unwrap();

    let (mut ws, proto) = connect_ocpp(addr, "CP-201", "ocpp2.0.1, ocpp1.6").await;
    assert_eq!(proto, OCPP201_SUBPROTOCOL);

    // 1. Custom CSMS async reply overrides default CALLRESULT for TransactionEvent
    let tx_event = encode_ocpp_frame(&OcppFrame::Call {
        unique_id: "tx-1".into(),
        action: "TransactionEvent".into(),
        payload: json!({ "eventType": "Started", "seqNo": 0 }),
    })
    .unwrap();
    ws.send(WsMessage::Text(tx_event.into())).await.unwrap();
    let up = tokio::time::timeout(Duration::from_secs(2), urx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(up.topic, "ocpp/cp/CP-201/up/TransactionEvent");
    let up_json: Value = serde_json::from_slice(&up.payload).unwrap();
    assert_eq!(up_json["protocol"], "ocpp2.0.1");

    bridge
        .publish(
            "ocpp/cp/CP-201/dn/reply/tx-1",
            Bytes::from(
                json!({ "payload": { "totalCost": 12.5, "chargingPriority": 1 } })
                    .to_string()
                    .into_bytes(),
            ),
            QoS::AtMostOnce,
            false,
            "csms",
        )
        .unwrap();
    match next_text_frame(&mut ws).await {
        OcppFrame::CallResult { unique_id, payload } => {
            assert_eq!(unique_id, "tx-1");
            assert_eq!(payload["totalCost"], 12.5);
        }
        other => panic!("expected CSMS CallResult, got {:?}", other),
    }

    // 2. When CSMS does not reply before timeout, fallback emits OCPP 2.0.1 default Authorize
    let auth_call = encode_ocpp_frame(&OcppFrame::Call {
        unique_id: "auth-2".into(),
        action: "Authorize".into(),
        payload: json!({ "idToken": { "idToken": "TAG-1", "type": "ISO14443" } }),
    })
    .unwrap();
    ws.send(WsMessage::Text(auth_call.into())).await.unwrap();
    match next_text_frame(&mut ws).await {
        OcppFrame::CallResult { unique_id, payload } => {
            assert_eq!(unique_id, "auth-2");
            assert_eq!(payload["idTokenInfo"]["status"], "Accepted");
        }
        other => panic!("expected fallback OCPP 2.0.1 CallResult, got {:?}", other),
    }

    let _ = ws.close(None).await;
    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn test_ocpp_pre_upgrade_401_and_handshake_shutdown_cancellation() {
    let bridge = InMemoryBridge::new();
    bridge
        .set_auth_validator(|_cid, user, pass| user == Some("ev-user") && pass == Some(b"secret"));
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let (addr, gw_handle) = start_ocpp_gateway(
        OcppConfig {
            listen_addr: "127.0.0.1:0".into(),
            idle_timeout_secs: 5,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge),
        stats,
        clients.clone(),
        rx_shut,
    )
    .await
    .unwrap();

    let unauth_req = format!("ws://{}/ocpp/CP-AUTH-1", addr)
        .into_client_request()
        .unwrap();
    match tokio_tungstenite::connect_async(unauth_req).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        other => panic!("expected HTTP 401 before upgrade, got {:?}", other),
    }
    assert!(clients.is_empty());

    let mut stalled = TcpStream::connect(addr).await.unwrap();
    let _ = tx_shut.send(true);
    tokio::time::timeout(Duration::from_secs(2), gw_handle)
        .await
        .expect("gateway must shut down promptly despite stalled handshake socket")
        .unwrap();

    let mut buf = [0u8; 16];
    match tokio::time::timeout(Duration::from_secs(2), stalled.read(&mut buf))
        .await
        .expect("stalled handshake socket must close promptly on shutdown")
    {
        Ok(0) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!(
            "stalled handshake socket must be closed on shutdown, got {:?}",
            other
        ),
    }
}
