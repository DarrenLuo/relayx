use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};

const VALID_VIN: &str = "LGBH52E09HY123456";

async fn read_one_frame(stream: &mut TcpStream, buf: &mut BytesMut) -> Gbt32960Frame {
    let mut tmp = [0u8; 1024];
    loop {
        if let DecodeStatus::Complete(frame) = decode_frame(buf, MAX_PAYLOAD_LEN).unwrap() {
            return frame;
        }
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "unexpected EOF waiting for GB/T 32960 frame");
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn sample_full_telemetry_payload() -> Vec<u8> {
    let mut p = vec![26, 12, 26, 10, 15, 30];
    // 0x01 Whole-vehicle (20 bytes): started, uncharged, EV, 65.5 km/h, 12345.6 km,
    // 380.5 V, -15.0 A (raw 9850), SOC 82%, DC-DC working, gear 0x2E, 5000 kOhm, 40% accel, 0% brake
    p.push(UNIT_VEHICLE);
    p.extend_from_slice(&[1, 3, 1]);
    p.extend_from_slice(&655u16.to_be_bytes());
    p.extend_from_slice(&123_456u32.to_be_bytes());
    p.extend_from_slice(&3805u16.to_be_bytes());
    p.extend_from_slice(&9850u16.to_be_bytes());
    p.extend_from_slice(&[82, 1, 0x2E]);
    p.extend_from_slice(&5000u16.to_be_bytes());
    p.extend_from_slice(&[40, 0]);
    // 0x02 Drive motor (count=1, 12 bytes): seq=1, consuming, ctrl=55C(95), 3200rpm(23200),
    // torque=125.0Nm(21250), motor=68C(108), 380.0V(3800), 42.5A(10425)
    p.extend_from_slice(&[UNIT_DRIVE_MOTOR, 1, 1, 1, 95]);
    p.extend_from_slice(&23_200u16.to_be_bytes());
    p.extend_from_slice(&21_250u16.to_be_bytes());
    p.push(108);
    p.extend_from_slice(&3800u16.to_be_bytes());
    p.extend_from_slice(&10_425u16.to_be_bytes());
    // 0x05 Location (9 bytes): valid, South + West (0x06), lon -122.4194, lat -37.7749
    p.extend_from_slice(&[UNIT_LOCATION, 0x06]);
    p.extend_from_slice(&122_419_400u32.to_be_bytes());
    p.extend_from_slice(&37_774_900u32.to_be_bytes());
    // 0x06 Extremum (14 bytes): max 4.185V, min 4.120V, max 36C(76), min 24C(64)
    p.extend_from_slice(&[UNIT_EXTREMUM, 1, 12]);
    p.extend_from_slice(&4185u16.to_be_bytes());
    p.extend_from_slice(&[1, 3]);
    p.extend_from_slice(&4120u16.to_be_bytes());
    p.extend_from_slice(&[1, 4, 76, 1, 2, 64]);
    // 0x07 Alarm: level=2, flags=0x0000_0005, 1 ESS fault, 0 motor, 0 engine, 1 other fault
    p.extend_from_slice(&[UNIT_ALARM, 2]);
    p.extend_from_slice(&0x0000_0005u32.to_be_bytes());
    p.push(1);
    p.extend_from_slice(&0x1001u32.to_be_bytes());
    p.extend_from_slice(&[0, 0, 1]);
    p.extend_from_slice(&0x2002u32.to_be_bytes());
    p
}

async fn spawn_test_gbt_gateway() -> (
    SocketAddr,
    Arc<InMemoryBridge>,
    Arc<DashMap<String, GatewayClientInfo>>,
    watch::Sender<bool>,
) {
    let bridge = InMemoryBridge::new();
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::new());
    let (tx_shut, rx_shut) = watch::channel(false);

    let (addr, _handle) = start_gbt32960_gateway(
        Gbt32960Config {
            listen_addr: "127.0.0.1:0".into(),
            max_connections: 4,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats,
        clients.clone(),
        rx_shut,
    )
    .await
    .unwrap();
    (addr, bridge, clients, tx_shut)
}

#[test]
fn test_gbt32960_codec_roundtrip_and_validation() {
    assert!(is_valid_vin(VALID_VIN));
    assert!(!is_valid_vin("SHORT"));
    assert!(!is_valid_vin("LGB+52E09HY123456"));
    assert!(!is_valid_vin("LGB#52E09HY123456"));
    assert!(!is_valid_vin("LGB/52E09HY123456"));
    assert!(!is_valid_vin("LGB\x0052E09HY123456"));
    assert!(!is_valid_vin("LGB 52E09HY123456"));

    let frame = Gbt32960Frame {
        command: CommandId::RealtimeData,
        response_flag: ResponseFlag::Command,
        vin: VALID_VIN.into(),
        encryption: EncryptionMode::None,
        payload: Bytes::from_static(&[26, 12, 26, 11, 30, 0, 0x01, 0x55]),
    };
    let wire = encode_frame(&frame).unwrap();
    assert_eq!(&wire[0..2], &FRAME_HEADER);

    let mut buf = BytesMut::from(wire.as_ref());
    assert_eq!(
        decode_frame(&mut buf, MAX_PAYLOAD_LEN).unwrap(),
        DecodeStatus::Complete(frame)
    );
    assert!(buf.is_empty());

    let mut bad = BytesMut::from(wire.as_ref());
    let last = bad.len() - 1;
    bad[last] ^= 0xFF;
    assert!(decode_frame(&mut bad, MAX_PAYLOAD_LEN).is_err());

    let mut bad_hdr = BytesMut::from(&[0x00, 0x00, 0x01][..]);
    assert!(decode_frame(&mut bad_hdr, MAX_PAYLOAD_LEN).is_err());

    let t = encode_utc_time_6(1_767_225_600);
    assert_eq!(&t[..], &[26, 1, 1, 0, 0, 0]);
}

fn assert_vehicle_and_motor(t: &Gbt32960Telemetry) {
    let v = t.vehicle.as_ref().unwrap();
    assert_eq!(v.vehicle_status, 1);
    assert!((v.speed_kmh.unwrap() - 65.5).abs() < 0.05);
    assert!((v.odometer_km.unwrap() - 12_345.6).abs() < 0.05);
    assert!((v.total_voltage_v.unwrap() - 380.5).abs() < 0.05);
    assert!((v.total_current_a.unwrap() + 15.0).abs() < 0.05);
    assert_eq!(v.soc_pct, Some(82));
    assert_eq!(v.insulation_kohm, 5000);

    assert_eq!(t.drive_motors.len(), 1);
    let m = &t.drive_motors[0];
    assert_eq!(m.controller_temp_c, Some(55));
    assert_eq!(m.rpm, Some(3200));
    assert!((m.torque_nm.unwrap() - 125.0).abs() < 0.05);
    assert_eq!(m.motor_temp_c, Some(68));
}

#[test]
fn test_gbt32960_binary_telemetry_decoder_all_units_and_errors() {
    let mut payload = sample_full_telemetry_payload();
    payload.extend_from_slice(&[0x80, 0xAA, 0xBB]);

    let t = decode_telemetry_payload(&payload).unwrap();
    assert_eq!(
        (t.timestamp.year, t.timestamp.month, t.timestamp.day),
        (2026, 12, 26)
    );
    assert_vehicle_and_motor(&t);

    let loc = t.location.as_ref().unwrap();
    assert!(loc.valid && loc.south && loc.west);
    assert!((loc.longitude + 122.4194).abs() < 1e-4);
    assert!((loc.latitude + 37.7749).abs() < 1e-4);

    let ext = t.extremum.as_ref().unwrap();
    assert!((ext.max_cell_voltage_v.unwrap() - 4.185).abs() < 1e-3);
    assert!((ext.min_cell_voltage_v.unwrap() - 4.120).abs() < 1e-3);
    assert_eq!((ext.max_temp_c, ext.min_temp_c), (Some(36), Some(24)));

    let alarm = t.alarm.as_ref().unwrap();
    assert_eq!((alarm.max_alarm_level, alarm.alarm_flags), (2, 0x05));
    assert_eq!(alarm.ess_fault_codes, vec![0x1001]);
    assert_eq!(alarm.other_fault_codes, vec![0x2002]);
    assert_eq!((t.unknown_unit_type, t.unparsed_bytes), (Some(0x80), 2));

    assert!(decode_telemetry_payload(&[26, 12, 26]).is_err());
    assert!(decode_telemetry_payload(&[26, 12, 26, 1, 2, 3, UNIT_VEHICLE, 1, 2]).is_err());
}

#[tokio::test]
async fn test_gbt32960_login_telemetry_and_timesync_loopback() {
    let (addr, bridge, clients, tx_shut) = spawn_test_gbt_gateway().await;
    let (utx, mut urx) = mpsc::channel(16);
    bridge
        .subscribe(
            &format!("gbt32960/{}/up/#", VALID_VIN),
            QoS::AtMostOnce,
            "app",
            utx,
        )
        .unwrap();

    let mut veh = TcpStream::connect(addr).await.unwrap();
    let mut rbuf = BytesMut::new();

    let login = Gbt32960Frame {
        command: CommandId::VehicleLogin,
        response_flag: ResponseFlag::Command,
        vin: VALID_VIN.into(),
        encryption: EncryptionMode::None,
        payload: Bytes::from_static(&[26, 12, 26, 10, 0, 1, 0, 1]),
    };
    veh.write_all(&encode_frame(&login).unwrap()).await.unwrap();
    let ack = read_one_frame(&mut veh, &mut rbuf).await;
    assert_eq!(ack.command, CommandId::VehicleLogin);
    assert_eq!(ack.response_flag, ResponseFlag::Success);
    assert_eq!(&ack.payload[..], &[26, 12, 26, 10, 0, 1]);

    let up_login = tokio::time::timeout(Duration::from_secs(2), urx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(up_login.topic, format!("gbt32960/{}/up/login", VALID_VIN));
    assert!(clients.contains_key(VALID_VIN));

    let rt = Gbt32960Frame {
        command: CommandId::RealtimeData,
        response_flag: ResponseFlag::Command,
        vin: VALID_VIN.into(),
        encryption: EncryptionMode::None,
        payload: Bytes::from(sample_full_telemetry_payload()),
    };
    veh.write_all(&encode_frame(&rt).unwrap()).await.unwrap();
    let rt_ack = read_one_frame(&mut veh, &mut rbuf).await;
    assert_eq!(rt_ack.command, CommandId::RealtimeData);
    assert_eq!(rt_ack.response_flag, ResponseFlag::Success);

    let up_rt = tokio::time::timeout(Duration::from_secs(2), urx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(up_rt.topic, format!("gbt32960/{}/up/realtime", VALID_VIN));
    let up_json: Value = serde_json::from_slice(&up_rt.payload).unwrap();
    assert_eq!(up_json["vin"], VALID_VIN);
    assert_eq!(up_json["command_id"], 2);
    assert_eq!(up_json["telemetry"]["vehicle"]["soc_pct"], 82);
    assert_eq!(up_json["telemetry"]["alarm"]["max_alarm_level"], 2);

    let ts = Gbt32960Frame {
        command: CommandId::TimeSync,
        response_flag: ResponseFlag::Command,
        vin: VALID_VIN.into(),
        encryption: EncryptionMode::None,
        payload: Bytes::new(),
    };
    veh.write_all(&encode_frame(&ts).unwrap()).await.unwrap();
    let ts_ack = read_one_frame(&mut veh, &mut rbuf).await;
    assert_eq!(ts_ack.command, CommandId::TimeSync);
    assert_eq!(ts_ack.payload.len(), 6);
    let _ = urx.recv().await.unwrap();

    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn test_gbt32960_downlink_and_bad_bcc_disconnect_loopback() {
    let (addr, bridge, clients, tx_shut) = spawn_test_gbt_gateway().await;
    let mut veh = TcpStream::connect(addr).await.unwrap();
    let mut rbuf = BytesMut::new();

    let login = Gbt32960Frame {
        command: CommandId::VehicleLogin,
        response_flag: ResponseFlag::Command,
        vin: VALID_VIN.into(),
        encryption: EncryptionMode::None,
        payload: Bytes::from_static(&[26, 12, 26, 10, 0, 1, 0, 1]),
    };
    veh.write_all(&encode_frame(&login).unwrap()).await.unwrap();
    let _ = read_one_frame(&mut veh, &mut rbuf).await;
    assert!(clients.contains_key(VALID_VIN));

    bridge
        .publish(
            &format!("gbt32960/{}/dn/control", VALID_VIN),
            Bytes::from(
                json!({
                    "command_id": 0x82,
                    "payload_b64": BASE64.encode([0x04u8, 0x01u8]),
                })
                .to_string()
                .into_bytes(),
            ),
            QoS::AtMostOnce,
            false,
            "cloud",
        )
        .unwrap();
    let dn_frame = read_one_frame(&mut veh, &mut rbuf).await;
    assert_eq!(dn_frame.command, CommandId::Custom(0x82));
    assert_eq!(dn_frame.response_flag, ResponseFlag::Command);
    assert_eq!(&dn_frame.payload[..], &[0x04, 0x01]);

    let mut bad_wire = encode_frame(&Gbt32960Frame {
        command: CommandId::Heartbeat,
        response_flag: ResponseFlag::Command,
        vin: VALID_VIN.into(),
        encryption: EncryptionMode::None,
        payload: Bytes::new(),
    })
    .unwrap()
    .to_vec();
    let tail = bad_wire.len() - 1;
    bad_wire[tail] ^= 0x55;
    veh.write_all(&bad_wire).await.unwrap();
    let mut eof_buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), veh.read(&mut eof_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "corrupted BCC frame must close connection");

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(clients.is_empty());
    let _ = tx_shut.send(true);
}

#[tokio::test]
async fn failed_uplink_reports_failure_to_vehicle() {
    let stats = Arc::new(GatewayStats::default());
    let (_shutdown, rx) = watch::channel(false);
    let (addr, _) = start_gbt32960_gateway(
        Gbt32960Config {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        BridgeHandle::from_arc(Arc::new(crate::stomp::tests::RejectingBridge::default())),
        stats.clone(),
        Arc::default(),
        rx,
    )
    .await
    .unwrap();
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let mut buf = BytesMut::new();
    let report = Gbt32960Frame {
        command: CommandId::RealtimeData,
        response_flag: ResponseFlag::Command,
        vin: VALID_VIN.into(),
        encryption: EncryptionMode::None,
        payload: Bytes::from(sample_full_telemetry_payload()),
    };
    sock.write_all(&encode_frame(&report).unwrap())
        .await
        .unwrap();
    let reply = read_one_frame(&mut sock, &mut buf).await;
    assert_eq!(reply.response_flag.as_u8(), 0x02);
    assert_eq!(stats.errors.load(Ordering::Relaxed), 1);
    assert_eq!(stats.messages_in.load(Ordering::Relaxed), 0);
}

async fn connect_heartbeat(addr: SocketAddr) -> TcpStream {
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let heartbeat = Gbt32960Frame {
        command: CommandId::Heartbeat,
        response_flag: ResponseFlag::Command,
        vin: VALID_VIN.into(),
        encryption: EncryptionMode::None,
        payload: Bytes::new(),
    };
    sock.write_all(&encode_frame(&heartbeat).unwrap())
        .await
        .unwrap();
    assert_eq!(
        read_one_frame(&mut sock, &mut BytesMut::new())
            .await
            .response_flag,
        ResponseFlag::Success
    );
    sock
}

#[tokio::test]
async fn duplicate_vin_keeps_new_connection_until_uplink_timeout() {
    let stats = Arc::new(GatewayStats::default());
    let bridge = InMemoryBridge::new();
    let (_shutdown, rx) = watch::channel(false);
    let (addr, _) = start_gbt32960_gateway(
        Gbt32960Config {
            listen_addr: "127.0.0.1:0".into(),
            idle_timeout_secs: 1,
            ..Default::default()
        },
        BridgeHandle::from_arc(bridge.clone()),
        stats.clone(),
        Arc::default(),
        rx,
    )
    .await
    .unwrap();
    let old = connect_heartbeat(addr).await;
    let mut live = connect_heartbeat(addr).await;
    drop(old);
    tokio::time::timeout(Duration::from_secs(2), async {
        while stats.connections_active.load(Ordering::Relaxed) != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        bridge.clients.get(VALID_VIN).unwrap().peer_addr,
        live.local_addr().unwrap()
    );
    let topic = format!("gbt32960/{VALID_VIN}/dn/control");
    let sender = tokio::spawn(async move {
        loop {
            bridge
                .publish(
                    &topic,
                    Bytes::from_static(br#"{"command_id":130}"#),
                    QoS::AtMostOnce,
                    false,
                    "cloud",
                )
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), live.read_to_end(&mut received))
        .await
        .expect("downlink must not extend uplink timeout")
        .unwrap();
    sender.abort();
    assert!(!received.is_empty());
}
