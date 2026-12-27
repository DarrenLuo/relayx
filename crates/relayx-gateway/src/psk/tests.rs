use super::*;
use crate::bridge::{GatewayBridge, InMemoryBridge};
use crate::manager::GatewayManager;
use bytes::Bytes;
use relayx_proto::QoS;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

#[test]
fn test_psk_store_crud_constant_time_verify_and_hot_reload() {
    let store = PskStore::new();
    let v1 = store
        .upsert("nbiot-001", b"super-secret".to_vec(), Some("meter".into()))
        .unwrap();
    assert_eq!(v1.id, "nbiot-001");
    assert_eq!(v1.secret_len, 12);
    assert!(v1.enabled);

    // Debug output must never leak secret plaintext
    let dbg_entry = format!(
        "{:?}",
        PskEntry {
            id: "nbiot-001".into(),
            secret: b"super-secret".to_vec(),
            description: None,
            enabled: true,
            updated_at_ms: 0,
        }
    );
    assert!(!dbg_entry.contains("super-secret"));
    assert!(dbg_entry.contains("[REDACTED]"));

    assert!(store.verify_secret("nbiot-001", b"super-secret"));
    assert!(!store.verify_secret("nbiot-001", b"wrong-secret"));
    assert!(!store.verify_secret("unknown-id", b"super-secret"));

    // Disable identity -> lookup & verify must fail closed
    store.set_enabled("nbiot-001", false).unwrap();
    assert!(!store.verify_secret("nbiot-001", b"super-secret"));

    // CSV loader with hex: prefix and comments
    let csv = "# NB-IoT fleet\ndev-a:alpha-key\ndev-b:hex:01020304\n";
    assert_eq!(store.hot_reload_csv(csv, ':').unwrap(), 2);
    assert_eq!(store.len(), 2);
    assert!(store.get("nbiot-001").is_none());
    assert!(store.verify_secret("dev-a", b"alpha-key"));
    assert!(store.verify_secret("dev-b", &[1, 2, 3, 4]));

    // Failed hot reload must preserve live keys intact
    assert!(store.hot_reload_csv("bad-line-no-sep\n", ':').is_err());
    assert_eq!(store.len(), 2);
    assert!(store.verify_secret("dev-a", b"alpha-key"));

    // JSON object & record-array hot reload
    let json_arr = r#"[
        {"id": "j-1", "secret": "s1", "enabled": true, "description": "sensor"},
        {"id": "j-2", "secret_hex": "deadbeef", "enabled": false}
    ]"#;
    assert_eq!(store.hot_reload_json(json_arr).unwrap(), 2);
    assert!(store.verify_secret("j-1", b"s1"));
    assert!(!store.verify_secret("j-2", &[0xde, 0xad, 0xbe, 0xef]));

    let m = store.metrics();
    assert_eq!(m.entries_count, 2);
    assert_eq!(m.reloads_total, 2);
    assert!(m.verifications_ok >= 4);
    assert!(m.verifications_failed >= 4);

    // Reject wildcard / NUL identities
    assert!(store.upsert("bad/id", b"x".to_vec(), None).is_err());
    assert!(store.upsert("bad+id", b"x".to_vec(), None).is_err());
    assert!(store.upsert("ok-id", vec![], None).is_err());
}

#[test]
fn test_rfc8446_tls13_psk_binder_and_rfc4279_premaster_secret() {
    let psk = b"shared-nbiot-secret-32bytes-key!";
    let transcript = b"ClientHello-truncated-handshake-bytes";

    let ext_binder = compute_tls13_psk_binder(psk, PskBinderKind::External, transcript);
    let res_binder = compute_tls13_psk_binder(psk, PskBinderKind::Resumption, transcript);
    assert_ne!(ext_binder, res_binder);

    assert!(verify_tls13_psk_binder(
        psk,
        PskBinderKind::External,
        transcript,
        &ext_binder
    ));
    assert!(!verify_tls13_psk_binder(
        psk,
        PskBinderKind::Resumption,
        transcript,
        &ext_binder
    ));
    let mut tampered = ext_binder;
    tampered[0] ^= 0x01;
    assert!(!verify_tls13_psk_binder(
        psk,
        PskBinderKind::External,
        transcript,
        &tampered
    ));

    // RFC 4279 §2 pre-master secret framing: [N=4, 0,0,0,0, N=4, 0xaa,0xbb,0xcc,0xdd]
    let pms = build_rfc4279_premaster_secret(None, &[0xaa, 0xbb, 0xcc, 0xdd]).unwrap();
    assert_eq!(pms, vec![0, 4, 0, 0, 0, 0, 0, 4, 0xaa, 0xbb, 0xcc, 0xdd]);

    let store = PskStore::new();
    store.upsert("tls13-cli", psk.to_vec(), None).unwrap();
    assert!(store.verify_tls13_binder(
        "tls13-cli",
        PskBinderKind::External,
        transcript,
        &ext_binder
    ));
    assert!(!store.verify_tls13_binder(
        "tls13-cli",
        PskBinderKind::External,
        transcript,
        &tampered
    ));
}

async fn psk_client_handshake(sock: &mut TcpStream, id: &str, secret: &[u8]) -> u8 {
    let mut ch = [0u8; 32];
    sock.read_exact(&mut ch).await.unwrap();
    let binder = compute_psk_challenge_binder(secret, id, &ch);
    let mut hs = Vec::with_capacity(2 + id.len() + PSK_BINDER_LEN);
    hs.extend_from_slice(&(id.len() as u16).to_be_bytes());
    hs.extend_from_slice(id.as_bytes());
    hs.extend_from_slice(&binder);
    sock.write_all(&hs).await.unwrap();
    let mut status = [0u8; 1];
    sock.read_exact(&mut status).await.unwrap();
    status[0]
}

#[tokio::test]
async fn test_psk_gateway_manager_mutual_binder_auth_pubsub_and_hot_rotation() {
    let bridge = InMemoryBridge::new();
    let mgr = GatewayManager::with_bridge(bridge.clone());
    mgr.psk_store()
        .upsert("nb-meter-7", b"key-v1".to_vec(), Some("water-meter".into()))
        .unwrap();

    let addr = mgr
        .start_psk(PskGatewayConfig {
            listen_addr: "127.0.0.1:0".into(),
            mountpoint: "nbiot/".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        mgr.get_gateway("psk").unwrap().status,
        crate::manager::GatewayStatus::Running
    );

    // 1. Bad PSK binder MUST be rejected with 0x01
    let mut bad_sock = TcpStream::connect(addr).await.unwrap();
    assert_eq!(
        psk_client_handshake(&mut bad_sock, "nb-meter-7", b"wrong-key").await,
        0x01
    );
    drop(bad_sock);

    // 2. Valid PSK binder authenticates, subscribes, publishes uplink, receives downlink
    let (btx, mut brx) = mpsc::channel(8);
    bridge
        .subscribe("nbiot/meter/up", QoS::AtMostOnce, "mqtt-app", btx)
        .unwrap();

    let mut dev = TcpStream::connect(addr).await.unwrap();
    assert_eq!(
        psk_client_handshake(&mut dev, "nb-meter-7", b"key-v1").await,
        0x00
    );

    let mut sub_frame = vec![PSK_OP_SUBSCRIBE];
    sub_frame.extend_from_slice(&(8u16).to_be_bytes());
    sub_frame.extend_from_slice(b"meter/dn");
    sub_frame.push(0);
    dev.write_all(&sub_frame).await.unwrap();

    let mut pub_frame = vec![PSK_OP_PUBLISH];
    pub_frame.extend_from_slice(&(8u16).to_be_bytes());
    pub_frame.extend_from_slice(b"meter/up");
    pub_frame.extend_from_slice(&(4u32).to_be_bytes());
    pub_frame.extend_from_slice(b"42.5");
    dev.write_all(&pub_frame).await.unwrap();

    let up = tokio::time::timeout(Duration::from_secs(2), brx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(up.topic, "nbiot/meter/up");
    assert_eq!(&up.payload[..], b"42.5");

    bridge
        .publish(
            "nbiot/meter/dn",
            Bytes::from_static(b"WAKE"),
            QoS::AtMostOnce,
            false,
            "mqtt-app",
        )
        .unwrap();
    let mut hdr = [0u8; 3];
    tokio::time::timeout(Duration::from_secs(2), dev.read_exact(&mut hdr))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hdr[0], PSK_OP_PUBLISH);
    let mut tbuf = vec![0u8; u16::from_be_bytes([hdr[1], hdr[2]]) as usize];
    dev.read_exact(&mut tbuf).await.unwrap();
    let mut plen = [0u8; 4];
    dev.read_exact(&mut plen).await.unwrap();
    let mut pbuf = vec![0u8; u32::from_be_bytes(plen) as usize];
    dev.read_exact(&mut pbuf).await.unwrap();
    assert_eq!(&pbuf, b"WAKE");

    dev.write_all(&[PSK_OP_PINGREQ]).await.unwrap();
    let mut pong = [0u8; 1];
    dev.read_exact(&mut pong).await.unwrap();
    assert_eq!(pong[0], PSK_OP_PINGRESP);

    // 3. Hot-rotate key to key-v2 and verify new device authenticates with key-v2
    mgr.psk_store()
        .hot_reload_csv("nb-meter-7:key-v2\n", ':')
        .unwrap();
    let mut dev2 = TcpStream::connect(addr).await.unwrap();
    assert_eq!(
        psk_client_handshake(&mut dev2, "nb-meter-7", b"key-v2").await,
        0x00
    );

    mgr.stop(crate::manager::GatewayType::Psk).unwrap();
}
