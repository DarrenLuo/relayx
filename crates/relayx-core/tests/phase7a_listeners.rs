//! Phase 7A end-to-end integration tests for dynamic [`ListenerManager`] lifecycle:
//! `create` -> live MQTT CONNECT -> `update` (`setopts` max_connections) -> `stop` -> CONNECT fails
//! -> `start` -> CONNECT succeeds -> `restart` -> `delete` -> CONNECT fails, plus dynamic WS.

use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt};
use relayx_core::{Broker, BrokerConfig, ListenerKind, ListenerPatch, ListenerSpec};
use relayx_proto::{
    decode_packet, encode_packet, ConnectPacket, DecodeOptions, MqttStr, Packet, ProtocolVersion,
    ReasonCode,
};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;

async fn mqtt_connect_tcp(addr: SocketAddr, client_id: &str) -> Result<TcpStream, String> {
    let mut stream = tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(addr))
        .await
        .map_err(|_| "tcp connect timeout".to_string())?
        .map_err(|e| format!("tcp connect error: {e}"))?;
    let _ = stream.set_nodelay(true);

    let connect = ConnectPacket {
        protocol_version: ProtocolVersion::V5,
        client_id: MqttStr::from(client_id),
        clean_start: true,
        keep_alive: 30,
        username: None,
        password: None,
        will: None,
        properties: None,
    };
    let mut wbuf = BytesMut::new();
    encode_packet(&Packet::Connect(connect), ProtocolVersion::V5, &mut wbuf);
    stream
        .write_all(&wbuf)
        .await
        .map_err(|e| format!("write connect error: {e}"))?;

    let mut rbuf = BytesMut::with_capacity(256);
    let opts = DecodeOptions {
        protocol_version: ProtocolVersion::V5,
        max_packet_size: 1024 * 1024,
    };
    let pkt = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(p) = decode_packet(&mut rbuf, opts).map_err(|e| format!("{e:?}"))? {
                return Ok::<Packet, String>(p);
            }
            let n = stream
                .read_buf(&mut rbuf)
                .await
                .map_err(|e| format!("read error: {e}"))?;
            if n == 0 {
                return Err("eof before CONNACK".to_string());
            }
        }
    })
    .await
    .map_err(|_| "connack timeout".to_string())??;

    match pkt {
        Packet::ConnAck(ack) if ack.reason_code == ReasonCode::Success => Ok(stream),
        other => Err(format!("unexpected packet: {other:?}")),
    }
}

#[tokio::test]
async fn test_dynamic_listener_create_setopts_stop_start_restart_delete() {
    let broker = Broker::new(BrokerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        stats_addr: None,
        ..BrokerConfig::default()
    });

    // 1. Dynamic create on an ephemeral port + live MQTT 5.0 CONNECT
    let info = broker
        .listeners
        .create(ListenerSpec::tcp("tcp:dyn1", "127.0.0.1:0"))
        .await
        .expect("create dynamic tcp listener");
    assert!(info.running && info.enabled && info.kind == ListenerKind::Tcp);
    let addr: SocketAddr = info
        .bound_addr
        .as_deref()
        .expect("bound addr")
        .parse()
        .expect("parse SocketAddr");
    assert_ne!(addr.port(), 0);
    assert_eq!(broker.listeners.list().len(), 1);

    verify_setopts_limit(&broker, addr).await;
    verify_stop_start_restart_delete(&broker, addr).await;
}

async fn verify_setopts_limit(broker: &Broker, addr: SocketAddr) {
    let conn1 = mqtt_connect_tcp(addr, "dyn-c1")
        .await
        .expect("connect to dynamic listener");
    let snap = broker.listeners.get("tcp:dyn1").expect("get listener");
    assert_eq!(snap.current_connections, 1);
    assert_eq!(snap.accepted_connections, 1);

    let updated = broker
        .listeners
        .update(
            "tcp:dyn1",
            ListenerPatch {
                max_connections: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect("setopts max_connections=1");
    assert!(updated.running && updated.max_connections == 1);
    assert_eq!(
        updated.bound_addr.as_deref(),
        Some(addr.to_string().as_str())
    );

    assert!(
        mqtt_connect_tcp(addr, "dyn-c2").await.is_err(),
        "second connection must be rejected when max_connections=1"
    );
    assert!(
        broker
            .listeners
            .get("tcp:dyn1")
            .expect("get listener")
            .rejected_connections
            >= 1
    );

    broker
        .listeners
        .update(
            "tcp:dyn1",
            ListenerPatch {
                max_connections: Some(16),
                ..Default::default()
            },
        )
        .await
        .expect("raise max_connections=16");
    let conn2 = mqtt_connect_tcp(addr, "dyn-c2")
        .await
        .expect("second connection succeeds after raising limit");
    drop(conn1);
    drop(conn2);
}

async fn verify_stop_start_restart_delete(broker: &Broker, addr: SocketAddr) {
    let stopped = broker.listeners.stop("tcp:dyn1").await.expect("stop");
    assert!(!stopped.running && !stopped.enabled && stopped.bound_addr.is_none());
    assert!(
        mqtt_connect_tcp(addr, "dyn-c3").await.is_err(),
        "connect must fail while listener is stopped"
    );

    let started = broker.listeners.start("tcp:dyn1").await.expect("start");
    assert!(started.running && started.enabled);
    let rebound_addr: SocketAddr = started
        .bound_addr
        .as_deref()
        .expect("rebound addr")
        .parse()
        .expect("parse rebound SocketAddr");
    let conn3 = mqtt_connect_tcp(rebound_addr, "dyn-c3")
        .await
        .expect("connect succeeds after start");
    drop(conn3);

    let restarted = broker.listeners.restart("tcp:dyn1").await.expect("restart");
    assert!(restarted.running);
    let restart_addr: SocketAddr = restarted
        .bound_addr
        .as_deref()
        .expect("restart addr")
        .parse()
        .expect("parse restart addr");
    let conn4 = mqtt_connect_tcp(restart_addr, "dyn-c4")
        .await
        .expect("connect succeeds after restart");
    drop(conn4);

    let deleted = broker.listeners.delete("tcp:dyn1").await.expect("delete");
    assert!(!deleted.running);
    assert!(broker.listeners.get("tcp:dyn1").is_none());
    assert!(broker.listeners.list().is_empty());
    assert!(
        mqtt_connect_tcp(restart_addr, "dyn-c5").await.is_err(),
        "connect must fail after listener delete"
    );
}

#[tokio::test]
async fn test_dynamic_ws_listener_custom_path_and_cleanup() {
    let broker = Broker::new(BrokerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        stats_addr: None,
        ..BrokerConfig::default()
    });

    let ws_spec = ListenerSpec {
        id: "ws:custom".to_string(),
        kind: ListenerKind::Ws,
        bind_addr: "127.0.0.1:0".to_string(),
        enabled: true,
        max_connections: 64,
        max_conn_rate: 0,
        ws_path: "/mqtt-live".to_string(),
        tls_cert_path: None,
        tls_key_path: None,
        tls_ca_cert_path: None,
        proxy_protocol: false,
    };
    let info = broker
        .listeners
        .create(ws_spec)
        .await
        .expect("create dynamic ws listener");
    assert!(info.running);
    let bind = info.bound_addr.expect("ws bound addr");

    let url = format!("ws://{bind}/mqtt-live");
    let (mut ws, _resp) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("ws handshake on dynamic listener");

    let connect = ConnectPacket {
        protocol_version: ProtocolVersion::V5,
        client_id: MqttStr::from("ws-dyn-1"),
        clean_start: true,
        keep_alive: 30,
        username: None,
        password: None,
        will: None,
        properties: None,
    };
    let mut wbuf = BytesMut::new();
    encode_packet(&Packet::Connect(connect), ProtocolVersion::V5, &mut wbuf);
    ws.send(WsMessage::Binary(wbuf.freeze()))
        .await
        .expect("send ws CONNECT");

    let frame = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("ws CONNACK timeout")
        .expect("ws frame")
        .expect("ws ok");
    let WsMessage::Binary(data) = frame else {
        panic!("expected binary CONNACK frame");
    };
    let mut rbuf = BytesMut::from(data.as_ref());
    let pkt = decode_packet(
        &mut rbuf,
        DecodeOptions {
            protocol_version: ProtocolVersion::V5,
            max_packet_size: 1024 * 1024,
        },
    )
    .expect("decode")
    .expect("packet");
    assert!(matches!(
        pkt,
        Packet::ConnAck(ack) if ack.reason_code == ReasonCode::Success
    ));

    broker
        .listeners
        .delete("ws:custom")
        .await
        .expect("delete ws listener");
    assert!(broker.listeners.get("ws:custom").is_none());
}
