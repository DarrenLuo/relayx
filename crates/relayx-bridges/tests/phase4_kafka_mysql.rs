//! Phase 4 loopback integration tests for Kafka Consumer Source & MySQL 4.1 Wire Sink.

use bytes::{BufMut, BytesMut};
use parking_lot::Mutex;
use relayx_bridges::{
    encode_record_batch_v2_with_compression, BridgeError, BridgeMessage, Connector,
    KafkaCompression, KafkaOffsetReset, KafkaRecord, KafkaSource, KafkaSourceConfig, MysqlSink,
    MysqlSinkConfig, MysqlSslMode, Sink, Source,
};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

fn spawn_mock_kafka_fetch_server(
    listener: TcpListener,
    rb: Vec<u8>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut served_batch = false;
        for _ in 0..4 {
            let mut lb = [0u8; 4];
            if sock.read_exact(&mut lb).await.is_err() {
                break;
            }
            let len = i32::from_be_bytes(lb) as usize;
            let mut body = vec![0u8; len];
            sock.read_exact(&mut body).await.unwrap();
            let api_key = i16::from_be_bytes([body[0], body[1]]);
            let cid = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);

            let mut resp = BytesMut::new();
            if api_key == 2 {
                resp.put_i32(cid);
                resp.put_i32(1);
                resp.put_i16(6);
                resp.put_slice(b"events");
                resp.put_i32(1);
                resp.put_i32(0);
                resp.put_i16(0);
                resp.put_i64(-1);
                resp.put_i64(10);
            } else if api_key == 1 {
                resp.put_i32(cid);
                resp.put_i32(0);
                resp.put_i32(1);
                resp.put_i16(6);
                resp.put_slice(b"events");
                resp.put_i32(1);
                resp.put_i32(0);
                resp.put_i16(0);
                resp.put_i64(12);
                resp.put_i64(12);
                resp.put_i32(0);
                if !served_batch {
                    served_batch = true;
                    resp.put_i32(rb.len() as i32);
                    resp.put_slice(&rb);
                } else {
                    resp.put_i32(0);
                }
            }
            let mut frame = BytesMut::new();
            frame.put_i32(resp.len() as i32);
            frame.put_slice(&resp);
            if sock.write_all(&frame).await.is_err() {
                break;
            }
        }
    })
}

#[tokio::test]
async fn test_kafka_consumer_source_list_offsets_fetch_snappy_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let mut rb = encode_record_batch_v2_with_compression(
        &[
            KafkaRecord {
                timestamp_ms: 1_700_000_001_000,
                key: Some(b"dev-1".to_vec()),
                value: br#"{"temp":24.5}"#.to_vec(),
                headers: vec![("src".into(), b"edge".to_vec())],
            },
            KafkaRecord {
                timestamp_ms: 1_700_000_002_000,
                key: Some(b"dev-2".to_vec()),
                value: br#"{"temp":29.1}"#.to_vec(),
                headers: vec![],
            },
        ],
        KafkaCompression::Snappy,
    );
    rb[0..8].copy_from_slice(&10i64.to_be_bytes());
    let srv = spawn_mock_kafka_fetch_server(listener, rb);

    let source = Arc::new(
        KafkaSource::new(
            "kafka-in",
            KafkaSourceConfig {
                broker: addr,
                bootstrap_brokers: vec![],
                topic: "events".into(),
                partitions: vec![0],
                start_offset: KafkaOffsetReset::Earliest,
                topic_template: "kafka/${topic}/${key}".into(),
                qos: 1,
                retain: false,
                client_id: "emqx-consumer".into(),
                max_wait_ms: 50,
                min_bytes: 1,
                max_bytes: 65_536,
                poll_interval_ms: 20,
                timeout_ms: 3_000,
                tls: None,
                sasl: None,
                group_id: None,
                offset_store_path: None,
                discover_metadata: false,
                session_timeout_ms: 10_000,
                rebalance_timeout_ms: 30_000,
                heartbeat_interval_ms: 3_000,
                auto_commit_interval_ms: 5_000,
            },
        )
        .unwrap(),
    );

    let captured: Arc<Mutex<Vec<BridgeMessage>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_c = Arc::clone(&captured);
    let (stop_tx, stop_rx) = watch::channel(false);
    let src_c = Arc::clone(&source);
    let task = tokio::spawn(async move {
        src_c
            .start_ingress(
                Arc::new(move |msg| {
                    cap_c.lock().push(msg);
                }),
                stop_rx,
            )
            .await
            .unwrap();
    });

    for _ in 0..50 {
        if captured.lock().len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let _ = stop_tx.send(true);
    task.await.unwrap();
    let _ = srv.await;

    let msgs = captured.lock().clone();
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].topic, "kafka/events/dev-1");
    assert_eq!(msgs[0].payload, br#"{"temp":24.5}"#);
    assert_eq!(msgs[0].qos, 1);
    assert_eq!(msgs[0].headers, vec![("src".into(), "edge".into())]);
    assert_eq!(msgs[1].topic, "kafka/events/dev-2");
    assert_eq!(source.current_offset(0), Some(12));
}

fn encode_mysql_packet(seq_id: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push((len & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(seq_id);
    out.extend_from_slice(payload);
    out
}

fn mysql_param_col_def(name: &str) -> Vec<u8> {
    let mut c = Vec::with_capacity(32);
    for s in ["def", "", "", "", name, ""] {
        c.push(s.len() as u8);
        c.extend_from_slice(s.as_bytes());
    }
    c.push(0x0c);
    c.extend_from_slice(&45u16.to_le_bytes()); // utf8mb4
    c.extend_from_slice(&255u32.to_le_bytes()); // col length
    c.push(0xfd); // VAR_STRING
    c.extend_from_slice(&0u16.to_le_bytes()); // flags
    c.push(0); // decimals
    c.extend_from_slice(&0u16.to_le_bytes()); // filler
    c
}

fn build_mysql_handshake_v10(plugin: &str, salt: &[u8; 20]) -> Vec<u8> {
    let mut p = BytesMut::new();
    p.put_u8(10); // protocol v10
    p.put_slice(b"8.0.36-mock\0");
    p.put_u32_le(42); // connection_id
    p.put_slice(&salt[..8]);
    p.put_u8(0); // filler
    let caps: u32 = 0x0108_8209; // PROTOCOL_41 | SECURE_CONN | PLUGIN_AUTH | DEPRECATE_EOF
    p.put_u16_le((caps & 0xFFFF) as u16);
    p.put_u8(45); // charset
    p.put_u16_le(0x0002); // status
    p.put_u16_le((caps >> 16) as u16);
    p.put_u8(21); // auth plugin data len
    p.put_slice(&[0u8; 10]);
    p.put_slice(&salt[8..20]);
    p.put_u8(0);
    p.put_slice(plugin.as_bytes());
    p.put_u8(0);
    encode_mysql_packet(0, &p)
}

async fn read_mysql_pkt(sock: &mut tokio::net::TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 4];
    sock.read_exact(&mut hdr).await.unwrap();
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut body = vec![0u8; len];
    if len > 0 {
        sock.read_exact(&mut body).await.unwrap();
    }
    (hdr[3], body)
}

fn spawn_mock_mysql_auth_switch_server(
    listener: TcpListener,
    salt: [u8; 20],
) -> tokio::task::JoinHandle<String> {
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.write_all(&build_mysql_handshake_v10("mysql_native_password", &salt))
            .await
            .unwrap();

        let (seq, hs_resp) = read_mysql_pkt(&mut sock).await;
        assert!(hs_resp.len() > 36);

        let salt2 = *b"zyxwvutsrqponmlkjihg";
        let mut sw = vec![0xFE];
        sw.extend_from_slice(b"caching_sha2_password\0");
        sw.extend_from_slice(&salt2);
        sw.push(0);
        sock.write_all(&encode_mysql_packet(seq + 1, &sw))
            .await
            .unwrap();

        let (seq2, sw_resp) = read_mysql_pkt(&mut sock).await;
        assert_eq!(sw_resp.len(), 32);
        sock.write_all(&encode_mysql_packet(seq2 + 1, &[0x01, 0x03]))
            .await
            .unwrap();
        sock.write_all(&encode_mysql_packet(seq2 + 2, &[0x00, 0, 0, 2, 0, 0, 0]))
            .await
            .unwrap();

        let (_, prep) = read_mysql_pkt(&mut sock).await;
        assert_eq!(prep[0], 0x16);
        let prepared_sql = String::from_utf8_lossy(&prep[1..]).into_owned();
        let mut prep_ok = BytesMut::new();
        prep_ok.put_u8(0x00);
        prep_ok.put_u32_le(7);
        prep_ok.put_u16_le(0);
        prep_ok.put_u16_le(4);
        prep_ok.put_u8(0);
        prep_ok.put_u16_le(0);
        sock.write_all(&encode_mysql_packet(1, &prep_ok))
            .await
            .unwrap();
        for seq in 2..=5 {
            sock.write_all(&encode_mysql_packet(seq, &mysql_param_col_def("?")))
                .await
                .unwrap();
        }
        let mut executes = 0;
        loop {
            let mut hdr = [0; 4];
            if sock.read(&mut hdr[..1]).await.unwrap() == 0 {
                break;
            }
            sock.read_exact(&mut hdr[1..]).await.unwrap();
            let mut exec = vec![0; u32::from_le_bytes(hdr) as usize];
            sock.read_exact(&mut exec).await.unwrap();
            match exec[0] {
                0x01 => break,
                0x19 => continue,
                0x0e => {}
                0x17 => {
                    assert_eq!(u32::from_le_bytes(exec[1..5].try_into().unwrap()), 7);
                    assert!(exec
                        .windows(b"dev'; DROP TABLE telemetry; --".len())
                        .any(|w| w == b"dev'; DROP TABLE telemetry; --"));
                    executes += 1;
                }
                cmd => panic!("unexpected MySQL command {cmd}"),
            }
            sock.write_all(&encode_mysql_packet(1, &[0x00, 1, 0, 2, 0, 0, 0]))
                .await
                .unwrap();
        }
        assert_eq!(executes, 2);
        prepared_sql
    })
}

#[tokio::test]
async fn mysql_invalidated_statement_disconnects_and_prepares_on_retry() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink = MysqlSink::new(
        "reprepare",
        serde_json::from_value(serde_json::json!({
            "server": listener.local_addr().unwrap().to_string(),
            "username": "iot", "database": "mqtt", "pool_size": 1,
            "table": "telemetry", "params": [["topic", "${topic}"]]
        }))
        .unwrap(),
    )
    .unwrap();
    let server = tokio::spawn(async move {
        for id in [1, 2] {
            let (mut sock, _) = listener.accept().await.unwrap();
            let hello = build_mysql_handshake_v10("mysql_native_password", b"0123456789abcdefghij");
            sock.write_all(&hello).await.unwrap();
            let (seq, _) = read_mysql_pkt(&mut sock).await;
            let ok = [0, 0, 0, 2, 0, 0, 0];
            sock.write_all(&encode_mysql_packet(seq + 1, &ok))
                .await
                .unwrap();

            let (_, prep) = read_mysql_pkt(&mut sock).await;
            assert_eq!(&prep, b"\x16INSERT INTO telemetry (topic) VALUES (?)");
            let prepared = [0, id, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
            sock.write_all(&encode_mysql_packet(1, &prepared))
                .await
                .unwrap();
            sock.write_all(&encode_mysql_packet(2, &mysql_param_col_def("?")))
                .await
                .unwrap();
            let (_, exec) = read_mysql_pkt(&mut sock).await;
            assert_eq!(exec[..5], [0x17, id, 0, 0, 0]);
            if id == 1 {
                // ER_UNKNOWN_STMT_HANDLER (1243, little endian).
                let err = b"\xff\xdb\x04#HY000Unknown prepared statement handler";
                sock.write_all(&encode_mysql_packet(1, err)).await.unwrap();
                assert_eq!(read_mysql_pkt(&mut sock).await.1, [0x01]); // COM_QUIT
            } else {
                sock.write_all(&encode_mysql_packet(1, &ok)).await.unwrap();
            }
        }
    });
    let msg = BridgeMessage::new("sensor", vec![]);
    assert!(
        matches!(sink.send_one(&msg).await, Err(BridgeError::Protocol(e)) if e.contains("1243"))
    );
    sink.send_one(&msg).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn test_mysql_wire_prepared_insert_and_auth_switch_loopback() {
    let salt = *b"0123456789abcdefghij";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let srv = spawn_mock_mysql_auth_switch_server(listener, salt);

    let sink = MysqlSink::new(
        "mysql-test",
        MysqlSinkConfig {
            server: addr,
            username: "iot".into(),
            password: "s3cr3t".into(),
            database: "emqx".into(),
            table: "telemetry".into(),
            sql: None,
            params: vec![
                ("device".into(), "${clientid}".into()),
                ("temp".into(), "${payload.temp}".into()),
            ],
            ssl_mode: MysqlSslMode::Disable,
            tls: None,
            pool_size: 1,
            timeout_ms: 4_000,
        },
    )
    .unwrap();

    let mut msg = BridgeMessage::new("sensors/1", br#"{"temp":36.6}"#.to_vec());
    msg.client_id = "dev'; DROP TABLE telemetry; --".into();
    let batch = [msg.clone(), msg];
    sink.send_batch(&batch).await.unwrap();
    sink.send_batch(&batch).await.unwrap();
    sink.disconnect().await.unwrap();
    let sql = srv.await.unwrap();
    assert_eq!(
        sql,
        "INSERT INTO telemetry (device, temp) VALUES (?, ?), (?, ?)"
    );

    // Regression: MysqlSslMode::Require rejects unconfigured TLS fail-closed
    assert!(MysqlSink::new(
        "mysql-req-no-ca",
        MysqlSinkConfig {
            server: "127.0.0.1:3306".into(),
            username: "iot".into(),
            password: "pw".into(),
            database: "emqx".into(),
            table: "t".into(),
            sql: None,
            params: vec![],
            ssl_mode: MysqlSslMode::Require,
            tls: None,
            pool_size: 1,
            timeout_ms: 1_000,
        },
    )
    .is_err());
}
