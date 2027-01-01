//! Phase 4 loopback tests for Elasticsearch, TDengine, RabbitMQ, and NATS sinks.

#[cfg(feature = "mq")]
use bytes::{BufMut, BytesMut};
use relayx_bridges::{
    validate_nats_subject, BridgeMessage, ElasticsearchSink, ElasticsearchSinkConfig, EsAuth,
    EsBulkAction, Sink, TdengineMode, TdengineSink, TdengineSinkConfig,
};
#[cfg(feature = "mq")]
use relayx_bridges::{NatsSink, NatsSinkConfig, RabbitMqSink, RabbitMqSinkConfig};
#[cfg(feature = "mq")]
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[cfg(feature = "mq")]
const AMQP_PROTOCOL_HEADER: &[u8; 8] = b"AMQP\x00\x00\x09\x01";

#[cfg(feature = "mq")]
fn encode_amqp_frame(frame_type: u8, channel: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(frame_type);
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.push(0xCE);
    out
}

#[cfg(feature = "mq")]
fn build_amqp_connection_start() -> Vec<u8> {
    let mut p = BytesMut::new();
    p.put_u16(10);
    p.put_u16(10);
    p.put_u8(0);
    p.put_u8(9);
    p.put_u32(0); // server_properties empty field table
    p.put_u32(5);
    p.put_slice(b"PLAIN");
    p.put_u32(5);
    p.put_slice(b"en_US");
    encode_amqp_frame(1, 0, &p)
}

async fn read_http_request(sock: &mut tokio::net::TcpStream) -> (String, String, String) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = header_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
    }
    let first_line = header_str.lines().next().unwrap_or("").to_string();
    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]).into_owned();
    (first_line, header_str, body)
}

#[tokio::test]
async fn test_elasticsearch_bulk_and_per_item_error_detection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let mut captured = Vec::new();
        for idx in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (req_line, headers, body) = read_http_request(&mut sock).await;
            captured.push((req_line, headers, body));
            let resp_body = if idx == 0 {
                r#"{"took":3,"errors":false,"items":[{"index":{"status":201}}]}"#
            } else {
                r#"{"took":2,"errors":true,"items":[{"index":{"status":400,"error":{"reason":"mapper_parsing_exception"}}}]}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
        captured
    });

    let sink = ElasticsearchSink::new(
        "es-1",
        ElasticsearchSinkConfig {
            endpoint: format!("http://{}", addr),
            index: "mqtt-${clientid}".into(),
            id_template: Some("${id}".into()),
            doc_template: Some(r#"{"t":"${topic}","v":${payload.v}}"#.into()),
            action: EsBulkAction::Index,
            auth: EsAuth::ApiKey {
                api_key: "secret-key".into(),
            },
            pipeline: Some("iot_pipe".into()),
            timeout_ms: 4_000,
        },
    )
    .unwrap();

    let mut msg = BridgeMessage::new("factory/line1", br#"{"v":42}"#.to_vec());
    msg.client_id = "dev9".into();
    sink.send_one(&msg).await.unwrap();

    // Second request returns HTTP 200 with per-item `"errors": true` -> must fail!
    let err = sink.send_one(&msg).await.unwrap_err();
    assert!(err.to_string().contains("mapper_parsing_exception"));

    let reqs = srv.await.unwrap();
    assert!(reqs[0].0.starts_with("POST /_bulk?pipeline=iot_pipe"));
    assert!(reqs[0].1.contains("ApiKey secret-key"));
    assert!(reqs[0].2.contains(r#""_index":"mqtt-dev9""#));
    assert!(reqs[0].2.ends_with('\n'));
}

fn assert_tdengine_edge_regressions() {
    let mut edge_msg =
        BridgeMessage::new("sensors/1", br#"{"note":"foo\\","temp":"NaN"}"#.to_vec());
    edge_msg.client_id = "123dev".into();
    edge_msg.timestamp_ms = 1_700_000_000_001;
    let td_edge = TdengineSink::new(
        "td-edge",
        TdengineSinkConfig {
            endpoint: "http://127.0.0.1:6041".into(),
            database: "iot_db".into(),
            username: None,
            password: None,
            mode: TdengineMode::Sql,
            sql_template: None,
            super_table: Some("meters".into()),
            sub_table_template: "${clientid}".into(),
            tags: vec![("note".into(), "${payload.note}".into())],
            columns: vec![("temp".into(), "${payload.temp}".into())],
            precision: "ms".into(),
            timeout_ms: 2_000,
        },
    )
    .unwrap();
    let sql = td_edge.build_sql_batch(&[edge_msg.clone()]).unwrap();
    assert!(sql.contains("INSERT INTO t_123dev USING meters TAGS ('foo\\\\') VALUES ('NaN')"));
    let line = td_edge.build_schemaless_batch(&[edge_msg]);
    assert!(line.contains("temp=\"NaN\""));
    assert!(TdengineSink::new(
        "td-bad-prec",
        TdengineSinkConfig {
            endpoint: "http://127.0.0.1:6041".into(),
            database: "iot_db".into(),
            username: None,
            password: None,
            mode: TdengineMode::Schemaless,
            sql_template: None,
            super_table: None,
            sub_table_template: "m".into(),
            tags: vec![],
            columns: vec![],
            precision: "bad".into(),
            timeout_ms: 2_000,
        },
    )
    .is_err());
}

#[tokio::test]
async fn test_tdengine_sql_and_schemaless_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let mut captured = Vec::new();
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (req_line, headers, body) = read_http_request(&mut sock).await;
            captured.push((req_line, headers, body));
            let resp_body = r#"{"code":0,"column_meta":[],"data":[],"rows":1}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
        captured
    });

    let sql_sink = TdengineSink::new(
        "td-sql",
        TdengineSinkConfig {
            endpoint: format!("http://{}", addr),
            database: "iot_db".into(),
            username: Some("root".into()),
            password: Some("taosdata".into()),
            mode: TdengineMode::Sql,
            sql_template: None,
            super_table: Some("meters".into()),
            sub_table_template: "d_${clientid}".into(),
            tags: vec![("loc".into(), "zone-a".into())],
            columns: vec![
                ("ts".into(), "${timestamp}".into()),
                ("temp".into(), "${payload.temp}".into()),
            ],
            precision: "ms".into(),
            timeout_ms: 4_000,
        },
    )
    .unwrap();

    let mut msg = BridgeMessage::new("sensors/1", br#"{"temp":28.5}"#.to_vec());
    msg.client_id = "m1".into();
    msg.timestamp_ms = 1_700_000_000_000;
    sql_sink.send_one(&msg).await.unwrap();

    let sl_sink = TdengineSink::new(
        "td-sl",
        TdengineSinkConfig {
            endpoint: format!("http://{}", addr),
            database: "iot_db".into(),
            username: Some("root".into()),
            password: Some("taosdata".into()),
            mode: TdengineMode::Schemaless,
            sql_template: None,
            super_table: None,
            sub_table_template: "meters".into(),
            tags: vec![("dev".into(), "${clientid}".into())],
            columns: vec![("temp".into(), "${payload.temp}".into())],
            precision: "ms".into(),
            timeout_ms: 4_000,
        },
    )
    .unwrap();
    sl_sink.send_one(&msg).await.unwrap();

    let reqs = srv.await.unwrap();
    assert!(reqs[0].0.starts_with("POST /rest/sql/iot_db"));
    assert!(reqs[0]
        .1
        .to_ascii_lowercase()
        .contains("authorization: basic "));
    assert_eq!(
        reqs[0].2,
        "INSERT INTO d_m1 USING meters TAGS ('zone-a') VALUES (1700000000000, 28.5)"
    );
    assert!(reqs[1]
        .0
        .starts_with("POST /influx/v1/write?db=iot_db&precision=ms"));
    assert_eq!(reqs[1].2, "meters,dev=m1 temp=28.5 1700000000000");
    assert_tdengine_edge_regressions();
}

#[cfg(feature = "mq")]
async fn read_amqp_frame(sock: &mut tokio::net::TcpStream) -> (u8, u16, Vec<u8>) {
    loop {
        let mut hdr = [0u8; 7];
        sock.read_exact(&mut hdr).await.unwrap();
        let ftype = hdr[0];
        let ch = u16::from_be_bytes([hdr[1], hdr[2]]);
        let sz = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]) as usize;
        let mut payload = vec![0u8; sz];
        if sz > 0 {
            sock.read_exact(&mut payload).await.unwrap();
        }
        let mut end = [0u8; 1];
        sock.read_exact(&mut end).await.unwrap();
        assert_eq!(end[0], 0xCE);
        if ftype == 8 {
            continue;
        }
        return (ftype, ch, payload);
    }
}

#[cfg(feature = "mq")]
fn spawn_mock_rmq_confirm_server(listener: TcpListener) -> tokio::task::JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut proto = [0u8; 8];
        sock.read_exact(&mut proto).await.unwrap();
        assert_eq!(&proto, AMQP_PROTOCOL_HEADER);

        sock.write_all(&build_amqp_connection_start())
            .await
            .unwrap();
        let (_, _, start_ok) = read_amqp_frame(&mut sock).await;
        assert_eq!(&start_ok[..4], &[0, 10, 0, 11]);
        assert!(start_ok
            .windows(b"\0rabbit\0pass123".len())
            .any(|w| w == b"\0rabbit\0pass123"));

        let mut tune = BytesMut::new();
        tune.put_u16(10);
        tune.put_u16(30);
        tune.put_u16(16);
        tune.put_u32(65_536);
        tune.put_u16(60);
        sock.write_all(&encode_amqp_frame(1, 0, &tune))
            .await
            .unwrap();
        let (_, _, tune_ok) = read_amqp_frame(&mut sock).await;
        assert_eq!(&tune_ok[..4], &[0, 10, 0, 31]);
        let (_, _, open) = read_amqp_frame(&mut sock).await;
        assert_eq!(&open[..4], &[0, 10, 0, 40]);
        sock.write_all(&encode_amqp_frame(1, 0, &[0, 10, 0, 41, 0]))
            .await
            .unwrap();

        let (_, ch, ch_open) = read_amqp_frame(&mut sock).await;
        assert_eq!(ch, 1);
        assert_eq!(&ch_open[..4], &[0, 20, 0, 10]);
        sock.write_all(&encode_amqp_frame(1, 1, &[0, 20, 0, 11, 0, 0, 0, 0]))
            .await
            .unwrap();

        let (_, _, conf_sel) = read_amqp_frame(&mut sock).await;
        assert_eq!(&conf_sel[..4], &[0, 85, 0, 10]);
        sock.write_all(&encode_amqp_frame(1, 1, &[0, 85, 0, 11]))
            .await
            .unwrap();

        let (t1, _, m1) = read_amqp_frame(&mut sock).await;
        assert_eq!(t1, 1);
        assert_eq!(&m1[..4], &[0, 60, 0, 40]);
        let (t2, _, _hdr) = read_amqp_frame(&mut sock).await;
        assert_eq!(t2, 2);
        let (t3, _, body1) = read_amqp_frame(&mut sock).await;
        assert_eq!(t3, 3);
        let mut ack = BytesMut::new();
        ack.put_u16(60);
        ack.put_u16(80);
        ack.put_u64(1);
        ack.put_u8(0);
        sock.write_all(&encode_amqp_frame(1, 1, &ack))
            .await
            .unwrap();

        for _ in 0..6 {
            let _ = read_amqp_frame(&mut sock).await;
        }
        let mut ack3 = BytesMut::new();
        ack3.put_u16(60);
        ack3.put_u16(80);
        ack3.put_u64(3);
        ack3.put_u8(0);
        sock.write_all(&encode_amqp_frame(1, 1, &ack3))
            .await
            .unwrap();
        let mut nack2 = BytesMut::new();
        nack2.put_u16(60);
        nack2.put_u16(120);
        nack2.put_u64(2);
        nack2.put_u8(0);
        sock.write_all(&encode_amqp_frame(1, 1, &nack2))
            .await
            .unwrap();

        body1
    })
}

#[cfg(feature = "mq")]
#[tokio::test]
async fn test_rabbitmq_amqp_091_handshake_publish_confirm_and_nack() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let srv = spawn_mock_rmq_confirm_server(listener);

    let sink = RabbitMqSink::new(
        "rmq-1",
        RabbitMqSinkConfig {
            server: addr,
            vhost: "/iot".into(),
            username: "rabbit".into(),
            password: "pass123".into(),
            exchange: "amq.topic".into(),
            routing_key: "${topic}".into(),
            payload_template: None,
            delivery_mode: 2,
            content_type: "application/json".into(),
            publisher_confirms: true,
            declare_exchange: false,
            exchange_type: "topic".into(),
            durable: true,
            declare_queue: None,
            bind_routing_key: None,
            tls: None,
            pool_size: 2,
            timeout_ms: 4_000,
        },
    )
    .unwrap();

    sink.send_one(&BridgeMessage::new(
        "factory/alarm",
        b"{\"ok\":true}".to_vec(),
    ))
    .await
    .unwrap();
    let err = sink
        .send_batch(&[
            BridgeMessage::new("factory/alarm", b"nack-tag-2".to_vec()),
            BridgeMessage::new("factory/alarm", b"ack-tag-3".to_vec()),
        ])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("NACK"));

    let got_body = srv.await.unwrap();
    assert_eq!(got_body, b"{\"ok\":true}");
}

#[cfg(feature = "mq")]
#[tokio::test]
async fn test_nats_pub_and_hpub_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(sock);
        reader
            .get_mut()
            .write_all(
                b"INFO {\"server_id\":\"N1\",\"version\":\"2.10.0\",\"proto\":1,\"max_payload\":1048576,\"headers\":true}\r\n",
            )
            .await
            .unwrap();

        let mut saw_connect = false;
        let mut captured_hpub: Option<String> = None;
        loop {
            let mut line = String::new();
            let read_res = if captured_hpub.is_some() {
                match tokio::time::timeout(
                    std::time::Duration::from_millis(150),
                    reader.read_line(&mut line),
                )
                .await
                {
                    Ok(r) => r.unwrap_or(0),
                    Err(_) => break,
                }
            } else {
                reader.read_line(&mut line).await.unwrap()
            };
            if read_res == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.starts_with("CONNECT ") {
                assert!(trimmed.contains("tok-99"));
                saw_connect = true;
            } else if trimmed == "PING" {
                let _ = reader.get_mut().write_all(b"PONG\r\n").await;
                if captured_hpub.is_some() {
                    break;
                }
            } else if trimmed.starts_with("HPUB ") {
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                assert_eq!(parts[1], "mqtt.sensors.temp");
                let total_len: usize = parts[3].parse().unwrap();
                let mut payload = vec![0u8; total_len + 2];
                reader.read_exact(&mut payload).await.unwrap();
                captured_hpub = Some(String::from_utf8_lossy(&payload).into_owned());
            }
        }
        assert!(saw_connect);
        captured_hpub.expect("HPUB received")
    });

    let sink = NatsSink::new(
        "nats-1",
        NatsSinkConfig {
            server: addr,
            subject_template: "mqtt.${topic}".into(),
            replace_slashes_with_dots: true,
            payload_template: None,
            include_headers: true,
            auth_token: Some("tok-99".into()),
            username: None,
            password: None,
            tls: None,
            pool_size: 2,
            timeout_ms: 4_000,
        },
    )
    .unwrap();

    let mut msg = BridgeMessage::new("sensors/temp", b"23.4".to_vec());
    msg.client_id = "c1".into();
    sink.send_one(&msg).await.unwrap();

    let hpub_body = srv.await.unwrap();
    assert!(hpub_body.starts_with("NATS/1.0\r\n"));
    assert!(hpub_body.contains("MQTT-Topic: sensors/temp"));
    assert!(hpub_body.contains("23.4"));
}

#[test]
fn nats_subject_rejects_empty_tokens() {
    assert!(validate_nats_subject(".leading").is_err());
    assert!(validate_nats_subject("a..b").is_err());
    assert!(validate_nats_subject("trailing.").is_err());
}
