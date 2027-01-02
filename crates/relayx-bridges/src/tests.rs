use super::*;
#[cfg(any(feature = "db", feature = "mq"))]
use bytes::{BufMut, BytesMut};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn compiled_features_reports_enabled_transports() {
    let expected: &[&str] = match (
        cfg!(feature = "db"),
        cfg!(feature = "mq"),
        cfg!(feature = "grpc"),
    ) {
        (false, false, false) => &[],
        (false, false, true) => &["grpc"],
        (_, _, false) => &["bridges"],
        (_, _, true) => &["bridges", "grpc"],
    };
    assert_eq!(compiled_features(), expected);
}

#[test]
fn test_circuit_breaker_lifecycle() {
    let cb = CircuitBreaker::new(CircuitBreakerConfig {
        enabled: true,
        failure_threshold: 3,
        reset_timeout_ms: 40,
        half_open_max_probes: 2,
    });

    assert_eq!(cb.state(), CircuitState::Closed);
    assert!(cb.allow_request());

    cb.record_failure();
    cb.record_failure();
    assert_eq!(cb.state(), CircuitState::Closed);
    cb.record_failure();
    assert_eq!(cb.state(), CircuitState::Open);
    assert!(!cb.allow_request());
    assert_eq!(cb.trip_count(), 1);

    std::thread::sleep(Duration::from_millis(55));
    assert_eq!(cb.state(), CircuitState::HalfOpen);

    // Two probes permitted
    assert!(cb.allow_request());
    assert!(cb.allow_request());
    assert!(!cb.allow_request());

    // Failure in HalfOpen re-opens circuit
    cb.record_failure();
    assert_eq!(cb.state(), CircuitState::Open);
    assert_eq!(cb.trip_count(), 2);

    // Recover to Closed after 2 successful probes
    std::thread::sleep(Duration::from_millis(55));
    assert!(cb.allow_request());
    cb.record_success();
    assert_eq!(cb.state(), CircuitState::HalfOpen);
    assert!(cb.allow_request());
    cb.record_success();
    assert_eq!(cb.state(), CircuitState::Closed);
}

#[test]
fn test_hybrid_buffer_memory_disk_spillover_and_recovery() {
    let tmp = std::env::temp_dir().join(format!("relayx_bridge_buf_test_{}", types::now_ms()));
    let _ = std::fs::remove_dir_all(&tmp);

    let cfg = BufferConfig {
        max_memory_items: 2,
        disk_dir: Some(tmp.clone()),
        max_disk_bytes: 1024 * 1024,
        overflow_policy: OverflowPolicy::DropOldest,
        ..Default::default()
    };

    {
        let buf = HybridBuffer::new(cfg.clone()).unwrap();
        assert_eq!(
            buf.push(BridgeMessage::new("t/1", b"m1".to_vec())),
            PushResult::QueuedMemory
        );
        assert_eq!(
            buf.push(BridgeMessage::new("t/2", b"m2".to_vec())),
            PushResult::QueuedMemory
        );
        assert_eq!(
            buf.push(BridgeMessage::new("t/3", b"m3".to_vec())),
            PushResult::SpilledToDisk
        );
        assert_eq!(
            buf.push(BridgeMessage::new("t/4", b"m4".to_vec())),
            PushResult::SpilledToDisk
        );
        assert_eq!(buf.len(), 4);
        assert!(buf.disk_bytes() > 0);

        // Pop first 3 items (2 from memory, 1 from disk) preserving exact FIFO order
        let batch = buf.pop_batch(3);
        assert_eq!(batch.len(), 3);
        assert_eq!(batch[0].topic, "t/1");
        assert_eq!(batch[1].topic, "t/2");
        assert_eq!(batch[2].topic, "t/3");
        assert_eq!(buf.len(), 1);
    }

    // Reopen buffer from disk_dir -> remaining item(s) survive restart
    {
        let buf2 = HybridBuffer::new(cfg).unwrap();
        let rest = buf2.pop_batch(10);
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].topic, "t/4");
        assert_eq!(buf2.disk_bytes(), 0);
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_hybrid_buffer_overflow_policies_and_requeue() {
    let cfg = BufferConfig {
        max_memory_items: 2,
        disk_dir: None,
        overflow_policy: OverflowPolicy::DropNewest,
        ..Default::default()
    };
    let buf = HybridBuffer::new(cfg).unwrap();
    assert_eq!(
        buf.push(BridgeMessage::new("a", b"1".to_vec())),
        PushResult::QueuedMemory
    );
    assert_eq!(
        buf.push(BridgeMessage::new("b", b"2".to_vec())),
        PushResult::QueuedMemory
    );
    assert_eq!(
        buf.push(BridgeMessage::new("c", b"3".to_vec())),
        PushResult::DroppedNewest
    );

    let batch = buf.pop_batch(2);
    assert_eq!(batch[0].topic, "a");
    assert_eq!(batch[1].topic, "b");
    assert_eq!(buf.requeue_front(batch), 0);
    let retry = buf.pop_batch(2);
    assert_eq!(retry[0].topic, "a");
    assert_eq!(retry[1].topic, "b");
}

#[test]
fn test_redis_command_builder() {
    let mut msg = BridgeMessage::new("sensors/room1", br#"{"temp":24.5}"#.to_vec());
    msg.client_id = "dev-7".into();

    let set_args = build_redis_args(
        &RedisCommand::Set {
            key: "dev:${clientid}".into(),
            value: "${payload.temp}".into(),
            ttl_secs: Some(60),
        },
        &msg,
    );
    assert_eq!(
        set_args,
        vec![
            b"SET".to_vec(),
            b"dev:dev-7".to_vec(),
            b"24.5".to_vec(),
            b"EX".to_vec(),
            b"60".to_vec(),
        ]
    );

    let hset_args = build_redis_args(
        &RedisCommand::Hset {
            key: "hash:${clientid}".into(),
            fields: vec![("t".into(), "${payload.temp}".into())],
        },
        &msg,
    );
    assert_eq!(
        hset_args,
        vec![
            b"HSET".to_vec(),
            b"hash:dev-7".to_vec(),
            b"t".to_vec(),
            b"24.5".to_vec(),
        ]
    );
}

#[cfg(feature = "db")]
#[test]
fn redis_sink_rejects_invalid_config() {
    assert!(RedisSink::new(
        "empty-server",
        RedisSinkConfig {
            server: String::new(),
            username: None,
            password: None,
            database: 0,
            resp3: false,
            command: RedisCommand::Raw {
                args: vec!["PING".into()]
            },
            pool_size: 1,
            timeout_ms: 1000,
        },
    )
    .is_err());
    assert!(RedisSink::new(
        "empty-hset",
        RedisSinkConfig {
            server: "127.0.0.1:6379".into(),
            username: None,
            password: None,
            database: 0,
            resp3: false,
            command: RedisCommand::Hset {
                key: "k".into(),
                fields: vec![],
            },
            pool_size: 1,
            timeout_ms: 1000,
        },
    )
    .is_err());
}

#[cfg(feature = "mq")]
#[test]
fn test_kafka_crc32c_record_batch_and_produce_codec() {
    // Official Castagnoli CRC32C check value for "123456789"
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);

    let rb = encode_record_batch_v2(&[
        KafkaRecord {
            timestamp_ms: 1_700_000_000_000,
            key: Some(b"dev-1".to_vec()),
            value: br#"{"temp":25}"#.to_vec(),
            headers: vec![("topic".into(), b"sensors/1".to_vec())],
        },
        KafkaRecord {
            timestamp_ms: 1_700_000_000_100,
            key: None,
            value: br#"{"temp":26}"#.to_vec(),
            headers: vec![],
        },
    ]);
    // Magic byte at offset 8 (baseOffset) + 4 (batchLen) + 4 (leaderEpoch) = 16
    assert_eq!(rb[16], 2);
    // Verify CRC32C stored at [17..21] matches bytes [21..]
    let stored_crc = u32::from_be_bytes([rb[17], rb[18], rb[19], rb[20]]);
    assert_eq!(stored_crc, crc32c(&rb[21..]));

    let req = encode_produce_request_v3(7, "relayx", 1, 5000, &[("iot-events", &[(0, rb)])]);
    let frame_len = i32::from_be_bytes([req[0], req[1], req[2], req[3]]) as usize;
    assert_eq!(frame_len + 4, req.len());

    // Build synthetic ProduceResponse v3 and verify decoding
    let mut resp = BytesMut::new();
    resp.put_i32(7); // correlation_id
    resp.put_i32(1); // 1 topic
    resp.put_i16(10);
    resp.put_slice(b"iot-events");
    resp.put_i32(1); // 1 partition
    resp.put_i32(0); // partition 0
    resp.put_i16(0); // error_code = 0 (OK)
    resp.put_i64(1042); // base_offset
    resp.put_i64(-1); // log_append_time_ms
    resp.put_i32(0); // throttle_time_ms

    let (cid, parts) = decode_produce_response_v3(&resp).unwrap();
    assert_eq!(cid, 7);
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].topic, "iot-events");
    assert_eq!(parts[0].partition, 0);
    assert_eq!(parts[0].error_code, 0);
    assert_eq!(parts[0].base_offset, 1042);
}

#[test]
fn line_protocol_skips_keys_that_escape_to_empty() {
    let config = serde_json::json!({"endpoint":"http://127.0.0.1", "measurement":"data"});
    let influx =
        InfluxDbSink::new("influx", serde_json::from_value(config.clone()).unwrap()).unwrap();
    let greptime = GreptimeDbSink::new("gt", serde_json::from_value(config).unwrap()).unwrap();
    let msg = BridgeMessage::new("sensor", br#"{"\r\n\u0000":1,"ok":true}"#.to_vec());
    for line in [
        influx.encode_line(&msg).unwrap(),
        greptime.encode_line(&msg),
    ] {
        assert_eq!(line.split(' ').nth(1), Some("ok=true"));
    }
}

#[test]
fn test_tsdb_clickhouse_influxdb_timescaledb_encoders() {
    let mut msg = BridgeMessage::new(
        "sensors/room 1",
        br#"{"temp":24.5,"count":3,"ok":true,"note":"a\"b"}"#.to_vec(),
    );
    msg.client_id = "dev-1".into();
    msg.timestamp_ms = 1_700_000_000_123;

    // ClickHouse JSONEachRow
    let ch = ClickHouseSink::new(
        "ch",
        ClickHouseSinkConfig {
            endpoint: "http://127.0.0.1:8123".into(),
            database: "iot".into(),
            table: "metrics".into(),
            username: None,
            password: None,
            row_template: None,
            timeout_ms: 2000,
        },
    )
    .unwrap();
    assert_eq!(
        ch.build_insert_query(),
        "INSERT INTO iot.metrics FORMAT JSONEachRow"
    );
    let ndjson = ch.format_json_each_row(&[msg.clone()]);
    let parsed: serde_json::Value = serde_json::from_str(ndjson.trim()).unwrap();
    assert_eq!(parsed["topic"], "sensors/room 1");
    assert_eq!(parsed["payload"]["temp"], 24.5);

    // InfluxDB Line Protocol
    let influx = InfluxDbSink::new(
        "influx",
        InfluxDbSinkConfig {
            endpoint: "http://127.0.0.1:8086".into(),
            org: Some("emqx".into()),
            bucket: Some("telemetry".into()),
            token: Some("tok".into()),
            database: None,
            precision: "ms".into(),
            measurement: "mqtt data".into(),
            tags: vec![("client".into(), "${clientid}".into())],
            fields: vec![],
            timeout_ms: 2000,
        },
    )
    .unwrap();
    let line = influx.encode_line(&msg).unwrap();
    assert!(line.starts_with("mqtt\\ data,client=dev-1 "));
    assert!(line.contains("count=3i"));
    assert!(line.contains("temp=24.5"));
    assert!(line.contains("ok=true"));
    assert!(line.contains("note=\"a\\\"b\""));
    assert!(line.ends_with(" 1700000000123"));

    // TimescaleDB SQL & PostgREST
    let ts = TimescaleDbSink::new(
        "pg",
        TimescaleDbSinkConfig {
            endpoint: "http://127.0.0.1:3000".into(),
            table: "telemetry".into(),
            mode: TimescaleMode::HttpSql,
            bearer_token: None,
            api_key: None,
            columns: vec![
                ("device".into(), "${clientid}".into()),
                ("temp".into(), "${payload.temp}".into()),
            ],
            timeout_ms: 2000,
            wire: None,
        },
    )
    .unwrap();
    let sql = ts.build_sql_insert(&[msg]);
    assert_eq!(
        sql,
        "INSERT INTO telemetry (device, temp) VALUES ('dev-1', 24.5);"
    );
}

#[test]
fn test_s3_sigv4_signing_and_calendar() {
    // 2013-05-24T00:00:00Z == 1369353600 (AWS official S3 SigV4 documentation example timestamp!)
    let (date_stamp, amz_date) = unix_secs_to_amz_dates(1_369_353_600);
    assert_eq!(date_stamp, "20130524");
    assert_eq!(amz_date, "20130524T000000Z");

    // Verify exact AWS SigV4 official signing key derivation for us-east-1 / s3
    let k_signing = derive_sigv4_signing_key(
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "20130524",
        "us-east-1",
        "s3",
    );
    assert_eq!(
        hex::encode(&k_signing),
        "dbb893acc010964918f1fd433add87c70e8b0db6be30c1fbeafefa5ec6ba8378"
    );

    let signed = sigv4_sign_put_object(&SigV4PutObjectRequest {
        endpoint: "https://s3.us-east-1.amazonaws.com",
        region: "us-east-1",
        bucket: "examplebucket",
        object_key: "sensors/room 1/data.json",
        path_style: true,
        access_key_id: "AKIAIOSFODNN7EXAMPLE",
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        session_token: None,
        payload: b"{\"temp\":22.5}",
        unix_secs: 1_369_353_600,
    })
    .unwrap();

    assert_eq!(
        signed.url,
        "https://s3.us-east-1.amazonaws.com/examplebucket/sensors/room%201/data.json"
    );
    assert!(signed.authorization.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
    ));
    assert_eq!(signed.content_sha256.len(), 64);
}

#[cfg(feature = "mq")]
fn spawn_mock_kafka_single_produce(listener: TcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut len_buf = [0u8; 4];
        sock.read_exact(&mut len_buf).await.unwrap();
        let len = i32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        sock.read_exact(&mut body).await.unwrap();
        let api_key = i16::from_be_bytes([body[0], body[1]]);
        let api_ver = i16::from_be_bytes([body[2], body[3]]);
        let corr_id = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);
        assert_eq!(api_key, 0);
        assert_eq!(api_ver, 3);

        let mut resp_body = BytesMut::new();
        resp_body.put_i32(corr_id);
        resp_body.put_i32(1);
        resp_body.put_i16(6);
        resp_body.put_slice(b"events");
        resp_body.put_i32(1);
        resp_body.put_i32(0);
        resp_body.put_i16(0);
        resp_body.put_i64(99);
        resp_body.put_i64(-1);
        resp_body.put_i32(0);

        let mut frame = BytesMut::new();
        frame.put_i32(resp_body.len() as i32);
        frame.put_slice(&resp_body);
        sock.write_all(&frame).await.unwrap();
    })
}

#[cfg(feature = "db")]
async fn read_mock_resp_command(
    reader: &mut tokio::io::BufReader<tokio::net::TcpStream>,
) -> Option<Vec<String>> {
    use tokio::io::AsyncBufReadExt;
    let mut header = String::new();
    if reader.read_line(&mut header).await.ok()? == 0 {
        return None;
    }
    let count: usize = header.trim().strip_prefix('*')?.parse().ok()?;
    let mut parts = Vec::with_capacity(count);
    for _ in 0..count {
        let mut len_line = String::new();
        reader.read_line(&mut len_line).await.ok()?;
        let blen: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
        let mut buf = vec![0u8; blen + 2];
        reader.read_exact(&mut buf).await.ok()?;
        parts.push(String::from_utf8_lossy(&buf[..blen]).into_owned());
    }
    Some(parts)
}

#[cfg(feature = "db")]
#[tokio::test]
async fn test_redis_loopback_sink() {
    // 1. Mock Redis server verifying pipelined SET commands from `redis` crate
    let redis_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redis_addr = redis_listener.local_addr().unwrap().to_string();
    let redis_srv = tokio::spawn(async move {
        let (sock, _) = redis_listener.accept().await.unwrap();
        let mut reader = tokio::io::BufReader::new(sock);
        let mut set_cmds = Vec::new();
        while set_cmds.len() < 2 {
            let Some(cmd) = read_mock_resp_command(&mut reader).await else {
                break;
            };
            let is_set = cmd
                .first()
                .map(|c| c.eq_ignore_ascii_case("SET"))
                .unwrap_or(false);
            if is_set {
                set_cmds.push(cmd);
            }
            reader.get_mut().write_all(b"+OK\r\n").await.unwrap();
        }
        set_cmds
    });

    let redis_sink = RedisSink::new(
        "redis-test",
        RedisSinkConfig {
            server: redis_addr,
            username: None,
            password: None,
            database: 0,
            resp3: false,
            command: RedisCommand::Set {
                key: "dev:${clientid}".into(),
                value: "${payload.temp}".into(),
                ttl_secs: Some(30),
            },
            pool_size: 2,
            timeout_ms: 3000,
        },
    )
    .unwrap();

    let mut m1 = BridgeMessage::new("t/1", br#"{"temp":21}"#.to_vec());
    m1.client_id = "c1".into();
    let mut m2 = BridgeMessage::new("t/2", br#"{"temp":22}"#.to_vec());
    m2.client_id = "c2".into();
    redis_sink.send_batch(&[m1, m2]).await.unwrap();

    let cmds = redis_srv.await.unwrap();
    assert_eq!(cmds.len(), 2);
    assert_eq!(cmds[0], vec!["SET", "dev:c1", "21", "EX", "30"]);
    assert_eq!(cmds[1], vec!["SET", "dev:c2", "22", "EX", "30"]);
}

#[cfg(feature = "mq")]
#[tokio::test]
async fn test_kafka_loopback_sink() {
    // Mock Kafka broker verifying Produce v3 framing + ProduceResponse v3
    let kafka_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kafka_addr = kafka_listener.local_addr().unwrap().to_string();
    let kafka_srv = spawn_mock_kafka_single_produce(kafka_listener);

    let kafka_sink = KafkaSink::new(
        "kafka-test",
        KafkaSinkConfig {
            broker: kafka_addr,
            bootstrap_brokers: vec![],
            topic: "events".into(),
            partition: Some(0),
            num_partitions: 1,
            key_template: Some("${clientid}".into()),
            value_template: None,
            acks: 1,
            timeout_ms: 3000,
            client_id: "test".into(),
            pool_size: 2,
            discover_metadata: false,
            metadata_ttl_ms: 60_000,
            max_redirect_retries: 2,
            compression: KafkaCompression::None,
            tls: None,
            sasl: None,
        },
    )
    .unwrap();

    kafka_sink
        .send_one(&BridgeMessage::new("sensors/1", b"hello".to_vec()))
        .await
        .unwrap();
    kafka_srv.await.unwrap();
}

#[cfg(feature = "mq")]
fn spawn_mock_remote_mqtt_broker(
    listener: TcpListener,
) -> tokio::task::JoinHandle<Option<relayx_proto::PublishPacket>> {
    use relayx_proto::{
        decode_packet, encode_packet, ConnAckPacket, DecodeOptions, MqttStr, Packet,
        ProtocolVersion, PubAckPacket, PublishPacket, QoS, ReasonCode, SubAckPacket,
    };

    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut rbuf = BytesMut::with_capacity(4096);
        let mut wbuf = BytesMut::with_capacity(4096);
        let opts = DecodeOptions {
            protocol_version: ProtocolVersion::V311,
            max_packet_size: 1024 * 1024,
        };
        let mut received_egress: Option<PublishPacket> = None;

        for _ in 0..16 {
            let pkt = loop {
                if let Some(p) = decode_packet(&mut rbuf, opts).unwrap() {
                    break p;
                }
                if sock.read_buf(&mut rbuf).await.unwrap() == 0 {
                    return received_egress;
                }
            };
            match pkt {
                Packet::Connect(_) => {
                    wbuf.clear();
                    encode_packet(
                        &Packet::ConnAck(ConnAckPacket {
                            session_present: false,
                            reason_code: ReasonCode::Success,
                            properties: None,
                        }),
                        ProtocolVersion::V311,
                        &mut wbuf,
                    );
                    sock.write_all(&wbuf).await.unwrap();
                }
                Packet::Subscribe(sub) => {
                    wbuf.clear();
                    encode_packet(
                        &Packet::SubAck(SubAckPacket {
                            packet_id: sub.packet_id,
                            return_codes: vec![ReasonCode::GrantedQoS1],
                            properties: None,
                        }),
                        ProtocolVersion::V311,
                        &mut wbuf,
                    );
                    encode_packet(
                        &Packet::Publish(PublishPacket {
                            dup: false,
                            qos: QoS::AtLeastOnce,
                            retain: false,
                            topic: MqttStr::from("remote/cmd/1"),
                            packet_id: Some(77),
                            payload: bytes::Bytes::from_static(b"ping"),
                            properties: None,
                        }),
                        ProtocolVersion::V311,
                        &mut wbuf,
                    );
                    sock.write_all(&wbuf).await.unwrap();
                }
                Packet::Publish(p) => {
                    if let Some(pid) = p.packet_id {
                        wbuf.clear();
                        encode_packet(
                            &Packet::PubAck(PubAckPacket {
                                packet_id: pid,
                                reason_code: ReasonCode::Success,
                                properties: None,
                            }),
                            ProtocolVersion::V311,
                            &mut wbuf,
                        );
                        sock.write_all(&wbuf).await.unwrap();
                    }
                    received_egress = Some(p);
                }
                Packet::Disconnect(_) => break,
                _ => {}
            }
        }
        received_egress
    })
}

#[cfg(feature = "mq")]
#[tokio::test]
async fn test_mqtt_bridge_bidirectional_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let srv = spawn_mock_remote_mqtt_broker(listener);

    let bridge = MqttBridge::new(
        "mqtt-br",
        MqttBridgeConfig {
            server: addr,
            client_id: "local-bridge".into(),
            username: None,
            password: None,
            protocol_version: 4,
            keep_alive: 30,
            clean_start: true,
            remote_topic_template: Some("uplink/${topic}".into()),
            egress_qos: Some(1),
            egress_retain: None,
            payload_template: None,
            ingress_subscriptions: vec![MqttIngressRule {
                remote_topic: "remote/cmd/#".into(),
                qos: 1,
                local_topic_template: Some("local/${topic}".into()),
            }],
            connect_timeout_ms: 3000,
        },
    )
    .unwrap();

    let ingress_captured = Arc::new(parking_lot::Mutex::new(Vec::<BridgeMessage>::new()));
    let ic = Arc::clone(&ingress_captured);
    bridge.set_ingress_callback(Arc::new(move |m| {
        ic.lock().push(m);
    }));

    bridge.connect().await.unwrap();
    assert_eq!(bridge.health_check().await, BridgeHealth::Connected);

    let egress_msg = BridgeMessage::new("sensors/t1", b"42".to_vec());
    bridge.send_one(&egress_msg).await.unwrap();

    // Wait briefly for ingress delivery, then disconnect cleanly so mock broker exits
    for _ in 0..40 {
        if !ingress_captured.lock().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    bridge.disconnect().await.unwrap();

    let received_egress = srv.await.unwrap().expect("egress publish received");
    assert_eq!(received_egress.topic.as_str(), "uplink/sensors/t1");
    assert_eq!(&received_egress.payload[..], b"42");

    {
        let inbound = ingress_captured.lock();
        assert_eq!(inbound.len(), 1);
        assert_eq!(inbound[0].topic, "local/remote/cmd/1");
        assert_eq!(inbound[0].payload, b"ping");
    }
}

#[tokio::test]
async fn test_bridge_manager_crud_and_fast_path() {
    let mgr = BridgeManager::new();
    assert!(!mgr.has_active_bridges());

    let view = mgr
        .create_or_update(BridgeSpec {
            id: "wh_1".into(),
            name: "Webhook 1".into(),
            enable: true,
            topics: vec!["alerts/#".into()],
            buffer: BufferConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            config: BridgeConfig::Webhook(WebhookSinkConfig {
                url: "http://127.0.0.1:1/hook".into(),
                method: "POST".into(),
                headers: vec![],
                oauth2: None,
                body_template: None,
                batch_json_array: true,
                timeout_ms: 500,
            }),
        })
        .unwrap();

    assert!(mgr.has_matching_bridge("alerts/fire"));
    assert!(!mgr.has_matching_bridge("alert/fire"));
    assert_eq!(view.id, "wh_1");
    assert_eq!(view.bridge_type, "webhook");
    assert!(mgr.has_active_bridges());
    assert_eq!(mgr.list().len(), 1);

    assert!(mgr.delete("wh_1"));
    assert!(!mgr.has_matching_bridge("alerts/fire"));
    assert!(!mgr.has_active_bridges());
    assert!(mgr.list().is_empty());
}

#[tokio::test]
async fn test_webhook_and_s3_and_tsdb_loopback_http() {
    // Minimal loopback HTTP server that captures raw request line + headers + body and responds 200 OK
    async fn spawn_http_capture(
        expected_reqs: usize,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let handle = tokio::spawn(async move {
            let mut captured = Vec::new();
            for _ in 0..expected_reqs {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                captured.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    )
                    .await;
            }
            captured
        });
        (format!("http://{}", addr), handle)
    }

    // 1. Webhook batched JSON array + custom header
    let (wh_base, wh_srv) = spawn_http_capture(1).await;
    let wh = WebhookSink::new(
        "wh",
        WebhookSinkConfig {
            url: format!("{}/ingest", wh_base),
            method: "POST".into(),
            headers: vec![("X-Token".into(), "secret123".into())],
            oauth2: None,
            body_template: None,
            batch_json_array: true,
            timeout_ms: 3000,
        },
    )
    .unwrap();
    wh.send_batch(&[
        BridgeMessage::new("t/1", br#"{"a":1}"#.to_vec()),
        BridgeMessage::new("t/2", br#"{"a":2}"#.to_vec()),
    ])
    .await
    .unwrap();
    let wh_reqs = wh_srv.await.unwrap();
    assert!(wh_reqs[0].starts_with("POST /ingest HTTP/1.1"));
    assert!(wh_reqs[0]
        .to_ascii_lowercase()
        .contains("x-token: secret123"));

    // 2. S3 SigV4 PutObject loopback verification
    let (s3_base, s3_srv) = spawn_http_capture(1).await;
    let s3 = S3Sink::new(
        "s3",
        S3SinkConfig {
            endpoint: s3_base,
            region: "us-east-1".into(),
            bucket: "iot-bucket".into(),
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "SECRETEXAMPLE".into(),
            session_token: None,
            key_template: "data/${clientid}.json".into(),
            path_style: true,
            aggregate_batch: false,
            content_type: "application/json".into(),
            timeout_ms: 3000,
        },
    )
    .unwrap();
    let mut msg = BridgeMessage::new("sensors/1", br#"{"v":9}"#.to_vec());
    msg.client_id = "dev9".into();
    s3.send_one(&msg).await.unwrap();
    let s3_reqs = s3_srv.await.unwrap();
    assert!(s3_reqs[0].starts_with("PUT /iot-bucket/data/dev9.json HTTP/1.1"));
    assert!(s3_reqs[0].contains("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/"));
    assert!(s3_reqs[0]
        .to_ascii_lowercase()
        .contains("x-amz-content-sha256:"));

    // 3. InfluxDB v2 write loopback verification
    let (inf_base, inf_srv) = spawn_http_capture(1).await;
    let influx = InfluxDbSink::new(
        "influx",
        InfluxDbSinkConfig {
            endpoint: inf_base,
            org: Some("myorg".into()),
            bucket: Some("mybucket".into()),
            token: Some("tok42".into()),
            database: None,
            precision: "ms".into(),
            measurement: "telemetry".into(),
            tags: vec![("dev".into(), "${clientid}".into())],
            fields: vec![],
            timeout_ms: 3000,
        },
    )
    .unwrap();
    influx.send_one(&msg).await.unwrap();
    let inf_reqs = inf_srv.await.unwrap();
    assert!(inf_reqs[0].contains("/api/v2/write?org=myorg&bucket=mybucket&precision=ms"));
    assert!(inf_reqs[0].contains("Token tok42"));
}

#[tokio::test]
async fn test_sink_worker_batching_retries_and_circuit_breaker() {
    use std::sync::atomic::{AtomicU32, Ordering};

    struct FlakySink {
        fail_first_n: AtomicU32,
        delivered: parking_lot::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Connector for FlakySink {
        fn name(&self) -> &str {
            "flaky"
        }
        fn connector_type(&self) -> &'static str {
            "mock"
        }
        async fn connect(&self) -> Result<(), BridgeError> {
            Ok(())
        }
        async fn disconnect(&self) -> Result<(), BridgeError> {
            Ok(())
        }
        async fn health_check(&self) -> BridgeHealth {
            BridgeHealth::Connected
        }
    }

    #[async_trait::async_trait]
    impl Sink for FlakySink {
        async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
            let rem = self.fail_first_n.load(Ordering::Relaxed);
            if rem > 0 {
                self.fail_first_n.fetch_sub(1, Ordering::Relaxed);
                return Err(BridgeError::Connection("transient failure".into()));
            }
            let mut g = self.delivered.lock();
            for m in batch {
                g.push(m.topic.clone());
            }
            Ok(())
        }
    }

    let sink = Arc::new(FlakySink {
        fail_first_n: AtomicU32::new(1),
        delivered: parking_lot::Mutex::new(Vec::new()),
    });
    let buf_cfg = BufferConfig {
        batch_size: 4,
        batch_time_ms: 20,
        max_retries: 2,
        retry_backoff_ms: 10,
        ..Default::default()
    };
    let buffer = Arc::new(HybridBuffer::new(buf_cfg.clone()).unwrap());
    let breaker = Arc::new(CircuitBreaker::new(CircuitBreakerConfig::default()));
    let metrics = Arc::new(BridgeMetrics::default());
    let health = Arc::new(parking_lot::RwLock::new(BridgeHealth::Stopped));
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);

    let worker = tokio::spawn(run_sink_worker(
        Arc::clone(&sink) as Arc<dyn Sink>,
        Arc::clone(&buffer),
        Arc::clone(&breaker),
        Arc::clone(&metrics),
        Arc::clone(&health),
        buf_cfg,
        stop_rx,
    ));

    buffer.push(BridgeMessage::new("m/1", b"a".to_vec()));
    buffer.push(BridgeMessage::new("m/2", b"b".to_vec()));

    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = stop_tx.send(true);
    let _ = worker.await;

    assert_eq!(
        *sink.delivered.lock(),
        vec!["m/1".to_string(), "m/2".to_string()]
    );
    let snap = metrics.snapshot();
    assert_eq!(snap.sent, 2);
    assert!(snap.retried >= 2);
}

#[cfg(feature = "mq")]
#[test]
fn test_kafka_record_batch_snappy_roundtrip_and_corruption_guards() {
    let rep = br#"{"sensor":"room-1","temp":23.5,"status":"ok"}"#.repeat(20);
    let records = vec![
        KafkaRecord {
            timestamp_ms: 1_700_000_000_000,
            key: Some(b"k1".to_vec()),
            value: rep.clone(),
            headers: vec![("h".into(), b"v".to_vec())],
        },
        KafkaRecord {
            timestamp_ms: 1_700_000_000_500,
            key: None,
            value: b"second".to_vec(),
            headers: vec![],
        },
    ];
    let raw_batch = encode_record_batch_v2_with_compression(&records, KafkaCompression::None);
    let snappy_batch = encode_record_batch_v2_with_compression(&records, KafkaCompression::Snappy);
    assert!(snappy_batch.len() < raw_batch.len() / 2);

    let decoded = decode_record_batch_v2(&snappy_batch).unwrap();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].key.as_deref(), Some(&b"k1"[..]));
    assert_eq!(decoded[0].value, rep);
    assert_eq!(decoded[0].headers, vec![("h".into(), b"v".to_vec())]);
    assert_eq!(decoded[1].value, b"second");

    // Corrupted CRC32C and truncated frames must error cleanly
    let mut bad_crc = snappy_batch.clone();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 0xFF;
    assert!(decode_record_batch_v2(&bad_crc).is_err());
    assert!(decode_record_batch_v2(&[0u8; 8]).is_err());
}

#[cfg(feature = "mq")]
fn spawn_mock_kafka_redirect_follower(
    listener: TcpListener,
    leader_port: i32,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        for _ in 0..2 {
            let mut len_buf = [0u8; 4];
            if sock.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = i32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            sock.read_exact(&mut body).await.unwrap();
            let api_key = i16::from_be_bytes([body[0], body[1]]);
            let corr_id = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);

            let mut resp = BytesMut::new();
            if api_key == 0 {
                resp.put_i32(corr_id);
                resp.put_i32(1);
                resp.put_i16(10);
                resp.put_slice(b"iot-snappy");
                resp.put_i32(1);
                resp.put_i32(0);
                resp.put_i16(6);
                resp.put_i64(-1);
                resp.put_i64(-1);
                resp.put_i32(0);
            } else if api_key == 3 {
                resp.put_i32(corr_id);
                resp.put_i32(1);
                resp.put_i32(2);
                resp.put_i16(9);
                resp.put_slice(b"127.0.0.1");
                resp.put_i32(leader_port);
                resp.put_i16(-1);
                resp.put_i32(2);
                resp.put_i32(1);
                resp.put_i16(0);
                resp.put_i16(10);
                resp.put_slice(b"iot-snappy");
                resp.put_u8(0);
                resp.put_i32(1);
                resp.put_i16(0);
                resp.put_i32(0);
                resp.put_i32(2);
                resp.put_i32(1);
                resp.put_i32(2);
                resp.put_i32(1);
                resp.put_i32(2);
            }
            let mut frame = BytesMut::new();
            frame.put_i32(resp.len() as i32);
            frame.put_slice(&resp);
            sock.write_all(&frame).await.unwrap();
        }
    })
}

#[cfg(feature = "mq")]
fn spawn_mock_kafka_snappy_leader(listener: TcpListener) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut len_buf = [0u8; 4];
        sock.read_exact(&mut len_buf).await.unwrap();
        let len = i32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        sock.read_exact(&mut body).await.unwrap();
        let api_key = i16::from_be_bytes([body[0], body[1]]);
        let corr_id = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);
        assert_eq!(api_key, 0);

        let cid_len = i16::from_be_bytes([body[8], body[9]]) as usize;
        let mut p = 10 + cid_len + 12;
        let tlen = i16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2 + tlen + 8;
        let rb_len = i32::from_be_bytes([body[p], body[p + 1], body[p + 2], body[p + 3]]) as usize;
        p += 4;
        let rb = &body[p..p + rb_len];
        assert_eq!(rb[16], 2);
        let stored_crc = u32::from_be_bytes([rb[17], rb[18], rb[19], rb[20]]);
        assert_eq!(stored_crc, crc32c(&rb[21..]));
        assert_eq!(i16::from_be_bytes([rb[21], rb[22]]) & 0x07, 2);
        let decoded = decode_record_batch_v2(rb).unwrap();
        assert!(String::from_utf8_lossy(&decoded[0].value).contains("snappy-payload-data"));

        let mut resp = BytesMut::new();
        resp.put_i32(corr_id);
        resp.put_i32(1);
        resp.put_i16(10);
        resp.put_slice(b"iot-snappy");
        resp.put_i32(1);
        resp.put_i32(0);
        resp.put_i16(0);
        resp.put_i64(500);
        resp.put_i64(-1);
        resp.put_i32(0);
        let mut frame = BytesMut::new();
        frame.put_i32(resp.len() as i32);
        frame.put_slice(&resp);
        sock.write_all(&frame).await.unwrap();
    })
}

#[cfg(feature = "mq")]
#[tokio::test]
async fn test_kafka_metadata_leader_redirect_and_snappy_batch() {
    let leader_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let leader_addr = leader_listener.local_addr().unwrap();
    let leader_port = leader_addr.port() as i32;

    let follower_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let follower_addr = follower_listener.local_addr().unwrap().to_string();

    let follower_srv = spawn_mock_kafka_redirect_follower(follower_listener, leader_port);
    let leader_srv = spawn_mock_kafka_snappy_leader(leader_listener);

    let sink = KafkaSink::new(
        "kafka-redirect",
        KafkaSinkConfig {
            broker: follower_addr,
            bootstrap_brokers: vec![],
            topic: "iot-snappy".into(),
            partition: Some(0),
            num_partitions: 1,
            key_template: Some("k1".into()),
            value_template: None,
            acks: 1,
            timeout_ms: 3000,
            client_id: "emqx-prod".into(),
            pool_size: 2,
            discover_metadata: false,
            metadata_ttl_ms: 60_000,
            max_redirect_retries: 2,
            compression: KafkaCompression::Snappy,
            tls: None,
            sasl: None,
        },
    )
    .unwrap();

    sink.send_one(&BridgeMessage::new(
        "sensors/1",
        b"snappy-payload-data-snappy-payload-data-snappy-payload-data".to_vec(),
    ))
    .await
    .unwrap();

    assert_eq!(
        sink.cached_leader("iot-snappy", 0).as_deref(),
        Some(leader_addr.to_string().as_str())
    );
    follower_srv.await.unwrap();
    leader_srv.await.unwrap();
}

#[cfg(any(feature = "db", feature = "mq"))]
fn build_self_signed_tls_acceptor() -> (String, tokio_rustls::TlsAcceptor) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let ca_pem = certified.cert.pem();
    let cert_der = certified.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    let server_cfg =
        rustls::ServerConfig::builder_with_provider(relayx_common::tls::ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
    (
        ca_pem,
        tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)),
    )
}

#[cfg(feature = "mq")]
fn spawn_mock_kafka_tls_plain_server(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut s = acceptor.accept(tcp).await.unwrap();
        for step in 0..3 {
            let mut lb = [0u8; 4];
            s.read_exact(&mut lb).await.unwrap();
            let mut body = vec![0u8; i32::from_be_bytes(lb) as usize];
            s.read_exact(&mut body).await.unwrap();
            let api_key = i16::from_be_bytes([body[0], body[1]]);
            let cid = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            let mut resp = BytesMut::new();
            if step == 0 {
                assert_eq!(api_key, 17);
                resp.put_i32(cid);
                resp.put_i16(0);
                resp.put_i32(1);
                resp.put_i16(5);
                resp.put_slice(b"PLAIN");
            } else if step == 1 {
                assert_eq!(api_key, 36);
                assert!(body.windows(16).any(|w| w == b"\0alice\0secret123"));
                resp.put_i32(cid);
                resp.put_i16(0);
                resp.put_i16(-1);
                resp.put_i32(0);
                resp.put_i64(0);
            } else {
                assert_eq!(api_key, 0);
                resp.put_i32(cid);
                resp.put_i32(1);
                resp.put_i16(6);
                resp.put_slice(b"secure");
                resp.put_i32(1);
                resp.put_i32(0);
                resp.put_i16(0);
                resp.put_i64(1);
                resp.put_i64(-1);
                resp.put_i32(0);
            }
            let mut frame = BytesMut::new();
            frame.put_i32(resp.len() as i32);
            frame.put_slice(&resp);
            s.write_all(&frame).await.unwrap();
            s.flush().await.unwrap();
        }
    })
}

#[cfg(feature = "mq")]
fn verify_kafka_scram_client_final(
    cfin: &str,
    client_first_bare: &str,
    server_first: &str,
    stored_key: &[u8; 32],
    server_key: &[u8; 32],
) -> String {
    use base64::Engine as _;
    let (without_proof, proof_b64) = cfin.rsplit_once(",p=").unwrap();
    let auth_msg = format!("{},{},{}", client_first_bare, server_first, without_proof);
    let client_sig = auth_tls::hmac_sha256_32(stored_key, auth_msg.as_bytes());
    let got_proof = base64::engine::general_purpose::STANDARD
        .decode(proof_b64)
        .unwrap();
    let mut recovered_ck = [0u8; 32];
    for i in 0..32 {
        recovered_ck[i] = got_proof[i] ^ client_sig[i];
    }
    assert_eq!(auth_tls::sha256_32(&recovered_ck), *stored_key);
    let srv_sig = auth_tls::hmac_sha256_32(server_key, auth_msg.as_bytes());
    format!(
        "v={}",
        base64::engine::general_purpose::STANDARD.encode(srv_sig)
    )
}

#[cfg(feature = "mq")]
fn spawn_mock_kafka_scram_server(listener: TcpListener) -> tokio::task::JoinHandle<()> {
    use base64::Engine as _;
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let salt = b"fixed-scram-salt";
        let salt_b64 = base64::engine::general_purpose::STANDARD.encode(salt);
        let iters = 4096u32;
        let salted = auth_tls::pbkdf2_hmac_sha256(b"s3cr3t!", salt, iters);
        let stored_key = auth_tls::sha256_32(&auth_tls::hmac_sha256_32(&salted, b"Client Key"));
        let server_key = auth_tls::hmac_sha256_32(&salted, b"Server Key");

        let mut client_first_bare = String::new();
        let mut server_first = String::new();
        for step in 0..4 {
            let mut lb = [0u8; 4];
            s.read_exact(&mut lb).await.unwrap();
            let mut body = vec![0u8; i32::from_be_bytes(lb) as usize];
            s.read_exact(&mut body).await.unwrap();
            let api_key = i16::from_be_bytes([body[0], body[1]]);
            let cid = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            let payload_off = 10 + i16::from_be_bytes([body[8], body[9]]) as usize;
            let mut resp = BytesMut::new();
            match step {
                0 => {
                    assert_eq!(api_key, 17);
                    resp.put_i32(cid);
                    resp.put_i16(0);
                    resp.put_i32(1);
                    resp.put_i16(13);
                    resp.put_slice(b"SCRAM-SHA-256");
                }
                1 => {
                    assert_eq!(api_key, 36);
                    let blen = i32::from_be_bytes([
                        body[payload_off],
                        body[payload_off + 1],
                        body[payload_off + 2],
                        body[payload_off + 3],
                    ]) as usize;
                    let cf = std::str::from_utf8(&body[payload_off + 4..payload_off + 4 + blen])
                        .unwrap();
                    client_first_bare = cf.strip_prefix("n,,").unwrap().to_string();
                    let c_nonce = client_first_bare.split("r=").nth(1).unwrap();
                    server_first = format!("r={}srvnonce,s={},i={}", c_nonce, salt_b64, iters);
                    resp.put_i32(cid);
                    resp.put_i16(0);
                    resp.put_i16(-1);
                    resp.put_i32(server_first.len() as i32);
                    resp.put_slice(server_first.as_bytes());
                    resp.put_i64(0);
                }
                2 => {
                    assert_eq!(api_key, 36);
                    let blen = i32::from_be_bytes([
                        body[payload_off],
                        body[payload_off + 1],
                        body[payload_off + 2],
                        body[payload_off + 3],
                    ]) as usize;
                    let cfin = std::str::from_utf8(&body[payload_off + 4..payload_off + 4 + blen])
                        .unwrap();
                    let server_final = verify_kafka_scram_client_final(
                        cfin,
                        &client_first_bare,
                        &server_first,
                        &stored_key,
                        &server_key,
                    );
                    resp.put_i32(cid);
                    resp.put_i16(0);
                    resp.put_i16(-1);
                    resp.put_i32(server_final.len() as i32);
                    resp.put_slice(server_final.as_bytes());
                    resp.put_i64(0);
                }
                _ => {
                    assert_eq!(api_key, 0);
                    resp.put_i32(cid);
                    resp.put_i32(1);
                    resp.put_i16(5);
                    resp.put_slice(b"scram");
                    resp.put_i32(1);
                    resp.put_i32(0);
                    resp.put_i16(0);
                    resp.put_i64(42);
                    resp.put_i64(-1);
                    resp.put_i32(0);
                }
            }
            let mut frame = BytesMut::new();
            frame.put_i32(resp.len() as i32);
            frame.put_slice(&resp);
            s.write_all(&frame).await.unwrap();
        }
    })
}

#[cfg(feature = "mq")]
#[tokio::test]
async fn test_kafka_sasl_plain_scram_sha256_and_tls_loopback() {
    let (ca_pem, acceptor) = build_self_signed_tls_acceptor();

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap().to_string();
    let tls_srv = spawn_mock_kafka_tls_plain_server(tls_listener, acceptor);

    let tls_sink = KafkaSink::new(
        "kafka-tls-plain",
        KafkaSinkConfig {
            broker: tls_addr,
            bootstrap_brokers: vec![],
            topic: "secure".into(),
            partition: Some(0),
            num_partitions: 1,
            key_template: None,
            value_template: None,
            acks: 1,
            timeout_ms: 4000,
            client_id: "emqx".into(),
            pool_size: 2,
            discover_metadata: false,
            metadata_ttl_ms: 60_000,
            max_redirect_retries: 1,
            compression: KafkaCompression::None,
            tls: Some(KafkaTlsConfig {
                ca_cert_pem: Some(ca_pem),
                server_name: Some("localhost".into()),
                ..Default::default()
            }),
            sasl: Some(KafkaSaslConfig {
                mechanism: KafkaSaslMechanism::Plain,
                username: "alice".into(),
                password: "secret123".into(),
            }),
        },
    )
    .unwrap();
    tls_sink
        .send_one(&BridgeMessage::new("t/tls", b"encrypted".to_vec()))
        .await
        .unwrap();
    tls_srv.await.unwrap();

    let scram_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let scram_addr = scram_listener.local_addr().unwrap().to_string();
    let scram_srv = spawn_mock_kafka_scram_server(scram_listener);

    let scram_sink = KafkaSink::new(
        "kafka-scram",
        KafkaSinkConfig {
            broker: scram_addr,
            bootstrap_brokers: vec![],
            topic: "scram".into(),
            partition: Some(0),
            num_partitions: 1,
            key_template: None,
            value_template: None,
            acks: 1,
            timeout_ms: 4000,
            client_id: "emqx".into(),
            pool_size: 2,
            discover_metadata: false,
            metadata_ttl_ms: 60_000,
            max_redirect_retries: 1,
            compression: KafkaCompression::None,
            tls: None,
            sasl: Some(KafkaSaslConfig {
                mechanism: KafkaSaslMechanism::ScramSha256,
                username: "bob".into(),
                password: "s3cr3t!".into(),
            }),
        },
    )
    .unwrap();
    scram_sink
        .send_one(&BridgeMessage::new("t/scram", b"ok".to_vec()))
        .await
        .unwrap();
    scram_srv.await.unwrap();
}

#[cfg(feature = "db")]
async fn send_pg_backend_msg<W: AsyncWriteExt + Unpin>(w: &mut W, tag: u8, body: &[u8]) {
    let mut b = BytesMut::with_capacity(5 + body.len());
    b.put_u8(tag);
    b.put_i32((4 + body.len()) as i32);
    b.put_slice(body);
    w.write_all(&b).await.unwrap();
    w.flush().await.unwrap();
}

#[cfg(feature = "db")]
async fn serve_pg_scram_auth(sock: &mut tokio::net::TcpStream) {
    use base64::Engine as _;
    let mut lb = [0u8; 4];
    sock.read_exact(&mut lb).await.unwrap();
    let slen = i32::from_be_bytes(lb) as usize;
    let mut sbody = vec![0u8; slen - 4];
    sock.read_exact(&mut sbody).await.unwrap();
    assert_eq!(
        i32::from_be_bytes([sbody[0], sbody[1], sbody[2], sbody[3]]),
        196_608
    );

    let mut auth_sasl = BytesMut::new();
    auth_sasl.put_i32(10);
    auth_sasl.put_slice(b"SCRAM-SHA-256\0\0");
    send_pg_backend_msg(sock, b'R', &auth_sasl).await;

    let mut hdr = [0u8; 5];
    sock.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[0], b'p');
    let plen = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
    let mut pbody = vec![0u8; plen];
    sock.read_exact(&mut pbody).await.unwrap();
    let mech_end = pbody.iter().position(|&b| b == 0).unwrap();
    assert_eq!(&pbody[..mech_end], b"SCRAM-SHA-256");
    let cf_len = i32::from_be_bytes([
        pbody[mech_end + 1],
        pbody[mech_end + 2],
        pbody[mech_end + 3],
        pbody[mech_end + 4],
    ]) as usize;
    let cf = std::str::from_utf8(&pbody[mech_end + 5..mech_end + 5 + cf_len]).unwrap();
    let cf_bare = cf.strip_prefix("n,,").unwrap();
    let c_nonce = cf_bare.split("r=").nth(1).unwrap();

    let salt = b"pg-salt-1234";
    let salt_b64 = base64::engine::general_purpose::STANDARD.encode(salt);
    let iters = 4096u32;
    let server_first = format!("r={}pgsrv,s={},i={}", c_nonce, salt_b64, iters);
    let mut cont = BytesMut::new();
    cont.put_i32(11);
    cont.put_slice(server_first.as_bytes());
    send_pg_backend_msg(sock, b'R', &cont).await;

    sock.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[0], b'p');
    let plen2 = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
    let mut pbody2 = vec![0u8; plen2];
    sock.read_exact(&mut pbody2).await.unwrap();
    let cfin = std::str::from_utf8(&pbody2).unwrap();
    let (without_proof, proof_b64) = cfin.rsplit_once(",p=").unwrap();

    let salted = auth_tls::pbkdf2_hmac_sha256(b"pgpass", salt, iters);
    let ck = auth_tls::hmac_sha256_32(&salted, b"Client Key");
    let sk = auth_tls::sha256_32(&ck);
    let svk = auth_tls::hmac_sha256_32(&salted, b"Server Key");
    let auth_msg = format!("{},{},{}", cf_bare, server_first, without_proof);
    let csig = auth_tls::hmac_sha256_32(&sk, auth_msg.as_bytes());
    let got_proof = base64::engine::general_purpose::STANDARD
        .decode(proof_b64)
        .unwrap();
    let mut rec_ck = [0u8; 32];
    for i in 0..32 {
        rec_ck[i] = got_proof[i] ^ csig[i];
    }
    assert_eq!(auth_tls::sha256_32(&rec_ck), sk);

    let ssig = auth_tls::hmac_sha256_32(&svk, auth_msg.as_bytes());
    let sfin = format!(
        "v={}",
        base64::engine::general_purpose::STANDARD.encode(ssig)
    );
    let mut fin_msg = BytesMut::new();
    fin_msg.put_i32(12);
    fin_msg.put_slice(sfin.as_bytes());
    send_pg_backend_msg(sock, b'R', &fin_msg).await;
    send_pg_backend_msg(sock, b'R', &0i32.to_be_bytes()).await;
    send_pg_backend_msg(sock, b'Z', b"I").await;
}

#[cfg(feature = "db")]
fn spawn_mock_pg_scram_server(
    listener: TcpListener,
) -> tokio::task::JoinHandle<(String, Vec<String>)> {
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        serve_pg_scram_auth(&mut sock).await;
        let mut hdr = [0u8; 5];
        let mut captured_sql = String::new();
        let mut captured_params: Vec<String> = Vec::new();
        let mut exec_count = 0usize;
        loop {
            if sock.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let tag = hdr[0];
            let blen = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
            let mut body = vec![0u8; blen];
            if blen > 0 {
                sock.read_exact(&mut body).await.unwrap();
            }
            match tag {
                b'P' => {
                    let stmt_end = body.iter().position(|&b| b == 0).unwrap();
                    let sql_rest = &body[stmt_end + 1..];
                    let sql_end = sql_rest.iter().position(|&b| b == 0).unwrap();
                    assert!(
                        captured_sql.is_empty(),
                        "repeated Parse for cached statement"
                    );
                    captured_sql = String::from_utf8_lossy(&sql_rest[..sql_end]).into_owned();
                    send_pg_backend_msg(&mut sock, b'1', &[]).await;
                }
                b'D' => {
                    let mut pd = BytesMut::new();
                    pd.put_i16(4);
                    for _ in 0..4 {
                        pd.put_i32(705);
                    }
                    send_pg_backend_msg(&mut sock, b't', &pd).await;
                    send_pg_backend_msg(&mut sock, b'n', &[]).await;
                }
                b'B' => {
                    assert!(
                        !captured_sql.is_empty(),
                        "expected a new Parse after an error"
                    );
                    let p1 = body.iter().position(|&b| b == 0).unwrap() + 1;
                    let p2 = p1 + body[p1..].iter().position(|&b| b == 0).unwrap() + 1;
                    let fmt_cnt = i16::from_be_bytes([body[p2], body[p2 + 1]]) as usize;
                    let mut pos = p2 + 2 + fmt_cnt * 2;
                    let pcount = i16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
                    pos += 2;
                    if exec_count == 0 {
                        for _ in 0..pcount {
                            let vlen = i32::from_be_bytes([
                                body[pos],
                                body[pos + 1],
                                body[pos + 2],
                                body[pos + 3],
                            ]) as usize;
                            pos += 4;
                            captured_params
                                .push(String::from_utf8_lossy(&body[pos..pos + vlen]).into_owned());
                            pos += vlen;
                        }
                    }
                    send_pg_backend_msg(&mut sock, b'2', &[]).await;
                }
                b'E' => {
                    exec_count += 1;
                    if matches!(exec_count, 2 | 3) {
                        captured_sql.clear();
                        let err: &[u8] = if exec_count == 2 {
                            b"SERROR\0C23505\0Mduplicate key value\0DKey already exists\0\0"
                        } else {
                            b"SERROR\0C26000\0Mprepared statement does not exist\0\0"
                        };
                        send_pg_backend_msg(&mut sock, b'E', err).await;
                    } else {
                        send_pg_backend_msg(&mut sock, b'C', b"INSERT 0 1\0").await;
                    }
                }
                b'C' => send_pg_backend_msg(&mut sock, b'3', &[]).await,
                b'S' => {
                    send_pg_backend_msg(&mut sock, b'Z', b"I").await;
                    if exec_count == 4 {
                        break;
                    }
                }
                _ => {}
            }
        }
        (captured_sql, captured_params)
    })
}

#[cfg(feature = "db")]
fn spawn_mock_pg_tls_auth_server(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut ssl_req = [0u8; 8];
        tcp.read_exact(&mut ssl_req).await.unwrap();
        assert_eq!(ssl_req, [0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F]);
        tcp.write_all(b"S").await.unwrap();
        tcp.flush().await.unwrap();

        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut lb = [0u8; 4];
        tls.read_exact(&mut lb).await.unwrap();
        let mut sbody = vec![0u8; i32::from_be_bytes(lb) as usize - 4];
        tls.read_exact(&mut sbody).await.unwrap();

        // Request CleartextPassword (code 3) over verified TLS 1.3 tunnel
        send_pg_backend_msg(&mut tls, b'R', &3i32.to_be_bytes()).await;

        let mut hdr = [0u8; 5];
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], b'p');
        let plen = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut pbody = vec![0u8; plen];
        tls.read_exact(&mut pbody).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&pbody).unwrap().trim_end_matches('\0'),
            "tlssecret"
        );

        send_pg_backend_msg(&mut tls, b'R', &0i32.to_be_bytes()).await;
        send_pg_backend_msg(&mut tls, b'Z', b"I").await;
        let mut executed = false;
        loop {
            if tls.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let tag = hdr[0];
            let blen = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
            let mut body = vec![0u8; blen];
            if blen > 0 {
                tls.read_exact(&mut body).await.unwrap();
            }
            match tag {
                b'P' => send_pg_backend_msg(&mut tls, b'1', &[]).await,
                b'D' => {
                    let mut pd = BytesMut::new();
                    pd.put_i16(2);
                    pd.put_i32(705);
                    pd.put_i32(705);
                    send_pg_backend_msg(&mut tls, b't', &pd).await;
                    send_pg_backend_msg(&mut tls, b'n', &[]).await;
                }
                b'B' => send_pg_backend_msg(&mut tls, b'2', &[]).await,
                b'E' => {
                    executed = true;
                    send_pg_backend_msg(&mut tls, b'C', b"INSERT 0 1\0").await;
                }
                b'C' => send_pg_backend_msg(&mut tls, b'3', &[]).await,
                b'S' => {
                    send_pg_backend_msg(&mut tls, b'Z', b"I").await;
                    if executed {
                        break;
                    }
                }
                _ => {}
            }
        }
    })
}

#[cfg(feature = "db")]
#[tokio::test]
async fn pg_wire_timeout_closes_the_cached_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink = PgWireSink::new(
        "timeout",
        serde_json::from_value(serde_json::json!({
            "server": listener.local_addr().unwrap().to_string(), "timeout_ms": 500
        }))
        .unwrap(),
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let len = sock.read_u32().await.unwrap();
        sock.read_exact(&mut vec![0; len as usize - 4])
            .await
            .unwrap();
        send_pg_backend_msg(&mut sock, b'R', &0i32.to_be_bytes()).await;
        send_pg_backend_msg(&mut sock, b'Z', b"I").await;
        // Leave the Parse unanswered and wait for the client to close.
        assert_eq!(sock.read_u8().await.unwrap(), b'P');
        sock.read_to_end(&mut Vec::new()).await.unwrap();
    });
    assert!(matches!(
        sink.send_one(&BridgeMessage::new("sensor", vec![])).await,
        Err(BridgeError::Timeout)
    ));
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[cfg(feature = "db")]
#[tokio::test]
async fn test_pg_wire_scram_sha256_tls_and_extended_query() {
    let pg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pg_addr = pg_listener.local_addr().unwrap().to_string();
    let pg_srv = spawn_mock_pg_scram_server(pg_listener);

    let pg_sink = PgWireSink::new(
        "pg-scram",
        PgWireConfig {
            server: pg_addr,
            username: "iot".into(),
            password: "pgpass".into(),
            database: "tsdb".into(),
            table: "readings".into(),
            sql: None,
            params: vec![
                ("device".into(), "${clientid}".into()),
                ("temp".into(), "${payload.temp}".into()),
            ],
            ssl_mode: PgSslMode::Disable,
            tls: None,
            pool_size: 2,
            timeout_ms: 4000,
        },
    )
    .unwrap();

    let mut sqli_msg = BridgeMessage::new("sensors/1", br#"{"temp":31.5}"#.to_vec());
    sqli_msg.client_id = "dev'; DROP TABLE readings; --".into();
    let batch = [sqli_msg.clone(), sqli_msg];
    pg_sink.send_batch(&batch).await.unwrap();
    let err = pg_sink.send_batch(&batch).await.unwrap_err();
    assert!(err.to_string().contains("23505"), "got error: {}", err);
    let err = pg_sink.send_batch(&batch).await.unwrap_err();
    assert!(err.to_string().contains("26000"), "got error: {}", err);
    pg_sink.send_batch(&batch).await.unwrap();

    let (sql, params) = pg_srv.await.unwrap();
    assert_eq!(
        sql,
        "INSERT INTO readings (device, temp) VALUES ($1, $2), ($3, $4)"
    );
    assert_eq!(
        params,
        vec![
            "dev'; DROP TABLE readings; --",
            "31.5",
            "dev'; DROP TABLE readings; --",
            "31.5"
        ]
    );

    let (ca_pem, acceptor) = build_self_signed_tls_acceptor();
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap().to_string();
    let tls_srv = spawn_mock_pg_tls_auth_server(tls_listener, acceptor);

    let ts_wire = TimescaleDbSink::new(
        "ts-wire-tls",
        TimescaleDbSinkConfig {
            endpoint: tls_addr.clone(),
            table: "metrics".into(),
            mode: TimescaleMode::Wire,
            bearer_token: None,
            api_key: None,
            columns: vec![],
            timeout_ms: 4000,
            wire: Some(PgWireConfig {
                server: tls_addr,
                username: "pguser".into(),
                password: "tlssecret".into(),
                database: "tsdb".into(),
                table: "metrics".into(),
                sql: Some("INSERT INTO metrics (topic, val) VALUES ($1, $2)".into()),
                params: vec![
                    ("topic".into(), "${topic}".into()),
                    ("val".into(), "${payload.v}".into()),
                ],
                ssl_mode: PgSslMode::Require,
                tls: Some(ClientTlsConfig {
                    ca_cert_pem: Some(ca_pem),
                    server_name: Some("localhost".into()),
                    ..Default::default()
                }),
                pool_size: 2,
                timeout_ms: 4000,
            }),
        },
    )
    .unwrap();
    ts_wire
        .send_one(&BridgeMessage::new("iot/a", br#"{"v":42}"#.to_vec()))
        .await
        .unwrap();
    tls_srv.await.unwrap();
}

fn spill_config() -> (BufferConfig, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "relayx-spill-{}",
        BridgeMessage::new("", vec![]).id
    ));
    (
        BufferConfig {
            max_memory_items: 1,
            disk_dir: Some(dir.clone()),
            ..Default::default()
        },
        dir,
    )
}

fn spill_message(topic: &str) -> BridgeMessage {
    let mut msg = BridgeMessage::new(topic, vec![1]);
    msg.id = topic.to_string();
    msg.timestamp_ms = 42;
    msg
}

fn topics(messages: &[BridgeMessage]) -> Vec<&str> {
    messages.iter().map(|m| m.topic.as_str()).collect()
}

#[test]
fn spill_drop_oldest_with_memory_head_and_disk_head() {
    for memory_head in [true, false] {
        let (mut cfg, dir) = spill_config();
        let bytes = 4 + serde_json::to_vec(&spill_message("a")).unwrap().len() as u64;
        cfg.max_disk_bytes = bytes * 2;
        let buf = HybridBuffer::new(cfg.clone()).unwrap();
        for topic in ["a", "b", "c"] {
            buf.push(spill_message(topic));
        }
        if !memory_head {
            assert_eq!(topics(&buf.pop_batch(1)), ["a"]);
        }
        assert_eq!(buf.push(spill_message("d")), PushResult::DroppedOldest);
        assert_eq!(buf.disk_bytes(), 2 * bytes);
        if memory_head {
            assert_eq!(buf.len(), 3);
            assert_eq!(topics(&buf.pop_batch(10)), ["b", "c", "d"]);
        } else {
            assert_eq!(buf.len(), 2);
            buf.stop();
            let buf = HybridBuffer::new(cfg).unwrap();
            assert_eq!(topics(&buf.pop_batch(10)), ["c", "d"]);
            assert_eq!((buf.len(), buf.disk_bytes()), (0, 0));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn spill_lease_abort_retry_and_restart_preserve_prefix_order() {
    let (cfg, dir) = spill_config();
    let buf = HybridBuffer::new(cfg.clone()).unwrap();
    for topic in ["a", "b", "c", "d"] {
        buf.push(spill_message(topic));
    }
    let lease = buf.pop_leased_batch(10).unwrap().unwrap();
    assert_eq!(topics(lease.messages()), ["a", "b", "c", "d"]);
    assert!(buf.disk_bytes() > 0);
    lease.abort_lease();
    let batch = buf.pop_batch(3);
    assert_eq!(topics(&batch), ["a", "b", "c"]);
    assert_eq!(buf.requeue_front(batch), 0);
    let lease = buf.pop_leased_batch(2).unwrap().unwrap();
    assert_eq!(topics(lease.messages()), ["a", "b"]);
    lease.commit_lease().unwrap();
    let lease = buf.pop_leased_batch(2).unwrap().unwrap();
    assert_eq!(topics(lease.messages()), ["c", "d"]);
    assert!(buf.disk_bytes() > 0);
    drop(lease);
    buf.stop();
    let buf = HybridBuffer::new(cfg).unwrap();
    assert_eq!(topics(&buf.pop_batch(5)), ["c", "d"]);
    assert!(buf.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn spill_oversize_transient_failure_and_truncated_tail() {
    let (mut cfg, dir) = spill_config();
    cfg.max_disk_bytes = 1024;
    let buf = HybridBuffer::new(cfg.clone()).unwrap();
    buf.push(spill_message("a"));
    let oversized = BridgeMessage::new("long", vec![1; 1024]);
    assert!(matches!(
        buf.try_push(oversized),
        Err(BridgeError::Serialization(_))
    ));
    assert_eq!(buf.len(), 1);
    buf.push(spill_message("b"));
    buf.push(spill_message("c"));
    buf.pop_batch(1);
    let path = dir.join("seg_000000000001.bin");
    buf.flush_disk().unwrap();
    let hidden = dir.join("unavailable");
    std::fs::rename(&path, &hidden).unwrap();
    assert!(matches!(buf.pop_leased_batch(1), Err(BridgeError::Io(_))));
    assert_eq!(buf.len(), 2);
    std::fs::rename(&hidden, &path).unwrap();
    let bytes = buf.disk_bytes();
    buf.stop();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(bytes - 1)
        .unwrap();
    let buf = HybridBuffer::new(cfg).unwrap();
    assert_eq!((buf.len(), buf.disk_bytes()), (1, bytes / 2));
    assert_eq!(topics(&buf.pop_batch(2)), ["b"]);
    assert!(std::fs::read_dir(&dir).unwrap().any(|e| e
        .unwrap()
        .path()
        .extension()
        .is_some_and(|ext| ext == "corrupt")));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn manager_hot_replacement_keeps_queue_and_reports_failed_admission() {
    let mgr = BridgeManager::new();
    let mut spec = BridgeSpec {
        id: "queue".into(),
        name: "queue".into(),
        enable: true,
        topics: vec![],
        buffer: BufferConfig {
            max_memory_items: 1,
            batch_size: 10,
            batch_time_ms: 60_000,
            overflow_policy: OverflowPolicy::DropNewest,
            ..Default::default()
        },
        circuit_breaker: CircuitBreakerConfig::default(),
        config: BridgeConfig::Webhook(
            serde_json::from_value(serde_json::json!({
                "url": "http://127.0.0.1:1/hook"
            }))
            .unwrap(),
        ),
    };
    mgr.create_or_update(spec.clone()).unwrap();
    mgr.send_to_bridge("queue", spill_message("a")).unwrap();
    assert!(matches!(
        mgr.send_to_bridge("queue", spill_message("b")),
        Err(BridgeError::BufferFull)
    ));
    spec.buffer.overflow_policy = OverflowPolicy::DropOldest;
    let view = mgr.create_or_update(spec.clone()).unwrap();
    assert_eq!(view.metrics.buffered, 1);
    mgr.send_to_bridge("queue", spill_message("c")).unwrap();
    assert_eq!(mgr.get("queue").unwrap().metrics.dropped, 1);
    let (cfg, dir) = spill_config();
    spec.buffer.disk_dir = cfg.disk_dir;
    mgr.create_or_update(spec.clone()).unwrap();
    mgr.send_to_bridge("queue", spill_message("d")).unwrap();
    let mut moved = spec.clone();
    let other = dir.join("not-created");
    moved.buffer.disk_dir = Some(other.clone());
    assert!(mgr.create_or_update(moved).is_err());
    assert!(!other.exists());
    let mut duplicate = spec.clone();
    duplicate.id = "other".into();
    assert!(mgr.create_or_update(duplicate).is_err());
    spec.enable = false;
    assert_eq!(
        mgr.create_or_update(spec.clone()).unwrap().metrics.buffered,
        2
    );
    spec.enable = true;
    assert_eq!(mgr.create_or_update(spec).unwrap().metrics.buffered, 2);
    mgr.shutdown_all();
    assert!(!mgr.has_active_bridges());
    assert!(matches!(
        mgr.send_to_bridge("queue", spill_message("e")),
        Err(BridgeError::Stopped)
    ));
    assert!(mgr.delete("queue"));
    assert!(!mgr.has_active_bridges());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn cancelled_backoff_aborts_lease_and_releases_half_open_probe() {
    struct Offline(tokio::sync::Notify);
    #[async_trait::async_trait]
    impl Connector for Offline {
        fn name(&self) -> &str {
            "offline"
        }
        fn connector_type(&self) -> &'static str {
            "offline"
        }
        async fn connect(&self) -> Result<(), BridgeError> {
            Ok(())
        }
        async fn disconnect(&self) -> Result<(), BridgeError> {
            Ok(())
        }
        async fn health_check(&self) -> BridgeHealth {
            BridgeHealth::Stopped
        }
    }
    #[async_trait::async_trait]
    impl Sink for Offline {
        async fn send_batch(&self, _: &[BridgeMessage]) -> Result<(), BridgeError> {
            self.0.notify_one();
            Err(BridgeError::Connection("offline".into()))
        }
    }
    let (mut cfg, dir) = spill_config();
    cfg.batch_size = 3;
    cfg.retry_backoff_ms = 5_000;
    let buffer = Arc::new(HybridBuffer::new(cfg.clone()).unwrap());
    for topic in ["a", "b", "c"] {
        buffer.push(spill_message(topic));
    }
    let breaker = Arc::new(CircuitBreaker::new(CircuitBreakerConfig {
        enabled: true,
        failure_threshold: 1,
        reset_timeout_ms: 1,
        half_open_max_probes: 1,
    }));
    breaker.try_acquire().unwrap().record_failure();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let sink = Arc::new(Offline(tokio::sync::Notify::new()));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(run_sink_worker(
        sink.clone(),
        buffer.clone(),
        breaker.clone(),
        Arc::new(BridgeMetrics::default()),
        Arc::new(parking_lot::RwLock::new(BridgeHealth::Stopped)),
        cfg,
        rx,
    ));
    tokio::time::timeout(Duration::from_secs(2), sink.0.notified())
        .await
        .unwrap();
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(breaker.metrics().half_open_in_flight, 0);
    assert_eq!(breaker.state(), CircuitState::HalfOpen);
    assert_eq!(topics(&buffer.pop_batch(4)), ["a", "b", "c"]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lease_commit_preserves_concurrent_tail_append_and_failed_cursor_write() {
    let (cfg, dir) = spill_config();
    let buf = HybridBuffer::new(cfg.clone()).unwrap();
    for topic in ["a", "b"] {
        buf.push(spill_message(topic));
    }
    let lease = buf.pop_leased_batch(2).unwrap().unwrap();
    assert_eq!(buf.push(spill_message("c")), PushResult::SpilledToDisk);
    std::fs::create_dir(dir.join("cursor.tmp")).unwrap();
    assert!(matches!(lease.commit_lease(), Err(BridgeError::Io(_))));
    assert_eq!(buf.len(), 3);
    std::fs::remove_dir(dir.join("cursor.tmp")).unwrap();
    let lease = buf.pop_leased_batch(3).unwrap().unwrap();
    assert_eq!(topics(lease.messages()), ["a", "b", "c"]);
    assert_eq!(buf.push(spill_message("d")), PushResult::SpilledToDisk);
    lease.commit_lease().unwrap();
    buf.stop();
    let buf = HybridBuffer::new(cfg).unwrap();
    assert_eq!(topics(&buf.pop_batch(5)), ["d"]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn drop_oldest_protects_only_the_leased_prefix_and_preserves_the_tail_on_replacement() {
    let cfg = BufferConfig {
        max_memory_items: 3,
        overflow_policy: OverflowPolicy::DropOldest,
        ..Default::default()
    };
    let buf = HybridBuffer::new(cfg.clone()).unwrap();
    for topic in ["a", "b", "c"] {
        buf.push(spill_message(topic));
    }
    let lease = buf.pop_leased_batch(1).unwrap().unwrap();
    for topic in ["d", "e", "f"] {
        assert_eq!(buf.push(spill_message(topic)), PushResult::DroppedOldest);
    }
    assert_eq!(topics(lease.messages()), ["a"]);
    lease.abort_lease();
    let lease = buf.pop_leased_batch(2).unwrap().unwrap();
    assert_eq!(topics(lease.messages()), ["a", "e"]);
    assert_eq!(buf.push(spill_message("g")), PushResult::DroppedOldest);
    lease.abort_lease();
    let prepared = HybridBuffer::new(cfg.clone()).unwrap();
    buf.stop();
    let new = HybridBuffer::replace(&buf, cfg, Some(prepared)).unwrap();
    let lease = new.pop_leased_batch(3).unwrap().unwrap();
    assert_eq!(topics(lease.messages()), ["a", "e", "g"]);
    assert_eq!(new.push(spill_message("h")), PushResult::DroppedNewest);
    lease.commit_lease().unwrap();
    assert!(new.is_empty());
}

#[test]
fn spill_eviction_advances_in_place_and_rolls_back_on_failed_cursor_swap() {
    let (mut cfg, dir) = spill_config();
    let bytes = 4 + serde_json::to_vec(&spill_message("a")).unwrap().len() as u64;
    cfg.max_disk_bytes = 2 * bytes;
    let buf = HybridBuffer::new(cfg.clone()).unwrap();
    for topic in ["a", "b", "c"] {
        buf.push(spill_message(topic));
    }
    buf.pop_batch(1);
    let path = dir.join("seg_000000000001.bin");
    for topic in ["d", "e", "f"] {
        assert_eq!(buf.push(spill_message(topic)), PushResult::DroppedOldest);
    }
    buf.flush_disk().unwrap();
    assert_eq!(buf.disk_bytes(), bytes * 2);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), bytes * 5);
    std::fs::create_dir(dir.join("cursor.tmp")).unwrap();
    assert_eq!(
        buf.try_push(spill_message("g")).unwrap(),
        PushResult::DroppedOldest
    );
    assert!(matches!(buf.flush_disk(), Err(BridgeError::Io(_))));
    assert_eq!(buf.disk_bytes(), bytes * 2);
    std::fs::remove_dir(dir.join("cursor.tmp")).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), bytes * 5);
    buf.stop();
    let buf = HybridBuffer::new(cfg).unwrap();
    assert_eq!(topics(&buf.pop_batch(1)), ["e"]);
    assert_eq!(buf.disk_bytes(), bytes);
    assert_eq!(buf.push(spill_message("h")), PushResult::SpilledToDisk);
    assert_eq!(topics(&buf.pop_batch(3)), ["f", "h"]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stopped_worker_cannot_commit_a_transferred_lease() {
    let (cfg, dir) = spill_config();
    let buf = HybridBuffer::new(cfg.clone()).unwrap();
    for topic in ["a", "b", "c"] {
        buf.push(spill_message(topic));
    }
    let lease = buf.pop_leased_batch(2).unwrap().unwrap();
    buf.stop();
    let new = HybridBuffer::replace(&buf, cfg, None).unwrap();
    assert!(matches!(lease.commit_lease(), Err(BridgeError::Stopped)));
    assert_eq!(topics(&new.pop_batch(3)), ["a", "b", "c"]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn leased_memory_does_not_pin_an_unleased_disk_head() {
    let (mut cfg, dir) = spill_config();
    cfg.max_disk_bytes = 4 + serde_json::to_vec(&spill_message("a")).unwrap().len() as u64;
    let buf = HybridBuffer::new(cfg).unwrap();
    buf.push(spill_message("a"));
    buf.push(spill_message("b"));
    let lease = buf.pop_leased_batch(1).unwrap().unwrap();
    assert_eq!(buf.push(spill_message("c")), PushResult::DroppedOldest);
    lease.commit_lease().unwrap();
    assert_eq!(topics(&buf.pop_batch(2)), ["c"]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(not(feature = "full"))]
#[tokio::test]
async fn disabled_bridges_deserialize_but_reject_runtime_operations() {
    use connector::probe::probe_connector_live;
    use serde_json::json;
    use ConnectorKind::*;

    let manager = BridgeManager::new();

    // An unavailable token endpoint must never precede a feature error.
    let oauth2 = OAuth2TokenProvider::new(serde_json::from_value(json!({
        "token_url":"http://127.0.0.1:1/token", "client_id":"test", "client_secret":"secret", "timeout_ms":200
    })).unwrap()).unwrap();
    let db = ("db", cfg!(feature = "db"));
    let mq = ("mq", cfg!(feature = "mq"));
    let grpc = ("grpc", cfg!(feature = "grpc"));
    let cases = [
        (
            db,
            Redis,
            json!({"type":"redis","server":"cache","command":{"cmd":"raw","args":["PING"]}}),
        ),
        (
            db,
            Mysql,
            json!({"type":"mysql","server":"db","database":"test","username":"user"}),
        ),
        (
            db,
            MongoDb,
            json!({"type":"mongodb","uri":"mongodb://db","database":"test","collection":"events"}),
        ),
        (
            db,
            Postgres,
            json!({"type":"timescaledb","mode":"wire","endpoint":"db","table":"events"}),
        ),
        (mq, Mqtt, json!({"type":"mqtt","server":"broker"})),
        (mq, Kafka, json!({"type":"kafka","broker":"k","topic":"t"})),
        (
            mq,
            Kafka,
            json!({"type":"kafka_source","broker":"k","topic":"t"}),
        ),
        (mq, RabbitMq, json!({"type":"rabbitmq","server":"r"})),
        (
            mq,
            RabbitMq,
            json!({"type":"rabbitmq_source","server":"r","queue":"events"}),
        ),
        (
            mq,
            Nats,
            json!({"type":"nats","server":"n","subject_template":"events"}),
        ),
        (
            mq,
            Pulsar,
            json!({"type":"pulsar","endpoint":"ws://broker","topic":"t"}),
        ),
        (
            grpc,
            RocketMq,
            json!({"type":"rocketmq","endpoint":"http://broker","topic":"t"}),
        ),
        (
            grpc,
            GrpcPlugin,
            json!({"type":"grpc_plugin","plugin_id":"plugin"}),
        ),
        (
            grpc,
            GrpcPlugin,
            json!({"type":"grpc_plugin_source","plugin_id":"plugin"}),
        ),
    ];
    for ((feature, enabled), kind, config) in cases {
        let spec: BridgeSpec =
            serde_json::from_value(json!({"id":"b","name":"bridge","config":config})).unwrap();
        if enabled {
            continue;
        }
        let expected = format!("requires the `{feature}` feature on `relayx-bridges`");
        let err = manager.create_or_update(spec).unwrap_err();
        assert!(
            matches!(&err, BridgeError::Config(message) if message.contains(&expected)),
            "{err}"
        );
        let result = probe_connector_live("bridge", kind, &config, Some(&oauth2)).await;
        assert!(
            !result.ok && result.message.contains(&expected),
            "{result:?}"
        );
    }
    assert_eq!(oauth2.fetch_count(), 0);
    assert!(manager.list().is_empty());
}

#[cfg(not(feature = "grpc"))]
#[tokio::test]
async fn disabled_plugin_registry_stays_empty() {
    use serde_json::json;
    let registry = ConnectorPluginRegistry::new();
    let spec = serde_json::from_value(json!({"endpoint":"http://plugin"})).unwrap();
    assert!(matches!(registry.register(spec).await,
            Err(BridgeError::Config(message)) if message.contains("`grpc` feature")));
    assert!(registry.is_empty());
    assert!(registry.list().is_empty());
    assert!(registry.get("plugin").is_none());
    assert!(!registry.unregister("plugin"));
}
