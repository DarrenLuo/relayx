//! Phase 5 loopback integration tests for Kafka Consumer Group coordination,
//! multi-broker failover, `Metadata v1` leader routing, atomic offset checkpoints,
//! and RabbitMQ AMQP 0-9-1 Consumer Source + topology declarations.

use bytes::{BufMut, BytesMut};
use parking_lot::Mutex;
use relayx_bridges::{
    encode_consumer_protocol_assignment, encode_record_batch_v2_with_compression, BridgeConfig,
    BridgeHealth, BridgeManager, BridgeMessage, BridgeSpec, BufferConfig, CircuitBreakerConfig,
    Connector, KafkaCompression, KafkaOffsetReset, KafkaRecord, KafkaSource, KafkaSourceConfig,
    OffsetCheckpointStore, RabbitMqSink, RabbitMqSinkConfig, RabbitMqSource, RabbitMqSourceConfig,
    Sink, Source,
};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const AMQP_PROTOCOL_HEADER: &[u8; 8] = b"AMQP\x00\x00\x09\x01";

fn encode_amqp_frame(frame_type: u8, channel: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(frame_type);
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.push(0xCE);
    out
}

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

async fn write_kafka_frame(sock: &mut TcpStream, body: &[u8]) {
    let mut frame = BytesMut::with_capacity(4 + body.len());
    frame.put_i32(body.len() as i32);
    frame.put_slice(body);
    let _ = sock.write_all(&frame).await;
}

async fn read_kafka_frame(sock: &mut TcpStream) -> Option<(i16, i32, Vec<u8>)> {
    let mut lb = [0u8; 4];
    sock.read_exact(&mut lb).await.ok()?;
    let len = i32::from_be_bytes(lb) as usize;
    let mut body = vec![0u8; len];
    sock.read_exact(&mut body).await.ok()?;
    let api_key = i16::from_be_bytes([body[0], body[1]]);
    let cid = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    Some((api_key, cid, body))
}

fn build_snappy_batch(base_offset: i64, records: &[KafkaRecord]) -> Vec<u8> {
    let mut rb = encode_record_batch_v2_with_compression(records, KafkaCompression::Snappy);
    rb[0..8].copy_from_slice(&base_offset.to_be_bytes());
    rb
}

fn encode_metadata_resp(cid: i32, leader_port: i32) -> BytesMut {
    let mut resp = BytesMut::new();
    resp.put_i32(cid);
    resp.put_i32(1);
    resp.put_i32(2);
    resp.put_i16(9);
    resp.put_slice(b"127.0.0.1");
    resp.put_i32(leader_port);
    resp.put_i16(-1);
    resp.put_i32(2);
    resp.put_i32(1);
    resp.put_i16(0);
    resp.put_i16(6);
    resp.put_slice(b"events");
    resp.put_u8(0);
    resp.put_i32(1);
    resp.put_i16(0);
    resp.put_i32(0);
    resp.put_i32(2);
    resp.put_i32(1);
    resp.put_i32(2);
    resp.put_i32(1);
    resp.put_i32(2);
    resp
}

fn encode_group_response(api_key: i16, cid: i32, body: &[u8], coord_port: i32) -> BytesMut {
    let mut resp = BytesMut::new();
    resp.put_i32(cid);
    match api_key {
        10 => {
            // FindCoordinatorResponse v1
            resp.put_i32(0);
            resp.put_i16(0);
            resp.put_i16(-1);
            resp.put_i32(1);
            resp.put_i16(9);
            resp.put_slice(b"127.0.0.1");
            resp.put_i32(coord_port);
        }
        11 => {
            // JoinGroupResponse v2
            resp.put_i32(0);
            resp.put_i16(0);
            resp.put_i32(7); // generation_id = 7
            resp.put_i16(5);
            resp.put_slice(b"range");
            resp.put_i16(2);
            resp.put_slice(b"m1");
            resp.put_i16(2);
            resp.put_slice(b"m1");
            resp.put_i32(1);
            resp.put_i16(2);
            resp.put_slice(b"m1");
            resp.put_i32(0);
        }
        14 => {
            // SyncGroupResponse v1
            let assigned = encode_consumer_protocol_assignment(&[("events", &[0])]);
            resp.put_i32(0);
            resp.put_i16(0);
            resp.put_i32(assigned.len() as i32);
            resp.put_slice(&assigned);
        }
        9 => {
            // OffsetFetchResponse v3 -> partition 0 committed at offset 20
            resp.put_i32(0);
            resp.put_i32(1);
            resp.put_i16(6);
            resp.put_slice(b"events");
            resp.put_i32(1);
            resp.put_i32(0);
            resp.put_i64(20);
            resp.put_i16(-1);
            resp.put_i16(0);
            resp.put_i16(0);
        }
        12 => {
            // HeartbeatResponse v1
            resp.put_i32(0);
            resp.put_i16(0);
        }
        8 => {
            // OffsetCommitResponse v2
            let _ = body;
            resp.put_i32(1);
            resp.put_i16(6);
            resp.put_slice(b"events");
            resp.put_i32(1);
            resp.put_i32(0);
            resp.put_i16(0);
        }
        _ => {}
    }
    resp
}

fn extract_offset_commit_offset(body: &[u8]) -> i64 {
    // Header: api(2)+ver(2)+cid(4)+client_id(2+n) + group(2+n) + gen(4) + member(2+n) + retention(8) + topics(4) + topic(2+n) + parts(4) + part(4) + offset(8)
    let mut p = 8;
    let cid_len = i16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2 + cid_len;
    let gid_len = i16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2 + gid_len + 4;
    let mid_len = i16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2 + mid_len + 8 + 4;
    let t_len = i16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2 + t_len + 4 + 4;
    i64::from_be_bytes([
        body[p],
        body[p + 1],
        body[p + 2],
        body[p + 3],
        body[p + 4],
        body[p + 5],
        body[p + 6],
        body[p + 7],
    ])
}

fn spawn_mock_coordinator_broker(
    listener: TcpListener,
    coord_port: i32,
    leader_port: i32,
    saw_hb: Arc<AtomicBool>,
    committed_off: Arc<AtomicI64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hb = Arc::clone(&saw_hb);
            let comm = Arc::clone(&committed_off);
            tokio::spawn(async move {
                while let Some((api_key, cid, body)) = read_kafka_frame(&mut sock).await {
                    let resp = if api_key == 3 {
                        encode_metadata_resp(cid, leader_port)
                    } else {
                        if api_key == 12 {
                            hb.store(true, Ordering::SeqCst);
                        } else if api_key == 8 {
                            comm.store(extract_offset_commit_offset(&body), Ordering::SeqCst);
                        }
                        encode_group_response(api_key, cid, &body, coord_port)
                    };
                    write_kafka_frame(&mut sock, &resp).await;
                }
            });
        }
    })
}

fn extract_fetch_offset(body: &[u8]) -> i64 {
    let mut p = 8;
    let cid_len = i16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2 + cid_len + 4 + 4 + 4 + 4 + 1 + 4;
    let t_len = i16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2 + t_len + 4 + 4;
    i64::from_be_bytes([
        body[p],
        body[p + 1],
        body[p + 2],
        body[p + 3],
        body[p + 4],
        body[p + 5],
        body[p + 6],
        body[p + 7],
    ])
}

fn spawn_mock_fetch_leader(
    listener: TcpListener,
    rb: Vec<u8>,
    expected_start_off: i64,
    first_fetch_off: Arc<AtomicI64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut served = false;
        while let Some((api_key, cid, body)) = read_kafka_frame(&mut sock).await {
            if api_key != 1 {
                continue;
            }
            let req_off = extract_fetch_offset(&body);
            let _ =
                first_fetch_off.compare_exchange(-1, req_off, Ordering::SeqCst, Ordering::SeqCst);
            let mut resp = BytesMut::new();
            resp.put_i32(cid);
            resp.put_i32(0);
            resp.put_i32(1);
            resp.put_i16(6);
            resp.put_slice(b"events");
            resp.put_i32(1);
            resp.put_i32(0);
            resp.put_i16(0);
            resp.put_i64(expected_start_off + 2);
            resp.put_i64(expected_start_off + 2);
            resp.put_i32(0);
            if !served {
                served = true;
                resp.put_i32(rb.len() as i32);
                resp.put_slice(&rb);
            } else {
                resp.put_i32(0);
            }
            write_kafka_frame(&mut sock, &resp).await;
        }
    })
}

fn base_kafka_source_cfg(broker: String, bootstrap: Vec<String>) -> KafkaSourceConfig {
    KafkaSourceConfig {
        broker,
        bootstrap_brokers: bootstrap,
        topic: "events".into(),
        partitions: vec![0],
        start_offset: KafkaOffsetReset::Earliest,
        topic_template: "kafka/${topic}/${key}".into(),
        qos: 1,
        retain: false,
        client_id: "emqx-cg-test".into(),
        max_wait_ms: 30,
        min_bytes: 1,
        max_bytes: 65_536,
        poll_interval_ms: 15,
        timeout_ms: 2_000,
        tls: None,
        sasl: None,
        group_id: None,
        offset_store_path: None,
        discover_metadata: false,
        session_timeout_ms: 10_000,
        rebalance_timeout_ms: 15_000,
        heartbeat_interval_ms: 25,
        auto_commit_interval_ms: 25,
    }
}

fn seed_stale_checkpoint(tag: &str, topic: &str, offset: i64) -> std::path::PathBuf {
    let path =
        std::env::temp_dir().join(format!("relayx_kafka_{}_{}.json", tag, std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut map = std::collections::HashMap::new();
    map.insert(0, offset);
    OffsetCheckpointStore::new(path.clone())
        .save_topic(topic, &map)
        .unwrap();
    path
}

#[tokio::test]
async fn test_kafka_consumer_group_failover_and_leader_discovery() {
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap().to_string();
    drop(dead_listener);

    let coord_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let coord_addr = coord_listener.local_addr().unwrap();
    let leader_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let leader_addr = leader_listener.local_addr().unwrap();

    let saw_hb = Arc::new(AtomicBool::new(false));
    let committed_off = Arc::new(AtomicI64::new(-1));
    let first_fetch_off = Arc::new(AtomicI64::new(-1));
    let rb = build_snappy_batch(
        20,
        &[
            KafkaRecord {
                timestamp_ms: 1_700_000_000_000,
                key: Some(b"k1".to_vec()),
                value: b"v1".to_vec(),
                headers: vec![],
            },
            KafkaRecord {
                timestamp_ms: 1_700_000_000_001,
                key: Some(b"k2".to_vec()),
                value: b"v2".to_vec(),
                headers: vec![],
            },
        ],
    );
    let _coord_srv = spawn_mock_coordinator_broker(
        coord_listener,
        coord_addr.port() as i32,
        leader_addr.port() as i32,
        Arc::clone(&saw_hb),
        Arc::clone(&committed_off),
    );
    let _leader_srv =
        spawn_mock_fetch_leader(leader_listener, rb, 20, Arc::clone(&first_fetch_off));

    let stale_ckpt = seed_stale_checkpoint("rebalance", "events", 10);
    let mut cfg = base_kafka_source_cfg(dead_addr, vec![coord_addr.to_string()]);
    cfg.timeout_ms = 400;
    cfg.discover_metadata = true;
    cfg.group_id = Some("emqx-group-1".into());
    cfg.offset_store_path = Some(stale_ckpt.clone());
    let source = Arc::new(KafkaSource::new("kafka-cg", cfg).unwrap());
    assert_eq!(source.current_offset(0), Some(10));

    let captured = Arc::new(Mutex::new(Vec::<BridgeMessage>::new()));
    let cap_c = Arc::clone(&captured);
    let (stop_tx, stop_rx) = watch::channel(false);
    let src_c = Arc::clone(&source);
    let task = tokio::spawn(async move {
        src_c
            .start_ingress(Arc::new(move |m| cap_c.lock().push(m)), stop_rx)
            .await
            .unwrap();
    });

    for _ in 0..80 {
        if captured.lock().len() >= 2
            && saw_hb.load(Ordering::SeqCst)
            && committed_off.load(Ordering::SeqCst) == 22
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = stop_tx.send(true);
    task.await.unwrap();

    assert_eq!(captured.lock().len(), 2);
    assert_eq!(first_fetch_off.load(Ordering::SeqCst), 20);
    assert_eq!(
        source.cached_partition_leader(0).as_deref(),
        Some(leader_addr.to_string().as_str())
    );
    assert!(saw_hb.load(Ordering::SeqCst));
    assert_eq!(committed_off.load(Ordering::SeqCst), 22);
    let _ = std::fs::remove_file(&stale_ckpt);
}

#[tokio::test]
async fn test_kafka_offset_checkpoint_restart_recovery() {
    let ckpt_path =
        std::env::temp_dir().join(format!("relayx_kafka_ckpt_{}.json", std::process::id()));
    let _ = std::fs::remove_file(&ckpt_path);

    // Run 1: consume offsets 10..12 and persist atomic checkpoint
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = l1.local_addr().unwrap().to_string();
    let rb1 = build_snappy_batch(
        10,
        &[
            KafkaRecord {
                timestamp_ms: 1_700_000_010_000,
                key: Some(b"a".to_vec()),
                value: b"one".to_vec(),
                headers: vec![],
            },
            KafkaRecord {
                timestamp_ms: 1_700_000_011_000,
                key: Some(b"b".to_vec()),
                value: b"two".to_vec(),
                headers: vec![],
            },
        ],
    );
    let f1 = Arc::new(AtomicI64::new(-1));
    let _s1 = spawn_mock_fetch_leader(l1, rb1, 10, Arc::clone(&f1));

    let mut cfg1 = base_kafka_source_cfg(a1, vec![]);
    cfg1.start_offset = KafkaOffsetReset::Offset(10);
    cfg1.offset_store_path = Some(ckpt_path.clone());
    let src1 = Arc::new(KafkaSource::new("kafka-ckpt-1", cfg1).unwrap());
    let cap1 = Arc::new(Mutex::new(Vec::<BridgeMessage>::new()));
    let cap1_c = Arc::clone(&cap1);
    let (tx1, rx1) = watch::channel(false);
    let s1_c = Arc::clone(&src1);
    let t1 = tokio::spawn(async move {
        s1_c.start_ingress(Arc::new(move |m| cap1_c.lock().push(m)), rx1)
            .await
            .unwrap();
    });
    for _ in 0..60 {
        if cap1.lock().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let _ = tx1.send(true);
    t1.await.unwrap();
    assert_eq!(src1.current_offset(0), Some(12));
    drop(src1);

    // Run 2: hydrate offset 12 from checkpoint and fetch starting at 12
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap().to_string();
    let rb2 = build_snappy_batch(
        12,
        &[KafkaRecord {
            timestamp_ms: 1_700_000_012_000,
            key: Some(b"c".to_vec()),
            value: b"three".to_vec(),
            headers: vec![],
        }],
    );
    let f2 = Arc::new(AtomicI64::new(-1));
    let _s2 = spawn_mock_fetch_leader(l2, rb2, 12, Arc::clone(&f2));

    let mut cfg2 = base_kafka_source_cfg(a2, vec![]);
    cfg2.offset_store_path = Some(ckpt_path.clone());
    let src2 = Arc::new(KafkaSource::new("kafka-ckpt-2", cfg2).unwrap());
    assert_eq!(src2.current_offset(0), Some(12));

    let cap2 = Arc::new(Mutex::new(Vec::<BridgeMessage>::new()));
    let cap2_c = Arc::clone(&cap2);
    let (tx2, rx2) = watch::channel(false);
    let s2_c = Arc::clone(&src2);
    let t2 = tokio::spawn(async move {
        s2_c.start_ingress(Arc::new(move |m| cap2_c.lock().push(m)), rx2)
            .await
            .unwrap();
    });
    for _ in 0..60 {
        if !cap2.lock().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let _ = tx2.send(true);
    t2.await.unwrap();

    assert_eq!(f2.load(Ordering::SeqCst), 12);
    assert_eq!(src2.current_offset(0), Some(13));
    assert_eq!(cap2.lock()[0].payload, b"three");
    let _ = std::fs::remove_file(&ckpt_path);
}

async fn read_amqp_frame(sock: &mut TcpStream) -> (u8, u16, Vec<u8>) {
    loop {
        let mut hdr = [0u8; 7];
        sock.read_exact(&mut hdr).await.unwrap();
        let ftype = hdr[0];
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
        return (ftype, u16::from_be_bytes([hdr[1], hdr[2]]), payload);
    }
}

async fn serve_amqp_handshake_and_topology(sock: &mut TcpStream, expect_confirm: bool) {
    let mut proto = [0u8; 8];
    sock.read_exact(&mut proto).await.unwrap();
    assert_eq!(&proto, AMQP_PROTOCOL_HEADER);
    sock.write_all(&build_amqp_connection_start())
        .await
        .unwrap();
    let (_, _, start_ok) = read_amqp_frame(sock).await;
    assert_eq!(&start_ok[..4], &[0, 10, 0, 11]);
    let mut tune = BytesMut::new();
    tune.put_u16(10);
    tune.put_u16(30);
    tune.put_u16(16);
    tune.put_u32(65_536);
    tune.put_u16(60);
    sock.write_all(&encode_amqp_frame(1, 0, &tune))
        .await
        .unwrap();
    let _ = read_amqp_frame(sock).await; // TuneOk
    let _ = read_amqp_frame(sock).await; // Open
    sock.write_all(&encode_amqp_frame(1, 0, &[0, 10, 0, 41, 0]))
        .await
        .unwrap();
    let _ = read_amqp_frame(sock).await; // Channel.Open
    sock.write_all(&encode_amqp_frame(1, 1, &[0, 20, 0, 11, 0, 0, 0, 0]))
        .await
        .unwrap();
    if expect_confirm {
        let (_, _, cs) = read_amqp_frame(sock).await;
        assert_eq!(&cs[..4], &[0, 85, 0, 10]);
        sock.write_all(&encode_amqp_frame(1, 1, &[0, 85, 0, 11]))
            .await
            .unwrap();
    }
    let (_, _, ex_decl) = read_amqp_frame(sock).await;
    assert_eq!(&ex_decl[..4], &[0, 40, 0, 10]); // Exchange.Declare
    sock.write_all(&encode_amqp_frame(1, 1, &[0, 40, 0, 11]))
        .await
        .unwrap();
    let (_, _, q_decl) = read_amqp_frame(sock).await;
    assert_eq!(&q_decl[..4], &[0, 50, 0, 10]); // Queue.Declare
    sock.write_all(&encode_amqp_frame(
        1,
        1,
        &[0, 50, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ))
    .await
    .unwrap();
    let (_, _, q_bind) = read_amqp_frame(sock).await;
    assert_eq!(&q_bind[..4], &[0, 50, 0, 20]); // Queue.Bind
    sock.write_all(&encode_amqp_frame(1, 1, &[0, 50, 0, 21]))
        .await
        .unwrap();
}

fn spawn_mock_rmq_consumer_broker(listener: TcpListener) -> tokio::task::JoinHandle<u64> {
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        serve_amqp_handshake_and_topology(&mut sock, false).await;

        let (_, _, qos) = read_amqp_frame(&mut sock).await;
        assert_eq!(&qos[..4], &[0, 60, 0, 10]); // Basic.Qos
        sock.write_all(&encode_amqp_frame(1, 1, &[0, 60, 0, 11]))
            .await
            .unwrap();
        let (_, _, consume) = read_amqp_frame(&mut sock).await;
        assert_eq!(&consume[..4], &[0, 60, 0, 20]); // Basic.Consume
        sock.write_all(&encode_amqp_frame(
            1,
            1,
            &[0, 60, 0, 21, 4, b'c', b't', b'a', b'g'],
        ))
        .await
        .unwrap();
        // Allow amqprs to register the consumer channel after receiving ConsumeOk
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Send Basic.Deliver (delivery_tag=42) + ContentHeader + 2 Body frames
        let mut deliver = BytesMut::new();
        deliver.put_u16(60);
        deliver.put_u16(60);
        deliver.put_u8(4);
        deliver.put_slice(b"ctag");
        deliver.put_u64(42);
        deliver.put_u8(0);
        deliver.put_u8(6);
        deliver.put_slice(b"iot.ex");
        deliver.put_u8(8);
        deliver.put_slice(b"dev.temp");
        sock.write_all(&encode_amqp_frame(1, 1, &deliver))
            .await
            .unwrap();

        let mut hdr = BytesMut::new();
        hdr.put_u16(60);
        hdr.put_u16(0);
        hdr.put_u64(13);
        hdr.put_u16(0);
        sock.write_all(&encode_amqp_frame(2, 1, &hdr))
            .await
            .unwrap();
        sock.write_all(&encode_amqp_frame(3, 1, b"{\"temp\":"))
            .await
            .unwrap();
        sock.write_all(&encode_amqp_frame(3, 1, b"27.3}"))
            .await
            .unwrap();

        let (_, _, ack) = read_amqp_frame(&mut sock).await;
        assert_eq!(&ack[..4], &[0, 60, 0, 80]); // Basic.Ack
        assert_eq!(ack[12], 0);
        u64::from_be_bytes([
            ack[4], ack[5], ack[6], ack[7], ack[8], ack[9], ack[10], ack[11],
        ])
    })
}

fn sample_rmq_source_cfg(server: String) -> RabbitMqSourceConfig {
    RabbitMqSourceConfig {
        server,
        vhost: "/".into(),
        username: "guest".into(),
        password: "guest".into(),
        queue: "iot.in".into(),
        exchange: Some("iot.ex".into()),
        exchange_type: "topic".into(),
        bind_routing_key: "dev.#".into(),
        declare_exchange: true,
        declare_queue: true,
        durable: true,
        consumer_tag: "".into(),
        prefetch_count: 16,
        auto_ack: false,
        mqtt_topic_template: "rmq/${exchange}/${routing_key}".into(),
        mqtt_qos: 1,
        mqtt_retain: false,
        tls: None,
        timeout_ms: 3_000,
        reconnect_interval_ms: 100,
    }
}

#[tokio::test]
async fn test_rabbitmq_source_topology_consume_and_ack() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let srv = spawn_mock_rmq_consumer_broker(listener);

    let cfg = sample_rmq_source_cfg(addr);
    let source = Arc::new(RabbitMqSource::new("rmq-src", cfg).unwrap());
    let captured = Arc::new(Mutex::new(Vec::<BridgeMessage>::new()));
    let cap_c = Arc::clone(&captured);
    let (stop_tx, stop_rx) = watch::channel(false);
    let src_c = Arc::clone(&source);
    let task = tokio::spawn(async move {
        src_c
            .start_ingress(Arc::new(move |m| cap_c.lock().push(m)), stop_rx)
            .await
            .unwrap();
    });

    for _ in 0..60 {
        if !captured.lock().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let acked_tag = srv.await.unwrap();
    let _ = stop_tx.send(true);
    task.await.unwrap();

    assert_eq!(acked_tag, 42);
    let msgs = captured.lock().clone();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].topic, "rmq/iot.ex/dev.temp");
    assert_eq!(msgs[0].payload, br#"{"temp":27.3}"#);
}

#[tokio::test]
async fn test_rabbitmq_sink_topology_and_manager_source_registration() {
    let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_listener.local_addr().unwrap().to_string();
    let sink_srv = tokio::spawn(async move {
        let (mut sock, _) = sink_listener.accept().await.unwrap();
        serve_amqp_handshake_and_topology(&mut sock, false).await;
        let _ = read_amqp_frame(&mut sock).await;
        let _ = read_amqp_frame(&mut sock).await;
        let (_, _, body) = read_amqp_frame(&mut sock).await;
        body
    });
    let sink = RabbitMqSink::new(
        "rmq-topo-sink",
        RabbitMqSinkConfig {
            server: sink_addr.clone(),
            vhost: "/".into(),
            username: "guest".into(),
            password: "guest".into(),
            exchange: "iot.ex".into(),
            routing_key: "dev.out".into(),
            payload_template: None,
            delivery_mode: 2,
            content_type: "application/json".into(),
            publisher_confirms: false,
            declare_exchange: true,
            exchange_type: "topic".into(),
            durable: true,
            declare_queue: Some("iot.out".into()),
            bind_routing_key: Some("dev.#".into()),
            tls: None,
            pool_size: 1,
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    sink.send_one(&BridgeMessage::new("t/1", b"hi".to_vec()))
        .await
        .unwrap();
    assert_eq!(sink_srv.await.unwrap(), b"hi");

    let mgr = BridgeManager::new();
    let view = mgr
        .create_or_update(BridgeSpec {
            id: "rmq-in-1".into(),
            name: "rmq-in-1".into(),
            enable: false,
            topics: vec![],
            buffer: BufferConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            config: BridgeConfig::RabbitmqSource(sample_rmq_source_cfg(sink_addr)),
        })
        .unwrap();
    assert_eq!(view.bridge_type, "rabbitmq_source");
    assert!(mgr
        .send_to_bridge("rmq-in-1", BridgeMessage::new("t", vec![]))
        .is_err());
}

#[tokio::test]
async fn test_rabbitmq_source_health_check_does_not_consume() {
    let hc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hc_addr = hc_listener.local_addr().unwrap().to_string();
    let hc_srv = tokio::spawn(async move {
        let (mut sock, _) = hc_listener.accept().await.unwrap();
        serve_amqp_handshake_and_topology(&mut sock, false).await;
        // Health check must only gracefully close (or drop), never send Basic.Qos / Basic.Consume
        while let Ok((ftype, ch, payload)) =
            tokio::time::timeout(Duration::from_millis(500), try_read_amqp_frame(&mut sock))
                .await
                .unwrap_or(Err(()))
        {
            if ftype == 1 && payload.len() >= 4 {
                let class_id = u16::from_be_bytes([payload[0], payload[1]]);
                let method_id = u16::from_be_bytes([payload[2], payload[3]]);
                assert_ne!(
                    class_id, 60,
                    "health_check must not send Basic.* (Qos/Consume)"
                );
                if (class_id, method_id) == (20, 40) {
                    let _ = sock
                        .write_all(&encode_amqp_frame(1, ch, &[0, 20, 0, 41]))
                        .await;
                } else if (class_id, method_id) == (10, 50) {
                    let _ = sock
                        .write_all(&encode_amqp_frame(1, 0, &[0, 10, 0, 51]))
                        .await;
                    break;
                }
            }
        }
    });
    let mut hc_cfg = sample_rmq_source_cfg(hc_addr);
    hc_cfg.auto_ack = true;
    let hc_src = RabbitMqSource::new("rmq-hc", hc_cfg).unwrap();
    assert_eq!(hc_src.health_check().await, BridgeHealth::Connected);
    hc_srv.await.unwrap();
}

async fn try_read_amqp_frame(sock: &mut TcpStream) -> Result<(u8, u16, Vec<u8>), ()> {
    let mut hdr = [0u8; 7];
    sock.read_exact(&mut hdr).await.map_err(|_| ())?;
    let sz = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]) as usize;
    let mut payload = vec![0u8; sz];
    if sz > 0 {
        sock.read_exact(&mut payload).await.map_err(|_| ())?;
    }
    let mut end = [0u8; 1];
    sock.read_exact(&mut end).await.map_err(|_| ())?;
    Ok((hdr[0], u16::from_be_bytes([hdr[1], hdr[2]]), payload))
}

#[tokio::test]
async fn test_rabbitmq_source_single_pass_template_and_channel_close() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = l.accept().await.unwrap();
        serve_amqp_handshake_and_topology(&mut sock, false).await;
        let _ = read_amqp_frame(&mut sock).await; // Basic.Qos
        sock.write_all(&encode_amqp_frame(1, 1, &[0, 60, 0, 11]))
            .await
            .unwrap();
        let _ = read_amqp_frame(&mut sock).await; // Basic.Consume
        sock.write_all(&encode_amqp_frame(1, 1, &[0, 60, 0, 21, 1, b'c']))
            .await
            .unwrap();
        // Allow amqprs to register the consumer channel after receiving ConsumeOk
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut d1 = BytesMut::new();
        d1.put_u16(60);
        d1.put_u16(60);
        d1.put_u8(1);
        d1.put_slice(b"c");
        d1.put_u64(1);
        d1.put_u8(0);
        d1.put_u8(14);
        d1.put_slice(b"${routing_key}");
        d1.put_u8(3);
        d1.put_slice(b"rk1");
        sock.write_all(&encode_amqp_frame(1, 1, &d1)).await.unwrap();
        let mut h1 = BytesMut::new();
        h1.put_u16(60);
        h1.put_u16(0);
        h1.put_u64(2);
        h1.put_u16(0);
        sock.write_all(&encode_amqp_frame(2, 1, &h1)).await.unwrap();
        sock.write_all(&encode_amqp_frame(3, 1, b"ok"))
            .await
            .unwrap();
        let (_, _, ack) = read_amqp_frame(&mut sock).await;
        assert_eq!(&ack[..4], &[0, 60, 0, 80]); // Ack(1)
    });

    let mut cfg = sample_rmq_source_cfg(addr);
    cfg.timeout_ms = 2_000;
    let src = Arc::new(RabbitMqSource::new("rmq-sec", cfg).unwrap());
    let cap = Arc::new(Mutex::new(Vec::<BridgeMessage>::new()));
    let cap_c = Arc::clone(&cap);
    let (tx, rx) = watch::channel(false);
    let src_c = Arc::clone(&src);
    let task = tokio::spawn(async move {
        src_c
            .start_ingress(Arc::new(move |m| cap_c.lock().push(m)), rx)
            .await
            .unwrap();
    });
    tokio::time::timeout(Duration::from_secs(2), srv)
        .await
        .expect("single-pass template delivery should complete promptly")
        .unwrap();
    let _ = tx.send(true);
    task.await.unwrap();

    let msgs = cap.lock();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].topic, "rmq/${routing_key}/rk1");
}

#[tokio::test]
async fn idle_group_member_heartbeats_without_fetching_the_other_members_partition() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cfg = base_kafka_source_cfg(addr.to_string(), vec![]);
    cfg.group_id = Some("two-members".into());
    cfg.poll_interval_ms = 30_000;
    let source = KafkaSource::new("idle", cfg).unwrap();
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        source
            .start_ingress(Arc::new(|_| panic!("idle delivery")), rx)
            .await
            .unwrap();
        source
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        let (mut boot, _) = listener.accept().await.unwrap();
        let (key, cid, body) = read_kafka_frame(&mut boot).await.unwrap();
        assert_eq!(key, 10);
        write_kafka_frame(
            &mut boot,
            &encode_group_response(key, cid, &body, addr.port().into()),
        )
        .await;
        let (mut coord, _) = listener.accept().await.unwrap();
        let (key, cid, body) = read_kafka_frame(&mut coord).await.unwrap();
        assert_eq!(key, 11);
        let mut join = encode_group_response(key, cid, &body, 0);
        // Make this test client the leader but second in the partition rotation.
        join.truncate(join.len() - 12);
        join.put_i32(2);
        for id in [b"m2", b"m1"] {
            join.put_i16(2);
            join.put_slice(id);
            join.put_i32(0);
        }
        write_kafka_frame(&mut coord, &join).await;
        let (key, cid, body) = read_kafka_frame(&mut coord).await.unwrap();
        assert_eq!(key, 14);
        let owned = encode_consumer_protocol_assignment(&[("events", &[0])]);
        let idle = encode_consumer_protocol_assignment(&[("events", &[])]);
        let mut expected = BytesMut::new();
        expected.put_i32(2);
        for (member, assignment) in [(b"m2", &owned), (b"m1", &idle)] {
            expected.put_i16(2);
            expected.put_slice(member);
            expected.put_i32(assignment.len() as i32);
            expected.put_slice(assignment);
        }
        assert!(body.ends_with(&expected));
        let mut sync = BytesMut::new();
        sync.put_i32(cid);
        sync.put_i32(0);
        sync.put_i16(0);
        sync.put_i32(idle.len() as i32);
        sync.put_slice(&idle);
        write_kafka_frame(&mut coord, &sync).await;
        for _ in 0..2 {
            let (key, cid, body) = tokio::select! {
                frame = read_kafka_frame(&mut coord) => frame.unwrap(),
                _ = listener.accept() => panic!("idle member opened a fetch connection"),
            };
            assert_eq!(key, 12);
            write_kafka_frame(&mut coord, &encode_group_response(key, cid, &body, 0)).await;
        }
        tx.send(true).unwrap();
        assert_eq!(task.await.unwrap().current_offset(0), None);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn manager_waits_for_ingress_before_consume_and_ack() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = sample_rmq_source_cfg(listener.local_addr().unwrap().to_string());
    let mgr = BridgeManager::new();
    mgr.create_or_update(BridgeSpec {
        id: "gated".into(),
        name: "gated".into(),
        enable: true,
        topics: vec![],
        buffer: BufferConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        config: BridgeConfig::RabbitmqSource(cfg),
    })
    .unwrap();
    assert!(!mgr.has_active_bridges());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
    let broker = spawn_mock_rmq_consumer_broker(listener);
    let received = Arc::new(Mutex::new(Vec::new()));
    let captured = received.clone();
    mgr.set_ingress_callback(Arc::new(move |msg| captured.lock().push(msg)));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(4), broker)
            .await
            .unwrap()
            .unwrap(),
        42
    );
    assert_eq!(received.lock().len(), 1);
    mgr.shutdown_all();
}

#[tokio::test]
async fn kafka_shutdown_mid_fetch_only_advances_successful_handoffs() {
    for fail in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = base_kafka_source_cfg(listener.local_addr().unwrap().to_string(), vec![]);
        cfg.start_offset = KafkaOffsetReset::Offset(20);
        let records = [b"first".to_vec(), b"second".to_vec()].map(|value| KafkaRecord {
            timestamp_ms: 1_700_000_000_000,
            key: None,
            value,
            headers: vec![],
        });
        let server = spawn_mock_fetch_leader(
            listener,
            build_snappy_batch(20, &records),
            20,
            Arc::new(AtomicI64::new(-1)),
        );
        let source = KafkaSource::new("stop-in-handoff", cfg).unwrap();
        let (tx, rx) = watch::channel(false);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let output = captured.clone();
        let callback = Arc::new(move |msg: BridgeMessage| {
            output.lock().push(msg.payload);
            tx.send(true).unwrap();
            if fail {
                panic!("simulated callback failure");
            }
        });
        tokio::time::timeout(Duration::from_secs(3), source.start_ingress(callback, rx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*captured.lock(), [b"first".to_vec()]);
        assert_eq!(source.current_offset(0), Some(if fail { 20 } else { 21 }));
        server.await.unwrap();
    }
}
