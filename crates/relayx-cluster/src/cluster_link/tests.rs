use super::*;
use crate::protocol::ForwardedMessage;
use bytes::BytesMut;
use parking_lot::Mutex;
use relayx_proto::{
    decode_packet, encode_packet, ConnAckPacket, DecodeOptions, Packet, ProtocolVersion,
    PubAckPacket, PublishPacket, ReasonCode, SubAckPacket,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};

pub(super) fn sample_msg(topic: &str, payload: &[u8]) -> ForwardedMessage {
    ForwardedMessage {
        topic: topic.to_string(),
        payload: payload.to_vec(),
        qos: 1,
        retain: false,
        sender_node: "node-a".to_string(),
        sender_client_id: Some("pub-1".to_string()),
        message_expiry_interval: None,
        content_type: None,
        response_topic: None,
        correlation_data: None,
        user_properties: Vec::new(),
    }
}

#[test]
fn test_topic_pattern_matching_and_loop_headers() {
    assert!(topic_matches_link_pattern("factory/#", "factory/eu/temp"));
    assert!(topic_matches_link_pattern("alerts/", "alerts/critical/1"));
    assert!(!topic_matches_link_pattern("alerts/", "telemetry/1"));
    assert!(topic_matches_link_pattern("a/+/c", "a/b/c"));
    assert!(!topic_matches_link_pattern("", "a/b"));

    let mut msg = sample_msg("factory/eu/temp", b"22.5");
    assert!(!would_loop_to_target(&msg, "cluster-b"));
    stamp_cluster_hop(&mut msg, "cluster-a");
    assert!(would_loop_to_target(&msg, "cluster-a"));
    assert!(!would_loop_to_target(&msg, "cluster-b"));

    stamp_cluster_hop(&mut msg, "cluster-b");
    assert!(would_loop_to_target(&msg, "cluster-a"));
    assert!(would_loop_to_target(&msg, "cluster-b"));
    assert!(!would_loop_to_target(&msg, "cluster-c"));
    assert!(is_inbound_loop(&msg, "cluster-a"));
}

#[test]
fn test_backoff_progression_and_config_validation() {
    assert_eq!(next_backoff_ms(100, 100), 200);
    assert_eq!(next_backoff_ms(200, 100), 400);
    assert_eq!(
        next_backoff_ms(MAX_RECONNECT_BACKOFF_MS, 100),
        MAX_RECONNECT_BACKOFF_MS
    );

    let bad = ClusterLinkConfig {
        name: "bad,name".into(),
        remote_addr: "127.0.0.1:1883".into(),
        topics: vec![],
        client_id: "cid".into(),
        username: None,
        password: None,
        tls: None,
        reconnect_ms: 200,
        ..ClusterLinkConfig::default()
    };
    assert!(bad.validate().is_err());

    let mgr = ClusterLinkManager::new("cluster-local");
    assert!(!mgr.has_links());
    assert_eq!(mgr.forward_publish(&sample_msg("any/topic", b"x")), 0);
}

type SeenConnects = Arc<Mutex<Vec<(bool, Option<u32>)>>>;

/// Minimal in-process MQTT 5.0 broker stub representing one remote cluster's MQTT listener.
struct MiniMqttCluster {
    addr: SocketAddr,
    received_on_listener: Arc<Mutex<Vec<PublishPacket>>>,
    seen_connects: SeenConnects,
    broadcast_tx: broadcast::Sender<PublishPacket>,
    shutdown_tx: watch::Sender<bool>,
}

impl MiniMqttCluster {
    async fn start(relay_to_link_mgr: Arc<ClusterLinkManager>) -> Self {
        Self::start_on("127.0.0.1:0".parse().unwrap(), relay_to_link_mgr).await
    }

    async fn start_on(bind_addr: SocketAddr, relay_to_link_mgr: Arc<ClusterLinkManager>) -> Self {
        let listener = TcpListener::bind(bind_addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received_on_listener = Arc::new(Mutex::new(Vec::new()));
        let seen_connects = Arc::new(Mutex::new(Vec::new()));
        let (broadcast_tx, _) = broadcast::channel::<PublishPacket>(64);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let rec_clone = Arc::clone(&received_on_listener);
        let conn_clone = Arc::clone(&seen_connects);
        let bcast_clone = broadcast_tx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((sock, _)) = res else { break };
                        let rec = Arc::clone(&rec_clone);
                        let conns = Arc::clone(&conn_clone);
                        let bcast = bcast_clone.clone();
                        let mgr = Arc::clone(&relay_to_link_mgr);
                        let sd = shutdown_rx.clone();
                        tokio::spawn(handle_stub_conn(sock, rec, conns, bcast, mgr, sd));
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Self {
            addr,
            received_on_listener,
            seen_connects,
            broadcast_tx,
            shutdown_tx,
        }
    }

    fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

fn relay_stub_publish(pub_pkt: PublishPacket, relay_mgr: &ClusterLinkManager) {
    let fwd = ForwardedMessage {
        topic: pub_pkt.topic.as_str().to_string(),
        payload: pub_pkt.payload.to_vec(),
        qos: pub_pkt.qos.as_u8(),
        retain: pub_pkt.retain,
        sender_node: "stub".into(),
        sender_client_id: None,
        message_expiry_interval: None,
        content_type: None,
        response_topic: None,
        correlation_data: None,
        user_properties: pub_pkt
            .properties
            .map(|p| {
                p.user_properties
                    .into_iter()
                    .map(|(k, v)| (k.as_str().into(), v.as_str().into()))
                    .collect()
            })
            .unwrap_or_default(),
    };
    relay_mgr.forward_publish(&fwd);
}

async fn handle_stub_conn(
    mut sock: tokio::net::TcpStream,
    received: Arc<Mutex<Vec<PublishPacket>>>,
    seen_connects: SeenConnects,
    bcast: broadcast::Sender<PublishPacket>,
    relay_mgr: Arc<ClusterLinkManager>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut read_buf = BytesMut::with_capacity(4096);
    let mut write_buf = BytesMut::with_capacity(4096);
    let mut sub_rx = bcast.subscribe();
    let opts = DecodeOptions {
        protocol_version: ProtocolVersion::V5,
        max_packet_size: 1024 * 1024,
    };
    let mut tmp = [0u8; 4096];

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            Ok(pkt) = sub_rx.recv() => {
                write_buf.clear();
                encode_packet(&Packet::Publish(pkt), ProtocolVersion::V5, &mut write_buf);
                if sock.write_all(&write_buf).await.is_err() {
                    break;
                }
            }
            res = sock.read(&mut tmp) => {
                let Ok(n) = res else { break };
                if n == 0 {
                    break;
                }
                read_buf.extend_from_slice(&tmp[..n]);
                while let Ok(Some(pkt)) = decode_packet(&mut read_buf, opts) {
                    match pkt {
                        Packet::Connect(conn) => {
                            let sei = conn
                                .properties
                                .as_ref()
                                .and_then(|p| p.session_expiry_interval);
                            seen_connects.lock().push((conn.clean_start, sei));
                            let ack = Packet::ConnAck(ConnAckPacket {
                                session_present: !conn.clean_start,
                                reason_code: ReasonCode::Success,
                                properties: None,
                            });
                            write_buf.clear();
                            encode_packet(&ack, ProtocolVersion::V5, &mut write_buf);
                            let _ = sock.write_all(&write_buf).await;
                        }
                        Packet::Subscribe(sub) => {
                            let ack = Packet::SubAck(SubAckPacket {
                                packet_id: sub.packet_id,
                                return_codes: vec![ReasonCode::GrantedQoS1; sub.filters.len()],
                                properties: None,
                            });
                            write_buf.clear();
                            encode_packet(&ack, ProtocolVersion::V5, &mut write_buf);
                            let _ = sock.write_all(&write_buf).await;
                        }
                        Packet::Publish(pub_pkt) => {
                            if let Some(pid) = pub_pkt.packet_id {
                                let ack = Packet::PubAck(PubAckPacket {
                                    packet_id: pid,
                                    reason_code: ReasonCode::Success,
                                    properties: None,
                                });
                                write_buf.clear();
                                encode_packet(&ack, ProtocolVersion::V5, &mut write_buf);
                                let _ = sock.write_all(&write_buf).await;
                            }
                            received.lock().push(pub_pkt.clone());
                            // Simulate a real broker re-evaluating Cluster Links on every local publish:
                            // loop prevention MUST stop this from bouncing back to origin cluster!
                            relay_stub_publish(pub_pkt, &relay_mgr);
                        }
                        Packet::PingReq => {
                            write_buf.clear();
                            encode_packet(&Packet::PingResp, ProtocolVersion::V5, &mut write_buf);
                            let _ = sock.write_all(&write_buf).await;
                        }
                        Packet::Disconnect(_) => return,
                        _ => {}
                    }
                }
            }
        }
    }
}

struct RecordingLinkCallback {
    received: Mutex<Vec<(String, ForwardedMessage)>>,
}

impl ClusterLinkCallback for RecordingLinkCallback {
    fn on_link_message(&self, link_name: &str, msg: ForwardedMessage) {
        self.received.lock().push((link_name.to_string(), msg));
    }
}

async fn wait_link_connected(mgr: &ClusterLinkManager, link_name: &str, expected: bool) {
    for _ in 0..80 {
        if mgr
            .metrics(link_name)
            .is_some_and(|m| m.connected == expected)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "link '{}' did not reach connected={} (metrics={:?})",
        link_name,
        expected,
        mgr.metrics(link_name)
    );
}

async fn setup_bidirectional_test_links() -> (
    Arc<ClusterLinkManager>,
    Arc<ClusterLinkManager>,
    Arc<RecordingLinkCallback>,
    MiniMqttCluster,
    MiniMqttCluster,
) {
    let mgr_a = ClusterLinkManager::new("cluster-a");
    let mgr_b = ClusterLinkManager::new("cluster-b");
    let cb_a = Arc::new(RecordingLinkCallback {
        received: Mutex::new(Vec::new()),
    });
    let cb_b = Arc::new(RecordingLinkCallback {
        received: Mutex::new(Vec::new()),
    });
    mgr_a.set_inbound_callback(Arc::clone(&cb_a) as Arc<dyn ClusterLinkCallback>);
    mgr_b.set_inbound_callback(Arc::clone(&cb_b) as Arc<dyn ClusterLinkCallback>);

    let cluster_a = MiniMqttCluster::start(Arc::clone(&mgr_a)).await;
    let cluster_b = MiniMqttCluster::start(Arc::clone(&mgr_b)).await;

    mgr_a
        .add_link(ClusterLinkConfig {
            name: "cluster-b".into(),
            remote_addr: cluster_b.addr.to_string(),
            topics: vec!["factory/#".into(), "alerts/".into()],
            client_id: "link-a-to-b".into(),
            username: Some("bridge".into()),
            password: Some("secret".into()),
            reconnect_ms: 100,
            ..ClusterLinkConfig::default()
        })
        .unwrap();
    mgr_b
        .add_link(ClusterLinkConfig {
            name: "cluster-a".into(),
            remote_addr: cluster_a.addr.to_string(),
            topics: vec!["factory/#".into(), "alerts/".into()],
            client_id: "link-b-to-a".into(),
            reconnect_ms: 100,
            ..ClusterLinkConfig::default()
        })
        .unwrap();

    wait_link_connected(&mgr_a, "cluster-b", true).await;
    wait_link_connected(&mgr_b, "cluster-a", true).await;
    (mgr_a, mgr_b, cb_a, cluster_a, cluster_b)
}

async fn assert_inbound_push_and_loop_drop(
    mgr_a: &ClusterLinkManager,
    cb_a: &RecordingLinkCallback,
    cluster_b: &MiniMqttCluster,
) {
    let mut remote_pub = PublishPacket {
        dup: false,
        qos: relayx_proto::QoS::AtLeastOnce,
        retain: false,
        topic: relayx_proto::MqttStr::from("factory/us/rpm"),
        packet_id: Some(77),
        payload: bytes::Bytes::from_static(b"1500"),
        properties: None,
    };
    let _ = cluster_b.broadcast_tx.send(remote_pub.clone());

    remote_pub.packet_id = Some(78);
    remote_pub.properties = Some(Box::new(relayx_proto::PublishProperties {
        user_properties: vec![(
            relayx_proto::MqttStr::from(ORIGIN_CLUSTER_PROP),
            relayx_proto::MqttStr::from("cluster-a"),
        )],
        ..Default::default()
    }));
    let _ = cluster_b.broadcast_tx.send(remote_pub);

    for _ in 0..40 {
        if !cb_a.received.lock().is_empty()
            && mgr_a.metrics("cluster-b").unwrap().loop_prevented >= 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert_eq!(cb_a.received.lock().len(), 1);
    assert_eq!(cb_a.received.lock()[0].1.topic, "factory/us/rpm");
    let m_a = mgr_a.metrics("cluster-b").unwrap();
    assert_eq!(m_a.sent, 2);
    assert_eq!(m_a.received, 1);
    assert_eq!(m_a.dropped, 0);
    assert_eq!(m_a.loop_prevented, 1);
}

#[tokio::test]
async fn test_two_cluster_link_forwarding_and_loop_prevention() {
    let (mgr_a, mgr_b, cb_a, cluster_a, cluster_b) = setup_bidirectional_test_links().await;
    assert!(mgr_a.has_links());
    assert!(mgr_b.has_links());
    assert_eq!(
        mgr_a
            .get_link("cluster-b")
            .unwrap()
            .config
            .password
            .as_deref(),
        Some("******")
    );

    assert_eq!(
        mgr_a.forward_publish(&sample_msg("factory/eu/temp", b"42")),
        1
    );
    assert_eq!(
        mgr_a.forward_publish(&sample_msg("alerts/high", b"fire")),
        1
    );
    assert_eq!(
        mgr_a.forward_publish(&sample_msg("private/secret", b"no")),
        0
    );

    for _ in 0..40 {
        if cluster_b.received_on_listener.lock().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(cluster_b.received_on_listener.lock().len(), 2);
    assert_eq!(
        cluster_a.received_on_listener.lock().len(),
        0,
        "loop prevention must stop Cluster B from bouncing Cluster A messages back"
    );
    let m_b = mgr_b.metrics("cluster-a").unwrap();
    assert_eq!(m_b.sent, 0);
    assert!(m_b.loop_prevented >= 2);

    assert_inbound_push_and_loop_drop(&mgr_a, &cb_a, &cluster_b).await;

    mgr_a.stop_all();
    mgr_b.stop_all();
    assert!(!mgr_a.has_links());
    assert!(!mgr_b.has_links());
    cluster_a.shutdown();
    cluster_b.shutdown();
}

#[tokio::test]
async fn test_concurrent_add_link_atomic_entry_no_count_leak() {
    let mgr = ClusterLinkManager::new("cluster-atomic");
    let mut handles = Vec::new();
    for i in 0..16 {
        let m = Arc::clone(&mgr);
        handles.push(tokio::spawn(async move {
            m.add_link(ClusterLinkConfig {
                name: "same-peer".into(),
                remote_addr: "127.0.0.1:1".into(),
                topics: vec!["t/#".into()],
                client_id: format!("cid-{i}"),
                username: None,
                password: None,
                tls: None,
                reconnect_ms: 500,
                ..ClusterLinkConfig::default()
            })
        }));
    }

    let mut ok_count = 0usize;
    let mut dup_count = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(()) => ok_count += 1,
            Err(crate::error::ClusterError::LinkAlreadyExists(_)) => dup_count += 1,
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
    assert_eq!(ok_count, 1);
    assert_eq!(dup_count, 15);
    assert_eq!(mgr.link_count(), 1);
    assert!(mgr.has_links());

    mgr.remove_link("same-peer").unwrap();
    assert_eq!(mgr.link_count(), 0);
    assert!(!mgr.has_links());
}

pub(super) fn fresh_link_buffer_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "relayx_link_buf_{}_{}_{}",
        tag,
        std::process::id(),
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_link_spill_buffer_disk_wal_reload_and_torn_tail_recovery() {
    let dir = fresh_link_buffer_dir("wal-reload");
    let wal_path = {
        let buf = LinkSpillBuffer::open("wan-eu", 4, Some(&dir)).unwrap();
        assert!(buf.push(sample_msg("wan/1", b"m1")));
        assert!(buf.push(sample_msg("wan/2", b"m2")));
        assert!(buf.push(sample_msg("wan/3", b"m3")));
        assert!(buf.push(sample_msg("wan/4", b"m4")));
        // Bounded capacity enforced (5th rejected without blocking)
        assert!(!buf.push(sample_msg("wan/5", b"m5")));
        assert_eq!(buf.len(), 4);
        buf.wal_file_path().expect("disk WAL path must be set")
    };

    // Distinct link names that sanitize similarly must NOT collide on disk
    let buf_dot = LinkSpillBuffer::open("eu.west", 4, Some(&dir)).unwrap();
    let buf_und = LinkSpillBuffer::open("eu_west", 4, Some(&dir)).unwrap();
    assert_ne!(buf_dot.wal_file_path(), buf_und.wal_file_path());
    drop(buf_dot);
    drop(buf_und);

    // Append torn trailing bytes to simulate power loss mid-write
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .unwrap();
        f.write_all(&[0x00, 0x00, 0x00, 0x20, 0xDE, 0xAD]).unwrap();
    }

    // Reopen must recover all 4 intact CRC32 records in FIFO order & truncate torn tail
    let reopened = LinkSpillBuffer::open("wan-eu", 4, Some(&dir)).unwrap();
    assert_eq!(reopened.len(), 4);
    for expected in ["m1", "m2", "m3", "m4"] {
        let msg = reopened.peek().expect("expected buffered message");
        assert_eq!(msg.payload, expected.as_bytes());
        reopened.pop_committed();
    }
    assert!(reopened.is_empty());
    // Full drain must truncate WAL back to 0 bytes
    assert_eq!(std::fs::metadata(&wal_path).unwrap().len(), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_duplicate_add_link_does_not_touch_active_wal() {
    let dir = fresh_link_buffer_dir("dup-wal");
    let mgr = ClusterLinkManager::new("cluster-dup");
    let cfg = ClusterLinkConfig {
        name: "peer-wal".into(),
        remote_addr: "127.0.0.1:1".into(),
        topics: vec!["t/#".into()],
        client_id: "cid-1".into(),
        reconnect_ms: 500,
        buffer_dir: Some(dir.clone()),
        ..ClusterLinkConfig::default()
    };
    mgr.add_link(cfg.clone()).unwrap();
    assert_eq!(mgr.forward_publish(&sample_msg("t/1", b"keep-me")), 1);
    assert_eq!(mgr.metrics("peer-wal").unwrap().buffered, 1);

    let dup = mgr.add_link(cfg);
    assert!(matches!(
        dup,
        Err(crate::error::ClusterError::LinkAlreadyExists(_))
    ));
    assert_eq!(mgr.metrics("peer-wal").unwrap().buffered, 1);

    mgr.stop_all();
    let reopened = LinkSpillBuffer::open("peer-wal", 16, Some(&dir)).unwrap();
    assert_eq!(reopened.len(), 1);
    assert_eq!(reopened.peek().unwrap().payload, b"keep-me");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_cluster_link_offline_buffer_replay_across_remote_restart() {
    let dir = fresh_link_buffer_dir("offline-replay");
    let mgr_remote = ClusterLinkManager::new("remote-east");
    let mgr_local = ClusterLinkManager::new("local-west");

    let remote_v1 = MiniMqttCluster::start(Arc::clone(&mgr_remote)).await;
    let remote_addr = remote_v1.addr;

    mgr_local
        .add_link(ClusterLinkConfig {
            name: "remote-east".into(),
            remote_addr: remote_addr.to_string(),
            topics: vec!["telemetry/#".into()],
            client_id: "link-west-to-east".into(),
            reconnect_ms: 60,
            clean_start: false,
            session_expiry_interval: 3600,
            max_buffer_messages: 64,
            buffer_dir: Some(dir.clone()),
            ..ClusterLinkConfig::default()
        })
        .unwrap();

    wait_link_connected(&mgr_local, "remote-east", true).await;
    assert_eq!(
        remote_v1.seen_connects.lock().first().copied(),
        Some((false, Some(3600))),
        "Cluster Link must send clean_start=false and session_expiry_interval=3600"
    );

    // 1. Shut down remote broker and wait for link to detect disconnect
    remote_v1.shutdown();
    drop(remote_v1);
    wait_link_connected(&mgr_local, "remote-east", false).await;

    // 2. Publish 5 messages while remote cluster is completely offline
    for i in 0..5u32 {
        let forwarded = mgr_local.forward_publish(&sample_msg(
            &format!("telemetry/device/{i}"),
            format!("off-{i}").as_bytes(),
        ));
        assert_eq!(forwarded, 1);
    }
    let offline_metrics = mgr_local.metrics("remote-east").unwrap();
    assert_eq!(offline_metrics.buffered, 5);
    assert_eq!(offline_metrics.dropped, 0);

    // 3. Restart remote broker on the EXACT same port -> link reconnects & drains FIFO backlog!
    let remote_v2 = MiniMqttCluster::start_on(remote_addr, Arc::clone(&mgr_remote)).await;
    wait_link_connected(&mgr_local, "remote-east", true).await;
    for _ in 0..80 {
        if remote_v2.received_on_listener.lock().len() >= 5
            && mgr_local.metrics("remote-east").unwrap().buffered == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let payloads: Vec<Vec<u8>> = remote_v2
        .received_on_listener
        .lock()
        .iter()
        .map(|p| p.payload.to_vec())
        .collect();
    assert_eq!(
        payloads,
        vec![
            b"off-0".to_vec(),
            b"off-1".to_vec(),
            b"off-2".to_vec(),
            b"off-3".to_vec(),
            b"off-4".to_vec(),
        ],
        "offline buffered messages must replay in exact FIFO order on reconnect"
    );
    assert_eq!(
        remote_v2.seen_connects.lock().first().copied(),
        Some((false, Some(3600)))
    );

    let final_metrics = mgr_local.metrics("remote-east").unwrap();
    assert_eq!(final_metrics.buffered, 0);
    assert_eq!(final_metrics.sent, 5);
    assert_eq!(final_metrics.dropped, 0);

    mgr_local.stop_all();
    remote_v2.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

fn scripted_config(addr: SocketAddr) -> ClusterLinkConfig {
    ClusterLinkConfig {
        name: "wan".into(),
        remote_cluster_name: Some("remote".into()),
        remote_addr: addr.to_string(),
        topics: vec!["events/#".into()],
        client_id: "link-test".into(),
        reconnect_ms: 50,
        ..Default::default()
    }
}

struct ScriptedPeer {
    socket: tokio::net::TcpStream,
    bytes: BytesMut,
}

impl ScriptedPeer {
    async fn subscribe(listener: &TcpListener, resumed: bool) -> (Self, u16) {
        let (socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut peer = Self {
            socket,
            bytes: BytesMut::new(),
        };
        assert!(matches!(peer.recv().await, Packet::Connect(_)));
        peer.send(Packet::ConnAck(ConnAckPacket {
            session_present: resumed,
            reason_code: ReasonCode::Success,
            properties: None,
        }))
        .await;
        let Packet::Subscribe(sub) = peer.recv().await else {
            panic!("expected SUBSCRIBE")
        };
        (peer, sub.packet_id)
    }

    async fn ready(listener: &TcpListener, resumed: bool) -> Self {
        let (mut peer, id) = Self::subscribe(listener, resumed).await;
        peer.suback(id).await;
        peer
    }

    async fn suback(&mut self, packet_id: u16) {
        self.send(Packet::SubAck(SubAckPacket {
            packet_id,
            return_codes: vec![ReasonCode::GrantedQoS2],
            properties: None,
        }))
        .await;
    }

    async fn recv(&mut self) -> Packet {
        let opts = DecodeOptions {
            protocol_version: ProtocolVersion::V5,
            max_packet_size: 1024 * 1024,
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(packet) = decode_packet(&mut self.bytes, opts).unwrap() {
                    return packet;
                }
                assert_ne!(
                    self.socket.read_buf(&mut self.bytes).await.unwrap(),
                    0,
                    "unexpected EOF"
                );
            }
        })
        .await
        .expect("timed out waiting for runner")
    }

    async fn publish(&mut self) -> PublishPacket {
        let Packet::Publish(msg) = self.recv().await else {
            panic!("expected PUBLISH")
        };
        msg
    }

    async fn send(&mut self, packet: Packet) {
        let mut bytes = BytesMut::new();
        encode_packet(&packet, ProtocolVersion::V5, &mut bytes);
        self.socket.write_all(&bytes).await.unwrap();
    }

    async fn puback(&mut self, packet_id: u16, reason_code: ReasonCode) {
        self.send(Packet::PubAck(PubAckPacket {
            packet_id,
            reason_code,
            properties: None,
        }))
        .await;
    }
}

async fn wait_delivery(mgr: &ClusterLinkManager, sent: u64, buffered: u64, dropped: u64) {
    for _ in 0..200 {
        let view = mgr.metrics("wan").unwrap();
        if (view.sent, view.buffered, view.dropped) == (sent, buffered, dropped) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("unexpected settlement {:?}", mgr.metrics("wan"));
}

#[tokio::test]
async fn qos1_requires_suback_and_replays_unacked_publish_with_dup() {
    let dir = fresh_link_buffer_dir("qos1");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mgr = ClusterLinkManager::new("local");
    let mut cfg = scripted_config(listener.local_addr().unwrap());
    cfg.buffer_dir = Some(dir.clone());
    mgr.add_link(cfg).unwrap();
    assert_eq!(mgr.forward_publish(&sample_msg("events/1", b"keep")), 1);
    let (mut peer, sub) = ScriptedPeer::subscribe(&listener, false).await;
    assert!(!mgr.metrics("wan").unwrap().connected);
    assert!(tokio::time::timeout(Duration::from_millis(60), peer.recv())
        .await
        .is_err());
    peer.suback(sub).await;
    let first = peer.publish().await;
    assert!(!first.dup);
    let pid = first.packet_id.unwrap();
    assert_ne!(pid, 0);
    drop(peer);
    let mut peer = ScriptedPeer::ready(&listener, true).await;
    let replay = peer.publish().await;
    assert!(replay.dup);
    assert_eq!(replay.packet_id, Some(pid));
    assert_eq!(replay.payload, first.payload);
    wait_delivery(&mgr, 0, 1, 0).await;
    peer.puback(pid, ReasonCode::Success).await;
    wait_delivery(&mgr, 1, 0, 0).await;

    assert_eq!(mgr.forward_publish(&sample_msg("events/2", b"deny")), 1);
    let denied = peer.publish().await.packet_id.unwrap();
    peer.puback(denied, ReasonCode::NotAuthorized).await;
    wait_delivery(&mgr, 1, 0, 1).await;
    mgr.stop_all();
    assert!(LinkSpillBuffer::open("wan", 10, Some(&dir))
        .unwrap()
        .is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn qos2_waits_for_pubcomp_and_replays_pubrel_before_fifo_commit() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mgr = ClusterLinkManager::new("local");
    mgr.add_link(scripted_config(listener.local_addr().unwrap()))
        .unwrap();
    let mut peer = ScriptedPeer::ready(&listener, false).await;
    let mut msg = sample_msg("events/2", b"two");
    msg.qos = 2;
    assert_eq!(mgr.forward_publish(&msg), 1);
    assert_eq!(mgr.forward_publish(&sample_msg("events/1", b"one")), 1);
    let first = peer.publish().await;
    let pid = first.packet_id.unwrap();
    let later = peer.publish().await.packet_id.unwrap();
    assert_ne!(pid, later);
    peer.puback(pid, ReasonCode::Success).await; // wrong phase
    peer.puback(later, ReasonCode::Success).await;
    wait_delivery(&mgr, 1, 2, 0).await;
    peer.send(Packet::PubRec(relayx_proto::PubRecPacket {
        packet_id: pid,
        reason_code: ReasonCode::Success,
        properties: None,
    }))
    .await;
    assert!(matches!(peer.recv().await, Packet::PubRel(rel) if rel.packet_id == pid));
    wait_delivery(&mgr, 1, 2, 0).await;
    drop(peer);
    let mut peer = ScriptedPeer::ready(&listener, true).await;
    assert!(matches!(peer.recv().await, Packet::PubRel(rel) if rel.packet_id == pid));
    peer.send(Packet::PubComp(relayx_proto::PubCompPacket {
        packet_id: pid,
        reason_code: ReasonCode::Success,
        properties: None,
    }))
    .await;
    wait_delivery(&mgr, 2, 0, 0).await;
    mgr.stop_all();
}

#[tokio::test]
async fn regression_relayx_hop_count_is_stamped_once_and_eighth_hop_arrives() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = ClusterLinkManager::new("source");
    let target = ClusterLinkManager::new("remote");
    let callback = Arc::new(RecordingLinkCallback {
        received: Mutex::new(Vec::new()),
    });
    target.set_inbound_callback(callback.clone());
    let mut cfg = scripted_config(listener.local_addr().unwrap());
    source.add_link(cfg.clone()).unwrap();
    let mut outbound = ScriptedPeer::ready(&listener, false).await;
    cfg.remote_cluster_name = Some("source".into());
    target.add_link(cfg).unwrap();
    let mut inbound = ScriptedPeer::ready(&listener, false).await;

    for count in [1, DEFAULT_MAX_CLUSTER_HOPS] {
        let mut msg = sample_msg("events/test", b"relay");
        for n in 1..count {
            stamp_cluster_hop(&mut msg, &format!("prior-{n}"));
        }
        assert_eq!(source.forward_publish(&msg), 1);
        let packet = outbound.publish().await;
        outbound
            .puback(packet.packet_id.unwrap(), ReasonCode::Success)
            .await;
        inbound.send(Packet::Publish(packet)).await;
        assert!(matches!(inbound.recv().await, Packet::PubAck(_)));
        let received = callback.received.lock().pop().unwrap().1;
        assert!(received
            .user_properties
            .contains(&(CLUSTER_HOP_COUNT_PROP.into(), count.to_string())));
        assert_eq!(target.forward_publish(&received), 0);
    }
    source.stop_all();
    target.stop_all();
}

#[tokio::test]
async fn inbound_qos2_duplicate_is_acked_once_per_publish_attempt_and_delivered_once() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mgr = ClusterLinkManager::new("local");
    let callback = Arc::new(RecordingLinkCallback {
        received: Mutex::new(Vec::new()),
    });
    mgr.set_inbound_callback(callback.clone());
    mgr.add_link(scripted_config(listener.local_addr().unwrap()))
        .unwrap();
    let mut peer = ScriptedPeer::ready(&listener, false).await;
    let mut msg = PublishPacket {
        dup: false,
        qos: relayx_proto::QoS::ExactlyOnce,
        retain: false,
        topic: relayx_proto::MqttStr::from("events/test"),
        packet_id: Some(42),
        payload: bytes::Bytes::from_static(b"hello"),
        properties: None,
    };
    for dup in [false, true] {
        msg.dup = dup;
        peer.send(Packet::Publish(msg.clone())).await;
        assert!(matches!(peer.recv().await, Packet::PubRec(rec) if rec.packet_id == 42));
    }
    assert_eq!(callback.received.lock().len(), 1);
    let inbound = callback.received.lock()[0].1.clone();
    assert!(would_loop_to_target(&inbound, "remote"));
    assert_eq!(mgr.forward_publish(&inbound), 0);
    peer.send(Packet::PubRel(relayx_proto::PubRelPacket {
        packet_id: 42,
        reason_code: ReasonCode::Success,
        properties: None,
    }))
    .await;
    assert!(matches!(peer.recv().await, Packet::PubComp(comp) if comp.packet_id == 42));
    msg.dup = false;
    peer.send(Packet::Publish(msg)).await;
    assert!(matches!(peer.recv().await, Packet::PubRec(_)));
    assert_eq!(callback.received.lock().len(), 2);
    mgr.stop_all();
}

#[test]
fn monotonic_hops_and_listener_ingress_stop_alias_loops() {
    let mgr = ClusterLinkManager::new("local");
    mgr.add_link(scripted_config("127.0.0.1:1".parse().unwrap()))
        .unwrap();
    let mut msg = sample_msg("events/test", b"x");
    stamp_cluster_hop(&mut msg, "remote");
    assert_eq!(mgr.forward_publish(&msg), 0);
    let mut msg = sample_msg("events/test", b"x");
    stamp_cluster_hop(&mut msg, "local");
    assert_eq!(mgr.forward_publish(&msg), 0);
    let mut msg = sample_msg("events/test", b"x");
    for i in 1..=DEFAULT_MAX_CLUSTER_HOPS {
        stamp_cluster_hop(&mut msg, "alias");
        assert!(msg
            .user_properties
            .contains(&(CLUSTER_HOP_COUNT_PROP.to_owned(), i.to_string())));
    }
    assert!(would_loop_to_target(&msg, "other"));
    assert_eq!(mgr.forward_publish(&msg), 0);
    assert_eq!(mgr.metrics("wan").unwrap().loop_prevented, 3);
    mgr.stop_all();
}

fn wait_wal_health(buffer: &LinkSpillBuffer, healthy: bool) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while buffer.wal_healthy() != healthy {
        assert!(Instant::now() < deadline, "WAL health did not change");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn wal_partial_drain_survives_failed_compaction_and_recovers() {
    let dir = fresh_link_buffer_dir("compaction");
    let buffer = LinkSpillBuffer::open("wan", 2, Some(&dir)).unwrap();
    let path = buffer.wal_file_path().unwrap();
    let temp = path.with_extension("wal.tmp");
    assert!(buffer.push(sample_msg("events/0", &[0])));
    for i in 1..=2 {
        assert!(buffer.push(sample_msg("events/next", &[i])));
        assert!(buffer.pop_committed());
    }
    assert!(buffer.push(sample_msg("events/3", &[3])));
    // Prevent creation of the replacement without touching the live WAL.
    std::fs::create_dir(&temp).unwrap();
    assert!(buffer.pop_committed());
    wait_wal_health(&buffer, false);
    assert!(!buffer.push(sample_msg("events/rejected", &[9])));
    assert!(path.is_file());
    drop(buffer);
    let buffer = LinkSpillBuffer::open("wan", 2, Some(&dir)).unwrap();
    assert_eq!(buffer.len(), 1);
    assert_eq!(buffer.peek().unwrap().payload, [3]);
    std::fs::remove_dir(&temp).unwrap();
    assert!(buffer.push(sample_msg("events/4", &[4])));
    assert!(buffer.pop_committed());
    assert!(buffer.wal_healthy());
    assert!(buffer.push(sample_msg("events/5", &[5])));
    drop(buffer);
    let buffer = LinkSpillBuffer::open("wan", 1, Some(&dir)).unwrap();
    assert_eq!(buffer.len(), 2);
    for i in [4, 5] {
        assert_eq!(buffer.peek().unwrap().payload, [i]);
        assert!(buffer.pop_committed());
    }
    drop(buffer);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn rapid_replacement_waits_for_previous_wal_owner() {
    let dir = fresh_link_buffer_dir("replace");
    let mgr = ClusterLinkManager::new("local");
    let mut cfg = scripted_config("127.0.0.1:1".parse().unwrap());
    cfg.buffer_dir = Some(dir.clone());
    mgr.add_link(cfg.clone()).unwrap();
    for i in 0..12 {
        let previous = Arc::downgrade(&mgr.links.get("wan").unwrap().buffer);
        if i % 2 == 0 {
            mgr.update_link(cfg.clone()).unwrap();
        } else {
            mgr.remove_link("wan").unwrap();
            mgr.add_link(cfg.clone()).unwrap();
        }
        assert!(previous.upgrade().is_none());
        assert_eq!(mgr.forward_publish(&sample_msg("events/data", &[i])), 1);
    }
    cfg.client_id.clear();
    assert!(mgr.update_link(cfg).is_err());
    assert_eq!(mgr.metrics("wan").unwrap().buffered, 12);
    mgr.stop_all();
    let buffer = LinkSpillBuffer::open("wan", 16, Some(&dir)).unwrap();
    for i in 0..12 {
        assert_eq!(buffer.peek().unwrap().payload, [i]);
        assert!(buffer.pop_committed());
    }
    drop(buffer);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn logical_identity_is_shared_across_nodes_with_empty_name_fallback() {
    for (node, cluster, identity) in [
        ("node-a", "west", "west"),
        ("node-b", "west", "west"),
        ("node-c", "", "node-c"),
    ] {
        let engine = crate::ClusterEngine::with_options(
            crate::ClusterConfig {
                node_id: node.into(),
                ..Default::default()
            },
            crate::ClusterOptions {
                cluster_name: cluster.into(),
                ..Default::default()
            },
        );
        assert_eq!(engine.cluster_links.local_cluster_name(), identity);
    }
    let legacy: ClusterLinkConfig = serde_json::from_str(
        r#"{"name":"east","remote_addr":"localhost:1883","client_id":"west-east"}"#,
    )
    .unwrap();
    assert_eq!(legacy.target_cluster(), "east");
}

#[cfg(windows)]
#[test]
fn windows_rename_failure_keeps_live_wal_and_retries_compaction() {
    use std::os::windows::fs::OpenOptionsExt;

    let dir = fresh_link_buffer_dir("share-violation");
    let buffer = LinkSpillBuffer::open("wan", 2, Some(&dir)).unwrap();
    let path = buffer.wal_file_path().unwrap();
    let reader = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1 | 2) // share read/write but deny delete or replacement
        .open(&path)
        .unwrap();
    assert!(buffer.push(sample_msg("events/first", &[0])));
    for i in 1..=3 {
        assert!(buffer.push(sample_msg("events/next", &[i])));
        assert!(buffer.pop_committed());
    }
    assert!(path.exists());
    wait_wal_health(&buffer, false);
    assert!(!buffer.push(sample_msg("events/blocked", &[9])));
    drop(reader);
    wait_wal_health(&buffer, true);
    assert!(buffer.push(sample_msg("events/after", &[4])));
    assert!(buffer.wal_healthy());
    drop(buffer);

    let recovered = LinkSpillBuffer::open("wan", 2, Some(&dir)).unwrap();
    assert_eq!(recovered.len(), 2);
    for i in [3, 4] {
        assert_eq!(recovered.peek().unwrap().payload, [i]);
        assert!(recovered.pop_committed());
    }
    drop(recovered);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn byte_limit_preserves_recovered_records_when_lowered() {
    let dir = fresh_link_buffer_dir("bytes");
    let msg = sample_msg("a", &[1, 2, 3]);
    let size = bincode::serialized_size(&msg).unwrap() as usize;
    let buffer = LinkSpillBuffer::open_with_byte_limit("bytes", 10, size * 2, Some(&dir)).unwrap();
    assert!(buffer.push(msg.clone()));
    assert!(buffer.push(msg.clone()));
    assert!(!buffer.push(msg.clone()));
    drop(buffer);
    let buffer = LinkSpillBuffer::open_with_byte_limit("bytes", 10, size, Some(&dir)).unwrap();
    assert_eq!(buffer.len(), 2);
    assert!(!buffer.push(msg.clone()));
    assert!(buffer.pop_committed());
    assert!(!buffer.push(msg.clone()));
    assert!(buffer.pop_committed());
    assert!(buffer.push(msg));
    drop(buffer);
    std::fs::remove_dir_all(dir).unwrap();
}
