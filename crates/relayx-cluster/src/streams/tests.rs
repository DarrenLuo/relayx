use super::*;
use crate::engine::{ClusterConfig, ClusterEngine, ClusterOptions};
use crate::protocol::NodeRole;
use crate::raft::RaftConfig;
use std::net::TcpListener as StdTcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::watch;

fn test_stream_cfg(name: &str, filter: &str) -> StreamConfig {
    StreamConfig {
        name: name.to_string(),
        topic_filter: filter.to_string(),
        retention_secs: 60,
        max_bytes: 1024 * 1024,
        max_records: 100,
    }
}

#[test]
fn has_matching_stream_agrees_with_append() {
    let sm = StreamManager::new();
    assert!(!sm.has_matching_stream("status"));
    sm.create_stream(test_stream_cfg("health", "status"))
        .unwrap();
    sm.create_stream(test_stream_cfg("telemetry", "sensors/#"))
        .unwrap();
    for (topic, expected) in [
        ("status", true),
        ("sensors", true),
        ("sensors/1/temp", true),
        ("$s/health", true),
        ("$s/missing", false),
        ("$s/health/more", false),
        ("sensor/1/temp", false),
    ] {
        assert_eq!(sm.has_matching_stream(topic), expected, "{topic}");
        let matched = sm.append_for_topic(topic, vec![], 1);
        assert_eq!(!matched.is_empty(), expected, "{topic}");
    }
}

#[test]
fn test_stream_crud_validation_and_replay_cursors() {
    let sm = StreamManager::new();
    assert!(!sm.has_streams());

    assert!(sm.create_stream(test_stream_cfg("", "tel/#")).is_err());
    assert!(sm.create_stream(test_stream_cfg("bad/s", "tel/#")).is_err());
    assert!(sm.create_stream(test_stream_cfg("tel", "tel/#/x")).is_err());
    assert_eq!(parse_stream_topic("$s/telemetry"), Some("telemetry"));
    assert_eq!(parse_stream_topic("$s/"), None);

    sm.create_stream(test_stream_cfg("telemetry", "sensors/+/temp"))
        .unwrap();
    assert!(sm.has_streams());
    assert!(matches!(
        sm.create_stream(test_stream_cfg("telemetry", "sensors/#")),
        Err(ClusterError::StreamAlreadyExists(_))
    ));

    // Append 5 records with monotonically rising timestamps (incl. direct `$s/telemetry`)
    for i in 1..=4u64 {
        let res = sm.append_for_topic_at(
            &format!("sensors/s{i}/temp"),
            format!("v{i}").into_bytes(),
            1,
            10_000 + i * 1_000,
        );
        assert_eq!(res, vec![("telemetry".to_string(), i)]);
    }
    let direct = sm.append_for_topic_at("$s/telemetry", b"v5".to_vec(), 2, 15_000);
    assert_eq!(direct, vec![("telemetry".to_string(), 5)]);
    assert_eq!(sm.latest_offset("telemetry").unwrap(), 5);

    // Earliest replay
    let earliest = sm.replay("telemetry", ReplayCursor::Earliest, 2).unwrap();
    assert_eq!(
        earliest.iter().map(|r| r.offset).collect::<Vec<_>>(),
        vec![1, 2]
    );

    // Latest replay returns most recent `limit` records in ascending offset order
    let latest = sm.replay("telemetry", ReplayCursor::Latest, 2).unwrap();
    assert_eq!(
        latest.iter().map(|r| r.offset).collect::<Vec<_>>(),
        vec![4, 5]
    );

    // Offset replay (inclusive)
    let by_off = sm.replay("telemetry", ReplayCursor::Offset(3), 10).unwrap();
    assert_eq!(
        by_off.iter().map(|r| r.offset).collect::<Vec<_>>(),
        vec![3, 4, 5]
    );

    // TimestampMs replay via O(log N + K) DS secondary time index
    let by_ts = sm
        .replay("telemetry", ReplayCursor::TimestampMs(13_000), 10)
        .unwrap();
    assert_eq!(
        by_ts.iter().map(|r| r.offset).collect::<Vec<_>>(),
        vec![3, 4, 5]
    );

    // Consumer group offset tracking (does NOT prune stream records)
    assert_eq!(sm.get_group_offset("telemetry", "analytics").unwrap(), None);
    assert_eq!(
        sm.commit_group_offset("telemetry", "analytics", 3).unwrap(),
        3
    );
    // Monotonic: lower commit does not regress offset
    assert_eq!(
        sm.commit_group_offset("telemetry", "analytics", 1).unwrap(),
        3
    );
    assert_eq!(
        sm.get_group_offset("telemetry", "analytics").unwrap(),
        Some(3)
    );
    assert_eq!(sm.list_group_offsets("telemetry").unwrap().len(), 1);
    assert_eq!(sm.stream_metrics("telemetry").unwrap().record_count, 5);

    assert!(sm.delete_stream("telemetry").unwrap());
    assert!(!sm.has_streams());
}

#[test]
fn test_stream_retention_time_count_and_bytes() {
    let sm = StreamManager::new();
    let cfg = StreamConfig {
        name: "events".into(),
        topic_filter: "ev/#".into(),
        retention_secs: 10,
        max_bytes: 50,
        max_records: 4,
    };
    sm.create_stream(cfg).unwrap();

    // Underflow safety: now_ms < retention_secs * 1000 must NOT falsely expire records
    sm.append_for_topic_at("ev/1", b"12345".to_vec(), 0, 1_000);
    assert_eq!(sm.enforce_retention(5_000), 0);
    assert_eq!(sm.stream_metrics("events").unwrap().record_count, 1);

    // Byte retention cap (50 bytes): topic "ev/x" (4B) + 12B payload = 16B/rec -> max 3 recs fit in 50B
    for i in 2..=5u64 {
        sm.append_for_topic_at(&format!("ev/{i}"), vec![b'a'; 12], 1, 20_000 + i * 1_000);
    }
    let m = sm.stream_metrics("events").unwrap();
    assert!(m.retained_bytes <= 50);
    assert_eq!(m.record_count, 3);
    assert_eq!(m.first_offset, Some(3));
    assert_eq!(m.last_offset, Some(5));

    // Time retention: records at 23_000, 24_000, 25_000; at now_ms = 34_000 cutoff = 24_000 -> evicts 3 & 4
    let evicted = sm.enforce_retention(34_000);
    assert_eq!(evicted, 2);
    let remaining = sm.replay("events", ReplayCursor::Earliest, 10).unwrap();
    assert_eq!(
        remaining.iter().map(|r| r.offset).collect::<Vec<_>>(),
        vec![5]
    );

    // Update stream tightens max_records immediately
    let mut tightened = test_stream_cfg("events", "ev/#");
    tightened.max_records = 1;
    sm.update_stream("events", tightened).unwrap();
    assert_eq!(sm.get_stream("events").unwrap().config.max_records, 1);
}

fn reserve_port() -> std::net::SocketAddr {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("relayx-streams-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

async fn start_3core_cluster(
    root: &std::path::Path,
) -> (Vec<Arc<ClusterEngine>>, Vec<watch::Sender<bool>>, usize) {
    let dirs = [root.join("c1"), root.join("c2"), root.join("c3")];
    let addrs = [reserve_port(), reserve_port(), reserve_port()];
    let voters: Vec<String> = vec!["st-c1".into(), "st-c2".into(), "st-c3".into()];
    let mut engines = Vec::new();
    let mut sds = Vec::new();
    for i in 0..3 {
        let seeds: Vec<String> = (0..3)
            .filter(|&j| j != i)
            .map(|j| addrs[j].to_string())
            .collect();
        let cfg = ClusterConfig {
            enabled: true,
            node_id: voters[i].clone(),
            role: NodeRole::Core,
            bind_addr: addrs[i].to_string(),
            advertise_addr: addrs[i].to_string(),
            mqtt_addr: format!("127.0.0.1:{}", 29830 + i),
            seeds,
            heartbeat_interval_secs: 1,
            peer_timeout_secs: 5,
        };
        let opts = ClusterOptions {
            core_voters: voters.clone(),
            raft_data_dir: Some(dirs[i].clone()),
            raft_fsync: false,
            raft: RaftConfig {
                tick_ms: 25,
                election_timeout_min_ticks: 6,
                election_timeout_max_ticks: 12,
                heartbeat_ticks: 2,
                snapshot_threshold: 50,
                ..RaftConfig::default()
            },
            ..ClusterOptions::default()
        };
        let eng = ClusterEngine::open_with_options(cfg, opts).unwrap();
        let (tx, rx) = watch::channel(false);
        let _ = eng.start(rx).await.unwrap();
        engines.push(eng);
        sds.push(tx);
    }
    let mut leader_idx = None;
    for _ in 0..80 {
        if let Some(i) = engines.iter().position(|e| e.is_raft_leader()) {
            leader_idx = Some(i);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    (
        engines,
        sds,
        leader_idx.expect("3-Core OpenRaft leader elected"),
    )
}

#[tokio::test]
async fn test_streams_openraft_3core_replication_and_group_offsets() {
    let root = temp_dir("3core");
    let (engines, sds, leader_idx) = start_3core_cluster(&root).await;

    engines[leader_idx]
        .streams
        .create_stream(test_stream_cfg("iot", "iot/+/data"))
        .unwrap();
    let _ =
        engines[leader_idx]
            .streams
            .append_for_topic_at("iot/d1/data", b"a".to_vec(), 1, 50_000);
    let _ =
        engines[leader_idx]
            .streams
            .append_for_topic_at("iot/d2/data", b"b".to_vec(), 1, 51_000);
    let _ = engines[leader_idx]
        .streams
        .commit_group_offset("iot", "g-etl", 2)
        .unwrap();

    let follower_idx = (leader_idx + 1) % 3;
    for _ in 0..80 {
        let ready = engines[follower_idx]
            .streams
            .stream_metrics("iot")
            .is_some_and(|m| m.record_count == 2)
            && engines[follower_idx]
                .streams
                .get_group_offset("iot", "g-etl")
                .ok()
                .flatten()
                == Some(2);
        if ready {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let replayed = engines[follower_idx]
        .streams
        .replay("iot", ReplayCursor::TimestampMs(51_000), 10)
        .unwrap();
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].offset, 2);
    assert_eq!(replayed[0].payload, b"b");
    assert_eq!(
        engines[follower_idx]
            .streams
            .get_group_offset("iot", "g-etl")
            .unwrap(),
        Some(2)
    );

    for sd in &sds {
        let _ = sd.send(true);
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    drop(engines);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn hydrate_multiple_pages_and_fully_pruned_sequences() {
    let mut ds = DsState::default();
    let rec = DsInputRecord {
        topic: "t".into(),
        payload: vec![1],
        qos: 1,
        retain: false,
        timestamp_ms: now_epoch_ms(),
        expiry_interval_secs: None,
    };
    let manager = StreamManager::new();
    let mut cfg = test_stream_cfg("test", "t");
    cfg.max_records = 3000;
    let id = stream_ds_stream_id("test");
    for _ in 0..3 {
        ds.append_batch(&id, &vec![rec.clone(); 701], None);
    }
    let configs = BTreeMap::from([("test".to_owned(), cfg)]);
    manager.hydrate_from_state(&configs, &ds);
    assert_eq!(manager.state.read().ds.stream_summary(&id).0, 2103);
    ds.ack_cursor(&id, "group", 2103, true);
    manager.hydrate_from_state(&configs, &ds);
    assert_eq!(manager.latest_offset("test").unwrap(), 2103);
    assert_eq!(manager.state.read().ds.stream_summary(&id).0, 0);
    assert_eq!(manager.state.read().ds.cursor(&id, "group"), 2103);
}
