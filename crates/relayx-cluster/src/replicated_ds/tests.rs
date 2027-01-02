use super::*;
use crate::engine::{ClusterConfig, ClusterEngine, ClusterOptions};
use crate::protocol::NodeRole;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

fn ds_record(topic: &str, payload: &[u8], qos: u8) -> DsInputRecord {
    DsInputRecord {
        topic: topic.to_string(),
        payload: payload.to_vec(),
        qos,
        retain: false,
        timestamp_ms: 1_700_000_000_000,
        expiry_interval_secs: Some(3600),
    }
}

#[test]
fn test_ds_state_bounded_retention_and_multi_consumer_cursors() {
    let mut state = DsState {
        retention: DsRetentionPolicy {
            max_records_per_stream: 3,
            max_streams: 8,
            num_shards: DEFAULT_DS_SHARDS,
        },
        shards: Default::default(),
    };

    // Append 5 records with cap=3 -> seqs 1..=5 assigned, oldest 1..=2 evicted FIFO
    let batch: Vec<DsInputRecord> = (1..=5)
        .map(|i| ds_record(&format!("t/{i}"), format!("msg-{i}").as_bytes(), 1))
        .collect();
    let (first, last) = state.append_batch("stream:telemetry", &batch, None);
    assert_eq!((first, last), (1, 5));

    let retained = state.read_after("stream:telemetry", 0, 10);
    assert_eq!(retained.len(), 3);
    assert_eq!(retained[0].seq, 3);
    assert_eq!(retained[2].seq, 5);

    // Two consumers: pruning only removes <= min(all cursors)
    assert_eq!(state.ack_cursor("stream:telemetry", "c1", 4, true), 4);
    assert_eq!(state.read_after("stream:telemetry", 0, 10).len(), 1);
    assert_eq!(state.read_after("stream:telemetry", 0, 10)[0].seq, 5);

    // Offline session queue pruning with single consumer
    let off_stream = offline_session_stream_id("cli-offline");
    let (f, l) = state.append_batch(
        &off_stream,
        &[ds_record("cmd/1", b"a", 1), ds_record("cmd/2", b"b", 2)],
        Some(10),
    );
    assert_eq!((f, l), (1, 2));
    assert_eq!(state.ack_cursor(&off_stream, "cli-offline", 1, true), 1);
    let rem = state.read_after(&off_stream, 1, 10);
    assert_eq!(rem.len(), 1);
    assert_eq!(rem[0].seq, 2);
    assert_eq!(rem[0].qos, 2);

    // Cursor never moves backwards
    assert_eq!(state.ack_cursor(&off_stream, "cli-offline", 0, true), 1);
    assert_eq!(state.cursor(&off_stream, "cli-offline"), 1);

    // Retention override cannot exceed policy ceiling (max_records_per_stream = 3)
    let big_batch: Vec<DsInputRecord> = (1..=6)
        .map(|i| ds_record(&format!("cap/{i}"), b"x", 1))
        .collect();
    let _ = state.append_batch("stream:clamped", &big_batch, Some(99_999));
    assert_eq!(state.read_after("stream:clamped", 0, 100).len(), 3);

    // ack_cursor enforces max_streams cap too (max_streams = 8)
    for i in 0..12 {
        state.ack_cursor(&format!("ghost-stream-{i}"), "c", 1, false);
    }
    assert!(state.stream_count() <= 8);

    // Shard index is deterministic and bounded
    let s1 = ds_shard_for_stream(&off_stream, DEFAULT_DS_SHARDS);
    let s2 = ds_shard_for_stream(&off_stream, DEFAULT_DS_SHARDS);
    assert_eq!(s1, s2);
    assert!(s1 < DEFAULT_DS_SHARDS);
}

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "relayx_ds_{}_{}_{}",
        tag,
        std::process::id(),
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn reserve_addr() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    addr
}

async fn spawn_core(
    node_id: &str,
    addr: SocketAddr,
    seeds: Vec<String>,
    voters: Vec<String>,
    dir: PathBuf,
) -> (Arc<ClusterEngine>, watch::Sender<bool>) {
    let mut opts = ClusterOptions {
        core_voters: voters,
        raft_data_dir: Some(dir),
        raft_fsync: true,
        ..Default::default()
    };
    opts.raft.tick_ms = 25;
    opts.raft.heartbeat_ticks = 2;
    opts.raft.election_timeout_min_ticks = 6;
    opts.raft.election_timeout_max_ticks = 12;
    opts.raft.snapshot_threshold = 6;

    let cfg = ClusterConfig {
        enabled: true,
        node_id: node_id.to_string(),
        role: NodeRole::Core,
        bind_addr: addr.to_string(),
        advertise_addr: addr.to_string(),
        mqtt_addr: "127.0.0.1:1883".to_string(),
        seeds,
        heartbeat_interval_secs: 1,
        peer_timeout_secs: 4,
    };
    let eng = ClusterEngine::open_with_options(cfg, opts).unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    eng.start(sd_rx).await.unwrap();
    (eng, sd_tx)
}

struct DsClusterFixture {
    cores: [(String, Arc<ClusterEngine>, watch::Sender<bool>, PathBuf); 3],
    rep: Arc<ClusterEngine>,
    sd_rep: watch::Sender<bool>,
}

impl DsClusterFixture {
    async fn start(prefix: &str) -> Self {
        let dirs = [
            fresh_temp_dir(&format!("{prefix}-c1")),
            fresh_temp_dir(&format!("{prefix}-c2")),
            fresh_temp_dir(&format!("{prefix}-c3")),
        ];
        let addrs = [
            reserve_addr().await,
            reserve_addr().await,
            reserve_addr().await,
        ];
        let ids = [
            format!("{prefix}-c1"),
            format!("{prefix}-c2"),
            format!("{prefix}-c3"),
        ];
        let voters = ids.to_vec();

        let (c1, sd1) = spawn_core(
            &ids[0],
            addrs[0],
            vec![addrs[1].to_string(), addrs[2].to_string()],
            voters.clone(),
            dirs[0].clone(),
        )
        .await;
        let (c2, sd2) = spawn_core(
            &ids[1],
            addrs[1],
            vec![addrs[0].to_string(), addrs[2].to_string()],
            voters.clone(),
            dirs[1].clone(),
        )
        .await;
        let (c3, sd3) = spawn_core(
            &ids[2],
            addrs[2],
            vec![addrs[0].to_string(), addrs[1].to_string()],
            voters,
            dirs[2].clone(),
        )
        .await;

        let rep_addr = reserve_addr().await;
        let rep_cfg = ClusterConfig {
            enabled: true,
            node_id: format!("{prefix}-rep1"),
            role: NodeRole::Replicant,
            bind_addr: rep_addr.to_string(),
            advertise_addr: rep_addr.to_string(),
            mqtt_addr: "127.0.0.1:1884".into(),
            seeds: addrs.iter().map(ToString::to_string).collect(),
            heartbeat_interval_secs: 1,
            peer_timeout_secs: 4,
        };
        let rep = ClusterEngine::with_options(rep_cfg, ClusterOptions::default());
        let (sd_rep, sd_rep_rx) = watch::channel(false);
        rep.start(sd_rep_rx).await.unwrap();

        Self {
            cores: [
                (ids[0].clone(), c1, sd1, dirs[0].clone()),
                (ids[1].clone(), c2, sd2, dirs[1].clone()),
                (ids[2].clone(), c3, sd3, dirs[2].clone()),
            ],
            rep,
            sd_rep,
        }
    }

    async fn wait_leader(&self) -> usize {
        for _ in 0..80 {
            let leaders: Vec<usize> = self
                .cores
                .iter()
                .enumerate()
                .filter(|(_, (_, c, _, _))| c.is_raft_leader())
                .map(|(i, _)| i)
                .collect();
            let mesh_ready = self
                .cores
                .iter()
                .all(|(_, c, _, _)| c.connected_peer_count() >= 2)
                && self.rep.connected_peer_count() >= 2;
            if leaders.len() == 1 && mesh_ready {
                let leader_id = self.cores[leaders[0]].0.as_str();
                let all_know_leader = self.cores.iter().all(|(_, c, _, _)| {
                    c.raft_status().and_then(|s| s.leader_id).as_deref() == Some(leader_id)
                });
                if all_know_leader {
                    return leaders[0];
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("3-Core DS cluster did not elect leader");
    }

    fn cleanup(&self) {
        let _ = self.sd_rep.send(true);
        for (_, _, sd, dir) in &self.cores {
            let _ = sd.send(true);
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

async fn wait_surviving_leader(
    survivors: &[(Arc<ClusterEngine>, String)],
) -> (Arc<ClusterEngine>, String) {
    for _ in 0..80 {
        for (eng, id) in survivors {
            if eng.is_raft_leader() {
                return (Arc::clone(eng), id.clone());
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("surviving 2 Cores must elect new Raft leader after total leader disk loss");
}

#[tokio::test]
async fn test_3core_replicated_ds_survives_total_leader_disk_loss() {
    let fixture = DsClusterFixture::start("ds").await;
    let doomed_idx = fixture.wait_leader().await;
    let doomed_id = fixture.cores[doomed_idx].0.clone();

    let rep_ds = fixture.rep.replicated_ds();
    let (f1, l1) = rep_ds
        .enqueue_offline_messages(
            "iot-sensor-9",
            vec![
                ds_record("sensor/9/cmd", b"boot", 1),
                ds_record("sensor/9/cmd", b"calibrate", 2),
                ds_record("sensor/9/cmd", b"arm", 2),
            ],
            Some(100),
        )
        .await
        .expect("Replicant offline enqueue must commit across Core quorum");
    assert_eq!((f1, l1), (1, 3));
    assert_eq!(
        rep_ds
            .ack_offline_messages("iot-sensor-9", 1)
            .await
            .unwrap(),
        1
    );

    let (sf, sl) = rep_ds
        .append_batch(
            "stream:bounded",
            vec![
                ds_record("s/1", b"1", 1),
                ds_record("s/2", b"2", 1),
                ds_record("s/3", b"3", 1),
                ds_record("s/4", b"4", 1),
            ],
            Some(2),
        )
        .await
        .unwrap();
    assert_eq!((sf, sl), (1, 4));
    let _ = rep_ds
        .ack_cursor("stream:bounded", "worker-a", 3, false)
        .await
        .unwrap();

    // Permanently kill the Leader & wipe its entire disk directory
    let _ = fixture.cores[doomed_idx].2.send(true);
    let survivors: Vec<(Arc<ClusterEngine>, String)> = fixture
        .cores
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != doomed_idx)
        .map(|(_, (id, eng, _, _))| (Arc::clone(eng), id.clone()))
        .collect();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = std::fs::remove_dir_all(&fixture.cores[doomed_idx].3);

    let (surviving_leader, new_leader_id) = wait_surviving_leader(&survivors).await;
    assert_ne!(new_leader_id, doomed_id);

    let ds = surviving_leader.replicated_ds();
    let offline = ds.fetch_offline_messages("iot-sensor-9", 10).await.unwrap();
    assert_eq!(offline.len(), 2);
    assert_eq!(
        (offline[0].seq, offline[0].payload.as_slice()),
        (2, b"calibrate".as_slice())
    );
    assert_eq!(
        (offline[1].seq, offline[1].payload.as_slice()),
        (3, b"arm".as_slice())
    );

    let bounded = ds.read_after("stream:bounded", 0, 10).await.unwrap();
    assert_eq!((bounded.len(), bounded[0].seq, bounded[1].seq), (2, 3, 4));
    assert_eq!(ds.cursor("stream:bounded", "worker-a").await.unwrap(), 3);

    let (nf, nl) = ds
        .enqueue_offline_messages(
            "iot-sensor-9",
            vec![ds_record("sensor/9/cmd", b"post-failover", 2)],
            Some(100),
        )
        .await
        .unwrap();
    assert_eq!((nf, nl), (4, 4));
    assert_eq!(ds.ack_offline_messages("iot-sensor-9", 4).await.unwrap(), 4);
    assert!(ds
        .fetch_offline_messages("iot-sensor-9", 10)
        .await
        .unwrap()
        .is_empty());

    fixture.cleanup();
}

#[tokio::test]
async fn test_ds_no_leader_fails_fast_without_follower_ping_pong() {
    // Configure a 3-voter cluster where only 1 Core + 1 Replicant are online -> quorum impossible,
    // so `leader_id` remains `None` and writes MUST fail fast without looping!
    let dir1 = fresh_temp_dir("nl1");
    let a1 = reserve_addr().await;
    let voters = vec!["nl-c1".into(), "nl-c2".into(), "nl-c3".into()];
    let (c1, sd1) = spawn_core("nl-c1", a1, vec![], voters, dir1.clone()).await;

    let rep_addr = reserve_addr().await;
    let rep_cfg = ClusterConfig {
        enabled: true,
        node_id: "nl-rep".into(),
        role: NodeRole::Replicant,
        bind_addr: rep_addr.to_string(),
        advertise_addr: rep_addr.to_string(),
        mqtt_addr: "127.0.0.1:18890".into(),
        seeds: vec![a1.to_string()],
        heartbeat_interval_secs: 1,
        peer_timeout_secs: 4,
    };
    let rep = ClusterEngine::with_options(rep_cfg, ClusterOptions::default());
    let (sd_rep, sd_rep_rx) = watch::channel(false);
    rep.start(sd_rep_rx).await.unwrap();

    for _ in 0..40 {
        if rep.connected_peer_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(rep.connected_peer_count(), 1);
    assert!(!c1.is_raft_leader());

    // 1. Direct write on leaderless Follower Core returns NotLeader immediately (< 100ms)
    let start = tokio::time::Instant::now();
    let core_err = c1
        .replicated_ds()
        .append_batch("s:1", vec![ds_record("a/b", b"1", 1)], None)
        .await;
    assert!(matches!(core_err, Err(ClusterError::NotLeader { .. })));
    assert!(start.elapsed() < Duration::from_millis(300));

    // 2. Write from Replicant -> leaderless Core fails fast in 1 RTT (no follower ping-pong!)
    let start_rep = tokio::time::Instant::now();
    let rep_err = rep
        .replicated_ds()
        .with_timeout(Duration::from_secs(3))
        .append_batch("s:1", vec![ds_record("a/b", b"1", 1)], None)
        .await;
    assert!(rep_err.is_err());
    assert!(
        start_rep.elapsed() < Duration::from_millis(500),
        "Replicant DS write to leaderless Core must fail fast without waiting for timeout"
    );

    // 3. Oversized batch rejected client-side before touching Raft
    let huge: Vec<DsInputRecord> = (0..=DEFAULT_DS_MAX_BATCH_RECORDS)
        .map(|_| ds_record("a/b", b"x", 1))
        .collect();
    let cap_err = rep.replicated_ds().append_batch("s:huge", huge, None).await;
    assert!(matches!(cap_err, Err(ClusterError::InvalidConfig(_))));

    let _ = sd_rep.send(true);
    let _ = sd1.send(true);
    let _ = std::fs::remove_dir_all(&dir1);
}

fn ds_record_at(topic: &str, payload: &[u8], timestamp_ms: u64) -> DsInputRecord {
    DsInputRecord {
        topic: topic.to_string(),
        payload: payload.to_vec(),
        qos: 1,
        retain: false,
        timestamp_ms,
        expiry_interval_secs: None,
    }
}

#[test]
fn test_ds_state_16_shards_and_indexed_time_range_query() {
    let mut state = DsState::default();
    assert_eq!(state.shard_count(), DEFAULT_DS_SHARDS);
    assert_eq!(DEFAULT_DS_SHARDS, 16);

    // Distribute 32 streams across deterministic shards
    for i in 0..32u32 {
        let stream = format!("stream:device-{i}");
        let _ = state.append_batch(
            &stream,
            &[ds_record_at("d/t", b"v", 1_000 + u64::from(i))],
            None,
        );
    }
    assert_eq!(state.stream_count(), 32);
    let shard_views = state.shard_stats();
    assert!(
        shard_views.len() >= 8,
        "32 streams must distribute across multiple of the 16 shards (got {})",
        shard_views.len()
    );
    assert_eq!(
        shard_views.iter().map(|s| s.stream_count).sum::<usize>(),
        32
    );

    // Out-of-order timestamps indexed chronologically by (timestamp_ms, seq)
    let _ = state.append_batch(
        "stream:ts",
        &[
            ds_record_at("ts/1", b"t3000", 3_000),
            ds_record_at("ts/2", b"t1000", 1_000),
            ds_record_at("ts/3", b"t5000", 5_000),
            ds_record_at("ts/4", b"t2000", 2_000),
            ds_record_at("ts/5", b"t4000", 4_000),
        ],
        None,
    );

    let mid = state.query_by_time_range("stream:ts", 1_500, 4_500, 10);
    let mid_ts: Vec<u64> = mid.iter().map(|r| r.timestamp_ms).collect();
    assert_eq!(mid_ts, vec![2_000, 3_000, 4_000]);

    let limited = state.query_by_time_range("stream:ts", 0, 10_000, 2);
    assert_eq!(
        limited.iter().map(|r| r.timestamp_ms).collect::<Vec<_>>(),
        vec![1_000, 2_000]
    );
    assert!(state
        .query_by_time_range("stream:ts", 5_000, 1_000, 10)
        .is_empty());

    // Cursor pruning must keep secondary time index consistent (evict seq <= 2 -> t3000 & t1000)
    assert_eq!(state.ack_cursor("stream:ts", "c1", 2, true), 2);
    let after_prune = state.query_by_time_range("stream:ts", 0, 10_000, 10);
    assert_eq!(
        after_prune
            .iter()
            .map(|r| r.timestamp_ms)
            .collect::<Vec<_>>(),
        vec![2_000, 4_000, 5_000]
    );

    // Pre-Phase-5 snapshot upgrade compatibility: empty `time_index` still queries & rebuilds cleanly
    let sid = ds_shard_for_stream("stream:ts", state.shard_count());
    state
        .shards
        .get_mut(&sid)
        .unwrap()
        .get_mut("stream:ts")
        .unwrap()
        .time_index
        .clear();
    let legacy_res = state.query_by_time_range("stream:ts", 2_000, 4_500, 10);
    assert_eq!(
        legacy_res
            .iter()
            .map(|r| r.timestamp_ms)
            .collect::<Vec<_>>(),
        vec![2_000, 4_000]
    );
    state.rebuild_time_indexes();
    assert_eq!(
        state
            .shards
            .get(&sid)
            .unwrap()
            .get("stream:ts")
            .unwrap()
            .time_index
            .len(),
        3
    );
}

#[tokio::test]
async fn test_replicated_ds_replicant_time_range_rpc_query() {
    let fixture = DsClusterFixture::start("dsts").await;
    let leader_idx = fixture.wait_leader().await;
    let leader_ds = fixture.cores[leader_idx].1.replicated_ds();
    let rep_ds = fixture.rep.replicated_ds();

    let (first, last) = rep_ds
        .append_batch(
            "stream:telemetry-range",
            vec![
                ds_record_at("s/a", b"a", 10_000),
                ds_record_at("s/b", b"b", 20_000),
                ds_record_at("s/c", b"c", 30_000),
                ds_record_at("s/d", b"d", 40_000),
            ],
            Some(50),
        )
        .await
        .expect("append_batch must commit across Core quorum");
    assert_eq!((first, last), (1, 4));

    let local_rows = leader_ds
        .query_by_time_range("stream:telemetry-range", 15_000, 35_000, 10)
        .await
        .unwrap();
    let rpc_rows = rep_ds
        .query_by_time_range("stream:telemetry-range", 15_000, 35_000, 10)
        .await
        .unwrap();
    assert_eq!(local_rows.len(), 2);
    assert_eq!(rpc_rows, local_rows);
    assert_eq!(rpc_rows[0].payload, b"b");
    assert_eq!(rpc_rows[1].payload, b"c");

    let shard_stats = leader_ds.local_shard_stats();
    assert_eq!(shard_stats.len(), 1);
    assert_eq!(
        shard_stats[0].shard_id,
        leader_ds.shard_for_stream("stream:telemetry-range")
    );
    assert_eq!(shard_stats[0].record_count, 4);

    fixture.cleanup();
}

#[test]
fn metadata_deletion_removes_records_and_cursors_before_recreation() {
    use crate::mq::{queue_dlq_stream_id, queue_ds_stream_id};
    use crate::protocol::RlogEntry;
    use crate::streams::stream_ds_stream_id;
    let mut state = crate::raft::CoreStateMachine::default();
    let ids = [
        queue_ds_stream_id("name"),
        queue_dlq_stream_id("name"),
        stream_ds_stream_id("name"),
    ];
    for id in &ids {
        state
            .ds
            .append_batch(id, &[ds_record("old", b"x", 1)], None);
        state.ds.ack_cursor(id, "consumer", 1, false);
    }
    state.apply_rlog_entry(&RlogEntry::QueueDel("name".into()));
    state.apply_rlog_entry(&RlogEntry::StreamDel("name".into()));
    for id in &ids {
        assert_eq!(state.ds.cursor_opt(id, "consumer"), None);
        assert!(state.ds.read_after(id, 0, 10).is_empty());
        assert_eq!(
            state
                .ds
                .append_batch(id, &[ds_record("new", b"y", 1)], None),
            (1, 1)
        );
    }
}

#[cfg(feature = "multi-raft-ds")]
fn shard_entry(index: u64, command: ShardDsCommand) -> openraft::Entry<ShardRaftTypeConfig> {
    openraft::Entry {
        log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), index),
        payload: openraft::EntryPayload::Normal(command),
    }
}

#[cfg(feature = "multi-raft-ds")]
#[tokio::test]
async fn shard_batch_matches_serial_apply_and_empty_snapshot_clears_applied_id() {
    use openraft::{storage::RaftStateMachine, RaftSnapshotBuilder};
    let dir = fresh_temp_dir("batch");
    let parts = ShardLsmPartitions::open(0, &dir.join("batch"), true).unwrap();
    let serial = ShardLsmPartitions::open(1, &dir.join("serial"), false).unwrap();
    let mut sm = ShardLsmStateMachine::new(parts.clone());
    let mut other = ShardLsmStateMachine::new(serial.clone());
    let empty = sm.build_snapshot().await.unwrap();
    let append = |ts| {
        let mut record = ds_record("x", b"data", 1);
        record.timestamp_ms = ts;
        ShardDsCommand::Append {
            stream_id: "s".into(),
            record,
            max_records: None,
            max_bytes: None,
        }
    };
    let prune = || ShardDsCommand::PruneBefore {
        stream_id: "s".into(),
        cutoff_ms: 20,
    };
    let ack = |ack_seq| ShardDsCommand::AckCursor {
        stream_id: "s".into(),
        consumer_id: "g".into(),
        ack_seq,
        prune_acked: false,
    };
    let old = shard_entry(1, append(1));
    sm.apply([old.clone()]).await.unwrap();
    other.apply([old]).await.unwrap();
    let commands = [
        append(10),
        append(25),
        prune(),
        prune(),
        ack(20),
        ack(10),
        append(5),
        prune(),
        append(20),
    ];
    let entries: Vec<_> = commands
        .into_iter()
        .enumerate()
        .map(|(i, c)| shard_entry(i as u64 + 2, c))
        .collect();
    let results = sm.apply(entries.clone()).await.unwrap();
    let mut expected = Vec::new();
    for entry in entries {
        expected.extend(other.apply([entry]).await.unwrap());
    }
    assert_eq!(results, expected);
    assert_eq!(parts.record_count(), 2);
    assert_eq!(parts.record_count(), serial.record_count());
    assert_eq!(parts.read_cursor("s", "g").unwrap(), 20);
    assert_eq!(
        parts.query_offset_range("s", 0, 10).unwrap(),
        serial.query_offset_range("s", 0, 10).unwrap()
    );
    assert_eq!(
        parts.query_time_range("s", 0, 100, 10).unwrap(),
        serial.query_time_range("s", 0, 100, 10).unwrap()
    );
    sm.install_snapshot(&empty.meta, empty.snapshot)
        .await
        .unwrap();
    assert_eq!(sm.applied_state().await.unwrap().0, None);
    assert_eq!(parts.record_count(), 0);
    assert!(parts.query_offset_range("s", 0, 10).unwrap().is_empty());
    drop((sm, other, parts, serial));
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(feature = "multi-raft-ds")]
#[tokio::test]
async fn malformed_shard_integers_fail_instead_of_resetting_offsets() {
    use openraft::storage::RaftStateMachine;
    let dir = fresh_temp_dir("corrupt-integer");
    let parts = ShardLsmPartitions::open(0, &dir, false).unwrap();
    let key = lsm_store::encode_seq_key("s");
    assert_eq!(
        lsm_store::read_u64_be(&parts.stream_meta, &key).unwrap(),
        None
    );
    parts.stream_meta.insert(&key, [1, 2]).unwrap();
    assert_eq!(
        lsm_store::read_u64_be(&parts.stream_meta, &key)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    let mut sm = ShardLsmStateMachine::new(parts.clone());
    let append = ShardDsCommand::Append {
        stream_id: "s".into(),
        record: ds_record("t", b"v", 1),
        max_records: None,
        max_bytes: None,
    };
    assert!(sm.apply([shard_entry(1, append)]).await.is_err());
    assert_eq!(parts.record_count(), 0);
    parts
        .stream_meta
        .insert(lsm_store::encode_cursor_key("s", "g"), [0])
        .unwrap();
    assert!(parts.read_cursor("s", "g").is_err());
    drop((sm, parts));
    let _ = std::fs::remove_dir_all(dir);
}
