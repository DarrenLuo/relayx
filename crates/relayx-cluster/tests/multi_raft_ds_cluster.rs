#![cfg(feature = "multi-raft-ds")]
//! Live multi-Core TCP integration tests for Wave P2.1 Multi-Raft DS:
//! 1. 3-Core bootstrap, multi-shard replication, follower `NotLeader` hint, leader kill & failover.
//! 2. Node stop + log compaction + rejoin `InstallSnapshot` catch-up across shards.
//! 3. Dynamic 3-Core -> 4-Core -> 3-Core voter scale-out and scale-in across all shards.
//! 4. Mixed-capability rolling upgrade isolation (Core without `MULTI_RAFT_DS` does not block metadata Raft).

use relayx_cluster::{
    BpapiConfig, CapabilityFlags, ClusterConfig, ClusterEngine, ClusterError, ClusterOptions,
    NodeRole, RaftConfig,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

fn reserve_addr() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

fn fresh_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("relayx-p21-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

struct TestCore {
    node_id: String,
    addr: String,
    dir: PathBuf,
    engine: Arc<ClusterEngine>,
    shutdown: watch::Sender<bool>,
}

async fn boot_core(
    node_id: &str,
    addr: String,
    seeds: Vec<String>,
    core_voters: Vec<String>,
    dir: PathBuf,
    shards: u16,
    raft: RaftConfig,
    bpapi: BpapiConfig,
) -> TestCore {
    let raft_dir = dir.join("meta-raft");
    let ds_dir = (shards > 0).then(|| dir.join("ds-shards"));
    let engine = ClusterEngine::open_with_options(
        ClusterConfig {
            enabled: true,
            node_id: node_id.to_string(),
            role: NodeRole::Core,
            bind_addr: addr.clone(),
            advertise_addr: addr.clone(),
            mqtt_addr: "127.0.0.1:1883".into(),
            seeds,
            heartbeat_interval_secs: 1,
            peer_timeout_secs: 6,
        },
        ClusterOptions {
            core_voters,
            raft,
            raft_data_dir: Some(raft_dir),
            raft_fsync: false,
            bpapi,
            multi_raft_ds_dir: ds_dir,
            multi_raft_ds_shards: shards,
            ..ClusterOptions::default()
        },
    )
    .unwrap();
    let (shutdown, rx) = watch::channel(false);
    engine.start(rx).await.unwrap();
    TestCore {
        node_id: node_id.to_string(),
        addr,
        dir,
        engine,
        shutdown,
    }
}

fn fast_raft_cfg(snapshot_threshold: usize) -> RaftConfig {
    RaftConfig {
        tick_ms: 40,
        heartbeat_ticks: 2,
        election_timeout_min_ticks: 5,
        election_timeout_max_ticks: 10,
        snapshot_threshold,
        ..RaftConfig::default()
    }
}

async fn boot_core_cluster(
    voters: &[String],
    addrs: &[String],
    dirs: &[PathBuf],
    shards: u16,
    raft: &RaftConfig,
) -> Vec<TestCore> {
    let mut nodes = Vec::with_capacity(voters.len());
    for i in 0..voters.len() {
        let seeds: Vec<String> = addrs
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, a)| a.clone())
            .collect();
        nodes.push(
            boot_core(
                &voters[i],
                addrs[i].clone(),
                seeds,
                voters.to_vec(),
                dirs[i].clone(),
                shards,
                raft.clone(),
                BpapiConfig::default(),
            )
            .await,
        );
    }
    nodes
}

async fn shutdown_and_clean(nodes: Vec<TestCore>, dirs: Vec<PathBuf>) {
    for n in &nodes {
        shutdown_core(n).await;
    }
    drop(nodes);
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

async fn wait_for<F>(desc: &str, timeout: Duration, mut pred: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {desc}"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

async fn shutdown_core(core: &TestCore) {
    let _ = core.shutdown.send(true);
    wait_for("multi_raft_ds shutdown", Duration::from_secs(5), || {
        core.engine.multi_raft_ds().is_none()
    })
    .await;
}

fn find_shard_leader(nodes: &[TestCore], shard_id: u16) -> Option<&TestCore> {
    nodes.iter().find(|n| {
        n.engine
            .multi_raft_ds()
            .is_some_and(|ds| ds.is_shard_leader(shard_id))
    })
}

fn find_stream_for_shard(engine: &ClusterEngine, target_shard: u16) -> String {
    let ds = engine.multi_raft_ds().unwrap();
    for i in 0..1000 {
        let candidate = format!("$s:stream-{i}");
        if ds.shard_for_stream(&candidate) == target_shard {
            return candidate;
        }
    }
    panic!("could not hash stream onto shard {target_shard}");
}

async fn seed_four_shards(nodes: &[TestCore]) -> Vec<String> {
    let mut shard_streams = Vec::new();
    for sid in 0..4u16 {
        let stream = find_stream_for_shard(&nodes[0].engine, sid);
        let ds = find_shard_leader(nodes, sid)
            .unwrap()
            .engine
            .multi_raft_ds()
            .unwrap();
        for k in 1..=5u64 {
            assert_eq!(
                ds.append(
                    &stream,
                    format!("pre-{sid}-{k}").into_bytes(),
                    10_000 + k * 100
                )
                .await
                .unwrap(),
                k
            );
        }
        assert_eq!(ds.ack_cursor(&stream, "grp", 3).await.unwrap(), 3);
        shard_streams.push(stream);
    }
    shard_streams
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_core_multi_raft_ds_replication_not_leader_hint_and_failover() {
    let addrs: Vec<String> = (0..3).map(|_| reserve_addr().to_string()).collect();
    let voters: Vec<String> = ["c1", "c2", "c3"].into_iter().map(String::from).collect();
    let dirs: Vec<PathBuf> = (1..=3)
        .map(|i| fresh_dir(&format!("failover-c{i}")))
        .collect();
    let mut nodes = boot_core_cluster(&voters, &addrs, &dirs, 4, &fast_raft_cfg(500)).await;

    wait_for(
        "all 4 shards elect leaders",
        Duration::from_secs(12),
        || (0..4).all(|sid| find_shard_leader(&nodes, sid).is_some()),
    )
    .await;

    // Pick shard 0, write on follower -> verify typed NotLeader with leader_hint.
    let stream0 = find_stream_for_shard(&nodes[0].engine, 0);
    let leader0_id = find_shard_leader(&nodes, 0).unwrap().node_id.clone();
    let follower0 = nodes.iter().find(|n| n.node_id != leader0_id).unwrap();
    match follower0
        .engine
        .multi_raft_ds()
        .unwrap()
        .append(&stream0, b"nope".to_vec(), 1_000)
        .await
        .unwrap_err()
    {
        ClusterError::NotLeader { leader_hint } => {
            assert_eq!(leader_hint.as_deref(), Some(leader0_id.as_str()));
        }
        other => panic!("expected NotLeader with hint, got {other:?}"),
    }

    let shard_streams = seed_four_shards(&nodes).await;
    wait_for(
        "shard 0 replicated to all 3 cores",
        Duration::from_secs(5),
        || {
            nodes.iter().all(|n| {
                n.engine
                    .multi_raft_ds()
                    .unwrap()
                    .query_offset_range(&shard_streams[0], 1, 10)
                    .unwrap()
                    .len()
                    == 5
            })
        },
    )
    .await;

    // Kill the current leader of shard 0 and verify survivors elect a new leader and stay writable.
    let killed_idx = nodes.iter().position(|n| n.node_id == leader0_id).unwrap();
    let killed = nodes.remove(killed_idx);
    let _ = killed.engine.leave().await;
    shutdown_core(&killed).await;
    drop(killed);

    wait_for(
        "survivors elect new shard 0 leader",
        Duration::from_secs(10),
        || find_shard_leader(&nodes, 0).is_some(),
    )
    .await;

    let new_leader = find_shard_leader(&nodes, 0).unwrap();
    assert_ne!(new_leader.node_id, leader0_id);
    let new_ds = new_leader.engine.multi_raft_ds().unwrap();
    assert_eq!(
        new_ds
            .append(&shard_streams[0], b"post-failover".to_vec(), 20_000)
            .await
            .unwrap(),
        6
    );
    assert_eq!(
        new_ds
            .ack_cursor(&shard_streams[0], "grp", 5)
            .await
            .unwrap(),
        5
    );
    assert_eq!(
        new_ds
            .prune_before(&shard_streams[0], 10_300)
            .await
            .unwrap(),
        2
    );

    wait_for(
        "post-failover replicated on both survivors",
        Duration::from_secs(5),
        || {
            nodes.iter().all(|n| {
                let ds = n.engine.multi_raft_ds().unwrap();
                let seqs: Vec<u64> = ds
                    .query_offset_range(&shard_streams[0], 1, 10)
                    .unwrap()
                    .into_iter()
                    .map(|r| r.seq)
                    .collect();
                seqs == vec![3, 4, 5, 6] && ds.read_cursor(&shard_streams[0], "grp").unwrap() == 5
            })
        },
    )
    .await;

    shutdown_and_clean(nodes, dirs).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopped_core_catches_up_via_shard_install_snapshot() {
    let addrs: Vec<String> = (0..3).map(|_| reserve_addr().to_string()).collect();
    let voters: Vec<String> = ["s1", "s2", "s3"].into_iter().map(String::from).collect();
    let dirs: Vec<PathBuf> = (1..=3).map(|i| fresh_dir(&format!("snap-s{i}"))).collect();
    let mut nodes = boot_core_cluster(&voters, &addrs, &dirs, 2, &fast_raft_cfg(10)).await;

    wait_for("shard 0 leader ready", Duration::from_secs(12), || {
        find_shard_leader(&nodes, 0).is_some()
    })
    .await;

    let stream = find_stream_for_shard(&nodes[0].engine, 0);
    let s3 = nodes.pop().unwrap();
    let (s3_addr, s3_dir) = (s3.addr.clone(), s3.dir.clone());
    let _ = s3.engine.leave().await;
    shutdown_core(&s3).await;
    drop(s3);

    wait_for("survivor shard 0 leader", Duration::from_secs(10), || {
        find_shard_leader(&nodes, 0).is_some()
    })
    .await;
    let leader_ds = find_shard_leader(&nodes, 0)
        .unwrap()
        .engine
        .multi_raft_ds()
        .unwrap();
    // Write 24 x 80 KiB (~1.92 MiB > 1 MiB snapshot chunk size) with snapshot_threshold=10
    // so the leader compacts logs and streams a multi-chunk InstallSnapshot to s3.
    for k in 1..=24u64 {
        let mut payload = vec![(k as u8).wrapping_mul(7); 80 * 1024];
        payload[..8].copy_from_slice(&k.to_be_bytes());
        assert_eq!(
            leader_ds
                .append(&stream, payload, 50_000 + k * 10)
                .await
                .unwrap(),
            k
        );
    }
    assert_eq!(leader_ds.ack_cursor(&stream, "c", 20).await.unwrap(), 20);

    // Wait for shard 0 leader to actually build & compact a snapshot before restarting s3.
    wait_for(
        "shard 0 leader builds snapshot",
        Duration::from_secs(10),
        || leader_ds.shard_metrics()[0].snapshot_index >= 10,
    )
    .await;
    let leader_snap_idx = leader_ds.shard_metrics()[0].snapshot_index;
    assert!(leader_snap_idx >= 10);

    let restarted_s3 = boot_core(
        "s3",
        s3_addr,
        vec![addrs[0].clone(), addrs[1].clone()],
        voters,
        s3_dir,
        2,
        fast_raft_cfg(10),
        BpapiConfig::default(),
    )
    .await;

    wait_for(
        "s3 installs multi-chunk shard 0 snapshot",
        Duration::from_secs(12),
        || {
            let ds = restarted_s3.engine.multi_raft_ds().unwrap();
            let snap_idx = ds.shard_metrics()[0].snapshot_index;
            let by_off = ds.query_offset_range(&stream, 1, 64).unwrap();
            let by_time = ds.query_time_range(&stream, 50_000, 51_000, 64).unwrap();
            snap_idx >= leader_snap_idx
                && by_off.len() == 24
                && by_time.len() == 24
                && ds.read_cursor(&stream, "c").unwrap() == 20
        },
    )
    .await;
    let restored = restarted_s3
        .engine
        .multi_raft_ds()
        .unwrap()
        .query_offset_range(&stream, 1, 64)
        .unwrap();
    assert_eq!(restored[0].payload.len(), 80 * 1024);
    assert_eq!(&restored[23].payload[..8], &24u64.to_be_bytes());

    nodes.push(restarted_s3);
    shutdown_and_clean(nodes, dirs).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dynamic_voter_scale_out_and_scale_in_reconciles_all_shards() {
    let addrs: Vec<String> = (0..4).map(|_| reserve_addr().to_string()).collect();
    let initial_voters: Vec<String> = ["v1", "v2", "v3"].into_iter().map(String::from).collect();
    let dirs: Vec<PathBuf> = (1..=4).map(|i| fresh_dir(&format!("scale-v{i}"))).collect();
    let mut nodes = boot_core_cluster(
        &initial_voters,
        &addrs[..3],
        &dirs[..3],
        4,
        &fast_raft_cfg(500),
    )
    .await;

    wait_for("meta + all 4 shards ready", Duration::from_secs(12), || {
        nodes.iter().any(|n| n.engine.is_raft_leader())
            && (0..4).all(|sid| find_shard_leader(&nodes, sid).is_some())
    })
    .await;

    let mut streams = Vec::new();
    for sid in 0..4u16 {
        let stream = find_stream_for_shard(&nodes[0].engine, sid);
        find_shard_leader(&nodes, sid)
            .unwrap()
            .engine
            .multi_raft_ds()
            .unwrap()
            .append(&stream, format!("init-{sid}").into_bytes(), 1_000)
            .await
            .unwrap();
        streams.push(stream);
    }

    let v4 = boot_core(
        "v4",
        addrs[3].clone(),
        vec![addrs[0].clone()],
        Vec::new(),
        dirs[3].clone(),
        4,
        fast_raft_cfg(500),
        BpapiConfig::default(),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        (0..4).all(|sid| !v4.engine.multi_raft_ds().unwrap().is_shard_leader(sid)),
        "joining Core v4 must not self-elect before add_raft_voter"
    );

    let meta_leader = nodes.iter().find(|n| n.engine.is_raft_leader()).unwrap();
    meta_leader
        .engine
        .add_raft_voter("v4".into(), v4.addr.clone())
        .await
        .unwrap();

    wait_for(
        "v4 receives all 4 shards data",
        Duration::from_secs(10),
        || {
            let ds = v4.engine.multi_raft_ds().unwrap();
            (0..4).all(|sid| {
                ds.shard_voters(sid as u16).contains(&"v4".to_string())
                    && ds.query_offset_range(&streams[sid], 1, 10).unwrap().len() == 1
            })
        },
    )
    .await;

    let meta_leader = nodes.iter().find(|n| n.engine.is_raft_leader()).unwrap();
    meta_leader
        .engine
        .remove_raft_voter("v4".into())
        .await
        .unwrap();
    for sid in 0..4u16 {
        assert_eq!(
            meta_leader
                .engine
                .multi_raft_ds()
                .unwrap()
                .shard_voters(sid),
            vec!["v1", "v2", "v3"]
        );
    }

    nodes.push(v4);
    shutdown_and_clean(nodes, dirs).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_capability_peer_lacking_multi_raft_ds_does_not_block_metadata_raft() {
    let addr1 = reserve_addr().to_string();
    let addr2 = reserve_addr().to_string();
    let dir1 = fresh_dir("mix-c1");
    let dir2 = fresh_dir("mix-c2");

    let c1 = boot_core(
        "m1",
        addr1.clone(),
        vec![addr2.clone()],
        vec!["m1".into(), "m2".into()],
        dir1.clone(),
        2,
        fast_raft_cfg(500),
        BpapiConfig::default(),
    )
    .await;
    // c2 uses default BpapiConfig with shards=0; build_engine must clear MULTI_RAFT_DS at runtime.
    let c2 = boot_core(
        "m2",
        addr2.clone(),
        vec![addr1.clone()],
        vec!["m1".into(), "m2".into()],
        dir2.clone(),
        0,
        fast_raft_cfg(500),
        BpapiConfig::default(),
    )
    .await;

    wait_for(
        "metadata Raft elects leader across mixed capabilities",
        Duration::from_secs(10),
        || c1.engine.is_raft_leader() || c2.engine.is_raft_leader(),
    )
    .await;
    let meta_leader = if c1.engine.is_raft_leader() { &c1 } else { &c2 };
    meta_leader
        .engine
        .replicate_cluster_config([("mixed.ok".into(), "true".into())].into())
        .await
        .unwrap();
    wait_for(
        "config replicated across mixed cores",
        Duration::from_secs(5),
        || {
            c1.engine
                .cluster_config()
                .get("mixed.ok")
                .map(String::as_str)
                == Some("true")
                && c2
                    .engine
                    .cluster_config()
                    .get("mixed.ok")
                    .map(String::as_str)
                    == Some("true")
        },
    )
    .await;
    let caps = c1.engine.cluster_capabilities();
    assert!(caps.mixed_version_rolling_upgrade);
    assert!(!caps
        .active_capabilities
        .contains(CapabilityFlags::MULTI_RAFT_DS));

    shutdown_core(&c1).await;
    let _ = c2.shutdown.send(true);
    drop((c1, c2));
    let _ = std::fs::remove_dir_all(dir1);
    let _ = std::fs::remove_dir_all(dir2);
}

async fn ensure_non_meta_shard_leader(nodes: &[TestCore], meta_id: &str) -> String {
    if (0..4).all(|sid| find_shard_leader(nodes, sid).unwrap().node_id == meta_id) {
        let meta = nodes.iter().find(|n| n.node_id == meta_id).unwrap();
        meta.engine.multi_raft_ds().unwrap().pause_activity();
        wait_for(
            "shard 0 moves off meta leader",
            Duration::from_secs(8),
            || find_shard_leader(nodes, 0).is_some_and(|n| n.node_id != meta_id),
        )
        .await;
        meta.engine.multi_raft_ds().unwrap().resume_activity();
    }
    (0..4)
        .filter_map(|sid| find_shard_leader(nodes, sid).map(|n| n.node_id.clone()))
        .find(|id| id != meta_id)
        .expect("non-meta shard leader")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_active_shard_leader_core_and_self_removal_converge_cleanly() {
    let addrs: Vec<String> = (0..3).map(|_| reserve_addr().to_string()).collect();
    let voters: Vec<String> = ["r1", "r2", "r3"].into_iter().map(String::from).collect();
    let dirs: Vec<PathBuf> = (1..=3).map(|i| fresh_dir(&format!("evict-r{i}"))).collect();
    let mut nodes = boot_core_cluster(&voters, &addrs, &dirs, 4, &fast_raft_cfg(500)).await;

    wait_for("meta + all 4 shards ready", Duration::from_secs(12), || {
        nodes.iter().any(|n| n.engine.is_raft_leader())
            && (0..4).all(|sid| find_shard_leader(&nodes, sid).is_some())
    })
    .await;

    let meta_id = nodes
        .iter()
        .find(|n| n.engine.is_raft_leader())
        .unwrap()
        .node_id
        .clone();
    let victim_id = ensure_non_meta_shard_leader(&nodes, &meta_id).await;

    // 1. Remove alive Core currently leading >= 1 shard (3-Core -> 2-Core).
    let meta = nodes.iter().find(|n| n.node_id == meta_id).unwrap();
    meta.engine
        .remove_raft_voter(victim_id.clone())
        .await
        .unwrap();
    let victim_idx = nodes.iter().position(|n| n.node_id == victim_id).unwrap();
    let victim = nodes.remove(victim_idx);
    let expected_two: Vec<String> = {
        let mut v: Vec<String> = nodes.iter().map(|n| n.node_id.clone()).collect();
        v.sort();
        v
    };
    wait_for(
        "all 4 shards re-elect among 2 survivors",
        Duration::from_secs(10),
        || {
            (0..4).all(|sid| {
                find_shard_leader(&nodes, sid).is_some()
                    && nodes[0].engine.multi_raft_ds().unwrap().shard_voters(sid) == expected_two
            })
        },
    )
    .await;
    let s0 = find_stream_for_shard(&nodes[0].engine, 0);
    assert_eq!(
        find_shard_leader(&nodes, 0)
            .unwrap()
            .engine
            .multi_raft_ds()
            .unwrap()
            .append(&s0, b"two-core".to_vec(), 1_000)
            .await
            .unwrap(),
        1
    );

    // 2. Metadata leader removes ITSELF (2-Core -> 1-Core) -> sole survivor leads all 4 shards.
    wait_for("meta leader ready among 2", Duration::from_secs(8), || {
        nodes.iter().any(|n| n.engine.is_raft_leader())
    })
    .await;
    let self_rm_idx = nodes
        .iter()
        .position(|n| n.engine.is_raft_leader())
        .unwrap();
    let self_rm_id = nodes[self_rm_idx].node_id.clone();
    nodes[self_rm_idx]
        .engine
        .remove_raft_voter(self_rm_id)
        .await
        .unwrap();
    let self_rm = nodes.remove(self_rm_idx);
    let sole = &nodes[0];
    wait_for(
        "sole survivor leads all 4 shards",
        Duration::from_secs(10),
        || {
            let ds = sole.engine.multi_raft_ds().unwrap();
            (0..4).all(|sid| {
                ds.is_shard_leader(sid) && ds.shard_voters(sid) == vec![sole.node_id.clone()]
            })
        },
    )
    .await;
    assert_eq!(
        sole.engine
            .multi_raft_ds()
            .unwrap()
            .append(&s0, b"one-core".to_vec(), 2_000)
            .await
            .unwrap(),
        2
    );

    nodes.push(victim);
    nodes.push(self_rm);
    shutdown_and_clean(nodes, dirs).await;
}
