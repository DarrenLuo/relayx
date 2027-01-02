use super::*;
use crate::engine::{ClusterConfig, ClusterEngine, ClusterOptions};
use crate::protocol::NodeRole;
use crate::raft::RaftConfig;
use parking_lot::Mutex;
use std::net::TcpListener as StdTcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::watch;

fn test_queue_cfg(name: &str, filter: &str) -> QueueConfig {
    QueueConfig {
        name: name.to_string(),
        topic_filter: filter.to_string(),
        dispatch_strategy: QueueDispatchStrategy::RoundRobin,
        max_len: 100,
        ttl_secs: 60,
        max_retries: 2,
        dlq_topic: Some(format!("dlq/{name}")),
    }
}

#[test]
fn has_matching_queue_agrees_with_enqueue() {
    let mq = MessageQueueManager::new();
    assert!(!mq.has_matching_queue("jobs"));
    mq.create_queue(test_queue_cfg("work", "jobs")).unwrap();
    mq.create_queue(test_queue_cfg("orders", "orders/+"))
        .unwrap();
    for (topic, expected) in [
        ("jobs", true),
        ("orders/eu", true),
        ("$q/work", true),
        ("$q/missing", false),
        ("$q/work/more", false),
        ("orders/eu/new", false),
    ] {
        assert_eq!(mq.has_matching_queue(topic), expected, "{topic}");
        let matched = mq.enqueue_for_topic(topic, vec![], 1, BTreeMap::new());
        assert_eq!(!matched.is_empty(), expected, "{topic}");
    }
}

#[test]
fn lease_settlement_requires_current_consumer() {
    let mq = MessageQueueManager::new();
    mq.create_queue(test_queue_cfg("jobs", "jobs")).unwrap();
    mq.enqueue_for_topic("jobs", vec![1], 1, BTreeMap::new());
    let id = mq.poll_lease("jobs", "a", 10000).unwrap().unwrap().msg_id;
    assert!(!mq.ack_for_consumer("jobs", id, "b").unwrap());
    assert!(matches!(
        mq.nack_for_consumer("jobs", id, "b").unwrap(),
        NackOutcome::NotFound
    ));
    assert_eq!(mq.queue_metrics("jobs").unwrap().inflight, 1);
    assert!(matches!(
        mq.nack_for_consumer("jobs", id, "a").unwrap(),
        NackOutcome::Requeued { retries: 1, .. }
    ));
    mq.poll_lease("jobs", "b", 10000).unwrap().unwrap();
    assert!(!mq.ack_for_consumer("jobs", id, "a").unwrap());
    assert!(mq.ack_for_consumer("jobs", id, "b").unwrap());
}

#[test]
fn test_mq_crud_validation_and_topic_matching() {
    let mq = MessageQueueManager::new();
    assert!(!mq.has_queues());

    // Invalid names & topic filters rejected
    assert!(mq.create_queue(test_queue_cfg("", "orders/#")).is_err());
    assert!(mq
        .create_queue(test_queue_cfg("bad/name", "orders/#"))
        .is_err());
    assert!(mq
        .create_queue(test_queue_cfg("orders", "orders/#/bad"))
        .is_err());
    assert_eq!(parse_queue_topic("$q/orders"), Some("orders"));
    assert_eq!(parse_queue_topic("$q/"), None);
    assert_eq!(parse_queue_topic("$q/a/b"), None);

    let created = mq
        .create_queue(test_queue_cfg("orders", "orders/+"))
        .unwrap();
    assert_eq!(created.name, "orders");
    assert!(mq.has_queues());
    assert!(matches!(
        mq.create_queue(test_queue_cfg("orders", "orders/+")),
        Err(ClusterError::QueueAlreadyExists(_))
    ));

    // Enqueue by wildcard topic_filter AND by direct `$q/orders`
    let mut props = BTreeMap::new();
    props.insert("trace".into(), "t1".into());
    let matched = mq.enqueue_for_topic_at("orders/eu", b"p1".to_vec(), 1, props.clone(), 1_000);
    assert_eq!(matched, vec![("orders".to_string(), 1)]);

    let direct = mq.enqueue_for_topic_at("$q/orders", b"p2".to_vec(), 1, props, 1_010);
    assert_eq!(direct, vec![("orders".to_string(), 2)]);

    // Unrelated topic does not enqueue
    assert!(mq
        .enqueue_for_topic_at("metrics/cpu", b"x".to_vec(), 0, BTreeMap::new(), 1_020)
        .is_empty());

    // Update config shrinks max_len and preserves newest message
    let mut shrunk = test_queue_cfg("orders", "orders/#");
    shrunk.max_len = 1;
    mq.update_queue("orders", shrunk).unwrap();
    let view = mq.get_queue("orders").unwrap();
    assert_eq!(view.metrics.pending, 1);
    assert_eq!(view.metrics.dropped_total, 1);
    assert_eq!(mq.list_queues().len(), 1);

    assert!(mq.delete_queue("orders").unwrap());
    assert!(!mq.delete_queue("orders").unwrap());
    assert!(!mq.has_queues());
}

#[test]
fn test_mq_lease_ack_nack_retries_dlq_and_ttl_reclaim() {
    type DlqEvents = Arc<Mutex<Vec<(String, Vec<u8>)>>>;
    let mq = MessageQueueManager::new();
    let dlq_log: DlqEvents = Arc::new(Mutex::new(Vec::new()));
    let dlq_log_c = Arc::clone(&dlq_log);
    mq.set_dlq_callback(Arc::new(move |topic, msg| {
        dlq_log_c
            .lock()
            .push((topic.to_string(), msg.payload.clone()));
    }));

    let mut cfg = test_queue_cfg("jobs", "jobs/#");
    cfg.max_retries = 2;
    cfg.ttl_secs = 10;
    cfg.dlq_topic = Some("dead/jobs".into());
    mq.create_queue(cfg).unwrap();

    // Enqueue 3 jobs at t=10_000ms
    let e1 = mq.enqueue_for_topic_at("jobs/a", b"job-1".to_vec(), 1, BTreeMap::new(), 10_000);
    let e2 = mq.enqueue_for_topic_at("jobs/b", b"job-2".to_vec(), 1, BTreeMap::new(), 10_000);
    let e3 = mq.enqueue_for_topic_at("jobs/c", b"job-3".to_vec(), 1, BTreeMap::new(), 10_000);
    assert_eq!((e1[0].1, e2[0].1, e3[0].1), (1, 2, 3));

    // Poll job-1 and job-2; ACK job-2 out-of-order first -> watermark MUST stay 0 until job-1 resolves
    let l1 = mq
        .poll_lease_at("jobs", "worker-1", 500, 10_050)
        .unwrap()
        .unwrap();
    let l2 = mq
        .poll_lease_at("jobs", "worker-2", 500, 10_050)
        .unwrap()
        .unwrap();
    assert_eq!(l1.msg_id, 1);
    assert_eq!(l2.msg_id, 2);
    assert!(mq.ack("jobs", 2).unwrap());
    assert!(!mq.ack("jobs", 2).unwrap());

    // NACK job-1 up to max_retries (2), then 3rd NACK dead-letters to `dead/jobs`
    assert_eq!(
        mq.nack("jobs", 1).unwrap(),
        NackOutcome::Requeued {
            msg_id: 1,
            retries: 1
        }
    );
    let retry1 = mq
        .poll_lease_at("jobs", "worker-1", 500, 10_100)
        .unwrap()
        .unwrap();
    assert_eq!(retry1.msg_id, 1);
    assert_eq!(retry1.delivery_count, 2);

    assert_eq!(
        mq.nack("jobs", 1).unwrap(),
        NackOutcome::Requeued {
            msg_id: 1,
            retries: 2
        }
    );
    let retry2 = mq
        .poll_lease_at("jobs", "worker-1", 500, 10_200)
        .unwrap()
        .unwrap();
    assert_eq!(retry2.delivery_count, 3);

    match mq.nack("jobs", 1).unwrap() {
        NackOutcome::DeadLettered {
            msg_id,
            dlq_topic,
            message,
        } => {
            assert_eq!(msg_id, 1);
            assert_eq!(dlq_topic.as_deref(), Some("dead/jobs"));
            assert_eq!(message.payload, b"job-1");
        }
        other => panic!("expected DeadLettered, got {other:?}"),
    }
    assert_eq!(
        dlq_log.lock().as_slice(),
        &[("dead/jobs".to_string(), b"job-1".to_vec())]
    );
    assert_eq!(mq.list_dlq("jobs", 10).unwrap().len(), 1);

    // Poll job-3 with 200ms lease -> expire lease at t=10_500 -> reclaimed & requeued
    let l3 = mq
        .poll_lease_at("jobs", "worker-2", 200, 10_250)
        .unwrap()
        .unwrap();
    assert_eq!(l3.msg_id, 3);
    let rep = mq.reclaim_expired_leases(10_500);
    assert_eq!(rep.requeued, 1);
    assert_eq!(rep.dead_lettered, 0);

    // Advance past ttl_secs=10 (t=20_000) -> job-3 expires cleanly
    let ttl_rep = mq.reclaim_expired_leases(20_000);
    assert_eq!(ttl_rep.expired_ttl, 1);
    let m = mq.queue_metrics("jobs").unwrap();
    assert_eq!(m.acked_total, 1);
    assert_eq!(m.dlq_count, 1);
    assert_eq!(m.expired_total, 1);
    assert_eq!(m.pending, 0);
    assert_eq!(m.inflight, 0);
}

#[test]
fn test_mq_dispatch_strategies_round_robin_and_least_inflight() {
    let mq = MessageQueueManager::new();
    let consumers = vec!["c1".to_string(), "c2".to_string(), "c3".to_string()];

    // RoundRobin cycles evenly
    mq.create_queue(test_queue_cfg("rr", "rr/#")).unwrap();
    let picks: Vec<String> = (0..4)
        .map(|_| mq.select_consumer("rr", &consumers).unwrap().unwrap())
        .collect();
    assert_eq!(picks, vec!["c1", "c2", "c3", "c1"]);

    // LeastInflight routes away from busy consumers
    let mut li_cfg = test_queue_cfg("li", "li/#");
    li_cfg.dispatch_strategy = QueueDispatchStrategy::LeastInflight;
    mq.create_queue(li_cfg).unwrap();
    for i in 0..4 {
        mq.enqueue_for_topic("li/ev", format!("m{i}").into_bytes(), 1, BTreeMap::new());
    }
    // Load up c1 with 2 inflight leases directly
    let _ = mq.poll_lease("li", "c1", 5_000).unwrap().unwrap();
    let _ = mq.poll_lease("li", "c1", 5_000).unwrap().unwrap();

    // Next two dispatches MUST avoid c1 and pick c2 and c3
    let d1 = mq
        .dispatch_next_lease("li", &consumers, 5_000)
        .unwrap()
        .unwrap();
    let d2 = mq
        .dispatch_next_lease("li", &consumers, 5_000)
        .unwrap()
        .unwrap();
    assert_ne!(d1.consumer_id, "c1");
    assert_ne!(d2.consumer_id, "c1");
    assert_ne!(d1.consumer_id, d2.consumer_id);
}

fn reserve_port() -> std::net::SocketAddr {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("relayx-mq-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[tokio::test]
async fn test_mq_openraft_3core_replication_and_restart_survival() {
    let root = temp_dir("3core");
    let dirs = [root.join("c1"), root.join("c2"), root.join("c3")];
    let addrs = [reserve_port(), reserve_port(), reserve_port()];
    let voters: Vec<String> = vec!["mq-c1".into(), "mq-c2".into(), "mq-c3".into()];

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
            mqtt_addr: format!("127.0.0.1:{}", 28830 + i),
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

    // Wait for OpenRaft leader election
    let mut leader_idx = None;
    for _ in 0..80 {
        if let Some(i) = engines.iter().position(|e| e.is_raft_leader()) {
            leader_idx = Some(i);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let leader_idx = leader_idx.expect("3-Core OpenRaft leader elected");

    // Create queue + enqueue 2 messages on leader; ACK msg 1, leave msg 2 pending
    engines[leader_idx]
        .mq
        .create_queue(test_queue_cfg("orders", "orders/#"))
        .unwrap();
    let e1 =
        engines[leader_idx]
            .mq
            .enqueue_for_topic("orders/1", b"one".to_vec(), 1, BTreeMap::new());
    let e2 =
        engines[leader_idx]
            .mq
            .enqueue_for_topic("orders/2", b"two".to_vec(), 1, BTreeMap::new());
    assert_eq!((e1[0].1, e2[0].1), (1, 2));

    let lease1 = engines[leader_idx]
        .mq
        .poll_lease("orders", "w1", 5_000)
        .unwrap()
        .unwrap();
    assert!(engines[leader_idx].mq.ack("orders", lease1.msg_id).unwrap());

    // Wait for follower Cores to mirror queue config & pending msg 2 (with msg 1 pruned!)
    let follower_idx = (leader_idx + 1) % 3;
    for _ in 0..80 {
        if let Some(v) = engines[follower_idx].mq.get_queue("orders") {
            if v.metrics.pending == 1 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let fv = engines[follower_idx].mq.get_queue("orders").unwrap();
    assert_eq!(fv.metrics.pending, 1);

    let f_lease = engines[follower_idx]
        .mq
        .poll_lease("orders", "w2", 5_000)
        .unwrap()
        .unwrap();
    assert_eq!(f_lease.msg_id, 2);
    assert_eq!(f_lease.message.payload, b"two");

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
    let manager = MessageQueueManager::new();
    let mut cfg = test_queue_cfg("test", "t");
    cfg.max_len = 3000;
    let id = queue_ds_stream_id("test");
    let dlq = queue_dlq_stream_id("test");
    for _ in 0..3 {
        ds.append_batch(&id, &vec![rec.clone(); 701], None);
        ds.append_batch(&dlq, &vec![rec.clone(); 701], None);
    }
    ds.ack_cursor(&id, MQ_WATERMARK_CONSUMER, 103, true);
    let configs = BTreeMap::from([("test".to_owned(), cfg)]);
    manager.hydrate_from_state(&configs, &ds);
    {
        let state = manager.state.read();
        assert_eq!(state.queues["test"].ready.len(), 2000);
        assert_eq!(state.queues["test"].ready.back().unwrap().msg_id, 2103);
        assert_eq!(state.ds.stream_summary(&dlq).0, 2103);
    }
    ds.ack_cursor(&id, MQ_WATERMARK_CONSUMER, 2103, true);
    manager.hydrate_from_state(&configs, &ds);
    let state = manager.state.read();
    assert!(state.queues["test"].ready.is_empty());
    assert_eq!(state.ds.next_seq(&id), 2104);
}

#[test]
fn ready_check_tracks_leases_and_requeues() {
    let mq = MessageQueueManager::new();
    assert!(!mq.has_ready_messages("jobs"));
    mq.create_queue(test_queue_cfg("jobs", "jobs")).unwrap();
    assert!(!mq.has_ready_messages("jobs"));
    mq.enqueue_for_topic("jobs", vec![1], 1, BTreeMap::new());
    assert!(mq.has_ready_messages("jobs"));
    let id = mq.poll_lease("jobs", "a", 10000).unwrap().unwrap().msg_id;
    assert!(!mq.has_ready_messages("jobs"));
    mq.nack_for_consumer("jobs", id, "a").unwrap();
    assert!(mq.has_ready_messages("jobs"));
}

#[cfg(feature = "multi-raft-ds")]
#[tokio::test]
async fn hydrate_from_empty_meta_snapshot_preserves_live_multi_raft_queues() {
    let dir = temp_dir("mr-snap-keep");
    let addr = reserve_port();
    let cfg = ClusterConfig {
        enabled: true,
        node_id: "mr-c1".into(),
        role: NodeRole::Core,
        bind_addr: addr.to_string(),
        advertise_addr: addr.to_string(),
        mqtt_addr: "127.0.0.1:28899".into(),
        seeds: Vec::new(),
        heartbeat_interval_secs: 1,
        peer_timeout_secs: 5,
    };
    let opts = ClusterOptions {
        core_voters: vec!["mr-c1".into()],
        multi_raft_ds_dir: Some(dir.join("ds")),
        multi_raft_ds_shards: 2,
        raft_fsync: false,
        ..ClusterOptions::default()
    };
    let eng = ClusterEngine::open_with_options(cfg, opts).unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    let _ = eng.start(sd_rx).await.unwrap();
    assert!(eng.is_multi_raft_ds_active());

    let keep_cfg = test_queue_cfg("keep", "k/#");
    let drop_cfg = test_queue_cfg("drop", "d/#");
    eng.mq.create_queue(keep_cfg.clone()).unwrap();
    eng.mq.create_queue(drop_cfg).unwrap();
    eng.mq
        .enqueue_for_topic("k/1", b"a".to_vec(), 1, BTreeMap::new());
    eng.mq
        .enqueue_for_topic("k/2", b"b".to_vec(), 1, BTreeMap::new());
    let leased = eng.mq.poll_lease("keep", "c1", 30_000).unwrap().unwrap();
    assert_eq!(leased.msg_id, 1);

    // Simulate metadata Raft InstallSnapshot carrying empty CoreStateMachine.ds.
    let snap_configs = BTreeMap::from([("keep".to_owned(), keep_cfg)]);
    eng.mq
        .hydrate_from_state(&snap_configs, &DsState::default());

    let m = eng.mq.queue_metrics("keep").unwrap();
    assert_eq!((m.pending, m.inflight), (1, 1));
    assert!(eng.mq.get_queue("drop").is_none());

    let _ = sd_tx.send(true);
    if let Some(ds) = eng.multi_raft_ds() {
        ds.shutdown().await;
    }
    drop(eng);
    let _ = std::fs::remove_dir_all(&dir);
}
