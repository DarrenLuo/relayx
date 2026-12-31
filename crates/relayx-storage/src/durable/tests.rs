use super::*;
use crate::{
    StoredAlarm, StoredAuditEntry, StoredAutoSubscribeRule, StoredBridgeConfig, StoredDelayed,
    StoredGatewayConfig, StoredRetained, StoredTopicRewriteRule,
};
use std::fs::OpenOptions;
use std::sync::atomic::AtomicU64;
use std::thread;
use std::time::Duration;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("relayx-ds-{}-{}-{}", label, std::process::id(), id));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn populate_enterprise_state(store: &SegmentedDurableStorage) {
    for i in 0..10u64 {
        store
            .append(&WalOp::PutRetained(StoredRetained {
                topic: format!("sensors/{i}/temp"),
                payload: format!("{{\"v\":{i}}}").into_bytes(),
                qos: 1,
                message_expiry_interval: Some(60),
                content_type: Some("application/json".into()),
                stored_at_ms: 1000 + i,
            }))
            .unwrap();
    }
    let ops = [
        WalOp::PutDelayed(StoredDelayed {
            id: "del-1".into(),
            topic: "jobs/run".into(),
            payload: b"go".to_vec(),
            qos: 1,
            retain: false,
            publish_at_ms: 9000,
            created_at_ms: 1000,
            username: None,
            from_client_id: Some("cli-1".into()),
        }),
        WalOp::PutAlarm(StoredAlarm {
            name: "high_cpu".into(),
            node: "n1".into(),
            message: "CPU > 90%".into(),
            details: serde_json::json!({"pct": 95}),
            activated_at_ms: 2000,
            deactivated_at_ms: None,
            active: true,
        }),
        WalOp::DeactivateAlarm {
            name: "high_cpu".into(),
            deactivated_at_ms: 3000,
        },
        WalOp::AppendAudit(StoredAuditEntry {
            id: 1,
            timestamp_ms: 2500,
            actor: "admin".into(),
            action: "create_user".into(),
            resource: "users/alice".into(),
            result: "success".into(),
            source_ip: Some("127.0.0.1".into()),
            details: serde_json::json!({}),
        }),
        WalOp::SetAutoSubscribes(vec![StoredAutoSubscribeRule {
            topic: "cmd/${clientid}/#".into(),
            qos: 1,
            rh: 0,
            rap: false,
            nl: false,
        }]),
        WalOp::SetTopicRewrites(vec![StoredTopicRewriteRule {
            action: "publish".into(),
            source_topic: "x/#".into(),
            re: "^x/(.+)$".into(),
            dest_topic: "y/$1".into(),
        }]),
        WalOp::PutBridge(StoredBridgeConfig {
            id: "b1".into(),
            kind: "webhook".into(),
            name: "wh1".into(),
            enable: true,
            config: serde_json::json!({"url": "http://localhost/hook"}),
        }),
        WalOp::PutGateway(StoredGatewayConfig {
            name: "coap".into(),
            enable: true,
            config: serde_json::json!({"port": 5683}),
        }),
    ];
    for op in &ops {
        store.append(op).unwrap();
    }
}

#[test]
fn test_segmented_wal_enterprise_state_and_compaction() {
    let dir = temp_dir("state-compact");
    let cfg = DurableStorageConfig {
        segment_max_bytes: 512,
        compact_ops_threshold: 0,
        compact_interval_ms: 0,
        group_commit_interval_ms: 1,
        sync_on_commit: false,
        enable_background_compaction: false,
        ..Default::default()
    };

    {
        let store = SegmentedDurableStorage::open_with_config(&dir, cfg.clone()).unwrap();
        populate_enterprise_state(&store);
        assert!(
            store.stats().wal_segment_count > 1,
            "expected WAL segment rotation"
        );
        store.compact_now().unwrap();
        let stats_after = store.stats();
        assert_eq!(stats_after.wal_segment_count, 1);
        assert_eq!(stats_after.compactions_completed, 1);
    }

    let store2 = SegmentedDurableStorage::open_with_config(&dir, cfg).unwrap();
    let snap = store2.load_snapshot().unwrap();
    assert_eq!(snap.retained.len(), 10);
    assert_eq!(snap.delayed["del-1"].topic, "jobs/run");
    assert!(snap.active_alarms.is_empty());
    assert_eq!(snap.alarm_history.len(), 1);
    assert_eq!(snap.alarm_history[0].deactivated_at_ms, Some(3000));
    assert_eq!(snap.audit_logs.len(), 1);
    assert_eq!(snap.auto_subscribes.len(), 1);
    assert_eq!(snap.topic_rewrites.len(), 1);
    assert_eq!(snap.bridges["b1"].kind, "webhook");
    assert_eq!(snap.gateways["coap"].name, "coap");

    drop(store2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_durable_streams_replay_cursors_and_restart() {
    let dir = temp_dir("streams");
    let cfg = DurableStorageConfig {
        segment_max_bytes: 600,
        group_commit_interval_ms: 0,
        sync_on_commit: false,
        enable_background_compaction: false,
        ..Default::default()
    };

    {
        let store = SegmentedDurableStorage::open_with_config(&dir, cfg.clone()).unwrap();
        for i in 0..25u64 {
            let topic = if i % 2 == 0 {
                format!("factory/line1/sensor{}", i % 5)
            } else {
                format!("factory/line2/sensor{}", i % 5)
            };
            let seq = store
                .append_stream_msg(StreamMessage {
                    seq: 0,
                    timestamp_ms: 10_000 + i * 100,
                    topic,
                    payload: format!("payload-{}", i).into_bytes(),
                    qos: 1,
                    retain: false,
                    client_id: Some("pub1".into()),
                    properties: None,
                })
                .unwrap();
            assert_eq!(seq, i + 1);
        }

        let stats = store.stats();
        assert!(stats.stream_segment_count > 1);
        assert_eq!(stats.stream_message_count, 25);

        let replayed = store.replay_stream("factory/line1/+", 11_000, 100).unwrap();
        assert!(!replayed.is_empty());
        assert!(replayed
            .iter()
            .all(|m| m.topic.starts_with("factory/line1/") && m.timestamp_ms >= 11_000));

        let last = replayed[2].clone();
        store
            .checkpoint_stream_cursor(StreamCursor {
                session_id: "sess-A".into(),
                topic_filter: "factory/line1/+".into(),
                last_seq: last.seq,
                last_ts_ms: last.timestamp_ms,
                updated_at_ms: 99_999,
            })
            .unwrap();
    }

    let store2 = SegmentedDurableStorage::open_with_config(&dir, cfg).unwrap();
    assert_eq!(store2.stats().stream_message_count, 25);

    let cursor = store2
        .get_stream_cursor("sess-A", "factory/line1/+")
        .unwrap()
        .expect("cursor persisted");
    let remaining = store2
        .replay_for_session("sess-A", "factory/line1/+", 50)
        .unwrap();
    assert!(!remaining.is_empty());
    assert!(remaining.iter().all(|m| m.seq > cursor.last_seq));

    let next_seq = store2
        .append_stream_msg(StreamMessage {
            seq: 0,
            timestamp_ms: 20_000,
            topic: "factory/line1/sensor0".into(),
            payload: b"after-restart".to_vec(),
            qos: 1,
            retain: false,
            client_id: None,
            properties: None,
        })
        .unwrap();
    assert_eq!(next_seq, 26);

    drop(store2);
    let _ = fs::remove_dir_all(&dir);
}

fn cursor(session_id: &str, topic_filter: &str, last_seq: u64) -> StreamCursor {
    StreamCursor {
        session_id: session_id.into(),
        topic_filter: topic_filter.into(),
        last_seq,
        last_ts_ms: 1,
        updated_at_ms: 2,
    }
}

#[test]
fn stream_cursor_keys_separate_delimiter_collisions() {
    let dir = temp_dir("cursor-keys");
    let store = SegmentedDurableStorage::open(&dir).unwrap();
    let first = cursor("a::b", "c", 1);
    let second = cursor("a", "b::c", 2);
    store.checkpoint_stream_cursor(first.clone()).unwrap();
    store.checkpoint_stream_cursor(second.clone()).unwrap();
    assert_eq!(store.get_stream_cursor("a::b", "c").unwrap(), Some(first));
    assert_eq!(
        store.get_stream_cursor("a", "b::c").unwrap(),
        Some(second.clone())
    );
    store.compact_now().unwrap();
    store.delete_stream_cursor("a::b", "c").unwrap();
    drop(store);

    let store = SegmentedDurableStorage::open(&dir).unwrap();
    assert_eq!(store.get_stream_cursor("a::b", "c").unwrap(), None);
    assert_eq!(store.get_stream_cursor("a", "b::c").unwrap(), Some(second));
    store.delete_stream_cursor("a", "b::c").unwrap();
    assert!(store.load_snapshot().unwrap().stream_cursors.is_empty());
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stream_cursor_legacy_snapshots_and_deletes_migrate_before_wal_replay() {
    let dir = temp_dir("cursor-legacy");
    let old_key = "a::b::c";
    let original = cursor("a::b", "c", 7);
    let mut legacy = StorageSnapshot::default();
    legacy
        .stream_cursors
        .insert(old_key.into(), original.clone());
    let delete = WalOp::DelStreamCursor(old_key.into());
    let verify = |store: &dyn StorageBackend| {
        let snap = store.load_snapshot().unwrap();
        assert_eq!(snap.stream_cursors.len(), 1);
        assert_eq!(snap.stream_cursors["4:a::b:c"], original);
        assert_eq!(store.get_stream_cursor("a", "b::c").unwrap(), None);
    };

    let simple = crate::WalStorage::open(dir.join("simple")).unwrap();
    simple.compact(&legacy).unwrap();
    verify(&simple);
    simple.append(&delete).unwrap();
    assert!(simple.load_snapshot().unwrap().stream_cursors.is_empty());
    drop(simple);

    wal::write_snapshot(
        File::create(dir.join("state.snap.bin")).unwrap(),
        &legacy,
        1,
        SyncMode::OsBuffered,
    )
    .unwrap();
    let store = SegmentedDurableStorage::open(&dir).unwrap();
    verify(&store);
    store.append(&delete).unwrap();
    drop(store);
    let store = SegmentedDurableStorage::open(&dir).unwrap();
    assert!(store.load_snapshot().unwrap().stream_cursors.is_empty());
    let backup = StorageBackup::from_snapshot(legacy).to_json().unwrap();
    store.import_backup_json(&backup).unwrap();
    verify(&store);
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_crc32_torn_tail_crash_recovery() {
    let dir = temp_dir("crc-recovery");
    let cfg = DurableStorageConfig {
        group_commit_interval_ms: 0,
        sync_on_commit: false,
        enable_background_compaction: false,
        ..Default::default()
    };

    {
        let store = SegmentedDurableStorage::open_with_config(&dir, cfg.clone()).unwrap();
        store
            .append(&WalOp::PutRetained(StoredRetained {
                topic: "good/1".into(),
                payload: b"ok1".to_vec(),
                qos: 0,
                message_expiry_interval: None,
                content_type: None,
                stored_at_ms: 1,
            }))
            .unwrap();
        store
            .append(&WalOp::PutRetained(StoredRetained {
                topic: "good/2".into(),
                payload: b"ok2".to_vec(),
                qos: 0,
                message_expiry_interval: None,
                content_type: None,
                stored_at_ms: 2,
            }))
            .unwrap();
    }

    let seg = dir.join("wal-00000001.seg");
    {
        let mut f = OpenOptions::new().append(true).open(&seg).unwrap();
        f.write_all(b"EMQX\x01\x00\x20\x00\x00\x00\xDE\xAD\xBE\xEFcorrupted_partial")
            .unwrap();
    }

    let store2 = SegmentedDurableStorage::open_with_config(&dir, cfg).unwrap();
    assert_eq!(store2.stats().corrupted_frames_skipped, 1);
    let snap = store2.load_snapshot().unwrap();
    assert_eq!(snap.retained.len(), 2);
    assert_eq!(snap.retained["good/1"].payload, b"ok1");
    assert_eq!(snap.retained["good/2"].payload, b"ok2");

    store2
        .append(&WalOp::PutRetained(StoredRetained {
            topic: "good/3".into(),
            payload: b"ok3".to_vec(),
            qos: 0,
            message_expiry_interval: None,
            content_type: None,
            stored_at_ms: 3,
        }))
        .unwrap();
    assert_eq!(store2.load_snapshot().unwrap().retained.len(), 3);

    drop(store2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_concurrent_group_commit_and_auto_compaction() {
    let dir = temp_dir("group-commit");
    let cfg = DurableStorageConfig {
        segment_max_bytes: 1024 * 1024,
        compact_ops_threshold: 20,
        compact_interval_ms: 50,
        group_commit_interval_ms: 3,
        group_commit_max_batch: 64,
        sync_on_commit: false,
        enable_background_compaction: true,
        ..Default::default()
    };

    let store = Arc::new(SegmentedDurableStorage::open_with_config(&dir, cfg).unwrap());
    let mut threads = Vec::new();
    for t in 0..8u64 {
        let s = Arc::clone(&store);
        threads.push(thread::spawn(move || {
            for i in 0..10u64 {
                s.append(&WalOp::PutRetained(StoredRetained {
                    topic: format!("t{}/k{}", t, i),
                    payload: b"v".to_vec(),
                    qos: 0,
                    message_expiry_interval: None,
                    content_type: None,
                    stored_at_ms: i,
                }))
                .unwrap();
            }
        }));
    }
    for th in threads {
        th.join().unwrap();
    }

    assert_eq!(store.load_snapshot().unwrap().retained.len(), 80);
    for _ in 0..30 {
        if store.stats().compactions_completed > 0 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        store.stats().compactions_completed >= 1,
        "expected automatic background compaction"
    );
    assert!(store.stats().group_commit_batches > 0);

    drop(store);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_stream_batch_retention_pruning_and_legacy_migration() {
    let mig_dir = temp_dir("legacy-migrate");
    {
        let legacy = crate::WalStorage::open(&mig_dir).unwrap();
        legacy
            .append(&WalOp::PutRetained(StoredRetained {
                topic: "legacy/topic".into(),
                payload: b"from-v1".to_vec(),
                qos: 1,
                message_expiry_interval: None,
                content_type: None,
                stored_at_ms: 42,
            }))
            .unwrap();
    }
    {
        let ds = SegmentedDurableStorage::open_with_config(
            &mig_dir,
            DurableStorageConfig {
                group_commit_interval_ms: 0,
                sync_on_commit: false,
                enable_background_compaction: false,
                ..Default::default()
            },
        )
        .unwrap();
        let snap = ds.load_snapshot().unwrap();
        assert_eq!(snap.retained["legacy/topic"].payload, b"from-v1");
        ds.compact_now().unwrap();
    }
    let _ = fs::remove_dir_all(&mig_dir);

    let dir = temp_dir("stream-prune");
    let cfg = DurableStorageConfig {
        segment_max_bytes: 350,
        group_commit_interval_ms: 0,
        sync_on_commit: false,
        enable_background_compaction: false,
        stream_retention_max_segments: 2,
        ..Default::default()
    };
    let store = SegmentedDurableStorage::open_with_config(&dir, cfg).unwrap();
    for batch_i in 0..6u64 {
        let batch: Vec<_> = (0..3u64)
            .map(|j| StreamMessage {
                seq: 0,
                timestamp_ms: 1000 + batch_i * 100 + j,
                topic: format!("stream/b{}", batch_i),
                payload: vec![b'x'; 120],
                qos: 1,
                retain: false,
                client_id: None,
                properties: None,
            })
            .collect();
        store.append_stream_batch(batch).unwrap();
    }
    let before_stats = store.stats();
    assert!(
        before_stats.evicted_segments >= 2,
        "expected automatic retention pruning on segment rotation, got {:?}",
        before_stats
    );
    assert!(
        before_stats.stream_segment_count <= 3,
        "expected at most 2 closed + 1 active segment, got {}",
        before_stats.stream_segment_count
    );
    store.compact_now().unwrap();
    let after_segs = store.stats().stream_segment_count;
    assert!(
        after_segs <= 3,
        "expected at most 2 closed + 1 active segment, got {}",
        after_segs
    );
    drop(store);
    let _ = fs::remove_dir_all(&dir);
}

fn rotating_store(dir: &Path) -> SegmentedDurableStorage {
    SegmentedDurableStorage::open_with_config(
        dir,
        DurableStorageConfig {
            segment_max_bytes: 1,
            stream_retention_max_segments: 1,
            max_disk_bytes: 0,
            group_commit_interval_ms: 0,
            sync_mode: SyncMode::OsBuffered,
            enable_background_compaction: false,
            ..Default::default()
        },
    )
    .unwrap()
}

fn stream_msg(topic: &str) -> StreamMessage {
    StreamMessage {
        seq: 0,
        timestamp_ms: 1,
        topic: topic.into(),
        payload: vec![],
        qos: 0,
        retain: false,
        client_id: None,
        properties: None,
    }
}

#[test]
fn stream_pruning_reclaims_topics_and_remaps_live_entries() {
    let dir = temp_dir("topic-retention");
    let store = rotating_store(&dir);
    for i in 0..8 {
        store
            .append_stream_batch(vec![
                stream_msg(&format!("events/{i}")),
                stream_msg("events/common"),
            ])
            .unwrap();
    }
    assert_eq!(store.stats().evicted_segments, 6);
    {
        let index = store.inner.stream_index.read();
        assert_eq!(index.id_to_topic.len(), 3);
        assert_eq!(index.topic_to_id.len(), 3);
        for topic in ["events/6", "events/7", "events/common"] {
            assert_eq!(index.id_to_topic[index.topic_to_id[topic] as usize], topic);
        }
    }
    let replay = store.replay_stream("events/+", 0, 20).unwrap();
    let topics: Vec<_> = replay.iter().map(|m| m.topic.as_str()).collect();
    assert_eq!(
        topics,
        ["events/6", "events/common", "events/7", "events/common"]
    );
    let common = store
        .replay_stream_from_seq("events/common", 0, 20)
        .unwrap();
    assert_eq!(common.iter().map(|m| m.seq).collect::<Vec<_>>(), [14, 16]);
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stream_pruning_retries_failed_unlinks_and_accepts_missing_files() {
    let dir = temp_dir("unlink-retry");
    let store = rotating_store(&dir);
    store.append_stream_msg(stream_msg("old")).unwrap();
    store.append_stream_msg(stream_msg("next")).unwrap();
    // A directory at the sealed file path makes remove_file fail on Windows and Unix.
    let path = wal::segment_path(&dir, "stream-", 1);
    let saved = path.with_extension("saved");
    fs::rename(&path, &saved).unwrap();
    fs::create_dir(&path).unwrap();
    store.append_stream_msg(stream_msg("new")).unwrap();
    assert_eq!(store.stats().evicted_segments, 0);
    assert_eq!(store.stats().stream_message_count, 3);
    assert!(store.inner.stream_index.read().segments.contains_key(&1));
    fs::remove_dir(&path).unwrap();
    fs::rename(saved, &path).unwrap();
    assert_eq!(store.replay_stream("old", 0, 1).unwrap().len(), 1);
    assert_eq!(store.enforce_retention_and_quota(), 1);
    assert!(!path.exists());
    assert_eq!(store.stats().evicted_segments, 1);
    assert!(!store.inner.stream_index.read().segments.contains_key(&1));

    fs::remove_file(wal::segment_path(&dir, "stream-", 2)).unwrap();
    store.append_stream_msg(stream_msg("last")).unwrap();
    assert_eq!(store.stats().evicted_segments, 2);
    assert_eq!(store.stats().stream_message_count, 2);
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_concurrent_compaction_and_monotonic_stream_ordering() {
    let dir = temp_dir("concurrent-compact-stream");
    let cfg = DurableStorageConfig {
        segment_max_bytes: 2048,
        compact_ops_threshold: 5,
        compact_interval_ms: 10,
        group_commit_interval_ms: 1,
        sync_on_commit: false,
        enable_background_compaction: true,
        ..Default::default()
    };
    let store = Arc::new(SegmentedDurableStorage::open_with_config(&dir, cfg.clone()).unwrap());

    let mut handles = Vec::new();
    for t in 0..4u64 {
        let s = Arc::clone(&store);
        handles.push(thread::spawn(move || {
            for i in 0..15u64 {
                s.append(&WalOp::PutRetained(StoredRetained {
                    topic: format!("c{}/k{}", t, i),
                    payload: b"ok".to_vec(),
                    qos: 0,
                    message_expiry_interval: None,
                    content_type: None,
                    stored_at_ms: i,
                }))
                .unwrap();
                if i % 5 == 0 {
                    s.compact_now().unwrap();
                }
            }
        }));
    }
    for t in 0..4u64 {
        let s = Arc::clone(&store);
        handles.push(thread::spawn(move || {
            for i in 0..20u64 {
                s.append_stream_msg(StreamMessage {
                    seq: 0,
                    timestamp_ms: 5000 + i,
                    topic: format!("events/worker{}", t),
                    payload: format!("{}:{}", t, i).into_bytes(),
                    qos: 1,
                    retain: false,
                    client_id: None,
                    properties: None,
                })
                .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    store
        .append_stream_msg(StreamMessage {
            seq: 1,
            timestamp_ms: 4000,
            topic: "events/explicit".into(),
            payload: b"ooo".to_vec(),
            qos: 1,
            retain: false,
            client_id: None,
            properties: None,
        })
        .unwrap();

    let replayed = store.replay_stream_from_seq("events/#", 40, 200).unwrap();
    assert_eq!(replayed.len(), 40);
    for w in replayed.windows(2) {
        assert!(
            w[0].seq < w[1].seq,
            "replayed stream must be strictly ordered by seq"
        );
    }
    assert_eq!(store.load_snapshot().unwrap().retained.len(), 60);

    drop(store);
    let store2 = SegmentedDurableStorage::open_with_config(&dir, cfg).unwrap();
    assert_eq!(store2.load_snapshot().unwrap().retained.len(), 60);
    drop(store2);
    let _ = fs::remove_dir_all(&dir);
}

fn verify_stream_ttl_eviction() {
    let ttl_dir = temp_dir("stream-ttl");
    let ttl_cfg = DurableStorageConfig {
        segment_max_bytes: 300,
        group_commit_interval_ms: 0,
        sync_mode: SyncMode::OsBuffered,
        max_disk_bytes: 0,
        stream_retention_max_segments: 0,
        stream_retention_ms: 5_000,
        enable_background_compaction: false,
        ..Default::default()
    };
    let ttl_store = SegmentedDurableStorage::open_with_config(&ttl_dir, ttl_cfg).unwrap();
    let old_ts = now_ms().saturating_sub(60_000);
    for (topic, ts, fill) in [("ttl/old", old_ts, b'O'), ("ttl/new", now_ms(), b'N')] {
        for i in 0..4u64 {
            ttl_store
                .append_stream_msg(StreamMessage {
                    seq: 0,
                    timestamp_ms: ts + i,
                    topic: topic.into(),
                    payload: vec![fill; 120],
                    qos: 0,
                    retain: false,
                    client_id: None,
                    properties: None,
                })
                .unwrap();
        }
    }
    assert!(
        ttl_store.stats().evicted_segments >= 1,
        "expected expired sealed stream segment to be evicted by stream_retention_ms"
    );
    let fresh = ttl_store.replay_stream("ttl/#", 0, 100).unwrap();
    assert!(fresh.iter().any(|m| m.topic == "ttl/new"));
    assert!(fresh.iter().all(|m| m.topic != "ttl/old"));
    drop(ttl_store);
    let _ = fs::remove_dir_all(&ttl_dir);
}

fn verify_backup_and_restore(store: &SegmentedDurableStorage, dir: &Path) {
    for i in 0..5u64 {
        store
            .append(&WalOp::PutRetained(StoredRetained {
                topic: format!("backup/key{i}"),
                payload: format!("important-state-{i}").into_bytes(),
                qos: 1,
                message_expiry_interval: None,
                content_type: None,
                stored_at_ms: 12345 + i,
            }))
            .unwrap();
    }
    let backup_json = store.export_backup_json().unwrap();
    assert!(
        StorageBackup::parse_and_verify(&backup_json.replace("backup/key0", "backup/bad0"))
            .is_err()
    );

    let backup_file = dir.join("export.json");
    assert!(store.export_snapshot_file(&backup_file).unwrap() > 0);

    let restore_dir = temp_dir("restore-target");
    let restore_cfg = DurableStorageConfig {
        group_commit_interval_ms: 0,
        sync_mode: SyncMode::OsBuffered,
        enable_background_compaction: false,
        ..Default::default()
    };
    let restore_store =
        SegmentedDurableStorage::open_with_config(&restore_dir, restore_cfg.clone()).unwrap();
    let restored = restore_store.import_snapshot_file(&backup_file).unwrap();
    assert_eq!(restored.retained.len(), 5);
    assert_eq!(
        restored.retained["backup/key0"].payload,
        b"important-state-0"
    );
    drop(restore_store);

    let reopened = SegmentedDurableStorage::open_with_config(&restore_dir, restore_cfg).unwrap();
    assert_eq!(
        reopened.load_snapshot().unwrap().retained["backup/key0"].payload,
        b"important-state-0"
    );
    drop(reopened);
    let _ = fs::remove_dir_all(&restore_dir);
}

#[test]
fn test_disk_quota_eviction_stream_ttl_and_backup_restore() {
    let dir = temp_dir("quota-ttl-backup");
    let cfg = DurableStorageConfig {
        segment_max_bytes: 400,
        group_commit_interval_ms: 0,
        sync_mode: SyncMode::PeriodicMs(50),
        max_disk_bytes: 1_200,
        stream_retention_max_segments: 0,
        stream_retention_ms: 0,
        enable_background_compaction: false,
        ..Default::default()
    };
    let store = SegmentedDurableStorage::open_with_config(&dir, cfg).unwrap();
    for i in 0..20u64 {
        store
            .append_stream_msg(StreamMessage {
                seq: 0,
                timestamp_ms: now_ms(),
                topic: format!("quota/t{}", i % 3),
                payload: vec![b'A'; 180],
                qos: 1,
                retain: false,
                client_id: None,
                properties: None,
            })
            .unwrap();
    }
    let st = store.stats();
    assert!(st.evicted_segments > 0);
    assert!(st.disk_used_bytes <= 2_400);
    assert_eq!(st.sync_mode, SyncMode::PeriodicMs(50));

    verify_stream_ttl_eviction();
    verify_backup_and_restore(&store, &dir);

    drop(store);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn single_frame_snapshots_accept_both_historical_state_formats() {
    let dir = temp_dir("v1");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.snap.bin");
    let data = vec!["legacy".to_string(), "state".to_string()];
    let json = serde_json::to_vec(&data).unwrap();
    let read = || wal::load_snapshot::<Vec<String>>(&dir, "state.snap.bin", "wal-", &mut 0);
    for cut in [0_u64, 37] {
        let mut payload = if cut == 0 {
            Vec::new()
        } else {
            cut.to_le_bytes().to_vec()
        };
        payload.extend_from_slice(&json);
        let mut frame = encode_frame(wal::KIND_SNAPSHOT, &payload).unwrap();
        fs::write(&path, &frame).unwrap();
        assert_eq!(read().unwrap(), (data.clone(), cut));
        frame.push(0);
        fs::write(&path, &frame).unwrap();
        assert_eq!(read().unwrap_err().kind(), io::ErrorKind::InvalidData);
        frame.pop();
        frame[10] ^= 1;
        fs::write(&path, &frame).unwrap();
        assert_eq!(read().unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn chunked_snapshot_checks_frames_and_stream_summary() {
    use wal::{FRAME_HEADER_LEN, KIND_SNAPSHOT_CHUNK, KIND_SNAPSHOT_END, KIND_SNAPSHOT_START};
    let dir = temp_dir("v2");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.snap.bin");
    let data = "a🍊".repeat(40);
    let json = serde_json::to_vec(&data).unwrap();
    wal::write_snapshot_with_chunk_size(
        File::create(&path).unwrap(),
        &data,
        42,
        SyncMode::OsBuffered,
        64,
    )
    .unwrap();
    let read = || wal::load_snapshot::<String>(&dir, "state.snap.bin", "wal-", &mut 0);
    assert_eq!(read().unwrap(), (data, 42));

    let bytes = fs::read(&path).unwrap();
    let start = encode_frame(KIND_SNAPSHOT_START, &[2, 42, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    assert!(bytes.starts_with(&start));
    let mut offset = start.len();
    for chunk in json.chunks(64) {
        let frame = encode_frame(KIND_SNAPSHOT_CHUNK, chunk).unwrap();
        assert!(bytes[offset..].starts_with(&frame));
        offset += frame.len();
    }
    let mut end = Vec::from(4_u64.to_le_bytes());
    end.extend_from_slice(&(json.len() as u64).to_le_bytes());
    end.extend_from_slice(&crc32fast::hash(&json).to_le_bytes());
    assert_eq!(
        &bytes[offset..],
        encode_frame(KIND_SNAPSHOT_END, &end).unwrap()
    );

    let reject = |bad: &[u8]| {
        fs::write(&path, bad).unwrap();
        assert_eq!(read().unwrap_err().kind(), io::ErrorKind::InvalidData);
    };
    for len in [0, 13, start.len(), offset - 1, offset, bytes.len() - 1] {
        reject(&bytes[..len]);
    }
    for index in [
        0,
        5,
        10,
        start.len(),
        start.len() + 5,
        start.len() + 10,
        start.len() + FRAME_HEADER_LEN + 1,
        offset + 10,
    ] {
        let mut bad = bytes.clone();
        bad[index] ^= 1;
        reject(&bad);
    }
    for index in [0, 8, 16] {
        // Recompute the END frame's own CRC so only stream verification can fail.
        let mut corrupt = end.clone();
        corrupt[index] ^= 1;
        let mut bad = bytes[..offset].to_vec();
        bad.extend(encode_frame(KIND_SNAPSHOT_END, &corrupt).unwrap());
        reject(&bad);
    }
    let mut bad = encode_frame(KIND_SNAPSHOT_START, &[3, 42, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    bad.extend_from_slice(&bytes[start.len()..]);
    reject(&bad);
    let mut bad = bytes.clone();
    bad[start.len() + 6..start.len() + 10].copy_from_slice(&u32::MAX.to_le_bytes());
    reject(&bad);
    let mut bad = bytes.clone();
    bad[5] = 1;
    let crc = crc32fast::hash(&[&bad[4..10], &bad[FRAME_HEADER_LEN..start.len()]].concat());
    bad[10..14].copy_from_slice(&crc.to_le_bytes());
    reject(&bad);
    let mut bad = bytes.clone();
    bad.push(b' ');
    reject(&bad);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn snapshot_requires_exactly_one_json_value_even_with_valid_checksums() {
    let dir = temp_dir("extra-json");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.snap.bin");
    for (extra, valid) in [(" \n\t", true), ("{}", false), ("\0", false)] {
        let mut bytes =
            encode_frame(wal::KIND_SNAPSHOT_START, &[2, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        for chunk in [b"[]".as_slice(), extra.as_bytes()] {
            bytes.extend(encode_frame(wal::KIND_SNAPSHOT_CHUNK, chunk).unwrap());
        }
        let json = format!("[]{extra}");
        let mut end = Vec::from(2_u64.to_le_bytes());
        end.extend_from_slice(&(json.len() as u64).to_le_bytes());
        end.extend_from_slice(&crc32fast::hash(json.as_bytes()).to_le_bytes());
        bytes.extend(encode_frame(wal::KIND_SNAPSHOT_END, &end).unwrap());
        fs::write(&path, bytes).unwrap();
        let result = wal::load_snapshot::<Vec<String>>(&dir, "state.snap.bin", "wal-", &mut 0);
        if valid {
            assert_eq!(result.unwrap(), (Vec::new(), 0));
        } else {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn snapshot_compaction_exceeds_single_frame_limit() {
    let dir = temp_dir("large-snapshot");
    let cfg = DurableStorageConfig {
        group_commit_interval_ms: 0,
        enable_background_compaction: false,
        sync_mode: SyncMode::OsBuffered,
        ..Default::default()
    };
    let store = SegmentedDurableStorage::open_with_config(&dir, cfg.clone()).unwrap();
    // 0xff expands to four bytes per element in JSON. Each WAL op fits in
    // one frame, but the aggregate snapshot exceeds 64 MiB.
    for i in 0..4 {
        store
            .append(&WalOp::PutRetained(StoredRetained {
                topic: format!("large/{i}"),
                payload: vec![255; 4 * 1024 * 1024],
                qos: 1,
                message_expiry_interval: None,
                content_type: None,
                stored_at_ms: i,
            }))
            .unwrap();
    }
    store.compact_now().unwrap();
    drop(store);
    let len = fs::metadata(dir.join("state.snap.bin")).unwrap().len();
    assert!(len > wal::MAX_FRAME_PAYLOAD_LEN as u64);
    let store = SegmentedDurableStorage::open_with_config(&dir, cfg).unwrap();
    assert_eq!(store.stats().wal_ops_since_compact, 0);
    let snapshot = store.load_snapshot().unwrap();
    assert_eq!(snapshot.retained.len(), 4);
    for i in 0..4 {
        let payload = &snapshot.retained[&format!("large/{i}")].payload;
        assert_eq!(payload.len(), 4 * 1024 * 1024);
        assert!(payload.iter().all(|&byte| byte == 255));
    }
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

// Pause just this thread's compaction after a chunk has been written.
thread_local! {
    pub(super) static AFTER_SNAPSHOT_CHUNK: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

#[test]
fn group_commits_during_snapshot_io_survive_install_and_rename_failure() {
    use std::sync::mpsc;
    for fail_install in [false, true] {
        let dir = temp_dir("concurrent-post-cut");
        let cfg = DurableStorageConfig {
            group_commit_interval_ms: 1,
            enable_background_compaction: false,
            segment_max_bytes: 1024,
            ..Default::default()
        };
        let store = SegmentedDurableStorage::open_with_config(&dir, cfg.clone()).unwrap();
        let mut audit = StoredAuditEntry {
            id: 1,
            timestamp_ms: 1,
            actor: "tester".into(),
            action: "test".into(),
            resource: "x".repeat(1024 * 1024),
            result: "success".into(),
            source_ip: None,
            details: serde_json::json!({}),
        };
        store.append(&WalOp::AppendAudit(audit.clone())).unwrap();
        audit.resource = "q".repeat(1024);
        let before = store.stats();
        // Non-idempotent WAL records reveal both lost and duplicate replay.
        // On success, also force a post-cut rotation while the snapshot is paused.
        let post_cut = if fail_install { 1 } else { 2 };
        let target = dir.join("state.snap.bin");
        if fail_install {
            fs::create_dir(&target).unwrap();
        }
        let (started, writing) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let timeout = Duration::from_secs(15);
        thread::scope(|scope| {
            let store = &store;
            let compactor = scope.spawn(move || {
                AFTER_SNAPSHOT_CHUNK.set(Some(Box::new(move || {
                    started.send(()).unwrap();
                    paused.recv_timeout(timeout).unwrap();
                })));
                store.compact_now()
            });
            writing.recv_timeout(timeout).unwrap();
            assert!(fs::metadata(dir.join("state.snap.bin.tmp")).unwrap().len() > 0);
            for i in 0..post_cut {
                audit.id = i + 2;
                store.append(&WalOp::AppendAudit(audit.clone())).unwrap();
            }
            store
                .append_stream_msg(stream_msg("during/compact"))
                .unwrap();
            resume.send(()).unwrap();
            assert_eq!(compactor.join().unwrap().is_err(), fail_install);
        });
        let expected_ops = if fail_install {
            fs::remove_dir(&target).unwrap();
            before.wal_ops_since_compact + post_cut
        } else {
            post_cut
        };
        assert!(!dir.join("state.snap.bin.tmp").exists());
        assert_eq!(store.stats().wal_ops_since_compact, expected_ops);
        assert_eq!(
            store.stats().wal_active_segment_id,
            before.wal_active_segment_id + post_cut
        );
        assert_eq!(store.compaction_failures(), u64::from(fail_install));
        drop(store);
        let reopened = SegmentedDurableStorage::open_with_config(&dir, cfg).unwrap();
        assert_eq!(reopened.stats().wal_ops_since_compact, expected_ops);
        assert_eq!(
            reopened
                .replay_stream("during/compact", 0, 10)
                .unwrap()
                .len(),
            1
        );
        let snapshot = reopened.load_snapshot().unwrap();
        let ids: Vec<_> = snapshot.audit_logs.iter().map(|entry| entry.id).collect();
        assert_eq!(ids, (1..=post_cut + 1).collect::<Vec<_>>());
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn failed_serialization_drops_tmp_and_rolls_back_empty_rotation() {
    let dir = temp_dir("serialization-failure");
    fs::create_dir_all(&dir).unwrap();
    let writer = wal::recover_wal(&dir, "test-", 0, &mut 0, |_: u64| {}).unwrap();
    let store = compaction::StoreWal::new(
        &dir,
        "test-",
        "test.snap.bin",
        writer,
        SyncMode::OsBuffered,
        0,
        // A tuple key cannot be serialized as a JSON object key.
        || vec![std::collections::BTreeMap::from([((1, 2), 3)])],
    )
    .unwrap();
    store.append(&mut store.lock(), &11_u64, 1024).unwrap();
    assert_eq!(
        store.compact().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(!dir.join("test.snap.bin.tmp").exists());
    assert_eq!(wal::discover_segments(&dir, "test-").unwrap().len(), 1);
    assert_eq!(store.lock().active.segment_id, 1);
    assert!(store.lock().closed_segment_ids.is_empty());
    store.append(&mut store.lock(), &12_u64, 1024).unwrap();
    drop(store);
    let mut ops = Vec::new();
    wal::recover_wal(&dir, "test-", 0, &mut 0, |op: u64| ops.push(op)).unwrap();
    assert_eq!(ops, [11, 12]);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_snapshot_rename_restores_the_active_wal() {
    let dir = temp_dir("rename-failure");
    let store = SegmentedDurableStorage::open(&dir).unwrap();
    populate_enterprise_state(&store);
    let before = store.stats();
    let segments = wal::discover_segments(&dir, "wal-").unwrap();
    let target = dir.join("state.snap.bin");
    fs::create_dir(&target).unwrap();
    assert!(store.compact_now().is_err());
    assert_eq!(store.compaction_failures(), 1);
    assert!(!dir.join("state.snap.bin.tmp").exists());
    assert_eq!(wal::discover_segments(&dir, "wal-").unwrap(), segments);
    assert_eq!(
        store.stats().wal_ops_since_compact,
        before.wal_ops_since_compact
    );
    assert_eq!(
        store.stats().wal_active_segment_id,
        before.wal_active_segment_id
    );
    fs::remove_dir(target).unwrap();
    store
        .append(&WalOp::DelRetained("sensors/0/temp".into()))
        .unwrap();
    drop(store);
    let store = SegmentedDurableStorage::open(&dir).unwrap();
    let snap = store.load_snapshot().unwrap();
    assert_eq!(snap.audit_logs.len(), 1);
    assert_eq!(snap.retained.len(), 9);
    store.compact_now().unwrap();
    let active = store.stats().wal_active_segment_id;
    store.compact_now().unwrap();
    assert_eq!(store.stats().wal_active_segment_id, active);
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_override_leaves_snapshot_and_wal_unchanged() {
    let dir = temp_dir("failed-override");
    let store = SegmentedDurableStorage::open(&dir).unwrap();
    populate_enterprise_state(&store);
    let before = store.stats();
    fs::create_dir(dir.join("state.snap.bin.tmp")).unwrap();
    let empty = StorageBackup::from_snapshot(StorageSnapshot::default())
        .to_json()
        .unwrap();
    assert!(store.import_backup_json(&empty).is_err());
    assert_eq!(store.stats().wal_segment_count, before.wal_segment_count);
    assert_eq!(store.load_snapshot().unwrap().retained.len(), 10);
    assert_eq!(wal::discover_segments(&dir, "wal-").unwrap().len(), 1);
    fs::remove_dir(dir.join("state.snap.bin.tmp")).unwrap();
    fs::create_dir(dir.join("state.snap.bin")).unwrap();
    assert!(store.import_backup_json(&empty).is_err());
    assert!(!dir.join("state.snap.bin.tmp").exists());
    assert_eq!(store.compaction_failures(), 2);
    assert_eq!(store.load_snapshot().unwrap().retained.len(), 10);
    assert_eq!(wal::discover_segments(&dir, "wal-").unwrap().len(), 1);
    fs::remove_dir(dir.join("state.snap.bin")).unwrap();
    store.compact_now().unwrap();
    drop(store);
    fs::write(dir.join("state.snap.bin"), b"bad").unwrap();
    assert_eq!(
        SegmentedDurableStorage::open(&dir).err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn previous_snapshot_requires_unbroken_wal() {
    let dir = temp_dir("previous");
    let store = SegmentedDurableStorage::open(&dir).unwrap();
    populate_enterprise_state(&store);
    store.compact_now().unwrap();
    store
        .append(&WalOp::DelRetained("sensors/0/temp".into()))
        .unwrap();
    let segment = wal::segment_path(&dir, "wal-", 2);
    let saved = fs::read(&segment).unwrap();
    let previous = fs::read(dir.join("state.snap.bin")).unwrap();
    store.compact_now().unwrap();
    drop(store);
    // Simulate the fallback left on disk by an older release.
    let prev = dir.join("state.snap.bin.prev");
    assert!(!prev.exists());
    fs::write(prev, previous).unwrap();
    fs::write(dir.join("state.snap.bin"), b"bad").unwrap();
    assert_eq!(
        SegmentedDurableStorage::open(&dir).err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    fs::write(segment, saved).unwrap();
    let store = SegmentedDurableStorage::open(&dir).unwrap();
    assert_eq!(store.load_snapshot().unwrap().retained.len(), 9);
    drop(store);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn active_torn_batch_with_embedded_headers_truncates_to_last_good_frame() {
    let dir = temp_dir("torn-batch");
    fs::create_dir_all(&dir).unwrap();
    let path = wal::segment_path(&dir, "wal-", 1);
    let frame = encode_frame(
        KIND_WAL_OP,
        &serde_json::to_vec(&WalOp::DelRetained("t".into())).unwrap(),
    )
    .unwrap();
    let mut bad_crc = frame.clone();
    bad_crc[10] ^= 1;
    let mut embedded = encode_frame(KIND_WAL_OP, &frame).unwrap();
    embedded[10] ^= 1;
    let zeroed_page = [vec![0; 4096], frame.clone()].concat();
    for tail in [zeroed_page, bad_crc, embedded, frame[..12].to_vec()] {
        let mut bytes = frame.clone();
        bytes.extend(tail);
        bytes.extend_from_slice(&frame[..6]);
        bytes.extend_from_slice(&[0; 4096]);
        fs::write(&path, bytes).unwrap();
        let store = SegmentedDurableStorage::open(&dir).unwrap();
        assert_eq!(store.stats().corrupted_frames_skipped, 1);
        assert_eq!(fs::read(&path).unwrap(), frame);
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn sealed_or_interior_damage_never_truncates_history() {
    let dir = temp_dir("bad-segment");
    fs::create_dir_all(&dir).unwrap();
    let frame = encode_frame(
        KIND_WAL_OP,
        &serde_json::to_vec(&WalOp::DelRetained("t".into())).unwrap(),
    )
    .unwrap();
    let path = wal::segment_path(&dir, "wal-", 1);
    for index in [0, 9, 10] {
        let mut bytes = [frame.clone(), frame.clone()].concat();
        bytes[index] ^= 0xff;
        fs::write(&path, &bytes).unwrap();
        assert_eq!(
            SegmentedDurableStorage::open(&dir).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    fs::write(&path, b"EMQ").unwrap();
    fs::write(wal::segment_path(&dir, "wal-", 2), frame).unwrap();
    assert_eq!(
        SegmentedDurableStorage::open(&dir).err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read(&path).unwrap(), b"EMQ");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn partial_frame_write_rolls_back_length_and_position() {
    let dir = temp_dir("rollback");
    fs::create_dir_all(&dir).unwrap();
    let mut seg = wal::open_active_segment(&dir, "wal-", 1).unwrap();
    let last_sync = AtomicU64::new(0);
    seg.append_frame(b"old", SyncMode::OsBuffered, &last_sync)
        .unwrap();
    let result = seg.append_with(10, |file| {
        file.write_all(b"partial")?;
        Err(io::Error::other("injected failure after short write"))
    });
    assert!(result.is_err());
    assert_eq!(seg.size_bytes, 3);
    assert_eq!(fs::read(&seg.path).unwrap(), b"old");
    seg.append_frame(b"new", SyncMode::OsBuffered, &last_sync)
        .unwrap();
    assert_eq!(fs::read(&seg.path).unwrap(), b"oldnew");
    drop(seg);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn sealed_stream_tail_is_never_truncated() {
    let dir = temp_dir("sealed-stream");
    fs::create_dir_all(&dir).unwrap();
    let sealed = wal::segment_path(&dir, "stream-", 1);
    fs::write(&sealed, b"EMQX").unwrap();
    fs::write(wal::segment_path(&dir, "stream-", 2), []).unwrap();
    assert_eq!(
        SegmentedDurableStorage::open(&dir).err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read(&sealed).unwrap(), b"EMQX");
    let _ = fs::remove_dir_all(dir);
}
