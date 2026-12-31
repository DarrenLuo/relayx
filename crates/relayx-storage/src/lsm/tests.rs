use super::*;
use crate::{SessionSpillMessage, StoredInflightPacket, StoredInflightPhase, TimerRecord};
use std::fs;

fn temp_lsm_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("relayx-lsm-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn test_lsm_10k_stream_records_range_scans_prune_and_restart() {
    let dir = temp_lsm_dir("streams-10k");
    let cfg = LsmConfig {
        sync_mode: SyncMode::OsBuffered,
        ..Default::default()
    };

    {
        let store = LsmDurableStore::open_with_config(&dir, cfg.clone()).unwrap();
        // Append 10,000 records in 20 batches of 500
        for chunk in 0..20u64 {
            let batch: Vec<LsmStreamInput> = (0..500u64)
                .map(|i| {
                    let n = chunk * 500 + i;
                    LsmStreamInput {
                        timestamp_ms: 1_700_000_000_000 + n * 10,
                        topic: format!("sensors/s{}", n % 16),
                        payload: format!("val-{n}").into_bytes(),
                        qos: 1,
                    }
                })
                .collect();
            let offsets = store.append_stream_batch("telemetry", batch).unwrap();
            assert_eq!(offsets.len(), 500);
            assert_eq!(offsets[0], chunk * 500 + 1);
            assert_eq!(offsets[499], chunk * 500 + 500);
        }

        // Single append on a second stream proves strict keyspace isolation
        assert_eq!(
            store
                .append_stream(
                    "telemetry_other",
                    LsmStreamInput {
                        timestamp_ms: 1_700_000_050_000,
                        topic: "other/t".into(),
                        payload: b"iso".to_vec(),
                        qos: 0,
                    },
                )
                .unwrap(),
            1
        );

        let meta = store.stream_meta("telemetry").unwrap().unwrap();
        assert_eq!(meta.record_count, 10_000);
        assert_eq!(meta.first_offset, 1);
        assert_eq!(meta.next_offset, 10_001);

        // Disk offset-range scan around middle of 10,000 records
        let by_off = store
            .query_stream_offset_range("telemetry", 5_001, 5_050, 100)
            .unwrap();
        assert_eq!(by_off.len(), 50);
        assert_eq!(by_off[0].offset, 5_001);
        assert_eq!(by_off[49].offset, 5_050);

        // Disk time-range scan via `time_index`: n in [2000..=2024] -> offsets [2001..=2025]
        let t_start = 1_700_000_000_000 + 2_000 * 10;
        let t_end = 1_700_000_000_000 + 2_024 * 10;
        let by_ts = store
            .query_stream_time_range("telemetry", t_start, t_end, 100)
            .unwrap();
        assert_eq!(by_ts.len(), 25);
        assert_eq!(by_ts[0].offset, 2_001);
        assert_eq!(by_ts[24].offset, 2_025);

        // Prune first 1,000 records (< 1001)
        assert_eq!(
            store.prune_stream_before("telemetry", 1_001).unwrap(),
            1_000
        );
        let pruned_meta = store.stream_meta("telemetry").unwrap().unwrap();
        assert_eq!(pruned_meta.record_count, 9_000);
        assert_eq!(pruned_meta.first_offset, 1_001);

        store.flush().unwrap();
    }

    // Reopen and verify all 9,000 surviving records + time index + stats persisted cleanly
    let reopened = LsmDurableStore::open_with_config(&dir, cfg).unwrap();
    let stats = reopened.stats().unwrap();
    assert_eq!(stats.streams_count, 2);
    assert_eq!(stats.stream_records, 9_001);
    assert!(reopened.disk_usage_bytes() > 0);

    let first_five = reopened
        .query_stream_offset_range("telemetry", 1, 10_000, 5)
        .unwrap();
    assert_eq!(first_five.len(), 5);
    assert_eq!(first_five[0].offset, 1_001);

    let time_after_reopen = reopened
        .query_stream_time_range(
            "telemetry",
            1_700_000_000_000 + 9_990 * 10,
            1_700_000_000_000 + 9_999 * 10,
            20,
        )
        .unwrap();
    assert_eq!(time_after_reopen.len(), 10);
    assert_eq!(time_after_reopen[0].offset, 9_991);
    assert_eq!(time_after_reopen[9].offset, 10_000);

    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

fn sample_timer(id: u64, deliver_at_ms: u64, topic: &str) -> TimerRecord {
    TimerRecord {
        id,
        deliver_at_ms,
        topic: topic.to_string(),
        payload: format!("t-{id}").into_bytes(),
        qos: 1,
        retain: false,
        properties: None,
        username: None,
        from_client_id: "c1".to_string(),
        publish_at_ms: 1_000,
        delay_interval_secs: 5,
    }
}

#[test]
fn test_lsm_timers_persistence_and_cancel_across_restart() {
    let dir = temp_lsm_dir("timers");
    let cfg = LsmConfig {
        sync_mode: SyncMode::Always,
        ..Default::default()
    };

    {
        let store = LsmDurableStore::open_with_config(&dir, cfg.clone()).unwrap();
        store.schedule_timer(sample_timer(1, 5_000, "a/1")).unwrap();
        store.schedule_timer(sample_timer(2, 2_000, "b/1")).unwrap();
        store.schedule_timer(sample_timer(3, 3_000, "a/1")).unwrap();
        store.schedule_timer(sample_timer(4, 9_000, "c/1")).unwrap();

        let due = store.load_due_timers(4_000, 10).unwrap();
        assert_eq!(due.len(), 2);
        assert_eq!(due[0].id, 2);
        assert_eq!(due[1].id, 3);

        assert!(store.mark_timer_delivered(2).unwrap());
        assert!(!store.mark_timer_delivered(2).unwrap());
        assert_eq!(store.cancel_timer_topic("a/1").unwrap(), 2);
    }

    let reopened = LsmDurableStore::open_with_config(&dir, cfg).unwrap();
    let timers = reopened.load_pending_timers(10).unwrap();
    assert_eq!(timers.len(), 1);
    assert_eq!(timers[0].id, 4);
    assert_eq!(reopened.stats().unwrap().pending_timers, 1);

    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_lsm_sessions_spill_inflight_and_purge_across_restart() {
    let dir = temp_lsm_dir("sessions");
    let cfg = LsmConfig {
        sync_mode: SyncMode::Always,
        max_session_messages_per_client: 3,
        ..Default::default()
    };

    {
        let store = LsmDurableStore::open_with_config(&dir, cfg.clone()).unwrap();
        store
            .upsert_session_meta("dev-1", 300, Some(50_000), Vec::new())
            .unwrap();
        store
            .upsert_session_meta("dev-expired", 60, Some(10_000), Vec::new())
            .unwrap();
        for i in 1..=4u64 {
            let seq = store
                .enqueue_session_msg(
                    "dev-1",
                    SessionSpillMessage {
                        queue_lease: None,
                        seq: 0,
                        topic: format!("cmd/{i}"),
                        payload: format!("p{i}").into_bytes(),
                        qos: 1,
                        retain: false,
                        sub_id: None,
                        sub_ids: Vec::new(),
                        properties: None,
                        enqueued_at_ms: 1_000 + i,
                        expiry_at_ms: None,
                    },
                )
                .unwrap();
            assert_eq!(seq, i);
        }
        assert_eq!(store.ack_session_cursor("dev-1", 2).unwrap(), 1);
        store
            .save_inflight(
                "dev-1",
                StoredInflightPacket {
                    queue_lease: None,
                    packet_id: 11,
                    phase: StoredInflightPhase::PubAck,
                    topic: "cmd/11".into(),
                    payload: b"inflight-11".to_vec(),
                    qos: 1,
                    retain: false,
                    sub_id: None,
                    sub_ids: Vec::new(),
                    properties: None,
                    expiry_at_ms: None,
                    sent_at_ms: 2_000,
                },
            )
            .unwrap();
        store
            .save_inflight(
                "dev-1",
                StoredInflightPacket {
                    queue_lease: None,
                    packet_id: 12,
                    phase: StoredInflightPhase::PubRec,
                    topic: "cmd/12".into(),
                    payload: b"inflight-12".to_vec(),
                    qos: 2,
                    retain: false,
                    sub_id: Some(7),
                    sub_ids: Vec::new(),
                    properties: None,
                    expiry_at_ms: None,
                    sent_at_ms: 2_001,
                },
            )
            .unwrap();
        assert!(store.clear_inflight("dev-1", 11).unwrap());
        assert_eq!(store.purge_expired_sessions(20_000).unwrap(), 1);
    }

    let reopened = LsmDurableStore::open_with_config(&dir, cfg).unwrap();
    assert!(reopened.get_session_meta("dev-expired").unwrap().is_none());
    let msgs = reopened.drain_session_since("dev-1", 0, 10).unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].seq, 3);
    assert_eq!(msgs[1].seq, 4);

    let inflight = reopened.load_inflight("dev-1").unwrap();
    assert_eq!(inflight.len(), 1);
    assert_eq!(inflight[0].packet_id, 12);
    assert_eq!(inflight[0].sub_id, Some(7));

    let stats = reopened.stats().unwrap();
    assert_eq!(stats.session_clients, 1);
    assert_eq!(stats.session_messages, 2);
    assert_eq!(stats.session_inflight, 1);

    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}
