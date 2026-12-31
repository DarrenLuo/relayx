use super::wal::SESSION_SEG_PREFIX;
use super::*;
use crate::durable::wal::discover_segments;
use std::fs::OpenOptions;
use std::io::Write;

fn sample_msg(topic: &str, payload: &[u8], expiry_at_ms: Option<u64>) -> SessionSpillMessage {
    SessionSpillMessage {
        queue_lease: None,
        seq: 0,
        topic: topic.to_string(),
        payload: payload.to_vec(),
        qos: 1,
        retain: false,
        sub_id: None,
        sub_ids: Vec::new(),
        properties: None,
        enqueued_at_ms: 1_000,
        expiry_at_ms,
    }
}

fn sample_inflight(
    packet_id: u16,
    phase: StoredInflightPhase,
    topic: &str,
    payload: &[u8],
    qos: u8,
    sub_id: Option<u32>,
) -> StoredInflightPacket {
    StoredInflightPacket {
        queue_lease: None,
        packet_id,
        phase,
        topic: topic.to_string(),
        payload: payload.to_vec(),
        qos,
        retain: false,
        sub_id,
        sub_ids: Vec::new(),
        properties: None,
        expiry_at_ms: None,
        sent_at_ms: 1_500,
    }
}

#[test]
fn test_durable_session_store_spill_inflight_expiry_and_crash_recovery() {
    let dir =
        std::env::temp_dir().join(format!("relayx-session-store-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let cfg = DurableSessionConfig {
        segment_max_bytes: 1024,
        compact_after_ops: 0,
        max_messages_per_client: 3,
        sync_mode: SyncMode::OsBuffered,
    };
    {
        let store = DurableSessionStore::open_with_config(&dir, cfg.clone()).unwrap();
        store
            .upsert_session_meta("c1", 600, Some(100_000), Vec::new())
            .unwrap();
        store
            .upsert_session_meta("expired-client", 60, Some(5_000), Vec::new())
            .unwrap();

        // Enqueue 4 messages into max_messages_per_client=3 -> seq 1 dropped FIFO, 2..=4 retained
        assert_eq!(
            store.enqueue("c1", sample_msg("t/1", b"m1", None)).unwrap(),
            1
        );
        assert_eq!(
            store.enqueue("c1", sample_msg("t/2", b"m2", None)).unwrap(),
            2
        );
        assert_eq!(
            store
                .enqueue("c1", sample_msg("t/3", b"m3", Some(6_000)))
                .unwrap(),
            3
        );
        assert_eq!(
            store.enqueue("c1", sample_msg("t/4", b"m4", None)).unwrap(),
            4
        );

        let drained = store.drain_since("c1", 0, 2);
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].seq, 2);
        assert_eq!(drained[1].seq, 3);

        assert_eq!(store.ack_cursor("c1", 2).unwrap(), 1);
        assert_eq!(store.cursor("c1"), 2);

        store
            .save_inflight(
                "c1",
                sample_inflight(7, StoredInflightPhase::PubAck, "cmd/7", b"go", 1, None),
            )
            .unwrap();
        store
            .save_inflight(
                "c1",
                sample_inflight(
                    8,
                    StoredInflightPhase::PubRec,
                    "cmd/8",
                    b"qos2",
                    2,
                    Some(42),
                ),
            )
            .unwrap();
        assert!(store.clear_inflight("c1", 7).unwrap());

        store.compact().unwrap();
        assert_eq!(store.stats().compactions_completed, 1);

        // Purge expired sessions & expired messages at t=10_000
        assert_eq!(store.purge_expired(10_000).unwrap(), 1);
        assert!(store.get_session_meta("expired-client").is_none());
        let rem = store.drain_since("c1", 0, 10);
        assert_eq!(rem.len(), 1);
        assert_eq!(rem[0].seq, 4);
    }

    // Append torn-tail corruption to verify CRC32 recovery on reopen
    let segs = discover_segments(&dir, SESSION_SEG_PREFIX).unwrap();
    let last_seg = &segs.last().unwrap().1;
    {
        let mut f = OpenOptions::new().append(true).open(last_seg).unwrap();
        f.write_all(b"EMQX\x01\x00\x55\x00\x00\x00bad").unwrap();
    }

    let reopened = DurableSessionStore::open_with_config(&dir, cfg).unwrap();
    assert_eq!(reopened.stats().corrupted_frames_skipped, 1);
    assert_eq!(reopened.cursor("c1"), 2);
    let msgs = reopened.drain_since("c1", 0, 10);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].seq, 4);
    assert_eq!(msgs[0].payload, b"m4");

    let inflight = reopened.load_inflight("c1");
    assert_eq!(inflight.len(), 1);
    assert_eq!(inflight[0].packet_id, 8);
    assert_eq!(inflight[0].phase, StoredInflightPhase::PubRec);
    assert_eq!(inflight[0].sub_id, Some(42));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn qos2_and_spill_promotion_replay_and_compact_atomically() {
    let dir = std::env::temp_dir().join(format!("relayx-session-qos2-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let store = DurableSessionStore::open(&dir).unwrap();
    for id in [10, 3, 10] {
        store.save_inbound_qos2("c", id).unwrap();
    }
    let packet = |id| sample_inflight(id, StoredInflightPhase::PubRec, "x", b"x", 2, None);
    store.save_inflight("c", packet(9)).unwrap();
    store.replace_inflight("c", vec![packet(2)]).unwrap();
    for _ in 0..3 {
        store.enqueue("c", sample_msg("x", b"x", None)).unwrap();
    }
    assert_eq!(
        store
            .promote_spilled_to_inflight("c", 2, vec![packet(1)])
            .unwrap(),
        2
    );
    assert_eq!(
        store.promote_spilled_to_inflight("c", 1, vec![]).unwrap(),
        0
    );
    drop(store);
    let store = DurableSessionStore::open(&dir).unwrap();
    assert_eq!(store.cursor("c"), 2);
    assert_eq!(store.drain_since("c", 0, 10).len(), 1);
    assert_eq!(store.load_inflight("c"), vec![packet(1), packet(2)]);
    assert_eq!(store.load_inbound_qos2("c"), vec![3, 10]);
    assert!(store.clear_inbound_qos2("c", 3).unwrap());
    assert!(!store.clear_inbound_qos2("c", 3).unwrap());
    store.compact().unwrap();
    drop(store);
    let store = DurableSessionStore::open(&dir).unwrap();
    assert_eq!(store.load_inbound_qos2("c"), vec![10]);
    assert_eq!(store.clear_all_inflight("c").unwrap(), 2);
    drop(store);
    fs::write(dir.join(SESSION_SNAP_FILE), b"broken").unwrap();
    assert_eq!(
        DurableSessionStore::open(&dir).err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn old_session_snapshot_defaults_to_no_pending_pubrel() {
    let mut json = serde_json::to_value(ClientBucket::new("legacy".into(), 1)).unwrap();
    json.as_object_mut().unwrap().remove("inbound_qos2");
    let restored: ClientBucket = serde_json::from_value(json).unwrap();
    assert!(restored.inbound_qos2.is_empty());
}

#[test]
fn session_compaction_failure_retains_closed_segments_and_active_writer() {
    let dir = std::env::temp_dir().join(format!("relayx-session-fail-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let config = DurableSessionConfig {
        segment_max_bytes: 1024,
        ..Default::default()
    };
    let store = DurableSessionStore::open_with_config(&dir, config).unwrap();
    for _ in 0..3 {
        store
            .enqueue("c", sample_msg("x", &[1; 1024], None))
            .unwrap();
    }
    let segments = discover_segments(&dir, SESSION_SEG_PREFIX).unwrap();
    assert_eq!(segments.len(), 3);
    fs::create_dir(dir.join("sessions.snap.bin.tmp")).unwrap();
    assert!(store.compact().is_err());
    fs::remove_dir(dir.join("sessions.snap.bin.tmp")).unwrap();
    // Fail after the temporary file has been created and the cut sealed.
    fs::create_dir(dir.join(SESSION_SNAP_FILE)).unwrap();
    assert!(store.compact().is_err());
    fs::remove_dir(dir.join(SESSION_SNAP_FILE)).unwrap();
    assert!(!dir.join("sessions.snap.bin.tmp").exists());
    assert_eq!(
        discover_segments(&dir, SESSION_SEG_PREFIX).unwrap(),
        segments
    );
    assert_eq!(store.compaction_failures(), 2);
    assert_eq!(store.wal.lock().closed_segment_ids, [1, 2]);
    store.save_inbound_qos2("c", 7).unwrap();
    drop(store);
    let store = DurableSessionStore::open(&dir).unwrap();
    assert_eq!(store.load_inbound_qos2("c"), vec![7]);
    assert_eq!(store.drain_since("c", 0, 10).len(), 3);
    drop(store);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn automatic_compaction_preserves_appends_and_rotations_across_restart() {
    let dir = std::env::temp_dir().join(format!("relayx-auto-compact-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let config = DurableSessionConfig {
        compact_after_ops: 8,
        segment_max_bytes: 1024,
        sync_mode: SyncMode::PeriodicMs(50),
        ..Default::default()
    };
    let store = DurableSessionStore::open_with_config(&dir, config).unwrap();
    for id in 1..=64 {
        store.save_inbound_qos2("client", id).unwrap();
        let seq = store
            .enqueue("client", sample_msg("q", &[id as u8; 80], None))
            .unwrap();
        assert_eq!(seq, u64::from(id));
    }
    // Dropping the store joins any pending work before a new writer opens.
    drop(store);
    assert!(dir.join(SESSION_SNAP_FILE).is_file());
    let reopened = DurableSessionStore::open(&dir).unwrap();
    assert_eq!(
        reopened.load_inbound_qos2("client"),
        (1..=64).collect::<Vec<_>>()
    );
    let messages = reopened.drain_since("client", 0, 128);
    assert_eq!(messages.len(), 64);
    for (i, message) in messages.iter().enumerate() {
        assert_eq!(message.seq, i as u64 + 1);
        assert_eq!(message.payload, [i as u8 + 1; 80]);
    }
    drop(reopened);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn legacy_spill_and_inflight_json_default_new_fields() {
    let spill: SessionSpillMessage = serde_json::from_value(serde_json::json!({
        "seq": 1, "topic": "legacy", "payload": [], "qos": 1,
        "retain": false, "sub_id": 7, "enqueued_at_ms": 1000
    }))
    .unwrap();
    assert_eq!(spill.sub_id, Some(7));
    assert!(spill.queue_lease.is_none());
    assert!(spill.sub_ids.is_empty() && spill.properties.is_none());
    let packet: StoredInflightPacket = serde_json::from_value(serde_json::json!({
        "packet_id": 9, "phase": "pub_ack", "topic": "legacy", "payload": [],
        "qos": 1, "retain": false, "sub_id": 8, "sent_at_ms": 1000
    }))
    .unwrap();
    assert_eq!(packet.sub_id, Some(8));
    assert!(packet.queue_lease.is_none());
    assert!(
        packet.sub_ids.is_empty() && packet.properties.is_none() && packet.expiry_at_ms.is_none()
    );
}
