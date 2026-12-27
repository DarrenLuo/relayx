use super::wal::SESSION_SEG_PREFIX;
use super::*;
use crate::durable::wal::discover_segments;
use std::fs::OpenOptions;
use std::io::Write;

fn sample_msg(topic: &str, payload: &[u8], expiry_at_ms: Option<u64>) -> SessionSpillMessage {
    SessionSpillMessage {
        seq: 0,
        topic: topic.to_string(),
        payload: payload.to_vec(),
        qos: 1,
        retain: false,
        sub_id: None,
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
        packet_id,
        phase,
        topic: topic.to_string(),
        payload: payload.to_vec(),
        qos,
        retain: false,
        sub_id,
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
