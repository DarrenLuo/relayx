use super::*;
use crate::protocol::RlogEntry;
use crate::raft::{raft_node_id, CoreSnapshot, CoreStateMachine, EmqxRaftNode, RaftCommand};
use openraft::{CommittedLeaderId, EntryPayload, Membership, StoredMembership};
use std::collections::BTreeMap;
use std::sync::atomic::AtomicUsize;

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "relayx-openraft-storage-{}-{}-{}",
        prefix,
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn log_id(term: u64, node: u64, index: u64) -> LogId<u64> {
    LogId::new(CommittedLeaderId::new(term, node), index)
}

fn route_entry(term: u64, node: u64, index: u64, filter: &str) -> Entry<EmqxTypeConfig> {
    Entry {
        log_id: log_id(term, node, index),
        payload: EntryPayload::Normal(RaftCommand::ApplyRlog {
            origin_node: None,
            entries: vec![RlogEntry::RouteAdd {
                filter: filter.to_string(),
                node_id: "rep1".into(),
            }],
        }),
    }
}

#[test]
fn test_hardstate_wal_truncate_and_torn_tail_recovery() {
    let dir = temp_dir("torn-tail");
    let n1 = raft_node_id("core1");
    let n2 = raft_node_id("core2");
    {
        let storage = RaftStorage::open(&dir, true).unwrap();
        let rec = storage.recover().unwrap();
        assert!(rec.hard_state.is_none());
        assert!(rec.entries.is_empty());

        storage
            .save_hard_state(&RaftHardState {
                vote: Some(Vote::new_committed(4, n2)),
                committed: Some(log_id(3, n1, 2)),
                last_purged_log_id: None,
            })
            .unwrap();

        let e0 = Entry {
            log_id: log_id(0, 0, 0),
            payload: EntryPayload::Membership(Membership::from(BTreeMap::from([(
                n1,
                EmqxRaftNode::new("core1", "127.0.0.1:5369"),
            )]))),
        };
        let e1 = route_entry(2, n1, 1, "a/1");
        let e2 = route_entry(3, n1, 2, "a/2");
        let e3_stale = Entry {
            log_id: log_id(3, n1, 3),
            payload: EntryPayload::Blank,
        };
        storage.append_wal(&[e0, e1, e2, e3_stale]).unwrap();

        // Simulate leader conflict truncating index 3 and replacing with term 4 entry
        storage.truncate_wal(3).unwrap();
        storage.append_wal(&[route_entry(4, n2, 3, "a/3")]).unwrap();
    }

    // Inject torn/corrupt tail into raft.wal (bad CRC32 + trailing partial bytes)
    let wal_path = dir.join("raft.wal");
    let clean_len = fs::metadata(&wal_path).unwrap().len();
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        let mut junk = Vec::new();
        junk.extend_from_slice(&WAL_MAGIC);
        junk.extend_from_slice(&10u32.to_be_bytes());
        junk.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        junk.extend_from_slice(&[0x55u8; 10]);
        junk.extend_from_slice(&[0x01, 0x02, 0x03]);
        f.write_all(&junk).unwrap();
        f.sync_all().unwrap();
    }

    let storage2 = RaftStorage::open(&dir, true).unwrap();
    let recovered = storage2.recover().unwrap();
    assert_eq!(recovered.truncated_tail_bytes, 25);
    assert_eq!(fs::metadata(&wal_path).unwrap().len(), clean_len);
    assert_eq!(storage2.wal_bytes(), clean_len);
    assert_eq!(
        recovered.hard_state.as_ref().and_then(|h| h.vote),
        Some(Vote::new_committed(4, n2))
    );
    assert_eq!(recovered.entries.len(), 4);
    assert!(recovered.entries.contains_key(&0));
    assert_eq!(recovered.entries[&3].log_id.leader_id.term, 4);

    // Appending after torn-tail recovery survives another restart
    storage2
        .append_wal(&[route_entry(4, n2, 4, "a/4")])
        .unwrap();
    drop(storage2);

    let storage3 = RaftStorage::open(&dir, true).unwrap();
    let rec3 = storage3.recover().unwrap();
    assert_eq!(rec3.truncated_tail_bytes, 0);
    assert_eq!(rec3.entries.len(), 5);
    assert!(rec3.entries.contains_key(&4));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_snapshot_save_and_wal_purge_recovery() {
    let dir = temp_dir("snapshot-purge");
    let n1 = raft_node_id("core1");
    let storage = RaftStorage::open(&dir, true).unwrap();
    let _ = storage.recover().unwrap();

    let entries: Vec<Entry<EmqxTypeConfig>> = (1..=10)
        .map(|i| route_entry(1, n1, i, &format!("t/{i}")))
        .collect();
    storage.append_wal(&entries).unwrap();
    let before_wal = storage.wal_bytes();
    assert!(before_wal > 0);

    let mut sm = CoreStateMachine::default();
    for e in &entries[0..8] {
        if let EntryPayload::Normal(ref cmd) = e.payload {
            sm.apply(cmd);
        }
    }
    let core_snap = CoreSnapshot {
        cluster_config: sm.cluster_config.clone(),
        state: sm,
    };
    let stored = StoredSnapshot {
        meta: SnapshotMeta {
            last_log_id: Some(log_id(1, n1, 8)),
            last_membership: StoredMembership::default(),
            snapshot_id: "1-8-1".into(),
        },
        data: bincode::serialize(&core_snap).unwrap(),
    };
    storage.save_snapshot(&stored).unwrap();
    storage.purge_wal(log_id(1, n1, 8), &entries[8..]).unwrap();

    let after_wal = storage.wal_bytes();
    assert!(
        after_wal < before_wal,
        "purge compaction should shrink WAL ({before_wal} -> {after_wal})"
    );
    assert_eq!(storage.snapshot_index(), 8);
    drop(storage);

    let storage2 = RaftStorage::open(&dir, true).unwrap();
    let rec = storage2.recover().unwrap();
    assert_eq!(rec.last_purged_log_id, Some(log_id(1, n1, 8)));
    let rec_snap = rec.snapshot.expect("snapshot must recover");
    assert_eq!(rec_snap.meta.last_log_id, Some(log_id(1, n1, 8)));
    let decoded: CoreSnapshot = bincode::deserialize(&rec_snap.data).unwrap();
    assert_eq!(decoded.state.routes.len(), 8);
    assert_eq!(rec.entries.len(), 2);
    assert!(rec.entries.contains_key(&9) && rec.entries.contains_key(&10));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tmp_promotion_after_crash_between_remove_and_rename() {
    let dir = temp_dir("tmp-promote");
    fs::create_dir_all(&dir).unwrap();
    let n3 = raft_node_id("core3");

    let hs = RaftHardState {
        vote: Some(Vote::new(7, n3)),
        committed: Some(log_id(7, n3, 5)),
        last_purged_log_id: None,
    };
    let hs_payload = bincode::serialize(&hs).unwrap();
    fs::write(
        dir.join("raft.hardstate.tmp"),
        encode_versioned_frame(HARDSTATE_MAGIC, &hs_payload),
    )
    .unwrap();

    let mut sm = CoreStateMachine::default();
    sm.apply_rlog_entry(&RlogEntry::RouteAdd {
        filter: "recovered/from/tmp".into(),
        node_id: "rep1".into(),
    });
    let snap = StoredSnapshot {
        meta: SnapshotMeta {
            last_log_id: Some(log_id(7, n3, 5)),
            last_membership: StoredMembership::default(),
            snapshot_id: "7-5-1".into(),
        },
        data: bincode::serialize(&CoreSnapshot {
            cluster_config: BTreeMap::new(),
            state: sm,
        })
        .unwrap(),
    };
    let snap_payload = bincode::serialize(&snap).unwrap();
    fs::write(
        dir.join("raft.snap.tmp"),
        encode_versioned_frame(SNAP_MAGIC, &snap_payload),
    )
    .unwrap();

    // Opening storage MUST promote both valid `.tmp` files into `raft.hardstate` & `raft.snap`
    let storage = RaftStorage::open(&dir, true).unwrap();
    assert!(dir.join("raft.hardstate").exists());
    assert!(dir.join("raft.snap").exists());
    assert!(!dir.join("raft.hardstate.tmp").exists());
    assert!(!dir.join("raft.snap.tmp").exists());

    let rec = storage.recover().unwrap();
    assert_eq!(rec.hard_state, Some(hs));
    let rec_snap = rec.snapshot.expect("promoted snapshot must recover");
    let decoded: CoreSnapshot = bincode::deserialize(&rec_snap.data).unwrap();
    assert!(decoded.state.routes.contains_key("recovered/from/tmp"));
    drop(storage);

    // Corrupt `.tmp` (bad CRC32) when final file is absent must be discarded safely
    let dir_corrupt = temp_dir("tmp-corrupt");
    fs::create_dir_all(&dir_corrupt).unwrap();
    let mut bad_frame = encode_versioned_frame(HARDSTATE_MAGIC, &hs_payload);
    let last = bad_frame.len() - 1;
    bad_frame[last] ^= 0xFF;
    fs::write(dir_corrupt.join("raft.hardstate.tmp"), bad_frame).unwrap();

    let st_bad = RaftStorage::open(&dir_corrupt, true).unwrap();
    assert!(!dir_corrupt.join("raft.hardstate").exists());
    assert!(!dir_corrupt.join("raft.hardstate.tmp").exists());
    assert!(st_bad.recover().unwrap().hard_state.is_none());

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir_corrupt);
}
