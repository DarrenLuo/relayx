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
        data: bincode::serialize(&core_snap).unwrap().into(),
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
fn test_tmp_promotion_after_crash_between_remove_and_rename() -> io::Result<()> {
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
        encode_versioned_frame(HARDSTATE_MAGIC, &hs_payload, MAX_WAL_RECORD_BYTES)?,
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
        .unwrap()
        .into(),
    };
    let snap_payload = bincode::serialize(&snap).unwrap();
    fs::write(
        dir.join("raft.snap.tmp"),
        encode_versioned_frame(SNAP_MAGIC, &snap_payload, MAX_SNAPSHOT_BYTES)?,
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
    let mut bad_frame = encode_versioned_frame(HARDSTATE_MAGIC, &hs_payload, MAX_WAL_RECORD_BYTES)?;
    let last = bad_frame.len() - 1;
    bad_frame[last] ^= 0xFF;
    fs::write(dir_corrupt.join("raft.hardstate.tmp"), bad_frame).unwrap();

    let st_bad = RaftStorage::open(&dir_corrupt, true).unwrap();
    assert!(!dir_corrupt.join("raft.hardstate").exists());
    assert!(!dir_corrupt.join("raft.hardstate.tmp").exists());
    assert!(st_bad.recover().unwrap().hard_state.is_none());

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir_corrupt);
    Ok(())
}

#[test]
fn purge_splits_at_serialized_byte_limit_and_keeps_old_log_on_error() -> io::Result<()> {
    let dir = temp_dir("bounded-purge");
    let storage = RaftStorage::open(&dir, false)?;
    let entries: Vec<_> = (1..=7).map(|i| route_entry(1, 1, i, "topic")).collect();
    storage.append_wal(&entries)?;
    let before = fs::read(&storage.wal_path)?;
    let upto = log_id(1, 1, 2);
    let two_entries = WalRecord::Append(Cow::Borrowed(&entries[..2]));
    let limit = bincode::serialized_size(&two_entries).map_err(invalid_data)? as usize;
    let oversized = route_entry(1, 1, 8, &"x".repeat(limit));
    let result = storage.purge_wal_with_limit(upto, entries.iter().chain([&oversized]), limit);
    assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidData));
    assert_eq!(fs::read(&storage.wal_path)?, before);
    assert!(!dir.join("raft.wal.tmp").exists());
    assert!(storage.wal_lock.lock().file.is_some());

    storage.purge_wal_with_limit(upto, &entries, limit)?;
    let mut file = File::open(&storage.wal_path)?;
    let mut offset = 0;
    let mut chunks = Vec::new();
    while let WalDecodeStep::Record(record, end) =
        decode_next_wal_record(&mut file, offset, storage.wal_bytes())?
    {
        assert!(end - offset - WAL_HEADER_BYTES <= limit as u64);
        if let WalRecord::Append(batch) = record {
            chunks.push(batch.len());
        }
        offset = end;
    }
    assert_eq!(chunks, [2, 2, 1]);
    drop(file);
    drop(storage);
    let recovered = RaftStorage::open(&dir, false)?.recover()?;
    assert_eq!(recovered.truncated_tail_bytes, 0);
    assert_eq!(recovered.last_purged_log_id, Some(upto));
    assert!(recovered.entries.values().eq(entries.iter().skip(2)));
    fs::remove_dir_all(dir)
}

#[test]
fn oversized_writes_leave_previous_files_intact() -> io::Result<()> {
    let dir = temp_dir("oversized-write");
    let storage = RaftStorage::open(&dir, false)?;
    storage.append_wal(&[route_entry(1, 1, 1, "original")])?;
    let wal = fs::read(&storage.wal_path)?;
    let entry = route_entry(1, 1, 2, &"x".repeat(MAX_WAL_RECORD_BYTES));
    assert!(
        matches!(storage.append_wal(&[entry]), Err(e) if e.kind() == io::ErrorKind::InvalidData)
    );
    assert_eq!(fs::read(&storage.wal_path)?, wal);
    let mut snapshot = StoredSnapshot {
        meta: SnapshotMeta::default(),
        data: Arc::new(vec![1]),
    };
    storage.save_snapshot(&snapshot)?;
    let snap = fs::read(&storage.snap_path)?;
    snapshot.data = Arc::new(vec![0; MAX_SNAPSHOT_BYTES + 1]);
    assert!(
        matches!(storage.save_snapshot(&snapshot), Err(e) if e.kind() == io::ErrorKind::InvalidData)
    );
    assert_eq!(fs::read(&storage.snap_path)?, snap);
    drop(storage);
    fs::remove_dir_all(dir)
}

#[test]
fn regression_zeroed_and_garbage_wal_tails_are_truncated() -> io::Result<()> {
    let dir = temp_dir("zero-tail");
    let storage = RaftStorage::open(&dir, true)?;
    storage.append_wal(&[route_entry(1, 1, 1, "keep")])?;
    let good_len = storage.wal_bytes();
    let path = storage.wal_path.clone();
    drop(storage);
    let mut empty = [0; 12];
    empty[..4].copy_from_slice(&WAL_MAGIC);
    for tail in [&[0; 4096][..], &[0xa5; 32], &empty, &empty.repeat(2)] {
        OpenOptions::new()
            .append(true)
            .open(&path)?
            .write_all(tail)?;
        let storage = RaftStorage::open(&dir, true)?;
        let recovered = storage.recover()?;
        assert_eq!(recovered.truncated_tail_bytes, tail.len() as u64);
        assert_eq!(recovered.entries[&1], route_entry(1, 1, 1, "keep"));
        assert_eq!(fs::metadata(&path)?.len(), good_len);
    }
    fs::remove_dir_all(dir)
}

#[test]
fn damaged_committed_tail_is_not_silently_discarded() -> io::Result<()> {
    let dir = temp_dir("committed-tail");
    let storage = RaftStorage::open(&dir, true)?;
    let entry = route_entry(1, 1, 1, "committed");
    storage.save_hard_state(&RaftHardState {
        committed: Some(entry.log_id),
        ..Default::default()
    })?;
    storage.append_wal(&[entry])?;
    let mut damaged = fs::read(&storage.wal_path)?;
    damaged[..4].fill(0);
    fs::write(&storage.wal_path, &damaged)?;
    assert_eq!(
        storage.recover().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read(&storage.wal_path)?, damaged);
    drop(storage);
    fs::remove_dir_all(dir)
}

#[test]
fn invalid_wal_header_before_another_record_is_fatal() -> io::Result<()> {
    let dir = temp_dir("bad-middle");
    let storage = RaftStorage::open(&dir, false)?;
    storage.append_wal(&[route_entry(1, 1, 1, "first")])?;
    storage.append_wal(&[route_entry(1, 1, 2, "last")])?;
    let valid = fs::read(&storage.wal_path)?;
    for pos in [0, 4, 8] {
        let mut damaged = valid.clone();
        damaged[pos..pos + 4].fill(0);
        fs::write(&storage.wal_path, &damaged)?;
        assert_eq!(
            storage.recover().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(fs::read(&storage.wal_path)?, damaged);
    }
    drop(storage);
    fs::remove_dir_all(dir)
}

#[test]
fn complete_oversized_frame_is_fatal_but_incomplete_payload_is_truncated() -> io::Result<()> {
    let dir = temp_dir("oversized-read");
    let storage = RaftStorage::open(&dir, false)?;
    storage.append_wal(&[route_entry(1, 1, 1, "keep")])?;
    let good_len = storage.wal_bytes();
    {
        let len = MAX_WAL_RECORD_BYTES as u32 + 1;
        let mut file = OpenOptions::new().write(true).open(&storage.wal_path)?;
        file.seek(SeekFrom::Start(good_len))?;
        file.write_all(&WAL_MAGIC)?;
        file.write_all(&len.to_be_bytes())?;
        file.write_all(&0u32.to_be_bytes())?;
        let full_len = good_len + WAL_HEADER_BYTES + u64::from(len);
        file.set_len(full_len)?;
        assert!(matches!(storage.recover(), Err(e) if e.kind() == io::ErrorKind::InvalidData));
        assert_eq!(file.metadata()?.len(), full_len);
    }
    let file = OpenOptions::new().write(true).open(&storage.wal_path)?;
    file.set_len(good_len + WAL_HEADER_BYTES + 1)?;
    let recovered = storage.recover()?;
    assert_eq!(recovered.truncated_tail_bytes, WAL_HEADER_BYTES + 1);
    assert_eq!(recovered.entries.len(), 1);
    assert_eq!(file.metadata()?.len(), good_len);
    drop(file);
    drop(storage);
    fs::remove_dir_all(dir)
}

#[test]
fn rename_error_preserves_live_file_and_snapshot_wire_format() -> io::Result<()> {
    let dir = temp_dir("atomic");
    let storage = RaftStorage::open(&dir, true)?;
    let snapshot = StoredSnapshot {
        meta: SnapshotMeta::default(),
        data: Arc::new(vec![1, 2, 3]),
    };
    storage.save_snapshot(&snapshot)?;
    assert!(rename_atomic(&dir.join("missing"), &storage.snap_path, true).is_err());
    let wire = fs::read(&storage.snap_path)?;
    let legacy = bincode::serialize(&(&snapshot.meta, snapshot.data.as_ref())).unwrap();
    assert_eq!(
        decode_versioned_frame(&wire, SNAP_MAGIC, MAX_SNAPSHOT_BYTES)?,
        legacy
    );
    assert_eq!(storage.load_snapshot()?.unwrap(), snapshot);
    drop(storage);
    fs::remove_dir_all(dir)
}

#[cfg(windows)]
#[test]
fn wal_rename_error_reopens_writer_and_keeps_existing_entries() -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = temp_dir("wal-swap");
    let storage = RaftStorage::open(&dir, true)?;
    storage.append_wal(&[route_entry(1, 1, 1, "first")])?;
    let reader = OpenOptions::new()
        .read(true)
        .share_mode(1 | 2)
        .open(&storage.wal_path)?;
    assert!(storage.purge_wal(log_id(1, 1, 1), &[]).is_err());
    assert!(storage.wal_lock.lock().file.is_some());
    drop(reader);
    storage.append_wal(&[route_entry(1, 1, 2, "second")])?;
    assert_eq!(storage.recover()?.entries.len(), 2);
    drop(storage);
    fs::remove_dir_all(dir)
}
