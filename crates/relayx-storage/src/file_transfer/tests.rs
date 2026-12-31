use super::*;
use sha2::{Digest, Sha256};

fn temp_transfer_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "relayx_ft_{tag}_{}_{}",
        std::process::id(),
        now_epoch_ms()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn test_out_of_order_chunk_assembly_and_sha256_promotion() {
    let root = temp_transfer_dir("assemble");
    let mgr = FileTransferManager::new(FileTransferConfig {
        enabled: true,
        root_dir: root.clone(),
        max_file_size_bytes: 1024 * 1024,
        max_concurrent_transfers: 8,
        transfer_ttl_secs: 600,
    })
    .expect("create manager");

    let payload = b"Hello MQTT File Transfer World! Out-of-order chunks assemble cleanly.";
    let expected_sha = hex::encode(Sha256::digest(payload));

    let meta = FileTransferMeta {
        name: "firmware-v2.bin".to_string(),
        size: Some(payload.len() as u64),
        checksum_sha256: Some(expected_sha.to_uppercase()),
        client_id: Some("edge-gw-1".to_string()),
        ..Default::default()
    };
    mgr.init("fw_release_2026.bin", meta).expect("init");

    // Write chunks intentionally out of order
    let split = payload.len() / 2;
    mgr.write_chunk_for_client(
        "fw_release_2026.bin",
        split as u64,
        &payload[split..],
        Some("edge-gw-1"),
    )
    .expect("chunk 2");
    mgr.write_chunk_for_client(
        "fw_release_2026.bin",
        0,
        &payload[..split],
        Some("edge-gw-1"),
    )
    .expect("chunk 1");

    let info = mgr
        .finalize_for_client("fw_release_2026.bin", None, None, Some("edge-gw-1"))
        .expect("finalize");
    assert_eq!(info.size_bytes, payload.len() as u64);
    assert_eq!(info.sha256_hex, expected_sha);
    assert_eq!(fs::read(&info.path).expect("read completed"), payload);
    assert!(root
        .join("completed/fw_release_2026.bin.meta.json")
        .exists());
    assert_eq!(staging_file_count(&root), 0);

    let stats = mgr.status_snapshot();
    assert_eq!(stats.active_transfers, 0);
    assert_eq!(stats.completed_files, 1);
    assert_eq!(stats.failed_transfers, 0);
    assert_eq!(stats.bytes_written, payload.len() as u64);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_sha256_mismatch_size_bounds_and_cleanup() {
    let root = temp_transfer_dir("verify_fail");
    let mgr = FileTransferManager::new(FileTransferConfig {
        enabled: true,
        root_dir: root.clone(),
        max_file_size_bytes: 32,
        max_concurrent_transfers: 2,
        transfer_ttl_secs: 600,
    })
    .expect("create manager");

    mgr.init("bad_hash_file", FileTransferMeta::default())
        .expect("init");
    mgr.write_chunk("bad_hash_file", 0, b"payload-12345")
        .expect("chunk");

    // Oversized chunk rejected before writing past limit
    assert!(matches!(
        mgr.write_chunk("bad_hash_file", 25, b"0123456789"),
        Err(FileTransferError::FileTooLarge { max_bytes: 32, .. })
    ));

    // Wrong SHA-256 deletes staging file and never promotes to completed/
    let err = mgr
        .finalize(
            "bad_hash_file",
            Some(13),
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
        )
        .expect_err("must reject wrong sha256");
    assert!(matches!(err, FileTransferError::ChecksumMismatch { .. }));
    assert_eq!(staging_file_count(&root), 0);
    assert!(!root.join("completed/bad_hash_file").exists());

    // Size mismatch also rejects and cleans up
    mgr.init("bad_size_file", FileTransferMeta::default())
        .expect("init2");
    mgr.write_chunk("bad_size_file", 0, b"abc").expect("chunk2");
    assert!(matches!(
        mgr.finalize("bad_size_file", Some(99), None),
        Err(FileTransferError::SizeMismatch {
            expected: 99,
            actual: 3
        })
    ));

    let stats = mgr.status_snapshot();
    assert_eq!(stats.active_transfers, 0);
    assert_eq!(stats.completed_files, 0);
    assert_eq!(stats.failed_transfers, 2);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_path_traversal_rejection_concurrency_cap_and_ttl_reap() {
    let root = temp_transfer_dir("security_ttl");
    let mgr = FileTransferManager::new(FileTransferConfig {
        enabled: true,
        root_dir: root.clone(),
        max_file_size_bytes: 1024,
        max_concurrent_transfers: 2,
        transfer_ttl_secs: 10,
    })
    .expect("create manager");

    // Reject path traversal, trailing dots, Windows reserved device names, and illegal characters
    for bad_id in [
        "",
        ".",
        "..",
        "../secret",
        "..\\secret",
        "dir/file",
        "dir\\file",
        "C:evil.bin",
        ".hidden",
        "trailing.",
        "a..b",
        "CON",
        "con.bin",
        "NUL",
        "nul.txt",
        "PRN",
        "AUX",
        "COM1",
        "com9.dat",
        "LPT1",
        "lpt4.log",
        "null\0byte",
        "space name",
    ] {
        assert!(
            matches!(
                mgr.init(bad_id, FileTransferMeta::default()),
                Err(FileTransferError::InvalidFileId(_))
            ),
            "expected InvalidFileId for {bad_id:?}"
        );
    }

    // Enforce max_concurrent_transfers = 2
    mgr.init("job-1", FileTransferMeta::default()).expect("j1");
    mgr.init("job-2", FileTransferMeta::default()).expect("j2");
    assert!(matches!(
        mgr.init("job-3", FileTransferMeta::default()),
        Err(FileTransferError::TooManyConcurrent { max: 2 })
    ));
    assert_eq!(staging_file_count(&root), 2);

    // Advance virtual clock past transfer_ttl_secs (10s) and reap
    let future_ms = now_epoch_ms().saturating_add(15_000);
    assert_eq!(mgr.reap_expired_at(future_ms), 2);
    assert_eq!(staging_file_count(&root), 0);

    let stats = mgr.status_snapshot();
    assert_eq!(stats.active_transfers, 0);
    assert_eq!(stats.expired_reaped, 2);

    // Slots freed after reaping
    mgr.init("job-3", FileTransferMeta::default())
        .expect("j3 after reap");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_concurrent_finalize_and_reinit_isolated_staging_files() {
    use std::sync::Arc;

    let root = temp_transfer_dir("concurrent_reinit");
    let mgr = Arc::new(
        FileTransferManager::new(FileTransferConfig {
            enabled: true,
            root_dir: root.clone(),
            max_file_size_bytes: 2 * 1024 * 1024,
            max_concurrent_transfers: 4,
            transfer_ttl_secs: 600,
        })
        .expect("create manager"),
    );

    let payload_a = vec![b'A'; 256 * 1024];
    let sha_a = hex::encode(Sha256::digest(&payload_a));
    mgr.init("same_id", FileTransferMeta::default())
        .expect("init A");
    mgr.write_chunk("same_id", 0, &payload_a).expect("write A");

    let mgr_bg = Arc::clone(&mgr);
    let bg = std::thread::spawn(move || {
        for _ in 0..200 {
            if mgr_bg.init("same_id", FileTransferMeta::default()).is_ok() {
                let _ = mgr_bg.write_chunk("same_id", 0, b"B-new-upload");
                break;
            }
            std::thread::yield_now();
        }
    });

    let info = mgr
        .finalize("same_id", Some(payload_a.len() as u64), Some(&sha_a))
        .expect("finalize A must never be corrupted by concurrent re-init");
    assert_eq!(info.sha256_hex, sha_a);
    bg.join().expect("join");
    let _ = mgr.abort("same_id");
    assert_eq!(staging_file_count(&root), 0);

    let _ = fs::remove_dir_all(&root);
}

fn staging_file_count(root: &std::path::Path) -> usize {
    fs::read_dir(root.join("staging"))
        .map(|it| it.count())
        .unwrap_or(0)
}

#[test]
fn test_completed_hook_fires_on_success_only() {
    use parking_lot::Mutex;
    use std::sync::Arc;

    let root = temp_transfer_dir("hook");
    let mgr = Arc::new(
        FileTransferManager::new(FileTransferConfig {
            enabled: true,
            root_dir: root.clone(),
            max_file_size_bytes: 1024,
            max_concurrent_transfers: 1,
            transfer_ttl_secs: 600,
        })
        .expect("create manager"),
    );

    let seen: Arc<Mutex<Vec<CompletedFileInfo>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_cb = Arc::clone(&seen);
    let mgr_cb = Arc::clone(&mgr);
    mgr.set_completed_hook(Arc::new(move |info| {
        assert_eq!(mgr_cb.status_snapshot().active_transfers, 0);
        mgr_cb
            .init("reentrant_from_hook", FileTransferMeta::default())
            .expect("slot must already be released before invoking completed hook");
        mgr_cb.abort("reentrant_from_hook").expect("abort hook tmp");
        seen_cb.lock().push(info);
    }));

    // Failed finalize must NOT trigger hook
    mgr.init("bad_hook", FileTransferMeta::default())
        .expect("init bad");
    mgr.write_chunk("bad_hook", 0, b"data").expect("write bad");
    assert!(mgr.finalize("bad_hook", Some(99), None).is_err());
    assert!(seen.lock().is_empty());

    // Valid finalize fires hook with verified CompletedFileInfo after slot release
    let payload = b"hook-verified-artifact";
    let sha = hex::encode(Sha256::digest(payload));
    mgr.init("good_hook", FileTransferMeta::default())
        .expect("init good");
    mgr.write_chunk("good_hook", 0, payload)
        .expect("write good");
    let info = mgr
        .finalize("good_hook", Some(payload.len() as u64), Some(&sha))
        .expect("finalize good");
    {
        let items = seen.lock();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0], info);
    }

    mgr.clear_completed_hook();
    mgr.init("after_clear", FileTransferMeta::default())
        .expect("init after clear");
    mgr.write_chunk("after_clear", 0, b"ok").expect("write");
    mgr.finalize("after_clear", Some(2), None)
        .expect("finalize");
    assert_eq!(seen.lock().len(), 1);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn coverage_rejects_holes_and_merges_overlaps_and_retries() {
    let root = temp_transfer_dir("coverage");
    let mgr = FileTransferManager::new(FileTransferConfig {
        enabled: true,
        root_dir: root.clone(),
        ..Default::default()
    })
    .unwrap();
    mgr.init("hole", FileTransferMeta::default()).unwrap();
    mgr.write_chunk("hole", 2, b"cd").unwrap();
    mgr.write_chunk("hole", 2, b"cd").unwrap();
    assert!(matches!(
        mgr.finalize("hole", Some(4), None),
        Err(FileTransferError::Incomplete)
    ));
    mgr.init("merged", FileTransferMeta::default()).unwrap();
    mgr.write_chunk("merged", 4, b"ef").unwrap();
    mgr.write_chunk("merged", 0, b"ab").unwrap();
    mgr.write_chunk("merged", 1, b"bcde").unwrap();
    let info = mgr.finalize("merged", None, None).unwrap();
    assert_eq!(std::fs::read(info.path).unwrap(), b"abcdef");
    mgr.init("empty", FileTransferMeta::default()).unwrap();
    mgr.finalize("empty", Some(0), None).unwrap();
    mgr.init("implicit", FileTransferMeta::default()).unwrap();
    let info = mgr.finalize("implicit", None, None).unwrap();
    assert_eq!(fs::metadata(info.path).unwrap().len(), 0);
    mgr.init("missing", FileTransferMeta::default()).unwrap();
    assert!(matches!(
        mgr.finalize("missing", Some(1), None),
        Err(FileTransferError::SizeMismatch { .. })
    ));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn stale_reaper_candidate_cannot_remove_reinitialized_upload() {
    let root = temp_transfer_dir("stale-reap");
    let mgr = FileTransferManager::new(FileTransferConfig {
        enabled: true,
        root_dir: root.clone(),
        ..Default::default()
    })
    .unwrap();
    mgr.init("same", FileTransferMeta::default()).unwrap();
    let old_path = mgr.active.get("same").unwrap().lock().staging_path.clone();
    mgr.abort("same").unwrap();
    mgr.init("same", FileTransferMeta::default()).unwrap();
    assert!(!mgr.remove_and_cleanup("same", Some((u64::MAX, &old_path))));
    mgr.write_chunk("same", 0, b"second").unwrap();
    mgr.finalize("same", Some(6), None).unwrap();
    let _ = fs::remove_dir_all(root);
}

fn manager(tag: &str) -> FileTransferManager {
    FileTransferManager::new(FileTransferConfig {
        enabled: true,
        root_dir: temp_transfer_dir(tag),
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn startup_removes_only_stale_staging_and_sidecar_files() {
    let root = temp_transfer_dir("startup");
    for name in ["staging", "completed"] {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("old.1.meta.json.tmp"), b"stale").unwrap();
        fs::write(dir.join("keep.part"), b"data").unwrap();
    }
    fs::write(root.join("completed/keep.part.meta.json"), b"{}").unwrap();
    FileTransferManager::new(FileTransferConfig {
        enabled: true,
        root_dir: root.clone(),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(staging_file_count(&root), 0);
    assert!(!root.join("completed/old.1.meta.json.tmp").exists());
    assert!(root.join("completed/keep.part").exists());
    assert!(root.join("completed/keep.part.meta.json").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn mismatched_and_absent_owners_cannot_modify_transfers() {
    let mgr = manager("owners");
    for (owner, caller) in [(Some("a"), None), (Some("a"), Some("b")), (None, Some("a"))] {
        mgr.init(
            "file",
            FileTransferMeta {
                client_id: owner.map(str::to_owned),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(
            mgr.write_chunk_for_client("file", 0, b"x", caller),
            Err(FileTransferError::WrongOwner)
        ));
        assert!(matches!(
            mgr.finalize_for_client("file", None, None, caller),
            Err(FileTransferError::WrongOwner)
        ));
        mgr.finalize_for_client("file", Some(0), None, owner)
            .unwrap();
    }
    fs::remove_dir_all(&mgr.config.root_dir).unwrap();
}

#[test]
fn disjoint_range_and_overwrite_limits_are_enforced_before_io() {
    let mgr = FileTransferManager::new(FileTransferConfig {
        enabled: true,
        root_dir: temp_transfer_dir("fragments"),
        max_file_size_bytes: 10_000,
        ..Default::default()
    })
    .unwrap();
    mgr.init("data", Default::default()).unwrap();
    for i in 0..assembly::MAX_DISJOINT_RANGES {
        mgr.write_chunk("data", 2 * i as u64, b"x").unwrap();
    }
    assert!(matches!(
        mgr.write_chunk("data", 9000, b"x"),
        Err(FileTransferError::TooFragmented)
    ));
    mgr.write_chunk("data", 0, &[0; 10_000]).unwrap();
    mgr.write_chunk("data", 0, &[0; 5904]).unwrap();
    assert!(matches!(
        mgr.write_chunk("data", 0, b"x"),
        Err(FileTransferError::WriteLimitExceeded)
    ));
    let info = mgr.finalize("data", None, None).unwrap();
    assert_eq!(fs::read(info.path).unwrap(), vec![0; 10_000]);
    fs::remove_dir_all(&mgr.config.root_dir).unwrap();
}

#[test]
fn sidecar_failure_restores_previous_data_without_reporting_success() {
    let mgr = manager("sidecar");
    let dest = mgr.completed_path("data").unwrap();
    fs::write(&dest, b"previous").unwrap();
    fs::create_dir(mgr.completed_dir.join("data.meta.json")).unwrap();
    mgr.set_completed_hook(Arc::new(|_| panic!("unexpected completion")));
    mgr.init("data", Default::default()).unwrap();
    mgr.write_chunk("data", 0, b"next").unwrap();
    assert!(matches!(
        mgr.finalize("data", None, None),
        Err(FileTransferError::Io(_))
    ));
    assert_eq!(fs::read(dest).unwrap(), b"previous");
    assert_eq!(mgr.status_snapshot().completed_files, 0);
    assert_eq!(mgr.status_snapshot().failed_transfers, 1);
    assert_eq!(staging_file_count(&mgr.config.root_dir), 0);
    fs::remove_dir_all(&mgr.config.root_dir).unwrap();
}

#[test]
fn concurrent_finalizers_publish_matching_data_and_metadata() {
    let mgr = Arc::new(manager("race"));
    mgr.init("file", Default::default()).unwrap();
    mgr.write_chunk("file", 0, &[1; 65536]).unwrap();
    let other = Arc::clone(&mgr);
    let task = std::thread::spawn(move || other.finalize("file", Some(65536), None).unwrap());
    while mgr.active.contains_key("file") {
        if task.is_finished() {
            break;
        }
        std::thread::yield_now();
    }
    mgr.init("file", Default::default()).unwrap();
    mgr.write_chunk("file", 0, b"second").unwrap();
    let info = mgr.finalize("file", Some(6), None).unwrap();
    task.join().unwrap();
    let stored: CompletedFileInfo =
        serde_json::from_slice(&fs::read(mgr.completed_dir.join("file.meta.json")).unwrap())
            .unwrap();
    assert_eq!(stored, info);
    assert_eq!(fs::read(info.path).unwrap(), b"second");
    assert_eq!(mgr.status_snapshot().completed_files, 2);
    assert!(mgr.finalizers.is_empty());
    fs::remove_dir_all(&mgr.config.root_dir).unwrap();
}
