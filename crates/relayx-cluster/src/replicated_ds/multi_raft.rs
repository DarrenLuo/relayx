//! Sharded Multi-Raft Durable Storage Engine (`MultiRaftDsEngine`).
//!
//! Runs `shard_count` independent `openraft 0.9` consensus groups, each backed by its own
//! isolated `fjall 2.11` LSM-Tree keyspace (`raft_log`, `raft_meta`, `records`, `time_index`,
//! `stream_meta`). Eliminates both single-Raft write bottlenecks and full-RAM index limits for
//! high-throughput `$q/` MQTT Queues and `$s/` MQTT Streams.

use super::lsm_store::{
    validate_stream_id, ShardDsCommand, ShardDsOutcome, ShardLsmLogStore, ShardLsmPartitions,
    ShardLsmStateMachine, ShardRaftTypeConfig,
};
use super::types::{ds_shard_for_stream, DsInputRecord, DsRecord, DEFAULT_DS_MAX_BATCH_RECORDS};
use crate::error::ClusterError;
use crate::raft::{raft_node_id, EmqxRaftNode};
use openraft::error::{InstallSnapshotError, RPCError, RaftError, Unreachable};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{Raft, ServerState, SnapshotPolicy};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Default maximum shards allowed per [`MultiRaftDsEngine`] instance (`64`).
pub const MAX_MULTI_RAFT_SHARDS: u16 = 64;

const SHARD_COMMIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-shard OpenRaft consensus & `fjall` LSM storage diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardRaftMetrics {
    /// Deterministic shard index (`0..shard_count`).
    pub shard_id: u16,
    /// Recognized Raft Leader node identifier for this shard, if elected.
    pub leader: Option<String>,
    /// Current Raft term of this shard's consensus group.
    pub term: u64,
    /// Highest committed / applied Raft log index for this shard.
    pub commit_index: u64,
    /// Persisted durable record count stored in this shard's `fjall` LSM.
    pub records: u64,
    /// Disk bytes currently consumed by this shard's `fjall` keyspace.
    pub disk_bytes: u64,
}

#[derive(Clone, Default)]
struct LocalShardNetworkFactory;

struct LocalShardNetwork;

impl RaftNetworkFactory<ShardRaftTypeConfig> for LocalShardNetworkFactory {
    type Network = LocalShardNetwork;

    async fn new_client(&mut self, _target: u64, _node: &EmqxRaftNode) -> Self::Network {
        LocalShardNetwork
    }
}

impl RaftNetwork<ShardRaftTypeConfig> for LocalShardNetwork {
    async fn append_entries(
        &mut self,
        _rpc: AppendEntriesRequest<ShardRaftTypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, EmqxRaftNode, RaftError<u64>>> {
        Err(RPCError::Unreachable(Unreachable::new(&io::Error::new(
            io::ErrorKind::NotConnected,
            "local shard network",
        ))))
    }

    async fn install_snapshot(
        &mut self,
        _rpc: InstallSnapshotRequest<ShardRaftTypeConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, EmqxRaftNode, RaftError<u64, InstallSnapshotError>>,
    > {
        Err(RPCError::Unreachable(Unreachable::new(&io::Error::new(
            io::ErrorKind::NotConnected,
            "local shard network",
        ))))
    }

    async fn vote(
        &mut self,
        _rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, EmqxRaftNode, RaftError<u64>>> {
        Err(RPCError::Unreachable(Unreachable::new(&io::Error::new(
            io::ErrorKind::NotConnected,
            "local shard network",
        ))))
    }
}

#[derive(Serialize, Deserialize, PartialEq)]
struct DsManifest {
    hash_version: u16,
    shard_count: u16,
}

fn verify_layout(dir: &Path, shard_count: u16) -> io::Result<()> {
    let expected = DsManifest {
        hash_version: 1,
        shard_count,
    };
    let path = dir.join("ds_manifest.json");
    let mismatch = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "incompatible DS layout at {} (expected hash version 1 and {shard_count} shards)",
                dir.display()
            ),
        )
    };
    let check_existing = || {
        // An exclusive creator may still be writing the small JSON document.
        // Only retry incomplete input, never an incompatible layout.
        let mut retries = 10;
        loop {
            match serde_json::from_slice::<DsManifest>(&fs::read(&path)?) {
                Ok(manifest) if manifest == expected => return Ok(()),
                Ok(_) => return Err(mismatch()),
                Err(e) if e.is_eof() && retries > 0 => {
                    retries -= 1;
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            }
        }
    };
    if path.try_exists()? {
        return check_existing();
    }

    // Legacy directories must be the exact contiguous set, not just the same count.
    let mut existing = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("shard-") && entry.file_type()?.is_dir() {
            existing.push(name);
        }
    }
    existing.sort();
    if !existing.is_empty()
        && existing
            .into_iter()
            .ne((0..shard_count).map(|i| format!("shard-{i:04}")))
    {
        return Err(mismatch());
    }

    // Atomically claim the final name even on volumes without hard links.
    let bytes = serde_json::to_vec(&expected)?;
    let mut file = match fs::File::create_new(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return check_existing(),
        Err(e) => return Err(e),
    };
    if let Err(e) = file.write_all(&bytes) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    file.sync_all()
}

struct ShardHandle {
    shard_id: u16,
    raft: Raft<ShardRaftTypeConfig>,
    parts: ShardLsmPartitions,
}

/// Multi-Raft sharded Durable Storage engine backed by independent `openraft 0.9` groups and
/// `fjall 2.11` LSM-Tree keyspaces.
pub struct MultiRaftDsEngine {
    node_id: String,
    raft_id: u64,
    data_dir: PathBuf,
    shards: Vec<ShardHandle>,
}

impl MultiRaftDsEngine {
    /// Open (or recover from disk) a `MultiRaftDsEngine` with `shard_count` independent OpenRaft
    /// consensus groups stored under `data_dir/shard-XXXX`.
    pub async fn open(
        node_id: impl Into<String>,
        shard_count: u16,
        data_dir: impl AsRef<Path>,
    ) -> Result<Arc<Self>, ClusterError> {
        Self::open_with_sync(node_id, shard_count, data_dir, true).await
    }

    /// Open the shard groups with the configured Raft journal flush policy.
    pub async fn open_with_sync(
        node_id: impl Into<String>,
        shard_count: u16,
        data_dir: impl AsRef<Path>,
        sync_writes: bool,
    ) -> Result<Arc<Self>, ClusterError> {
        let node_id = node_id.into();
        if node_id.trim().is_empty() {
            return Err(ClusterError::InvalidConfig(
                "MultiRaftDsEngine node_id cannot be empty".into(),
            ));
        }
        if shard_count == 0 || shard_count > MAX_MULTI_RAFT_SHARDS {
            return Err(ClusterError::InvalidConfig(format!(
                "shard_count {shard_count} must be in 1..={MAX_MULTI_RAFT_SHARDS}"
            )));
        }
        let data_dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&data_dir)?;
        verify_layout(&data_dir, shard_count)?;
        let raft_id = raft_node_id(&node_id);

        let mut handles = Vec::with_capacity(usize::from(shard_count));
        for sid in 0..shard_count {
            let shard_dir = data_dir.join(format!("shard-{sid:04}"));
            let nid = node_id.clone();
            handles.push(tokio::spawn(async move {
                open_single_shard(sid, nid, raft_id, shard_dir, sync_writes).await
            }));
        }

        let mut shards = Vec::with_capacity(usize::from(shard_count));
        for jh in handles {
            let shard = jh
                .await
                .map_err(|e| ClusterError::Storage(format!("shard boot join failed: {e}")))??;
            shards.push(shard);
        }
        shards.sort_by_key(|s| s.shard_id);

        Ok(Arc::new(Self {
            node_id,
            raft_id,
            data_dir,
            shards,
        }))
    }

    /// Return the root directory hosting this engine's per-shard `fjall` keyspaces.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Return the number of independent OpenRaft DS shards managed by this engine.
    #[inline]
    pub fn shard_count(&self) -> u16 {
        self.shards.len() as u16
    }

    /// Deterministically map `stream_id` to its owning shard (`0..shard_count`).
    #[inline]
    pub fn shard_for_stream(&self, stream_id: &str) -> u16 {
        ds_shard_for_stream(stream_id, self.shard_count())
    }

    /// Durably append a single payload at `ts_ms` through `stream_id`'s owning OpenRaft shard,
    /// returning the assigned strictly monotonic 1-based offset.
    pub async fn append(
        &self,
        stream_id: &str,
        payload: Vec<u8>,
        ts_ms: u64,
    ) -> Result<u64, ClusterError> {
        self.append_record(
            stream_id,
            DsInputRecord {
                topic: stream_id.to_string(),
                payload,
                qos: 1,
                retain: false,
                timestamp_ms: ts_ms,
                expiry_interval_secs: None,
            },
        )
        .await
    }

    /// Durably append a full [`DsInputRecord`] through `stream_id`'s owning OpenRaft shard.
    pub async fn append_record(
        &self,
        stream_id: &str,
        record: DsInputRecord,
    ) -> Result<u64, ClusterError> {
        validate_stream_id(stream_id)?;
        let shard = self.shard_ref(stream_id)?;
        let outcome = commit_shard_command(
            &shard.raft,
            ShardDsCommand::Append {
                stream_id: stream_id.to_string(),
                record,
            },
        )
        .await?;
        match outcome {
            ShardDsOutcome::Appended { last_offset, .. } => Ok(last_offset),
            other => Err(ClusterError::Operation(format!(
                "unexpected Multi-Raft outcome for Append: {other:?}"
            ))),
        }
    }

    /// Durably append a batch of records through `stream_id`'s owning OpenRaft shard.
    pub async fn append_batch(
        &self,
        stream_id: &str,
        records: Vec<DsInputRecord>,
    ) -> Result<(u64, u64), ClusterError> {
        validate_stream_id(stream_id)?;
        if records.is_empty() {
            return Ok((0, 0));
        }
        if records.len() > DEFAULT_DS_MAX_BATCH_RECORDS {
            return Err(ClusterError::InvalidConfig(format!(
                "Multi-Raft DS batch size {} exceeds max {DEFAULT_DS_MAX_BATCH_RECORDS}",
                records.len()
            )));
        }
        let shard = self.shard_ref(stream_id)?;
        let outcome = commit_shard_command(
            &shard.raft,
            ShardDsCommand::AppendBatch {
                stream_id: stream_id.to_string(),
                records,
            },
        )
        .await?;
        match outcome {
            ShardDsOutcome::Appended {
                first_offset,
                last_offset,
            } => Ok((first_offset, last_offset)),
            other => Err(ClusterError::Operation(format!(
                "unexpected Multi-Raft outcome for AppendBatch: {other:?}"
            ))),
        }
    }

    /// Direct `fjall` `O(log N + K)` disk range scan returning up to `limit` records with `seq >= start`.
    pub fn query_offset_range(
        &self,
        stream_id: &str,
        start: u64,
        limit: usize,
    ) -> Result<Vec<DsRecord>, ClusterError> {
        self.shard_ref(stream_id)?
            .parts
            .query_offset_range(stream_id, start, limit)
    }

    /// Direct `fjall` `O(log N + K)` disk time-index scan for `start_ms <= timestamp_ms <= end_ms`.
    pub fn query_time_range(
        &self,
        stream_id: &str,
        start_ms: u64,
        end_ms: u64,
        limit: usize,
    ) -> Result<Vec<DsRecord>, ClusterError> {
        self.shard_ref(stream_id)?
            .parts
            .query_time_range(stream_id, start_ms, end_ms, limit)
    }

    /// Durably prune all records in `stream_id` with `timestamp_ms < cutoff_ms` through the
    /// owning shard's OpenRaft group, returning the number of deleted records.
    pub async fn prune_before(
        &self,
        stream_id: &str,
        cutoff_ms: u64,
    ) -> Result<usize, ClusterError> {
        validate_stream_id(stream_id)?;
        let shard = self.shard_ref(stream_id)?;
        let outcome = commit_shard_command(
            &shard.raft,
            ShardDsCommand::PruneBefore {
                stream_id: stream_id.to_string(),
                cutoff_ms,
            },
        )
        .await?;
        match outcome {
            ShardDsOutcome::Pruned { removed } => Ok(removed),
            other => Err(ClusterError::Operation(format!(
                "unexpected Multi-Raft outcome for PruneBefore: {other:?}"
            ))),
        }
    }

    /// Durably advance a consumer offset cursor on `stream_id` via its owning OpenRaft shard.
    pub async fn ack_cursor(
        &self,
        stream_id: &str,
        consumer_id: &str,
        ack_seq: u64,
    ) -> Result<u64, ClusterError> {
        validate_stream_id(stream_id)?;
        let shard = self.shard_ref(stream_id)?;
        let outcome = commit_shard_command(
            &shard.raft,
            ShardDsCommand::AckCursor {
                stream_id: stream_id.to_string(),
                consumer_id: consumer_id.to_string(),
                ack_seq,
            },
        )
        .await?;
        match outcome {
            ShardDsOutcome::CursorAcked { ack_seq } => Ok(ack_seq),
            other => Err(ClusterError::Operation(format!(
                "unexpected Multi-Raft outcome for AckCursor: {other:?}"
            ))),
        }
    }

    /// Read the durable consumer offset cursor for `(stream_id, consumer_id)` directly from disk.
    pub fn read_cursor(&self, stream_id: &str, consumer_id: &str) -> Result<u64, ClusterError> {
        self.shard_ref(stream_id)?
            .parts
            .read_cursor(stream_id, consumer_id)
    }

    /// Collect OpenRaft consensus and `fjall` storage metrics across every shard (`0..shard_count`).
    pub fn shard_metrics(&self) -> Vec<ShardRaftMetrics> {
        self.shards
            .iter()
            .map(|s| {
                let m = s.raft.metrics().borrow().clone();
                let leader = m.current_leader.and_then(|lid| {
                    if lid == self.raft_id {
                        Some(self.node_id.clone())
                    } else {
                        m.membership_config
                            .membership()
                            .get_node(&lid)
                            .map(|n| n.node_id.clone())
                    }
                });
                ShardRaftMetrics {
                    shard_id: s.shard_id,
                    leader,
                    term: m.current_term,
                    commit_index: m.last_applied.map(|id| id.index).unwrap_or(0),
                    records: s.parts.record_count(),
                    disk_bytes: s.parts.disk_bytes(),
                }
            })
            .collect()
    }

    /// Flush all shards' `fjall` LSM keyspaces to durable disk storage.
    pub fn flush(&self) -> Result<(), ClusterError> {
        for shard in &self.shards {
            shard.parts.flush()?;
        }
        Ok(())
    }

    /// Gracefully shut down every shard's OpenRaft task and flush `fjall` journals cleanly.
    pub async fn shutdown(&self) {
        for shard in &self.shards {
            let _ = shard.raft.shutdown().await;
            let _ = shard.parts.flush();
        }
    }

    fn shard_ref(&self, stream_id: &str) -> Result<&ShardHandle, ClusterError> {
        let sid = usize::from(self.shard_for_stream(stream_id));
        self.shards
            .get(sid)
            .ok_or_else(|| ClusterError::Storage(format!("shard {sid} out of bounds")))
    }
}

async fn open_single_shard(
    shard_id: u16,
    node_id: String,
    raft_id: u64,
    shard_dir: PathBuf,
    sync_writes: bool,
) -> Result<ShardHandle, ClusterError> {
    let parts = ShardLsmPartitions::open(shard_id, &shard_dir, sync_writes)?;
    let replay_target = parts.persisted_replay_target()?;
    let log_store = ShardLsmLogStore::new(parts.clone());
    let sm = ShardLsmStateMachine::new(parts.clone());

    let cfg = openraft::Config {
        cluster_name: format!("relayx-ds-shard-{shard_id}"),
        heartbeat_interval: 40,
        election_timeout_min: 80,
        election_timeout_max: 160,
        max_payload_entries: 256,
        snapshot_policy: SnapshotPolicy::LogsSinceLast(2_000),
        max_in_snapshot_log_to_keep: 64,
        ..Default::default()
    }
    .validate()
    .map_err(|e| ClusterError::InvalidConfig(e.to_string()))?;

    let raft = Raft::new(
        raft_id,
        Arc::new(cfg),
        LocalShardNetworkFactory,
        log_store,
        sm,
    )
    .await
    .map_err(|e| ClusterError::Storage(format!("openraft shard {shard_id} start failed: {e}")))?;

    let initialized = raft
        .is_initialized()
        .await
        .map_err(|e| ClusterError::Storage(format!("shard {shard_id} init check failed: {e}")))?;
    if !initialized {
        let mut members = BTreeMap::new();
        members.insert(raft_id, EmqxRaftNode::new(node_id, String::new()));
        let _ = raft.initialize(members).await;
    } else if replay_target > 0 {
        let _ = raft
            .wait(Some(Duration::from_secs(5)))
            .metrics(
                |m| m.last_applied.map(|id| id.index).unwrap_or(0) >= replay_target,
                "shard-startup-replay",
            )
            .await;
    }

    let _ = raft.trigger().elect().await;
    let _ = raft
        .wait(Some(Duration::from_secs(5)))
        .metrics(|m| m.state == ServerState::Leader, "shard-leader-ready")
        .await;

    Ok(ShardHandle {
        shard_id,
        raft,
        parts,
    })
}

async fn commit_shard_command(
    raft: &Raft<ShardRaftTypeConfig>,
    cmd: ShardDsCommand,
) -> Result<ShardDsOutcome, ClusterError> {
    let resp = tokio::time::timeout(SHARD_COMMIT_TIMEOUT, raft.client_write(cmd))
        .await
        .map_err(|_| ClusterError::Timeout("Multi-Raft DS shard commit timed out".into()))?
        .map_err(|e| ClusterError::Operation(format!("Multi-Raft DS write failed: {e}")))?;
    Ok(resp.data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fresh_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "relayx-multiraft-ds-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn concurrent_manifest_creation_preserves_the_winning_layout() {
        let dir = fresh_dir("manifest-race");
        fs::create_dir_all(&dir).unwrap();
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|i| {
                    let count = 1 + i % 2;
                    let (dir, start) = (&dir, &start);
                    scope.spawn(move || {
                        start.wait();
                        (count, verify_layout(dir, count))
                    })
                })
                .collect();
            for worker in workers {
                let (count, result) = worker.join().unwrap();
                let manifest: DsManifest =
                    serde_json::from_slice(&fs::read(dir.join("ds_manifest.json")).unwrap())
                        .unwrap();
                if count == manifest.shard_count {
                    result.unwrap();
                } else {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                }
            }
        });
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn reject_manifest_mismatch_before_shard_start() {
        let dir = fresh_dir("manifest");
        fs::create_dir_all(dir.join("shard-0000")).unwrap();
        let rejected = || async {
            let err = MultiRaftDsEngine::open("node", 2, &dir)
                .await
                .err()
                .unwrap();
            assert!(matches!(err, ClusterError::Io(e) if e.kind() == io::ErrorKind::InvalidData));
            assert!(!dir.join("shard-0001").exists());
        };
        rejected().await;
        assert!(!dir.join("ds_manifest.json").exists());
        verify_layout(&dir, 1).unwrap();
        rejected().await;
        fs::write(
            dir.join("ds_manifest.json"),
            br#"{"hash_version":2,"shard_count":2}"#,
        )
        .unwrap();
        rejected().await;
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn startup_replays_committed_suffix_over_an_older_applied_batch() {
        use openraft::{storage::RaftStateMachine, RaftSnapshotBuilder};

        let dir = fresh_dir("committed-suffix");
        let engine = MultiRaftDsEngine::open("node", 1, &dir).await.unwrap();
        engine.append("s", vec![1], 10).await.unwrap();
        let parts = &engine.shards[0].parts;
        let mut sm = ShardLsmStateMachine::new(parts.clone());
        let earlier = sm.build_snapshot().await.unwrap();
        engine.append("s", vec![2], 20).await.unwrap();
        engine.ack_cursor("s", "reader", 2).await.unwrap();
        engine.shutdown().await;

        // Model loss of the latest unsynced apply batch while retaining the
        // synced log and commit watermark, including the consumer cursor.
        sm.install_snapshot(&earlier.meta, earlier.snapshot)
            .await
            .unwrap();
        assert!(parts.persisted_replay_target().unwrap() > earlier.meta.last_log_id.unwrap().index);
        assert_eq!(parts.record_count(), 1);
        assert_eq!(parts.read_cursor("s", "reader").unwrap(), 0);
        drop((sm, engine));

        let reopened = MultiRaftDsEngine::open("node", 1, &dir).await.unwrap();
        let records = reopened.query_time_range("s", 0, 30, 10).unwrap();
        assert_eq!(records.iter().map(|r| r.seq).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(reopened.read_cursor("s", "reader").unwrap(), 2);
        assert_eq!(reopened.append("s", vec![3], 30).await.unwrap(), 3);
        reopened.shutdown().await;
        drop(reopened);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn test_multi_raft_ds_sharded_append_range_prune_and_restart_recovery() {
        let dir = fresh_dir("restart");
        let engine = MultiRaftDsEngine::open("core-mr-1", 4, &dir).await.unwrap();
        assert_eq!(engine.shard_count(), 4);

        // Append records across 8 distinct streams hitting multiple independent Raft shards
        for s in 0..8 {
            let sid = format!("$s:sensor-group-{s}");
            for k in 0..5u64 {
                let off = engine
                    .append(
                        &sid,
                        format!("payload-{s}-{k}").into_bytes(),
                        10_000 + k * 1_000,
                    )
                    .await
                    .unwrap();
                assert_eq!(off, k + 1);
            }
            let acked = engine.ack_cursor(&sid, "grp-a", 3).await.unwrap();
            assert_eq!(acked, 3);
        }

        // Verify O(log N + K) offset range & time range queries directly on fjall disk partitions
        let off_recs = engine
            .query_offset_range("$s:sensor-group-2", 3, 10)
            .unwrap();
        assert_eq!(
            off_recs.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        let time_recs = engine
            .query_time_range("$s:sensor-group-2", 11_000, 13_000, 10)
            .unwrap();
        assert_eq!(
            time_recs.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![2, 3, 4]
        );

        // Verify independent shard metrics report elected leaders, terms, commits, records, disk bytes
        let metrics = engine.shard_metrics();
        assert_eq!(metrics.len(), 4);
        let total_recs: u64 = metrics.iter().map(|m| m.records).sum();
        assert_eq!(total_recs, 40);
        assert!(metrics
            .iter()
            .all(|m| m.leader.as_deref() == Some("core-mr-1")));
        assert!(metrics.iter().all(|m| m.term >= 1 && m.commit_index >= 1));

        // Prune records strictly older than 12_000ms on sensor-group-2 -> removes offsets 1 & 2
        let pruned = engine
            .prune_before("$s:sensor-group-2", 12_000)
            .await
            .unwrap();
        assert_eq!(pruned, 2);
        let remaining = engine
            .query_offset_range("$s:sensor-group-2", 1, 10)
            .unwrap();
        assert_eq!(
            remaining.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        let after_prune_time = engine
            .query_time_range("$s:sensor-group-2", 0, 11_999, 10)
            .unwrap();
        assert!(after_prune_time.is_empty());

        // Flush, shut down cleanly, and REOPEN from disk -> verify 100% restart durability across shards!
        engine.shutdown().await;
        drop(engine);

        let reopened = MultiRaftDsEngine::open("core-mr-1", 4, &dir).await.unwrap();
        let recovered_metrics = reopened.shard_metrics();
        let recovered_total: u64 = recovered_metrics.iter().map(|m| m.records).sum();
        assert_eq!(recovered_total, 38);
        assert_eq!(
            reopened.read_cursor("$s:sensor-group-2", "grp-a").unwrap(),
            3
        );
        let recovered_recs = reopened
            .query_offset_range("$s:sensor-group-2", 1, 10)
            .unwrap();
        assert_eq!(
            recovered_recs.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
        // Continuing appends after restart MUST preserve strictly monotonic offset (next = 6)
        let next_off = reopened
            .append("$s:sensor-group-2", b"post-restart".to_vec(), 20_000)
            .await
            .unwrap();
        assert_eq!(next_off, 6);

        reopened.shutdown().await;
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn replicated_ds_rejects_peers_and_replicants() {
        use crate::discovery::{DiscoveryStrategy, DnsRecordType};
        use crate::{ClusterConfig, ClusterEngine, ClusterOptions, NodeRole};
        for (role, seeds, voters, discovery) in [
            (NodeRole::Replicant, vec![], vec![], None),
            (NodeRole::Core, vec!["127.0.0.1:1234".into()], vec![], None),
            (
                NodeRole::Core,
                vec![],
                vec!["one".into(), "two".into()],
                None,
            ),
            (NodeRole::Core, vec![], vec!["other-core".into()], None),
            (
                NodeRole::Core,
                vec![],
                vec![],
                Some(DiscoveryStrategy::Dns {
                    name: "relayx-headless.default.svc.cluster.local".into(),
                    port: 5369,
                    record_type: DnsRecordType::A,
                    dns_server: None,
                }),
            ),
            (
                NodeRole::Core,
                vec![],
                vec![],
                Some(DiscoveryStrategy::Static {
                    seeds: vec!["127.0.0.1:5370".into()],
                }),
            ),
        ] {
            let eng = ClusterEngine::open_with_options(
                ClusterConfig {
                    enabled: true,
                    bind_addr: "127.0.0.1:0".into(),
                    role,
                    seeds,
                    ..Default::default()
                },
                ClusterOptions {
                    core_voters: voters,
                    discovery,
                    multi_raft_ds_dir: Some(fresh_dir("invalid-peers")),
                    ..Default::default()
                },
            )
            .unwrap();
            let (_tx, rx) = tokio::sync::watch::channel(false);
            let err = eng.start(rx).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains("single-Core local testing"));
            assert!(eng.multi_raft_ds().is_none());
        }

        // Explicitly setting shards = 0 disables Multi-Raft DS even on a Replicant.
        let disabled = ClusterEngine::open_with_options(
            ClusterConfig {
                enabled: true,
                bind_addr: "127.0.0.1:0".into(),
                role: NodeRole::Replicant,
                ..Default::default()
            },
            ClusterOptions {
                multi_raft_ds_dir: Some(fresh_dir("disabled-shards")),
                multi_raft_ds_shards: 0,
                ..Default::default()
            },
        )
        .unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let _ = disabled.start(rx).await.unwrap();
        assert!(disabled.multi_raft_ds().is_none());
        let _ = tx.send(true);
    }

    #[tokio::test]
    async fn test_cluster_engine_auto_opens_and_shuts_down_multi_raft_ds() {
        let dir = fresh_dir("engine-wire");
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let eng = crate::ClusterEngine::open_with_options(
            crate::ClusterConfig {
                enabled: true,
                node_id: "core-mr-wired".into(),
                role: crate::NodeRole::Core,
                bind_addr: addr.to_string(),
                advertise_addr: addr.to_string(),
                mqtt_addr: "127.0.0.1:27201".into(),
                seeds: vec![],
                heartbeat_interval_secs: 1,
                peer_timeout_secs: 5,
            },
            crate::ClusterOptions {
                multi_raft_ds_dir: Some(dir.clone()),
                multi_raft_ds_shards: 2,
                ..crate::ClusterOptions::default()
            },
        )
        .unwrap();
        let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let _ = eng.start(sd_rx).await.unwrap();

        let ds = eng.multi_raft_ds().expect("multi_raft_ds auto-opened");
        assert_eq!(ds.shard_count(), 2);
        let off = ds
            .append("$q:orders", b"hello".to_vec(), 5_000)
            .await
            .unwrap();
        assert_eq!(off, 1);
        assert_eq!(ds.shard_metrics().len(), 2);
        drop(ds);

        let _ = sd_tx.send(true);
        for _ in 0..40 {
            if eng.multi_raft_ds().is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(eng.multi_raft_ds().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
