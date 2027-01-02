//! Sharded Multi-Raft Durable Storage Engine (`MultiRaftDsEngine`).
//!
//! Runs `shard_count` independent `openraft 0.9` consensus groups, each backed by its own
//! isolated `fjall 2.11` LSM-Tree keyspace (`raft_log`, `raft_meta`, `records`, `time_index`,
//! `stream_meta`). Replicates across Core peers over [`ClusterEngine`]'s authenticated mTLS
//! transport via isolated `ShardRaftRpcReq`/`ShardRaftRpcResp` frames.

use super::lsm_store::{
    ShardInstallSnapshotErr, ShardLsmLogStore, ShardLsmPartitions, ShardLsmStateMachine,
    ShardRaftRpcReqPayload, ShardRaftRpcRespPayload, ShardRaftTypeConfig,
};
use super::shard_rpc::{
    validate_stream_id, ShardDsCommand, ShardDsOutcome, ShardDsQuery, ShardDsReadResult,
    ShardDsStreamSummary,
};
use super::types::{ds_shard_for_stream, DsInputRecord, DsRecord, DEFAULT_DS_MAX_BATCH_RECORDS};
use crate::engine::{ClusterEngine, MAX_CLUSTER_FRAME_SIZE};
use crate::error::ClusterError;
use crate::raft::{raft_node_id, EmqxRaftNode, RaftConfig};
use bincode::Options;
use openraft::error::{
    ChangeMembershipError, CheckIsLeaderError, ClientWriteError, InstallSnapshotError,
    NetworkError, RPCError, RaftError, RemoteError, Unreachable,
};
use openraft::network::{Backoff, RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{ChangeMembers, Raft, ServerState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// Default maximum shards allowed per [`MultiRaftDsEngine`] instance (`64`).
pub const MAX_MULTI_RAFT_SHARDS: u16 = 64;

const SHARD_COMMIT_TIMEOUT: Duration = Duration::from_secs(5);
const SHARD_SNAPSHOT_MAX_CHUNK_BYTES: u64 = 1024 * 1024;

/// Configuration for opening a [`MultiRaftDsEngine`] attached to a Core [`ClusterEngine`].
#[derive(Debug, Clone)]
pub struct MultiRaftDsConfig {
    /// Unique Core node identifier (e.g. `"core-1"`).
    pub node_id: String,
    /// Advertised inter-node cluster address stored in shard Raft membership metadata.
    pub advertise_addr: String,
    /// Number of independent OpenRaft shard groups (`1..=MAX_MULTI_RAFT_SHARDS`).
    pub shard_count: u16,
    /// Root directory hosting `ds_manifest.json` and `shard-XXXX` `fjall` keyspaces.
    pub data_dir: PathBuf,
    /// Initial Core Raft voting member node IDs for deterministic multi-Core bootstrap.
    pub initial_voters: Vec<String>,
    /// Whether this node is configured with external seeds or DNS discovery (prevents 1-node split-brain).
    pub has_external_peers: bool,
    /// Call `SyncData` on every Raft log/meta commit (default `true`).
    pub sync_writes: bool,
    /// OpenRaft heartbeat/election/snapshot parameters inherited from [`crate::ClusterOptions::raft`].
    pub raft_config: RaftConfig,
}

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
    /// Last log index covered by the most recent installed or built snapshot.
    pub snapshot_index: u64,
    /// Persisted durable record count stored in this shard's `fjall` LSM.
    pub records: u64,
    /// Disk bytes currently consumed by this shard's `fjall` keyspace.
    pub disk_bytes: u64,
}

#[derive(Clone)]
struct ClusterShardNetworkFactory {
    shard_id: u16,
    engine: Weak<ClusterEngine>,
}

struct ClusterShardNetwork {
    shard_id: u16,
    target_id: u64,
    engine: Weak<ClusterEngine>,
    target_name: String,
}

impl RaftNetworkFactory<ShardRaftTypeConfig> for ClusterShardNetworkFactory {
    type Network = ClusterShardNetwork;

    async fn new_client(&mut self, target: u64, node: &EmqxRaftNode) -> Self::Network {
        ClusterShardNetwork {
            shard_id: self.shard_id,
            target_id: target,
            engine: Weak::clone(&self.engine),
            target_name: node.node_id.clone(),
        }
    }
}

impl ClusterShardNetwork {
    async fn dispatch_rpc(
        &self,
        req: ShardRaftRpcReqPayload,
        option: RPCOption,
    ) -> io::Result<ShardRaftRpcRespPayload> {
        let Some(engine) = self.engine.upgrade() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "cluster engine unavailable",
            ));
        };
        let timeout = option
            .hard_ttl()
            .clamp(Duration::from_millis(250), Duration::from_secs(5));
        engine
            .send_shard_raft_rpc(&self.target_name, self.shard_id, req, timeout)
            .await
    }
}

fn map_shard_io_error<E: std::error::Error>(err: io::Error) -> RPCError<u64, EmqxRaftNode, E> {
    match err.kind() {
        io::ErrorKind::NotConnected | io::ErrorKind::Unsupported | io::ErrorKind::NotFound => {
            RPCError::Unreachable(Unreachable::new(&err))
        }
        _ => RPCError::Network(NetworkError::new(&err)),
    }
}

impl RaftNetwork<ShardRaftTypeConfig> for ClusterShardNetwork {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<ShardRaftTypeConfig>,
        option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, EmqxRaftNode, RaftError<u64>>> {
        match self
            .dispatch_rpc(ShardRaftRpcReqPayload::AppendEntries(rpc), option)
            .await
            .map_err(map_shard_io_error)?
        {
            ShardRaftRpcRespPayload::AppendEntries(Ok(resp)) => Ok(resp),
            ShardRaftRpcRespPayload::AppendEntries(Err(msg)) => {
                Err(RPCError::Network(NetworkError::new(&io::Error::other(msg))))
            }
            _ => Err(RPCError::Network(NetworkError::new(&io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected shard RPC response to AppendEntries",
            )))),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<ShardRaftTypeConfig>,
        option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, EmqxRaftNode, RaftError<u64, InstallSnapshotError>>,
    > {
        match self
            .dispatch_rpc(ShardRaftRpcReqPayload::InstallSnapshot(rpc), option)
            .await
            .map_err(map_shard_io_error)?
        {
            ShardRaftRpcRespPayload::InstallSnapshot(Ok(resp)) => Ok(resp),
            ShardRaftRpcRespPayload::InstallSnapshot(Err(
                ShardInstallSnapshotErr::SnapshotMismatch(mismatch),
            )) => Err(RPCError::RemoteError(RemoteError::new(
                self.target_id,
                RaftError::APIError(InstallSnapshotError::SnapshotMismatch(mismatch)),
            ))),
            ShardRaftRpcRespPayload::InstallSnapshot(Err(ShardInstallSnapshotErr::Other(msg))) => {
                Err(RPCError::Network(NetworkError::new(&io::Error::other(msg))))
            }
            _ => Err(RPCError::Network(NetworkError::new(&io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected shard RPC response to InstallSnapshot",
            )))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, EmqxRaftNode, RaftError<u64>>> {
        match self
            .dispatch_rpc(ShardRaftRpcReqPayload::Vote(rpc), option)
            .await
            .map_err(map_shard_io_error)?
        {
            ShardRaftRpcRespPayload::Vote(Ok(resp)) => Ok(resp),
            ShardRaftRpcRespPayload::Vote(Err(msg)) => {
                Err(RPCError::Network(NetworkError::new(&io::Error::other(msg))))
            }
            _ => Err(RPCError::Network(NetworkError::new(&io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected shard RPC response to Vote",
            )))),
        }
    }

    fn backoff(&self) -> Backoff {
        Backoff::new(std::iter::repeat(Duration::from_millis(50)))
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
    /// Open (or recover from disk) a standalone `MultiRaftDsEngine` with `shard_count` independent
    /// OpenRaft consensus groups stored under `data_dir/shard-XXXX`.
    pub async fn open(
        node_id: impl Into<String>,
        shard_count: u16,
        data_dir: impl AsRef<Path>,
    ) -> Result<Arc<Self>, ClusterError> {
        Self::open_with_sync(node_id, shard_count, data_dir, true).await
    }

    /// Open a standalone `MultiRaftDsEngine` with the configured Raft journal flush policy.
    pub async fn open_with_sync(
        node_id: impl Into<String>,
        shard_count: u16,
        data_dir: impl AsRef<Path>,
        sync_writes: bool,
    ) -> Result<Arc<Self>, ClusterError> {
        let cfg = MultiRaftDsConfig {
            node_id: node_id.into(),
            advertise_addr: String::new(),
            shard_count,
            data_dir: data_dir.as_ref().to_path_buf(),
            initial_voters: Vec::new(),
            has_external_peers: false,
            sync_writes,
            raft_config: RaftConfig::default(),
        };
        Self::open_for_cluster(cfg, Weak::new()).await
    }

    /// Open (or recover from disk) a cluster-attached `MultiRaftDsEngine` replicating shard Raft
    /// consensus over `engine`'s inter-node transport.
    pub async fn open_for_cluster(
        cfg: MultiRaftDsConfig,
        engine: Weak<ClusterEngine>,
    ) -> Result<Arc<Self>, ClusterError> {
        if cfg.node_id.trim().is_empty() {
            return Err(ClusterError::InvalidConfig(
                "MultiRaftDsEngine node_id cannot be empty".into(),
            ));
        }
        if cfg.shard_count == 0 || cfg.shard_count > MAX_MULTI_RAFT_SHARDS {
            return Err(ClusterError::InvalidConfig(format!(
                "shard_count {} must be in 1..={MAX_MULTI_RAFT_SHARDS}",
                cfg.shard_count
            )));
        }
        let dir_for_layout = cfg.data_dir.clone();
        let sc = cfg.shard_count;
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            fs::create_dir_all(&dir_for_layout)?;
            verify_layout(&dir_for_layout, sc)
        })
        .await
        .map_err(|e| ClusterError::Storage(format!("manifest check join failed: {e}")))??;

        let raft_id = raft_node_id(&cfg.node_id);
        let shared_cfg = Arc::new(cfg);

        let mut handles = Vec::with_capacity(usize::from(shared_cfg.shard_count));
        for sid in 0..shared_cfg.shard_count {
            let cfg_c = Arc::clone(&shared_cfg);
            let eng_c = Weak::clone(&engine);
            handles.push(tokio::spawn(async move {
                open_single_shard(sid, raft_id, cfg_c, eng_c).await
            }));
        }

        let mut shards = Vec::with_capacity(usize::from(shared_cfg.shard_count));
        let mut first_err: Option<ClusterError> = None;
        for jh in handles {
            match jh.await {
                Ok(Ok(shard)) => shards.push(shard),
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(ClusterError::Storage(format!(
                            "shard boot join failed: {err}"
                        )));
                    }
                }
            }
        }
        if let Some(err) = first_err {
            for shard in &shards {
                let _ = shard.raft.shutdown().await;
            }
            return Err(err);
        }
        shards.sort_by_key(|s| s.shard_id);

        Ok(Arc::new(Self {
            node_id: shared_cfg.node_id.clone(),
            raft_id,
            data_dir: shared_cfg.data_dir.clone(),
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

    /// Return the recognized leader node ID for `shard_id`, if any.
    pub fn shard_leader(&self, shard_id: u16) -> Option<String> {
        let shard = self.shards.get(usize::from(shard_id))?;
        let m = shard.raft.metrics().borrow().clone();
        let lid = m.current_leader?;
        if lid == self.raft_id {
            return Some(self.node_id.clone());
        }
        m.membership_config
            .membership()
            .get_node(&lid)
            .map(|n| n.node_id.clone())
    }

    /// Return `true` when this Core node currently leads `shard_id`.
    pub fn is_shard_leader(&self, shard_id: u16) -> bool {
        self.shards
            .get(usize::from(shard_id))
            .is_some_and(|s| s.raft.metrics().borrow().state == ServerState::Leader)
    }

    /// Return the OpenRaft numeric leader ID currently recognized for `shard_id`, if any.
    pub(crate) fn shard_leader_id(&self, shard_id: u16) -> Option<u64> {
        self.shards
            .get(usize::from(shard_id))
            .and_then(|s| s.raft.metrics().borrow().current_leader)
    }

    /// Resolve a shard member's string `node_id` from its OpenRaft numeric ID.
    pub(crate) fn shard_node_name(&self, shard_id: u16, nid: u64) -> Option<String> {
        if nid == self.raft_id {
            return Some(self.node_id.clone());
        }
        let shard = self.shards.get(usize::from(shard_id))?;
        shard
            .raft
            .metrics()
            .borrow()
            .membership_config
            .membership()
            .get_node(&nid)
            .map(|n| n.node_id.clone())
    }

    /// Remove this node from every shard it currently leads (used when removing self as a voter).
    pub(crate) async fn remove_self_from_led_shards(&self, timeout: Duration) {
        let mut futs = tokio::task::JoinSet::new();
        for shard in &self.shards {
            if shard.raft.metrics().borrow().state != ServerState::Leader {
                continue;
            }
            let raft = shard.raft.clone();
            let self_id = self.raft_id;
            let voters: BTreeSet<u64> = raft
                .metrics()
                .borrow()
                .membership_config
                .membership()
                .voter_ids()
                .collect();
            if voters.len() <= 1 || !voters.contains(&self_id) {
                continue;
            }
            futs.spawn(async move {
                let _ = tokio::time::timeout(
                    timeout,
                    raft.change_membership(
                        ChangeMembers::RemoveVoters(BTreeSet::from([self_id])),
                        false,
                    ),
                )
                .await;
            });
        }
        while futs.join_next().await.is_some() {}
    }

    /// Return sorted voting member node IDs for `shard_id`.
    pub fn shard_voters(&self, shard_id: u16) -> Vec<String> {
        let Some(shard) = self.shards.get(usize::from(shard_id)) else {
            return Vec::new();
        };
        let m = shard.raft.metrics().borrow().clone();
        let mem = m.membership_config.membership();
        let mut out: Vec<String> = mem
            .voter_ids()
            .filter_map(|id| {
                mem.get_node(&id)
                    .map(|n| n.node_id.clone())
                    .or_else(|| (id == self.raft_id).then(|| self.node_id.clone()))
            })
            .collect();
        out.sort();
        out
    }

    /// Return the OpenRaft numeric voter IDs currently configured on `shard_id`.
    pub(crate) fn shard_voter_ids(&self, shard_id: u16) -> BTreeSet<u64> {
        let Some(shard) = self.shards.get(usize::from(shard_id)) else {
            return BTreeSet::new();
        };
        shard
            .raft
            .metrics()
            .borrow()
            .membership_config
            .membership()
            .voter_ids()
            .collect()
    }

    /// Add `node_id` as learner and promote it to voter on `shard_id`.
    pub(crate) async fn add_shard_voter(
        &self,
        shard_id: u16,
        node_id: String,
        addr: String,
        timeout: Duration,
    ) -> Result<(), ClusterError> {
        let shard = self
            .shards
            .get(usize::from(shard_id))
            .ok_or_else(|| ClusterError::Storage(format!("shard {shard_id} out of bounds")))?;
        let tid = raft_node_id(&node_id);
        let deadline = tokio::time::Instant::now() + timeout;
        let rem = || {
            deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .max(Duration::from_millis(50))
        };
        tokio::time::timeout(
            rem(),
            shard
                .raft
                .add_learner(tid, EmqxRaftNode::new(node_id, addr), true),
        )
        .await
        .map_err(|_| ClusterError::Timeout(format!("shard {shard_id} add_learner timed out")))?
        .map_err(map_shard_write_error)?;

        tokio::time::timeout(
            rem(),
            shard
                .raft
                .change_membership(ChangeMembers::AddVoterIds(BTreeSet::from([tid])), false),
        )
        .await
        .map_err(|_| {
            ClusterError::Timeout(format!("shard {shard_id} change_membership timed out"))
        })?
        .map_err(map_shard_write_error)?;
        Ok(())
    }

    /// Remove voting member `tid` from `shard_id`.
    pub(crate) async fn remove_shard_voter_id(
        &self,
        shard_id: u16,
        tid: u64,
        timeout: Duration,
    ) -> Result<(), ClusterError> {
        let shard = self
            .shards
            .get(usize::from(shard_id))
            .ok_or_else(|| ClusterError::Storage(format!("shard {shard_id} out of bounds")))?;
        let voters = self.shard_voter_ids(shard_id);
        if !voters.contains(&tid) {
            return Ok(());
        }
        if voters.len() <= 1 {
            return Err(ClusterError::InvalidConfig(
                "cannot remove the last shard voter".into(),
            ));
        }
        tokio::time::timeout(
            timeout,
            shard
                .raft
                .change_membership(ChangeMembers::RemoveVoters(BTreeSet::from([tid])), false),
        )
        .await
        .map_err(|_| ClusterError::Timeout(format!("shard {shard_id} remove voter timed out")))?
        .map_err(map_shard_write_error)?;
        Ok(())
    }

    /// Wait up to `timeout` until every shard reflects `node_id` as present or absent in voters.
    pub(crate) async fn wait_for_voter_state(
        &self,
        node_id: &str,
        present: bool,
        timeout: Duration,
    ) -> Result<(), ClusterError> {
        let tid = raft_node_id(node_id);
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let converged = (0..self.shard_count())
                .all(|sid| self.shard_voter_ids(sid).contains(&tid) == present);
            if converged {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(ClusterError::Timeout(format!(
                    "timed out waiting for Multi-Raft DS shards to {} voter '{node_id}'",
                    if present { "add" } else { "remove" }
                )));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// Pause heartbeat and election timers across every shard (used during `leave()`).
    pub fn pause_activity(&self) {
        for shard in &self.shards {
            shard.raft.runtime_config().heartbeat(false);
            shard.raft.runtime_config().elect(false);
        }
    }

    /// Resume heartbeat and election timers across every shard (used during `try_join()`).
    pub fn resume_activity(&self) {
        for shard in &self.shards {
            shard.raft.runtime_config().heartbeat(true);
            shard.raft.runtime_config().elect(true);
        }
    }

    /// Decode and dispatch an inbound shard OpenRaft RPC payload.
    pub(crate) async fn handle_rpc_payload(
        &self,
        shard_id: u16,
        payload: &[u8],
        from_core: bool,
        local_meta_applied: (u64, u64),
    ) -> Result<Vec<u8>, String> {
        let shard = self
            .shards
            .get(usize::from(shard_id))
            .ok_or_else(|| format!("shard {shard_id} out of range"))?;
        let codec = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit((MAX_CLUSTER_FRAME_SIZE - 1024) as u64);
        let req: ShardRaftRpcReqPayload = codec
            .deserialize(payload)
            .map_err(|e| format!("invalid shard RPC payload: {e}"))?;
        let resp = match req {
            ShardRaftRpcReqPayload::AppendEntries(rpc) => ShardRaftRpcRespPayload::AppendEntries(
                shard
                    .raft
                    .append_entries(rpc)
                    .await
                    .map_err(|e| e.to_string()),
            ),
            ShardRaftRpcReqPayload::Vote(rpc) => {
                ShardRaftRpcRespPayload::Vote(shard.raft.vote(rpc).await.map_err(|e| e.to_string()))
            }
            ShardRaftRpcReqPayload::InstallSnapshot(rpc) => {
                ShardRaftRpcRespPayload::InstallSnapshot(
                    shard
                        .raft
                        .install_snapshot(rpc)
                        .await
                        .map_err(|err| match err {
                            RaftError::APIError(InstallSnapshotError::SnapshotMismatch(m)) => {
                                ShardInstallSnapshotErr::SnapshotMismatch(m)
                            }
                            other => ShardInstallSnapshotErr::Other(other.to_string()),
                        }),
                )
            }
            ShardRaftRpcReqPayload::SyncRemoveVoter {
                target_raft_id,
                meta_applied_term,
                meta_applied_index,
            } => ShardRaftRpcRespPayload::SyncRemoveVoter(
                self.handle_sync_remove_voter(
                    shard_id,
                    target_raft_id,
                    (meta_applied_term, meta_applied_index),
                    from_core,
                    local_meta_applied,
                )
                .await,
            ),
        };
        codec
            .serialize(&resp)
            .map_err(|e| format!("failed to encode shard RPC response: {e}"))
    }

    async fn handle_sync_remove_voter(
        &self,
        shard_id: u16,
        target_raft_id: u64,
        remote_meta_applied: (u64, u64),
        from_core: bool,
        local_meta_applied: (u64, u64),
    ) -> Result<(), String> {
        if !from_core {
            return Err("SyncRemoveVoter requires Core peer".into());
        }
        if target_raft_id != self.raft_id {
            return Err("SyncRemoveVoter target must match local shard leader".into());
        }
        if remote_meta_applied < local_meta_applied {
            return Err("stale metadata cursor for SyncRemoveVoter".into());
        }
        if !self.is_shard_leader(shard_id) {
            return Ok(());
        }
        self.remove_shard_voter_id(shard_id, target_raft_id, Duration::from_secs(3))
            .await
            .map_err(|e| e.to_string())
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

    /// Enforce OpenRaft quorum linearizability on `shard_id` before serving a leader read.
    pub async fn ensure_shard_linearizable(
        &self,
        shard_id: u16,
        timeout: Duration,
    ) -> Result<(), ClusterError> {
        let shard = self
            .shards
            .get(usize::from(shard_id))
            .ok_or_else(|| ClusterError::Storage(format!("shard {shard_id} out of bounds")))?;
        let res = tokio::time::timeout(timeout, shard.raft.ensure_linearizable())
            .await
            .map_err(|_| {
                ClusterError::Timeout(format!("shard {shard_id} linearizable read timed out"))
            })?;
        match res {
            Ok(_) => Ok(()),
            Err(RaftError::APIError(CheckIsLeaderError::ForwardToLeader(fwd))) => {
                Err(ClusterError::NotLeader {
                    leader_hint: fwd.leader_node.map(|n| n.node_id),
                })
            }
            Err(RaftError::APIError(CheckIsLeaderError::QuorumNotEnough(q))) => Err(
                ClusterError::Operation(format!("shard {shard_id} quorum unavailable: {q}")),
            ),
            Err(RaftError::Fatal(fatal)) => Err(ClusterError::Operation(format!(
                "Multi-Raft DS fatal: {fatal}"
            ))),
        }
    }

    /// Execute any [`ShardDsCommand`] on its owning shard's OpenRaft consensus group.
    pub async fn execute_command(
        &self,
        cmd: ShardDsCommand,
        timeout: Duration,
    ) -> Result<ShardDsOutcome, ClusterError> {
        validate_stream_id(cmd.stream_id())?;
        if let ShardDsCommand::AppendBatch { ref records, .. } = cmd {
            if records.is_empty() {
                return Ok(ShardDsOutcome::NoOp);
            }
            if records.len() > DEFAULT_DS_MAX_BATCH_RECORDS {
                return Err(ClusterError::InvalidConfig(format!(
                    "Multi-Raft DS batch size {} exceeds max {DEFAULT_DS_MAX_BATCH_RECORDS}",
                    records.len()
                )));
            }
        }
        let shard = self.shard_ref(cmd.stream_id())?;
        commit_shard_command_with_timeout(&shard.raft, cmd, timeout).await
    }

    /// Execute any [`ShardDsQuery`] on its owning shard, optionally enforcing Raft linearizability
    /// and offloading the `fjall` MVCC disk scan onto `tokio::task::spawn_blocking`.
    pub async fn execute_query(
        &self,
        query: ShardDsQuery,
        linearizable: bool,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<ShardDsReadResult, ClusterError> {
        validate_stream_id(query.stream_id())?;
        let shard = self.shard_ref(query.stream_id())?;
        if linearizable {
            self.ensure_shard_linearizable(shard.shard_id, timeout)
                .await?;
        }
        let parts = shard.parts.clone();
        tokio::task::spawn_blocking(move || match query {
            ShardDsQuery::ReadAfter {
                stream_id,
                after_seq,
                limit,
            } => match after_seq.checked_add(1) {
                Some(start) => parts
                    .query_offset_range_bounded(&stream_id, start, limit, max_bytes)
                    .map(ShardDsReadResult::Records),
                None => Ok(ShardDsReadResult::Records(Vec::new())),
            },
            ShardDsQuery::Latest { stream_id, limit } => parts
                .query_latest_bounded(&stream_id, limit, max_bytes)
                .map(ShardDsReadResult::Records),
            ShardDsQuery::TimeRange {
                stream_id,
                start_ms,
                end_ms,
                limit,
            } => parts
                .query_time_range_bounded(&stream_id, start_ms, end_ms, limit, max_bytes)
                .map(ShardDsReadResult::Records),
            ShardDsQuery::ReadCursor {
                stream_id,
                consumer_id,
            } => parts
                .read_cursor_opt(&stream_id, &consumer_id)
                .map(ShardDsReadResult::Cursor),
            ShardDsQuery::ListCursors { stream_id } => parts
                .list_cursors(&stream_id)
                .map(ShardDsReadResult::Cursors),
            ShardDsQuery::StreamSummary { stream_id } => parts
                .stream_summary(&stream_id)
                .map(ShardDsReadResult::Summary),
        })
        .await
        .map_err(|e| ClusterError::Storage(format!("shard query join failed: {e}")))?
    }

    /// Durably append a full [`DsInputRecord`] through `stream_id`'s owning OpenRaft shard.
    pub async fn append_record(
        &self,
        stream_id: &str,
        record: DsInputRecord,
    ) -> Result<u64, ClusterError> {
        let outcome = self
            .execute_command(
                ShardDsCommand::Append {
                    stream_id: stream_id.to_string(),
                    record,
                    max_records: None,
                    max_bytes: None,
                },
                SHARD_COMMIT_TIMEOUT,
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
        let outcome = self
            .execute_command(
                ShardDsCommand::AppendBatch {
                    stream_id: stream_id.to_string(),
                    records,
                    max_records: None,
                    max_bytes: None,
                },
                SHARD_COMMIT_TIMEOUT,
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
        let outcome = self
            .execute_command(
                ShardDsCommand::PruneBefore {
                    stream_id: stream_id.to_string(),
                    cutoff_ms,
                },
                SHARD_COMMIT_TIMEOUT,
            )
            .await?;
        match outcome {
            ShardDsOutcome::Pruned { removed } => Ok(removed),
            other => Err(ClusterError::Operation(format!(
                "unexpected Multi-Raft outcome for PruneBefore: {other:?}"
            ))),
        }
    }

    /// Durably enforce combined time/count/byte retention caps on `stream_id`.
    pub async fn prune_retention(
        &self,
        stream_id: &str,
        cutoff_ms: Option<u64>,
        max_records: Option<usize>,
        max_bytes: Option<usize>,
    ) -> Result<usize, ClusterError> {
        let outcome = self
            .execute_command(
                ShardDsCommand::PruneRetention {
                    stream_id: stream_id.to_string(),
                    cutoff_ms,
                    max_records,
                    max_bytes,
                },
                SHARD_COMMIT_TIMEOUT,
            )
            .await?;
        match outcome {
            ShardDsOutcome::Pruned { removed } => Ok(removed),
            other => Err(ClusterError::Operation(format!(
                "unexpected Multi-Raft outcome for PruneRetention: {other:?}"
            ))),
        }
    }

    /// Atomically delete all persisted records and metadata for `stream_id` on its owning shard.
    pub async fn delete_stream(&self, stream_id: &str) -> Result<usize, ClusterError> {
        let outcome = self
            .execute_command(
                ShardDsCommand::DeleteStream {
                    stream_id: stream_id.to_string(),
                },
                SHARD_COMMIT_TIMEOUT,
            )
            .await?;
        match outcome {
            ShardDsOutcome::StreamDeleted { removed } => Ok(removed),
            other => Err(ClusterError::Operation(format!(
                "unexpected Multi-Raft outcome for DeleteStream: {other:?}"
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
        let outcome = self
            .execute_command(
                ShardDsCommand::AckCursor {
                    stream_id: stream_id.to_string(),
                    consumer_id: consumer_id.to_string(),
                    ack_seq,
                    prune_acked: false,
                },
                SHARD_COMMIT_TIMEOUT,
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

    /// Paginated `spawn_blocking` read of unacked queue records + DLQ count for restart hydration.
    pub(crate) async fn hydrate_queue_snapshot(
        &self,
        ds_id: String,
        dlq_id: String,
        watermark_consumer: &'static str,
        max_len: usize,
    ) -> Result<(u64, Vec<DsRecord>, u64), ClusterError> {
        let q_parts = self.shard_ref(&ds_id)?.parts.clone();
        let dlq_parts = self.shard_ref(&dlq_id)?.parts.clone();
        tokio::task::spawn_blocking(move || {
            let watermark = q_parts.read_cursor(&ds_id, watermark_consumer).unwrap_or(0);
            let recs = match watermark.checked_add(1) {
                Some(start) => q_parts.query_offset_range_all(&ds_id, start, max_len)?,
                None => Vec::new(),
            };
            let dlq_count = dlq_parts
                .stream_summary(&dlq_id)
                .map(|s| s.next_seq.saturating_sub(1))
                .unwrap_or(0);
            Ok((watermark, recs, dlq_count))
        })
        .await
        .map_err(|e| ClusterError::Storage(format!("queue hydration join failed: {e}")))?
    }

    /// Fetch an atomic MVCC per-stream summary directly from the local shard disk partitions.
    pub fn stream_summary(&self, stream_id: &str) -> Result<ShardDsStreamSummary, ClusterError> {
        self.shard_ref(stream_id)?.parts.stream_summary(stream_id)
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
                    snapshot_index: m.snapshot.map(|id| id.index).unwrap_or(0),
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
            let parts = shard.parts.clone();
            let _ = tokio::task::spawn_blocking(move || parts.flush()).await;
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
    raft_id: u64,
    cfg: Arc<MultiRaftDsConfig>,
    engine: Weak<ClusterEngine>,
) -> Result<ShardHandle, ClusterError> {
    let shard_dir = cfg.data_dir.join(format!("shard-{shard_id:04}"));
    let sync_writes = cfg.sync_writes;
    let (parts, replay_target) = tokio::task::spawn_blocking(move || {
        let parts = ShardLsmPartitions::open(shard_id, &shard_dir, sync_writes)?;
        let replay_target = parts.persisted_replay_target()?;
        Ok::<_, ClusterError>((parts, replay_target))
    })
    .await
    .map_err(|e| ClusterError::Storage(format!("shard {shard_id} open join failed: {e}")))??;

    let log_store = ShardLsmLogStore::new(parts.clone());
    let sm = ShardLsmStateMachine::new(parts.clone());
    let mut openraft_cfg = cfg
        .raft_config
        .to_openraft_config(format!("relayx-ds-shard-{shard_id}"));
    openraft_cfg.snapshot_max_chunk_size = SHARD_SNAPSHOT_MAX_CHUNK_BYTES;
    let openraft_cfg = openraft_cfg
        .validate()
        .map_err(|e| ClusterError::InvalidConfig(e.to_string()))?;

    let net_factory = ClusterShardNetworkFactory { shard_id, engine };
    let raft = Raft::new(raft_id, Arc::new(openraft_cfg), net_factory, log_store, sm)
        .await
        .map_err(|e| {
            ClusterError::Storage(format!("openraft shard {shard_id} start failed: {e}"))
        })?;

    bootstrap_shard_raft(&raft, shard_id, &cfg, replay_target).await?;

    Ok(ShardHandle {
        shard_id,
        raft,
        parts,
    })
}

async fn bootstrap_shard_raft(
    raft: &Raft<ShardRaftTypeConfig>,
    shard_id: u16,
    cfg: &MultiRaftDsConfig,
    replay_target: u64,
) -> Result<(), ClusterError> {
    let mut voters = cfg.initial_voters.clone();
    if !voters.iter().any(|v| v == &cfg.node_id) {
        voters.push(cfg.node_id.clone());
    }
    voters.sort();
    voters.dedup();

    let initialized = raft
        .is_initialized()
        .await
        .map_err(|e| ClusterError::Storage(format!("shard {shard_id} init check failed: {e}")))?;
    if !initialized {
        let joining_solo = voters.len() == 1 && cfg.has_external_peers;
        let is_coordinator = voters.first().is_some_and(|first| first == &cfg.node_id);
        if !joining_solo && is_coordinator {
            let members: BTreeMap<u64, EmqxRaftNode> = voters
                .iter()
                .map(|id| {
                    let addr = if id == &cfg.node_id {
                        cfg.advertise_addr.clone()
                    } else {
                        String::new()
                    };
                    (raft_node_id(id), EmqxRaftNode::new(id.clone(), addr))
                })
                .collect();
            let _ = raft.initialize(members).await;
        }
    } else if replay_target > 0 {
        let _ = raft
            .wait(Some(Duration::from_secs(5)))
            .metrics(
                |m| m.last_applied.map(|id| id.index).unwrap_or(0) >= replay_target,
                "shard-startup-replay",
            )
            .await;
    }

    // Only block for immediate leadership in strictly single-node mode; multi-Core clusters
    // must return promptly so ClusterEngine::start can bind listeners and dial peers.
    let persisted_voters = raft
        .metrics()
        .borrow()
        .membership_config
        .membership()
        .voter_ids()
        .count();
    if voters.len() == 1 && !cfg.has_external_peers && persisted_voters <= 1 {
        let _ = raft.trigger().elect().await;
        let _ = raft
            .wait(Some(Duration::from_secs(5)))
            .metrics(|m| m.state == ServerState::Leader, "shard-leader-ready")
            .await;
    }
    Ok(())
}

async fn commit_shard_command_with_timeout(
    raft: &Raft<ShardRaftTypeConfig>,
    cmd: ShardDsCommand,
    timeout: Duration,
) -> Result<ShardDsOutcome, ClusterError> {
    let resp = tokio::time::timeout(timeout, raft.client_write(cmd))
        .await
        .map_err(|_| ClusterError::Timeout("Multi-Raft DS shard commit timed out".into()))?
        .map_err(map_shard_write_error)?;
    Ok(resp.data)
}

fn map_shard_write_error(err: RaftError<u64, ClientWriteError<u64, EmqxRaftNode>>) -> ClusterError {
    match err {
        RaftError::APIError(ClientWriteError::ForwardToLeader(fwd)) => ClusterError::NotLeader {
            leader_hint: fwd.leader_node.map(|n| n.node_id),
        },
        RaftError::APIError(ClientWriteError::ChangeMembershipError(
            ChangeMembershipError::InProgress(ip),
        )) => ClusterError::ConfChangeInProgress {
            pending_index: ip.membership_log_id.map(|id| id.index).unwrap_or(0),
        },
        RaftError::APIError(ClientWriteError::ChangeMembershipError(other)) => {
            ClusterError::InvalidConfig(other.to_string())
        }
        RaftError::Fatal(fatal) => ClusterError::Operation(format!("Multi-Raft DS fatal: {fatal}")),
    }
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

        let metrics = engine.shard_metrics();
        assert_eq!(metrics.len(), 4);
        assert_eq!(metrics.iter().map(|m| m.records).sum::<u64>(), 40);
        assert!(metrics
            .iter()
            .all(|m| m.leader.as_deref() == Some("core-mr-1")));
        assert!(metrics.iter().all(|m| m.term >= 1 && m.commit_index >= 1));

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
        assert!(engine
            .query_time_range("$s:sensor-group-2", 0, 11_999, 10)
            .unwrap()
            .is_empty());

        engine.shutdown().await;
        drop(engine);

        let reopened = MultiRaftDsEngine::open("core-mr-1", 4, &dir).await.unwrap();
        let recovered_metrics = reopened.shard_metrics();
        assert_eq!(recovered_metrics.iter().map(|m| m.records).sum::<u64>(), 38);
        assert_eq!(
            reopened.read_cursor("$s:sensor-group-2", "grp-a").unwrap(),
            3
        );
        assert_eq!(
            reopened
                .append("$s:sensor-group-2", b"post-restart".to_vec(), 20_000)
                .await
                .unwrap(),
            6
        );

        reopened.shutdown().await;
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn replicated_ds_rejects_replicants_and_allows_disabled_shards() {
        use crate::{ClusterConfig, ClusterEngine, ClusterOptions, NodeRole};

        let dir = fresh_dir("rep-reject");
        let eng = ClusterEngine::open_with_options(
            ClusterConfig {
                enabled: true,
                bind_addr: "127.0.0.1:0".into(),
                role: NodeRole::Replicant,
                ..Default::default()
            },
            ClusterOptions {
                multi_raft_ds_dir: Some(dir.clone()),
                multi_raft_ds_shards: 2,
                ..Default::default()
            },
        )
        .unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let err = eng.start(rx).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("Core nodes"));
        assert!(eng.multi_raft_ds().is_none());
        assert!(matches!(
            eng.enable_multi_raft_ds(2, &dir).await,
            Err(ClusterError::NotCoreNode)
        ));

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
