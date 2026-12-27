//! Production Multi-Core Raft Consensus built on **`openraft 0.9`** (`src/raft/`).
//!
//! Replaces hand-rolled election, replication, snapshotting, and joint-consensus code with
//! [`openraft::Raft`] wired onto:
//! - [`EmqxLogStore`] + [`EmqxStateMachine`] (`openraft` storage-v2 traits) backed by crash-safe
//!   CRC32 WAL/HardState/Snapshot persistence in [`crate::raft_storage::RaftStorage`]
//! - [`ClusterRaftNetworkFactory`] / [`ClusterRaftNetwork`] routing RPCs over the existing
//!   inter-node TCP/mTLS cluster transport
//! - [`CoreRaftHandle`] exposing clean synchronous diagnostics (`is_leader`, `leader_id`, `role`,
//!   `current_term`, `commit_index`, `voters`, `status`) and async linearizable operations
//!   (`propose`, `add_voter`, `remove_voter`, `shutdown`).

pub mod network;
pub mod state_machine;
pub mod store;
#[cfg(test)]
mod tests;
pub mod types;

pub use network::{ClusterRaftNetwork, ClusterRaftNetworkFactory};
pub use state_machine::CoreStateMachine;
pub use store::{
    ApplyCallback, EmqxLogStore, EmqxSnapshotBuilder, EmqxStateMachine, SharedCoreState,
    SnapshotCallback,
};
pub use types::{
    raft_node_id, ApplyOutcome, ClusterMember, CoreSnapshot, EmqxRaft, EmqxRaftNode,
    EmqxTypeConfig, OpenRaftRpcReq, OpenRaftRpcResp, RaftCommand, RaftConfig, RaftRole, RaftStatus,
};

use crate::error::ClusterError;
use crate::raft_storage::RaftStorage;
use openraft::error::{ChangeMembershipError, ClientWriteError, RaftError};
use openraft::{ChangeMembers, RaftNetworkFactory, ServerState};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;
use std::time::Duration;

/// High-level handle wrapping a running [`EmqxRaft`] instance together with its shared
/// [`CoreStateMachine`] and optional persistent [`RaftStorage`].
#[derive(Clone)]
pub struct CoreRaftHandle {
    node_id: String,
    raft_id: u64,
    raft: EmqxRaft,
    shared: Arc<SharedCoreState>,
    storage: Option<Arc<RaftStorage>>,
}

impl CoreRaftHandle {
    /// Start a live [`openraft::Raft`] instance from pre-opened storage and network factory.
    pub async fn start<N>(
        node_id: String,
        openraft_cfg: openraft::Config,
        network: N,
        log_store: EmqxLogStore,
        state_machine: EmqxStateMachine,
        shared: Arc<SharedCoreState>,
        storage: Option<Arc<RaftStorage>>,
    ) -> io::Result<Self>
    where
        N: RaftNetworkFactory<EmqxTypeConfig>,
    {
        let raft_id = raft_node_id(&node_id);
        let replay_target = log_store.persisted_replay_target();
        let cfg = openraft_cfg
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let raft = openraft::Raft::new(raft_id, Arc::new(cfg), network, log_store, state_machine)
            .await
            .map_err(|e| io::Error::other(format!("OpenRaft startup failed: {e}")))?;
        // Synchronize with RaftCore::do_main so initial recovered metrics (persisted term,
        // snapshot index, last applied, and voters) are published before `start()` returns.
        let _ = raft
            .is_initialized()
            .await
            .map_err(|e| io::Error::other(format!("OpenRaft startup sync failed: {e}")))?;
        if replay_target > 0 {
            let _ = raft
                .wait(Some(Duration::from_secs(5)))
                .metrics(
                    |m| m.last_applied.map(|id| id.index).unwrap_or(0) >= replay_target,
                    "startup-wal-replay",
                )
                .await;
        }
        Ok(Self {
            node_id,
            raft_id,
            raft,
            shared,
            storage,
        })
    }

    /// Initialize a pristine cluster if this node has not yet been initialized and is the
    /// deterministic bootstrap coordinator (`node_id == min(initial_voters)`).
    pub async fn maybe_bootstrap_cluster(
        &self,
        initial_voters: &[String],
        self_addr: &str,
        has_seeds: bool,
    ) -> io::Result<()> {
        let already_init = self
            .raft
            .is_initialized()
            .await
            .map_err(|e| io::Error::other(format!("OpenRaft is_initialized failed: {e}")))?;
        if already_init {
            return Ok(());
        }

        let mut voters: Vec<String> = initial_voters.to_vec();
        if !voters.iter().any(|v| v == &self.node_id) {
            voters.push(self.node_id.clone());
        }
        voters.sort();
        voters.dedup();

        // Single-node with external seeds waits to be added via dynamic membership instead of
        // forming an isolated 1-node split-brain cluster.
        if voters.len() == 1 && has_seeds {
            return Ok(());
        }
        let is_bootstrap_node = voters.first().is_some_and(|first| first == &self.node_id);
        if !is_bootstrap_node {
            return Ok(());
        }

        let members: BTreeMap<u64, EmqxRaftNode> = voters
            .into_iter()
            .map(|id| {
                let addr = if id == self.node_id {
                    self_addr.to_string()
                } else {
                    String::new()
                };
                (raft_node_id(&id), EmqxRaftNode::new(id, addr))
            })
            .collect();

        if let Err(err) = self.raft.initialize(members).await {
            // Safe to ignore `NotAllowed` if another peer already initialized us via AppendEntries
            tracing::debug!("OpenRaft initialize on {}: {}", self.node_id, err);
        }
        Ok(())
    }

    /// Underlying [`EmqxRaft`] instance for advanced control or diagnostics.
    pub fn inner(&self) -> &EmqxRaft {
        &self.raft
    }

    /// Shared live [`CoreStateMachine`] accessor.
    pub fn shared_state(&self) -> &Arc<SharedCoreState> {
        &self.shared
    }

    /// Return `true` when this Core node is currently the OpenRaft Leader.
    pub fn is_leader(&self) -> bool {
        self.raft.metrics().borrow().state == ServerState::Leader
    }

    /// Return the current Raft role (`Leader`, `Candidate`, or `Follower`).
    pub fn role(&self) -> RaftRole {
        RaftRole::from(self.raft.metrics().borrow().state)
    }

    /// Return the current Raft term observed by OpenRaft.
    pub fn current_term(&self) -> u64 {
        self.raft.metrics().borrow().current_term
    }

    /// Return the highest applied/committed Raft log index.
    pub fn commit_index(&self) -> u64 {
        self.raft
            .metrics()
            .borrow()
            .last_applied
            .map(|id| id.index)
            .unwrap_or(0)
    }

    /// Return the string `node_id` of the currently recognized Raft Leader, if any.
    pub fn leader_id(&self) -> Option<String> {
        let metrics = self.raft.metrics().borrow().clone();
        let lid = metrics.current_leader?;
        if lid == self.raft_id {
            return Some(self.node_id.clone());
        }
        metrics
            .membership_config
            .membership()
            .get_node(&lid)
            .map(|n| n.node_id.clone())
    }

    /// Return sorted string node identifiers of all current Raft voting members.
    pub fn voters(&self) -> Vec<String> {
        let metrics = self.raft.metrics().borrow().clone();
        let mem = metrics.membership_config.membership();
        let mut names: Vec<String> = mem
            .voter_ids()
            .filter_map(|id| {
                mem.get_node(&id)
                    .map(|n| n.node_id.clone())
                    .or_else(|| (id == self.raft_id).then(|| self.node_id.clone()))
            })
            .collect();
        names.sort();
        names
    }

    /// Build a JSON-serializable [`RaftStatus`] view compatible with `/api/v5/cluster/raft`.
    pub fn status(&self) -> RaftStatus {
        let m = self.raft.metrics().borrow().clone();
        let last_applied = m.last_applied.map(|id| id.index).unwrap_or(0);
        let last_log_index = m.last_log_index.unwrap_or(last_applied);
        let snapshot_last_index = m
            .snapshot
            .map(|id| id.index)
            .unwrap_or_else(|| self.shared.snapshot_index());
        let voters = self.voters();
        let (persisted_term, snapshot_index, wal_bytes) = match &self.storage {
            Some(st) => (st.persisted_term(), st.snapshot_index(), st.wal_bytes()),
            None => (m.current_term, snapshot_last_index, 0),
        };
        RaftStatus {
            node_id: self.node_id.clone(),
            role: RaftRole::from(m.state),
            term: m.current_term,
            leader_id: self.leader_id(),
            commit_index: last_applied,
            last_applied,
            last_log_index,
            snapshot_last_index,
            voters,
            persisted_term,
            snapshot_index,
            wal_bytes,
        }
    }

    /// Submit a linearizable command through OpenRaft consensus, waiting for quorum commit and apply.
    pub async fn propose(
        &self,
        cmd: RaftCommand,
        timeout: Duration,
    ) -> Result<(u64, ApplyOutcome), ClusterError> {
        let res = tokio::time::timeout(timeout, self.raft.client_write(cmd))
            .await
            .map_err(|_| ClusterError::Timeout("OpenRaft client_write timed out".into()))?;
        match res {
            Ok(resp) => Ok((resp.log_id.index, resp.data)),
            Err(err) => Err(map_client_write_error(err)),
        }
    }

    /// Pipeline a command into OpenRaft in FIFO order without waiting for remote follower ACKs.
    pub async fn propose_fire_and_forget(&self, cmd: RaftCommand) -> Result<(), ClusterError> {
        self.raft
            .client_write_ff(cmd)
            .await
            .map(|_| ())
            .map_err(|e| ClusterError::Operation(format!("OpenRaft fatal error: {e}")))
    }

    /// Dynamically add a Core voting member via OpenRaft §6 `add_learner` + `change_membership`.
    pub async fn add_voter(
        &self,
        node_id: String,
        cluster_addr: String,
        timeout: Duration,
    ) -> Result<u64, ClusterError> {
        if node_id.trim().is_empty() {
            return Err(ClusterError::InvalidConfig(
                "node_id cannot be empty".into(),
            ));
        }
        if !self.is_leader() {
            return Err(ClusterError::NotLeader {
                leader_hint: self.leader_id(),
            });
        }
        let nid = raft_node_id(&node_id);
        let node = EmqxRaftNode::new(node_id, cluster_addr);

        let learner_res = tokio::time::timeout(timeout, self.raft.add_learner(nid, node, true))
            .await
            .map_err(|_| ClusterError::Timeout("OpenRaft add_learner timed out".into()))?;
        if let Err(err) = learner_res {
            return Err(map_client_write_error(err));
        }

        let change = ChangeMembers::AddVoterIds(BTreeSet::from([nid]));
        let mem_res = tokio::time::timeout(timeout, self.raft.change_membership(change, false))
            .await
            .map_err(|_| ClusterError::Timeout("OpenRaft change_membership timed out".into()))?;
        match mem_res {
            Ok(resp) => Ok(resp.log_id.index),
            Err(err) => Err(map_client_write_error(err)),
        }
    }

    /// Dynamically remove a Core voting member via OpenRaft §6 `change_membership`.
    pub async fn remove_voter(
        &self,
        node_id: String,
        timeout: Duration,
    ) -> Result<u64, ClusterError> {
        if node_id.trim().is_empty() {
            return Err(ClusterError::InvalidConfig(
                "node_id cannot be empty".into(),
            ));
        }
        if !self.is_leader() {
            return Err(ClusterError::NotLeader {
                leader_hint: self.leader_id(),
            });
        }
        let current_voters = self.voters();
        if current_voters.len() <= 1 && current_voters.iter().any(|v| v == &node_id) {
            return Err(ClusterError::InvalidConfig(
                "cannot remove the last remaining Raft voter".into(),
            ));
        }
        let nid = raft_node_id(&node_id);
        let change = ChangeMembers::RemoveVoters(BTreeSet::from([nid]));
        let mem_res = tokio::time::timeout(timeout, self.raft.change_membership(change, false))
            .await
            .map_err(|_| ClusterError::Timeout("OpenRaft remove_voter timed out".into()))?;
        match mem_res {
            Ok(resp) => Ok(resp.log_id.index),
            Err(err) => Err(map_client_write_error(err)),
        }
    }

    /// Handle an inbound serialized [`OpenRaftRpcReq`] and return the serialized [`OpenRaftRpcResp`].
    pub async fn handle_rpc_payload(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let req = bincode::deserialize::<OpenRaftRpcReq>(payload).ok()?;
        let resp = match req {
            OpenRaftRpcReq::AppendEntries(rpc) => OpenRaftRpcResp::AppendEntries(
                self.raft
                    .append_entries(rpc)
                    .await
                    .map_err(|e| e.to_string()),
            ),
            OpenRaftRpcReq::Vote(rpc) => {
                OpenRaftRpcResp::Vote(self.raft.vote(rpc).await.map_err(|e| e.to_string()))
            }
            OpenRaftRpcReq::InstallSnapshot(rpc) => OpenRaftRpcResp::InstallSnapshot(
                self.raft
                    .install_snapshot(rpc)
                    .await
                    .map_err(|e| e.to_string()),
            ),
        };
        bincode::serialize(&resp).ok()
    }

    /// Pause local election campaigns and leader heartbeats (used on explicit `leave()`).
    pub fn pause_activity(&self) {
        self.raft.runtime_config().heartbeat(false);
        self.raft.runtime_config().elect(false);
    }

    /// Resume local election campaigns and leader heartbeats (used on re-`join()`).
    pub fn resume_activity(&self) {
        self.raft.runtime_config().heartbeat(true);
        self.raft.runtime_config().elect(true);
    }

    /// Gracefully shut down the underlying OpenRaft task and release storage handles.
    pub async fn shutdown(&self) {
        let _ = self.raft.shutdown().await;
    }
}

fn map_client_write_error(
    err: RaftError<u64, ClientWriteError<u64, EmqxRaftNode>>,
) -> ClusterError {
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
        RaftError::Fatal(fatal) => ClusterError::Operation(format!("OpenRaft fatal: {fatal}")),
    }
}
