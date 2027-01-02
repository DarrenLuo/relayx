//! Enterprise cluster operations on [`ClusterEngine`]:
//! - Dynamic OpenRaft §6 voter membership (`add_raft_voter`, `remove_raft_voter`)
//! - Raft-replicated live configuration (`replicate_cluster_config`, `replicate_cluster_config_unset`)
//! - Automatic connection rebalance (`collect_cluster_loads`, `start_rebalance`)
//! - Linearizable OpenRaft command proposal and strict leader link lookup.

use super::{ClusterCallbacks, ClusterEngine, PeerLink};
use crate::bpapi::{required_capability_for_frame, CapabilityFlags};
use crate::error::ClusterError;
use crate::protocol::{ClusterFrame, NodeInfo, NodeRole, SessionTransfer};
use crate::raft::{ApplyOutcome, RaftCommand};
use crate::rebalance::{compute_rebalance_plan, NodeLoad, RebalanceConfig, RebalanceStatus};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const VOTER_CHANGE_TIMEOUT: Duration = Duration::from_secs(5);
const UNSET_UNSUPPORTED: &str = "peer does not support CLUSTER_CONFIG_UNSET";

impl ClusterEngine {
    /// Restore standalone overrides from disk. Clustered nodes recover through Raft.
    pub fn hydrate_standalone_cluster_config(&self, entries: BTreeMap<String, String>) {
        if self.config.enabled {
            return;
        }
        for (key, value) in entries {
            self.replicated_config.insert(key, value);
        }
    }

    /// Dynamically add a Core voting node via OpenRaft §6 (`add_learner` + `change_membership`).
    ///
    /// Rejects non-Core nodes ([`ClusterError::NotCoreNode`]), Follower Cores
    /// ([`ClusterError::NotLeader`]), and overlapping uncommitted membership changes
    /// ([`ClusterError::ConfChangeInProgress`]). Waits for quorum commit and returns the committed
    /// Raft log index.
    pub async fn add_raft_voter(
        self: &Arc<Self>,
        node_id: String,
        cluster_addr: String,
    ) -> Result<u64, ClusterError> {
        let Some(handle) = self.raft_handle() else {
            return Err(ClusterError::NotCoreNode);
        };
        if !handle.is_leader() {
            return Err(ClusterError::NotLeader {
                leader_hint: handle.leader_id(),
            });
        }

        self.register_dynamic_seed(&cluster_addr);
        if !self.links.contains_key(&node_id) && !cluster_addr.trim().is_empty() {
            let _ = self.dial_peer(&cluster_addr).await;
        }
        let idx = handle
            .add_voter(node_id.clone(), cluster_addr, VOTER_CHANGE_TIMEOUT)
            .await?;
        #[cfg(feature = "multi-raft-ds")]
        if let Some(ds) = self.multi_raft_ds() {
            self.shard_reconcile_notify.notify_one();
            let deadline = tokio::time::Instant::now() + VOTER_CHANGE_TIMEOUT;
            loop {
                let peer_lacks_cap = self.links.get(&node_id).is_some_and(|l| {
                    !l.negotiation
                        .negotiated_capabilities
                        .contains(CapabilityFlags::MULTI_RAFT_DS)
                });
                if peer_lacks_cap {
                    tracing::warn!(
                        node = %node_id,
                        "Added Core voter without MULTI_RAFT_DS capability; skipping shard voter sync"
                    );
                    break;
                }
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if ds
                    .wait_for_voter_state(&node_id, true, rem.min(Duration::from_millis(100)))
                    .await
                    .is_ok()
                {
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(ClusterError::Timeout(format!(
                        "timed out waiting for Multi-Raft DS shards to add voter '{node_id}'"
                    )));
                }
            }
        }
        Ok(idx)
    }

    /// Dynamically remove a Core voting node via OpenRaft §6 `change_membership`.
    ///
    /// Rejects non-Core nodes, Follower Cores, removing the last voter, and overlapping
    /// uncommitted membership changes. Waits for quorum commit and returns the committed index.
    pub async fn remove_raft_voter(self: &Arc<Self>, node_id: String) -> Result<u64, ClusterError> {
        let Some(handle) = self.raft_handle() else {
            return Err(ClusterError::NotCoreNode);
        };
        let idx = handle
            .remove_voter(node_id.clone(), VOTER_CHANGE_TIMEOUT)
            .await?;
        #[cfg(feature = "multi-raft-ds")]
        if let Some(ds) = self.multi_raft_ds() {
            if node_id == self.config.node_id {
                ds.remove_self_from_led_shards(VOTER_CHANGE_TIMEOUT).await;
            } else {
                self.shard_reconcile_notify.notify_one();
                ds.wait_for_voter_state(&node_id, false, VOTER_CHANGE_TIMEOUT)
                    .await?;
            }
        }
        Ok(idx)
    }

    /// Linearizably replicate a live cluster configuration key-value patch through Core Raft
    /// consensus and fan it out to all connected Replicants.
    ///
    /// Works transparently on the Core Leader (direct OpenRaft quorum commit), Follower Cores
    /// (single-hop forward to known leader), and Replicants (forwarded to Core).
    /// Returns the committed Raft log index on success (or `0` when clustering is disabled).
    pub async fn replicate_cluster_config(
        self: &Arc<Self>,
        patch: BTreeMap<String, String>,
    ) -> Result<u64, ClusterError> {
        if patch.is_empty() {
            return Ok(0);
        }
        if !self.config.enabled {
            for (k, v) in patch {
                self.replicated_config.insert(k, v);
            }
            return Ok(0);
        }
        if self.config.role == NodeRole::Core && self.is_raft_leader() {
            return self
                .commit_config_on_leader(RaftCommand::UpdateClusterConfig { patch })
                .await;
        }
        let resp = self
            .rpc_ds_write(
                |req_id| ClusterFrame::ConfigPatchReq { req_id, patch },
                VOTER_CHANGE_TIMEOUT,
            )
            .await?;
        config_rpc_result(resp)
    }

    /// Remove runtime overrides and return the committed Raft index, or zero for
    /// an empty request or standalone operation. Replicants can use a Core relay.
    /// A follower Core returns [`ClusterError::NotLeader`] to local callers.
    /// Upgrade Core voters before issuing unsets during a rolling upgrade.
    pub async fn replicate_cluster_config_unset(
        &self,
        keys: Vec<String>,
    ) -> Result<u64, ClusterError> {
        let mut keys: Vec<_> = keys
            .into_iter()
            .map(|key| key.trim().to_owned())
            .filter(|key| !key.is_empty())
            .collect();
        keys.sort_unstable();
        keys.dedup();
        if keys.is_empty() {
            return Ok(0);
        }
        if !self.config.enabled {
            for key in keys {
                self.replicated_config.remove(&key);
            }
            return Ok(0);
        }
        if self.config.role == NodeRole::Core {
            return self
                .commit_config_on_leader(RaftCommand::DeleteClusterConfigKeys { keys })
                .await;
        }
        let core = self
            .pick_core_link_with_cap(CapabilityFlags::CLUSTER_CONFIG_UNSET)
            .ok_or_else(|| {
                if self.pick_core_link().is_some() {
                    ClusterError::Operation(UNSET_UNSUPPORTED.into())
                } else {
                    ClusterError::Operation("no Core peer available for config unset".into())
                }
            })?;
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let frame = ClusterFrame::ConfigUnsetReq { req_id, keys };
        let resp = self
            .rpc_call(&core, req_id, frame, VOTER_CHANGE_TIMEOUT)
            .await
            .ok_or_else(|| ClusterError::Timeout("Core config unset RPC timed out".into()))?;
        config_rpc_result(resp)
    }

    /// Collect live connection and session loads across the local node and all connected peers.
    pub fn collect_cluster_loads(&self) -> Vec<NodeLoad> {
        let local_stats = self
            .get_callbacks()
            .map(|cb| cb.collect_local_stats())
            .unwrap_or_default();

        let mut loads = Vec::with_capacity(self.links.len() + 1);
        loads.push(NodeLoad {
            node_id: self.config.node_id.clone(),
            role: self.config.role,
            connections: local_stats.connections,
            sessions: local_stats.sessions,
            mqtt_addr: self.self_info.mqtt_addr.clone(),
            eligible: !self.eviction.is_evicting() && !self.left_cluster.load(Ordering::Acquire),
        });

        for link in self.links.iter() {
            let stats = link.value().stats.lock().clone();
            let info = &link.value().info;
            loads.push(NodeLoad {
                node_id: info.node_id.clone(),
                role: info.role,
                connections: stats.connections,
                sessions: stats.sessions,
                mqtt_addr: info.mqtt_addr.clone(),
                eligible: !link.value().closed.load(Ordering::Acquire),
            });
        }
        loads
    }

    /// Compute a cluster-wide rebalance plan from live node loads and execute all transfers
    /// where this node is an overloaded donor.
    pub async fn start_rebalance(
        self: &Arc<Self>,
        cfg: RebalanceConfig,
    ) -> Result<RebalanceStatus, ClusterError> {
        cfg.validate()?;
        let loads = self.collect_cluster_loads();
        let plan = compute_rebalance_plan(&loads, &cfg);
        self.rebalance
            .execute_local_donor_plan(plan, &self.config.node_id, &cfg, self)
            .await
    }

    pub(crate) fn callbacks_snapshot(&self) -> Option<Arc<dyn ClusterCallbacks>> {
        self.get_callbacks()
    }

    pub(crate) async fn send_evict_session_rpc(
        &self,
        target_node: &str,
        session: SessionTransfer,
        timeout: Duration,
    ) -> Result<ClusterFrame, ClusterError> {
        let Some(link) = self.links.get(target_node).map(|l| Arc::clone(l.value())) else {
            return Err(ClusterError::Operation(format!(
                "peer '{}' is not connected",
                target_node
            )));
        };
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        self.rpc_call(
            &link,
            req_id,
            ClusterFrame::EvictSessionReq { req_id, session },
            timeout,
        )
        .await
        .ok_or_else(|| ClusterError::Timeout(format!("EvictSessionReq to '{}'", target_node)))
    }

    pub(crate) async fn commit_raft_command(
        &self,
        command: RaftCommand,
        timeout: Duration,
    ) -> Result<ApplyOutcome, ClusterError> {
        let Some(handle) = self.raft_handle() else {
            return Err(ClusterError::NotCoreNode);
        };
        handle
            .propose(command, timeout)
            .await
            .map(|(_, outcome)| outcome)
    }

    pub(super) fn spawn_config_handler(
        self: &Arc<Self>,
        link: &Arc<PeerLink>,
        req_id: u64,
        frame: ClusterFrame,
    ) {
        if !link
            .negotiation
            .negotiated_capabilities
            .contains(required_capability_for_frame(&frame))
        {
            let _ = link
                .ctrl_tx
                .try_send(cfg_err_resp(req_id, UNSET_UNSUPPORTED.into()));
            return;
        }
        let eng = Arc::clone(self);
        let link_c = Arc::clone(link);
        self.spawn_general_rpc(
            link,
            || Some(cfg_err_resp(req_id, "cluster RPC overload".into())),
            async move {
                let resp = eng
                    .execute_or_forward_config(req_id, &link_c.info, frame)
                    .await;
                let _ = link_c.ctrl_tx.try_send(resp);
            },
        );
    }

    pub(super) fn pick_core_link(&self) -> Option<Arc<PeerLink>> {
        self.pick_core_link_with_cap(CapabilityFlags::empty())
    }

    pub(super) fn pick_core_link_with_cap(
        &self,
        required: CapabilityFlags,
    ) -> Option<Arc<PeerLink>> {
        self.links
            .iter()
            .find(|link| {
                link.info.role == NodeRole::Core
                    && link.negotiation.negotiated_capabilities.contains(required)
            })
            .map(|link| Arc::clone(link.value()))
    }

    pub(super) fn pick_strict_leader_link(
        &self,
        exclude_node: Option<&str>,
    ) -> Option<Arc<PeerLink>> {
        let leader_id = self.raft_handle()?.leader_id()?;
        if leader_id == self.config.node_id || exclude_node == Some(leader_id.as_str()) {
            return None;
        }
        self.links.get(&leader_id).map(|l| Arc::clone(l.value()))
    }

    async fn commit_config_on_leader(&self, cmd: RaftCommand) -> Result<u64, ClusterError> {
        let Some(handle) = self.raft_handle() else {
            return Err(ClusterError::NotLeader { leader_hint: None });
        };
        if !handle.is_leader() {
            return Err(ClusterError::NotLeader {
                leader_hint: handle.leader_id(),
            });
        }
        // AppendEntries cannot filter commands like a Replicant's rlog feed.
        // Reject the proposal if a connected voter cannot decode the command.
        let required = CapabilityFlags::CLUSTER_CONFIG_UNSET;
        if matches!(cmd, RaftCommand::DeleteClusterConfigKeys { .. })
            && handle
                .voters()
                .iter()
                .filter_map(|id| self.links.get(id))
                .any(|peer| !peer.negotiation.negotiated_capabilities.contains(required))
        {
            return Err(ClusterError::Operation(UNSET_UNSUPPORTED.into()));
        }
        let (index, _) = handle.propose(cmd, VOTER_CHANGE_TIMEOUT).await?;
        Ok(index)
    }

    async fn execute_or_forward_config(
        &self,
        req_id: u64,
        sender: &NodeInfo,
        mut frame: ClusterFrame,
    ) -> ClusterFrame {
        if self.is_raft_leader() {
            let result = match frame {
                ClusterFrame::ConfigPatchReq { patch, .. } => {
                    self.commit_config_on_leader(RaftCommand::UpdateClusterConfig { patch })
                        .await
                }
                ClusterFrame::ConfigUnsetReq { keys, .. } => {
                    self.replicate_cluster_config_unset(keys).await
                }
                _ => unreachable!(),
            };
            return match result {
                Ok(raft_index) => ClusterFrame::ConfigPatchResp {
                    req_id,
                    ok: true,
                    raft_index,
                    error: None,
                },
                Err(err) => cfg_err_resp(req_id, err.to_string()),
            };
        }
        if sender.role != NodeRole::Replicant {
            return cfg_err_resp(req_id, "no Raft leader available for config change".into());
        }
        let Some(leader_link) = self.pick_strict_leader_link(Some(sender.node_id.as_str())) else {
            return cfg_err_resp(req_id, "no Raft leader elected".into());
        };
        if !leader_link
            .negotiation
            .negotiated_capabilities
            .contains(required_capability_for_frame(&frame))
        {
            return cfg_err_resp(req_id, UNSET_UNSUPPORTED.into());
        }
        let fwd_req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        match &mut frame {
            ClusterFrame::ConfigPatchReq { req_id, .. }
            | ClusterFrame::ConfigUnsetReq { req_id, .. } => *req_id = fwd_req_id,
            _ => unreachable!(),
        }
        match self
            .rpc_call(&leader_link, fwd_req_id, frame, VOTER_CHANGE_TIMEOUT)
            .await
        {
            Some(ClusterFrame::ConfigPatchResp {
                ok,
                raft_index,
                error,
                ..
            }) => ClusterFrame::ConfigPatchResp {
                req_id,
                ok,
                raft_index,
                error,
            },
            _ => cfg_err_resp(req_id, "leader config RPC failed or timed out".into()),
        }
    }

    pub(super) fn register_dynamic_seed(&self, addr: &str) {
        let trimmed = addr.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut dyn_seeds = self.dynamic_seeds.write();
        if !dyn_seeds.iter().any(|s| s == trimmed) {
            dyn_seeds.push(trimmed.to_string());
        }
    }
}

fn config_rpc_result(resp: ClusterFrame) -> Result<u64, ClusterError> {
    match resp {
        ClusterFrame::ConfigPatchResp {
            ok: true,
            raft_index,
            ..
        } => Ok(raft_index),
        ClusterFrame::ConfigPatchResp { error, .. } => {
            Err(ClusterError::Operation(error.unwrap_or_else(|| {
                "remote Core config change rejected".into()
            })))
        }
        _ => unreachable!("config RPCs require a ConfigPatchResp"),
    }
}

fn cfg_err_resp(req_id: u64, message: String) -> ClusterFrame {
    ClusterFrame::ConfigPatchResp {
        req_id,
        ok: false,
        raft_index: 0,
        error: Some(message),
    }
}
