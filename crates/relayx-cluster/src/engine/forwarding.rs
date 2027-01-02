//! Hot-path subscribe/publish forwarding, global client ownership, Session Takeover, and RouteSyncer.

use super::replication::op_to_rlog;
use super::{ClusterEngine, PeerLink, PendingRpc, RpcResponseKind};
use crate::protocol::{
    ClusterFrame, ForwardedMessage, NodeRole, RlogEntry, RouteOp, SessionTransfer,
};
use crate::raft::{ApplyOutcome, RaftCommand};
use crate::transport::EnqueueOutcome;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};

impl RpcResponseKind {
    fn for_request(frame: &ClusterFrame) -> Self {
        match frame {
            ClusterFrame::RegisterClientReq { .. } => Self::RegisterClient,
            ClusterFrame::TakeoverReq { .. } => Self::Takeover,
            ClusterFrame::KickClientReq { .. } => Self::KickClient,
            ClusterFrame::EvictSessionReq { .. } => Self::EvictSession,
            ClusterFrame::RaftRpcReq { .. } => Self::Raft,
            ClusterFrame::ShardRaftRpcReq { shard_id, .. } => Self::ShardRaft(*shard_id),
            ClusterFrame::ShardDsWriteReq { .. } => Self::ShardDsWrite,
            ClusterFrame::ShardDsReadReq { .. } => Self::ShardDsRead,
            ClusterFrame::DsAppendReq { .. } | ClusterFrame::DsAckReq { .. } => Self::DsWrite,
            ClusterFrame::DsReadReq { .. } | ClusterFrame::DsTimeRangeReq { .. } => Self::DsRead,
            ClusterFrame::ConfigPatchReq { .. } | ClusterFrame::ConfigUnsetReq { .. } => {
                Self::ConfigPatch
            }
            _ => unreachable!("rpc_call requires a request frame"),
        }
    }

    fn matches(&self, frame: &ClusterFrame) -> bool {
        match (self, frame) {
            (Self::RegisterClient, ClusterFrame::RegisterClientResp { .. })
            | (Self::Takeover, ClusterFrame::TakeoverResp { .. })
            | (Self::KickClient, ClusterFrame::KickClientResp { .. })
            | (Self::EvictSession, ClusterFrame::EvictSessionResp { .. })
            | (Self::Raft, ClusterFrame::RaftRpcResp { .. })
            | (Self::ShardDsWrite, ClusterFrame::ShardDsWriteResp { .. })
            | (Self::ShardDsRead, ClusterFrame::ShardDsReadResp { .. })
            | (Self::DsWrite, ClusterFrame::DsWriteResp { .. })
            | (Self::DsRead, ClusterFrame::DsReadResp { .. })
            | (Self::ConfigPatch, ClusterFrame::ConfigPatchResp { .. }) => true,
            (Self::ShardRaft(expected), ClusterFrame::ShardRaftRpcResp { shard_id, .. }) => {
                expected == shard_id
            }
            _ => false,
        }
    }
}

impl PeerLink {
    pub(super) fn complete_rpc(&self, req_id: u64, frame: ClusterFrame) {
        if let Some((_, pending)) = self
            .pending_rpcs
            .remove_if(&req_id, |_, p| p.expected.matches(&frame))
        {
            let _ = pending.tx.send(frame);
        } else if self.pending_rpcs.contains_key(&req_id) {
            tracing::warn!(peer = %self.info.node_id, req_id, "Ignoring mismatched RPC response");
        }
    }
}

struct PendingRpcGuard<'a> {
    link: &'a PeerLink,
    req_id: u64,
}

impl Drop for PendingRpcGuard<'_> {
    fn drop(&mut self) {
        self.link.pending_rpcs.remove(&self.req_id);
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone)]
enum RouteKey {
    Regular(String),
    Shared(String, String),
}

impl RouteKey {
    fn split(op: RouteOp) -> (Self, bool) {
        match op {
            RouteOp::AddRoute { filter } => (Self::Regular(filter), true),
            RouteOp::DelRoute { filter } => (Self::Regular(filter), false),
            RouteOp::AddShared { group, filter } => (Self::Shared(group, filter), true),
            RouteOp::DelShared { group, filter } => (Self::Shared(group, filter), false),
        }
    }

    fn into_op(self, add: bool) -> RouteOp {
        match (self, add) {
            (Self::Regular(filter), true) => RouteOp::AddRoute { filter },
            (Self::Regular(filter), false) => RouteOp::DelRoute { filter },
            (Self::Shared(group, filter), true) => RouteOp::AddShared { group, filter },
            (Self::Shared(group, filter), false) => RouteOp::DelShared { group, filter },
        }
    }
}

impl ClusterEngine {
    fn enqueue_route(&self, op: RouteOp) {
        if let Err(mpsc::error::TrySendError::Full(_)) = self.route_sync_tx.try_send(op) {
            self.route_resync_needed.store(true, Ordering::Release);
            self.route_resync_wake.notify_one();
        }
    }

    /// Notify cluster engine when a local client subscribes to `raw_filter`.
    #[inline]
    pub fn on_local_subscribe(&self, raw_filter: &str) {
        if !self.config.enabled {
            return;
        }
        if let Some(op) = self.routes.on_local_subscribe(raw_filter) {
            self.enqueue_route(op);
        }
    }

    /// Notify cluster engine when a local client unsubscribes from `raw_filter`.
    #[inline]
    pub fn on_local_unsubscribe(&self, raw_filter: &str) {
        if !self.config.enabled {
            return;
        }
        if let Some(op) = self.routes.on_local_unsubscribe(raw_filter) {
            self.enqueue_route(op);
        }
    }

    /// Forward a locally published message to all matching remote nodes
    /// (zero overhead ~1ns when single-node or no remote routes exist).
    ///
    /// Uses topic-hashed 4-channel sharded peer pool with QoS 1/2 burst backpressure buffering
    /// so cross-node bursts never drop QoS 1/2 messages.
    #[inline]
    pub fn forward_publish(&self, msg: &ForwardedMessage) {
        if !self.config.enabled || !self.routes.has_remote_routes() {
            return;
        }
        self.forward_with_local_shared(msg, Vec::new(), |_, _| {});
    }

    /// Dispatch regular remote routes and select exactly one node per matching
    /// shared group. The caller delivers local winners using the original message.
    pub fn forward_with_local_shared(
        &self,
        msg: &ForwardedMessage,
        local: Vec<(String, String)>,
        mut deliver_local: impl FnMut(&str, &str),
    ) {
        let matched = self.routes.match_with_local_shared(&msg.topic, local);
        for node_id in &matched.target_nodes {
            if let Some(link) = self.links.get(node_id) {
                let _ = link.pool.enqueue_sync(msg.clone());
            }
        }

        if !matched.shared_groups.is_empty() {
            let strategy = self.shared_dispatch_strategy();
            for (group, filter, nodes) in matched.shared_groups {
                if let Some(target_node) = self.routes.pick_shared_node_with_strategy(
                    strategy,
                    &group,
                    &filter,
                    &msg.topic,
                    msg.sender_client_id.as_deref(),
                    &nodes,
                ) {
                    if target_node == self.config.node_id {
                        deliver_local(&group, &filter);
                    } else if let Some(link) = self.links.get(&target_node) {
                        let frame = ClusterFrame::SharedForward {
                            group,
                            filter,
                            msg: msg.clone(),
                        };
                        let _ = link.pool.enqueue_shared(frame);
                    }
                }
            }
        }
    }

    /// Async backpressure-aware cross-node forwarder for QoS 1/2 producers.
    /// Awaits per-shard flow-control space when a remote peer's QoS 1/2 window is saturated.
    pub async fn forward_publish_async(&self, msg: &ForwardedMessage) -> EnqueueOutcome {
        if !self.config.enabled || !self.routes.has_remote_routes() {
            return EnqueueOutcome::Enqueued;
        }
        let Some(matched) = self.routes.match_remote(&msg.topic) else {
            return EnqueueOutcome::Enqueued;
        };

        // Snapshot target Arc<PeerLink>s BEFORE awaiting so no DashMap lock crosses `.await`.
        let target_links: Vec<Arc<PeerLink>> = matched
            .target_nodes
            .iter()
            .filter_map(|nid| self.links.get(nid).map(|l| Arc::clone(l.value())))
            .collect();

        let mut worst = EnqueueOutcome::Enqueued;
        for link in target_links {
            let out = link.pool.enqueue_async(msg.clone()).await;
            if out == EnqueueOutcome::Dropped {
                worst = EnqueueOutcome::Dropped;
            }
        }

        if !matched.shared_groups.is_empty() {
            let strategy = self.shared_dispatch_strategy();
            let shared_targets: Vec<(Arc<PeerLink>, String, String)> = matched
                .shared_groups
                .into_iter()
                .filter_map(|(group, filter, nodes)| {
                    let nid = self.routes.pick_shared_node_with_strategy(
                        strategy,
                        &group,
                        &filter,
                        &msg.topic,
                        msg.sender_client_id.as_deref(),
                        &nodes,
                    )?;
                    let link = self.links.get(&nid).map(|l| Arc::clone(l.value()))?;
                    Some((link, group, filter))
                })
                .collect();

            for (link, group, filter) in shared_targets {
                let frame = ClusterFrame::SharedForward {
                    group,
                    filter,
                    msg: msg.clone(),
                };
                if link.pool.enqueue_shared(frame) == EnqueueOutcome::Dropped {
                    worst = EnqueueOutcome::Dropped;
                }
            }
        }
        worst
    }

    /// Claim global ownership of `client_id` on Core, and if owned by a remote node, execute
    /// cross-node 2-phase Session Takeover (`0x8E`) returning the transferred session state.
    pub async fn claim_and_takeover_client(
        &self,
        client_id: &str,
        clean_start: bool,
    ) -> Option<SessionTransfer> {
        if !self.config.enabled {
            return None;
        }

        let previous_owner = if self.config.role == NodeRole::Core {
            self.register_client_on_core(client_id.to_string(), self.config.node_id.clone())
                .await
                .filter(|n| n != &self.config.node_id)
        } else {
            let core = self.pick_core_link()?;
            let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
            match self
                .rpc_call(
                    &core,
                    req_id,
                    ClusterFrame::RegisterClientReq {
                        req_id,
                        client_id: client_id.to_string(),
                        node_id: self.config.node_id.clone(),
                    },
                    Duration::from_secs(2),
                )
                .await
            {
                Some(ClusterFrame::RegisterClientResp { previous_owner, .. }) => {
                    previous_owner.filter(|n| n != &self.config.node_id)
                }
                _ => None,
            }
        };

        let old_node = previous_owner?;
        let old_link = self.links.get(&old_node).map(|l| Arc::clone(l.value()))?;
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        match self
            .rpc_call(
                &old_link,
                req_id,
                ClusterFrame::TakeoverReq {
                    req_id,
                    client_id: client_id.to_string(),
                    clean_start,
                },
                Duration::from_secs(3),
            )
            .await
        {
            Some(ClusterFrame::TakeoverResp { session, .. }) => session,
            _ => None,
        }
    }

    pub(super) async fn register_client_on_core(
        &self,
        client_id: String,
        node_id: String,
    ) -> Option<String> {
        if let Some(handle) = self.raft_handle() {
            if handle.is_leader() {
                if let Ok((_, ApplyOutcome::ClientRegistered { previous_owner, .. })) = handle
                    .propose(
                        RaftCommand::RegisterClient {
                            client_id: client_id.clone(),
                            node_id: node_id.clone(),
                        },
                        Duration::from_secs(2),
                    )
                    .await
                {
                    return previous_owner;
                }
            } else if let Some(leader_id) = handle.leader_id() {
                if leader_id != self.config.node_id {
                    if let Some(leader_link) =
                        self.links.get(&leader_id).map(|l| Arc::clone(l.value()))
                    {
                        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
                        if let Some(ClusterFrame::RegisterClientResp { previous_owner, .. }) = self
                            .rpc_call(
                                &leader_link,
                                req_id,
                                ClusterFrame::RegisterClientReq {
                                    req_id,
                                    client_id: client_id.clone(),
                                    node_id: node_id.clone(),
                                },
                                Duration::from_secs(2),
                            )
                            .await
                        {
                            return previous_owner;
                        }
                    }
                }
            }
        }
        self.core_clients.insert(client_id, node_id)
    }

    /// Unregister global ClientId ownership when an ephemeral session disconnects locally.
    pub fn unregister_client(&self, client_id: &str) {
        if !self.config.enabled {
            return;
        }
        if self.config.role == NodeRole::Core {
            self.core_clients
                .remove_if(client_id, |_, owner| owner == &self.config.node_id);
            if let Some(handle) = self.raft_handle() {
                if handle.is_leader() {
                    self.enqueue_raft_write(RaftCommand::UnregisterClient {
                        client_id: client_id.to_string(),
                        node_id: self.config.node_id.clone(),
                    });
                } else if let Some(leader_id) = handle.leader_id() {
                    if let Some(link) = self.links.get(&leader_id) {
                        let _ = link.ctrl_tx.try_send(ClusterFrame::UnregisterClient {
                            client_id: client_id.to_string(),
                            node_id: self.config.node_id.clone(),
                        });
                    }
                }
            }
        } else if let Some(core) = self.pick_core_link() {
            let _ = core.ctrl_tx.try_send(ClusterFrame::UnregisterClient {
                client_id: client_id.to_string(),
                node_id: self.config.node_id.clone(),
            });
        }
    }

    /// Kick a client anywhere in the cluster (used by `/api/v5/clients/{clientid}` DELETE).
    /// Collects peer links before `.await` so zero DashMap locks are ever held across `.await`.
    pub async fn kick_client_cluster(&self, client_id: &str) -> bool {
        if !self.config.enabled {
            return false;
        }
        let links: Vec<Arc<PeerLink>> = self.links.iter().map(|e| Arc::clone(e.value())).collect();

        for link in links {
            let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
            if let Some(ClusterFrame::KickClientResp { kicked: true, .. }) = self
                .rpc_call(
                    &link,
                    req_id,
                    ClusterFrame::KickClientReq {
                        req_id,
                        client_id: client_id.to_string(),
                    },
                    Duration::from_secs(2),
                )
                .await
            {
                return true;
            }
        }
        false
    }

    pub(super) async fn rpc_call(
        &self,
        link: &Arc<PeerLink>,
        req_id: u64,
        frame: ClusterFrame,
        timeout: Duration,
    ) -> Option<ClusterFrame> {
        self.rpc_call_on(link, &link.ctrl_tx, req_id, frame, timeout)
            .await
    }

    #[cfg(any(test, feature = "multi-raft-ds"))]
    pub(super) async fn rpc_call_shard(
        &self,
        link: &Arc<PeerLink>,
        req_id: u64,
        frame: ClusterFrame,
        timeout: Duration,
    ) -> Option<ClusterFrame> {
        self.rpc_call_on(link, &link.shard_raft_tx, req_id, frame, timeout)
            .await
    }

    async fn rpc_call_on(
        &self,
        link: &Arc<PeerLink>,
        tx_chan: &mpsc::Sender<ClusterFrame>,
        req_id: u64,
        frame: ClusterFrame,
        timeout: Duration,
    ) -> Option<ClusterFrame> {
        let deadline = tokio::time::Instant::now() + timeout;
        let (tx, mut rx) = oneshot::channel();
        let expected = RpcResponseKind::for_request(&frame);
        link.pending_rpcs
            .insert(req_id, PendingRpc { expected, tx });
        let _guard = PendingRpcGuard { link, req_id };
        if link.closed.load(Ordering::Acquire) {
            return None;
        }
        // Closing the link also wakes calls queued behind a full channel.
        tokio::time::timeout_at(deadline, async {
            tokio::select! {
                result = tx_chan.send(frame) => result.ok()?,
                result = &mut rx => return result.ok(),
            }
            rx.await.ok()
        })
        .await
        .ok()?
    }

    pub(super) async fn run_route_syncer(
        self: &Arc<Self>,
        mut rx: mpsc::Receiver<RouteOp>,
        shutdown: &mut watch::Receiver<bool>,
    ) {
        let mut announced = BTreeSet::new();
        loop {
            let mut batch = BTreeMap::new();
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                first = rx.recv() => {
                    let Some(op) = first else { break };
                    let (key, add) = RouteKey::split(op);
                    batch.insert(key, add);
                }
                _ = self.route_resync_wake.notified() => {}
            }
            let resync = self.route_resync_needed.swap(false, Ordering::AcqRel);
            // Drain a finite prefix. New events after the snapshot remain queued.
            for _ in 0..rx.len() {
                let Ok(op) = rx.try_recv() else { break };
                let (key, add) = RouteKey::split(op);
                batch.insert(key, add);
            }
            if resync {
                // Reannounce every live key and repair any dropped unsubscribe.
                for key in std::mem::take(&mut announced) {
                    batch.insert(key, false);
                }
                for add in batch.values_mut() {
                    *add = false;
                }
                batch.extend(
                    self.routes
                        .local_route_ops()
                        .into_iter()
                        .map(RouteKey::split),
                );
            }
            let mut ops = Vec::with_capacity(batch.len());
            for (key, add) in batch {
                if add {
                    announced.insert(key.clone());
                } else {
                    announced.remove(&key);
                }
                ops.push(key.into_op(add));
            }
            for page in ops.chunks(500) {
                tokio::select! {
                    _ = shutdown.changed() => return,
                    _ = self.flush_route_ops(page) => {}
                }
            }
        }
    }

    async fn flush_route_ops(&self, ops: &[RouteOp]) {
        if self.config.role == NodeRole::Core {
            let entries: Vec<RlogEntry> = ops
                .iter()
                .map(|op| op_to_rlog(op, &self.config.node_id))
                .collect();
            let origin_node = Some(self.config.node_id.clone());
            if self.shared_sm.is_some() {
                // This async producer can wait for capacity without losing route convergence.
                let _ = self
                    .raft_write_tx
                    .send(RaftCommand::ApplyRlog {
                        origin_node,
                        entries,
                    })
                    .await;
            } else {
                self.submit_core_rlog(entries, origin_node);
            }
        } else {
            let _guard = self.replication.lock();
            if let Some(core) = self.pick_core_link() {
                core.send_sync_frame(ClusterFrame::RouteDeltaPush {
                    node_id: self.config.node_id.clone(),
                    ops: ops.to_vec(),
                });
            }
        }
    }
}
