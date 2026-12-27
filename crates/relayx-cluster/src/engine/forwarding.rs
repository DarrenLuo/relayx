//! Hot-path subscribe/publish forwarding, global client ownership, Session Takeover, and RouteSyncer.

use super::replication::op_to_rlog;
use super::{ClusterEngine, PeerLink};
use crate::protocol::{
    ClusterFrame, ForwardedMessage, NodeRole, RlogEntry, RouteOp, SessionTransfer,
};
use crate::raft::{ApplyOutcome, RaftCommand};
use crate::transport::EnqueueOutcome;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};

impl ClusterEngine {
    /// Notify cluster engine when a local client subscribes to `raw_filter`.
    #[inline]
    pub fn on_local_subscribe(&self, raw_filter: &str) {
        if !self.config.enabled {
            return;
        }
        if let Some(op) = self.routes.on_local_subscribe(raw_filter) {
            let _ = self.route_sync_tx.send(op);
        }
    }

    /// Notify cluster engine when a local client unsubscribes from `raw_filter`.
    #[inline]
    pub fn on_local_unsubscribe(&self, raw_filter: &str) {
        if !self.config.enabled {
            return;
        }
        if let Some(op) = self.routes.on_local_unsubscribe(raw_filter) {
            let _ = self.route_sync_tx.send(op);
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
                    let _ = self.raft_write_tx.send(RaftCommand::UnregisterClient {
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

    pub(super) fn pick_core_link(&self) -> Option<Arc<PeerLink>> {
        self.links
            .iter()
            .find(|e| e.value().info.role == NodeRole::Core)
            .map(|e| Arc::clone(e.value()))
    }

    pub(super) async fn rpc_call(
        &self,
        link: &Arc<PeerLink>,
        req_id: u64,
        frame: ClusterFrame,
        timeout: Duration,
    ) -> Option<ClusterFrame> {
        let (tx, rx) = oneshot::channel();
        self.pending_rpcs.insert(req_id, tx);
        if link.ctrl_tx.send(frame).await.is_err() {
            self.pending_rpcs.remove(&req_id);
            return None;
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(resp)) => Some(resp),
            _ => {
                self.pending_rpcs.remove(&req_id);
                None
            }
        }
    }

    pub(super) async fn run_route_syncer(
        self: &Arc<Self>,
        mut rx: mpsc::UnboundedReceiver<RouteOp>,
        shutdown: &mut watch::Receiver<bool>,
    ) {
        let mut batch = Vec::with_capacity(256);
        loop {
            batch.clear();
            tokio::select! {
                Some(first) = rx.recv() => {
                    batch.push(first);
                    while batch.len() < 500 {
                        match rx.try_recv() {
                            Ok(op) => batch.push(op),
                            Err(_) => break,
                        }
                    }
                    self.flush_route_ops(&batch);
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }

    fn flush_route_ops(&self, ops: &[RouteOp]) {
        if ops.is_empty() {
            return;
        }
        if self.config.role == NodeRole::Core {
            let entries: Vec<RlogEntry> = ops
                .iter()
                .map(|op| op_to_rlog(op, &self.config.node_id))
                .collect();
            self.submit_core_rlog(entries, Some(self.config.node_id.clone()));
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
