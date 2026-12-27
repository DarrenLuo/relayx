//! Cluster metadata replication (`rlog`), OpenRaft commit hook dispatch, and snapshot hydration.

use super::route_sync::maybe_compress_rlog_frame;
use super::ClusterEngine;
use crate::bpapi::{filter_rlog_for_peer, CapabilityFlags};
use crate::mq::{MQ_WATERMARK_CONSUMER, QUEUE_DS_PREFIX};
use crate::protocol::{
    ClusterFrame, ClusterSnapshot, ForwardedMessage, NodeRole, RlogEntry, RouteOp,
};
use crate::raft::{ApplyOutcome, CoreStateMachine, OpenRaftRpcReq, OpenRaftRpcResp, RaftCommand};
use crate::streams::STREAM_DS_PREFIX;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};

impl ClusterEngine {
    // -----------------------------------------------------------------------
    // OpenRaft Transport Bridge, FIFO Writer, and Post-Commit Application
    // -----------------------------------------------------------------------

    pub(crate) async fn send_openraft_rpc(
        &self,
        target_node_id: &str,
        req: OpenRaftRpcReq,
        timeout: Duration,
    ) -> io::Result<OpenRaftRpcResp> {
        if self.left_cluster.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "local node left cluster",
            ));
        }
        let Some(link) = self
            .links
            .get(target_node_id)
            .map(|l| Arc::clone(l.value()))
        else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("peer '{target_node_id}' is not connected"),
            ));
        };
        if !link
            .negotiation
            .negotiated_capabilities
            .contains(CapabilityFlags::OPENRAFT_V2)
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("peer '{target_node_id}' does not support OPENRAFT_V2"),
            ));
        }
        let payload =
            bincode::serialize(&req).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let frame = ClusterFrame::RaftRpcReq {
            req_id,
            from_node: self.config.node_id.clone(),
            payload,
        };
        let resp_frame = self
            .rpc_call(&link, req_id, frame, timeout)
            .await
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("OpenRaft RPC to '{target_node_id}' timed out"),
                )
            })?;
        match resp_frame {
            ClusterFrame::RaftRpcResp { payload, .. } => bincode::deserialize(&payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected frame in response to RaftRpcReq",
            )),
        }
    }

    pub(super) fn submit_core_rlog(&self, entries: Vec<RlogEntry>, origin_node: Option<String>) {
        if entries.is_empty() {
            return;
        }
        if let Some(handle) = self.raft_handle() {
            if handle.is_leader() {
                let _ = self.raft_write_tx.send(RaftCommand::ApplyRlog {
                    origin_node,
                    entries,
                });
                return;
            }
            if let Some(leader_id) = handle.leader_id() {
                if leader_id != self.config.node_id {
                    if let Some(leader_link) = self.links.get(&leader_id) {
                        let origin = origin_node.unwrap_or_else(|| self.config.node_id.clone());
                        for entry in entries {
                            let _ = leader_link.ctrl_tx.try_send(ClusterFrame::MetadataWrite {
                                origin_node: origin.clone(),
                                entry,
                            });
                        }
                        return;
                    }
                }
            }
        }

        // Fallback during initial bootstrap before a leader is elected
        let fire_cb = origin_node.as_deref() != Some(self.config.node_id.as_str());
        for e in &entries {
            self.apply_rlog_locally(e, fire_cb);
        }
        let seq = self.log_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.broadcast_rlog(seq, entries, origin_node.as_deref(), false);
    }

    pub(super) async fn run_raft_writer_task(
        self: &Arc<Self>,
        mut rx: mpsc::UnboundedReceiver<RaftCommand>,
        shutdown: &mut watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                Some(cmd) = rx.recv() => {
                    self.dispatch_queued_raft_command(cmd).await;
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }

    async fn dispatch_queued_raft_command(&self, cmd: RaftCommand) {
        let Some(handle) = self.raft_handle() else {
            return;
        };
        if handle.is_leader() {
            let _ = handle.propose_fire_and_forget(cmd).await;
            return;
        }
        let Some(leader_id) = handle.leader_id() else {
            return;
        };
        if leader_id == self.config.node_id {
            return;
        }
        let Some(leader_link) = self.links.get(&leader_id) else {
            return;
        };
        match cmd {
            RaftCommand::ApplyRlog {
                origin_node,
                entries,
            } => {
                let origin = origin_node.unwrap_or_else(|| self.config.node_id.clone());
                for entry in entries {
                    let _ = leader_link.ctrl_tx.try_send(ClusterFrame::MetadataWrite {
                        origin_node: origin.clone(),
                        entry,
                    });
                }
            }
            RaftCommand::DsAppendBatch {
                stream_id,
                records,
                max_retention,
            } => {
                let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
                let _ = leader_link.ctrl_tx.try_send(ClusterFrame::DsAppendReq {
                    req_id,
                    stream_id,
                    records,
                    max_retention,
                });
            }
            RaftCommand::DsAckCursor {
                stream_id,
                consumer_id,
                ack_seq,
                prune_acked,
            } => {
                let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
                let _ = leader_link.ctrl_tx.try_send(ClusterFrame::DsAckReq {
                    req_id,
                    stream_id,
                    consumer_id,
                    ack_seq,
                    prune_acked,
                });
            }
            _ => {}
        }
    }

    /// Mirror a committed OpenRaft entry into local `ClusterEngine` maps, callbacks, and Replicants.
    pub(super) fn apply_committed_outcome(&self, log_index: u64, outcome: ApplyOutcome) {
        let mut rlog_to_replicants = Vec::new();
        let mut exclude_origin: Option<String> = None;

        match outcome {
            ApplyOutcome::None
            | ApplyOutcome::MemberAdded(_)
            | ApplyOutcome::VoterAdded { .. }
            | ApplyOutcome::VoterRemoved { .. } => {}
            ApplyOutcome::DsBatchAppended {
                stream_id,
                first_seq,
                last_seq,
            } => self.mirror_ds_batch(&stream_id, first_seq, last_seq),
            ApplyOutcome::DsCursorAcked {
                stream_id,
                consumer_id,
                ack_seq,
            } => self.mirror_ds_cursor(&stream_id, &consumer_id, ack_seq),
            ApplyOutcome::RlogApplied {
                origin_node,
                entries,
            } => {
                let fire_callbacks = origin_node.as_deref() != Some(self.config.node_id.as_str());
                for entry in &entries {
                    self.apply_rlog_locally(entry, fire_callbacks);
                }
                exclude_origin = origin_node;
                rlog_to_replicants.extend(entries);
            }
            ApplyOutcome::ClientRegistered {
                client_id,
                new_owner,
                ..
            } => {
                self.core_clients.insert(client_id, new_owner);
            }
            ApplyOutcome::ClientUnregistered { client_id } => {
                self.core_clients.remove(&client_id);
            }
            ApplyOutcome::MemberRemoved { purge_entry, .. } => {
                self.apply_rlog_locally(&purge_entry, true);
                rlog_to_replicants.push(purge_entry);
            }
            ApplyOutcome::ClusterConfigUpdated { patch } => {
                let entry = RlogEntry::ClusterConfigPatch(patch);
                self.apply_rlog_locally(&entry, true);
                rlog_to_replicants.push(entry);
            }
            ApplyOutcome::SharedStrategyChanged(strategy) => {
                let entry = RlogEntry::SharedStrategySet(strategy);
                self.apply_rlog_locally(&entry, true);
                rlog_to_replicants.push(entry);
            }
        }

        self.log_seq.fetch_max(log_index, Ordering::SeqCst);
        if !rlog_to_replicants.is_empty() {
            self.broadcast_rlog(
                log_index,
                rlog_to_replicants,
                exclude_origin.as_deref(),
                true,
            );
        }
    }

    /// Mirror a full installed OpenRaft snapshot into local `ClusterEngine` maps and callbacks.
    pub(super) fn apply_installed_state_machine(&self, sm: &CoreStateMachine) {
        let cluster_snap = sm.to_cluster_snapshot();
        self.apply_snapshot_and_metadata(cluster_snap);
        self.mq.hydrate_from_state(&sm.queues, &sm.ds);
        self.streams.hydrate_from_state(&sm.streams, &sm.ds);
        self.core_clients.clear();
        for (cid, owner) in &sm.clients {
            self.core_clients.insert(cid.clone(), owner.clone());
        }
    }

    fn mirror_ds_batch(&self, stream_id: &str, first_seq: u64, last_seq: u64) {
        if last_seq < first_seq || last_seq == 0 {
            return;
        }
        let Some(ref sm) = self.shared_sm else {
            return;
        };
        let count = (last_seq.saturating_sub(first_seq).saturating_add(1)) as usize;
        if let Some(qname) = stream_id.strip_prefix(QUEUE_DS_PREFIX) {
            let recs = sm.with_state(|s| {
                s.ds.read_after(stream_id, first_seq.saturating_sub(1), count)
            });
            self.mq.sync_from_ds_records(qname, &recs);
        } else if let Some(sname) = stream_id.strip_prefix(STREAM_DS_PREFIX) {
            let recs = sm.with_state(|s| {
                s.ds.read_after(stream_id, first_seq.saturating_sub(1), count)
            });
            self.streams.sync_from_ds_records(sname, &recs);
        }
    }

    fn mirror_ds_cursor(&self, stream_id: &str, consumer_id: &str, ack_seq: u64) {
        if let Some(qname) = stream_id.strip_prefix(QUEUE_DS_PREFIX) {
            if consumer_id == MQ_WATERMARK_CONSUMER {
                self.mq.sync_from_ds_watermark(qname, ack_seq);
            }
        } else if let Some(sname) = stream_id.strip_prefix(STREAM_DS_PREFIX) {
            self.streams
                .sync_from_ds_cursor(sname, consumer_id, ack_seq);
        }
    }

    pub(super) fn mark_rlog_seq_new(&self, seq: u64) -> bool {
        if seq == 0 {
            return true;
        }
        let mut seen = self.seen_rlog_seqs.lock();
        if self.config.role == NodeRole::Replicant && seq <= self.log_seq.load(Ordering::Acquire) {
            return false;
        }
        if seen.contains(&seq) {
            return false;
        }
        if seen.len() >= 1024 {
            seen.pop_front();
        }
        seen.push_back(seq);
        if self.config.role == NodeRole::Replicant {
            self.log_seq.fetch_max(seq, Ordering::SeqCst);
        }
        true
    }

    pub(super) fn apply_rlog_locally(&self, entry: &RlogEntry, invoke_callbacks: bool) {
        match entry {
            RlogEntry::RouteAdd { .. }
            | RlogEntry::RouteDel { .. }
            | RlogEntry::SharedAdd { .. }
            | RlogEntry::SharedDel { .. } => self.routes.apply_entry(entry),
            RlogEntry::PurgeNode(dead_node) => {
                self.routes.apply_entry(entry);
                self.core_clients.retain(|_, owner| owner != dead_node);
            }
            RlogEntry::RetainedPut(msg) => {
                if self.config.role == NodeRole::Core {
                    self.core_retained.insert(msg.topic.clone(), msg.clone());
                }
                if invoke_callbacks {
                    if let Some(cb) = self.get_callbacks() {
                        cb.on_remote_retained_put(msg.clone());
                    }
                }
            }
            RlogEntry::RetainedDel(topic) => {
                if self.config.role == NodeRole::Core {
                    self.core_retained.remove(topic);
                }
                if invoke_callbacks {
                    if let Some(cb) = self.get_callbacks() {
                        cb.on_remote_retained_del(topic.clone());
                    }
                }
            }
            _ => self.apply_security_and_config_rlog(entry, invoke_callbacks),
        }
    }

    fn apply_security_and_config_rlog(&self, entry: &RlogEntry, invoke_callbacks: bool) {
        let cb = if invoke_callbacks {
            self.get_callbacks()
        } else {
            None
        };
        match entry {
            RlogEntry::UserPut(user) => {
                self.replicated_users
                    .insert(user.username.clone(), user.clone());
                if let Some(c) = cb {
                    c.on_remote_user_put(user.clone());
                }
            }
            RlogEntry::UserDel(username) => {
                self.replicated_users.remove(username);
                if let Some(c) = cb {
                    c.on_remote_user_del(username.clone());
                }
            }
            RlogEntry::AclSet(rules) => {
                *self.replicated_acl.write() = rules.clone();
                if let Some(c) = cb {
                    c.on_remote_acl_set(rules.clone());
                }
            }
            RlogEntry::AclPut(rule) => {
                {
                    let mut rules = self.replicated_acl.write();
                    rules.retain(|r| r.id != rule.id);
                    rules.push(rule.clone());
                }
                if let Some(c) = cb {
                    c.on_remote_acl_put(rule.clone());
                }
            }
            RlogEntry::AclDel(rule_id) => {
                self.replicated_acl.write().retain(|r| r.id != *rule_id);
                if let Some(c) = cb {
                    c.on_remote_acl_del(rule_id.clone());
                }
            }
            RlogEntry::BannedPut { key, entry: banned } => {
                self.replicated_banned.insert(key.clone(), banned.clone());
                if let Some(c) = cb {
                    c.on_remote_banned_put(key.clone(), banned.clone());
                }
            }
            RlogEntry::BannedDel(key) => {
                self.replicated_banned.remove(key);
                if let Some(c) = cb {
                    c.on_remote_banned_del(key.clone());
                }
            }
            RlogEntry::RulePut(rule) => {
                self.replicated_rules.insert(rule.id.clone(), rule.clone());
                if let Some(c) = cb {
                    c.on_remote_rule_put(rule.clone());
                }
            }
            RlogEntry::RuleDel(rule_id) => {
                self.replicated_rules.remove(rule_id);
                if let Some(c) = cb {
                    c.on_remote_rule_del(rule_id.clone());
                }
            }
            RlogEntry::SharedStrategySet(strategy) => {
                *self.shared_strategy.write() = *strategy;
                if let Some(c) = cb {
                    c.on_remote_shared_strategy(*strategy);
                }
            }
            RlogEntry::ClusterConfigPatch(patch) => {
                for (k, v) in patch {
                    self.replicated_config.insert(k.clone(), v.clone());
                }
                if let Some(c) = cb {
                    c.on_remote_cluster_config(patch.clone());
                }
            }
            RlogEntry::QueuePut(cfg) => self.mq.apply_replicated_upsert(cfg.clone()),
            RlogEntry::QueueDel(name) => self.mq.apply_replicated_delete(name),
            RlogEntry::StreamPut(cfg) => self.streams.apply_replicated_upsert(cfg.clone()),
            RlogEntry::StreamDel(name) => self.streams.apply_replicated_delete(name),
            _ => {}
        }
    }

    pub(super) fn export_core_snapshot(&self) -> ClusterSnapshot {
        let seq = self.log_seq.load(Ordering::Acquire);
        let retained: Vec<ForwardedMessage> = self
            .core_retained
            .iter()
            .map(|e| e.value().clone())
            .collect();
        let mut snap = self.routes.export_snapshot(seq, retained);
        snap.users = self.list_replicated_users();
        snap.acl_rules = self.list_replicated_acl_rules();
        snap.banned = self.list_replicated_banned();
        snap.rules = self.list_replicated_rules();
        snap.shared_strategy = self.shared_dispatch_strategy();
        snap.cluster_config = self.cluster_config();
        snap.queues = self
            .mq
            .list_queues()
            .into_iter()
            .map(|v| v.config)
            .collect();
        snap.streams = self
            .streams
            .list_streams()
            .into_iter()
            .map(|v| v.config)
            .collect();
        snap
    }

    pub(super) fn apply_snapshot_and_metadata(&self, snap: ClusterSnapshot) {
        if self.config.role == NodeRole::Replicant {
            let prev = self.log_seq.load(Ordering::Acquire);
            if prev > 0 && snap.seq <= prev {
                return;
            }
            if snap.seq > 0 {
                self.log_seq.fetch_max(snap.seq, Ordering::SeqCst);
            }
        }
        self.routes.apply_snapshot(&snap);
        *self.shared_strategy.write() = snap.shared_strategy;

        for msg in &snap.retained {
            if self.config.role == NodeRole::Core {
                self.core_retained.insert(msg.topic.clone(), msg.clone());
            }
        }
        for u in &snap.users {
            self.replicated_users.insert(u.username.clone(), u.clone());
        }
        if !snap.acl_rules.is_empty() {
            *self.replicated_acl.write() = snap.acl_rules.clone();
        }
        for (k, b) in &snap.banned {
            self.replicated_banned.insert(k.clone(), b.clone());
        }
        for r in &snap.rules {
            self.replicated_rules.insert(r.id.clone(), r.clone());
        }
        for (k, v) in &snap.cluster_config {
            self.replicated_config.insert(k.clone(), v.clone());
        }
        for q in &snap.queues {
            self.mq.apply_replicated_upsert(q.clone());
        }
        for s in &snap.streams {
            self.streams.apply_replicated_upsert(s.clone());
        }

        if let Some(cb) = self.get_callbacks() {
            for msg in snap.retained {
                cb.on_remote_retained_put(msg);
            }
            for u in snap.users {
                cb.on_remote_user_put(u);
            }
            if !snap.acl_rules.is_empty() {
                cb.on_remote_acl_set(snap.acl_rules);
            }
            for (k, b) in snap.banned {
                cb.on_remote_banned_put(k, b);
            }
            for r in snap.rules {
                cb.on_remote_rule_put(r);
            }
            cb.on_remote_shared_strategy(snap.shared_strategy);
            if !snap.cluster_config.is_empty() {
                cb.on_remote_cluster_config(snap.cluster_config);
            }
        }
    }

    pub(super) fn broadcast_rlog(
        &self,
        seq: u64,
        entries: Vec<RlogEntry>,
        exclude_node: Option<&str>,
        replicants_only: bool,
    ) {
        if entries.is_empty() {
            return;
        }
        for link in self.links.iter() {
            if exclude_node.is_some_and(|ex| ex == link.key().as_str()) {
                continue;
            }
            if replicants_only && link.value().info.role == NodeRole::Core {
                continue;
            }
            let filtered =
                filter_rlog_for_peer(&entries, link.value().negotiation.negotiated_capabilities);
            if filtered.is_empty() {
                continue;
            }
            let frame = maybe_compress_rlog_frame(
                ClusterFrame::RlogBatch {
                    seq,
                    entries: filtered,
                },
                link.value().negotiation.negotiated_capabilities,
                &self.sync_compression,
            );
            let _ = link.value().ctrl_tx.try_send(frame);
        }
    }
}

pub(super) fn op_to_rlog(op: &RouteOp, node_id: &str) -> RlogEntry {
    match op {
        RouteOp::AddRoute { filter } => RlogEntry::RouteAdd {
            filter: filter.clone(),
            node_id: node_id.to_string(),
        },
        RouteOp::DelRoute { filter } => RlogEntry::RouteDel {
            filter: filter.clone(),
            node_id: node_id.to_string(),
        },
        RouteOp::AddShared { group, filter } => RlogEntry::SharedAdd {
            group: group.clone(),
            filter: filter.clone(),
            node_id: node_id.to_string(),
        },
        RouteOp::DelShared { group, filter } => RlogEntry::SharedDel {
            group: group.clone(),
            filter: filter.clone(),
            node_id: node_id.to_string(),
        },
    }
}
