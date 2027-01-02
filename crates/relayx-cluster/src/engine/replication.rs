//! Cluster metadata replication (`rlog`), OpenRaft commit hook dispatch, and snapshot hydration.

use super::route_sync::maybe_compress_rlog_frame;
use super::{ClusterEngine, PeerLink};
use crate::bpapi::{filter_rlog_for_peer, required_capability_for_rlog, CapabilityFlags};
use crate::mq::{MQ_WATERMARK_CONSUMER, QUEUE_DS_PREFIX};
use crate::protocol::{
    ClusterFrame, ClusterSnapshot, ForwardedMessage, NodeRole, RlogEntry, RouteOp,
};
use crate::raft::state_machine::record_revocation;
use crate::raft::{ApplyOutcome, CoreStateMachine, OpenRaftRpcReq, OpenRaftRpcResp, RaftCommand};
use crate::streams::STREAM_DS_PREFIX;
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::Instant;

/// A joining peer subscribes before its snapshot is captured. A replacement or
/// lagged receiver invalidates its buffered suffix and requires a new cut.
pub(super) type PendingCommit = Option<(u64, Vec<RlogEntry>)>;

pub(super) struct ReplicationState {
    pub(super) pending: broadcast::Sender<PendingCommit>,
    pub(super) sent: HashMap<u64, u64>,
    pub(super) source: Option<(String, u64, u64)>,
}

impl Default for ReplicationState {
    fn default() -> Self {
        Self {
            pending: broadcast::channel(128).0,
            sent: HashMap::new(),
            source: None,
        }
    }
}

impl PeerLink {
    /// A closed generation cannot accept more deltas. The mesh redials and
    /// exchanges a full snapshot and all local routes in either dial direction.
    pub(super) fn require_resnapshot(&self, reason: &str) {
        tracing::warn!(peer = %self.info.node_id, reason, "Reconnecting for full snapshot");
        self.close();
    }

    pub(super) fn send_sync_frame(&self, frame: ClusterFrame) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        if self.ctrl_tx.try_send(frame).is_err() {
            self.require_resnapshot("control queue unavailable");
            return false;
        }
        true
    }
}

enum WriterTarget {
    Local(crate::raft::CoreRaftHandle),
    Remote(Arc<PeerLink>),
}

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
        if self.shared_sm.is_some() {
            self.enqueue_raft_write(RaftCommand::ApplyRlog {
                origin_node,
                entries,
            });
            return;
        }

        // Explicit non-Raft engines only. A Core awaiting election still has a state machine.
        let mut state = self.replication.lock();
        let fire_cb = origin_node.as_deref() != Some(self.config.node_id.as_str());
        for e in &entries {
            self.apply_rlog_locally(e, fire_cb);
        }
        self.broadcast_rlog(&mut state, entries);
    }

    pub(super) fn enqueue_raft_write(&self, cmd: RaftCommand) {
        match self.raft_write_tx.try_send(cmd) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                let dropped = self.raft_write_dropped.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(dropped, "Raft writer queue full, dropping write");
            }
            Err(mpsc::error::TrySendError::Closed(_)) => tracing::warn!("Raft writer unavailable"),
        }
    }

    pub(super) async fn run_raft_writer_task(
        self: &Arc<Self>,
        mut rx: mpsc::Receiver<RaftCommand>,
        shutdown: &mut watch::Receiver<bool>,
    ) {
        let mut cooldown = Instant::now();
        while !*shutdown.borrow() {
            let cmd = tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                cmd = rx.recv() => match cmd {
                    Some(cmd) => cmd,
                    None => break,
                },
            };
            if let Some(target) = self.wait_for_writer_target(shutdown, &mut cooldown).await {
                self.dispatch_queued_raft_command(cmd, target).await;
            } else if shutdown.has_changed().is_err() || *shutdown.borrow() {
                break;
            } else {
                self.raft_write_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    async fn wait_for_writer_target(
        &self,
        shutdown: &mut watch::Receiver<bool>,
        cooldown: &mut Instant,
    ) -> Option<WriterTarget> {
        let handle = self.raft_handle()?;
        let mut metrics = handle.inner().metrics();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if handle.is_leader() {
                return Some(WriterTarget::Local(handle));
            }
            let leader = handle.leader_id();
            if let Some(id) = &leader {
                if let Some(link) = self.links.get(id) {
                    return Some(WriterTarget::Remote(Arc::clone(link.value())));
                }
            } else if Instant::now() < *cooldown {
                return None;
            }
            tokio::select! {
                biased;
                _ = shutdown.changed() => return None,
                _ = tokio::time::sleep_until(deadline) => {
                    *cooldown = Instant::now() + Duration::from_secs(2);
                    tracing::warn!("Raft leader unavailable, dropping queued write");
                    return None;
                },
                result = metrics.changed() => result.ok()?,
                // A newly connected remote leader need not change Raft metrics.
                _ = tokio::time::sleep(Duration::from_millis(20)), if leader.is_some() => {},
            }
        }
    }

    async fn dispatch_queued_raft_command(&self, cmd: RaftCommand, target: WriterTarget) {
        let leader_link = match target {
            WriterTarget::Local(handle) => {
                if let Err(err) = handle.propose_fire_and_forget(cmd).await {
                    tracing::warn!(%err, "Raft write unavailable, retry write");
                }
                return;
            }
            WriterTarget::Remote(link) => link,
        };
        match cmd {
            RaftCommand::ApplyRlog {
                origin_node,
                entries,
            } => {
                let origin = origin_node.unwrap_or_else(|| self.config.node_id.clone());
                for entry in entries {
                    if !leader_link
                        .negotiation
                        .negotiated_capabilities
                        .contains(required_capability_for_rlog(&entry))
                    {
                        tracing::warn!(peer = %leader_link.info.node_id, "Leader lacks required metadata capability");
                        continue;
                    }
                    if leader_link
                        .ctrl_tx
                        .send(ClusterFrame::MetadataWrite {
                            origin_node: origin.clone(),
                            entry,
                        })
                        .await
                        .is_err()
                    {
                        tracing::warn!("Raft leader link unavailable, retry metadata write");
                        break;
                    }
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
    pub(super) fn apply_committed_outcome(&self, _log_index: u64, outcome: ApplyOutcome) {
        let mut state = self.replication.lock();
        let mut rlog_to_replicants = Vec::new();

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
                rlog_to_replicants = entries;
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
            ApplyOutcome::ClusterConfigKeysDeleted { keys } => {
                if !keys.is_empty() {
                    let entry = RlogEntry::ClusterConfigDel(keys);
                    self.apply_rlog_locally(&entry, true);
                    rlog_to_replicants.push(entry);
                }
            }
            ApplyOutcome::SharedStrategyChanged(strategy) => {
                let entry = RlogEntry::SharedStrategySet(strategy);
                self.apply_rlog_locally(&entry, true);
                rlog_to_replicants.push(entry);
            }
        }

        if !rlog_to_replicants.is_empty() {
            self.broadcast_rlog(&mut state, rlog_to_replicants);
        }
    }

    /// Mirror a full installed OpenRaft snapshot into local maps and all active feeds.
    pub(super) fn apply_installed_state_machine(&self, sm: &CoreStateMachine) {
        let mut state = self.replication.lock();
        self.apply_snapshot_and_metadata(
            sm.to_cluster_snapshot(),
            CapabilityFlags::ALL_CURRENT,
            true,
        );
        let previous = self.mq.list_queues();
        self.mq.hydrate_from_state(&sm.queues, &sm.ds);
        if let Some(cb) = self.get_callbacks() {
            for queue in previous {
                if !sm.queues.contains_key(&queue.config.name) {
                    cb.on_remote_queue_deleted(&queue.config.name);
                }
            }
        }
        self.streams.hydrate_from_state(&sm.streams, &sm.ds);
        self.core_clients.clear();
        for (cid, owner) in &sm.clients {
            self.core_clients.insert(cid.clone(), owner.clone());
        }
        let _ = state.pending.send(None);
        for link in self
            .links
            .iter()
            .filter(|l| l.info.role == NodeRole::Replicant)
        {
            self.send_full_snapshot(&mut state, &link);
        }
        drop(state);
        #[cfg(feature = "multi-raft-ds")]
        if let Some(ds) = self.multi_raft_ds() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let mq = Arc::clone(&self.mq);
                rt.spawn(async move {
                    mq.hydrate_from_multi_raft_ds(&ds).await;
                });
            }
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

    pub(super) fn receive_rlog(&self, link: &PeerLink, seq: u64, entries: Vec<RlogEntry>) {
        if self.config.role != NodeRole::Replicant || link.info.role != NodeRole::Core {
            return;
        }
        let mut state = self.replication.lock();
        let previous = self.rlog_seq.load(Ordering::Acquire);
        if !self.is_current_link(link) || seq <= previous {
            return;
        }
        if seq != previous + 1 {
            link.require_resnapshot("missing committed predecessor");
            return;
        }
        for entry in entries {
            if link
                .negotiation
                .negotiated_capabilities
                .contains(required_capability_for_rlog(&entry))
            {
                self.apply_rlog_locally(&entry, true);
            }
        }
        self.rlog_seq.store(seq, Ordering::Release);
        state.source = Some((
            link.info.node_id.clone(),
            link.info.started_at_ms,
            link.link_id,
        ));
    }

    pub(super) fn is_current_link(&self, link: &PeerLink) -> bool {
        !link.closed.load(Ordering::Acquire)
            && self
                .links
                .get(&link.info.node_id)
                .is_some_and(|l| l.link_id == link.link_id)
    }

    pub(super) fn apply_rlog_locally(&self, entry: &RlogEntry, invoke_callbacks: bool) {
        match entry {
            RlogEntry::RouteAdd { node_id, .. }
            | RlogEntry::RouteDel { node_id, .. }
            | RlogEntry::SharedAdd { node_id, .. }
            | RlogEntry::SharedDel { node_id, .. } => {
                if node_id != &self.config.node_id {
                    self.routes.apply_entry(entry);
                }
            }
            RlogEntry::PurgeNode(dead_node) => {
                if dead_node != &self.config.node_id {
                    self.routes.apply_entry(entry);
                }
                self.core_clients.retain(|_, owner| owner != dead_node);
            }
            RlogEntry::RetainedPut(msg) => {
                self.core_retained.insert(msg.topic.clone(), msg.clone());
                if invoke_callbacks {
                    if let Some(cb) = self.get_callbacks() {
                        cb.on_remote_retained_put(msg.clone());
                    }
                }
            }
            RlogEntry::RetainedDel(topic) => {
                self.core_retained.remove(topic);
                if invoke_callbacks {
                    if let Some(cb) = self.get_callbacks() {
                        cb.on_remote_retained_del(topic.clone());
                    }
                }
            }
            RlogEntry::DashboardUserPut(_)
            | RlogEntry::DashboardUserDel(_)
            | RlogEntry::ApiKeyPut(_)
            | RlogEntry::ApiKeyDel(_)
            | RlogEntry::JwtRevoke { .. } => self.apply_management_rlog(entry, invoke_callbacks),
            _ => self.apply_security_and_config_rlog(entry, invoke_callbacks),
        }
    }

    fn apply_management_rlog(&self, entry: &RlogEntry, invoke_callbacks: bool) {
        let cb = if invoke_callbacks {
            self.get_callbacks()
        } else {
            None
        };
        match entry {
            RlogEntry::DashboardUserPut(user) => {
                self.replicated_dashboard_users
                    .insert(user.username.clone(), user.clone());
                if let Some(c) = cb {
                    c.on_remote_dashboard_user_put(user.clone());
                }
            }
            RlogEntry::DashboardUserDel(username) => {
                self.replicated_dashboard_users.remove(username);
                if let Some(c) = cb {
                    c.on_remote_dashboard_user_del(username);
                }
            }
            RlogEntry::ApiKeyPut(key) => {
                self.replicated_api_keys
                    .insert(key.app_id.clone(), key.clone());
                if let Some(c) = cb {
                    c.on_remote_api_key_put(key.clone());
                }
            }
            RlogEntry::ApiKeyDel(app_id) => {
                self.replicated_api_keys.remove(app_id);
                if let Some(c) = cb {
                    c.on_remote_api_key_del(app_id);
                }
            }
            RlogEntry::JwtRevoke {
                jti,
                expires_at_secs,
            } => {
                record_revocation(
                    &mut self.replicated_revoked_jtis.write(),
                    jti,
                    *expires_at_secs,
                );
                if let Some(c) = cb {
                    c.on_remote_jwt_revoke(jti, *expires_at_secs);
                }
            }
            _ => unreachable!(),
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
            RlogEntry::ClusterConfigDel(keys) => {
                for key in keys {
                    self.replicated_config.remove(key);
                }
                if let Some(c) = cb {
                    c.on_remote_cluster_config_del(keys.clone());
                }
            }
            RlogEntry::QueuePut(cfg) => self.mq.apply_replicated_upsert(cfg.clone()),
            RlogEntry::QueueDel(name) => {
                self.mq.apply_replicated_delete(name);
                if let Some(c) = cb {
                    c.on_remote_queue_deleted(name);
                }
            }
            RlogEntry::StreamPut(cfg) => self.streams.apply_replicated_upsert(cfg.clone()),
            RlogEntry::StreamDel(name) => self.streams.apply_replicated_delete(name),
            _ => {}
        }
    }

    pub(super) fn export_core_snapshot(&self) -> ClusterSnapshot {
        let Some(sm) = &self.shared_sm else {
            return self.mirror_snapshot();
        };
        // The persisted rlog_seq and its data share one read guard. The state
        // machine can be ahead of our mirror while post-apply hooks are pending.
        sm.with_state(CoreStateMachine::to_cluster_snapshot)
    }

    fn mirror_snapshot(&self) -> ClusterSnapshot {
        let seq = self.rlog_seq.load(Ordering::Acquire);
        let retained: Vec<ForwardedMessage> = self
            .core_retained
            .iter()
            .map(|e| e.value().clone())
            .collect();
        let mut snap = self.routes.export_snapshot(seq, retained);
        snap.dashboard_users = self.list_replicated_dashboard_users();
        snap.revoked_jtis = self.list_replicated_revoked_jtis();
        snap.api_keys = self.list_replicated_api_keys();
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

    /// Called during construction or under the replication barrier. Only remove
    /// keys previously mirrored by this engine, preserving broker-local records.
    pub(super) fn apply_snapshot_and_metadata(
        &self,
        snap: ClusterSnapshot,
        caps: CapabilityFlags,
        acl_present: bool,
    ) {
        let seq = snap.seq;
        self.routes.apply_snapshot(&snap);
        if caps.contains(CapabilityFlags::MGMT_AUTH_SYNC) {
            self.replace_management_auth(&snap);
        }
        *self.shared_strategy.write() = snap.shared_strategy;
        let cb = self.get_callbacks();
        replace_map(
            &self.core_retained,
            snap.retained.iter().map(|m| (&m.topic, m)),
            |topic| {
                if let Some(cb) = &cb {
                    cb.on_remote_retained_del(topic);
                }
            },
        );
        replace_map(
            &self.replicated_users,
            snap.users.iter().map(|u| (&u.username, u)),
            |user| {
                if let Some(cb) = &cb {
                    cb.on_remote_user_del(user);
                }
            },
        );
        if acl_present {
            *self.replicated_acl.write() = snap.acl_rules.clone();
        }
        replace_map(
            &self.replicated_banned,
            snap.banned.iter().map(|(k, b)| (k, b)),
            |key| {
                if let Some(cb) = &cb {
                    cb.on_remote_banned_del(key);
                }
            },
        );
        replace_map(
            &self.replicated_rules,
            snap.rules.iter().map(|r| (&r.id, r)),
            |id| {
                if let Some(cb) = &cb {
                    cb.on_remote_rule_del(id);
                }
            },
        );
        let mut deleted = Vec::new();
        replace_map(&self.replicated_config, snap.cluster_config.iter(), |key| {
            deleted.push(key);
        });
        if !deleted.is_empty() {
            if let Some(cb) = cb {
                cb.on_remote_cluster_config_del(deleted);
            }
        }
        if self.config.role == NodeRole::Replicant {
            self.replace_stream_definitions(&snap, caps);
        }
        self.notify_snapshot(snap, acl_present, caps);
        self.rlog_seq.store(seq, Ordering::Release);
    }

    fn replace_management_auth(&self, snap: &ClusterSnapshot) {
        let cb = self.get_callbacks();
        replace_map(
            &self.replicated_dashboard_users,
            snap.dashboard_users
                .iter()
                .map(|user| (&user.username, user)),
            |username| {
                if let Some(cb) = &cb {
                    cb.on_remote_dashboard_user_del(&username);
                }
            },
        );
        replace_map(
            &self.replicated_api_keys,
            snap.api_keys.iter().map(|key| (&key.app_id, key)),
            |app_id| {
                if let Some(cb) = &cb {
                    cb.on_remote_api_key_del(&app_id);
                }
            },
        );
        *self.replicated_revoked_jtis.write() = snap.revoked_jtis.iter().cloned().collect();
    }

    // Core hydration restores DS contents too. A Replicant receives only the
    // definitions, so preserve local records for surviving queues and streams.
    fn replace_stream_definitions(&self, snap: &ClusterSnapshot, caps: CapabilityFlags) {
        if caps.contains(CapabilityFlags::MQ_QUEUES) {
            let names: HashSet<_> = snap.queues.iter().map(|q| &q.name).collect();
            for q in self.mq.list_queues() {
                if !names.contains(&q.config.name) {
                    self.mq.apply_replicated_delete(&q.config.name);
                    if let Some(cb) = self.get_callbacks() {
                        cb.on_remote_queue_deleted(&q.config.name);
                    }
                }
            }
            for q in &snap.queues {
                self.mq.apply_replicated_upsert(q.clone());
            }
        }
        if caps.contains(CapabilityFlags::STREAMS) {
            let names: HashSet<_> = snap.streams.iter().map(|s| &s.name).collect();
            for stream in self.streams.list_streams() {
                if !names.contains(&stream.config.name) {
                    self.streams.apply_replicated_delete(&stream.config.name);
                }
            }
            for stream in &snap.streams {
                self.streams.apply_replicated_upsert(stream.clone());
            }
        }
    }

    pub(super) fn replay_state_to_callbacks(&self) {
        self.notify_snapshot(self.mirror_snapshot(), true, CapabilityFlags::ALL_CURRENT);
    }

    fn notify_snapshot(&self, snap: ClusterSnapshot, acl_present: bool, caps: CapabilityFlags) {
        if let Some(cb) = self.get_callbacks() {
            if caps.contains(CapabilityFlags::MGMT_AUTH_SYNC) {
                for user in snap.dashboard_users {
                    cb.on_remote_dashboard_user_put(user);
                }
                for (jti, expiry) in snap.revoked_jtis {
                    cb.on_remote_jwt_revoke(&jti, expiry);
                }
                for key in snap.api_keys {
                    cb.on_remote_api_key_put(key);
                }
            }
            for msg in snap.retained {
                cb.on_remote_retained_put(msg);
            }
            for u in snap.users {
                cb.on_remote_user_put(u);
            }
            if acl_present {
                cb.on_remote_acl_set(snap.acl_rules);
            }
            for (k, b) in snap.banned {
                cb.on_remote_banned_put(k, b);
            }
            for r in snap.rules {
                cb.on_remote_rule_put(r);
            }
            cb.on_remote_shared_strategy(snap.shared_strategy);
            cb.on_remote_cluster_config(snap.cluster_config);
        }
    }

    fn broadcast_rlog(&self, state: &mut ReplicationState, entries: Vec<RlogEntry>) {
        // Match CoreStateMachine's one sequence per non-empty metadata batch.
        let seq = self.rlog_seq.fetch_add(1, Ordering::Release) + 1;
        let mut cache = HashMap::new();
        for link in self
            .links
            .iter()
            .filter(|l| l.info.role == NodeRole::Replicant)
        {
            self.send_rlog(state, &link, seq, &entries, &mut cache);
        }
        // No allocation when there are no pending handshakes.
        let _ = state.pending.send(Some((seq, entries)));
    }

    pub(super) fn send_rlog(
        &self,
        state: &mut ReplicationState,
        link: &PeerLink,
        seq: u64,
        entries: &[RlogEntry],
        cache: &mut HashMap<CapabilityFlags, ClusterFrame>,
    ) {
        let Some(&previous) = state.sent.get(&link.link_id) else {
            return;
        };
        if seq <= previous {
            return; // The snapshot already covered this batch of post-apply hooks.
        }
        if seq != previous + 1 {
            link.require_resnapshot("missing metadata batch");
            return;
        }
        // A real batch still advances this peer's cursor if its negotiated
        // capabilities filter out every entry.
        let caps = link.negotiation.negotiated_capabilities
            & (CapabilityFlags::MQ_QUEUES
                | CapabilityFlags::STREAMS
                | CapabilityFlags::MGMT_AUTH_SYNC
                | CapabilityFlags::CLUSTER_CONFIG_UNSET
                | CapabilityFlags::COMPRESSED_SYNC);
        let frame = cache.entry(caps).or_insert_with(|| {
            maybe_compress_rlog_frame(
                ClusterFrame::RlogBatch {
                    seq,
                    entries: filter_rlog_for_peer(entries, caps),
                },
                caps,
            )
        });
        if link.send_sync_frame(frame.clone()) {
            if let ClusterFrame::CompressedFrame {
                uncompressed_len,
                payload,
            } = frame
            {
                self.sync_compression
                    .record_compressed_send(*uncompressed_len as usize, payload.len());
            }
            state.sent.insert(link.link_id, seq);
        }
    }
}

// Release all shard guards before invoking broker code.
fn replace_map<'a, V: Clone + 'a>(
    map: &dashmap::DashMap<String, V, ahash::RandomState>,
    incoming: impl Iterator<Item = (&'a String, &'a V)>,
    mut on_delete: impl FnMut(String),
) {
    let mut keep = HashSet::new();
    for (key, value) in incoming {
        keep.insert(key);
        map.insert(key.clone(), value.clone());
    }
    let mut deleted = Vec::new();
    map.retain(|key, _| {
        if keep.contains(key) {
            return true;
        }
        deleted.push(key.clone());
        false
    });
    for key in deleted {
        on_delete(key);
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
