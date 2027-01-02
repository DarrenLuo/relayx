//! Cluster engine startup, OpenRaft bootstrapping, manual `join`/`leave`, and graceful eviction.

use super::{ClusterCallbacks, ClusterEngine, PeerLink};
#[cfg(feature = "multi-raft-ds")]
use crate::bpapi::CapabilityFlags;
use crate::discovery::{DiscoveryStrategy, EvictionConfig, EvictionReport};
use crate::error::ClusterError;
use crate::protocol::{ClusterFrame, NodeInfo, NodeRole, SessionTransfer};
#[cfg(feature = "multi-raft-ds")]
use crate::raft::{raft_node_id, EmqxRaftNode};
use crate::raft::{
    ApplyCallback, ClusterRaftNetworkFactory, CoreRaftHandle, EmqxStateMachine, SnapshotCallback,
};
#[cfg(feature = "multi-raft-ds")]
use crate::replicated_ds::lsm_store::ShardRaftRpcReqPayload;
#[cfg(feature = "multi-raft-ds")]
use crate::replicated_ds::{MultiRaftDsConfig, MultiRaftDsEngine};
use relayx_common::time::now_epoch_ms;
#[cfg(feature = "multi-raft-ds")]
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

impl ClusterEngine {
    /// Start cluster listener, OpenRaft Core consensus, seed/DNS discovery dialer, route syncer,
    /// and heartbeat detector.
    pub async fn start(
        self: &Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> io::Result<SocketAddr> {
        if let Some(err) = self.init_error.lock().as_ref() {
            return Err(io::Error::new(err.kind(), err.to_string()));
        }
        let listener = TcpListener::bind(&self.config.bind_addr).await?;
        let local_addr = listener.local_addr()?;

        #[cfg(feature = "multi-raft-ds")]
        self.start_multi_raft_ds().await.map_err(|err| match err {
            ClusterError::InvalidConfig(_) => io::Error::new(io::ErrorKind::InvalidInput, err),
            ClusterError::Io(err) => err,
            other => io::Error::other(other),
        })?;
        if let Err(err) = self.start_openraft(shutdown_rx.clone()).await {
            self.rollback_multi_raft_ds().await;
            return Err(err);
        }

        tracing::info!(
            "Cluster engine started: node={} role={} bind={} advertise={} data_channels={} tls={}",
            self.config.node_id,
            self.config.role.as_str(),
            local_addr,
            self.config.advertise_addr,
            self.options.transport.data_channels.clamp(1, 16),
            self.tls.is_some()
        );

        #[cfg(feature = "multi-raft-ds")]
        {
            *self.shutdown_rx.lock() = Some(shutdown_rx.clone());
        }
        self.spawn_accept_loop(listener, shutdown_rx.clone());
        self.spawn_route_syncer_task(shutdown_rx.clone());
        self.spawn_raft_writer_task(shutdown_rx.clone());
        self.spawn_shard_ds_writers(shutdown_rx.clone());
        self.spawn_mq_streams_maintenance_task(shutdown_rx.clone());
        #[cfg(feature = "multi-raft-ds")]
        {
            if let Some(ds) = self.multi_raft_ds() {
                self.mq.hydrate_from_multi_raft_ds(&ds).await;
            }
            self.spawn_shard_voter_reconciler(shutdown_rx.clone());
        }

        let eng_hb = Arc::clone(self);
        tokio::spawn(async move {
            eng_hb.run_mesh_and_heartbeats(&mut shutdown_rx).await;
        });

        Ok(local_addr)
    }

    async fn rollback_multi_raft_ds(&self) {
        #[cfg(feature = "multi-raft-ds")]
        {
            let ds = self.multi_raft_ds.write().take();
            if let Some(ds) = ds {
                ds.shutdown().await;
            }
        }
    }

    async fn start_openraft(
        self: &Arc<Self>,
        mut raft_shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        if self.config.role != NodeRole::Core {
            return Ok(());
        }
        let (Some(shared_sm), Some(log_store)) =
            (self.shared_sm.clone(), self.pending_log_store.lock().take())
        else {
            return Ok(());
        };

        let weak_apply = Arc::downgrade(self);
        let apply_hook: ApplyCallback = Arc::new(move |idx, outcome| {
            if let Some(eng) = weak_apply.upgrade() {
                eng.apply_committed_outcome(idx, outcome);
            }
        });
        let weak_snap = Arc::downgrade(self);
        let snapshot_hook: SnapshotCallback = Arc::new(move |sm| {
            if let Some(eng) = weak_snap.upgrade() {
                eng.apply_installed_state_machine(sm);
            }
        });

        let sm = EmqxStateMachine::new(
            Arc::clone(&shared_sm),
            self.raft_storage.clone(),
            Some(apply_hook),
            Some(snapshot_hook),
        );
        let net_factory = ClusterRaftNetworkFactory::new(Arc::downgrade(self));
        let openraft_cfg = self
            .options
            .raft
            .to_openraft_config(self.options.cluster_name.clone());
        let handle = CoreRaftHandle::start(
            self.config.node_id.clone(),
            openraft_cfg,
            net_factory,
            log_store,
            sm,
            shared_sm,
            self.raft_storage.clone(),
        )
        .await?;

        *self.raft.write() = Some(handle.clone());
        handle
            .maybe_bootstrap_cluster(
                &self.options.core_voters,
                &self.config.advertise_addr,
                self.has_external_peers(),
            )
            .await?;

        let eng_sd = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if *raft_shutdown.borrow() {
                    break;
                }
                if raft_shutdown.changed().await.is_err() {
                    break;
                }
            }
            let handle = eng_sd.raft.write().take();
            if let Some(h) = handle {
                h.shutdown().await;
            }
        });

        Ok(())
    }

    pub(super) fn has_external_peers(&self) -> bool {
        if !self.config.seeds.is_empty() {
            return true;
        }
        match &self.options.discovery {
            Some(DiscoveryStrategy::Dns { .. }) => true,
            Some(DiscoveryStrategy::Static { seeds }) => !seeds.is_empty(),
            Some(DiscoveryStrategy::Manual) | None => false,
        }
    }

    #[cfg(feature = "multi-raft-ds")]
    async fn start_multi_raft_ds(self: &Arc<Self>) -> Result<(), ClusterError> {
        let Some(ref dir) = self.options.multi_raft_ds_dir else {
            return Ok(());
        };
        let shard_count = self.options.multi_raft_ds_shards;
        if shard_count == 0 || self.multi_raft_ds.read().is_some() {
            return Ok(());
        }
        if self.config.role != NodeRole::Core {
            return Err(ClusterError::InvalidConfig(
                "multi_raft_ds_dir is only supported on Core nodes".into(),
            ));
        }
        let cfg = MultiRaftDsConfig {
            node_id: self.config.node_id.clone(),
            advertise_addr: self.config.advertise_addr.clone(),
            shard_count,
            data_dir: dir.clone(),
            initial_voters: self.options.core_voters.clone(),
            has_external_peers: self.has_external_peers(),
            sync_writes: self.options.raft_fsync,
            raft_config: self.options.raft.clone(),
        };
        let engine = MultiRaftDsEngine::open_for_cluster(cfg, Arc::downgrade(self)).await?;
        *self.multi_raft_ds.write() = Some(engine);
        Ok(())
    }

    #[cfg(feature = "multi-raft-ds")]
    fn spawn_shard_voter_reconciler(self: &Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        if self.config.role != NodeRole::Core {
            return;
        }
        let Some(meta_raft) = self.raft_handle() else {
            return;
        };
        let eng = Arc::clone(self);
        tokio::spawn(async move {
            let mut meta_metrics = meta_raft.inner().metrics();
            let mut last_dial: HashMap<String, tokio::time::Instant> = HashMap::new();
            let mut retry = tokio::time::interval(Duration::from_millis(200));
            retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                if let Some(ds) = eng.multi_raft_ds() {
                    tokio::select! {
                        biased;
                        res = shutdown_rx.changed() => {
                            if res.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = eng.reconcile_shard_voters(&meta_raft, &ds, &mut last_dial) => {}
                    }
                }
                let has_ds = eng.multi_raft_ds().is_some();
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = meta_metrics.changed() => {
                        if res.is_err() {
                            break;
                        }
                    }
                    _ = eng.shard_reconcile_notify.notified() => {}
                    _ = retry.tick(), if has_ds => {}
                }
            }
        });
    }

    #[cfg(feature = "multi-raft-ds")]
    async fn reconcile_shard_voters(
        self: &Arc<Self>,
        meta_raft: &CoreRaftHandle,
        ds: &Arc<MultiRaftDsEngine>,
        last_dial: &mut HashMap<String, tokio::time::Instant>,
    ) {
        if self.left_cluster.load(Ordering::Acquire) {
            return;
        }
        let metrics = meta_raft.inner().metrics().borrow().clone();
        if metrics.current_leader.is_none() {
            return;
        }
        let mem = metrics.membership_config.membership();
        if mem.get_joint_config().len() != 1 {
            return;
        }
        let desired: Arc<BTreeMap<u64, EmqxRaftNode>> = Arc::new(
            mem.voter_ids()
                .filter_map(|id| {
                    mem.get_node(&id)
                        .cloned()
                        .or_else(|| {
                            (id == raft_node_id(&self.config.node_id)).then(|| {
                                EmqxRaftNode::new(
                                    self.config.node_id.clone(),
                                    self.config.advertise_addr.clone(),
                                )
                            })
                        })
                        .map(|node| (id, node))
                })
                .collect(),
        );
        if desired.is_empty() {
            return;
        }

        let self_raft_id = raft_node_id(&self.config.node_id);
        let now = tokio::time::Instant::now();
        for (&tid, node) in desired.iter() {
            if tid == self_raft_id
                || self.links.contains_key(&node.node_id)
                || node.addr.trim().is_empty()
            {
                continue;
            }
            let due = last_dial
                .get(&node.node_id)
                .is_none_or(|prev| now.duration_since(*prev) >= Duration::from_secs(1));
            if due {
                last_dial.insert(node.node_id.clone(), now);
                self.register_dynamic_seed(&node.addr);
                let eng = Arc::clone(self);
                let addr = node.addr.clone();
                tokio::spawn(async move {
                    let _ = eng.dial_peer(&addr).await;
                });
            }
        }
        last_dial.retain(|id, _| desired.values().any(|n| n.node_id == *id));

        let meta_applied = metrics
            .last_applied
            .map_or((0, 0), |id| (id.leader_id.term, id.index));
        let mut tasks = tokio::task::JoinSet::new();
        for sid in 0..ds.shard_count() {
            if tasks.len() >= 8 {
                let _ = tasks.join_next().await;
            }
            let eng = Arc::clone(self);
            let ds_c = Arc::clone(ds);
            let desired_c = Arc::clone(&desired);
            tasks.spawn(async move {
                eng.reconcile_single_shard(&ds_c, sid, self_raft_id, &desired_c, meta_applied)
                    .await;
            });
        }
        while tasks.join_next().await.is_some() {}
    }

    #[cfg(feature = "multi-raft-ds")]
    async fn reconcile_single_shard(
        self: &Arc<Self>,
        ds: &MultiRaftDsEngine,
        sid: u16,
        self_raft_id: u64,
        desired: &BTreeMap<u64, EmqxRaftNode>,
        meta_applied: (u64, u64),
    ) {
        let timeout = Duration::from_secs(3);
        if ds.is_shard_leader(sid) {
            let current = ds.shard_voter_ids(sid);
            for (&tid, node) in desired {
                if tid == self_raft_id || current.contains(&tid) {
                    continue;
                }
                let ready = self.links.get(&node.node_id).is_some_and(|l| {
                    l.negotiation
                        .negotiated_capabilities
                        .contains(CapabilityFlags::MULTI_RAFT_DS)
                });
                if ready {
                    let _ = ds
                        .add_shard_voter(sid, node.node_id.clone(), node.addr.clone(), timeout)
                        .await;
                }
            }
            let current = ds.shard_voter_ids(sid);
            for tid in current {
                if !desired.contains_key(&tid) && ds.shard_voter_ids(sid).len() > 1 {
                    let _ = ds.remove_shard_voter_id(sid, tid, timeout).await;
                }
            }
            return;
        }

        // If an evicted Core still leads this shard (because retain=false stopped its metadata
        // Raft updates), ask it to step down / remove itself using our committed metadata cursor.
        if !desired.contains_key(&self_raft_id) {
            return;
        }
        let Some(lid) = ds.shard_leader_id(sid) else {
            return;
        };
        if desired.contains_key(&lid) {
            return;
        }
        let Some(leader_name) = ds.shard_node_name(sid, lid) else {
            return;
        };
        let _ = self
            .send_shard_raft_rpc(
                &leader_name,
                sid,
                ShardRaftRpcReqPayload::SyncRemoveVoter {
                    target_raft_id: lid,
                    meta_applied_term: meta_applied.0,
                    meta_applied_index: meta_applied.1,
                },
                timeout,
            )
            .await;
    }

    /// Manually join a cluster by dialing peer `addr` (`host:port`), returning typed [`ClusterError`].
    pub async fn try_join(self: &Arc<Self>, addr: &str) -> Result<NodeInfo, ClusterError> {
        self.left_cluster.store(false, Ordering::Release);
        if let Some(h) = self.raft_handle() {
            h.resume_activity();
        }
        #[cfg(feature = "multi-raft-ds")]
        if let Some(ds) = self.multi_raft_ds() {
            ds.resume_activity();
        }
        let peer = self.dial_peer(addr).await.map_err(ClusterError::from)?;
        {
            let mut dyn_seeds = self.dynamic_seeds.write();
            if !dyn_seeds.iter().any(|s| s == addr) {
                dyn_seeds.push(addr.to_string());
            }
        }
        Ok(peer)
    }

    /// Manually join a cluster by dialing peer `addr` (`host:port`), exchanging snapshots & routes.
    pub async fn join(self: &Arc<Self>, addr: &str) -> Result<NodeInfo, String> {
        self.try_join(addr).await.map_err(String::from)
    }

    /// Gracefully leave the cluster: notify peers (`ClusterLeave`), close links, clear remote routes.
    pub async fn leave(self: &Arc<Self>) -> Result<(), String> {
        {
            let _state = self.replication.lock();
            self.left_cluster.store(true, Ordering::Release);
        }
        self.dynamic_seeds.write().clear();
        if let Some(h) = self.raft_handle() {
            h.pause_activity();
        }
        #[cfg(feature = "multi-raft-ds")]
        if let Some(ds) = self.multi_raft_ds() {
            ds.pause_activity();
        }

        let active_links: Vec<(String, Arc<PeerLink>)> = self
            .links
            .iter()
            .map(|e| (e.key().clone(), Arc::clone(e.value())))
            .collect();

        let leave_frame = ClusterFrame::ClusterLeave {
            node_id: self.config.node_id.clone(),
        };
        for (_, link) in &active_links {
            let _ = link.ctrl_tx.send(leave_frame.clone()).await;
        }
        if !active_links.is_empty() {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        for (id, link) in active_links {
            self.links.remove(&id);
            link.close();
        }
        self.known_peers.clear();
        self.routes.clear_remote_routes();
        Ok(())
    }

    /// Typed variant of [`Self::evict_all`] returning [`ClusterError`].
    pub async fn try_evict_all(
        self: &Arc<Self>,
        cfg: EvictionConfig,
    ) -> Result<EvictionReport, ClusterError> {
        let target_nodes = self.select_eviction_targets(&cfg);
        let clients = if let Some(cb) = self.get_callbacks() {
            cb.on_evict_list_clients().await
        } else {
            Vec::new()
        };

        let started_at_ms = self
            .eviction
            .begin(
                target_nodes.clone(),
                cfg.server_reference.clone(),
                clients.len() as u64,
            )
            .map_err(|_| ClusterError::EvictionBusy)?;

        let pace_delay = eviction_pace_delay(&cfg);
        for (idx, client_id) in clients.into_iter().enumerate() {
            if self.eviction.is_cancelled() {
                break;
            }
            let target_node = target_nodes.get(idx % target_nodes.len().max(1)).cloned();
            self.evict_single_client(&cfg, target_node.as_deref(), client_id)
                .await;
            if let Some(delay) = pace_delay {
                tokio::time::sleep(delay).await;
            }
        }

        if cfg.wait_takeover_ms > 0 && !self.eviction.is_cancelled() {
            tokio::time::sleep(Duration::from_millis(cfg.wait_takeover_ms)).await;
        }
        Ok(self.eviction.finish(started_at_ms))
    }

    /// Drain local clients and migrate their sessions to healthy peer Replicants before shutdown
    /// (mirrors EMQX `emqx_eviction_agent`).
    pub async fn evict_all(
        self: &Arc<Self>,
        cfg: EvictionConfig,
    ) -> Result<EvictionReport, String> {
        self.try_evict_all(cfg).await.map_err(String::from)
    }

    fn spawn_accept_loop(
        self: &Arc<Self>,
        listener: TcpListener,
        mut accept_shutdown: watch::Receiver<bool>,
    ) {
        let engine_accept = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        match res {
                            Ok((stream, peer)) => {
                                let Ok(permit) = Arc::clone(&engine_accept.handshake_sem).try_acquire_owned() else {
                                    tracing::warn!(%peer, "Cluster handshake overload");
                                    continue;
                                };
                                let _ = stream.set_nodelay(true);
                                let eng = Arc::clone(&engine_accept);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = eng.handle_inbound_connection(stream).await {
                                        tracing::debug!("Inbound peer connection closed: {}", e);
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::warn!("Cluster accept error: {}", e);
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                    _ = accept_shutdown.changed() => {
                        if *accept_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    fn spawn_route_syncer_task(self: &Arc<Self>, mut sync_shutdown: watch::Receiver<bool>) {
        if let Some(rx) = self.route_sync_rx.lock().take() {
            let eng = Arc::clone(self);
            tokio::spawn(async move {
                eng.run_route_syncer(rx, &mut sync_shutdown).await;
            });
        }
    }

    fn spawn_raft_writer_task(self: &Arc<Self>, mut writer_shutdown: watch::Receiver<bool>) {
        if self.config.role != NodeRole::Core {
            return;
        }
        if let Some(rx) = self.raft_write_rx.lock().take() {
            let eng = Arc::clone(self);
            tokio::spawn(async move {
                eng.run_raft_writer_task(rx, &mut writer_shutdown).await;
            });
        }
    }

    fn spawn_mq_streams_maintenance_task(
        self: &Arc<Self>,
        mut maint_shutdown: watch::Receiver<bool>,
    ) {
        let eng = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        if eng.mq.has_queues() || eng.streams.has_streams() {
                            let now = now_epoch_ms();
                            let _ = eng.mq.reclaim_expired_leases(now);
                            let _ = eng.streams.enforce_retention(now);
                        }
                    }
                    _ = maint_shutdown.changed() => {
                        if *maint_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    async fn evict_single_client(
        &self,
        cfg: &EvictionConfig,
        target_node: Option<&str>,
        client_id: String,
    ) {
        let Some(link) = target_node.and_then(|node| self.eviction_target(node)) else {
            self.eviction.record_failed();
            return;
        };
        let Some(cb) = self.get_callbacks() else {
            self.eviction.record_failed();
            return;
        };
        let redirect = cfg
            .server_reference
            .clone()
            .or_else(|| Some(link.info.mqtt_addr.clone()));
        let Some(session) = cb
            .on_evict_disconnect_client(client_id.clone(), redirect)
            .await
        else {
            self.eviction.record_failed();
            return;
        };
        self.eviction.record_evicted();
        if self
            .migrate_evicted_session(&link.info.node_id, cb.as_ref(), client_id, session)
            .await
        {
            self.eviction.record_migrated();
        } else {
            self.eviction.record_failed();
        }
    }

    pub(crate) fn eviction_target(&self, node: &str) -> Option<Arc<PeerLink>> {
        let link = self.links.get(node)?;
        (!link.closed.load(Ordering::Acquire) && !link.ctrl_tx.is_closed())
            .then(|| Arc::clone(link.value()))
    }

    /// Both drain and rebalance retain a rollback copy until the peer acknowledges the RPC.
    pub(crate) async fn migrate_evicted_session(
        &self,
        target: &str,
        cb: &dyn ClusterCallbacks,
        client_id: String,
        session: SessionTransfer,
    ) -> bool {
        let response = self
            .send_evict_session_rpc(target, session.clone(), Duration::from_secs(3))
            .await;
        if matches!(
            response,
            Ok(ClusterFrame::EvictSessionResp { accepted: true, .. })
        ) {
            cb.on_evict_commit_migration(client_id).await;
            true
        } else {
            cb.on_evict_restore_session(session).await;
            false
        }
    }

    fn select_eviction_targets(&self, cfg: &EvictionConfig) -> Vec<String> {
        if !cfg.migrate_to_nodes.is_empty() {
            return cfg
                .migrate_to_nodes
                .iter()
                .filter(|n| **n != self.config.node_id && self.links.contains_key(n.as_str()))
                .cloned()
                .collect();
        }
        let replicants: Vec<String> = self
            .links
            .iter()
            .filter(|e| e.value().info.role == NodeRole::Replicant)
            .map(|e| e.key().clone())
            .collect();
        if !replicants.is_empty() {
            return replicants;
        }
        self.links.iter().map(|e| e.key().clone()).collect()
    }
}

fn eviction_pace_delay(cfg: &EvictionConfig) -> Option<Duration> {
    let sess_rate = if cfg.sess_evict_rate > 0 {
        cfg.sess_evict_rate
    } else {
        usize::MAX
    };
    let rate = cfg.conn_evict_rate.min(sess_rate);
    if rate > 0 && rate < 100_000 {
        Some(Duration::from_micros((1_000_000u64 / rate as u64).max(1)))
    } else {
        None
    }
}
