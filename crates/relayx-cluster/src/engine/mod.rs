//! Core + Replicant Cluster Engine (`ClusterEngine`).
//!
//! Full EMQX Mria + ekka + gen_rpc + emqx_eviction_agent parity:
//! - Sharded multi-channel peer pool (4 parallel topic-hashed TCP/mTLS streams per remote peer)
//!   with QoS 1/2 credit-window backpressure flow control & idempotent retransmission
//! - Production Multi-Core OpenRaft consensus (`crate::raft`) with crash-safe WAL/HardState/Snapshot
//!   persistence (`crate::raft_storage`) and Raft §6 dynamic voter membership
//! - Static + DNS A/SRV discovery (`crate::discovery`), manual `join(addr)` / `leave()`,
//!   graceful session eviction (`EvictionAgent`), automatic connection rebalancing,
//!   Multi-Cluster Links with persistent WAN spillover buffer, and multi-shard Replicated DS
//! - Full `rlog` metadata & dynamic cluster configuration replication
//! - Zero-overhead single-node fast-path guards (`~1ns` when no remote routes exist)

pub mod config;
mod ds_rpc;
mod enterprise;
mod forwarding;
mod handshake;
mod lifecycle;
mod metadata;
mod peer;
mod replication;
pub mod route_sync;
mod shard_ds_rpc;
#[cfg(test)]
mod tests;

pub use config::{ClusterCallbacks, ClusterConfig, ClusterOptions, ClusterStatusView, NodeView};

use self::route_sync::SyncCompressionMetrics;
use crate::bpapi::PeerNegotiation;
use crate::cluster_link::ClusterLinkManager;
use crate::discovery::{DiscoveryStrategy, EvictionAgent};
use crate::mq::MessageQueueManager;
use crate::protocol::*;
use crate::raft::{
    ClusterMember, CoreRaftHandle, EmqxLogStore, RaftCommand, RaftRole, RaftStatus, SharedCoreState,
};
use crate::raft_storage::RaftStorage;
use crate::rebalance::RebalanceCoordinator;
#[cfg(feature = "multi-raft-ds")]
use crate::replicated_ds::MultiRaftDsEngine;
use crate::route_table::ClusterRouteTable;
use crate::streams::StreamManager;
use crate::tls::ClusterTlsContext;
use crate::transport::{ShardedPeerPool, TransportMetrics};
use ahash::RandomState;
use dashmap::DashMap;
use relayx_common::time::now_epoch_ms;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Instant;
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

pub(super) const MAX_CLUSTER_FRAME_SIZE: usize = 32 * 1024 * 1024;

pub(super) struct PendingRpc {
    expected: RpcResponseKind,
    tx: oneshot::Sender<ClusterFrame>,
}

enum RpcResponseKind {
    RegisterClient,
    Takeover,
    KickClient,
    EvictSession,
    Raft,
    ShardRaft(u16),
    ShardDsWrite,
    ShardDsRead,
    DsWrite,
    DsRead,
    ConfigPatch,
}

pub(super) struct PeerLink {
    pub(super) pending_rpcs: DashMap<u64, PendingRpc, RandomState>,
    pub(super) data_session_token: u64,
    pub(super) link_id: u64,
    pub(super) info: NodeInfo,
    pub(super) negotiation: PeerNegotiation,
    snapshot_rx: parking_lot::Mutex<Option<route_sync::SnapshotRx>>,
    pub(super) ctrl_tx: mpsc::Sender<ClusterFrame>,
    pub(super) shard_raft_tx: mpsc::Sender<ClusterFrame>,
    pub(super) pool: Arc<ShardedPeerPool>,
    pub(super) last_seen: parking_lot::Mutex<Instant>,
    pub(super) stats: parking_lot::Mutex<NodeStatsSummary>,
    pub(super) closed: AtomicBool,
    pub(super) close_tx: watch::Sender<bool>,
}

impl PeerLink {
    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.pending_rpcs.clear();
        let _ = self.close_tx.send(true);
        self.pool.close_all();
    }
}

/// Core + Replicant distributed clustering engine coordinating mesh networking,
/// Multi-Core OpenRaft consensus, sharded peer forwarding, and metadata replication.
pub struct ClusterEngine {
    /// Static cluster identity and network endpoint configuration.
    pub config: ClusterConfig,
    /// Extended enterprise clustering options (transport, Raft, discovery, mTLS).
    pub options: ClusterOptions,
    /// Advertised static identity of the local node.
    pub self_info: NodeInfo,
    /// Local read-only mirror of cluster-wide regular and shared routes.
    pub routes: ClusterRouteTable,
    /// Graceful session eviction controller (`emqx_eviction_agent`).
    pub eviction: Arc<EvictionAgent>,
    /// Multi-Cluster `Cluster Link` manager (`emqx_cluster_link` parity).
    pub cluster_links: Arc<ClusterLinkManager>,
    /// Automatic connection rebalance coordinator (`emqx_rebalance` parity).
    pub rebalance: Arc<RebalanceCoordinator>,
    /// Durable MQTT Queues (`$q/`) manager backed by sharded DS and OpenRaft metadata.
    pub mq: Arc<MessageQueueManager>,
    /// Durable MQTT Streams (`$s/`) manager backed by sharded DS time/offset indexes and OpenRaft.
    pub streams: Arc<StreamManager>,
    /// Atomic transport observability counters shared across all peer pools.
    pub transport_metrics: Arc<TransportMetrics>,
    /// Atomic compression telemetry for Core -> Replicant route & snapshot sync.
    pub sync_compression: Arc<SyncCompressionMetrics>,
    pub(super) started_at: Instant,
    /// Active full-duplex peer links keyed by remote `node_id`.
    pub(super) links: DashMap<String, Arc<PeerLink>, RandomState>,
    /// Discovered peer metadata keyed by `node_id`.
    pub(super) known_peers: DashMap<String, NodeInfo, RandomState>,
    /// Dynamically added seed addresses via `join(addr)` or `add_raft_voter`.
    pub(super) dynamic_seeds: parking_lot::RwLock<Vec<String>>,
    /// Active discovery strategy (Static, DNS A/SRV, or Manual).
    pub(super) discovery: parking_lot::RwLock<DiscoveryStrategy>,
    /// Cluster-wide shared subscription dispatch strategy.
    pub(super) shared_strategy: parking_lot::RwLock<SharedDispatchStrategy>,
    /// Set to true after explicit `leave()` to stop auto-redialing until `join()`.
    pub(super) left_cluster: AtomicBool,
    /// Last metadata batch mirrored here, independent of the Raft log index.
    pub(super) rlog_seq: AtomicU64,
    /// Serializes snapshot cuts, feed registration, post-commit hooks and callback replay.
    replication: parking_lot::Mutex<replication::ReplicationState>,
    /// Core authoritative global client ownership: `client_id -> owner_node_id`.
    pub(super) core_clients: DashMap<String, String, RandomState>,
    /// Core authoritative retained messages mirror (for snapshot bootstrap).
    pub(super) core_retained: DashMap<String, ForwardedMessage, RandomState>,
    replicated_dashboard_users: DashMap<String, ReplicatedDashboardUser, RandomState>,
    replicated_revoked_jtis: parking_lot::RwLock<BTreeMap<String, u64>>,
    replicated_api_keys: DashMap<String, ReplicatedApiKey, RandomState>,
    /// Replicated AuthN users mirror.
    pub(super) replicated_users: DashMap<String, ReplicatedUser, RandomState>,
    /// Replicated AuthZ ACL rules mirror.
    pub(super) replicated_acl: parking_lot::RwLock<Vec<ReplicatedAclRule>>,
    /// Replicated Banned entries mirror.
    pub(super) replicated_banned: DashMap<String, ReplicatedBanned, RandomState>,
    /// Replicated SQL rules mirror.
    pub(super) replicated_rules: DashMap<String, ReplicatedRule, RandomState>,
    /// Replicated live cluster configuration key-value mirror.
    pub(super) replicated_config: DashMap<String, String, RandomState>,
    /// Running OpenRaft handle (populated during `start()` on Core nodes).
    pub(super) raft: parking_lot::RwLock<Option<CoreRaftHandle>>,
    /// Shared replicated state machine accessible for local reads on Core nodes.
    pub(super) shared_sm: Option<Arc<SharedCoreState>>,
    /// Optional crash-safe disk persistence backend for Core OpenRaft nodes.
    pub(super) raft_storage: Option<Arc<RaftStorage>>,
    /// Pre-recovered OpenRaft log store consumed once by `start()`.
    pub(super) pending_log_store: parking_lot::Mutex<Option<EmqxLogStore>>,
    /// Strict-FIFO async write queue bridging sync replication APIs to OpenRaft.
    raft_write_dropped: AtomicU64,
    pub(super) raft_write_tx: mpsc::Sender<RaftCommand>,
    pub(super) raft_write_rx: parking_lot::Mutex<Option<mpsc::Receiver<RaftCommand>>>,
    handshake_sem: Arc<Semaphore>,
    raft_rpc_sem: Arc<Semaphore>,
    #[cfg(feature = "multi-raft-ds")]
    pub(super) shard_raft_rpc_sem: Arc<Semaphore>,
    general_rpc_sem: Arc<Semaphore>,
    #[cfg(test)]
    snapshot_inline_limit: AtomicU64,
    pub(super) next_req_id: AtomicU64,
    /// Route syncer channel (coalesces local `RouteOp`s before pushing to Core).
    route_resync_needed: AtomicBool,
    route_resync_wake: tokio::sync::Notify,
    pub(super) route_sync_tx: mpsc::Sender<RouteOp>,
    pub(super) route_sync_rx: parking_lot::Mutex<Option<mpsc::Receiver<RouteOp>>>,
    /// Optional pre-loaded inter-node mTLS context (applied to control & all 4 data channels).
    pub(super) tls: Option<Arc<ClusterTlsContext>>,
    /// Optional sharded Multi-Raft `fjall` LSM Durable Storage engine.
    #[cfg(feature = "multi-raft-ds")]
    pub(super) multi_raft_ds: parking_lot::RwLock<Option<Arc<MultiRaftDsEngine>>>,
    /// Wakes the per-Core shard voter reconciler after metadata membership changes.
    #[cfg(feature = "multi-raft-ds")]
    pub(super) shard_reconcile_notify: tokio::sync::Notify,
    #[cfg(feature = "multi-raft-ds")]
    pub(super) shutdown_rx: parking_lot::Mutex<Option<watch::Receiver<bool>>>,
    /// Learned Core Multi-Raft DS shard count cached on Replicants (`0` = unknown).
    pub(super) remote_ds_shard_count: AtomicU16,
    /// Replicant / non-leader cache of recognized shard leaders (`shard_id -> Core node_id`).
    pub(super) shard_leaders: DashMap<u16, String, RandomState>,
    /// Per-shard parallel fire-and-forget async DS write queues (used when Multi-Raft DS is active).
    pub(super) shard_ds_write_txs:
        parking_lot::RwLock<Vec<mpsc::Sender<crate::replicated_ds::ShardDsCommand>>>,
    pub(super) shard_ds_write_dropped: AtomicU64,
    /// Deferred initialization error surfaced by `start()`.
    pub(super) init_error: parking_lot::Mutex<Option<io::Error>>,
    pub(super) callbacks: parking_lot::RwLock<Option<Weak<dyn ClusterCallbacks>>>,
}

struct PreparedCoreRaft {
    shared_sm: Option<Arc<SharedCoreState>>,
    storage: Option<Arc<RaftStorage>>,
    log_store: Option<EmqxLogStore>,
    recovered: RecoveredCoreMeta,
}

impl ClusterEngine {
    /// Construct a [`ClusterEngine`] using default [`ClusterOptions`].
    pub fn new(config: ClusterConfig) -> Arc<Self> {
        Self::with_options(config, ClusterOptions::default())
    }

    /// Fallible constructor that immediately surfaces Raft persistence or mTLS certificate errors.
    pub fn open_with_options(
        config: ClusterConfig,
        options: ClusterOptions,
    ) -> io::Result<Arc<Self>> {
        Self::build_engine(config, options)
    }

    /// Construct a [`ClusterEngine`] with explicit [`ClusterOptions`] (defers I/O init errors to `start()`).
    pub fn with_options(config: ClusterConfig, options: ClusterOptions) -> Arc<Self> {
        match Self::build_engine(config.clone(), options.clone()) {
            Ok(eng) => eng,
            Err(err) => {
                tracing::error!("ClusterEngine initialization error: {}", err);
                let mut fallback_opts = options;
                fallback_opts.raft_data_dir = None;
                fallback_opts.tls = None;
                let eng = Self::build_engine_in_memory(config, fallback_opts);
                *eng.init_error.lock() = Some(err);
                eng
            }
        }
    }

    fn build_engine(config: ClusterConfig, options: ClusterOptions) -> io::Result<Arc<Self>> {
        #[cfg(not(feature = "multi-raft-ds"))]
        if options.multi_raft_ds_dir.is_some() && options.multi_raft_ds_shards > 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "multi_raft_ds_dir is configured, but relayx-cluster was built without the `multi-raft-ds` feature",
            ));
        }
        #[cfg(feature = "multi-raft-ds")]
        let options = {
            let mut options = options;
            if config.role != NodeRole::Core
                || options.multi_raft_ds_dir.is_none()
                || options.multi_raft_ds_shards == 0
            {
                options
                    .bpapi
                    .capabilities
                    .remove(crate::bpapi::CapabilityFlags::MULTI_RAFT_DS);
            }
            options
        };
        let tls = match &options.tls {
            Some(tls_cfg) => Some(Arc::new(ClusterTlsContext::from_config(tls_cfg)?)),
            None => None,
        };

        let now_ms = now_epoch_ms();
        let self_info = NodeInfo {
            node_id: config.node_id.clone(),
            role: config.role,
            cluster_addr: config.advertise_addr.clone(),
            mqtt_addr: config.mqtt_addr.clone(),
            started_at_ms: now_ms,
        };

        let mut prepared = Self::prepare_core_raft(&config, &options, &self_info, now_ms)?;
        let recovered = std::mem::take(&mut prepared.recovered);
        let eng = Self::assemble_engine(config, options, self_info, prepared, tls);

        if let Some(snap) = recovered.snapshot {
            eng.apply_snapshot_and_metadata(snap, crate::bpapi::CapabilityFlags::ALL_CURRENT, true);
        }
        if let Some(ref sm) = eng.shared_sm {
            sm.with_state(|state| {
                eng.mq.hydrate_from_state(&state.queues, &state.ds);
                eng.streams.hydrate_from_state(&state.streams, &state.ds);
            });
        }
        for (cid, owner) in recovered.clients {
            eng.core_clients.insert(cid, owner);
        }
        for peer in recovered.members {
            eng.known_peers.insert(peer.node_id.clone(), peer);
        }
        Ok(eng)
    }

    fn prepare_core_raft(
        config: &ClusterConfig,
        options: &ClusterOptions,
        self_info: &NodeInfo,
        now_ms: u64,
    ) -> io::Result<PreparedCoreRaft> {
        let mut recovered = RecoveredCoreMeta::default();
        if config.role != NodeRole::Core {
            return Ok(PreparedCoreRaft {
                shared_sm: None,
                storage: None,
                log_store: None,
                recovered,
            });
        }

        let (storage, log_store, shared_sm) = if let Some(ref dir) = options.raft_data_dir {
            let st = Arc::new(RaftStorage::open(dir, options.raft_fsync)?);
            let mut rec = st.recover()?;
            let sm = SharedCoreState::from_snapshot(options.shared_strategy, rec.snapshot.take())?;
            let ls = EmqxLogStore::from_recovered(Arc::clone(&st), rec);
            (Some(st), ls, sm)
        } else {
            let sm = SharedCoreState::new(options.shared_strategy);
            (None, EmqxLogStore::new_in_memory(), sm)
        };

        let last_applied = shared_sm.last_applied_index();
        if last_applied > 0 {
            shared_sm.with_state(|state| {
                recovered.snapshot = Some(state.to_cluster_snapshot());
                recovered.clients = state
                    .clients
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                recovered.members = state
                    .members
                    .values()
                    .filter(|m| m.node_id != config.node_id && m.active)
                    .map(|m| NodeInfo {
                        node_id: m.node_id.clone(),
                        role: m.role,
                        cluster_addr: m.cluster_addr.clone(),
                        mqtt_addr: m.mqtt_addr.clone(),
                        started_at_ms: now_ms,
                    })
                    .collect();
            });
        }
        shared_sm.with_state_mut(|state| {
            state
                .members
                .insert(self_info.node_id.clone(), ClusterMember::from(self_info));
        });

        Ok(PreparedCoreRaft {
            shared_sm: Some(shared_sm),
            storage,
            log_store: Some(log_store),
            recovered,
        })
    }

    fn build_engine_in_memory(config: ClusterConfig, options: ClusterOptions) -> Arc<Self> {
        let now_ms = now_epoch_ms();
        let self_info = NodeInfo {
            node_id: config.node_id.clone(),
            role: config.role,
            cluster_addr: config.advertise_addr.clone(),
            mqtt_addr: config.mqtt_addr.clone(),
            started_at_ms: now_ms,
        };
        let strategy = options.shared_strategy;
        let (shared_sm, log_store) = if config.role == NodeRole::Core {
            let sm = SharedCoreState::new(strategy);
            sm.with_state_mut(|state| {
                state
                    .members
                    .insert(self_info.node_id.clone(), ClusterMember::from(&self_info));
            });
            (Some(sm), Some(EmqxLogStore::new_in_memory()))
        } else {
            (None, None)
        };
        let prepared = PreparedCoreRaft {
            shared_sm,
            storage: None,
            log_store,
            recovered: RecoveredCoreMeta::default(),
        };
        Self::assemble_engine(config, options, self_info, prepared, None)
    }

    fn assemble_engine(
        config: ClusterConfig,
        options: ClusterOptions,
        self_info: NodeInfo,
        prepared: PreparedCoreRaft,
        tls: Option<Arc<ClusterTlsContext>>,
    ) -> Arc<Self> {
        let shared_strategy = options.shared_strategy;
        let (route_sync_tx, route_sync_rx) = mpsc::channel(4096);
        let (raft_write_tx, raft_write_rx) = mpsc::channel(4096);
        let routes = ClusterRouteTable::new(config.node_id.clone());
        let discovery = options
            .discovery
            .clone()
            .unwrap_or_else(|| DiscoveryStrategy::Static {
                seeds: config.seeds.clone(),
            });

        let cluster_links = ClusterLinkManager::new(if options.cluster_name.is_empty() {
            config.node_id.clone()
        } else {
            options.cluster_name.clone()
        });
        Arc::new_cyclic(|weak| Self {
            config,
            options,
            self_info,
            routes,
            eviction: Arc::new(EvictionAgent::new()),
            cluster_links,
            rebalance: Arc::new(RebalanceCoordinator::new()),
            mq: MessageQueueManager::with_cluster(weak.clone()),
            streams: StreamManager::with_cluster(weak.clone()),
            transport_metrics: Arc::new(TransportMetrics::default()),
            sync_compression: Arc::new(SyncCompressionMetrics::default()),
            started_at: Instant::now(),
            links: DashMap::with_hasher(RandomState::new()),
            known_peers: DashMap::with_hasher(RandomState::new()),
            dynamic_seeds: parking_lot::RwLock::new(Vec::new()),
            discovery: parking_lot::RwLock::new(discovery),
            shared_strategy: parking_lot::RwLock::new(shared_strategy),
            left_cluster: AtomicBool::new(false),
            rlog_seq: AtomicU64::new(0),
            replication: parking_lot::Mutex::default(),
            core_clients: DashMap::with_hasher(RandomState::new()),
            core_retained: DashMap::with_hasher(RandomState::new()),
            replicated_dashboard_users: DashMap::with_hasher(RandomState::new()),
            replicated_revoked_jtis: parking_lot::RwLock::default(),
            replicated_api_keys: DashMap::with_hasher(RandomState::new()),
            replicated_users: DashMap::with_hasher(RandomState::new()),
            replicated_acl: parking_lot::RwLock::new(Vec::new()),
            replicated_banned: DashMap::with_hasher(RandomState::new()),
            replicated_rules: DashMap::with_hasher(RandomState::new()),
            replicated_config: DashMap::with_hasher(RandomState::new()),
            raft: parking_lot::RwLock::new(None),
            shared_sm: prepared.shared_sm,
            raft_storage: prepared.storage,
            pending_log_store: parking_lot::Mutex::new(prepared.log_store),
            raft_write_dropped: AtomicU64::new(0),
            raft_write_tx,
            raft_write_rx: parking_lot::Mutex::new(Some(raft_write_rx)),
            handshake_sem: Arc::new(Semaphore::new(128)),
            raft_rpc_sem: Arc::new(Semaphore::new(256)),
            #[cfg(feature = "multi-raft-ds")]
            shard_raft_rpc_sem: Arc::new(Semaphore::new(512)),
            general_rpc_sem: Arc::new(Semaphore::new(512)),
            #[cfg(test)]
            snapshot_inline_limit: AtomicU64::new(route_sync::MAX_DECOMPRESSED_FRAME_SIZE as u64),
            next_req_id: AtomicU64::new(1),
            route_resync_needed: AtomicBool::new(false),
            route_resync_wake: tokio::sync::Notify::new(),
            route_sync_tx,
            route_sync_rx: parking_lot::Mutex::new(Some(route_sync_rx)),
            tls,
            #[cfg(feature = "multi-raft-ds")]
            multi_raft_ds: parking_lot::RwLock::new(None),
            #[cfg(feature = "multi-raft-ds")]
            shard_reconcile_notify: tokio::sync::Notify::new(),
            #[cfg(feature = "multi-raft-ds")]
            shutdown_rx: parking_lot::Mutex::new(None),
            remote_ds_shard_count: AtomicU16::new(0),
            shard_leaders: DashMap::with_hasher(RandomState::new()),
            shard_ds_write_txs: parking_lot::RwLock::new(Vec::new()),
            shard_ds_write_dropped: AtomicU64::new(0),
            init_error: parking_lot::Mutex::new(None),
            callbacks: parking_lot::RwLock::new(None),
        })
    }

    pub(super) fn raft_handle(&self) -> Option<CoreRaftHandle> {
        self.raft.read().clone()
    }

    /// Return `true` if inter-node mTLS encryption is enabled on this cluster engine.
    pub fn is_tls_enabled(&self) -> bool {
        self.tls.is_some()
    }

    /// Attach a weak reference to the broker's [`ClusterCallbacks`] implementation.
    pub fn set_callbacks(&self, cb: Weak<dyn ClusterCallbacks>) {
        let _guard = self.replication.lock();
        *self.callbacks.write() = Some(cb);
        if self.config.enabled
            && self.shared_sm.is_some()
            && self.rlog_seq.load(Ordering::Acquire) > 0
        {
            // Mirrors represent exactly the callbacks already processed under this barrier.
            // The live state machine may have applied a later batch with hooks still pending.
            self.replay_state_to_callbacks();
        }
    }

    pub(super) fn get_callbacks(&self) -> Option<Arc<dyn ClusterCallbacks>> {
        self.callbacks.read().as_ref().and_then(Weak::upgrade)
    }

    /// Update cluster discovery strategy at runtime (Static / DNS A / DNS SRV / Manual).
    pub fn set_discovery_strategy(&self, strategy: DiscoveryStrategy) {
        *self.discovery.write() = strategy;
    }

    /// Return the currently configured cluster peer discovery strategy.
    pub fn discovery_strategy(&self) -> DiscoveryStrategy {
        self.discovery.read().clone()
    }

    /// Return the active cluster-wide shared subscription dispatch strategy.
    #[inline]
    pub fn shared_dispatch_strategy(&self) -> SharedDispatchStrategy {
        *self.shared_strategy.read()
    }

    /// Update shared subscription dispatch strategy locally and replicate across the cluster.
    pub fn set_shared_dispatch_strategy(&self, strategy: SharedDispatchStrategy) {
        self.replicate_metadata_entry(RlogEntry::SharedStrategySet(strategy));
    }

    /// Query Raft consensus status (returns `Some` on Core nodes, `None` on Replicants).
    pub fn raft_status(&self) -> Option<RaftStatus> {
        if let Some(handle) = self.raft_handle() {
            return Some(handle.status());
        }
        if self.config.role != NodeRole::Core {
            return None;
        }
        let last_applied = self
            .shared_sm
            .as_ref()
            .map(|s| s.last_applied_index())
            .unwrap_or(0);
        let (persisted_term, snapshot_index, wal_bytes) = match &self.raft_storage {
            Some(st) => (st.persisted_term(), st.snapshot_index(), st.wal_bytes()),
            None => (0, 0, 0),
        };
        let mut voters = self.options.core_voters.clone();
        if !voters.iter().any(|v| v == &self.config.node_id) {
            voters.push(self.config.node_id.clone());
        }
        voters.sort();
        voters.dedup();
        Some(RaftStatus {
            node_id: self.config.node_id.clone(),
            role: RaftRole::Follower,
            term: persisted_term,
            leader_id: None,
            commit_index: last_applied,
            last_applied,
            last_log_index: last_applied,
            snapshot_last_index: snapshot_index,
            voters,
            persisted_term,
            snapshot_index,
            wal_bytes,
        })
    }

    /// Return `true` if this Core node is currently the OpenRaft Leader.
    pub fn is_raft_leader(&self) -> bool {
        self.raft_handle().is_some_and(|h| h.is_leader())
    }

    /// Return number of active dedicated parallel TCP/mTLS data channels for a given peer.
    pub fn peer_active_data_channels(&self, peer_id: &str) -> usize {
        self.links
            .get(peer_id)
            .map(|l| l.pool.active_stream_count())
            .unwrap_or(0)
    }

    /// Total active parallel data channels across all connected peers.
    pub fn total_active_data_channels(&self) -> usize {
        self.links
            .iter()
            .map(|e| e.value().pool.active_stream_count())
            .sum()
    }

    /// List all replicated AuthN users mirrored on this node.
    pub fn list_replicated_users(&self) -> Vec<ReplicatedUser> {
        self.replicated_users
            .iter()
            .map(|e| e.value().clone())
            .collect()
    }

    /// List all replicated AuthZ ACL rules mirrored on this node.
    pub fn list_replicated_acl_rules(&self) -> Vec<ReplicatedAclRule> {
        self.replicated_acl.read().clone()
    }

    /// List all replicated banned entries mirrored on this node.
    pub fn list_replicated_banned(&self) -> Vec<(String, ReplicatedBanned)> {
        self.replicated_banned
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect()
    }

    /// List all replicated SQL rules mirrored on this node.
    pub fn list_replicated_rules(&self) -> Vec<ReplicatedRule> {
        self.replicated_rules
            .iter()
            .map(|e| e.value().clone())
            .collect()
    }

    /// Return a point-in-time snapshot of the Raft-replicated cluster configuration key-value map.
    pub fn cluster_config(&self) -> BTreeMap<String, String> {
        self.replicated_config
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect()
    }

    /// List all cluster nodes (self + connected peers) for `/api/v5/nodes`.
    pub fn list_nodes(&self) -> Vec<NodeView> {
        let local_stats = self
            .get_callbacks()
            .map(|cb| cb.collect_local_stats())
            .unwrap_or_default();

        let mut nodes = vec![NodeView {
            node: self.config.node_id.clone(),
            role: self.config.role,
            node_status: if self.eviction.is_evicting() {
                "evicting"
            } else {
                "running"
            },
            cluster_addr: self.config.advertise_addr.clone(),
            mqtt_addr: self.config.mqtt_addr.clone(),
            connections: local_stats.connections,
            sessions: local_stats.sessions,
            subscriptions: local_stats.subscriptions,
            messages_received: local_stats.messages_received,
            messages_sent: local_stats.messages_sent,
            uptime: self.started_at.elapsed().as_secs(),
        }];

        for entry in self.links.iter() {
            let link = entry.value();
            let st = link.stats.lock().clone();
            nodes.push(NodeView {
                node: link.info.node_id.clone(),
                role: link.info.role,
                node_status: "running",
                cluster_addr: link.info.cluster_addr.clone(),
                mqtt_addr: link.info.mqtt_addr.clone(),
                connections: st.connections,
                sessions: st.sessions,
                subscriptions: st.subscriptions,
                messages_received: st.messages_received,
                messages_sent: st.messages_sent,
                uptime: st.uptime_secs,
            });
        }
        nodes
    }

    /// Return the current number of active connected cluster peers.
    pub fn connected_peer_count(&self) -> usize {
        self.links.len()
    }

    /// Comprehensive cluster status view for `/api/v5/cluster`.
    pub fn cluster_status(&self) -> ClusterStatusView {
        let mut running_nodes = vec![self.config.node_id.clone()];
        let mut core_nodes = Vec::new();
        let mut replicant_nodes = Vec::new();
        match self.config.role {
            NodeRole::Core => core_nodes.push(self.config.node_id.clone()),
            NodeRole::Replicant => replicant_nodes.push(self.config.node_id.clone()),
        }
        for e in self.links.iter() {
            let info = &e.value().info;
            running_nodes.push(info.node_id.clone());
            match info.role {
                NodeRole::Core => core_nodes.push(info.node_id.clone()),
                NodeRole::Replicant => replicant_nodes.push(info.node_id.clone()),
            }
        }
        running_nodes.sort();
        core_nodes.sort();
        replicant_nodes.sort();

        ClusterStatusView {
            name: self.options.cluster_name.clone(),
            node: self.config.node_id.clone(),
            role: self.config.role,
            running_nodes,
            core_nodes,
            replicant_nodes,
            discovery_strategy: self.discovery.read().name().to_string(),
            shared_dispatch_strategy: self.shared_dispatch_strategy(),
            raft: self.raft_status(),
            eviction: self.eviction.status(),
            transport: self
                .transport_metrics
                .snapshot(self.total_active_data_channels()),
            tls_enabled: self.tls.is_some(),
            capabilities: self.cluster_capabilities(),
        }
    }
}

#[derive(Default)]
struct RecoveredCoreMeta {
    snapshot: Option<ClusterSnapshot>,
    clients: Vec<(String, String)>,
    members: Vec<NodeInfo>,
}
