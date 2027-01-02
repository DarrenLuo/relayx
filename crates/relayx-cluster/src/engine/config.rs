//! Configuration, status views, and broker callback trait for [`super::ClusterEngine`].

use crate::bpapi::{BpapiConfig, ClusterCapabilitiesView};
use crate::discovery::{DiscoveryStrategy, EvictionStatus};
use crate::protocol::{
    ForwardedMessage, NodeRole, NodeStatsSummary, ReplicatedAclRule, ReplicatedApiKey,
    ReplicatedBanned, ReplicatedDashboardUser, ReplicatedRule, ReplicatedUser, SessionTransfer,
    SharedDispatchStrategy,
};
use crate::raft::{RaftConfig, RaftStatus};
use crate::replicated_ds::DEFAULT_DS_SHARDS;
use crate::tls::ClusterTlsConfig;
use crate::transport::{TransportConfig, TransportMetricsView};
use async_trait::async_trait;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Core static clustering configuration passed to [`super::ClusterEngine::new`].
#[derive(Debug, Clone)]
pub struct ClusterConfig {
    /// Enable inter-node networking and replication (`false` = single-node zero-overhead mode).
    pub enabled: bool,
    /// Unique identifier for this broker node (e.g. `"relayx@10.0.0.1"`).
    pub node_id: String,
    /// Topology role (`Core` or `Replicant`).
    pub role: NodeRole,
    /// Local TCP bind address for inter-node cluster traffic (e.g. `"0.0.0.0:5369"`).
    pub bind_addr: String,
    /// Reachable inter-node address advertised to peer nodes (e.g. `"10.0.0.1:5369"`).
    pub advertise_addr: String,
    /// Advertised MQTT client listener address used in `ServerReference` redirects.
    pub mqtt_addr: String,
    /// Static seed peer cluster addresses (`host:port`).
    pub seeds: Vec<String>,
    /// Periodic heartbeat & mesh maintenance interval in seconds.
    pub heartbeat_interval_secs: u64,
    /// Peer inactivity threshold in seconds before reaping dead links.
    pub peer_timeout_secs: u64,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_id: "relayx@127.0.0.1".to_string(),
            role: NodeRole::Core,
            bind_addr: "0.0.0.0:5369".to_string(),
            advertise_addr: "127.0.0.1:5369".to_string(),
            mqtt_addr: "127.0.0.1:1883".to_string(),
            seeds: Vec::new(),
            heartbeat_interval_secs: 2,
            peer_timeout_secs: 10,
        }
    }
}

/// Extended enterprise clustering options (passed via `ClusterEngine::with_options` without
/// breaking existing `ClusterConfig` struct literals).
#[derive(Debug, Clone)]
pub struct ClusterOptions {
    /// Logical cluster name reported in `/api/v5/cluster`.
    pub cluster_name: String,
    /// Sharded multi-channel transport pool and QoS 1/2 flow-control settings.
    pub transport: TransportConfig,
    /// Discrete tick-based Multi-Core Raft consensus tuning parameters.
    pub raft: RaftConfig,
    /// Optional peer discovery strategy (defaults to `DiscoveryStrategy::Static { seeds: config.seeds }`).
    pub discovery: Option<DiscoveryStrategy>,
    /// Cluster-wide shared subscription dispatch strategy (default: `RoundRobin`).
    pub shared_strategy: SharedDispatchStrategy,
    /// Optional initial list of Core node IDs forming a Multi-Core Raft consensus group.
    pub core_voters: Vec<String>,
    /// Optional directory for crash-safe Raft WAL, hardstate, and snapshot persistence.
    pub raft_data_dir: Option<PathBuf>,
    /// Call `sync_all()` on Raft hardstate, WAL, and snapshot writes (default: `true`).
    pub raft_fsync: bool,
    /// Optional inter-node mTLS configuration encrypting control + all 4 sharded data channels.
    pub tls: Option<ClusterTlsConfig>,
    /// `bpapi` wire protocol version range & capability flags for rolling upgrades.
    pub bpapi: BpapiConfig,
    /// Optional local shard directory. Requires the `multi-raft-ds` feature unless the shard count is zero.
    pub multi_raft_ds_dir: Option<PathBuf>,
    /// Number of independent OpenRaft shards for `MultiRaftDsEngine`.
    pub multi_raft_ds_shards: u16,
}

impl Default for ClusterOptions {
    fn default() -> Self {
        Self {
            cluster_name: "relayxcl".to_string(),
            transport: TransportConfig::default(),
            raft: RaftConfig::default(),
            discovery: None,
            shared_strategy: SharedDispatchStrategy::RoundRobin,
            core_voters: Vec::new(),
            raft_data_dir: None,
            raft_fsync: true,
            tls: None,
            bpapi: BpapiConfig::default(),
            multi_raft_ds_dir: None,
            multi_raft_ds_shards: DEFAULT_DS_SHARDS,
        }
    }
}

/// Snapshot view of a cluster node exposed by `/api/v5/nodes`.
#[derive(Debug, Clone, Serialize)]
pub struct NodeView {
    /// Cluster node identifier.
    pub node: String,
    /// Node role (`core` or `replicant`).
    pub role: NodeRole,
    /// Lifecycle status string (`"running"` or `"evicting"`).
    pub node_status: &'static str,
    /// Advertised inter-node cluster address.
    pub cluster_addr: String,
    /// Advertised MQTT client address.
    pub mqtt_addr: String,
    /// Currently connected MQTT client count.
    pub connections: u64,
    /// Active/persistent session count.
    pub sessions: u64,
    /// Local subscription count.
    pub subscriptions: u64,
    /// Cumulative received MQTT messages.
    pub messages_received: u64,
    /// Cumulative delivered MQTT messages.
    pub messages_sent: u64,
    /// Node uptime in seconds.
    pub uptime: u64,
}

/// Comprehensive EMQX `/api/v5/cluster` status snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct ClusterStatusView {
    /// Logical cluster name.
    pub name: String,
    /// Local node identifier.
    pub node: String,
    /// Local node role.
    pub role: NodeRole,
    /// Sorted list of all running node IDs (local + connected peers).
    pub running_nodes: Vec<String>,
    /// Sorted list of active Core node IDs.
    pub core_nodes: Vec<String>,
    /// Sorted list of active Replicant node IDs.
    pub replicant_nodes: Vec<String>,
    /// Active peer discovery strategy name.
    pub discovery_strategy: String,
    /// Active cluster-wide shared subscription dispatch strategy.
    pub shared_dispatch_strategy: SharedDispatchStrategy,
    /// Core Raft consensus status (`None` on Replicant nodes).
    pub raft: Option<RaftStatus>,
    /// Live graceful eviction status snapshot.
    pub eviction: EvictionStatus,
    /// Sharded peer pool transport metrics snapshot.
    pub transport: TransportMetricsView,
    /// Whether inter-node mTLS is active.
    pub tls_enabled: bool,
    /// Negotiated `bpapi` rolling-upgrade capability matrix across connected peers.
    pub capabilities: ClusterCapabilitiesView,
}

/// Callback hooks implemented by `relayx-core::Broker` to process incoming cluster events.
///
/// Phase 2+ hooks carry default no-op implementations to guarantee 100% backward compatibility.
#[async_trait]
pub trait ClusterCallbacks: Send + Sync + 'static {
    /// Deliver a message forwarded from a remote node ONLY to local regular subscribers.
    fn on_remote_publish(&self, msg: ForwardedMessage);
    /// Deliver a shared-subscription message forwarded from a remote node to ONE local member.
    fn on_remote_shared_publish(&self, group: String, filter: String, msg: ForwardedMessage);
    /// Replicate a retained message upsert from Core into the local retainer.
    fn on_remote_retained_put(&self, msg: ForwardedMessage);
    /// Replicate a retained message deletion from Core into the local retainer.
    fn on_remote_retained_del(&self, topic: String);
    /// Execute step-down & session export on this node for cross-node Session Takeover.
    async fn on_remote_takeover(
        &self,
        client_id: String,
        clean_start: bool,
    ) -> Option<SessionTransfer>;
    /// Kick a locally connected client requested by a remote management node.
    async fn on_remote_kick(&self, client_id: String) -> bool;
    /// Collect local node statistics for cluster heartbeat aggregation.
    fn collect_local_stats(&self) -> NodeStatsSummary;

    /// Create or replace a dashboard account received from Core.
    fn on_remote_dashboard_user_put(&self, _user: ReplicatedDashboardUser) {}
    /// Remove a dashboard account by username.
    fn on_remote_dashboard_user_del(&self, _username: &str) {}
    /// Revoke a dashboard token until its expiration in Unix seconds.
    fn on_remote_jwt_revoke(&self, _jti: &str, _expires_at_secs: u64) {}
    /// Create or replace a management API key received from Core.
    fn on_remote_api_key_put(&self, _key: ReplicatedApiKey) {}
    /// Remove a management API key by application ID.
    fn on_remote_api_key_del(&self, _app_id: &str) {}

    /// Apply a replicated AuthN user upsert received from Core.
    fn on_remote_user_put(&self, _user: ReplicatedUser) {}
    /// Apply a replicated AuthN user deletion received from Core.
    fn on_remote_user_del(&self, _username: String) {}
    /// Apply a replicated full AuthZ ACL rule replacement received from Core.
    fn on_remote_acl_set(&self, _rules: Vec<ReplicatedAclRule>) {}
    /// Apply a replicated single AuthZ ACL rule upsert received from Core.
    fn on_remote_acl_put(&self, _rule: ReplicatedAclRule) {}
    /// Apply a replicated single AuthZ ACL rule deletion received from Core.
    fn on_remote_acl_del(&self, _rule_id: String) {}
    /// Apply a replicated banned entry upsert received from Core.
    fn on_remote_banned_put(&self, _key: String, _banned: ReplicatedBanned) {}
    /// Apply a replicated banned entry deletion received from Core.
    fn on_remote_banned_del(&self, _key: String) {}
    /// Apply a replicated SQL rule upsert received from Core.
    fn on_remote_rule_put(&self, _rule: ReplicatedRule) {}
    /// Apply a replicated SQL rule deletion received from Core.
    fn on_remote_rule_del(&self, _rule_id: String) {}
    /// Apply a replicated cluster-wide shared subscription dispatch strategy update.
    fn on_remote_shared_strategy(&self, _strategy: SharedDispatchStrategy) {}
    /// Remove local consumers when a replicated queue is deleted.
    fn on_remote_queue_deleted(&self, _name: &str) {}
    /// Apply a Raft-replicated live cluster configuration patch received from Core.
    fn on_remote_cluster_config(&self, _patch: BTreeMap<String, String>) {}
    /// Called when cluster-replicated runtime config overrides are unset/deleted via Raft.
    fn on_remote_cluster_config_del(&self, _keys: Vec<String>) {}

    /// List client IDs currently connected or holding persistent sessions on this node.
    async fn on_evict_list_clients(&self) -> Vec<String> {
        Vec::new()
    }
    /// Disconnect a local client (optionally sending MQTT 5.0 `ServerReference` redirect)
    /// and export its session state for migration to a peer Replicant.
    async fn on_evict_disconnect_client(
        &self,
        _client_id: String,
        _redirect_addr: Option<String>,
    ) -> Option<SessionTransfer> {
        None
    }
    /// Release the donor's durable copy after the recipient confirms ownership.
    async fn on_evict_commit_migration(&self, _client_id: String) {}
    /// Re-park an exported session when the recipient does not confirm ownership.
    async fn on_evict_restore_session(&self, _session: SessionTransfer) -> bool {
        false
    }
    /// Hydrate an evicted session migrated from a draining peer node.
    async fn on_evict_receive_session(&self, _session: SessionTransfer) -> bool {
        false
    }
}
