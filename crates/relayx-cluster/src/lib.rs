//! Core + Replicant distributed clustering engine for `relayx`.
//!
//! Mirrors EMQX's Mria (Core/Replicant split + persistent Multi-Core Raft with Raft §6 dynamic
//! voter membership), `ekka` (Static + DNS A/SRV discovery + join/leave), `gen_rpc` (sharded
//! 4-channel peer pool with inter-node mTLS and QoS 1/2 backpressure flow control),
//! `emqx_cluster_link` (Multi-Cluster Links with loop prevention), `emqx_rebalance` (automatic
//! connection rebalancing), `emqx_ds` (Raft-replicated durable message streams & offline session
//! queues), `emqx_router_syncer`, `emqx_cm_takeover`, `emqx_shared_sub` dispatch strategies, and
//! `emqx_eviction_agent` graceful session eviction.

pub mod bpapi;
pub mod cluster_link;
pub mod discovery;
pub mod engine;
pub mod error;
pub mod k8s_operator;
pub mod mq;
pub mod protocol;
pub mod raft;
pub mod raft_storage;
pub mod rebalance;
pub mod replicated_ds;
pub mod route_table;
pub mod streams;
pub mod tls;
pub mod transport;

pub use bpapi::{
    compute_cluster_capabilities, filter_rlog_for_peer, negotiate_protocol,
    required_capability_for_frame, required_capability_for_rlog, sanitize_snapshot_for_peer,
    BpapiConfig, CapabilityFlags, ClusterCapabilitiesView, PeerNegotiation,
    CURRENT_PROTOCOL_VERSION, LEGACY_PROTOCOL_VERSION,
};
pub use cluster_link::{
    is_inbound_loop, next_backoff_ms, stamp_cluster_hop, topic_matches_any,
    topic_matches_link_pattern, would_loop_to_target, ClusterLinkCallback, ClusterLinkConfig,
    ClusterLinkManager, ClusterLinkMetrics, ClusterLinkMetricsView, ClusterLinkView,
    LinkSpillBuffer, CLUSTER_HOPS_PROP, DEFAULT_MAX_BUFFER_BYTES, DEFAULT_MAX_BUFFER_MESSAGES,
    DEFAULT_MAX_CLUSTER_HOPS, DEFAULT_RECONNECT_MS, DEFAULT_SESSION_EXPIRY_INTERVAL,
    MAX_RECONNECT_BACKOFF_MS, ORIGIN_CLUSTER_PROP,
};
pub use discovery::{
    build_dns_srv_query, discover_peer_addrs, parse_dns_srv_response, query_dns_srv, resolve_dns_a,
    DiscoveryStrategy, DnsRecordType, EvictionAgent, EvictionConfig, EvictionPhase, EvictionReport,
    EvictionStatus, SrvRecord,
};
pub use engine::route_sync::{
    decode_compressed_frame, decode_compressed_frame_with_limit, decode_compressed_snapshot,
    decode_compressed_snapshot_with_limit, encode_compressed_frame, encode_compressed_snapshot,
    SyncCompressionMetrics, SyncCompressionMetricsView, DEFAULT_COMPRESS_THRESHOLD_BYTES,
    MAX_DECOMPRESSED_FRAME_SIZE,
};
pub use engine::{
    ClusterCallbacks, ClusterConfig, ClusterEngine, ClusterOptions, ClusterStatusView, NodeView,
};
pub use error::ClusterError;
pub use k8s_operator::{
    build_config_map, build_core_statefulset, build_headless_service, build_replicant_deployment,
    compute_core_rollout_plan, render_relayx_toml, resource_needs_update, run_operator_loop,
    ClusterCondition, ClusterPhase, CoreRolloutPlan, K8sClientConfig, K8sRestClient,
    MgmtRaftStatus, ObjectMeta, OperatorReconciler, ReconcileAction, ReconcileOutcome,
    RelayXCluster, RelayXClusterSpec, RelayXClusterStatus, UpgradeStrategy, CRD_GROUP, CRD_KIND,
    CRD_PLURAL, CRD_VERSION,
};
pub use mq::{
    parse_queue_topic, queue_dlq_stream_id, queue_ds_stream_id, DlqCallback, MessageQueueManager,
    NackOutcome, QueueConfig, QueueDispatchStrategy, QueueLease, QueueMessage, QueueMetrics,
    QueueView, ReclaimReport, DEFAULT_QUEUE_LEASE_MS, DEFAULT_QUEUE_MAX_LEN,
    DEFAULT_QUEUE_MAX_RETRIES, DEFAULT_QUEUE_TTL_SECS, QUEUE_DLQ_DS_PREFIX, QUEUE_DS_PREFIX,
    QUEUE_TOPIC_PREFIX,
};
pub use protocol::{
    ClusterFrame, ClusterSnapshot, ForwardedMessage, NodeInfo, NodeRole, NodeStatsSummary,
    RaftWireEnvelope, ReplicatedAclRule, ReplicatedApiKey, ReplicatedBanned,
    ReplicatedDashboardUser, ReplicatedRule, ReplicatedUser, RlogEntry, RouteOp, SessionTransfer,
    SharedDispatchStrategy, SubTransfer,
};
pub use raft::{
    raft_node_id, ApplyCallback, ApplyOutcome, ClusterMember, ClusterRaftNetwork,
    ClusterRaftNetworkFactory, CoreRaftHandle, CoreSnapshot, CoreStateMachine, EmqxLogStore,
    EmqxRaft, EmqxRaftNode, EmqxSnapshotBuilder, EmqxStateMachine, EmqxTypeConfig, OpenRaftRpcReq,
    OpenRaftRpcResp, RaftCommand, RaftConfig, RaftRole, RaftStatus, SharedCoreState,
    SnapshotCallback,
};
pub use raft_storage::{RaftHardState, RaftStorage, RecoveredRaftState, StoredSnapshot};
pub use rebalance::{
    compute_rebalance_plan, NodeLoad, RebalanceConfig, RebalanceCoordinator, RebalancePhase,
    RebalancePlan, RebalanceStatus, RebalanceTransfer,
};
pub use replicated_ds::{
    ds_shard_for_stream, offline_session_stream_id, DsInputRecord, DsRecord, DsRetentionPolicy,
    DsShardStatsView, DsState, DsStatsView, DsStreamState, MultiRaftDsEngine, ReplicatedDsStore,
    ShardDsCommand, ShardDsOutcome, ShardLsmLogStore, ShardLsmPartitions, ShardLsmStateMachine,
    ShardRaftMetrics, ShardRaftTypeConfig, DEFAULT_DS_MAX_BATCH_RECORDS,
    DEFAULT_DS_MAX_CONSUMERS_PER_STREAM, DEFAULT_DS_MAX_READ_LIMIT,
    DEFAULT_DS_MAX_RECORDS_PER_STREAM, DEFAULT_DS_MAX_STREAMS, DEFAULT_DS_SHARDS,
    MAX_MULTI_RAFT_SHARDS, OFFLINE_SESSION_STREAM_PREFIX,
};
pub use route_table::{fnv1a_hash, ClusterRouteTable, RemoteRouteMatch};
pub use streams::{
    parse_stream_topic, stream_ds_stream_id, ReplayCursor, StreamConfig, StreamManager,
    StreamMetrics, StreamRecord, StreamView, DEFAULT_STREAM_MAX_BYTES, DEFAULT_STREAM_MAX_RECORDS,
    DEFAULT_STREAM_RETENTION_SECS, STREAM_DS_PREFIX, STREAM_TOPIC_PREFIX,
};
pub use tls::{
    ClusterReadHalf, ClusterStream, ClusterTlsConfig, ClusterTlsContext, ClusterWriteHalf,
};
pub use transport::{
    topic_shard_index, DataChannelShard, EnqueueOutcome, ShardedPeerPool, TransportConfig,
    TransportMetrics, TransportMetricsView, DEFAULT_DATA_CHANNELS,
};
