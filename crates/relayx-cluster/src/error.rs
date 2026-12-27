//! Typed error definitions for `relayx-cluster`.

use std::io;
use thiserror::Error;

/// Unified error type for cluster operations, transport handshakes, Raft consensus,
/// Cluster Links, connection rebalancing, DNS discovery, eviction, and replicated storage.
#[derive(Debug, Error)]
pub enum ClusterError {
    /// Underlying socket, TLS, or filesystem I/O failure.
    #[error("cluster I/O error: {0}")]
    Io(#[from] io::Error),

    /// Binary wire or persistence codec failure.
    #[error("cluster serialization error: {0}")]
    Serialization(String),

    /// Malformed or timed-out DNS A/SRV query or response.
    #[error("invalid DNS query or response: {0}")]
    Dns(String),

    /// Graceful session eviction is already running on this node.
    #[error("eviction already in progress")]
    EvictionBusy,

    /// Operation requires a `NodeRole::Core` node.
    #[error("operation requires a Core node")]
    NotCoreNode,

    /// Raft command was submitted to a non-leader node.
    #[error("node is not the Raft leader (hint: {leader_hint:?})")]
    NotLeader {
        /// Optional known leader node ID for caller redirection.
        leader_hint: Option<String>,
    },

    /// A previous single-server Raft §6 configuration change has not yet committed.
    #[error("overlapping Raft membership change already in progress at index {pending_index}")]
    ConfChangeInProgress {
        /// Raft log index of the uncommitted configuration entry.
        pending_index: u64,
    },

    /// Invalid configuration or argument supplied by caller.
    #[error("invalid cluster configuration: {0}")]
    InvalidConfig(String),

    /// Attempted to register a Cluster Link with a duplicate name.
    #[error("cluster link '{0}' already exists")]
    LinkAlreadyExists(String),

    /// Requested Cluster Link name was not found.
    #[error("cluster link '{0}' not found")]
    LinkNotFound(String),

    /// Attempted to create an MQTT Queue with a duplicate name.
    #[error("queue '{0}' already exists")]
    QueueAlreadyExists(String),

    /// Requested MQTT Queue name was not found.
    #[error("queue '{0}' not found")]
    QueueNotFound(String),

    /// Attempted to create an MQTT Stream with a duplicate name.
    #[error("stream '{0}' already exists")]
    StreamAlreadyExists(String),

    /// Requested MQTT Stream name was not found.
    #[error("stream '{0}' not found")]
    StreamNotFound(String),

    /// Automatic connection rebalance is already running on this node.
    #[error("rebalance already in progress")]
    RebalanceBusy,

    /// Synchronous RPC or Raft commit wait exceeded its timeout budget.
    #[error("cluster operation timed out: {0}")]
    Timeout(String),

    /// Remote peer advertised an incompatible `bpapi` cluster wire protocol range.
    #[error("incompatible cluster protocol range: local {local_min}..={local_max}, remote {remote_min}..={remote_max}")]
    IncompatibleProtocol {
        /// Local minimum supported wire protocol version.
        local_min: u16,
        /// Local maximum supported wire protocol version.
        local_max: u16,
        /// Remote minimum supported wire protocol version.
        remote_min: u16,
        /// Remote maximum supported wire protocol version.
        remote_max: u16,
    },

    /// Kubernetes Operator API or reconciliation error.
    #[error("kubernetes operator error: {0}")]
    Kubernetes(String),

    /// Wire compression or anti-zip-bomb decompression failure.
    #[error("cluster compression error: {0}")]
    Compression(String),

    /// Embedded LSM / Multi-Raft durable storage error.
    #[error("cluster durable storage error: {0}")]
    Storage(String),

    /// Generic cluster operation failure.
    #[error("cluster operation failed: {0}")]
    Operation(String),
}

impl From<ClusterError> for String {
    fn from(err: ClusterError) -> Self {
        err.to_string()
    }
}
