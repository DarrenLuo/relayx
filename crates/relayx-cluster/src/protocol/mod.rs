//! Binary wire protocol frames, replicated metadata records, and cluster snapshots.
//!
//! All frames are serialized with `bincode` over `[u32 BE length][payload]` framing on both
//! primary control links and sharded data-plane channels.

pub mod types;

pub use types::{
    ClusterSnapshot, ForwardedMessage, NodeInfo, NodeRole, NodeStatsSummary, ReplicatedAclRule,
    ReplicatedApiKey, ReplicatedBanned, ReplicatedDashboardUser, ReplicatedRule, ReplicatedUser,
    RlogEntry, RouteOp, SessionTransfer, SharedDispatchStrategy, SubTransfer,
};

use crate::bpapi::{default_protocol_max, default_protocol_min, CapabilityFlags};
use crate::replicated_ds::{
    DsInputRecord, DsRecord, ShardDsCommand, ShardDsOutcome, ShardDsQuery, ShardDsReadResult,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

mod arc_vec {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        msgs: &[ForwardedMessage],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        msgs.serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Arc<Vec<ForwardedMessage>>, D::Error> {
        Vec::deserialize(deserializer).map(Arc::new)
    }
}

/// Legacy pre-`bpapi` wire frame decoder preserving backward compatibility with v1 peers.
#[derive(Debug, Clone, Deserialize)]
pub(crate) enum LegacyHelloFrame {
    /// Legacy v1 `Hello(NodeInfo)` without `protocol_min`/`protocol_max`/`capabilities`.
    Hello(NodeInfo),
    /// Legacy v1 `HelloAck` without `protocol_min`/`protocol_max`/`capabilities`.
    HelloAck {
        /// Responder node metadata.
        node: NodeInfo,
        /// Known peers for mesh gossip discovery.
        peers: Vec<NodeInfo>,
        /// Optional Core metadata snapshot.
        snapshot: Option<Box<types::LegacySnapshot>>,
    },
}

impl From<LegacyHelloFrame> for ClusterFrame {
    fn from(legacy: LegacyHelloFrame) -> Self {
        match legacy {
            LegacyHelloFrame::Hello(node) => Self::Hello {
                node,
                protocol_min: 1,
                protocol_max: 1,
                capabilities: CapabilityFlags::LEGACY_V1,
            },
            LegacyHelloFrame::HelloAck {
                node,
                peers,
                snapshot,
            } => Self::HelloAck {
                node,
                peers,
                snapshot: snapshot.map(|s| Box::new(s.0)),
                compressed_snapshot: None,
                session_token: 0,
                protocol_min: 1,
                protocol_max: 1,
                capabilities: CapabilityFlags::LEGACY_V1,
            },
        }
    }
}

/// Wire payload carrying serialized Raft RPC messages between Core peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaftWireEnvelope {
    /// Sender Core node identifier.
    pub from_node: String,
    /// Bincode-encoded Raft payload bytes.
    pub payload: Vec<u8>,
}

/// Length-prefixed multiplexed cluster wire frame (`[u32 BE len][bincode payload]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClusterFrame {
    /// Initial control-link handshake sent by the dialing peer with `bpapi` capability range.
    Hello {
        /// Dialing node metadata.
        node: NodeInfo,
        /// Minimum wire protocol version supported by the sender.
        #[serde(default = "default_protocol_min")]
        protocol_min: u16,
        /// Maximum wire protocol version supported by the sender.
        #[serde(default = "default_protocol_max")]
        protocol_max: u16,
        /// Optional feature capabilities advertised by the sender.
        #[serde(default)]
        capabilities: CapabilityFlags,
    },
    /// Control-link handshake reply including known peers, optional snapshot, and `bpapi` capabilities.
    HelloAck {
        /// Responder node metadata.
        node: NodeInfo,
        /// Known peers for mesh gossip discovery.
        peers: Vec<NodeInfo>,
        /// Optional Core metadata snapshot for Replicant bootstrap (uncompressed / legacy peers).
        snapshot: Option<Box<ClusterSnapshot>>,
        /// Optional zlib-compressed Core metadata snapshot for `COMPRESSED_SYNC`-capable peers.
        #[serde(default)]
        compressed_snapshot: Option<Vec<u8>>,
        /// Minimum wire protocol version supported by the responder.
        #[serde(default = "default_protocol_min")]
        protocol_min: u16,
        /// Maximum wire protocol version supported by the responder.
        #[serde(default = "default_protocol_max")]
        protocol_max: u16,
        /// Optional feature capabilities advertised by the responder.
        #[serde(default)]
        capabilities: CapabilityFlags,
        /// Random token binding secondary channels to this control link (zero for legacy peers).
        #[serde(default)]
        session_token: u64,
    },
    /// Secondary data-plane channel attachment for sharded multi-channel peer pool (`gen_rpc`).
    DataChannelHello {
        /// Dialing node identifier.
        node_id: String,
        /// Session token issued in the primary HelloAck.
        link_id: u64,
        /// Zero-based data channel shard index.
        channel_id: u16,
        /// Total number of sharded data channels.
        total_channels: u16,
    },
    /// Acknowledgement for `DataChannelHello`.
    DataChannelHelloAck {
        /// Responding node identifier.
        node_id: String,
        /// Zero-based data channel shard index.
        channel_id: u16,
        /// Whether the data channel was attached to an active link.
        accepted: bool,
    },
    /// Periodic keepalive carrying local node metadata and runtime statistics.
    Heartbeat {
        /// Sender node metadata.
        node: NodeInfo,
        /// Sender runtime statistics summary.
        stats: NodeStatsSummary,
    },
    /// Heartbeat reply including gossip peer list.
    HeartbeatAck {
        /// Responder node metadata.
        node: NodeInfo,
        /// Responder runtime statistics summary.
        stats: NodeStatsSummary,
        /// Known peers for gossip discovery.
        peers: Vec<NodeInfo>,
    },
    /// Replicant/Core -> Core aggregated route delta batch.
    RouteDeltaPush {
        /// Originating node identifier.
        node_id: String,
        /// Coalesced route operations.
        ops: Vec<RouteOp>,
    },
    /// Core -> All nodes replicated log delta batch.
    RlogBatch {
        /// Monotonic log sequence number.
        seq: u64,
        /// Replicated log entries in commit order.
        entries: Vec<RlogEntry>,
    },
    /// High-throughput batched QoS 0 message forwarding (data plane, 1-hop to target node).
    ForwardBatch(Vec<ForwardedMessage>),
    /// Flow-controlled reliable QoS 1/2 forwarding batch with sequence ACK & credit window.
    ForwardReliableBatch {
        /// Shard channel index.
        channel_id: u16,
        /// Monotonic reliable batch sequence number on `channel_id`.
        seq: u64,
        /// Reliable QoS 1/2 messages in per-topic FIFO order.
        #[serde(with = "arc_vec")]
        msgs: Arc<Vec<ForwardedMessage>>,
    },
    /// Receiver flow-control acknowledgement releasing sender window credits.
    ForwardBatchAck {
        /// Shard channel index.
        channel_id: u16,
        /// Highest reliably processed batch sequence number.
        ack_seq: u64,
        /// Credits released back to the sender window.
        window_credits: u32,
    },
    /// Unicast shared-subscription delivery to a chosen remote node.
    SharedForward {
        /// Shared subscription group name.
        group: String,
        /// Inner topic filter.
        filter: String,
        /// Message to deliver to a local group subscriber.
        msg: ForwardedMessage,
    },
    /// Register/claim global ClientId ownership on Core.
    RegisterClientReq {
        /// Correlation ID for RPC reply matching.
        req_id: u64,
        /// MQTT client identifier.
        client_id: String,
        /// Claiming node identifier.
        node_id: String,
    },
    /// Response to `RegisterClientReq` reporting any previous owner node.
    RegisterClientResp {
        /// Correlation ID matching the request.
        req_id: u64,
        /// Previous owning node ID if the client was connected elsewhere.
        previous_owner: Option<String>,
    },
    /// Release ClientId ownership on Core upon clean/ephemeral disconnect.
    UnregisterClient {
        /// MQTT client identifier.
        client_id: String,
        /// Releasing node identifier.
        node_id: String,
    },
    /// Direct 2-phase Session Takeover RPC from new owner node -> old owner node.
    TakeoverReq {
        /// Correlation ID for RPC reply matching.
        req_id: u64,
        /// MQTT client identifier being taken over.
        client_id: String,
        /// Whether the reconnecting client requested `clean_start`.
        clean_start: bool,
    },
    /// Response to `TakeoverReq` containing exported session state (if any).
    TakeoverResp {
        /// Correlation ID matching the request.
        req_id: u64,
        /// Exported session state to hydrate on the new owner node.
        session: Option<SessionTransfer>,
    },
    /// Cross-node client kick RPC (from `/api/v5/clients/{id}`).
    KickClientReq {
        /// Correlation ID for RPC reply matching.
        req_id: u64,
        /// MQTT client identifier to disconnect.
        client_id: String,
    },
    /// Response to `KickClientReq`.
    KickClientResp {
        /// Correlation ID matching the request.
        req_id: u64,
        /// Whether the target client was found and kicked.
        kicked: bool,
    },
    /// Retained message write forwarded to Core for cluster replication.
    RetainedPut(ForwardedMessage),
    /// Retained message deletion forwarded to Core for cluster replication.
    RetainedDel(String),
    /// Generic metadata mutation (Auth/ACL/Banned/Rule/Queue/Stream) forwarded to Core / Leader.
    MetadataWrite {
        /// Originating cluster node identifier.
        origin_node: String,
        /// Replicated log entry to commit.
        entry: RlogEntry,
    },
    /// Legacy one-way Raft RPC envelope (kept for wire enum compatibility).
    RaftRpc(RaftWireEnvelope),
    /// OpenRaft correlated request RPC (`AppendEntries`, `Vote`, or `InstallSnapshot`).
    RaftRpcReq {
        /// Correlation ID for RPC reply matching.
        req_id: u64,
        /// Sending Core node identifier.
        from_node: String,
        /// Bincode-serialized `OpenRaftRpcReq` payload.
        payload: Vec<u8>,
    },
    /// OpenRaft correlated response RPC matching `RaftRpcReq`.
    RaftRpcResp {
        /// Correlation ID matching the originating `RaftRpcReq`.
        req_id: u64,
        /// Bincode-serialized `OpenRaftRpcResp` payload.
        payload: Vec<u8>,
    },
    /// Graceful session migration RPC sent by `EvictionAgent` or `RebalanceCoordinator` to a peer.
    EvictSessionReq {
        /// Correlation ID for RPC reply matching.
        req_id: u64,
        /// Exported session state to hydrate on the recipient node.
        session: SessionTransfer,
    },
    /// Response to `EvictSessionReq`.
    EvictSessionResp {
        /// Correlation ID matching the request.
        req_id: u64,
        /// Whether the recipient hydrated the session successfully.
        accepted: bool,
    },
    /// Explicit cluster leave announcement (`leave()`).
    ClusterLeave {
        /// Departing node identifier.
        node_id: String,
    },
    /// Forward a Replicated Durable Storage batch append to the Core Raft Leader.
    DsAppendReq {
        /// Correlation ID for RPC reply matching.
        req_id: u64,
        /// Canonical durable stream identifier.
        stream_id: String,
        /// Batch of records to append atomically.
        records: Vec<DsInputRecord>,
        /// Optional per-command retention cap override.
        max_retention: Option<usize>,
    },
    /// Forward a Replicated Durable Storage cursor ACK to the Core Raft Leader.
    DsAckReq {
        /// Correlation ID for RPC reply matching.
        req_id: u64,
        /// Canonical durable stream identifier.
        stream_id: String,
        /// Consumer identifier whose cursor advances.
        consumer_id: String,
        /// Highest acknowledged sequence number.
        ack_seq: u64,
        /// Whether to prune records acknowledged by all consumers.
        prune_acked: bool,
    },
    /// Synchronous response to `DsAppendReq` or `DsAckReq` after Raft quorum commit.
    DsWriteResp {
        /// Correlation ID matching the request.
        req_id: u64,
        /// Whether the Raft quorum commit succeeded.
        ok: bool,
        /// First assigned sequence number (or updated cursor).
        first_seq: u64,
        /// Last assigned sequence number (or updated cursor).
        last_seq: u64,
        /// Optional error message on failure.
        error: Option<String>,
    },
    /// Query replicated durable storage records & consumer cursor from a Core node.
    DsReadReq {
        /// Correlation ID for RPC reply matching.
        req_id: u64,
        /// Canonical durable stream identifier.
        stream_id: String,
        /// Optional consumer ID whose cursor should also be returned.
        consumer_id: Option<String>,
        /// Exclusive lower bound sequence number.
        after_seq: u64,
        /// Maximum records to return.
        limit: usize,
    },
    /// Query replicated durable storage records within `[from_ms, to_ms]` inclusive.
    DsTimeRangeReq {
        /// Correlation ID for RPC reply matching.
        req_id: u64,
        /// Canonical durable stream identifier.
        stream_id: String,
        /// Inclusive start timestamp in Unix epoch milliseconds.
        from_ms: u64,
        /// Inclusive end timestamp in Unix epoch milliseconds.
        to_ms: u64,
        /// Maximum records to return.
        limit: usize,
    },
    /// Response to `DsReadReq` or `DsTimeRangeReq`.
    DsReadResp {
        /// Correlation ID matching the request.
        req_id: u64,
        /// Returned durable records.
        records: Vec<DsRecord>,
        /// Consumer cursor (0 when not queried).
        cursor: u64,
    },
    /// Forward a live cluster configuration patch to the Core Raft Leader.
    ConfigPatchReq {
        /// Correlation ID for RPC reply matching.
        req_id: u64,
        /// Key-value configuration overrides to replicate cluster-wide.
        patch: BTreeMap<String, String>,
    },
    /// Response to `ConfigPatchReq` or `ConfigUnsetReq` after Raft quorum commit.
    ConfigPatchResp {
        /// Correlation ID matching the request.
        req_id: u64,
        /// Whether the Raft quorum commit succeeded.
        ok: bool,
        /// Committed Raft log index (0 on failure).
        raft_index: u64,
        /// Optional error message on failure.
        error: Option<String>,
    },
    /// Zlib-compressed cluster control frame (negotiated via `bpapi` `COMPRESSED_SYNC`).
    CompressedFrame {
        /// Declared uncompressed `bincode` payload length (bounded by anti-zip-bomb ceiling).
        uncompressed_len: u32,
        /// Pure-Rust `flate2` zlib-compressed inner [`ClusterFrame`] bytes.
        payload: Vec<u8>,
    },
    /// Ordered fragment of a negotiated Core metadata snapshot.
    SnapshotChunk {
        /// Unique transfer on this link.
        transfer_id: u64,
        /// Committed cut covered by the snapshot.
        seq: u64,
        /// Zero-based chunk number.
        chunk_index: u32,
        /// Number of fragments in this transfer.
        total_chunks: u32,
        /// Whether the complete payload is zlib encoded.
        compressed: bool,
        /// Expected raw bincode length.
        uncompressed_len: u64,
        /// CRC32 of the complete transmitted payload.
        total_crc32: u32,
        /// Fragment of at most 4 MiB.
        data: Vec<u8>,
    },
    /// Forward a request to unset live configuration overrides to the Core Raft leader.
    ConfigUnsetReq {
        /// Correlation ID for the `ConfigPatchResp` reply.
        req_id: u64,
        /// Configuration keys to unset.
        keys: Vec<String>,
    },
    /// Correlated Multi-Raft DS shard RPC (`AppendEntries`, `Vote`, or `InstallSnapshot`).
    ShardRaftRpcReq {
        /// Correlation ID for `ShardRaftRpcResp` reply matching.
        req_id: u64,
        /// Target DS shard index (`0..shard_count`).
        shard_id: u16,
        /// Originating Core node identifier.
        from_node: String,
        /// Bincode-serialized `ShardRaftRpcReqPayload` bytes (opaque to default builds).
        payload: Vec<u8>,
    },
    /// Correlated response matching `ShardRaftRpcReq`.
    ShardRaftRpcResp {
        /// Correlation ID matching the originating `ShardRaftRpcReq`.
        req_id: u64,
        /// Responding DS shard index.
        shard_id: u16,
        /// Bincode-serialized `ShardRaftRpcRespPayload` bytes (empty when `error.is_some()`).
        payload: Vec<u8>,
        /// Remote transport, feature, or availability error.
        error: Option<String>,
    },
    /// Shard-aware single-hop Multi-Raft DS write request routed to the owning shard leader.
    ShardDsWriteReq {
        /// Correlation ID for `ShardDsWriteResp` reply matching.
        req_id: u64,
        /// Single-hop loop guard (`true` when already forwarded by a non-leader Core).
        forwarded: bool,
        /// Durable shard command whose `stream_id()` determines the owning shard.
        cmd: ShardDsCommand,
    },
    /// Correlated response to `ShardDsWriteReq`, carrying authoritative shard topology hints.
    ShardDsWriteResp {
        /// Correlation ID matching the originating `ShardDsWriteReq`.
        req_id: u64,
        /// `true` when committed on the owning shard's Raft quorum.
        ok: bool,
        /// Authoritative cluster DS shard count (`0` if unavailable).
        shard_count: u16,
        /// Owning shard index computed on the Core.
        shard_id: u16,
        /// Deterministic apply outcome when `ok == true`.
        outcome: Option<ShardDsOutcome>,
        /// Current recognized leader node ID for `shard_id` (updates caller routing cache).
        leader_hint: Option<String>,
        /// Error detail when `ok == false`.
        error: Option<String>,
    },
    /// Shard-aware single-hop Multi-Raft DS read query routed to the owning shard leader.
    ShardDsReadReq {
        /// Correlation ID for `ShardDsReadResp` reply matching.
        req_id: u64,
        /// Single-hop loop guard (`true` when already forwarded by a non-leader Core).
        forwarded: bool,
        /// Enforce `ensure_linearizable()` quorum read barrier on the shard leader.
        linearizable: bool,
        /// Read query whose `stream_id()` determines the owning shard.
        query: ShardDsQuery,
    },
    /// Correlated response to `ShardDsReadReq`, carrying authoritative shard topology hints.
    ShardDsReadResp {
        /// Correlation ID matching the originating `ShardDsReadReq`.
        req_id: u64,
        /// `true` when executed successfully on the owning shard.
        ok: bool,
        /// Authoritative cluster DS shard count (`0` if unavailable).
        shard_count: u16,
        /// Owning shard index computed on the Core.
        shard_id: u16,
        /// Read result payload when `ok == true`.
        result: Option<ShardDsReadResult>,
        /// Current recognized leader node ID for `shard_id` (updates caller routing cache).
        leader_hint: Option<String>,
        /// Error detail when `ok == false`.
        error: Option<String>,
    },
}
