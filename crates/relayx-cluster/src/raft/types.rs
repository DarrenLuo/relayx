//! Public types, commands, OpenRaft type config, wire RPCs, and status views for Multi-Core Raft.

use super::state_machine::CoreStateMachine;
use crate::protocol::{NodeInfo, NodeRole, RlogEntry, SharedDispatchStrategy};
use crate::raft_storage::MAX_SNAPSHOT_BYTES;
use crate::replicated_ds::DsInputRecord;
use crate::route_table::fnv1a_hash;
use openraft::SnapshotPolicy;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Cursor, Seek, SeekFrom};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncSeek, AsyncWrite, ReadBuf};

/// Read-only shared snapshot for replication, or a bounded receiver for an incoming snapshot.
#[derive(Debug)]
pub struct SnapshotCursor(SnapshotBuffer);

#[derive(Debug)]
enum SnapshotBuffer {
    Shared(Cursor<Arc<Vec<u8>>>),
    Owned(Cursor<Vec<u8>>),
}

impl SnapshotCursor {
    pub(crate) fn shared(data: Arc<Vec<u8>>) -> Self {
        Self(SnapshotBuffer::Shared(Cursor::new(data)))
    }
    pub(crate) fn receive() -> Self {
        Self(SnapshotBuffer::Owned(Cursor::new(Vec::new())))
    }
    pub(crate) fn into_inner(self) -> Arc<Vec<u8>> {
        match self.0 {
            SnapshotBuffer::Shared(c) => c.into_inner(),
            SnapshotBuffer::Owned(c) => Arc::new(c.into_inner()),
        }
    }
}

impl AsyncRead for SnapshotCursor {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.0 {
            SnapshotBuffer::Owned(c) => Pin::new(c).poll_read(cx, buf),
            SnapshotBuffer::Shared(c) => {
                let pos = c.position() as usize;
                let bytes = c.get_ref();
                let n = buf.remaining().min(bytes.len().saturating_sub(pos));
                if n > 0 {
                    buf.put_slice(&bytes[pos..pos + n]);
                    c.set_position((pos + n) as u64);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncSeek for SnapshotCursor {
    fn start_seek(mut self: Pin<&mut Self>, position: SeekFrom) -> io::Result<()> {
        match &mut self.0 {
            SnapshotBuffer::Owned(c) => c.seek(position).map(|_| ()),
            SnapshotBuffer::Shared(c) => {
                let mut view = Cursor::new(c.get_ref().as_slice());
                view.set_position(c.position());
                let pos = view.seek(position)?;
                c.set_position(pos);
                Ok(())
            }
        }
    }
    fn poll_complete(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<u64>> {
        Poll::Ready(Ok(match &self.0 {
            SnapshotBuffer::Owned(c) => c.position(),
            SnapshotBuffer::Shared(c) => c.position(),
        }))
    }
}

impl AsyncWrite for SnapshotCursor {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let SnapshotBuffer::Owned(c) = &mut self.0 else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "read-only snapshot",
            )));
        };
        if c.position().saturating_add(buf.len() as u64) > MAX_SNAPSHOT_BYTES as u64 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Raft snapshot exceeds size limit",
            )));
        }
        Pin::new(c).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Application node descriptor stored inside OpenRaft membership configurations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmqxRaftNode {
    /// Human-readable cluster node identifier (e.g. `"emqx@10.0.0.1"`).
    pub node_id: String,
    /// Inter-node cluster TCP/mTLS address (`host:port`).
    pub addr: String,
}

impl EmqxRaftNode {
    /// Construct a new [`EmqxRaftNode`] carrying the string node ID and cluster address.
    pub fn new(node_id: impl Into<String>, addr: impl Into<String>) -> Self {
        Self {
            node_id: node_id.into(),
            addr: addr.into(),
        }
    }
}

impl fmt::Display for EmqxRaftNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.addr.is_empty() {
            write!(f, "{}", self.node_id)
        } else {
            write!(f, "{}({})", self.node_id, self.addr)
        }
    }
}

/// Deterministic non-zero `u64` OpenRaft `NodeId` derived from a string cluster `node_id`.
#[inline]
pub fn raft_node_id(node_id: &str) -> u64 {
    let h = fnv1a_hash(node_id.as_bytes());
    if h == 0 {
        1
    } else {
        h
    }
}

openraft::declare_raft_types!(
    /// OpenRaft type configuration for the `relayx` Core consensus group.
    pub EmqxTypeConfig:
        D = RaftCommand,
        R = ApplyOutcome,
        NodeId = u64,
        Node = EmqxRaftNode,
        Entry = openraft::Entry<EmqxTypeConfig>,
        SnapshotData = SnapshotCursor,
);

/// Concrete OpenRaft consensus engine handle for `relayx` Core nodes.
pub type EmqxRaft = openraft::Raft<EmqxTypeConfig>;

/// Raft node role in the Core consensus group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RaftRole {
    /// Passive voter or learner accepting entries and snapshots from the current Leader.
    Follower,
    /// Voter soliciting votes during a leader election campaign.
    Candidate,
    /// Authoritative log coordinator replicating entries to a quorum of Core voters.
    Leader,
}

impl RaftRole {
    /// Return the lowercase string name (`"follower"`, `"candidate"`, or `"leader"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Follower => "follower",
            Self::Candidate => "candidate",
            Self::Leader => "leader",
        }
    }
}

impl From<openraft::ServerState> for RaftRole {
    fn from(state: openraft::ServerState) -> Self {
        match state {
            openraft::ServerState::Leader => Self::Leader,
            openraft::ServerState::Candidate => Self::Candidate,
            openraft::ServerState::Follower
            | openraft::ServerState::Learner
            | openraft::ServerState::Shutdown => Self::Follower,
        }
    }
}

/// Configuration parameters for the Core Raft consensus group (mapped onto [`openraft::Config`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RaftConfig {
    /// Base timing unit in milliseconds (default: `50`).
    pub tick_ms: u64,
    /// Heartbeat interval in base units (default: `2` = `100ms`).
    pub heartbeat_ticks: u64,
    /// Minimum election timeout in base units (default: `8` = `400ms`).
    pub election_timeout_min_ticks: u64,
    /// Maximum election timeout in base units (default: `16` = `800ms`).
    pub election_timeout_max_ticks: u64,
    /// Maximum log entries sent in a single `AppendEntries` RPC.
    pub max_entries_per_append: usize,
    /// Trigger automatic log compaction / snapshot once committed log grows by this many entries.
    pub snapshot_threshold: usize,
}

impl Default for RaftConfig {
    fn default() -> Self {
        Self {
            tick_ms: 50,
            heartbeat_ticks: 2,
            election_timeout_min_ticks: 8,
            election_timeout_max_ticks: 16,
            max_entries_per_append: 256,
            snapshot_threshold: 4096,
        }
    }
}

impl RaftConfig {
    /// Convert this high-level [`RaftConfig`] into a validated [`openraft::Config`].
    pub fn to_openraft_config(&self, cluster_name: String) -> openraft::Config {
        let tick = self.tick_ms.max(10);
        let heartbeat_interval = tick.saturating_mul(self.heartbeat_ticks.max(1)).max(25);
        let election_timeout_min = tick
            .saturating_mul(self.election_timeout_min_ticks.max(3))
            .max(heartbeat_interval.saturating_mul(2) + 25);
        let election_timeout_max = tick
            .saturating_mul(self.election_timeout_max_ticks.max(6))
            .max(election_timeout_min + 50);
        let snapshot_policy = if self.snapshot_threshold > 0 {
            SnapshotPolicy::LogsSinceLast(self.snapshot_threshold as u64)
        } else {
            SnapshotPolicy::Never
        };
        let lag_threshold = if self.snapshot_threshold > 0 {
            (self.snapshot_threshold as u64).max(1)
        } else {
            5_000
        };

        openraft::Config {
            cluster_name,
            heartbeat_interval,
            election_timeout_min,
            election_timeout_max,
            max_payload_entries: self.max_entries_per_append.max(1) as u64,
            replication_lag_threshold: lag_threshold,
            snapshot_policy,
            max_in_snapshot_log_to_keep: 0,
            purge_batch_size: 1,
            install_snapshot_timeout: 2_000,
            ..openraft::Config::default()
        }
    }
}

/// Authoritative member entry tracked by Core Raft consensus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterMember {
    /// Unique cluster node identifier.
    pub node_id: String,
    /// Member role (`Core` or `Replicant`).
    pub role: NodeRole,
    /// Inter-node cluster TCP/mTLS address (`host:port`).
    pub cluster_addr: String,
    /// Advertised MQTT listener address (`host:port`).
    pub mqtt_addr: String,
    /// Whether this member is currently marked active.
    pub active: bool,
}

impl From<&NodeInfo> for ClusterMember {
    fn from(info: &NodeInfo) -> Self {
        Self {
            node_id: info.node_id.clone(),
            role: info.role,
            cluster_addr: info.cluster_addr.clone(),
            mqtt_addr: info.mqtt_addr.clone(),
            active: true,
        }
    }
}

/// Commands replicated through the Core OpenRaft log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RaftCommand {
    /// Leader no-op command.
    NoOp,
    /// Replicated metadata delta entries (routes, retained, auth/ACL/banned, rules, strategy).
    ApplyRlog {
        /// Optional originating node ID excluded from redundant echo fan-out.
        origin_node: Option<String>,
        /// Ordered replicated log entries to apply atomically.
        entries: Vec<RlogEntry>,
    },
    /// Register/claim global ClientId ownership.
    RegisterClient {
        /// MQTT client identifier.
        client_id: String,
        /// Owning cluster node identifier.
        node_id: String,
    },
    /// Release ClientId ownership if currently owned by `node_id`.
    UnregisterClient {
        /// MQTT client identifier.
        client_id: String,
        /// Node releasing ownership.
        node_id: String,
    },
    /// Dynamic membership metadata addition/update.
    AddMember(ClusterMember),
    /// Dynamic membership removal (purges departing node routes and clients).
    RemoveMember {
        /// Departing node identifier.
        node_id: String,
    },
    /// Record added Core voter metadata in [`CoreStateMachine`].
    AddVoter {
        /// Unique Core node identifier added to the voting set.
        node_id: String,
        /// Inter-node cluster TCP/mTLS address for the added Core voter.
        cluster_addr: String,
    },
    /// Record removed Core voter metadata in [`CoreStateMachine`].
    RemoveVoter {
        /// Unique Core node identifier removed from the voting set.
        node_id: String,
    },
    /// Append a batch of durable storage records to a named stream or offline session queue.
    DsAppendBatch {
        /// Canonical durable stream identifier (e.g. `"session:{client_id}"` or `"stream:{name}"`).
        stream_id: String,
        /// Records appended atomically with deterministic per-stream sequence numbers.
        records: Vec<DsInputRecord>,
        /// Optional per-command retention cap override for this stream.
        max_retention: Option<usize>,
    },
    /// Advance a durable consumer ACK cursor (optionally pruning fully acknowledged records).
    DsAckCursor {
        /// Canonical durable stream identifier.
        stream_id: String,
        /// Consumer identifier (e.g. MQTT `client_id` or consumer group name).
        consumer_id: String,
        /// Highest sequence number durably acknowledged by `consumer_id`.
        ack_seq: u64,
        /// When `true`, prune records `<= min(all_cursors)` on this stream.
        prune_acked: bool,
    },
    /// Replicate a live cluster-wide configuration key-value patch via Raft quorum.
    UpdateClusterConfig {
        /// Key-value configuration overrides applied deterministically on all Core nodes.
        patch: BTreeMap<String, String>,
    },
    /// Update cluster-wide shared subscription dispatch strategy.
    SetSharedStrategy(SharedDispatchStrategy),
    /// Remove live cluster-wide configuration overrides via Raft quorum.
    DeleteClusterConfigKeys {
        /// Configuration keys to unset.
        keys: Vec<String>,
    },
}

/// Side effect produced by applying a committed [`RaftCommand`] to [`CoreStateMachine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApplyOutcome {
    /// Command produced no external side effects (e.g. `NoOp` or OpenRaft blank/membership entry).
    None,
    /// Replicated log batch applied to `CoreStateMachine`.
    RlogApplied {
        /// Optional originating node ID.
        origin_node: Option<String>,
        /// Entries applied in commit order.
        entries: Vec<RlogEntry>,
    },
    /// Global client ownership updated.
    ClientRegistered {
        /// MQTT client identifier.
        client_id: String,
        /// New owning node ID.
        new_owner: String,
        /// Previous owning node ID if takeover is required.
        previous_owner: Option<String>,
    },
    /// Global client ownership released.
    ClientUnregistered {
        /// MQTT client identifier.
        client_id: String,
    },
    /// Cluster member metadata recorded.
    MemberAdded(ClusterMember),
    /// Cluster member removed with accompanying route purge entry.
    MemberRemoved {
        /// Removed node identifier.
        node_id: String,
        /// Synthetic `PurgeNode` entry to broadcast to Replicants.
        purge_entry: RlogEntry,
    },
    /// Core voter addition recorded.
    VoterAdded {
        /// Added Core voter node ID.
        node_id: String,
        /// Added Core voter cluster address.
        cluster_addr: String,
    },
    /// Core voter removal recorded.
    VoterRemoved {
        /// Removed Core voter node ID.
        node_id: String,
    },
    /// Replicated durable storage batch committed with assigned `[first_seq..=last_seq]`.
    DsBatchAppended {
        /// Target durable stream identifier.
        stream_id: String,
        /// First sequence number assigned to the batch.
        first_seq: u64,
        /// Last sequence number assigned to the batch.
        last_seq: u64,
    },
    /// Replicated durable storage consumer cursor advanced.
    DsCursorAcked {
        /// Target durable stream identifier.
        stream_id: String,
        /// Consumer identifier whose cursor advanced.
        consumer_id: String,
        /// New monotonic cursor value.
        ack_seq: u64,
    },
    /// Live cluster-wide configuration patch applied.
    ClusterConfigUpdated {
        /// Applied key-value configuration patch.
        patch: BTreeMap<String, String>,
    },
    /// Cluster-wide shared subscription dispatch strategy changed.
    SharedStrategyChanged(SharedDispatchStrategy),
    /// Live cluster-wide configuration overrides removed by this commit.
    ClusterConfigKeysDeleted {
        /// Only keys that were present before deletion.
        keys: Vec<String>,
    },
}

/// Serializable state machine snapshot payload stored inside OpenRaft snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreSnapshot {
    /// Full deterministic state machine snapshot.
    pub state: CoreStateMachine,
    /// Authoritative cluster-wide dynamic configuration snapshot (mirrors `state.cluster_config`).
    #[serde(default)]
    pub cluster_config: BTreeMap<String, String>,
}

/// Correlated OpenRaft request RPC carried over inter-node mTLS cluster links.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OpenRaftRpcReq {
    /// OpenRaft `AppendEntries` replication or heartbeat RPC.
    AppendEntries(openraft::raft::AppendEntriesRequest<EmqxTypeConfig>),
    /// OpenRaft `RequestVote` election RPC.
    Vote(openraft::raft::VoteRequest<u64>),
    /// OpenRaft `InstallSnapshot` chunked streaming RPC.
    InstallSnapshot(openraft::raft::InstallSnapshotRequest<EmqxTypeConfig>),
}

/// Correlated OpenRaft response RPC returned over inter-node mTLS cluster links.
#[derive(Debug, Serialize, Deserialize)]
pub enum OpenRaftRpcResp {
    /// Response to `AppendEntries` (`Err(msg)` captures remote fatal/transport errors).
    AppendEntries(Result<openraft::raft::AppendEntriesResponse<u64>, String>),
    /// Response to `Vote`.
    Vote(Result<openraft::raft::VoteResponse<u64>, String>),
    /// Response to `InstallSnapshot`.
    InstallSnapshot(Result<openraft::raft::InstallSnapshotResponse<u64>, String>),
}

/// Public diagnostic status snapshot of the local Core Raft node (JSON-compatible with `/api/v5/cluster/raft`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RaftStatus {
    /// Local Core node identifier.
    pub node_id: String,
    /// Current Raft role (`Follower`, `Candidate`, or `Leader`).
    pub role: RaftRole,
    /// Current election term.
    pub term: u64,
    /// Known leader node ID for the current term, if any.
    pub leader_id: Option<String>,
    /// Highest Raft log index known to be committed.
    pub commit_index: u64,
    /// Highest Raft log index applied to `CoreStateMachine`.
    pub last_applied: u64,
    /// Highest Raft log index present locally.
    pub last_log_index: u64,
    /// Highest Raft log index compacted into the current snapshot.
    pub snapshot_last_index: u64,
    /// Sorted list of current Core voting members.
    pub voters: Vec<String>,
    /// Highest Raft term durably persisted to `raft.hardstate` (equals `term` when in-memory).
    #[serde(default)]
    pub persisted_term: u64,
    /// Last Raft log index durably compacted into `raft.snap` (equals `snapshot_last_index` when in-memory).
    #[serde(default)]
    pub snapshot_index: u64,
    /// Current on-disk `raft.wal` size in bytes (`0` when running in-memory).
    #[serde(default)]
    pub wal_bytes: u64,
}

#[tokio::test]
async fn shared_cursor_seeks_without_copy_and_bounds_receiver() {
    use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
    let data = Arc::new(vec![1, 2, 3]);
    let mut cursor = SnapshotCursor::shared(data.clone());
    cursor.seek(SeekFrom::End(-1)).await.unwrap();
    assert_eq!(cursor.read_u8().await.unwrap(), 3);
    assert!(Arc::ptr_eq(&data, &cursor.into_inner()));
    let mut rx = SnapshotCursor::receive();
    rx.seek(SeekFrom::Start(MAX_SNAPSHOT_BYTES as u64))
        .await
        .unwrap();
    assert_eq!(
        rx.write_all(&[1]).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(rx.into_inner().is_empty());
}
