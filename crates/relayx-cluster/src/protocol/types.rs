//! Replicated metadata records, route operations, and cluster snapshots for the wire protocol.

use crate::mq::QueueConfig;
use crate::streams::StreamConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Node role in the Mria-style Core + Replicant cluster topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    /// Owns authoritative cluster metadata, Raft consensus, route log, global client registry, and retained mirror.
    Core,
    /// Horizontally scalable stateless/soft-state edge node holding a real-time local route mirror.
    Replicant,
}

impl NodeRole {
    /// Return the lowercase string name (`"core"` or `"replicant"`).
    pub fn as_str(self) -> &'static str {
        match self {
            NodeRole::Core => "core",
            NodeRole::Replicant => "replicant",
        }
    }
}

/// EMQX-compatible shared subscription dispatch strategies (`emqx_shared_sub`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SharedDispatchStrategy {
    /// Global round-robin across candidate nodes.
    #[default]
    RoundRobin,
    /// Round-robin tracked independently per `(group, filter)`.
    RoundRobinPerGroup,
    /// Prefer local node subscribers whenever present; fall back to remote round-robin.
    Local,
    /// Uniform pseudo-random selection across candidate nodes.
    Random,
    /// Stick to the previously chosen node per `(group, filter, sender)` while it stays available.
    Sticky,
    /// Deterministic hash of publisher `client_id` onto candidate nodes.
    HashClientId,
    /// Deterministic hash of published `topic` onto candidate nodes.
    HashTopic,
}

impl SharedDispatchStrategy {
    /// Return the canonical `snake_case` identifier for this dispatch strategy.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "round_robin",
            Self::RoundRobinPerGroup => "round_robin_per_group",
            Self::Local => "local",
            Self::Random => "random",
            Self::Sticky => "sticky",
            Self::HashClientId => "hash_clientid",
            Self::HashTopic => "hash_topic",
        }
    }

    /// Parse a strategy name case-insensitively (returns `None` if unrecognized).
    pub fn from_str_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "round_robin" => Some(Self::RoundRobin),
            "round_robin_per_group" => Some(Self::RoundRobinPerGroup),
            "local" => Some(Self::Local),
            "random" => Some(Self::Random),
            "sticky" => Some(Self::Sticky),
            "hash_clientid" | "hash_client_id" => Some(Self::HashClientId),
            "hash_topic" => Some(Self::HashTopic),
            _ => None,
        }
    }
}

/// Static identity and advertised network endpoints of a cluster node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Unique node identifier within the cluster (e.g. `"emqx@10.0.0.1"`).
    pub node_id: String,
    /// Topology role (`Core` or `Replicant`).
    pub role: NodeRole,
    /// Advertised inter-node TCP/mTLS cluster address (`host:port`).
    pub cluster_addr: String,
    /// Advertised MQTT client listener address (`host:port`).
    pub mqtt_addr: String,
    /// Node boot timestamp in Unix epoch milliseconds.
    pub started_at_ms: u64,
}

/// Periodic per-node runtime counters exchanged over cluster heartbeats.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatsSummary {
    /// Currently connected MQTT client count.
    pub connections: u64,
    /// Active and persistent MQTT session count.
    pub sessions: u64,
    /// Active local topic subscription count.
    pub subscriptions: u64,
    /// Cumulative MQTT messages received on this node.
    pub messages_received: u64,
    /// Cumulative MQTT messages delivered by this node.
    pub messages_sent: u64,
    /// Node process uptime in seconds.
    pub uptime_secs: u64,
}

/// Compact serializable MQTT message for high-speed cross-node forwarding & retained replication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardedMessage {
    /// Concrete MQTT publish topic name.
    pub topic: String,
    /// Raw message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT Quality of Service level (`0`, `1`, or `2`).
    pub qos: u8,
    /// MQTT retain flag.
    pub retain: bool,
    /// Originating cluster node identifier.
    pub sender_node: String,
    /// Optional publishing client identifier (used for sticky/hash shared-sub strategies).
    pub sender_client_id: Option<String>,
    /// Optional MQTT 5.0 Message Expiry Interval in seconds.
    pub message_expiry_interval: Option<u32>,
    /// Optional MQTT 5.0 Content Type string.
    pub content_type: Option<String>,
    /// Optional MQTT 5.0 Response Topic string.
    pub response_topic: Option<String>,
    /// Optional MQTT 5.0 Correlation Data bytes.
    pub correlation_data: Option<Vec<u8>>,
    /// MQTT 5.0 User Properties preserved end-to-end across cluster hops.
    pub user_properties: Vec<(String, String)>,
}

/// Serialized subscription entry used during cross-node Session Takeover & Eviction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubTransfer {
    /// MQTT topic filter (may be regular, wildcard, or shared).
    pub filter: String,
    /// Maximum granted QoS (`0`, `1`, or `2`).
    pub qos: u8,
    /// MQTT 5.0 No Local subscription option.
    pub no_local: bool,
    /// MQTT 5.0 Retain As Published subscription option.
    pub retain_as_published: bool,
    /// MQTT 5.0 Retain Handling option (`0`, `1`, or `2`).
    pub retain_handling: u8,
    /// Optional MQTT 5.0 Subscription Identifier.
    pub sub_id: Option<u32>,
}

/// Outbound handshake step to resume on the receiving node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InflightTransferPhase {
    /// QoS 1 PUBLISH sent.
    AwaitPubAck,
    /// QoS 2 PUBLISH sent.
    AwaitPubRec,
    /// QoS 2 PUBREL sent.
    AwaitPubComp,
}

/// An outbound packet retaining its original packet identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InflightTransfer {
    /// Nonzero MQTT packet ID.
    pub packet_id: u16,
    /// Next expected acknowledgement.
    pub phase: InflightTransferPhase,
    /// Original delivery, including remaining expiry.
    pub msg: ForwardedMessage,
}

/// Exported session state transferred between nodes on Session Takeover or graceful Eviction.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTransfer {
    /// MQTT client identifier whose session state is being transferred.
    pub client_id: String,
    /// All active subscriptions owned by the session.
    pub subscriptions: Vec<SubTransfer>,
    /// Undelivered queued messages migrated along with the session.
    pub queued_messages: Vec<ForwardedMessage>,
    /// Outstanding packets in original send order.
    #[serde(default)]
    pub inflight: Vec<InflightTransfer>,
    /// Inbound QoS 2 identifiers awaiting PUBREL.
    #[serde(default)]
    pub awaiting_rel: Vec<u16>,
    /// Negotiated lifetime in seconds.
    #[serde(default)]
    pub session_expiry_interval: Option<u32>,
    /// Original absolute expiry for a detached session.
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    /// Next outbound packet ID candidate.
    #[serde(default)]
    pub next_packet_id: u16,
    /// Subscription IDs and payload formats absent from ForwardedMessage, in
    /// inflight order followed by queued order.
    #[serde(default)]
    pub delivery_options: Vec<(Option<u32>, Option<u8>)>,
    /// Timestamp for charging transit time against message expiry.
    #[serde(default)]
    pub exported_at_ms: u64,
    /// Authenticated principal permitted to resume the transferred session.
    #[serde(default)]
    pub owner_username: Option<String>,
}

/// Replicated built-in authentication user record (mirrors `StoredUser`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatedUser {
    /// Unique authentication username.
    pub username: String,
    /// Salted password hash digest.
    pub password_hash: String,
    /// Per-user random salt string.
    pub salt: String,
    /// Whether this user bypasses ACL authorization checks.
    pub is_superuser: bool,
}

/// Replicated authorization / ACL rule record (mirrors `StoredAclRule`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatedAclRule {
    /// Unique rule identifier.
    pub id: String,
    /// Rule decision (`"allow"` or `"deny"`).
    pub permission: String,
    /// Action scope (`"publish"`, `"subscribe"`, or `"all"`).
    pub action: String,
    /// Optional username predicate.
    pub username: Option<String>,
    /// Optional client ID predicate.
    pub clientid: Option<String>,
    /// Optional client IP or CIDR predicate.
    pub ipaddr: Option<String>,
    /// MQTT topic filter predicate.
    pub topic: String,
}

/// Replicated banned client/user/IP record (mirrors `StoredBanned`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatedBanned {
    /// Banned target value (client ID, username, or IP/CIDR).
    pub who: String,
    /// Target category (`"clientid"`, `"username"`, or `"peerhost"`).
    pub as_type: String,
    /// Human-readable ban reason.
    pub reason: String,
    /// Optional expiration timestamp in Unix epoch milliseconds.
    pub until_ms: Option<u64>,
}

/// Replicated SQL rule definition (actions serialized as JSON strings for bincode compatibility).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatedRule {
    /// Unique SQL rule identifier.
    pub id: String,
    /// Human-readable rule name.
    pub name: String,
    /// EMQX SQL query expression.
    pub sql: String,
    /// Action descriptors serialized as JSON strings.
    pub actions_json: Vec<String>,
    /// Whether the rule is currently active.
    pub enable: bool,
    /// Optional operator description.
    pub description: String,
}

/// Dashboard account with a salted password hash and token invalidation version.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplicatedDashboardUser {
    /// Unique login name.
    pub username: String,
    /// Salted password hash.
    pub password_hash: String,
    /// Password hashing salt.
    pub salt: String,
    /// Dashboard access role.
    pub role: String,
    /// Operator-provided account description.
    pub description: String,
    /// Version checked against the JWT `pver` claim.
    pub password_version: u64,
}

/// Management API credential containing only the hashed secret.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplicatedApiKey {
    /// Display name.
    pub name: String,
    /// Unique application identifier.
    pub app_id: String,
    /// Salted API secret hash.
    pub secret_hash: String,
    /// Secret hashing salt.
    pub salt: String,
    /// Role used for access control.
    pub rbac_role: String,
    /// Serialized permission list.
    pub permissions_json: String,
    /// Whether this key can be used.
    pub enable: bool,
    /// Configured expiration timestamp, if any.
    pub expired_at: Option<u64>,
    /// Operator-provided key description.
    pub desc: String,
    /// Creation timestamp.
    pub created_at: u64,
}

/// Aggregated per-node route update pushed from a node to Core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteOp {
    /// Register a local subscription filter on the sending node.
    AddRoute {
        /// MQTT topic filter added locally.
        filter: String,
    },
    /// Remove a local subscription filter from the sending node.
    DelRoute {
        /// MQTT topic filter removed locally.
        filter: String,
    },
    /// Register a local shared subscription `(group, filter)` on the sending node.
    AddShared {
        /// Shared subscription group name.
        group: String,
        /// Inner MQTT topic filter.
        filter: String,
    },
    /// Remove a local shared subscription `(group, filter)` from the sending node.
    DelShared {
        /// Shared subscription group name.
        group: String,
        /// Inner MQTT topic filter.
        filter: String,
    },
}

/// Replicated metadata log (`rlog`) entries broadcast by Core to all Replicants and peer Cores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RlogEntry {
    /// Add `node_id` as a route target for `filter`.
    RouteAdd {
        /// MQTT topic filter.
        filter: String,
        /// Owning cluster node ID.
        node_id: String,
    },
    /// Remove `node_id` from route targets for `filter`.
    RouteDel {
        /// MQTT topic filter.
        filter: String,
        /// Owning cluster node ID.
        node_id: String,
    },
    /// Add `node_id` to shared subscription group `(group, filter)`.
    SharedAdd {
        /// Shared subscription group name.
        group: String,
        /// Inner MQTT topic filter.
        filter: String,
        /// Owning cluster node ID.
        node_id: String,
    },
    /// Remove `node_id` from shared subscription group `(group, filter)`.
    SharedDel {
        /// Shared subscription group name.
        group: String,
        /// Inner MQTT topic filter.
        filter: String,
        /// Owning cluster node ID.
        node_id: String,
    },
    /// Upsert a retained MQTT message cluster-wide.
    RetainedPut(ForwardedMessage),
    /// Delete a retained MQTT message for the given topic name.
    RetainedDel(String),
    /// Purge all routes and client ownership belonging to a departed node.
    PurgeNode(String),
    /// Upsert a built-in AuthN user.
    UserPut(ReplicatedUser),
    /// Delete a built-in AuthN user by username.
    UserDel(String),
    /// Replace the entire ordered AuthZ ACL rule table.
    AclSet(Vec<ReplicatedAclRule>),
    /// Upsert a single AuthZ ACL rule.
    AclPut(ReplicatedAclRule),
    /// Delete a single AuthZ ACL rule by ID.
    AclDel(String),
    /// Upsert a banned entry keyed by `key`.
    BannedPut {
        /// Canonical ban map key.
        key: String,
        /// Banned entry details.
        entry: ReplicatedBanned,
    },
    /// Delete a banned entry by key.
    BannedDel(String),
    /// Upsert a SQL rule definition.
    RulePut(ReplicatedRule),
    /// Delete a SQL rule definition by ID.
    RuleDel(String),
    /// Update cluster-wide shared subscription dispatch strategy.
    SharedStrategySet(SharedDispatchStrategy),
    /// Apply a live key-value configuration patch replicated from Raft consensus.
    ClusterConfigPatch(BTreeMap<String, String>),
    /// Upsert an MQTT Queue (`$q/`) definition replicated across Core & Replicants.
    QueuePut(QueueConfig),
    /// Delete an MQTT Queue (`$q/`) definition by name.
    QueueDel(String),
    /// Upsert an MQTT Stream (`$s/`) definition replicated across Core & Replicants.
    StreamPut(StreamConfig),
    /// Delete an MQTT Stream (`$s/`) definition by name.
    StreamDel(String),
    /// Create or replace a dashboard account.
    DashboardUserPut(ReplicatedDashboardUser),
    /// Delete a dashboard account by username.
    DashboardUserDel(String),
    /// Revoke a dashboard token.
    JwtRevoke {
        /// JWT identifier.
        jti: String,
        /// Token expiration in Unix seconds.
        expires_at_secs: u64,
    },
    /// Create or replace a management API key.
    ApiKeyPut(ReplicatedApiKey),
    /// Delete a management API key by application ID.
    ApiKeyDel(String),
    /// Remove live configuration overrides replicated from Raft consensus.
    ClusterConfigDel(Vec<String>),
}

/// Full metadata snapshot sent by Core when a Replicant joins or reconnects.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSnapshot {
    /// Monotonic replication log sequence covered by this snapshot.
    pub seq: u64,
    /// Regular topic routes `(filter, owning_node_ids)`.
    pub routes: Vec<(String, Vec<String>)>,
    /// Shared subscription routes `(group, filter, owning_node_ids)`.
    pub shared_routes: Vec<(String, String, Vec<String>)>,
    /// Retained MQTT messages mirrored by Core.
    pub retained: Vec<ForwardedMessage>,
    /// Replicated built-in AuthN users.
    pub users: Vec<ReplicatedUser>,
    /// Replicated AuthZ ACL rules.
    pub acl_rules: Vec<ReplicatedAclRule>,
    /// Replicated banned entries `(key, entry)`.
    pub banned: Vec<(String, ReplicatedBanned)>,
    /// Replicated SQL rules.
    pub rules: Vec<ReplicatedRule>,
    /// Cluster-wide shared subscription dispatch strategy.
    pub shared_strategy: SharedDispatchStrategy,
    /// Authoritative cluster-wide dynamic configuration key-value map.
    #[serde(default)]
    pub cluster_config: BTreeMap<String, String>,
    /// Replicated MQTT Queue (`$q/`) definitions.
    #[serde(default)]
    pub queues: Vec<QueueConfig>,
    /// Replicated MQTT Stream (`$s/`) definitions.
    #[serde(default)]
    pub streams: Vec<StreamConfig>,
    /// Dashboard accounts for peers with management authentication sync.
    #[serde(default)]
    pub dashboard_users: Vec<ReplicatedDashboardUser>,
    /// Revoked JWT identifiers and expiration times in Unix seconds.
    #[serde(default)]
    pub revoked_jtis: Vec<(String, u64)>,
    /// Management API credentials for peers with management authentication sync.
    #[serde(default)]
    pub api_keys: Vec<ReplicatedApiKey>,
}

// Bincode places the remaining HelloAck fields immediately after this layout.
#[derive(Serialize, Deserialize)]
#[serde(remote = "ClusterSnapshot")]
struct SnapshotBeforeAuth {
    seq: u64,
    routes: Vec<(String, Vec<String>)>,
    shared_routes: Vec<(String, String, Vec<String>)>,
    retained: Vec<ForwardedMessage>,
    users: Vec<ReplicatedUser>,
    acl_rules: Vec<ReplicatedAclRule>,
    banned: Vec<(String, ReplicatedBanned)>,
    rules: Vec<ReplicatedRule>,
    shared_strategy: SharedDispatchStrategy,
    cluster_config: BTreeMap<String, String>,
    queues: Vec<QueueConfig>,
    streams: Vec<StreamConfig>,
    #[serde(skip)]
    dashboard_users: Vec<ReplicatedDashboardUser>,
    #[serde(skip)]
    revoked_jtis: Vec<(String, u64)>,
    #[serde(skip)]
    api_keys: Vec<ReplicatedApiKey>,
}

/// Wire snapshot without the management authentication sections.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct LegacySnapshot(#[serde(with = "SnapshotBeforeAuth")] pub(crate) ClusterSnapshot);

/// Borrowed wire snapshot for encoding the pre-management layout.
#[derive(Serialize)]
pub(crate) struct LegacySnapshotRef<'a>(
    #[serde(with = "SnapshotBeforeAuth")] pub(crate) &'a ClusterSnapshot,
);
