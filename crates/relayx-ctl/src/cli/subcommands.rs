//! Leaf subcommand enums for `relayx-ctl`.

use clap::Subcommand;

/// Cluster membership and Cluster Link subcommands.
#[derive(Debug, Subcommand)]
pub enum ClusterCmd {
    /// Show cluster topology & Raft status.
    Status,
    /// Show authoritative Core Raft consensus status.
    Raft,
    /// Join a remote peer node (e.g. `core1:5369`).
    Join {
        /// Peer node cluster RPC address (`host:port`).
        addr: String,
    },
    /// Leave the cluster gracefully.
    Leave,
    /// Manage multi-cluster Cluster Links (`/api/v5/cluster/links`).
    Link {
        /// Cluster Link subcommand action.
        #[command(subcommand)]
        action: ClusterLinkCmd,
    },
}

/// Multi-cluster Cluster Link subcommands.
#[derive(Debug, Subcommand)]
pub enum ClusterLinkCmd {
    /// List configured Cluster Links.
    List,
    /// Add a multi-cluster Cluster Link.
    Add {
        /// Unique link name.
        name: String,
        /// Remote cluster MQTT/link endpoint (`host:port`).
        #[arg(long)]
        remote_addr: String,
        /// Topic filter(s) forwarded across the link (repeatable).
        #[arg(long = "topic")]
        topics: Vec<String>,
        /// Optional `client_id` used when connecting to the remote cluster.
        #[arg(long)]
        client_id: Option<String>,
        /// Optional username for remote cluster authentication.
        #[arg(long)]
        username: Option<String>,
        /// Optional password for remote cluster authentication.
        #[arg(long)]
        password: Option<String>,
    },
    /// Delete a Cluster Link by name.
    Delete {
        /// Name of the Cluster Link to delete.
        name: String,
    },
}

/// Scoped Management API key subcommands.
#[derive(Debug, Subcommand)]
pub enum ApiKeysCmd {
    /// List configured API keys.
    List,
    /// Create a scoped API key (`admin | operator | viewer | auditor | read_only`).
    Create {
        /// Unique API key name.
        name: String,
        /// RBAC role assigned to the key.
        #[arg(long, default_value = "admin")]
        role: String,
        /// Human-readable description.
        #[arg(long, default_value = "")]
        desc: String,
        /// Optional Unix epoch expiration timestamp in milliseconds.
        #[arg(long)]
        expired_at: Option<u64>,
    },
    /// Delete an API key by name.
    Delete {
        /// Name of the API key to delete.
        name: String,
    },
}

/// Broker state backup & restore subcommands.
#[derive(Debug, Subcommand)]
pub enum BackupCmd {
    /// Export full broker state backup JSON.
    Export {
        /// Optional file path to save backup JSON (prints to stdout if omitted).
        #[arg(short = 'o', long)]
        output: Option<String>,
    },
    /// Import broker state backup JSON from file.
    Import {
        /// Path to backup JSON file.
        #[arg(short = 'i', long)]
        input: String,
    },
}

/// Connected MQTT client management subcommands.
#[derive(Debug, Subcommand)]
pub enum ClientsCmd {
    /// List connected clients.
    List {
        /// Optional substring search filter.
        #[arg(long)]
        search: Option<String>,
    },
    /// Show detailed info for one client.
    Show {
        /// Target MQTT client identifier.
        clientid: String,
    },
    /// Administratively disconnect (kick) a client.
    Kick {
        /// Target MQTT client identifier.
        clientid: String,
    },
}

/// Active MQTT subscription inspection subcommands.
#[derive(Debug, Subcommand)]
pub enum SubscriptionsCmd {
    /// List active subscriptions.
    List {
        /// Optional topic filter match.
        #[arg(long)]
        topic: Option<String>,
        /// Optional clientid filter.
        #[arg(long)]
        clientid: Option<String>,
    },
}

/// Cluster routing table subcommands.
#[derive(Debug, Subcommand)]
pub enum RoutesCmd {
    /// List cluster routes.
    List,
}

/// SQL Rule Engine subcommands.
#[derive(Debug, Subcommand)]
pub enum RulesCmd {
    /// List all SQL rules and metrics.
    List,
    /// Create or update a SQL rule.
    Create {
        /// Unique rule identifier.
        #[arg(long)]
        id: String,
        /// Human-readable rule name.
        #[arg(long)]
        name: String,
        /// EMQX SQL query statement.
        #[arg(long)]
        sql: String,
        /// JSON action object (repeatable, e.g. `'{"type":"console"}'`).
        #[arg(long = "action")]
        actions: Vec<String>,
        /// Optional rule description.
        #[arg(long, default_value = "")]
        description: String,
        /// Create the rule in disabled state.
        #[arg(long, default_value_t = false)]
        disabled: bool,
    },
    /// Delete a SQL rule by ID.
    Delete {
        /// Rule identifier to delete.
        id: String,
    },
}

/// Built-in MQTT AuthN user subcommands.
#[derive(Debug, Subcommand)]
pub enum UsersCmd {
    /// List built-in AuthN users.
    List,
    /// Add or update a user.
    Add {
        /// MQTT username.
        username: String,
        /// Plaintext password (salted SHA-256 hashed on server).
        password: String,
        /// Grant superuser ACL bypass privileges.
        #[arg(long, default_value_t = false)]
        superuser: bool,
    },
    /// Delete a user.
    Delete {
        /// MQTT username to delete.
        username: String,
    },
}

/// Built-in MQTT AuthZ ACL rule subcommands.
#[derive(Debug, Subcommand)]
pub enum AclCmd {
    /// List ACL rules.
    List,
    /// Add an ACL rule.
    Add {
        /// Unique ACL rule identifier.
        #[arg(long)]
        id: String,
        /// Permission (`allow | deny`).
        #[arg(long, default_value = "allow")]
        permission: String,
        /// Action scope (`publish | subscribe | all`).
        #[arg(long, default_value = "all")]
        action: String,
        /// Topic filter (supports `${clientid}`, `${username}`).
        #[arg(long)]
        topic: String,
        /// Optional username matcher.
        #[arg(long)]
        username: Option<String>,
        /// Optional clientid matcher.
        #[arg(long)]
        clientid: Option<String>,
        /// Optional client IP / CIDR matcher.
        #[arg(long)]
        ipaddr: Option<String>,
    },
    /// Delete an ACL rule by ID.
    Delete {
        /// ACL rule identifier to delete.
        id: String,
    },
}

/// Banned client/username/IP management subcommands.
#[derive(Debug, Subcommand)]
pub enum BannedCmd {
    /// List banned entries.
    List,
    /// Ban a clientid, username, or peerhost.
    Add {
        /// Ban target type: `clientid | username | peerhost | peerhost_net`.
        as_type: String,
        /// Identifier value or CIDR block.
        who: String,
        /// Reason for banning.
        #[arg(long, default_value = "")]
        reason: String,
        /// Optional expiry epoch timestamp in milliseconds.
        #[arg(long)]
        until_ms: Option<u64>,
    },
    /// Unban an entry.
    Delete {
        /// Ban target type: `clientid | username | peerhost | peerhost_net`.
        as_type: String,
        /// Identifier value to unban.
        who: String,
    },
}

/// Broker alarm inspection subcommands.
#[derive(Debug, Subcommand)]
pub enum AlarmsCmd {
    /// List active (or historical) alarms.
    List {
        /// Include deactivated alarm history.
        #[arg(long, default_value_t = false)]
        history: bool,
    },
}

/// Live packet trace subcommands.
#[derive(Debug, Subcommand)]
pub enum TraceCmd {
    /// List configured trace sessions.
    List,
    /// Start a new live trace session.
    Start {
        /// Unique trace session name.
        name: String,
        /// Filter type: `clientid | topic | ip_address`.
        #[arg(long = "type")]
        filter_type: String,
        /// Filter value (clientid, topic filter, or IP).
        #[arg(long)]
        value: String,
        /// Trace duration in seconds.
        #[arg(long, default_value_t = 300)]
        duration_secs: u64,
    },
    /// Stop a running trace session.
    Stop {
        /// Trace session name.
        name: String,
    },
    /// Fetch captured trace log entries.
    Log {
        /// Trace session name.
        name: String,
    },
    /// Delete a trace session.
    Delete {
        /// Trace session name.
        name: String,
    },
}

/// Multi-protocol gateway inspection subcommands.
#[derive(Debug, Subcommand)]
pub enum GatewaysCmd {
    /// List configured protocol gateways.
    List,
    /// Show details for a single gateway.
    Show {
        /// Gateway name (e.g. `quic`, `gbt32960`, `ocpp`, `nats`).
        name: String,
    },
}

/// Data bridge subcommands.
#[derive(Debug, Subcommand)]
pub enum BridgesCmd {
    /// List configured data bridges.
    List,
    /// Show details for a bridge.
    Show {
        /// Bridge identifier.
        id: String,
    },
    /// Delete a bridge.
    Delete {
        /// Bridge identifier.
        id: String,
    },
}

/// Retained message store subcommands.
#[derive(Debug, Subcommand)]
pub enum RetainerCmd {
    /// List retained messages.
    List,
    /// Delete a retained message by topic.
    Delete {
        /// Retained topic path.
        topic: String,
    },
}

/// Delayed publish queue subcommands.
#[derive(Debug, Subcommand)]
pub enum DelayedCmd {
    /// List pending delayed messages.
    List,
    /// Cancel a delayed message by topic/id.
    Delete {
        /// Delayed message topic path.
        topic: String,
    },
}

/// ExHook server subcommands.
#[derive(Debug, Subcommand)]
pub enum ExhookCmd {
    /// List registered ExHook servers.
    List,
    /// Enable an ExHook server.
    Enable {
        /// ExHook server name.
        name: String,
    },
    /// Disable an ExHook server.
    Disable {
        /// ExHook server name.
        name: String,
    },
    /// Delete an ExHook server.
    Delete {
        /// ExHook server name.
        name: String,
    },
}

/// Runtime hot configuration subcommands.
#[derive(Debug, Subcommand)]
pub enum ConfigsCmd {
    /// Read current broker runtime config.
    Get,
    /// Hot-update runtime config from a JSON patch string.
    Set {
        /// JSON object string describing fields to update.
        patch_json: String,
    },
}

/// Automatic cluster connection rebalance subcommands.
#[derive(Debug, Subcommand)]
pub enum RebalanceCmd {
    /// Show current cluster connection rebalance status.
    Status,
    /// Start a rate-limited cluster connection rebalance.
    Start {
        /// Max connections migrated per second.
        #[arg(long, default_value_t = 500)]
        conn_evict_rate: u32,
        /// Max sessions migrated per second.
        #[arg(long, default_value_t = 500)]
        sess_evict_rate: u32,
    },
    /// Stop an active cluster connection rebalance.
    Stop,
}

/// Multi-tenant namespace subcommands.
#[derive(Debug, Subcommand)]
pub enum NamespacesCmd {
    /// List configured multi-tenant namespaces.
    List,
    /// Create or update a multi-tenant namespace.
    Create {
        /// Unique namespace identifier.
        name: String,
        /// Optional topic mountpoint prefix (defaults to `"{name}/"`).
        #[arg(long)]
        mountpoint_prefix: Option<String>,
        /// Maximum concurrent sessions (`0` = unlimited).
        #[arg(long, default_value_t = 0)]
        max_sessions: usize,
        /// Maximum messages per second (`0` = unlimited).
        #[arg(long, default_value_t = 0)]
        max_messages_per_sec: u64,
        /// Maximum bytes per second (`0` = unlimited).
        #[arg(long, default_value_t = 0)]
        max_bytes_per_sec: u64,
    },
    /// Delete a namespace by name.
    Delete {
        /// Namespace name to delete.
        name: String,
    },
}

/// In-process plugin management subcommands.
#[derive(Debug, Subcommand)]
pub enum PluginsCmd {
    /// List installed plugins.
    List,
    /// Start an installed plugin.
    Start {
        /// Plugin name.
        name: String,
    },
    /// Stop a running plugin.
    Stop {
        /// Plugin name.
        name: String,
    },
    /// Uninstall a plugin.
    Uninstall {
        /// Plugin name.
        name: String,
    },
}

/// OpenTelemetry OTLP inspection subcommands.
#[derive(Debug, Subcommand)]
pub enum OtelCmd {
    /// Show OpenTelemetry OTLP exporter configuration and span metrics.
    Status,
}

/// Enterprise OIDC SSO inspection subcommands.
#[derive(Debug, Subcommand)]
pub enum SsoCmd {
    /// Show Enterprise OIDC SSO configuration status.
    Status,
}
