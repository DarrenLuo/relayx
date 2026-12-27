//! CLI argument definitions mirroring EMQX v5 `emqx ctl`.

mod phase7;
mod phase8;
mod phase9;
mod subcommands;

pub use phase7::*;
pub use phase8::*;
pub use phase9::*;
pub use subcommands::*;

use clap::{Parser, Subcommand};

/// Top-level CLI arguments for `relayx-ctl`.
#[derive(Debug, Parser)]
#[command(
    name = "relayx-ctl",
    version,
    about = "EMQX v5 compatible management CLI for relayx (talks to /api/v5/*)"
)]
pub struct Cli {
    /// Base URL of the RelayX Management HTTP API (or env RELAYX_API_URL / RUST_EMQX_API_URL).
    #[arg(short = 'u', long, global = true)]
    pub url: Option<String>,

    /// Optional Bearer JWT token (or env RELAYX_TOKEN / RUST_EMQX_TOKEN).
    #[arg(short = 't', long, global = true)]
    pub token: Option<String>,

    /// Optional API Key (or env RELAYX_API_KEY / RUST_EMQX_API_KEY).
    #[arg(long, global = true)]
    pub api_key: Option<String>,

    /// Optional API Secret (or env RELAYX_API_SECRET / RUST_EMQX_API_SECRET).
    #[arg(long, global = true)]
    pub api_secret: Option<String>,

    /// Output raw pretty-printed JSON.
    #[arg(long, global = true, default_value_t = false)]
    pub json: bool,

    /// HTTP request timeout in seconds.
    #[arg(long, global = true, default_value_t = 10)]
    pub timeout: u64,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Commands,
}

/// Top-level management subcommands supported by `relayx-ctl`.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Show broker node status.
    Status,
    /// List cluster nodes.
    Nodes,
    /// Manage cluster membership (status | join | leave | link).
    Cluster {
        /// Cluster subcommand action.
        #[command(subcommand)]
        action: ClusterCmd,
    },
    /// Inspect or disconnect MQTT clients.
    Clients {
        /// Client subcommand action.
        #[command(subcommand)]
        action: ClientsCmd,
    },
    /// List active MQTT subscriptions.
    Subscriptions {
        /// Subscription subcommand action.
        #[command(subcommand)]
        action: SubscriptionsCmd,
    },
    /// List cluster routing table entries.
    Routes {
        /// Routes subcommand action.
        #[command(subcommand)]
        action: RoutesCmd,
    },
    /// Publish an MQTT message via HTTP API.
    Publish {
        /// Target MQTT topic.
        topic: String,
        /// Message payload string.
        payload: String,
        /// MQTT QoS level (0, 1, or 2).
        #[arg(long, default_value_t = 0)]
        qos: u8,
        /// Set retain flag.
        #[arg(long, default_value_t = false)]
        retain: bool,
    },
    /// Manage SQL Rule Engine rules.
    Rules {
        /// Rule subcommand action.
        #[command(subcommand)]
        action: RulesCmd,
    },
    /// Manage built-in AuthN users.
    Users {
        /// User subcommand action.
        #[command(subcommand)]
        action: UsersCmd,
    },
    /// Manage AuthZ ACL rules.
    Acl {
        /// ACL subcommand action.
        #[command(subcommand)]
        action: AclCmd,
    },
    /// Manage banned clients / users / IP addresses.
    Banned {
        /// Banned list subcommand action.
        #[command(subcommand)]
        action: BannedCmd,
    },
    /// Inspect broker alarms.
    Alarms {
        /// Alarm subcommand action.
        #[command(subcommand)]
        action: AlarmsCmd,
    },
    /// Show cumulative broker counters (`/api/v5/metrics`).
    Metrics,
    /// Show live broker gauges (`/api/v5/stats`).
    Stats,
    /// Manage live client/topic/IP packet traces.
    Trace {
        /// Trace subcommand action.
        #[command(subcommand)]
        action: TraceCmd,
    },
    /// Inspect multi-protocol gateways.
    Gateways {
        /// Gateway subcommand action.
        #[command(subcommand)]
        action: GatewaysCmd,
    },
    /// Manage data bridges.
    Bridges {
        /// Data bridge subcommand action.
        #[command(subcommand)]
        action: BridgesCmd,
    },
    /// Manage dynamic broker listeners (`list | show | create | start | stop | restart | delete`).
    Listeners {
        /// Optional listener action (defaults to `list` when omitted).
        #[command(subcommand)]
        action: Option<ListenersCmd>,
    },
    /// Manage three-layer external connectors (`/api/v5/connectors`).
    Connectors {
        /// Connector subcommand action.
        #[command(subcommand)]
        action: ConnectorsCmd,
    },
    /// Manage durable MQTT queues (`$q/`, `/api/v5/queues`).
    Queues {
        /// Queue subcommand action.
        #[command(subcommand)]
        action: QueuesCmd,
    },
    /// Manage append-only MQTT streams (`$s/`, `/api/v5/streams`).
    Streams {
        /// Stream subcommand action.
        #[command(subcommand)]
        action: StreamsCmd,
    },
    /// Manage retained messages.
    Retainer {
        /// Retainer subcommand action.
        #[command(subcommand)]
        action: RetainerCmd,
    },
    /// Manage delayed publish messages.
    Delayed {
        /// Delayed publish subcommand action.
        #[command(subcommand)]
        action: DelayedCmd,
    },
    /// Manage ExHook extension servers.
    Exhook {
        /// ExHook subcommand action.
        #[command(subcommand)]
        action: ExhookCmd,
    },
    /// View or hot-update runtime configuration.
    Configs {
        /// Runtime config subcommand action.
        #[command(subcommand)]
        action: ConfigsCmd,
    },
    /// Login to Management API and obtain a JWT token.
    Login {
        /// Dashboard username.
        username: String,
        /// Dashboard password.
        password: String,
    },
    /// Manage scoped Management API keys (`app_id` / `secret_key`).
    ApiKeys {
        /// API key subcommand action.
        #[command(subcommand)]
        action: ApiKeysCmd,
    },
    /// Export or import full broker backup JSON (`/api/v5/data/export|import`).
    Backup {
        /// Backup subcommand action.
        #[command(subcommand)]
        action: BackupCmd,
    },
    /// Migrate an EMQX v5 HOCON `emqx.conf` file into `relayx.toml`.
    MigrateConfig {
        /// Path to source EMQX v5 `emqx.conf` (HOCON) file.
        #[arg(short = 'i', long)]
        input: String,
        /// Optional output path for generated `relayx.toml` (stdout if omitted).
        #[arg(short = 'o', long)]
        output: Option<String>,
        /// Print generated TOML and migration warnings without writing any file.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Show live 1-second throughput & connection rates (`/api/v5/monitor_current`).
    Monitor,
    /// Check Kubernetes liveness (`/healthz`) and readiness (`/readyz`) probes.
    Health,
    /// Manage automatic cluster connection rebalancing (`/api/v5/rebalance`).
    Rebalance {
        /// Rebalance subcommand action.
        #[command(subcommand)]
        action: RebalanceCmd,
    },
    /// Manage multi-tenant isolated namespaces (`/api/v5/namespaces`).
    Namespaces {
        /// Namespace subcommand action.
        #[command(subcommand)]
        action: NamespacesCmd,
    },
    /// Manage in-process sandboxed plugins (`/api/v5/plugins`).
    Plugins {
        /// Plugin subcommand action.
        #[command(subcommand)]
        action: PluginsCmd,
    },
    /// Inspect OpenTelemetry OTLP distributed tracing status (`/api/v5/otel`).
    Otel {
        /// OpenTelemetry subcommand action.
        #[command(subcommand)]
        action: OtelCmd,
    },
    /// Inspect Enterprise OIDC SSO configuration (`/api/v5/sso`).
    Sso {
        /// OIDC SSO subcommand action.
        #[command(subcommand)]
        action: SsoCmd,
    },
    /// Run the pure-Rust RelayX Kubernetes Operator reconciliation controller.
    Operator(OperatorArgs),
    /// Manage External KMS envelope encryption (`/api/v5/vault/kms*`).
    Kms {
        /// KMS subcommand action.
        #[command(subcommand)]
        action: KmsCmd,
    },
    /// Manage Schema Validation and Message Transformation pipelines.
    Pipelines {
        /// Pipeline subcommand action.
        #[command(subcommand)]
        action: PipelinesCmd,
    },
    /// Manage external gRPC connector plugins (`/api/v5/connector_plugins*`).
    ConnectorPlugins {
        /// Connector plugin subcommand action.
        #[command(subcommand)]
        action: ConnectorPluginsCmd,
    },
    /// Manage Enterprise SIEM audit log export (`/api/v5/audit/export*`).
    AuditExport {
        /// Audit export subcommand action.
        #[command(subcommand)]
        action: AuditExportCmd,
    },
}
