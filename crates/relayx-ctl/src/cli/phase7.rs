//! Phase 7A CLI subcommands: dynamic Listeners, 3-layer Connectors, MQTT Queues (`$q/`),
//! and MQTT Streams (`$s/`).

use clap::{Args, Subcommand};

/// Arguments for running the pure-Rust RelayX Kubernetes Operator controller (`relayx-ctl operator`).
#[derive(Debug, Clone, Args)]
pub struct OperatorArgs {
    /// Optional Kubernetes namespace to watch (watches all namespaces when omitted).
    #[arg(short = 'n', long)]
    pub namespace: Option<String>,
    /// Reconciliation loop interval in seconds (default `10`).
    #[arg(long, default_value_t = 10)]
    pub poll_interval_secs: u64,
    /// Optional explicit Kubernetes API server URL (defaults to in-cluster service account discovery).
    #[arg(long)]
    pub api_server: Option<String>,
    /// Optional Kubernetes API bearer token (used alongside `--api-server`).
    #[arg(long)]
    pub kube_token: Option<String>,
    /// Optional RelayX Management API base URL override for Raft voter synchronization.
    #[arg(long)]
    pub mgmt_url: Option<String>,
    /// Run a single reconciliation pass and exit instead of looping continuously.
    #[arg(long, default_value_t = false)]
    pub once: bool,
}

/// Dynamic runtime listener lifecycle subcommands (`/api/v5/listeners`).
#[derive(Debug, Subcommand)]
pub enum ListenersCmd {
    /// List active broker listeners.
    List,
    /// Show detailed status for a managed listener.
    Show {
        /// Listener identifier (e.g. `tcp:default`, `tcp:edge1`).
        id: String,
    },
    /// Dynamically create and bind a new broker listener.
    Create {
        /// Unique listener identifier (e.g. `tcp:edge1`).
        id: String,
        /// Protocol kind (`tcp | tls | ws | wss | quic`).
        #[arg(long, default_value = "tcp")]
        kind: String,
        /// Bind socket address (e.g. `0.0.0.0:1885`).
        #[arg(long)]
        bind: String,
        /// Maximum concurrent connections (`0` = unlimited).
        #[arg(long, default_value_t = 1_024_000)]
        max_connections: usize,
        /// Maximum new connections per second (`0` = unlimited).
        #[arg(long, default_value_t = 0)]
        max_conn_rate: u64,
        /// WebSocket upgrade path (used for `ws`/`wss`).
        #[arg(long, default_value = "/mqtt")]
        ws_path: String,
        /// Register the listener in stopped state without starting immediately.
        #[arg(long, default_value_t = false)]
        disabled: bool,
    },
    /// Start a stopped listener.
    Start {
        /// Listener identifier.
        id: String,
    },
    /// Stop a running listener.
    Stop {
        /// Listener identifier.
        id: String,
    },
    /// Restart a managed listener.
    Restart {
        /// Listener identifier.
        id: String,
    },
    /// Stop and permanently delete a managed listener.
    Delete {
        /// Listener identifier.
        id: String,
    },
}

/// Three-layer external connector management subcommands (`/api/v5/connectors`).
#[derive(Debug, Subcommand)]
pub enum ConnectorsCmd {
    /// List configured connectors.
    List,
    /// Show details for a single connector.
    Show {
        /// Connector name.
        name: String,
    },
    /// Create a reusable external connector.
    Create {
        /// Unique connector name.
        name: String,
        /// Connector protocol kind (`webhook`, `kafka`, `mqtt`, `postgres`, `mysql`, `redis`, `rabbitmq`, `nats`, `clickhouse`, `influxdb`, `tdengine`, `elasticsearch`, `s3`).
        #[arg(long)]
        kind: String,
        /// Connector JSON configuration object.
        #[arg(long, default_value = "{}")]
        config: String,
        /// Human-readable description.
        #[arg(long, default_value = "")]
        description: String,
        /// Create the connector in disabled state.
        #[arg(long, default_value_t = false)]
        disabled: bool,
    },
    /// Run a live connectivity and OAuth 2.0 health probe for a connector.
    Probe {
        /// Connector name to probe.
        name: String,
    },
    /// Delete a connector by name.
    Delete {
        /// Connector name to delete.
        name: String,
        /// Cascade-delete dependent actions and sources referencing this connector.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

/// Durable MQTT Queue (`$q/`) subcommands (`/api/v5/queues`).
#[derive(Debug, Subcommand)]
pub enum QueuesCmd {
    /// List configured MQTT queues and depth/DLQ metrics.
    List,
    /// Show configuration and live metrics for a single queue.
    Show {
        /// Queue name (without `$q/` prefix).
        name: String,
    },
    /// Create a durable MQTT queue (`$q/{name}`).
    Create {
        /// Unique queue name.
        name: String,
        /// MQTT topic filter whose matching publishes are enqueued (e.g. `orders/#`).
        #[arg(long)]
        topic_filter: String,
        /// Consumer dispatch strategy (`round_robin | least_inflight`).
        #[arg(long, default_value = "round_robin")]
        strategy: String,
        /// Maximum buffered messages in the queue.
        #[arg(long, default_value_t = 10_000)]
        max_len: usize,
        /// Message TTL in seconds (`0` disables expiration).
        #[arg(long, default_value_t = 3_600)]
        ttl_secs: u64,
        /// Maximum retries before dead-lettering.
        #[arg(long, default_value_t = 3)]
        max_retries: u32,
        /// Optional dead-letter MQTT topic name.
        #[arg(long)]
        dlq_topic: Option<String>,
    },
    /// Delete an MQTT queue.
    Delete {
        /// Queue name to delete.
        name: String,
    },
    /// Inspect dead-lettered messages stored for a queue.
    Dlq {
        /// Queue name.
        name: String,
        /// Maximum DLQ entries to display.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

/// Append-only MQTT Stream (`$s/`) subcommands (`/api/v5/streams`).
#[derive(Debug, Subcommand)]
pub enum StreamsCmd {
    /// List configured MQTT streams and offset/retention metrics.
    List,
    /// Show configuration and live metrics for a single stream.
    Show {
        /// Stream name (without `$s/` prefix).
        name: String,
    },
    /// Create an append-only MQTT stream (`$s/{name}`).
    Create {
        /// Unique stream name.
        name: String,
        /// MQTT topic filter whose matching publishes are appended (e.g. `telemetry/#`).
        #[arg(long)]
        topic_filter: String,
        /// Time-based retention window in seconds (`0` disables).
        #[arg(long, default_value_t = 86_400)]
        retention_secs: u64,
        /// Maximum retained bytes (`0` disables).
        #[arg(long, default_value_t = 67_108_864)]
        max_bytes: usize,
        /// Maximum retained records (`>= 1`).
        #[arg(long, default_value_t = 10_000)]
        max_records: usize,
    },
    /// Delete an MQTT stream and its retained records.
    Delete {
        /// Stream name to delete.
        name: String,
    },
    /// Replay historical records from an MQTT stream by cursor, offset, or timestamp.
    Replay {
        /// Stream name.
        name: String,
        /// Cursor mode (`earliest | latest`), ignored if `--offset` or `--timestamp-ms` is set.
        #[arg(long, default_value = "earliest")]
        cursor: String,
        /// Optional starting inclusive offset.
        #[arg(long)]
        offset: Option<u64>,
        /// Optional starting Unix epoch timestamp in milliseconds.
        #[arg(long)]
        timestamp_ms: Option<u64>,
        /// Maximum records to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}
