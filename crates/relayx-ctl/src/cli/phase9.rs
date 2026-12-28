//! Phase 9 CLI subcommands: External gRPC Connector Plugins (`/api/v5/connector_plugins*`)
//! and Enterprise SIEM Audit Export (`/api/v5/audit/export*`).

use clap::{Args, Subcommand};

/// External gRPC Connector Plugin subcommands (`/api/v5/connector_plugins*`).
#[derive(Debug, Subcommand)]
pub enum ConnectorPluginsCmd {
    /// List registered external gRPC connector plugins (`GET /api/v5/connector_plugins`).
    List,
    /// Show metadata and discovered JSON Schema for a plugin (`GET /api/v5/connector_plugins/{id}`).
    Show {
        /// Plugin identifier.
        id: String,
    },
    /// Register an external gRPC plugin endpoint via live `Describe()` (`POST /api/v5/connector_plugins`).
    Register {
        /// Plugin HTTP(S) gRPC endpoint URL (e.g. `http://127.0.0.1:50051`).
        endpoint: String,
        /// Per-RPC timeout in milliseconds (default `5000`).
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
        /// Optional PEM-encoded TLS CA certificate for `https://` plugin endpoints.
        #[arg(long)]
        tls_ca_pem: Option<String>,
    },
    /// Re-run live `Describe()` on a registered plugin (`POST /api/v5/connector_plugins/{id}/refresh`).
    Refresh {
        /// Plugin identifier.
        id: String,
    },
    /// Unregister an external gRPC connector plugin (`DELETE /api/v5/connector_plugins/{id}`).
    Delete {
        /// Plugin identifier.
        id: String,
    },
}

/// Arguments for configuring Enterprise SIEM audit export (`relayx-ctl audit-export configure`).
#[derive(Debug, Clone, Args)]
pub struct AuditExportConfigureArgs {
    /// Enable or disable asynchronous background SIEM audit export.
    #[arg(long, default_value_t = true)]
    pub enabled: bool,
    /// Disable SIEM audit export (`--disabled` overrides `--enabled`).
    #[arg(long, default_value_t = false)]
    pub disabled: bool,
    /// Optional RFC 5424 Syslog UDP destination (`host:port`).
    #[arg(long)]
    pub syslog_udp_addr: Option<String>,
    /// Optional RFC 5424 Syslog TCP destination (`host:port`).
    #[arg(long)]
    pub syslog_tcp_addr: Option<String>,
    /// RFC 5424 Syslog facility (`0..=23`, default `16`).
    #[arg(long, default_value_t = 16)]
    pub syslog_facility: u8,
    /// RFC 5424 Syslog `APP-NAME` token (default `relayx`).
    #[arg(long, default_value = "relayx")]
    pub syslog_app_name: String,
    /// Optional HTTP(S) SIEM webhook URL.
    #[arg(long)]
    pub webhook_url: Option<String>,
    /// Optional `Authorization` header value for webhook requests.
    #[arg(long)]
    pub webhook_auth_header: Option<String>,
    /// Outbound batch size (default `64`).
    #[arg(long, default_value_t = 64)]
    pub batch_size: usize,
    /// Batch flush interval in milliseconds (default `1000`).
    #[arg(long, default_value_t = 1000)]
    pub flush_interval_ms: u64,
}

/// Enterprise SIEM Audit Log Export subcommands (`/api/v5/audit/export*`).
#[derive(Debug, Subcommand)]
pub enum AuditExportCmd {
    /// Show secret-redacted SIEM audit export status and counters (`GET /api/v5/audit/export`).
    Status,
    /// Configure RFC 5424 Syslog and HTTP Webhook SIEM export (`PUT /api/v5/audit/export`).
    Configure(Box<AuditExportConfigureArgs>),
    /// Send a live test audit event to all configured SIEM sinks (`POST /api/v5/audit/export/test`).
    /// Exits with a nonzero status and prints the full result if delivery fails.
    Test,
}
