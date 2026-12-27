//! External ExHook server configuration, wire responses, metrics, and REST views.

use super::{HookMessage, HookOutcome, HookValue};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Wire response format compatible with EMQX `exhook.proto` `ValuedResponse` (JSON & gRPC-JSON).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteHookResponse {
    /// `"CONTINUE"`, `"STOP_AND_RETURN"`, or `"IGNORE"`.
    #[serde(rename = "type", default = "default_ignore")]
    pub resp_type: String,
    /// Optional boolean authn/authz result.
    #[serde(default)]
    pub bool_result: Option<bool>,
    /// Optional modified MQTT message.
    #[serde(default)]
    pub message: Option<HookMessage>,
    /// Optional merged properties map.
    #[serde(default)]
    pub props: Option<HashMap<String, String>>,
    /// Optional flag instructing the broker to drop the message.
    #[serde(default)]
    pub drop: Option<bool>,
}

fn default_ignore() -> String {
    "IGNORE".to_string()
}

impl RemoteHookResponse {
    /// Convert this decoded wire response into an internal [`HookOutcome`].
    pub fn into_outcome(self) -> HookOutcome {
        let val = if self.drop == Some(true) {
            HookValue::DropMessage
        } else if let Some(m) = self.message {
            HookValue::Message(m)
        } else if let Some(b) = self.bool_result {
            HookValue::Bool(b)
        } else if let Some(p) = self.props {
            HookValue::Props(p)
        } else {
            HookValue::Empty
        };

        match self.resp_type.to_ascii_uppercase().as_str() {
            "STOP_AND_RETURN" | "STOP" => HookOutcome::StopAndReturn { value: val },
            "CONTINUE" => HookOutcome::Continue { value: val },
            _ => HookOutcome::Ignore,
        }
    }
}

/// Hook subscription specification returned by `OnProviderLoaded` or configured statically.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookSpec {
    /// Hook point name (e.g. `"message.publish"`).
    pub name: String,
    /// Optional MQTT topic filters scoping this hook.
    #[serde(default)]
    pub topics: Vec<String>,
    /// Optional per-hook RPC timeout override in milliseconds (falls back to server `request_timeout_ms`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_ms: Option<u64>,
}

/// Response from `OnProviderLoaded` on a remote ExHook server.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LoadedResponse {
    /// Hook specifications registered by the remote ExHook provider.
    #[serde(default)]
    pub hooks: Vec<HookSpec>,
}

/// Transport protocol for external ExHook servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExHookProtocol {
    /// Standard HTTP POST JSON to `{url}/v1/hooks/{hook_name}`.
    #[default]
    HttpJson,
    /// Native HTTP/2 gRPC (`tonic` + `prost`) to `/emqx.exhook.v2.HookProvider/{GrpcMethod}`.
    #[serde(alias = "grpc")]
    GrpcCompat,
}

/// Action taken when an external ExHook RPC fails or times out (mirrors EMQX `failed_action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailedAction {
    /// Fail closed (deny authn/authz or drop publish).
    #[default]
    Deny,
    /// Fail open (ignore the failed hook and continue the chain).
    Ignore,
}

/// Circuit breaker state for an external ExHook server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitState {
    /// Normal healthy operation allowing all requests.
    #[default]
    Closed,
    /// Tripped after consecutive failures; requests short-circuit.
    Open,
    /// Cooldown elapsed; allowing a single recovery probe request.
    HalfOpen,
}

/// Optional TLS/HTTPS configuration for an external ExHook server (powered by `reqwest` rustls).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ExHookTlsConfig {
    /// Enable custom TLS configuration for HTTPS endpoints.
    pub enable: bool,
    /// Path to PEM-encoded CA certificate to trust (e.g. private/self-signed CA).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    /// Inline PEM-encoded CA certificate (useful for programmatic config & tests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_pem: Option<String>,
    /// Skip server TLS certificate verification (development/testing only).
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

/// Configuration for an external ExHook server (mirrors EMQX `/api/v5/exhook` schema).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExHookServerConfig {
    /// Unique external ExHook server identifier.
    pub name: String,
    /// Base HTTP or HTTPS URL of the remote ExHook server.
    pub url: String,
    /// Wire framing protocol (`http_json` or `grpc_compat`).
    #[serde(default)]
    pub protocol: ExHookProtocol,
    /// Whether this server is enabled for hook dispatch.
    #[serde(default = "default_true")]
    pub enable: bool,
    /// Execution priority relative to other servers and local hooks.
    #[serde(default)]
    pub priority: i32,
    /// Default RPC request timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub request_timeout_ms: u64,
    /// Fallback policy when RPC fails or circuit breaker is open.
    #[serde(default)]
    pub failed_action: FailedAction,
    /// Optional automatic reconnect interval in seconds.
    #[serde(default)]
    pub auto_reconnect_secs: Option<u64>,
    /// Static hook subscriptions (if empty, discovered via `OnProviderLoaded`).
    #[serde(default)]
    pub hooks: Vec<HookSpec>,
    /// Optional custom HTTP headers sent with every RPC.
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Consecutive RPC failures before opening the server circuit breaker (`0` disables breaker).
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    /// Cooldown in milliseconds before an open circuit transitions to half-open to probe recovery.
    #[serde(default = "default_reset_timeout_ms")]
    pub reset_timeout_ms: u64,
    /// Optional TLS/HTTPS client configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<ExHookTlsConfig>,
}

impl Default for ExHookServerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            url: String::new(),
            protocol: ExHookProtocol::HttpJson,
            enable: true,
            priority: 0,
            request_timeout_ms: default_timeout_ms(),
            failed_action: FailedAction::Deny,
            auto_reconnect_secs: None,
            hooks: Vec::new(),
            headers: HashMap::new(),
            failure_threshold: default_failure_threshold(),
            reset_timeout_ms: default_reset_timeout_ms(),
            tls: None,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_timeout_ms() -> u64 {
    5000
}

fn default_failure_threshold() -> u32 {
    5
}

fn default_reset_timeout_ms() -> u64 {
    30_000
}

/// Metrics snapshot for a server or individual hook.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookMetricsView {
    /// Total successful hook executions.
    pub succeed: u64,
    /// Total failed hook executions.
    pub failed: u64,
    /// Total matched invocations (`succeed + failed`).
    pub matched: u64,
    /// Mean execution latency in microseconds.
    pub avg_latency_us: u64,
}

/// Detailed per-server resilience, latency, error, and circuit-breaker metrics snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExHookMetricsView {
    /// Total successful RPC calls.
    pub succeed: u64,
    /// Total failed RPC calls.
    pub failed: u64,
    /// Total RPC calls that timed out.
    pub timeouts: u64,
    /// Total calls short-circuited while the circuit breaker was open.
    pub circuit_rejected: u64,
    /// Total matched invocations.
    pub matched: u64,
    /// Mean RPC latency in microseconds.
    pub avg_latency_us: u64,
    /// Maximum observed RPC latency in microseconds.
    pub max_latency_us: u64,
    /// Most recent RPC latency in microseconds.
    pub last_latency_us: u64,
    /// Current consecutive failure count.
    pub consecutive_failures: u32,
    /// Current circuit breaker state.
    pub circuit_state: CircuitState,
    /// Most recent error description, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// External ExHook server view exposed via `/api/v5/exhook`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExHookServerView {
    /// Server name.
    pub name: String,
    /// Server base URL.
    pub url: String,
    /// Wire framing protocol.
    pub protocol: ExHookProtocol,
    /// Whether the server is enabled.
    pub enable: bool,
    /// Execution priority.
    pub priority: i32,
    /// Human-readable connection/circuit status.
    pub status: String,
    /// Configured failure policy.
    pub failed_action: FailedAction,
    /// Default request timeout in milliseconds.
    pub request_timeout_ms: u64,
    /// Consecutive failure threshold for circuit breaking.
    pub failure_threshold: u32,
    /// Cooldown in milliseconds before half-open recovery probe.
    pub reset_timeout_ms: u64,
    /// Current circuit breaker state.
    pub circuit_state: CircuitState,
    /// Active hook subscriptions.
    pub hooks: Vec<HookSpec>,
    /// Summary metrics view.
    pub metrics: HookMetricsView,
    /// Detailed resilience metrics view.
    pub server_metrics: ExHookMetricsView,
}

/// Individual registered hook view (local or external) exposed via `/api/v5/exhook/{name}/hooks`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredHookView {
    /// Hook point name.
    pub name: String,
    /// Owning plugin or server identifier.
    pub owner: String,
    /// Hook source kind (`"local"` or `"exhook"`).
    pub kind: String,
    /// Execution priority.
    pub priority: i32,
    /// Whether the hook is currently enabled.
    pub enable: bool,
    /// Optional topic filters.
    pub topics: Vec<String>,
    /// Hook execution metrics.
    pub metrics: HookMetricsView,
}
