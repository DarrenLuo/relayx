//! Zero-`protoc` `prost::Message` wire definitions matching `proto/relayx_connector_plugin.proto`
//! 1:1, plus strongly typed Rust domain & API views for [`super::ConnectorPluginRegistry`].

#[cfg(feature = "grpc")]
use prost::Message as ProstMessage;
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "grpc")]
use std::collections::HashMap;
use std::fmt;

/// Canonical gRPC service name matching `package relayx.connector.v1; service ConnectorPlugin`.
pub const GRPC_SERVICE_NAME: &str = "relayx.connector.v1.ConnectorPlugin";
/// Unary gRPC path for `Describe`.
pub const GRPC_PATH_DESCRIBE: &str = "/relayx.connector.v1.ConnectorPlugin/Describe";
/// Unary gRPC path for `Probe`.
pub const GRPC_PATH_PROBE: &str = "/relayx.connector.v1.ConnectorPlugin/Probe";
/// Unary gRPC path for `SendBatch`.
pub const GRPC_PATH_SEND_BATCH: &str = "/relayx.connector.v1.ConnectorPlugin/SendBatch";
/// Server-streaming gRPC path for `Subscribe`.
pub const GRPC_PATH_SUBSCRIBE: &str = "/relayx.connector.v1.ConnectorPlugin/Subscribe";
/// Unary gRPC path for `Authenticate`.
pub const GRPC_PATH_AUTHENTICATE: &str = "/relayx.connector.v1.ConnectorPlugin/Authenticate";
/// Unary gRPC path for `Authorize`.
pub const GRPC_PATH_AUTHORIZE: &str = "/relayx.connector.v1.ConnectorPlugin/Authorize";

fn default_timeout_ms() -> u64 {
    10_000
}

/// Capabilities advertised by an external gRPC connector plugin via `Describe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginCapability {
    /// Outbound MQTT -> external system sink (`SendBatch`).
    Sink,
    /// Inbound external system -> MQTT source (`Subscribe`).
    Source,
    /// Client authentication provider (`Authenticate`).
    Authn,
    /// Topic publish/subscribe authorization provider (`Authorize`).
    Authz,
}

impl PluginCapability {
    /// Convert a proto3 `Capability` enum integer (`1..=4`) into [`PluginCapability`].
    pub const fn from_proto_i32(val: i32) -> Option<Self> {
        match val {
            1 => Some(PluginCapability::Sink),
            2 => Some(PluginCapability::Source),
            3 => Some(PluginCapability::Authn),
            4 => Some(PluginCapability::Authz),
            _ => None,
        }
    }

    /// Convert this capability into its proto3 `Capability` enum integer (`1..=4`).
    pub const fn to_proto_i32(self) -> i32 {
        match self {
            PluginCapability::Sink => 1,
            PluginCapability::Source => 2,
            PluginCapability::Authn => 3,
            PluginCapability::Authz => 4,
        }
    }
}

/// Three-state decision returned by external plugin `Authenticate` and `Authorize` RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PluginAuthDecision {
    /// Pass through to the next provider in the chain.
    #[default]
    Ignore,
    /// Explicitly allow.
    Allow,
    /// Explicitly deny.
    Deny,
}

impl PluginAuthDecision {
    /// Convert proto3 `AuthDecision` (`0=IGNORE, 1=ALLOW, 2=DENY`) into [`PluginAuthDecision`].
    pub const fn from_proto_i32(val: i32) -> Self {
        match val {
            1 => PluginAuthDecision::Allow,
            2 => PluginAuthDecision::Deny,
            _ => PluginAuthDecision::Ignore,
        }
    }

    /// Convert into proto3 `AuthDecision` integer.
    pub const fn to_proto_i32(self) -> i32 {
        match self {
            PluginAuthDecision::Ignore => 0,
            PluginAuthDecision::Allow => 1,
            PluginAuthDecision::Deny => 2,
        }
    }
}

/// Registration specification used to discover and bind an external gRPC connector plugin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorPluginSpec {
    /// Target gRPC endpoint URL (`http://127.0.0.1:50051` or `https://plugin.internal:443`).
    pub endpoint: String,
    /// Optional PEM-encoded CA certificate bundle for custom `https://` TLS verification.
    #[serde(default)]
    pub tls_ca_pem: Option<String>,
    /// Per-RPC connect and call timeout in milliseconds (defaults to `10000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

/// Discovered metadata and live health status for a registered gRPC connector plugin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorPluginInfo {
    /// Unique plugin identifier returned by `Describe()`.
    pub plugin_id: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Plugin semantic version.
    pub version: String,
    /// Human-readable description.
    pub description: String,
    /// Registered gRPC endpoint URL.
    pub endpoint: String,
    /// Supported plugin capabilities (`sink`, `source`, `authn`, `authz`).
    pub capabilities: Vec<PluginCapability>,
    /// Parsed Draft-07 JSON Schema object describing connector configuration fields.
    pub config_schema_json: Value,
    /// Whether the most recent `Describe` or `Probe` RPC succeeded.
    pub healthy: bool,
    /// Unix epoch ms when the plugin was first registered.
    pub registered_at_ms: u64,
    /// Most recent error message observed while talking to the plugin, if any.
    pub last_error: Option<String>,
}

/// Outcome returned by a plugin `Probe` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginProbeOutcome {
    /// Whether downstream reachability and credentials passed.
    pub ok: bool,
    /// Probe duration reported by the plugin (or measured client-side) in milliseconds.
    pub latency_ms: u64,
    /// Human-readable status or error message.
    pub message: String,
}

/// Outcome returned by a plugin `SendBatch` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginBatchOutcome {
    /// Count of accepted messages.
    pub accepted: u64,
    /// Count of failed messages.
    pub failed: u64,
    /// Diagnostic error message when `failed > 0`.
    pub error_message: Option<String>,
}

/// Input payload for an external plugin `Authenticate` RPC.
#[derive(Clone, Serialize, Deserialize)]
pub struct PluginAuthRequest {
    /// MQTT client identifier.
    pub client_id: String,
    /// Optional MQTT username.
    pub username: Option<String>,
    /// Optional MQTT password (redacted in `Debug`).
    pub password: Option<String>,
    /// Client peer IP address string.
    pub peer_host: String,
    /// Optional mTLS client certificate Common Name.
    pub cert_cn: Option<String>,
}

impl fmt::Debug for PluginAuthRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginAuthRequest")
            .field("client_id", &self.client_id)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("peer_host", &self.peer_host)
            .field("cert_cn", &self.cert_cn)
            .finish()
    }
}

/// Result returned by an external plugin `Authenticate` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginAuthResult {
    /// Three-state decision (`allow`, `deny`, `ignore`).
    pub decision: PluginAuthDecision,
    /// Whether the authenticated client should be granted superuser privileges.
    pub is_superuser: bool,
    /// Optional diagnostic reason.
    pub reason: Option<String>,
}

/// Input payload for an external plugin `Authorize` RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginAuthzRequest {
    /// MQTT client identifier.
    pub client_id: String,
    /// Optional authenticated username.
    pub username: Option<String>,
    /// Client peer IP address string.
    pub peer_host: String,
    /// Optional mTLS client certificate Common Name.
    pub cert_cn: Option<String>,
    /// Action string (`"publish"` or `"subscribe"`).
    pub action: String,
    /// Target MQTT topic or filter.
    pub topic: String,
}

/// Result returned by an external plugin `Authorize` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginAuthzResult {
    /// Three-state decision (`allow`, `deny`, `ignore`).
    pub decision: PluginAuthDecision,
    /// Optional diagnostic reason.
    pub reason: Option<String>,
}

// ============================================================================
// Proto3 Wire Messages (`relayx.connector.v1`)
// ============================================================================

/// Wire message for `relayx.connector.v1.DescribeRequest`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct DescribeRequest {}

/// Wire message for `relayx.connector.v1.DescribeResponse`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct DescribeResponse {
    /// Stable unique plugin identifier.
    #[prost(string, tag = "1")]
    pub plugin_id: String,
    /// Human-readable display name.
    #[prost(string, tag = "2")]
    pub display_name: String,
    /// Semantic version string.
    #[prost(string, tag = "3")]
    pub version: String,
    /// Short human-readable description.
    #[prost(string, tag = "4")]
    pub description: String,
    /// Supported `Capability` enum values (`1..=4`).
    #[prost(int32, repeated, tag = "5")]
    pub capabilities: Vec<i32>,
    /// JSON Schema object string describing connector configuration fields.
    #[prost(string, tag = "6")]
    pub config_schema_json: String,
}

/// Wire message for `relayx.connector.v1.ProbeRequest`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct ProbeRequest {
    /// Connector resource name.
    #[prost(string, tag = "1")]
    pub connector_name: String,
    /// Serialized connector configuration JSON string.
    #[prost(string, tag = "2")]
    pub config_json: String,
}

/// Wire message for `relayx.connector.v1.ProbeResponse`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct ProbeResponse {
    /// Whether the probe succeeded.
    #[prost(bool, tag = "1")]
    pub ok: bool,
    /// Downstream probe duration in ms.
    #[prost(uint64, tag = "2")]
    pub latency_ms: u64,
    /// Human-readable status or error message.
    #[prost(string, tag = "3")]
    pub message: String,
}

/// Wire message for `relayx.connector.v1.PluginBridgeMessage`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct PluginBridgeMessage {
    /// Unique message identifier.
    #[prost(string, tag = "1")]
    pub id: String,
    /// MQTT publish topic.
    #[prost(string, tag = "2")]
    pub topic: String,
    /// Raw payload bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    #[prost(uint32, tag = "4")]
    pub qos: u32,
    /// MQTT retain flag.
    #[prost(bool, tag = "5")]
    pub retain: bool,
    /// Originating MQTT client ID.
    #[prost(string, tag = "6")]
    pub client_id: String,
    /// Originating MQTT username.
    #[prost(string, tag = "7")]
    pub username: String,
    /// Timestamp in Unix epoch ms.
    #[prost(uint64, tag = "8")]
    pub timestamp_ms: u64,
    /// Message header map.
    #[prost(map = "string, string", tag = "9")]
    pub headers: HashMap<String, String>,
}

/// Wire message for `relayx.connector.v1.SendBatchRequest`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct SendBatchRequest {
    /// Connector resource name.
    #[prost(string, tag = "1")]
    pub connector_name: String,
    /// Serialized connector/action configuration JSON string.
    #[prost(string, tag = "2")]
    pub config_json: String,
    /// Batch of messages to deliver.
    #[prost(message, repeated, tag = "3")]
    pub messages: Vec<PluginBridgeMessage>,
}

/// Wire message for `relayx.connector.v1.SendBatchResponse`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct SendBatchResponse {
    /// Count of accepted messages.
    #[prost(uint64, tag = "1")]
    pub accepted: u64,
    /// Count of failed messages.
    #[prost(uint64, tag = "2")]
    pub failed: u64,
    /// Optional failure summary string.
    #[prost(string, tag = "3")]
    pub error_message: String,
}

/// Wire message for `relayx.connector.v1.SubscribeRequest`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct SubscribeRequest {
    /// Ingress source resource name.
    #[prost(string, tag = "1")]
    pub source_name: String,
    /// Serialized connector/source configuration JSON string.
    #[prost(string, tag = "2")]
    pub config_json: String,
}

/// Wire message for `relayx.connector.v1.SourceMessage`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct SourceMessage {
    /// Unique message identifier.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Target local MQTT topic.
    #[prost(string, tag = "2")]
    pub topic: String,
    /// Raw payload bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub payload: Vec<u8>,
    /// Target MQTT QoS level (`0`, `1`, or `2`).
    #[prost(uint32, tag = "4")]
    pub qos: u32,
    /// Target MQTT retain flag.
    #[prost(bool, tag = "5")]
    pub retain: bool,
    /// Timestamp in Unix epoch ms.
    #[prost(uint64, tag = "6")]
    pub timestamp_ms: u64,
    /// Optional header properties.
    #[prost(map = "string, string", tag = "7")]
    pub headers: HashMap<String, String>,
}

/// Wire message for `relayx.connector.v1.AuthenticateRequest`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct AuthenticateRequest {
    /// Connector/auth configuration JSON string.
    #[prost(string, tag = "1")]
    pub config_json: String,
    /// Client ID.
    #[prost(string, tag = "2")]
    pub client_id: String,
    /// Username.
    #[prost(string, tag = "3")]
    pub username: String,
    /// Password.
    #[prost(string, tag = "4")]
    pub password: String,
    /// Client peer IP address.
    #[prost(string, tag = "5")]
    pub peer_host: String,
    /// Optional mTLS Common Name.
    #[prost(string, tag = "6")]
    pub cert_cn: String,
}

/// Wire message for `relayx.connector.v1.AuthenticateResponse`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct AuthenticateResponse {
    /// Proto3 `AuthDecision` (`0=IGNORE, 1=ALLOW, 2=DENY`).
    #[prost(int32, tag = "1")]
    pub decision: i32,
    /// Whether to grant superuser privileges.
    #[prost(bool, tag = "2")]
    pub is_superuser: bool,
    /// Optional reason string.
    #[prost(string, tag = "3")]
    pub reason: String,
}

/// Wire message for `relayx.connector.v1.AuthorizeRequest`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct AuthorizeRequest {
    /// Connector/authz configuration JSON string.
    #[prost(string, tag = "1")]
    pub config_json: String,
    /// Client ID.
    #[prost(string, tag = "2")]
    pub client_id: String,
    /// Username.
    #[prost(string, tag = "3")]
    pub username: String,
    /// Client peer IP address.
    #[prost(string, tag = "4")]
    pub peer_host: String,
    /// Optional mTLS Common Name.
    #[prost(string, tag = "5")]
    pub cert_cn: String,
    /// Action string (`"publish"` or `"subscribe"`).
    #[prost(string, tag = "6")]
    pub action: String,
    /// Target MQTT topic or filter.
    #[prost(string, tag = "7")]
    pub topic: String,
}

/// Wire message for `relayx.connector.v1.AuthorizeResponse`.
#[cfg(feature = "grpc")]
#[derive(Clone, PartialEq, ProstMessage)]
pub struct AuthorizeResponse {
    /// Proto3 `AuthDecision` (`0=IGNORE, 1=ALLOW, 2=DENY`).
    #[prost(int32, tag = "1")]
    pub decision: i32,
    /// Optional reason string.
    #[prost(string, tag = "2")]
    pub reason: String,
}
