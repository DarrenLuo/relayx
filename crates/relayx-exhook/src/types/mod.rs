//! Core types for EMQX `emqx_hooks` / `emqx_exhook` hook points, requests, responses, and views.

mod config;

pub use config::{
    CircuitState, ExHookMetricsView, ExHookProtocol, ExHookServerConfig, ExHookServerView,
    ExHookTlsConfig, FailedAction, HookMetricsView, HookSpec, LoadedResponse, RegisteredHookView,
    RemoteHookResponse,
};

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

/// All 14 standard EMQX v5 hook points (mirrors `emqx_exhook` / `exhook.proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HookPoint {
    /// Fired when a client sends an MQTT `CONNECT` packet.
    #[serde(rename = "client.connect")]
    ClientConnect = 0,
    /// Fired before the broker sends an MQTT `CONNACK` packet.
    #[serde(rename = "client.connack")]
    ClientConnack = 1,
    /// Fired after a client successfully completes MQTT connection.
    #[serde(rename = "client.connected")]
    ClientConnected = 2,
    /// Fired after a client disconnects from the broker.
    #[serde(rename = "client.disconnected")]
    ClientDisconnected = 3,
    /// Fired to authenticate an incoming client connection.
    #[serde(rename = "client.authenticate")]
    ClientAuthenticate = 4,
    /// Fired to authorize a publish or subscribe action.
    #[serde(rename = "client.authorize")]
    ClientAuthorize = 5,
    /// Fired when a new MQTT session is created.
    #[serde(rename = "session.created")]
    SessionCreated = 6,
    /// Fired when a session adds one or more subscriptions.
    #[serde(rename = "session.subscribed")]
    SessionSubscribed = 7,
    /// Fired when a session removes one or more subscriptions.
    #[serde(rename = "session.unsubscribed")]
    SessionUnsubscribed = 8,
    /// Fired when an MQTT session expires or terminates.
    #[serde(rename = "session.terminated")]
    SessionTerminated = 9,
    /// Fired before routing a published MQTT message (can mutate or drop).
    #[serde(rename = "message.publish")]
    MessagePublish = 10,
    /// Fired when a message is delivered to a subscribed client.
    #[serde(rename = "message.delivered")]
    MessageDelivered = 11,
    /// Fired when a QoS 1/2 message is acknowledged by the client.
    #[serde(rename = "message.acked")]
    MessageAcked = 12,
    /// Fired when a message is dropped (e.g. no subscribers or queue full).
    #[serde(rename = "message.dropped")]
    MessageDropped = 13,
}

impl HookPoint {
    /// Total number of standard EMQX hook points.
    pub const COUNT: usize = 14;

    /// Complete ordered list of all 14 hook points.
    pub const ALL: [HookPoint; Self::COUNT] = [
        HookPoint::ClientConnect,
        HookPoint::ClientConnack,
        HookPoint::ClientConnected,
        HookPoint::ClientDisconnected,
        HookPoint::ClientAuthenticate,
        HookPoint::ClientAuthorize,
        HookPoint::SessionCreated,
        HookPoint::SessionSubscribed,
        HookPoint::SessionUnsubscribed,
        HookPoint::SessionTerminated,
        HookPoint::MessagePublish,
        HookPoint::MessageDelivered,
        HookPoint::MessageAcked,
        HookPoint::MessageDropped,
    ];

    /// Zero-based index of this hook point (`0..14`).
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Single-bit mask representing this hook point in `ExHookManager`'s active bitmask.
    #[inline]
    pub const fn bit(self) -> u32 {
        1u32 << (self as u32)
    }

    /// Canonical EMQX dot-separated hook name (e.g. `"message.publish"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientConnect => "client.connect",
            Self::ClientConnack => "client.connack",
            Self::ClientConnected => "client.connected",
            Self::ClientDisconnected => "client.disconnected",
            Self::ClientAuthenticate => "client.authenticate",
            Self::ClientAuthorize => "client.authorize",
            Self::SessionCreated => "session.created",
            Self::SessionSubscribed => "session.subscribed",
            Self::SessionUnsubscribed => "session.unsubscribed",
            Self::SessionTerminated => "session.terminated",
            Self::MessagePublish => "message.publish",
            Self::MessageDelivered => "message.delivered",
            Self::MessageAcked => "message.acked",
            Self::MessageDropped => "message.dropped",
        }
    }

    /// Standard EMQX `exhook.proto` gRPC service method name (`emqx.exhook.v2.HookProvider/{method}`).
    pub const fn grpc_method(self) -> &'static str {
        match self {
            Self::ClientConnect => "OnClientConnect",
            Self::ClientConnack => "OnClientConnack",
            Self::ClientConnected => "OnClientConnected",
            Self::ClientDisconnected => "OnClientDisconnected",
            Self::ClientAuthenticate => "OnClientAuthenticate",
            Self::ClientAuthorize => "OnClientAuthorize",
            Self::SessionCreated => "OnSessionCreated",
            Self::SessionSubscribed => "OnSessionSubscribed",
            Self::SessionUnsubscribed => "OnSessionUnsubscribed",
            Self::SessionTerminated => "OnSessionTerminated",
            Self::MessagePublish => "OnMessagePublish",
            Self::MessageDelivered => "OnMessageDelivered",
            Self::MessageAcked => "OnMessageAcked",
            Self::MessageDropped => "OnMessageDropped",
        }
    }

    /// Whether this hook point carries a topic eligible for EMQX topic filter matching.
    pub const fn supports_topic_filter(self) -> bool {
        matches!(
            self,
            Self::MessagePublish
                | Self::MessageDelivered
                | Self::MessageAcked
                | Self::MessageDropped
                | Self::ClientAuthorize
                | Self::SessionSubscribed
                | Self::SessionUnsubscribed
        )
    }
}

impl fmt::Display for HookPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HookPoint {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "client.connect" | "OnClientConnect" => Ok(Self::ClientConnect),
            "client.connack" | "OnClientConnack" => Ok(Self::ClientConnack),
            "client.connected" | "OnClientConnected" => Ok(Self::ClientConnected),
            "client.disconnected" | "OnClientDisconnected" => Ok(Self::ClientDisconnected),
            "client.authenticate" | "OnClientAuthenticate" => Ok(Self::ClientAuthenticate),
            "client.authorize" | "OnClientAuthorize" => Ok(Self::ClientAuthorize),
            "session.created" | "OnSessionCreated" => Ok(Self::SessionCreated),
            "session.subscribed" | "OnSessionSubscribed" => Ok(Self::SessionSubscribed),
            "session.unsubscribed" | "OnSessionUnsubscribed" => Ok(Self::SessionUnsubscribed),
            "session.terminated" | "OnSessionTerminated" => Ok(Self::SessionTerminated),
            "message.publish" | "OnMessagePublish" => Ok(Self::MessagePublish),
            "message.delivered" | "OnMessageDelivered" => Ok(Self::MessageDelivered),
            "message.acked" | "OnMessageAcked" => Ok(Self::MessageAcked),
            "message.dropped" | "OnMessageDropped" => Ok(Self::MessageDropped),
            other => Err(format!("unknown hook point: {}", other)),
        }
    }
}

/// EMQX hook priority constants (higher value runs earlier in chain).
pub mod priority {
    /// Highest hook execution priority (`1000`).
    pub const HIGHEST: i32 = 1000;
    /// High hook execution priority (`500`).
    pub const HIGH: i32 = 500;
    /// Default hook execution priority (`0`).
    pub const DEFAULT: i32 = 0;
    /// Low hook execution priority (`-500`).
    pub const LOW: i32 = -500;
    /// Lowest hook execution priority (`-1000`).
    pub const LOWEST: i32 = -1000;
}

/// Client metadata passed to hooks (mirrors `exhook.proto` `ClientInfo`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookClientInfo {
    /// Broker node name.
    #[serde(default)]
    pub node: String,
    /// MQTT client identifier.
    #[serde(default)]
    pub clientid: String,
    /// Client username.
    #[serde(default)]
    pub username: String,
    /// Optional password (only populated on authentication hooks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Client peer IP address string.
    #[serde(default)]
    pub peerhost: String,
    /// Local listener port.
    #[serde(default)]
    pub sockport: u16,
    /// Protocol name (e.g. `"mqtt"`).
    #[serde(default)]
    pub protocol: String,
    /// Active topic mountpoint prefix.
    #[serde(default)]
    pub mountpoint: String,
    /// Whether client holds superuser privileges.
    #[serde(default)]
    pub is_superuser: bool,
    /// Whether client connected anonymously.
    #[serde(default)]
    pub anonymous: bool,
    /// Client X.509 certificate Common Name (if mTLS).
    #[serde(default)]
    pub cn: String,
    /// Client X.509 certificate Distinguished Name (if mTLS).
    #[serde(default)]
    pub dn: String,
}

/// Connection handshake metadata (mirrors `exhook.proto` `ConnInfo`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookConnInfo {
    /// Broker node name.
    #[serde(default)]
    pub node: String,
    /// MQTT client identifier.
    #[serde(default)]
    pub clientid: String,
    /// Client username.
    #[serde(default)]
    pub username: String,
    /// Client peer IP address string.
    #[serde(default)]
    pub peerhost: String,
    /// Local listener port.
    #[serde(default)]
    pub sockport: u16,
    /// Protocol name (`"MQTT"`).
    #[serde(default)]
    pub proto_name: String,
    /// Protocol version byte (`4` = 3.1.1, `5` = 5.0).
    #[serde(default)]
    pub proto_ver: u8,
    /// Negotiated keepalive interval in seconds.
    #[serde(default)]
    pub keepalive: u16,
}

/// Subscription topic filter metadata (mirrors `exhook.proto` `TopicFilter`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookTopicFilter {
    /// MQTT topic filter pattern.
    pub name: String,
    /// Granted QoS level (`0`, `1`, or `2`).
    #[serde(default)]
    pub qos: u8,
}

/// MQTT message representation passed to message hooks (mirrors `exhook.proto` `Message`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookMessage {
    /// Broker node name.
    #[serde(default)]
    pub node: String,
    /// Unique message identifier.
    #[serde(default)]
    pub id: String,
    /// Message QoS (`0`, `1`, or `2`).
    #[serde(default)]
    pub qos: u8,
    /// Publishing client identifier.
    #[serde(default)]
    pub from: String,
    /// Message publish topic.
    #[serde(default)]
    pub topic: String,
    /// Raw payload bytes serialized as base64 in JSON for binary safety, or UTF-8 string via helper.
    #[serde(default, with = "payload_serde")]
    pub payload: Vec<u8>,
    /// MQTT retain flag.
    #[serde(default)]
    pub retain: bool,
    /// Message publish epoch timestamp in milliseconds.
    #[serde(default)]
    pub timestamp: u64,
    /// Message headers and MQTT 5.0 user properties.
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

mod payload_serde {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        STANDARD.decode(&s).or_else(|_| Ok(s.into_bytes()))
    }
}

/// Authorization action passed to `client.authorize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HookAuthzAction {
    /// MQTT publish authorization check.
    Publish,
    /// MQTT subscribe authorization check.
    Subscribe,
}

/// Request metadata envelope (`exhook.proto` `RequestMeta`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RequestMeta {
    /// Broker node identifier.
    #[serde(default)]
    pub node: String,
    /// Broker version string.
    #[serde(default)]
    pub version: String,
    /// Broker system description string.
    #[serde(default)]
    pub sysdescr: String,
    /// Cluster name.
    #[serde(default)]
    pub cluster_name: String,
}

/// Unified hook request payload covering all 14 hook points.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookRequest {
    /// Hook point name string (e.g. `"message.publish"`).
    pub hook: String,
    /// Broker request metadata.
    #[serde(default)]
    pub meta: RequestMeta,
    /// Connection metadata (for `client.connect` / `client.connack`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conninfo: Option<HookConnInfo>,
    /// Client metadata (for client/session/delivery hooks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clientinfo: Option<HookClientInfo>,
    /// Mutable MQTT 5.0 properties map.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub props: HashMap<String, String>,
    /// Result code string (for `client.connack`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_code: Option<String>,
    /// Disconnect, termination, or drop reason string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Accumulated boolean decision (for authenticate / authorize hooks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<bool>,
    /// Target topic (for `client.authorize`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// Authorization action (for `client.authorize`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<HookAuthzAction>,
    /// Subscribed or unsubscribed topic filters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topic_filters: Vec<HookTopicFilter>,
    /// MQTT message payload (for message lifecycle hooks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<HookMessage>,
}

impl HookRequest {
    /// Construct an empty [`HookRequest`] initialized for `hook`.
    pub fn for_hook(hook: HookPoint) -> Self {
        Self {
            hook: hook.as_str().to_string(),
            ..Default::default()
        }
    }

    /// Extract the primary topic for topic-filter matching if applicable.
    pub fn match_topic(&self) -> Option<&str> {
        if let Some(msg) = &self.message {
            return Some(msg.topic.as_str());
        }
        if let Some(t) = &self.topic {
            return Some(t.as_str());
        }
        self.topic_filters.first().map(|f| f.name.as_str())
    }
}

/// Value returned by a hook handler when modifying or deciding an outcome.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum HookValue {
    /// No value modification.
    #[default]
    Empty,
    /// Boolean allow/deny decision.
    Bool(bool),
    /// Replacement MQTT message.
    Message(HookMessage),
    /// Merged connection or CONNACK properties.
    Props(HashMap<String, String>),
    /// Explicitly instruct broker to drop the message (`message.publish`).
    DropMessage,
}

/// Action returned by each hook callback (mirrors EMQX `ValuedResponse.type`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HookOutcome {
    /// Continue chain without altering accumulated state.
    #[default]
    Ignore,
    /// Update state with `value` and continue executing lower-priority hooks.
    Continue {
        /// Value mutation applied before continuing the hook chain.
        #[serde(default)]
        value: HookValue,
    },
    /// Stop chain immediately and return `value` as the final outcome.
    StopAndReturn {
        /// Final value returned to the broker.
        #[serde(default)]
        value: HookValue,
    },
}

/// Final result of executing a hook chain.
#[derive(Debug, Clone)]
pub struct HookExecutionResult {
    /// Whether a hook terminated the chain early (`StopAndReturn`).
    pub stopped: bool,
    /// Whether a hook instructed the broker to drop the message.
    pub dropped: bool,
    /// Final boolean decision for authentication/authorization hooks.
    pub bool_result: Option<bool>,
    /// Possibly modified MQTT message.
    pub message: Option<HookMessage>,
    /// Possibly modified properties map.
    pub props: HashMap<String, String>,
    /// Number of hook handlers actually invoked.
    pub executed_count: usize,
}
