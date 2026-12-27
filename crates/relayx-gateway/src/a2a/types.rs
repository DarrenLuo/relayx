//! Data types, `$a2a/v1/` MQTT topic builders/parsers, and validation helpers for [`super::A2aRegistry`].

use crate::bridge::GatewayError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Canonical MQTT system topic prefix for A2A registry & agent messaging.
pub const A2A_TOPIC_PREFIX: &str = "$a2a/v1/";

/// Default agent card registration TTL in seconds (`60`).
pub const DEFAULT_A2A_TTL_SECS: u64 = 60;

/// Maximum permitted agent card TTL in seconds (`86_400` = 24 hours).
pub const MAX_A2A_TTL_SECS: u64 = 86_400;

/// Default maximum number of registered agent cards in an [`super::A2aRegistry`].
pub const DEFAULT_MAX_A2A_AGENTS: usize = 50_000;

/// Maximum length of an `agent_id` or `namespace` segment (`128` bytes).
pub const MAX_A2A_IDENT_LEN: usize = 128;

/// Structured skill advertised by an AI agent inside its [`AgentCard`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentSkill {
    /// Stable machine-readable skill identifier (e.g. `"sql-query"`).
    pub id: String,
    /// Human-readable skill display name.
    pub name: String,
    /// Short description of what the skill performs.
    pub description: String,
    /// Discovery tags for skill matching (e.g. `["iot", "analytics"]`).
    pub tags: Vec<String>,
    /// Supported input MIME types (e.g. `["application/json", "text/plain"]`).
    pub input_modes: Vec<String>,
    /// Supported output MIME types.
    pub output_modes: Vec<String>,
}

/// Serializable A2A Agent Card registered in [`super::A2aRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentCard {
    /// Unique agent identifier within `namespace`.
    pub agent_id: String,
    /// Logical namespace isolating groups of agents (default `"default"`).
    pub namespace: String,
    /// Human-readable agent name.
    pub name: String,
    /// Semantic version of the agent (default `"1.0.0"`).
    pub version: String,
    /// Description of the agent's role.
    pub description: String,
    /// High-level protocol/feature capabilities (e.g. `["streaming", "tools", "mqtt-rpc"]`).
    pub capabilities: Vec<String>,
    /// Advertised executable skills.
    pub skills: Vec<AgentSkill>,
    /// MQTT inbox topic where peers publish requests to this agent.
    /// Auto-populated as `$a2a/v1/agents/{namespace}/{agent_id}/inbox` when empty.
    pub mqtt_inbox_topic: String,
    /// Optional HTTP/gRPC/WebSocket endpoint URL for hybrid agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Arbitrary key-value agent metadata.
    pub metadata: HashMap<String, String>,
    /// Registration liveness TTL in seconds (`1..=86400`, default `60`).
    pub ttl_secs: u64,
    /// Last registration or heartbeat timestamp in epoch milliseconds.
    pub last_heartbeat_ms: u64,
}

impl Default for AgentCard {
    fn default() -> Self {
        Self {
            agent_id: String::new(),
            namespace: "default".to_string(),
            name: String::new(),
            version: "1.0.0".to_string(),
            description: String::new(),
            capabilities: Vec::new(),
            skills: Vec::new(),
            mqtt_inbox_topic: String::new(),
            endpoint: None,
            metadata: HashMap::new(),
            ttl_secs: DEFAULT_A2A_TTL_SECS,
            last_heartbeat_ms: 0,
        }
    }
}

impl AgentCard {
    /// Return `true` if this card's TTL has elapsed at `now_ms`.
    pub fn is_expired_at(&self, now_ms: u64) -> bool {
        let ttl_ms = self.ttl_secs.saturating_mul(1_000);
        now_ms >= self.last_heartbeat_ms.saturating_add(ttl_ms)
    }
}

/// Multi-criteria discovery filter for [`super::A2aRegistry::discover`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct A2aDiscoveryFilter {
    /// Restrict results to a single namespace when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Require the agent card to advertise this capability (case-insensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
    /// Require at least one skill matching by `id`, `name`, or `tags` (case-insensitive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill: Option<String>,
    /// Optional substring query matched against `agent_id`, `name`, or `description`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
}

/// Point-in-time metrics snapshot for [`super::A2aRegistry`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct A2aRegistryMetrics {
    /// Currently active (non-expired) agent registrations.
    pub registered_agents: usize,
    /// Cumulative registration / upsert operations.
    pub registrations_total: u64,
    /// Cumulative heartbeat refresh operations.
    pub heartbeats_total: u64,
    /// Cumulative explicit unregistrations.
    pub unregistrations_total: u64,
    /// Cumulative registrations evicted by TTL expiration.
    pub expired_total: u64,
    /// Cumulative discovery queries served.
    pub discoveries_total: u64,
}

/// Parsed route under the `$a2a/v1/...` MQTT topic hierarchy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum A2aTopicRoute {
    /// `$a2a/v1/cards/{namespace}/{agent_id}` — agent card publish / delete.
    Card {
        /// Agent namespace.
        namespace: String,
        /// Agent identifier.
        agent_id: String,
    },
    /// `$a2a/v1/agents/{namespace}/{agent_id}/inbox` — direct agent inbox message.
    Inbox {
        /// Agent namespace.
        namespace: String,
        /// Agent identifier.
        agent_id: String,
    },
    /// `$a2a/v1/presence/{namespace}/{agent_id}` — liveness heartbeat / offline signal.
    Presence {
        /// Agent namespace.
        namespace: String,
        /// Agent identifier.
        agent_id: String,
    },
    /// `$a2a/v1/rpc/{namespace}/{agent_id}/req` — A2A RPC request.
    RpcRequest {
        /// Target agent namespace.
        namespace: String,
        /// Target agent identifier.
        agent_id: String,
    },
    /// `$a2a/v1/rpc/{namespace}/{agent_id}/resp/{correlation_id}` — A2A RPC reply.
    RpcReply {
        /// Caller agent namespace.
        namespace: String,
        /// Caller agent identifier.
        agent_id: String,
        /// Request-response correlation token.
        correlation_id: String,
    },
}

/// Outcome returned by [`super::A2aRegistry::handle_mqtt_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum A2aMqttAction {
    /// Agent card was registered or updated via MQTT `$a2a/v1/cards/...`.
    Registered(AgentCard),
    /// Agent card was unregistered via empty payload on `$a2a/v1/cards/...`.
    Unregistered {
        /// Agent namespace.
        namespace: String,
        /// Agent identifier.
        agent_id: String,
    },
    /// Agent heartbeat was refreshed via `$a2a/v1/presence/...`.
    Heartbeat(AgentCard),
    /// Topic was not a registry control topic (e.g. inbox/RPC data plane).
    Ignored,
}

/// Build the canonical MQTT inbox topic `$a2a/v1/agents/{namespace}/{agent_id}/inbox`.
pub fn a2a_inbox_topic(namespace: &str, agent_id: &str) -> String {
    format!(
        "{}agents/{}/{}/inbox",
        A2A_TOPIC_PREFIX, namespace, agent_id
    )
}

/// Build the canonical MQTT card topic `$a2a/v1/cards/{namespace}/{agent_id}`.
pub fn a2a_card_topic(namespace: &str, agent_id: &str) -> String {
    format!("{}cards/{}/{}", A2A_TOPIC_PREFIX, namespace, agent_id)
}

/// Build the canonical MQTT presence topic `$a2a/v1/presence/{namespace}/{agent_id}`.
pub fn a2a_presence_topic(namespace: &str, agent_id: &str) -> String {
    format!("{}presence/{}/{}", A2A_TOPIC_PREFIX, namespace, agent_id)
}

/// Build the canonical MQTT A2A RPC request topic `$a2a/v1/rpc/{namespace}/{agent_id}/req`.
pub fn a2a_rpc_request_topic(namespace: &str, agent_id: &str) -> String {
    format!("{}rpc/{}/{}/req", A2A_TOPIC_PREFIX, namespace, agent_id)
}

/// Build the canonical MQTT A2A RPC reply topic `$a2a/v1/rpc/{namespace}/{agent_id}/resp/{corr}`.
pub fn a2a_rpc_reply_topic(namespace: &str, agent_id: &str, correlation_id: &str) -> String {
    format!(
        "{}rpc/{}/{}/resp/{}",
        A2A_TOPIC_PREFIX, namespace, agent_id, correlation_id
    )
}

/// Parse a `$a2a/v1/...` MQTT topic into a typed [`A2aTopicRoute`].
pub fn parse_a2a_topic(topic: &str) -> Option<A2aTopicRoute> {
    let rest = topic.strip_prefix(A2A_TOPIC_PREFIX)?;
    let parts: Vec<&str> = rest.split('/').collect();
    match parts.as_slice() {
        ["cards", ns, id] if is_valid_segment(ns) && is_valid_segment(id) => {
            Some(A2aTopicRoute::Card {
                namespace: (*ns).to_string(),
                agent_id: (*id).to_string(),
            })
        }
        ["agents", ns, id, "inbox"] if is_valid_segment(ns) && is_valid_segment(id) => {
            Some(A2aTopicRoute::Inbox {
                namespace: (*ns).to_string(),
                agent_id: (*id).to_string(),
            })
        }
        ["presence", ns, id] if is_valid_segment(ns) && is_valid_segment(id) => {
            Some(A2aTopicRoute::Presence {
                namespace: (*ns).to_string(),
                agent_id: (*id).to_string(),
            })
        }
        ["rpc", ns, id, "req"] if is_valid_segment(ns) && is_valid_segment(id) => {
            Some(A2aTopicRoute::RpcRequest {
                namespace: (*ns).to_string(),
                agent_id: (*id).to_string(),
            })
        }
        ["rpc", ns, id, "resp", corr]
            if is_valid_segment(ns) && is_valid_segment(id) && is_valid_segment(corr) =>
        {
            Some(A2aTopicRoute::RpcReply {
                namespace: (*ns).to_string(),
                agent_id: (*id).to_string(),
                correlation_id: (*corr).to_string(),
            })
        }
        _ => None,
    }
}

pub(super) fn normalize_ns(ns: &str) -> String {
    let t = ns.trim();
    if t.is_empty() {
        "default".to_string()
    } else {
        t.to_string()
    }
}

pub(super) fn is_valid_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= MAX_A2A_IDENT_LEN
        && !seg
            .bytes()
            .any(|b| b == 0 || b < 0x20 || b == b'+' || b == b'#' || b == b'/')
}

pub(super) fn validate_segment(seg: &str, field: &str) -> Result<(), GatewayError> {
    if !is_valid_segment(seg) {
        return Err(GatewayError::Protocol(format!(
            "invalid A2A {} '{}': must be 1..={} bytes without '/', '+', '#', or control chars",
            field, seg, MAX_A2A_IDENT_LEN
        )));
    }
    Ok(())
}

pub(super) fn validate_publish_topic(topic: &str) -> Result<(), GatewayError> {
    if topic.is_empty()
        || topic.len() > u16::MAX as usize
        || topic.bytes().any(|b| b == 0 || b == b'+' || b == b'#')
    {
        return Err(GatewayError::Protocol(format!(
            "invalid A2A mqtt_inbox_topic '{}'",
            topic
        )));
    }
    Ok(())
}

pub(super) fn card_matches_filter(card: &AgentCard, filter: &A2aDiscoveryFilter) -> bool {
    if let Some(ref ns) = filter.namespace {
        if card.namespace != normalize_ns(ns) {
            return false;
        }
    }
    if let Some(ref cap) = filter.capability {
        if !card
            .capabilities
            .iter()
            .any(|c| c.eq_ignore_ascii_case(cap))
        {
            return false;
        }
    }
    if let Some(ref skill) = filter.skill {
        let matched = card.skills.iter().any(|s| {
            s.id.eq_ignore_ascii_case(skill)
                || s.name.eq_ignore_ascii_case(skill)
                || s.tags.iter().any(|t| t.eq_ignore_ascii_case(skill))
        });
        if !matched {
            return false;
        }
    }
    if let Some(ref q) = filter.query {
        let ql = q.to_ascii_lowercase();
        let hit = card.agent_id.to_ascii_lowercase().contains(&ql)
            || card.name.to_ascii_lowercase().contains(&ql)
            || card.description.to_ascii_lowercase().contains(&ql);
        if !hit {
            return false;
        }
    }
    true
}
