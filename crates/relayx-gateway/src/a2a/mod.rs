//! Agent-to-Agent (A2A) Agent Registry over MQTT (mirrors EMQX 7.0 `emqx_a2a_registry`).
//!
//! Enables AI agents to register capability cards, send heartbeats, discover peer agents by
//! namespace / capability / skill, automatically expire stale registrations via TTL sweeps,
//! and exchange presence/card updates over standard `$a2a/v1/...` MQTT topics.

#[cfg(test)]
mod tests;
pub mod types;

pub use types::{
    a2a_card_topic, a2a_inbox_topic, a2a_presence_topic, a2a_rpc_reply_topic,
    a2a_rpc_request_topic, parse_a2a_topic, A2aDiscoveryFilter, A2aMqttAction, A2aRegistryMetrics,
    A2aTopicRoute, AgentCard, AgentSkill, A2A_TOPIC_PREFIX, DEFAULT_A2A_TTL_SECS,
    DEFAULT_MAX_A2A_AGENTS, MAX_A2A_IDENT_LEN, MAX_A2A_TTL_SECS,
};

use self::types::{card_matches_filter, normalize_ns, validate_publish_topic, validate_segment};
use crate::bridge::{now_epoch_ms, GatewayBridge, GatewayError};
use bytes::Bytes;
use dashmap::DashMap;
use relayx_proto::QoS;
use serde::Deserialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[derive(Debug, Default, Deserialize)]
struct PresencePayload {
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    status: Option<String>,
}

/// Thread-safe A2A Agent Registry supporting registration, heartbeats, discovery, and TTL expiry.
pub struct A2aRegistry {
    agents: DashMap<(String, String), AgentCard>,
    max_agents: usize,
    registrations_total: AtomicU64,
    heartbeats_total: AtomicU64,
    unregistrations_total: AtomicU64,
    expired_total: AtomicU64,
    discoveries_total: AtomicU64,
}

impl Default for A2aRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl A2aRegistry {
    /// Create a new [`A2aRegistry`] with [`DEFAULT_MAX_A2A_AGENTS`] capacity.
    pub fn new() -> Self {
        Self::with_capacity_limit(DEFAULT_MAX_A2A_AGENTS)
    }

    /// Create a new [`A2aRegistry`] bounded to at most `max_agents` active cards.
    pub fn with_capacity_limit(max_agents: usize) -> Self {
        Self {
            agents: DashMap::new(),
            max_agents: max_agents.max(1),
            registrations_total: AtomicU64::new(0),
            heartbeats_total: AtomicU64::new(0),
            unregistrations_total: AtomicU64::new(0),
            expired_total: AtomicU64::new(0),
            discoveries_total: AtomicU64::new(0),
        }
    }

    /// Register or update an [`AgentCard`], normalizing namespace, inbox topic, TTL, and heartbeat.
    pub fn register(&self, card: AgentCard) -> Result<AgentCard, GatewayError> {
        self.register_at(card, now_epoch_ms())
    }

    /// Deterministic registration helper accepting an explicit `now_ms` timestamp.
    pub fn register_at(&self, mut card: AgentCard, now_ms: u64) -> Result<AgentCard, GatewayError> {
        if card.namespace.trim().is_empty() {
            card.namespace = "default".to_string();
        }
        validate_segment(&card.namespace, "namespace")?;
        validate_segment(&card.agent_id, "agent_id")?;
        if card.capabilities.len() > 64 || card.skills.len() > 64 || card.metadata.len() > 64 {
            return Err(GatewayError::Protocol(
                "A2A AgentCard capabilities/skills/metadata exceed 64-item limit".into(),
            ));
        }
        if card.name.trim().is_empty() {
            card.name = card.agent_id.clone();
        }
        if card.version.trim().is_empty() {
            card.version = "1.0.0".to_string();
        }
        if card.mqtt_inbox_topic.trim().is_empty() {
            card.mqtt_inbox_topic = a2a_inbox_topic(&card.namespace, &card.agent_id);
        } else {
            validate_publish_topic(&card.mqtt_inbox_topic)?;
        }
        card.ttl_secs = if card.ttl_secs == 0 {
            DEFAULT_A2A_TTL_SECS
        } else {
            card.ttl_secs.min(MAX_A2A_TTL_SECS)
        };
        card.last_heartbeat_ms = now_ms;

        let key = (card.namespace.clone(), card.agent_id.clone());
        if !self.agents.contains_key(&key) && self.agents.len() >= self.max_agents {
            return Err(GatewayError::Protocol(format!(
                "A2A registry reached capacity limit ({})",
                self.max_agents
            )));
        }

        self.agents.insert(key, card.clone());
        self.registrations_total.fetch_add(1, Ordering::Relaxed);
        Ok(card)
    }

    /// Refresh an agent's heartbeat timestamp (and optional TTL override).
    pub fn heartbeat(
        &self,
        namespace: &str,
        agent_id: &str,
        ttl_override_secs: Option<u64>,
    ) -> Result<AgentCard, GatewayError> {
        self.heartbeat_at(namespace, agent_id, ttl_override_secs, now_epoch_ms())
    }

    /// Deterministic heartbeat helper accepting an explicit `now_ms` timestamp.
    pub fn heartbeat_at(
        &self,
        namespace: &str,
        agent_id: &str,
        ttl_override_secs: Option<u64>,
        now_ms: u64,
    ) -> Result<AgentCard, GatewayError> {
        let key = (normalize_ns(namespace), agent_id.to_string());
        let Some(mut entry) = self.agents.get_mut(&key) else {
            return Err(GatewayError::Protocol(format!(
                "A2A agent '{}/{}' not registered",
                key.0, key.1
            )));
        };
        entry.last_heartbeat_ms = now_ms;
        if let Some(ttl) = ttl_override_secs {
            if ttl > 0 {
                entry.ttl_secs = ttl.min(MAX_A2A_TTL_SECS);
            }
        }
        let updated = entry.value().clone();
        self.heartbeats_total.fetch_add(1, Ordering::Relaxed);
        Ok(updated)
    }

    /// Unregister an agent card, returning the removed card if it existed.
    pub fn unregister(&self, namespace: &str, agent_id: &str) -> Option<AgentCard> {
        let key = (normalize_ns(namespace), agent_id.to_string());
        let removed = self.agents.remove(&key).map(|(_, c)| c);
        if removed.is_some() {
            self.unregistrations_total.fetch_add(1, Ordering::Relaxed);
        }
        removed
    }

    /// Fetch an active (non-expired) agent card by `(namespace, agent_id)`.
    pub fn get(&self, namespace: &str, agent_id: &str) -> Option<AgentCard> {
        self.get_at(namespace, agent_id, now_epoch_ms())
    }

    /// Fetch an agent card if it has not expired at `now_ms`.
    pub fn get_at(&self, namespace: &str, agent_id: &str, now_ms: u64) -> Option<AgentCard> {
        let key = (normalize_ns(namespace), agent_id.to_string());
        let card = self.agents.get(&key).map(|e| e.value().clone())?;
        (!card.is_expired_at(now_ms)).then_some(card)
    }

    /// List active (non-expired) agent cards, optionally filtered by `namespace`.
    pub fn list(&self, namespace: Option<&str>) -> Vec<AgentCard> {
        let now = now_epoch_ms();
        let ns_filter = namespace.map(normalize_ns);
        let mut out: Vec<AgentCard> = self
            .agents
            .iter()
            .filter_map(|e| {
                let card = e.value();
                if card.is_expired_at(now) {
                    return None;
                }
                if let Some(ref want_ns) = ns_filter {
                    if &card.namespace != want_ns {
                        return None;
                    }
                }
                Some(card.clone())
            })
            .collect();
        out.sort_by(|a, b| {
            a.namespace
                .cmp(&b.namespace)
                .then_with(|| a.agent_id.cmp(&b.agent_id))
        });
        out
    }

    /// Discover active agent cards matching `filter` (`namespace`, `capability`, `skill`, `query`).
    pub fn discover(&self, filter: &A2aDiscoveryFilter) -> Vec<AgentCard> {
        self.discover_at(filter, now_epoch_ms())
    }

    /// Deterministic discovery query evaluated at `now_ms`.
    pub fn discover_at(&self, filter: &A2aDiscoveryFilter, now_ms: u64) -> Vec<AgentCard> {
        self.discoveries_total.fetch_add(1, Ordering::Relaxed);
        let mut out: Vec<AgentCard> = self
            .agents
            .iter()
            .filter_map(|e| {
                let card = e.value();
                if card.is_expired_at(now_ms) || !card_matches_filter(card, filter) {
                    return None;
                }
                Some(card.clone())
            })
            .collect();
        out.sort_by(|a, b| {
            a.namespace
                .cmp(&b.namespace)
                .then_with(|| a.agent_id.cmp(&b.agent_id))
        });
        out
    }

    /// Evict all expired agent cards at the current wall-clock time, returning evicted cards.
    pub fn sweep_expired(&self) -> Vec<AgentCard> {
        self.sweep_expired_at(now_epoch_ms())
    }

    /// Evict all agent cards expired at `now_ms`, returning evicted cards.
    pub fn sweep_expired_at(&self, now_ms: u64) -> Vec<AgentCard> {
        let expired_keys: Vec<(String, String)> = self
            .agents
            .iter()
            .filter(|e| e.value().is_expired_at(now_ms))
            .map(|e| e.key().clone())
            .collect();
        let mut evicted = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some((_, card)) = self.agents.remove_if(&key, |_, c| c.is_expired_at(now_ms)) {
                self.expired_total.fetch_add(1, Ordering::Relaxed);
                evicted.push(card);
            }
        }
        evicted
    }

    /// Spawn a periodic background TTL expiry sweeper controlled by `shutdown_rx`.
    pub fn spawn_expiry_sweeper(
        self: &Arc<Self>,
        interval: Duration,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let reg = Arc::clone(self);
        let period = interval.max(Duration::from_millis(50));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let evicted = reg.sweep_expired();
                        if !evicted.is_empty() {
                            tracing::debug!(count = evicted.len(), "A2A registry swept expired agent cards");
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    }

    /// Process an inbound MQTT message on `$a2a/v1/...` (card register/delete or presence heartbeat).
    pub fn handle_mqtt_message(
        &self,
        topic: &str,
        payload: &[u8],
        bridge: Option<&dyn GatewayBridge>,
    ) -> Result<A2aMqttAction, GatewayError> {
        let Some(route) = parse_a2a_topic(topic) else {
            return Ok(A2aMqttAction::Ignored);
        };
        match route {
            A2aTopicRoute::Card {
                namespace,
                agent_id,
            } => self.handle_card_mqtt(namespace, agent_id, payload, bridge),
            A2aTopicRoute::Presence {
                namespace,
                agent_id,
            } => self.handle_presence_mqtt(namespace, agent_id, payload),
            A2aTopicRoute::Inbox { .. }
            | A2aTopicRoute::RpcRequest { .. }
            | A2aTopicRoute::RpcReply { .. } => Ok(A2aMqttAction::Ignored),
        }
    }

    fn handle_card_mqtt(
        &self,
        namespace: String,
        agent_id: String,
        payload: &[u8],
        bridge: Option<&dyn GatewayBridge>,
    ) -> Result<A2aMqttAction, GatewayError> {
        if payload.is_empty() {
            let _ = self.unregister(&namespace, &agent_id);
            if let Some(br) = bridge {
                let presence_t = a2a_presence_topic(&namespace, &agent_id);
                let _ = br.publish(
                    &presence_t,
                    Bytes::from_static(br#"{"status":"offline"}"#),
                    QoS::AtMostOnce,
                    true,
                    "a2a-registry",
                );
            }
            return Ok(A2aMqttAction::Unregistered {
                namespace,
                agent_id,
            });
        }
        if payload.len() > 65_536 {
            return Err(GatewayError::Protocol(
                "A2A AgentCard MQTT payload exceeds 64 KiB limit".into(),
            ));
        }
        let mut card: AgentCard = serde_json::from_slice(payload)
            .map_err(|e| GatewayError::Protocol(format!("invalid A2A AgentCard JSON: {}", e)))?;
        card.namespace = namespace.clone();
        card.agent_id = agent_id.clone();
        let saved = self.register(card)?;
        if let Some(br) = bridge {
            let presence_t = a2a_presence_topic(&namespace, &agent_id);
            let body = serde_json::json!({
                "status": "online",
                "agent_id": saved.agent_id,
                "namespace": saved.namespace,
                "ttl_secs": saved.ttl_secs,
                "last_heartbeat_ms": saved.last_heartbeat_ms,
            });
            let _ = br.publish(
                &presence_t,
                Bytes::from(body.to_string().into_bytes()),
                QoS::AtMostOnce,
                true,
                "a2a-registry",
            );
        }
        Ok(A2aMqttAction::Registered(saved))
    }

    fn handle_presence_mqtt(
        &self,
        namespace: String,
        agent_id: String,
        payload: &[u8],
    ) -> Result<A2aMqttAction, GatewayError> {
        let parsed: PresencePayload = if payload.is_empty() {
            PresencePayload::default()
        } else {
            serde_json::from_slice(payload).unwrap_or_default()
        };
        if parsed
            .status
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("offline"))
        {
            let _ = self.unregister(&namespace, &agent_id);
            return Ok(A2aMqttAction::Unregistered {
                namespace,
                agent_id,
            });
        }
        let updated = self.heartbeat(&namespace, &agent_id, parsed.ttl_secs)?;
        Ok(A2aMqttAction::Heartbeat(updated))
    }

    /// Capture a point-in-time registry metrics snapshot.
    pub fn metrics(&self) -> A2aRegistryMetrics {
        let now = now_epoch_ms();
        let active = self
            .agents
            .iter()
            .filter(|e| !e.value().is_expired_at(now))
            .count();
        A2aRegistryMetrics {
            registered_agents: active,
            registrations_total: self.registrations_total.load(Ordering::Relaxed),
            heartbeats_total: self.heartbeats_total.load(Ordering::Relaxed),
            unregistrations_total: self.unregistrations_total.load(Ordering::Relaxed),
            expired_total: self.expired_total.load(Ordering::Relaxed),
            discoveries_total: self.discoveries_total.load(Ordering::Relaxed),
        }
    }
}
