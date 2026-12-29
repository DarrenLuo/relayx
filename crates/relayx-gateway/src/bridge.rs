//! Decoupled bridge trait connecting protocol gateways to the MQTT broker core
//! without introducing any circular crate dependency on `relayx-core`.

use bytes::Bytes;
use dashmap::DashMap;
use relayx_proto::{parse_shared_filter, topic_matches, ParsedFilter, QoS};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use thiserror::Error;
use tokio::sync::mpsc;

/// Allocate a nonzero packet ID without reusing an outstanding QoS 2 ID.
/// If a peer never completes any exchanges, retire just the next cyclic ID.
pub(crate) fn allocate_packet_id(next: &mut u16, outstanding: &mut HashSet<u16>) -> u16 {
    if outstanding.len() == usize::from(u16::MAX) {
        outstanding.remove(&(*next).max(1));
    }
    loop {
        let id = (*next).max(1);
        *next = id.wrapping_add(1).max(1);
        if !outstanding.contains(&id) {
            return id;
        }
    }
}

/// RAII connection-slot permit ensuring active connection counters are always decremented on exit.
pub(crate) struct ConnPermit {
    counter: Arc<AtomicUsize>,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Atomically acquire a [`ConnPermit`] if `counter < limit` (or unconditionally when `limit == 0`).
pub(crate) fn try_acquire_conn_permit(
    counter: &Arc<AtomicUsize>,
    limit: usize,
) -> Option<ConnPermit> {
    if limit == 0 {
        counter.fetch_add(1, Ordering::AcqRel);
        return Some(ConnPermit {
            counter: Arc::clone(counter),
        });
    }
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= limit {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(ConnPermit {
                    counter: Arc::clone(counter),
                });
            }
            Err(actual) => cur = actual,
        }
    }
}

/// Unified error type for all protocol gateways and transports.
#[derive(Debug, Error)]
pub enum GatewayError {
    /// Underlying socket or filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Wire protocol framing, decoding, or state-machine error.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// Client authentication rejected by the broker bridge.
    #[error("authentication failed for client {0}")]
    AuthFailed(String),
    /// Malformed or disallowed MQTT topic/filter.
    #[error("invalid topic: {0}")]
    InvalidTopic(String),
    /// Requested gateway is not currently running.
    #[error("gateway not running: {0}")]
    NotRunning(String),
    /// Requested gateway is already running.
    #[error("gateway already running: {0}")]
    AlreadyRunning(String),
    /// Broker bridge has been dropped or not yet attached.
    #[error("gateway bridge unavailable")]
    BridgeUnavailable,
    /// TLS certificate, private key, or QUIC crypto configuration error.
    #[error("TLS/QUIC configuration error: {0}")]
    Tls(String),
}

/// Inbound or outbound message transferred between a gateway and the broker.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GatewayMessage {
    /// MQTT topic name.
    pub topic: String,
    /// Binary message payload.
    pub payload: Bytes,
    /// MQTT quality of service level.
    pub qos: QoS,
    /// MQTT retain flag.
    pub retain: bool,
    /// MQTT 5 response topic for request/reply.
    pub response_topic: Option<String>,
    /// MQTT 5 user properties, preserving order and repeated keys.
    pub user_properties: Vec<(String, String)>,
}

/// Metadata for a connected gateway client, exposed via `/api/v5/gateways`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayClientInfo {
    /// Unique client identifier registered with the broker.
    pub client_id: String,
    /// Protocol name or subprotocol token (e.g., `"quic"`, `"ocpp2.0.1"`).
    pub protocol: String,
    /// Remote peer socket address.
    pub peer_addr: SocketAddr,
    /// Optional authenticated username.
    pub username: Option<String>,
    /// Keepalive interval in seconds.
    pub keepalive: u16,
    /// Connection timestamp in Unix epoch milliseconds.
    pub connected_at_ms: u64,
}

/// Current epoch timestamp in milliseconds.
pub use relayx_common::time::now_epoch_ms;

/// Bridge trait implemented by the broker (or an in-memory test harness) to decouple
/// `relayx-gateway` from `relayx-core`.
pub trait GatewayBridge: Send + Sync + 'static {
    /// Publish a message from a gateway client into the MQTT broker router.
    fn publish(
        &self,
        topic: &str,
        payload: Bytes,
        qos: QoS,
        retain: bool,
        client_id: &str,
    ) -> Result<(), GatewayError>;

    /// Publish with MQTT 5 properties when supported by the bridge.
    fn publish_with_props(
        &self,
        topic: &str,
        payload: Bytes,
        qos: QoS,
        retain: bool,
        client_id: &str,
        _response_topic: Option<String>,
        _user_properties: Vec<(String, String)>,
    ) -> Result<(), GatewayError> {
        self.publish(topic, payload, qos, retain, client_id)
    }

    /// Subscribe a gateway client to an MQTT topic filter, delivering matching
    /// broker publications onto `tx`.
    fn subscribe(
        &self,
        filter: &str,
        qos: QoS,
        client_id: &str,
        tx: mpsc::Sender<GatewayMessage>,
    ) -> Result<(), GatewayError>;

    /// Unsubscribe a gateway client from an MQTT topic filter.
    fn unsubscribe(&self, filter: &str, client_id: &str) -> Result<(), GatewayError>;

    /// Register a newly connected gateway client for visibility and lifecycle tracking.
    fn register_client(&self, info: GatewayClientInfo) -> Result<(), GatewayError>;

    /// Unregister a disconnected gateway client and clean up its subscriptions.
    fn unregister_client(&self, client_id: &str);

    /// Authenticate a connecting gateway client. Defaults to allow.
    fn authenticate(
        &self,
        _client_id: &str,
        _username: Option<&str>,
        _password: Option<&[u8]>,
        _peer_addr: SocketAddr,
    ) -> bool {
        true
    }

    /// Return retained messages matching `filter` for delivery on new subscription.
    fn match_retained(&self, _filter: &str) -> Vec<GatewayMessage> {
        Vec::new()
    }
}

/// Holds either a strong `Arc` (standalone/tests) or a `Weak` reference (when owned by `Broker`)
/// to prevent circular `Arc` reference leaks.
#[derive(Clone)]
pub enum BridgeHandle {
    /// Strong owning reference (suitable for standalone usage and tests).
    Strong(Arc<dyn GatewayBridge>),
    /// Non-owning weak reference (prevents reference cycles when `Broker` owns `GatewayManager`).
    Weak(Weak<dyn GatewayBridge>),
}

impl BridgeHandle {
    /// Wrap a strong `Arc<dyn GatewayBridge>`.
    pub fn from_arc(bridge: Arc<dyn GatewayBridge>) -> Self {
        Self::Strong(bridge)
    }

    /// Wrap a weak `Weak<dyn GatewayBridge>`.
    pub fn from_weak(bridge: Weak<dyn GatewayBridge>) -> Self {
        Self::Weak(bridge)
    }

    /// Upgrade to a strong `Arc<dyn GatewayBridge>`, or return [`GatewayError::BridgeUnavailable`].
    pub fn upgrade(&self) -> Result<Arc<dyn GatewayBridge>, GatewayError> {
        match self {
            Self::Strong(arc) => Ok(Arc::clone(arc)),
            Self::Weak(weak) => weak.upgrade().ok_or(GatewayError::BridgeUnavailable),
        }
    }
}

type AuthValidatorFn = Arc<dyn Fn(&str, Option<&str>, Option<&[u8]>) -> bool + Send + Sync>;

/// Lightweight in-memory `GatewayBridge` implementation for standalone gateway operation
/// and end-to-end loopback tests (including cross-protocol routing).
#[derive(Default)]
pub struct InMemoryBridge {
    /// client_id -> client metadata
    pub clients: DashMap<String, GatewayClientInfo>,
    /// (client_id, filter) -> (qos, sender)
    subscriptions: DashMap<(String, String), (QoS, mpsc::Sender<GatewayMessage>)>,
    shared_cursors: DashMap<String, AtomicUsize>,
    /// topic -> retained message
    retained: DashMap<String, GatewayMessage>,
    /// Optional auth validator callback
    auth_fn: parking_lot::RwLock<Option<AuthValidatorFn>>,
}

impl InMemoryBridge {
    /// Construct a new empty [`InMemoryBridge`].
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Install a custom authentication validator callback for tests.
    pub fn set_auth_validator<F>(&self, f: F)
    where
        F: Fn(&str, Option<&str>, Option<&[u8]>) -> bool + Send + Sync + 'static,
    {
        *self.auth_fn.write() = Some(Arc::new(f));
    }

    /// Return the number of currently registered gateway clients.
    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// Return the number of active topic subscriptions across all clients.
    pub fn subscription_count(&self) -> usize {
        self.subscriptions.len()
    }
}

impl GatewayBridge for InMemoryBridge {
    fn publish(
        &self,
        topic: &str,
        payload: Bytes,
        qos: QoS,
        retain: bool,
        client_id: &str,
    ) -> Result<(), GatewayError> {
        self.publish_with_props(topic, payload, qos, retain, client_id, None, Vec::new())
    }

    fn publish_with_props(
        &self,
        topic: &str,
        payload: Bytes,
        qos: QoS,
        retain: bool,
        _client_id: &str,
        response_topic: Option<String>,
        user_properties: Vec<(String, String)>,
    ) -> Result<(), GatewayError> {
        if topic.is_empty() || topic.contains('#') || topic.contains('+') {
            return Err(GatewayError::InvalidTopic(topic.to_string()));
        }

        let mut msg = GatewayMessage {
            topic: topic.to_owned(),
            payload,
            qos,
            retain,
            response_topic,
            user_properties,
        };
        if retain {
            if msg.payload.is_empty() {
                self.retained.remove(topic);
            } else {
                self.retained.insert(topic.to_owned(), msg.clone());
            }
            msg.retain = false;
        }

        // Merge overlapping regular subscriptions per client, independently
        // selecting one member of each shared group.
        let mut regular = HashMap::new();
        let mut shared = HashMap::<String, Vec<_>>::new();
        for entry in self.subscriptions.iter() {
            let ((client, filter), target) = entry.pair();
            match parse_shared_filter(filter).unwrap() {
                ParsedFilter::Regular(filter) if topic_matches(topic, filter) => {
                    let current = regular
                        .entry(client.clone())
                        .or_insert_with(|| target.clone());
                    if current.0 < target.0 {
                        *current = target.clone();
                    }
                }
                ParsedFilter::Shared { group, filter } if topic_matches(topic, filter) => {
                    shared
                        .entry(group.to_owned())
                        .or_default()
                        .push(target.clone());
                }
                _ => {}
            }
        }

        let selected = shared.into_iter().map(|(group, mut targets)| {
            let cursor = self.shared_cursors.entry(group).or_default();
            let index = cursor.fetch_add(1, Ordering::Relaxed) % targets.len();
            targets.swap_remove(index)
        });
        for (sub_qos, tx) in regular.into_values().chain(selected) {
            msg.qos = qos.min_qos(sub_qos);
            let _ = tx.try_send(msg.clone());
        }

        Ok(())
    }

    fn subscribe(
        &self,
        filter: &str,
        qos: QoS,
        client_id: &str,
        tx: mpsc::Sender<GatewayMessage>,
    ) -> Result<(), GatewayError> {
        if filter.is_empty() || parse_shared_filter(filter).is_none() {
            return Err(GatewayError::InvalidTopic(filter.to_string()));
        }
        self.subscriptions
            .insert((client_id.to_string(), filter.to_string()), (qos, tx));
        Ok(())
    }

    fn unsubscribe(&self, filter: &str, client_id: &str) -> Result<(), GatewayError> {
        self.subscriptions
            .remove(&(client_id.to_string(), filter.to_string()));
        if let Some(ParsedFilter::Shared { group, .. }) = parse_shared_filter(filter) {
            self.shared_cursors.remove_if(group, |_, _| {
                !self.subscriptions.iter().any(|sub| {
                    matches!(parse_shared_filter(&sub.key().1), Some(ParsedFilter::Shared { group: g, .. }) if g == group)
                })
            });
        }
        Ok(())
    }

    fn register_client(&self, info: GatewayClientInfo) -> Result<(), GatewayError> {
        self.clients.insert(info.client_id.clone(), info);
        Ok(())
    }

    fn unregister_client(&self, client_id: &str) {
        self.clients.remove(client_id);
        let keys: Vec<(String, String)> = self
            .subscriptions
            .iter()
            .filter(|e| e.key().0 == client_id)
            .map(|e| e.key().clone())
            .collect();
        for (client_id, filter) in keys {
            let _ = self.unsubscribe(&filter, &client_id);
        }
    }

    fn authenticate(
        &self,
        client_id: &str,
        username: Option<&str>,
        password: Option<&[u8]>,
        _peer_addr: SocketAddr,
    ) -> bool {
        let guard = self.auth_fn.read();
        match guard.as_ref() {
            Some(f) => f(client_id, username, password),
            None => true,
        }
    }

    fn match_retained(&self, filter: &str) -> Vec<GatewayMessage> {
        self.retained
            .iter()
            .filter(|e| topic_matches(e.key(), filter))
            .map(|e| e.value().clone())
            .collect()
    }
}
