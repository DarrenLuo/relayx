//! Configuration, metrics, topic matching, and loop-prevention helpers for Multi-Cluster Links.
//!
//! Loop prevention uses MQTT 5.0 `User-Property` headers carried across cluster hops:
//! - [`ORIGIN_CLUSTER_PROP`]: the name of the cluster that originally published the message.
//! - [`CLUSTER_HOPS_PROP`]: comma-separated list of cluster names that have already forwarded
//!   the message (prevents both direct 2-cluster ping-pong and multi-cluster cycles `A->B->C->A`).

use super::buffer::{DEFAULT_MAX_BUFFER_BYTES, DEFAULT_MAX_BUFFER_MESSAGES};
use crate::error::ClusterError;
use crate::protocol::ForwardedMessage;
use crate::tls::ClusterTlsConfig;
use relayx_proto::topic_matches;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// MQTT 5.0 User-Property carrying the originating cluster identifier for loop prevention.
pub const ORIGIN_CLUSTER_PROP: &str = "x-emqx-origin-cluster";

/// MQTT 5.0 User-Property carrying comma-separated visited cluster names for cycle prevention.
pub const CLUSTER_HOPS_PROP: &str = "x-emqx-cluster-hops";

/// Monotonic traversal count, including repeat visits through misconfigured aliases.
pub const CLUSTER_HOP_COUNT_PROP: &str = "x-relayx-hop-count";

/// Default maximum cluster hops allowed before a message is dropped as a loop.
pub const DEFAULT_MAX_CLUSTER_HOPS: usize = 8;

/// Default initial reconnect delay in milliseconds.
pub const DEFAULT_RECONNECT_MS: u64 = 1_000;

/// Maximum exponential reconnect backoff delay in milliseconds (30 seconds).
pub const MAX_RECONNECT_BACKOFF_MS: u64 = 30_000;

/// Default MQTT 5.0 session expiry interval in seconds for persistent Cluster Link resumption.
pub const DEFAULT_SESSION_EXPIRY_INTERVAL: u32 = 3_600;

fn default_reconnect_ms() -> u64 {
    DEFAULT_RECONNECT_MS
}

fn default_session_expiry_interval() -> u32 {
    DEFAULT_SESSION_EXPIRY_INTERVAL
}

fn default_max_buffer_bytes() -> usize {
    DEFAULT_MAX_BUFFER_BYTES
}

fn default_max_buffer_messages() -> usize {
    DEFAULT_MAX_BUFFER_MESSAGES
}

/// Configuration for a single remote Multi-Cluster Link (`emqx_cluster_link` parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterLinkConfig {
    /// Unique link identifier (typically the remote cluster's logical name).
    pub name: String,
    /// Logical remote cluster name for loop detection. Defaults to the link name.
    #[serde(default)]
    pub remote_cluster_name: Option<String>,
    /// Remote cluster MQTT 5.0 TCP/TLS endpoint (`host:port`).
    pub remote_addr: String,
    /// Topic filters or prefixes forwarded across this link (e.g. `"factory/#"` or `"telemetry/"`).
    #[serde(default)]
    pub topics: Vec<String>,
    /// MQTT 5.0 client identifier presented when connecting to the remote cluster.
    pub client_id: String,
    /// Optional MQTT authentication username.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional MQTT authentication password.
    #[serde(default)]
    pub password: Option<String>,
    /// Optional TLS/mTLS configuration for encrypted cross-cluster transport.
    #[serde(default)]
    pub tls: Option<ClusterTlsConfig>,
    /// Base reconnect delay in milliseconds for exponential backoff (default: `1000`).
    #[serde(default = "default_reconnect_ms")]
    pub reconnect_ms: u64,
    /// MQTT 5.0 Clean Start flag (`false` by default for persistent session resumption).
    #[serde(default)]
    pub clean_start: bool,
    /// MQTT 5.0 Session Expiry Interval in seconds sent in `CONNECT` properties (default: `3600`).
    #[serde(default = "default_session_expiry_interval")]
    pub session_expiry_interval: u32,
    /// Maximum outbound messages buffered while the remote link is offline (default: `10_000`).
    #[serde(default = "default_max_buffer_messages")]
    pub max_buffer_messages: usize,
    /// Maximum serialized bytes retained for offline delivery.
    #[serde(default = "default_max_buffer_bytes")]
    pub max_buffer_bytes: usize,
    /// Optional directory for CRC32-verified disk spillover WAL persistence across restarts.
    #[serde(default)]
    pub buffer_dir: Option<PathBuf>,
}

impl Default for ClusterLinkConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            remote_cluster_name: None,
            remote_addr: String::new(),
            topics: Vec::new(),
            client_id: String::new(),
            username: None,
            password: None,
            tls: None,
            reconnect_ms: DEFAULT_RECONNECT_MS,
            clean_start: false,
            session_expiry_interval: DEFAULT_SESSION_EXPIRY_INTERVAL,
            max_buffer_messages: DEFAULT_MAX_BUFFER_MESSAGES,
            max_buffer_bytes: DEFAULT_MAX_BUFFER_BYTES,
            buffer_dir: None,
        }
    }
}

impl ClusterLinkConfig {
    pub(super) fn target_cluster(&self) -> &str {
        self.remote_cluster_name.as_deref().unwrap_or(&self.name)
    }

    /// Validate required fields before registering or starting a Cluster Link.
    pub fn validate(&self) -> Result<(), ClusterError> {
        if self.name.trim().is_empty() {
            return Err(ClusterError::InvalidConfig(
                "cluster link name cannot be empty".to_string(),
            ));
        }
        if self.name.contains(',') {
            return Err(ClusterError::InvalidConfig(
                "cluster link name cannot contain ','".to_string(),
            ));
        }
        if self.target_cluster().trim().is_empty() || self.target_cluster().contains(',') {
            return Err(ClusterError::InvalidConfig(
                "invalid remote cluster name".into(),
            ));
        }
        if self.remote_addr.trim().is_empty() {
            return Err(ClusterError::InvalidConfig(
                "cluster link remote_addr cannot be empty".to_string(),
            ));
        }
        if self.client_id.trim().is_empty() {
            return Err(ClusterError::InvalidConfig(
                "cluster link client_id cannot be empty".to_string(),
            ));
        }
        Ok(())
    }
}

/// Lock-free atomic metrics tracked per active Cluster Link.
#[derive(Debug, Default)]
pub struct ClusterLinkMetrics {
    /// Total messages successfully flushed to the remote cluster.
    pub sent: AtomicU64,
    /// Total remote messages delivered into the local cluster.
    pub received: AtomicU64,
    /// Total outbound messages dropped because the bounded buffer reached capacity.
    pub dropped: AtomicU64,
    /// Total messages suppressed by origin/hop loop prevention.
    pub loop_prevented: AtomicU64,
    /// Current connection state of the link's MQTT 5.0 session.
    pub connected: AtomicBool,
}

impl ClusterLinkMetrics {
    /// Capture a point-in-time serializable metrics snapshot.
    pub fn snapshot(&self, buffered: usize) -> ClusterLinkMetricsView {
        ClusterLinkMetricsView {
            sent: self.sent.load(Ordering::Relaxed),
            received: self.received.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            connected: self.connected.load(Ordering::Acquire),
            loop_prevented: self.loop_prevented.load(Ordering::Relaxed),
            buffered: buffered as u64,
        }
    }
}

/// Public serializable metrics view for a single Cluster Link.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterLinkMetricsView {
    /// Total messages successfully forwarded to the remote cluster.
    pub sent: u64,
    /// Total messages received from the remote cluster and delivered locally.
    pub received: u64,
    /// Total outbound messages dropped due to bounded queue backpressure or serialization failure.
    pub dropped: u64,
    /// Whether the link currently holds an active MQTT 5.0 session with the remote cluster.
    pub connected: bool,
    /// Total inbound or outbound messages suppressed by hop/origin loop prevention.
    #[serde(default)]
    pub loop_prevented: u64,
    /// Number of outbound messages currently buffered awaiting transmission or reconnect drain.
    #[serde(default)]
    pub buffered: u64,
}

/// Combined configuration and live metrics status view for a registered Cluster Link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterLinkView {
    /// Link configuration (with password redacted for API/status safety).
    pub config: ClusterLinkConfig,
    /// Live transport and loop-prevention counters.
    pub metrics: ClusterLinkMetricsView,
}

impl ClusterLinkView {
    /// Build a redacted status view from raw configuration and live metrics.
    pub fn from_parts(mut config: ClusterLinkConfig, metrics: ClusterLinkMetricsView) -> Self {
        if config.password.is_some() {
            config.password = Some("******".to_string());
        }
        Self { config, metrics }
    }
}

/// Match `topic` against a configured Cluster Link topic pattern.
///
/// Supports both standard MQTT topic filters (`+`, `#`, exact) and trailing-slash prefixes
/// (e.g. `"factory/eu/"` matches `"factory/eu/sensor1"`).
pub fn topic_matches_link_pattern(pattern: &str, topic: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if pattern.ends_with('/') {
        return topic.starts_with(pattern);
    }
    topic_matches(topic, pattern)
}

/// Returns `true` if `topic` matches any configured pattern in `patterns`.
pub fn topic_matches_any(patterns: &[String], topic: &str) -> bool {
    patterns
        .iter()
        .any(|pat| topic_matches_link_pattern(pat, topic))
}

// Use the larger count across legacy lists and explicit counters. Never let a
// duplicate or malformed property reset a message's remaining traversal budget.
fn hop_count(msg: &ForwardedMessage) -> usize {
    let mut visited = 0;
    let mut count = 0;
    for (key, value) in &msg.user_properties {
        match key.as_str() {
            CLUSTER_HOPS_PROP => visited += value.split(',').filter(|s| !s.is_empty()).count(),
            CLUSTER_HOP_COUNT_PROP => {
                count = count.max(value.parse().unwrap_or(DEFAULT_MAX_CLUSTER_HOPS))
            }
            _ => {}
        }
    }
    count.max(visited)
}

/// Returns `true` if forwarding `msg` to `target_cluster` would create a routing loop.
pub fn would_loop_to_target(msg: &ForwardedMessage, target_cluster: &str) -> bool {
    hop_count(msg) >= DEFAULT_MAX_CLUSTER_HOPS
        || msg.user_properties.iter().any(|(k, v)| {
            (k == ORIGIN_CLUSTER_PROP && v == target_cluster)
                || (k == CLUSTER_HOPS_PROP && v.split(',').any(|hop| hop.trim() == target_cluster))
        })
}

/// Returns `true` if an inbound message from a remote link originated from or already visited `local_cluster`.
pub fn is_inbound_loop(msg: &ForwardedMessage, local_cluster: &str) -> bool {
    would_loop_to_target(msg, local_cluster)
}

/// Stamp `ORIGIN_CLUSTER_PROP` (if absent) and append `cluster_name` to `CLUSTER_HOPS_PROP`.
pub fn stamp_cluster_hop(msg: &mut ForwardedMessage, cluster_name: &str) {
    let count = hop_count(msg).saturating_add(1);
    msg.user_properties
        .retain(|(k, _)| k != CLUSTER_HOP_COUNT_PROP);
    msg.user_properties
        .push((CLUSTER_HOP_COUNT_PROP.into(), count.to_string()));
    let has_origin = msg
        .user_properties
        .iter()
        .any(|(k, _)| k == ORIGIN_CLUSTER_PROP);
    if !has_origin {
        msg.user_properties
            .push((ORIGIN_CLUSTER_PROP.to_string(), cluster_name.to_string()));
    }

    if let Some((_, hops)) = msg
        .user_properties
        .iter_mut()
        .find(|(k, _)| k == CLUSTER_HOPS_PROP)
    {
        let already = hops.split(',').any(|h| h == cluster_name);
        if !already {
            if !hops.is_empty() {
                hops.push(',');
            }
            hops.push_str(cluster_name);
        }
    } else {
        msg.user_properties
            .push((CLUSTER_HOPS_PROP.to_string(), cluster_name.to_string()));
    }
}

/// Compute the next exponential reconnect backoff delay in milliseconds, capped at [`MAX_RECONNECT_BACKOFF_MS`].
#[inline]
pub fn next_backoff_ms(current_ms: u64, base_ms: u64) -> u64 {
    let floor = base_ms.clamp(50, MAX_RECONNECT_BACKOFF_MS);
    let doubled = current_ms.max(floor).saturating_mul(2);
    doubled.min(MAX_RECONNECT_BACKOFF_MS)
}
