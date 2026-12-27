//! Lock-free atomic broker metrics mirroring `emqx_metrics` and `emqx_stats`.

use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};

/// Lock-free atomic broker metrics mirroring `emqx_metrics` & `emqx_stats`.
#[derive(Default)]
pub struct BrokerMetrics {
    /// Currently open client connections.
    pub connections_active: AtomicU64,
    /// High-water mark of concurrent active connections.
    pub connections_max: AtomicU64,
    /// Lifetime cumulative accepted client connections.
    pub connections_total: AtomicU64,
    /// Currently active sessions (online + parked persistent).
    pub sessions_active: AtomicU64,
    /// Currently parked offline persistent sessions.
    pub sessions_persistent: AtomicU64,
    /// Active topic filter subscriptions across all sessions.
    pub subscriptions_active: AtomicU64,
    /// Number of retained messages stored on this node.
    pub retained_count: AtomicU64,
    /// Total MQTT PUBLISH messages received.
    pub messages_received: AtomicU64,
    /// Total MQTT PUBLISH messages sent to subscribers.
    pub messages_sent: AtomicU64,
    /// Total MQTT messages dropped (expired, queue full, rate limited, validation).
    pub messages_dropped: AtomicU64,
    /// Total outbound messages dropped specifically due to per-session `mqueue` / backlog limits.
    pub messages_mqueue_dropped: AtomicU64,
    /// Total stalled client connections terminated by `force_shutdown`.
    pub clients_force_shutdown: AtomicU64,
    /// Total QoS 0 PUBLISH messages received.
    pub messages_qos0_received: AtomicU64,
    /// Total QoS 1 PUBLISH messages received.
    pub messages_qos1_received: AtomicU64,
    /// Total QoS 2 PUBLISH messages received.
    pub messages_qos2_received: AtomicU64,
    /// Total MQTT control packets decoded from clients.
    pub packets_received: AtomicU64,
    /// Total MQTT control packets encoded to clients.
    pub packets_sent: AtomicU64,
    /// Total inbound transport bytes read.
    pub bytes_received: AtomicU64,
    /// Total outbound transport bytes written.
    pub bytes_sent: AtomicU64,
}

/// Serializable point-in-time copy of [`BrokerMetrics`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct MetricsSnapshot {
    /// Currently open client connections.
    pub connections_active: u64,
    /// High-water mark of concurrent active connections.
    pub connections_max: u64,
    /// Lifetime cumulative accepted client connections.
    pub connections_total: u64,
    /// Currently active sessions (online + parked persistent).
    pub sessions_active: u64,
    /// Currently parked offline persistent sessions.
    pub sessions_persistent: u64,
    /// Active topic filter subscriptions across all sessions.
    pub subscriptions_active: u64,
    /// Number of retained messages stored on this node.
    pub retained_count: u64,
    /// Total MQTT PUBLISH messages received.
    pub messages_received: u64,
    /// Total MQTT PUBLISH messages sent to subscribers.
    pub messages_sent: u64,
    /// Total MQTT messages dropped.
    pub messages_dropped: u64,
    /// Total outbound messages dropped due to `mqueue` / backlog limits.
    pub messages_mqueue_dropped: u64,
    /// Total stalled client connections terminated by `force_shutdown`.
    pub clients_force_shutdown: u64,
    /// Total QoS 0 PUBLISH messages received.
    pub messages_qos0_received: u64,
    /// Total QoS 1 PUBLISH messages received.
    pub messages_qos1_received: u64,
    /// Total QoS 2 PUBLISH messages received.
    pub messages_qos2_received: u64,
    /// Total MQTT control packets decoded from clients.
    pub packets_received: u64,
    /// Total MQTT control packets encoded to clients.
    pub packets_sent: u64,
    /// Total inbound transport bytes read.
    pub bytes_received: u64,
    /// Total outbound transport bytes written.
    pub bytes_sent: u64,
}

impl BrokerMetrics {
    /// Increment active and cumulative connection counters and update peak concurrency.
    #[inline]
    pub fn on_connect(&self) {
        let active = self.connections_active.fetch_add(1, Ordering::Relaxed) + 1;
        self.connections_total.fetch_add(1, Ordering::Relaxed);
        self.connections_max.fetch_max(active, Ordering::Relaxed);
    }

    /// Decrement the active connection counter on disconnect.
    #[inline]
    pub fn on_disconnect(&self) {
        self.connections_active.fetch_sub(1, Ordering::Relaxed);
    }

    /// Capture a relaxed point-in-time [`MetricsSnapshot`] for REST, Prometheus, or OTLP export.
    #[inline]
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            connections_active: self.connections_active.load(Ordering::Relaxed),
            connections_max: self.connections_max.load(Ordering::Relaxed),
            connections_total: self.connections_total.load(Ordering::Relaxed),
            sessions_active: self.sessions_active.load(Ordering::Relaxed),
            sessions_persistent: self.sessions_persistent.load(Ordering::Relaxed),
            subscriptions_active: self.subscriptions_active.load(Ordering::Relaxed),
            retained_count: self.retained_count.load(Ordering::Relaxed),
            messages_received: self.messages_received.load(Ordering::Relaxed),
            messages_sent: self.messages_sent.load(Ordering::Relaxed),
            messages_dropped: self.messages_dropped.load(Ordering::Relaxed),
            messages_mqueue_dropped: self.messages_mqueue_dropped.load(Ordering::Relaxed),
            clients_force_shutdown: self.clients_force_shutdown.load(Ordering::Relaxed),
            messages_qos0_received: self.messages_qos0_received.load(Ordering::Relaxed),
            messages_qos1_received: self.messages_qos1_received.load(Ordering::Relaxed),
            messages_qos2_received: self.messages_qos2_received.load(Ordering::Relaxed),
            packets_received: self.packets_received.load(Ordering::Relaxed),
            packets_sent: self.packets_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
        }
    }
}
