//! Health probes (`/healthz`, `/readyz`), broker status, live monitor rates, and Prometheus `/metrics`.

use crate::api::api_error;
use crate::state::MgmtState;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_core::Broker;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Always returns `200 OK` as long as the HTTP management loop is alive (`GET /healthz`).
pub async fn healthz(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "node": state.broker.cluster.config.node_id,
            "uptime_secs": state.broker.uptime_secs(),
        })),
    )
}

/// Returns `200 OK` when ready to serve MQTT traffic, or `503 Service Unavailable` when draining,
/// evicting sessions, not accepting connections, or actively shedding under overload (`GET /readyz`).
pub async fn readyz(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    let broker = &state.broker;
    let draining = state.is_draining();
    let shutting_down = broker.is_shutting_down();
    let accepting = broker.is_accepting();
    let evicting = broker.cluster.eviction.is_evicting();
    let overloaded = broker.security.overload.is_overloaded();
    let ready = broker.is_ready() && !draining;

    if !ready {
        let reason = if draining || shutting_down {
            "broker is draining for shutdown"
        } else if !accepting {
            "broker listeners are not accepting new connections"
        } else if evicting {
            "node is evicting sessions"
        } else if overloaded {
            "overload protection shedding active"
        } else {
            "broker is not ready"
        };
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "not_ready",
                "reason": reason,
                "accepting": accepting,
                "shutting_down": shutting_down,
                "draining": draining,
                "evicting": evicting,
                "overloaded": overloaded,
                "node": broker.cluster.config.node_id,
            })),
        )
    } else {
        (
            StatusCode::OK,
            Json(json!({
                "status": "ready",
                "node": broker.cluster.config.node_id,
                "role": broker.cluster.config.role.as_str(),
                "uptime_secs": broker.uptime_secs(),
                "connections": broker.metrics.connections_active.load(Ordering::Relaxed),
            })),
        )
    }
}

/// Return node identity, role, uptime, peer count, and readiness status (`GET /api/v5/status`).
pub async fn get_status(State(state): State<Arc<MgmtState>>) -> Json<Value> {
    let broker = &state.broker;
    Json(json!({
        "node": broker.cluster.config.node_id,
        "role": broker.cluster.config.role.as_str(),
        "version": env!("CARGO_PKG_VERSION"),
        "profile": crate::compiled_profile(),
        "features": crate::compiled_features(),
        "status": "running",
        "uptime_secs": broker.uptime_secs(),
        "cluster_peers": broker.cluster.connected_peer_count(),
        "auth_enforced": state.auth.is_enforced(),
        "sso_enabled": state.sso.config_view().enabled,
        "saml_enabled": state.saml.is_enabled(),
        "ldap_sso_enabled": state.ldap_sso.is_enabled(),
        "ready": broker.is_ready() && !state.is_draining(),
    }))
}

/// Return cumulative broker packet, byte, message, and AuthN/AuthZ counters (`GET /api/v5/metrics`).
pub async fn get_metrics(State(state): State<Arc<MgmtState>>) -> Json<Value> {
    let broker = &state.broker;
    let snap = broker.metrics.snapshot();
    Json(json!({
        "messages.received": snap.messages_received,
        "messages.sent": snap.messages_sent,
        "messages.dropped": snap.messages_dropped,
        "messages.mqueue.dropped": snap.messages_mqueue_dropped,
        "clients.force_shutdown": snap.clients_force_shutdown,
        "messages.qos0.received": snap.messages_qos0_received,
        "messages.qos1.received": snap.messages_qos1_received,
        "messages.qos2.received": snap.messages_qos2_received,
        "packets.received": snap.packets_received,
        "packets.sent": snap.packets_sent,
        "bytes.received": snap.bytes_received,
        "bytes.sent": snap.bytes_sent,
        "client.auth.success": broker.security.auth_success_cnt.load(Ordering::Relaxed),
        "client.auth.failed": broker.security.auth_failed_cnt.load(Ordering::Relaxed),
        "client.acl.deny": broker.security.acl_denied_cnt.load(Ordering::Relaxed),
    }))
}

/// Return live broker connection, session, subscription, and subsystem gauges (`GET /api/v5/stats`).
pub async fn get_stats(State(state): State<Arc<MgmtState>>) -> Json<Value> {
    let broker = &state.broker;
    let snap = broker.metrics.snapshot();
    Json(json!({
        "connections.count": snap.connections_active,
        "connections.max": snap.connections_max,
        "sessions.count": snap.sessions_active,
        "sessions.persistent": snap.sessions_persistent,
        "subscriptions.count": snap.subscriptions_active,
        "retained.count": snap.retained_count,
        "delayed.count": broker.delayed.len(),
        "alarms.active": broker.security.alarms.active_count(),
        "exhook.servers": state.exhook.list_servers().len(),
        "bridges.count": broker.bridges.list().len(),
        "gateways.connections": broker.gateways.total_active_connections(),
        "connections_active": snap.connections_active,
        "messages_received": snap.messages_received,
        "messages_sent": snap.messages_sent,
        "messages_dropped": snap.messages_dropped,
    }))
}

/// Return live 1-second throughput & connection monitor matching EMQX v5 `GET /api/v5/monitor_current`.
pub async fn get_monitor_current(State(state): State<Arc<MgmtState>>) -> Json<Value> {
    let broker = &state.broker;
    let snap = broker.metrics.snapshot();
    let rates = state.sample_rates();
    let routes_count = broker.cluster.routes.len();
    Json(json!({
        "node": broker.cluster.config.node_id,
        "connections": snap.connections_active,
        "live_connections": snap.connections_active,
        "sessions": snap.sessions_active,
        "subscriptions": snap.subscriptions_active,
        "topics": routes_count,
        "retained": snap.retained_count,
        "delayed": broker.delayed.len(),
        "received_msg_rate": rates.received_msg_rate,
        "sent_msg_rate": rates.sent_msg_rate,
        "dropped_msg_rate": rates.dropped_msg_rate,
        "bytes_received_rate": rates.bytes_received_rate,
        "bytes_sent_rate": rates.bytes_sent_rate,
        "messages_received_total": snap.messages_received,
        "messages_sent_total": snap.messages_sent,
        "messages_dropped_total": snap.messages_dropped,
        "overloaded": broker.security.overload.is_overloaded(),
        "alarms_active": broker.security.alarms.active_count(),
    }))
}

/// Query parameters for `GET /api/v5/metrics/history`.
#[derive(Debug, Default, Deserialize)]
pub struct MetricsHistoryQuery {
    /// Requested rolling lookback window (`15m`, `1h`, `6h`, or `24h`; defaults to `15m`).
    pub window: Option<String>,
}

/// Return historical 5-second throughput and connection samples (`GET /api/v5/metrics/history`).
pub async fn get_metrics_history(
    State(state): State<Arc<MgmtState>>,
    Query(q): Query<MetricsHistoryQuery>,
) -> impl IntoResponse {
    let raw = q
        .window
        .as_deref()
        .unwrap_or("15m")
        .trim()
        .to_ascii_lowercase();
    let (label, window_secs) = match raw.as_str() {
        "" | "15m" => ("15m", 900_u64),
        "5m" => ("5m", 300_u64),
        "30m" => ("30m", 1_800_u64),
        "1h" => ("1h", 3_600_u64),
        "6h" => ("6h", 21_600_u64),
        "12h" => ("12h", 43_200_u64),
        "24h" => ("24h", 86_400_u64),
        other => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "INVALID_WINDOW",
                format!("Unsupported window '{other}'; expected one of 15m, 1h, 6h, 24h"),
            );
        }
    };
    let points = state.metrics_history(window_secs);
    (
        StatusCode::OK,
        Json(json!({
            "window": label,
            "interval_secs": 5,
            "count": points.len(),
            "points": points,
        })),
    )
}

fn push_prom_metric(
    out: &mut String,
    name: &str,
    kind: &str,
    help: &str,
    node: &str,
    val: impl std::fmt::Display,
) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
    let _ = writeln!(out, "{name}{{node=\"{node}\"}} {val}");
}

fn append_broker_prometheus_metrics(out: &mut String, broker: &Broker, node: &str) {
    let snap = broker.metrics.snapshot();
    let series: [(&str, &str, &str, u64); 15] = [
        (
            "emqx_connections_count",
            "gauge",
            "Active MQTT connections",
            snap.connections_active,
        ),
        (
            "emqx_sessions_count",
            "gauge",
            "Active MQTT sessions",
            snap.sessions_active,
        ),
        (
            "emqx_subscriptions_count",
            "gauge",
            "Active subscriptions",
            snap.subscriptions_active,
        ),
        (
            "emqx_retained_count",
            "gauge",
            "Stored retained messages",
            snap.retained_count,
        ),
        (
            "emqx_delayed_count",
            "gauge",
            "Pending delayed messages",
            broker.delayed.len() as u64,
        ),
        (
            "emqx_messages_received_total",
            "counter",
            "Total inbound MQTT messages",
            snap.messages_received,
        ),
        (
            "emqx_messages_sent_total",
            "counter",
            "Total outbound MQTT messages",
            snap.messages_sent,
        ),
        (
            "emqx_messages_dropped_total",
            "counter",
            "Total dropped MQTT messages",
            snap.messages_dropped,
        ),
        (
            "emqx_messages_qos0_received_total",
            "counter",
            "Total QoS 0 inbound messages",
            snap.messages_qos0_received,
        ),
        (
            "emqx_messages_qos1_received_total",
            "counter",
            "Total QoS 1 inbound messages",
            snap.messages_qos1_received,
        ),
        (
            "emqx_messages_qos2_received_total",
            "counter",
            "Total QoS 2 inbound messages",
            snap.messages_qos2_received,
        ),
        (
            "emqx_bytes_received_total",
            "counter",
            "Total inbound bytes",
            snap.bytes_received,
        ),
        (
            "emqx_bytes_sent_total",
            "counter",
            "Total outbound bytes",
            snap.bytes_sent,
        ),
        (
            "emqx_messages_mqueue_dropped_total",
            "counter",
            "Messages dropped due to full mqueue",
            snap.messages_mqueue_dropped,
        ),
        (
            "emqx_clients_force_shutdown_total",
            "counter",
            "Slow consumers disconnected by force_shutdown",
            snap.clients_force_shutdown,
        ),
    ];
    for (name, kind, help, val) in series {
        push_prom_metric(out, name, kind, help, node, val);
    }
}

fn append_security_prometheus_metrics(out: &mut String, broker: &Broker, node: &str) {
    let slow_max_ms = broker
        .security
        .slow_subs
        .top_k(Some(1))
        .first()
        .map(|s| s.max_timespan_ms)
        .unwrap_or(0);
    let series: [(&str, &str, &str, u64); 6] = [
        (
            "emqx_client_auth_success_total",
            "counter",
            "Total successful client authentications",
            broker.security.auth_success_cnt.load(Ordering::Relaxed),
        ),
        (
            "emqx_client_auth_failed_total",
            "counter",
            "Total failed client authentications",
            broker.security.auth_failed_cnt.load(Ordering::Relaxed),
        ),
        (
            "emqx_client_acl_deny_total",
            "counter",
            "Total ACL denied publish/subscribe requests",
            broker.security.acl_denied_cnt.load(Ordering::Relaxed),
        ),
        (
            "emqx_alarms_active",
            "gauge",
            "Number of active broker alarms",
            broker.security.alarms.active_count() as u64,
        ),
        (
            "emqx_overload_active",
            "gauge",
            "Whether overload shedding is active (1 or 0)",
            u64::from(broker.security.overload.is_overloaded()),
        ),
        (
            "emqx_slow_subs_max_latency_ms",
            "gauge",
            "Peak slow subscriber delivery latency in ms",
            slow_max_ms,
        ),
    ];
    for (name, kind, help, val) in series {
        push_prom_metric(out, name, kind, help, node, val);
    }
}

fn append_cluster_and_storage_prometheus_metrics(out: &mut String, broker: &Broker, node: &str) {
    let cluster_status = broker.cluster.cluster_status();
    let raft_term = cluster_status.raft.as_ref().map(|r| r.term).unwrap_or(0);
    let raft_leader = u64::from(broker.cluster.is_raft_leader());
    let fwd_sent = cluster_status.transport.qos0_enqueued + cluster_status.transport.qos12_enqueued;
    let fwd_dropped =
        cluster_status.transport.qos0_dropped + cluster_status.transport.qos12_overflow_dropped;
    let open_circuits = broker
        .bridges
        .list()
        .iter()
        .filter(|b| b.circuit_state.eq_ignore_ascii_case("open"))
        .count() as u64;
    let disk_bytes = broker
        .storage_stats()
        .map(|st| st.disk_used_bytes)
        .unwrap_or(0);

    let series: [(&str, &str, &str, u64); 7] = [
        (
            "emqx_cluster_peers_count",
            "gauge",
            "Connected cluster peer nodes",
            broker.cluster.connected_peer_count() as u64,
        ),
        (
            "emqx_cluster_raft_term",
            "gauge",
            "Current Raft consensus term",
            raft_term,
        ),
        (
            "emqx_cluster_raft_is_leader",
            "gauge",
            "Whether this node is Raft leader (1 or 0)",
            raft_leader,
        ),
        (
            "emqx_cluster_forward_sent_total",
            "counter",
            "Cross-node forwarded messages enqueued",
            fwd_sent,
        ),
        (
            "emqx_cluster_forward_dropped_total",
            "counter",
            "Cross-node forwarded messages dropped",
            fwd_dropped,
        ),
        (
            "emqx_bridges_circuit_open",
            "gauge",
            "Number of data bridges with open circuit breaker",
            open_circuits,
        ),
        (
            "emqx_storage_disk_bytes",
            "gauge",
            "Durable storage WAL and stream bytes on disk",
            disk_bytes,
        ),
    ];
    for (name, kind, help, val) in series {
        push_prom_metric(out, name, kind, help, node, val);
    }
}

/// Export Prometheus text exposition format metrics (`GET /metrics` and `/api/v5/prometheus/stats`).
pub async fn get_prometheus(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    let broker = &state.broker;
    let node = broker
        .cluster
        .config
        .node_id
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let mut body = String::with_capacity(4096);
    append_broker_prometheus_metrics(&mut body, broker, &node);
    append_security_prometheus_metrics(&mut body, broker, &node);
    append_cluster_and_storage_prometheus_metrics(&mut body, broker, &node);
    body.push_str(
        &crate::api::enterprise_telemetry::format_enterprise_prometheus_metrics(broker, &node),
    );
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
}
