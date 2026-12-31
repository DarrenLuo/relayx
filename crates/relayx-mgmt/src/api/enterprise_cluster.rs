//! Phase 4 Enterprise Cluster REST handlers:
//! - Multi-Cluster Links (`/api/v5/cluster/links`)
//! - Automatic Connection Rebalance (`/api/v5/load_rebalance/{status,start,stop}` + `/api/v5/rebalance/*`)
//! - Dynamic Raft §6 Voter Membership (`/api/v5/cluster/raft/voters`).

use crate::api::{api_error, paginated_json, percent_decode, run_lifecycle, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_cluster::{
    ClusterError, ClusterLinkConfig, ClusterLinkView, ClusterTlsConfig, RebalanceConfig,
    DEFAULT_RECONNECT_MS,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Request body for `POST /api/v5/cluster/links` and `PUT /api/v5/cluster/links/{name}`.
#[derive(Debug, Deserialize)]
pub struct UpsertClusterLinkReq {
    /// Unique link identifier (optional on `PUT` where path `{name}` takes precedence).
    #[serde(default)]
    pub name: String,
    /// Logical remote cluster identity for loop detection (defaults to the link name).
    #[serde(default)]
    pub remote_cluster_name: Option<String>,
    /// Remote cluster MQTT 5.0 TCP/TLS address (`host:port`).
    pub remote_addr: String,
    /// Topic filters or prefixes forwarded across this link.
    #[serde(default)]
    pub topics: Vec<String>,
    /// MQTT 5.0 client identifier (defaults to `link-<name>` when omitted).
    #[serde(default)]
    pub client_id: Option<String>,
    /// Optional MQTT authentication username.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional MQTT authentication password.
    #[serde(default)]
    pub password: Option<String>,
    /// Optional TLS/mTLS configuration for encrypted WAN transport.
    #[serde(default)]
    pub tls: Option<ClusterTlsConfig>,
    /// Base reconnect backoff in milliseconds (default `1000`).
    #[serde(default = "default_link_reconnect_ms")]
    pub reconnect_ms: u64,
    /// MQTT 5.0 `clean_start` flag (default `false` for session resumption across reconnects).
    #[serde(default)]
    pub clean_start: Option<bool>,
    /// MQTT 5.0 Session Expiry Interval in seconds (default `3600`).
    #[serde(default)]
    pub session_expiry_interval: Option<u32>,
    /// Maximum messages buffered while disconnected (default `10_000`).
    #[serde(default)]
    pub max_buffer_messages: Option<usize>,
    /// Maximum serialized bytes buffered while disconnected (default 64 MiB).
    #[serde(default)]
    pub max_buffer_bytes: Option<usize>,
    /// Optional directory for CRC32-verified disk WAL spill buffer.
    #[serde(default)]
    pub buffer_dir: Option<std::path::PathBuf>,
}

fn default_link_reconnect_ms() -> u64 {
    DEFAULT_RECONNECT_MS
}

impl UpsertClusterLinkReq {
    fn into_config(self, forced_name: Option<String>) -> ClusterLinkConfig {
        let name = forced_name.unwrap_or(self.name);
        let client_id = self
            .client_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("link-{}", name));
        let defaults = ClusterLinkConfig::default();
        ClusterLinkConfig {
            name,
            remote_cluster_name: self.remote_cluster_name,
            remote_addr: self.remote_addr,
            topics: self.topics,
            client_id,
            username: self.username,
            password: self.password,
            tls: self.tls,
            reconnect_ms: self.reconnect_ms,
            clean_start: self.clean_start.unwrap_or(defaults.clean_start),
            session_expiry_interval: self
                .session_expiry_interval
                .unwrap_or(defaults.session_expiry_interval),
            max_buffer_messages: self
                .max_buffer_messages
                .unwrap_or(defaults.max_buffer_messages),
            max_buffer_bytes: self.max_buffer_bytes.unwrap_or(defaults.max_buffer_bytes),
            buffer_dir: self.buffer_dir.or(defaults.buffer_dir),
        }
    }
}

fn link_view_to_json(v: ClusterLinkView) -> Value {
    json!({
        "name": v.config.name,
        "remote_addr": v.config.remote_addr,
        "topics": v.config.topics,
        "client_id": v.config.client_id,
        "connected": v.metrics.connected,
        "sent": v.metrics.sent,
        "received": v.metrics.received,
        "dropped": v.metrics.dropped,
        "buffered": v.metrics.buffered,
        "loop_prevented": v.metrics.loop_prevented,
        "config": v.config,
        "metrics": v.metrics,
    })
}

fn map_cluster_error(err: ClusterError) -> (StatusCode, Json<Value>) {
    match err {
        ClusterError::LinkAlreadyExists(n) => api_error(
            StatusCode::CONFLICT,
            "ALREADY_EXISTS",
            format!("Cluster link '{}' already exists", n),
        ),
        ClusterError::LinkNotFound(n) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Cluster link '{}' not found", n),
        ),
        ClusterError::RebalanceBusy => api_error(
            StatusCode::CONFLICT,
            "REBALANCE_BUSY",
            "Rebalance already in progress",
        ),
        ClusterError::ConfChangeInProgress { pending_index } => api_error(
            StatusCode::CONFLICT,
            "CONF_CHANGE_IN_PROGRESS",
            format!(
                "Overlapping Raft membership change in progress at index {}",
                pending_index
            ),
        ),
        ClusterError::NotLeader { leader_hint } => api_error(
            StatusCode::CONFLICT,
            "NOT_LEADER",
            format!("Node is not the Raft leader (hint: {:?})", leader_hint),
        ),
        ClusterError::NotCoreNode | ClusterError::InvalidConfig(_) => {
            api_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", err.to_string())
        }
        ClusterError::Timeout(_) => {
            api_error(StatusCode::GATEWAY_TIMEOUT, "TIMEOUT", err.to_string())
        }
        other => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CLUSTER_ERROR",
            other.to_string(),
        ),
    }
}

/// `GET /api/v5/cluster/links`: list all configured Multi-Cluster Links with live metrics.
pub async fn list_cluster_links(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let items: Vec<Value> = state
        .broker
        .list_cluster_links()
        .into_iter()
        .map(link_view_to_json)
        .collect();
    Json(paginated_json(items, p.page, p.limit))
}

/// `GET /api/v5/cluster/links/{name}`: fetch a single Multi-Cluster Link and its metrics.
pub async fn get_cluster_link(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let found = state
        .broker
        .list_cluster_links()
        .into_iter()
        .find(|l| l.config.name == name);
    match found {
        Some(v) => (StatusCode::OK, Json(link_view_to_json(v))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Cluster link '{}' not found", name),
        ),
    }
}

/// `POST /api/v5/cluster/links`: register and start a new Multi-Cluster Link.
pub async fn create_cluster_link(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<UpsertClusterLinkReq>,
) -> impl IntoResponse {
    let cfg = req.into_config(None);
    let name = cfg.name.clone();
    let remote = cfg.remote_addr.clone();
    match run_lifecycle(&state.broker, move |broker| broker.add_cluster_link(cfg)).await {
        Ok(Ok(())) => {
            state.record_audit(
                "cluster_link.create",
                &name,
                "ok",
                json!({ "remote_addr": remote }),
            );
            let view = state
                .broker
                .list_cluster_links()
                .into_iter()
                .find(|l| l.config.name == name)
                .map(link_view_to_json)
                .unwrap_or_else(|| json!({ "name": name, "remote_addr": remote }));
            (StatusCode::CREATED, Json(view))
        }
        Ok(Err(err)) => map_cluster_error(err),
        Err(response) => response,
    }
}

/// `PUT /api/v5/cluster/links/{name}`: replace an existing Multi-Cluster Link configuration.
pub async fn update_cluster_link(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<UpsertClusterLinkReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let cfg = req.into_config(Some(name.clone()));
    match run_lifecycle(&state.broker, move |broker| broker.update_cluster_link(cfg)).await {
        Ok(Ok(())) => {
            state.record_audit("cluster_link.update", &name, "ok", json!({}));
            let view = state
                .broker
                .list_cluster_links()
                .into_iter()
                .find(|l| l.config.name == name)
                .map(link_view_to_json)
                .unwrap_or_else(|| json!({ "name": name }));
            (StatusCode::OK, Json(view))
        }
        Ok(Err(err)) => map_cluster_error(err),
        Err(response) => response,
    }
}

/// `DELETE /api/v5/cluster/links/{name}`: stop and remove a Multi-Cluster Link.
pub async fn delete_cluster_link(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let target = name.clone();
    match run_lifecycle(&state.broker, move |broker| {
        broker.remove_cluster_link(&target)
    })
    .await
    {
        Ok(Ok(())) => {
            state.record_audit("cluster_link.delete", &name, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Ok(Err(err)) => map_cluster_error(err),
        Err(response) => response,
    }
}

/// `GET /api/v5/cluster/links/{name}/metrics`: fetch traffic counters for a single link.
pub async fn get_cluster_link_metrics(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.cluster_link_metrics(&name) {
        Some(m) => (StatusCode::OK, Json(json!(m))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Cluster link '{}' not found", name),
        ),
    }
}

// ---------------------------------------------------------------------------
// Automatic Connection Rebalance (`/api/v5/load_rebalance/*` & `/api/v5/rebalance/*`)
// ---------------------------------------------------------------------------

/// `GET /api/v5/load_rebalance/status` (and `/api/v5/rebalance`): live rebalance status snapshot.
pub async fn get_rebalance_status(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    (StatusCode::OK, Json(json!(state.broker.rebalance_status())))
}

/// `POST /api/v5/load_rebalance/start` (and `/api/v5/rebalance/start`): execute connection rebalance.
pub async fn start_rebalance(
    State(state): State<Arc<MgmtState>>,
    req: Option<Json<RebalanceConfig>>,
) -> impl IntoResponse {
    let cfg = req.map(|Json(c)| c).unwrap_or_default();
    match state.broker.start_rebalance(cfg).await {
        Ok(status) => {
            state.record_audit(
                "rebalance.start",
                &state.broker.cluster.config.node_id,
                "ok",
                json!({ "phase": status.phase }),
            );
            (StatusCode::OK, Json(json!(status)))
        }
        Err(err) => map_cluster_error(err),
    }
}

/// `POST /api/v5/load_rebalance/stop` (and `/api/v5/rebalance/stop`): cancel active rebalance.
pub async fn stop_rebalance(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    state.broker.stop_rebalance();
    let status = state.broker.rebalance_status();
    state.record_audit(
        "rebalance.stop",
        &state.broker.cluster.config.node_id,
        "ok",
        json!({ "phase": status.phase }),
    );
    (StatusCode::OK, Json(json!(status)))
}

// ---------------------------------------------------------------------------
// Dynamic Raft §6 Voter Membership (`/api/v5/cluster/raft/voters`)
// ---------------------------------------------------------------------------

/// Request body for `POST /api/v5/cluster/raft/voters`.
#[derive(Debug, Deserialize)]
pub struct AddRaftVoterReq {
    /// Core node identifier to add to the Raft voting configuration.
    pub node_id: String,
    /// Inter-node cluster RPC endpoint (`host:port`) of the new Core voter.
    pub cluster_addr: String,
}

/// `POST /api/v5/cluster/raft/voters`: dynamically add a Core voting member via Raft §6.
pub async fn add_raft_voter(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<AddRaftVoterReq>,
) -> impl IntoResponse {
    let node_id = req.node_id.trim().to_string();
    let cluster_addr = req.cluster_addr.trim().to_string();
    if node_id.is_empty() || cluster_addr.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "node_id and cluster_addr are required",
        );
    }
    match state
        .broker
        .add_raft_voter(node_id.clone(), cluster_addr.clone())
        .await
    {
        Ok(index) => {
            state.record_audit(
                "cluster.raft.add_voter",
                &node_id,
                "ok",
                json!({ "cluster_addr": cluster_addr, "index": index }),
            );
            (
                StatusCode::CREATED,
                Json(json!({
                    "node_id": node_id,
                    "cluster_addr": cluster_addr,
                    "index": index,
                })),
            )
        }
        Err(err) => map_cluster_error(err),
    }
}

/// `DELETE /api/v5/cluster/raft/voters/{node_id}`: dynamically remove a Core voting member via Raft §6.
pub async fn remove_raft_voter(
    State(state): State<Arc<MgmtState>>,
    Path(node_id): Path<String>,
) -> impl IntoResponse {
    let node_id = percent_decode(&node_id);
    if node_id.trim().is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "node_id cannot be empty",
        );
    }
    match state.broker.remove_raft_voter(node_id.clone()).await {
        Ok(index) => {
            state.record_audit(
                "cluster.raft.remove_voter",
                &node_id,
                "ok",
                json!({ "index": index }),
            );
            (
                StatusCode::OK,
                Json(json!({
                    "node_id": node_id,
                    "index": index,
                })),
            )
        }
        Err(err) => map_cluster_error(err),
    }
}
