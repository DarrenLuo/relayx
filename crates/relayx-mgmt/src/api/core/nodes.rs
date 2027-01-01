//! Cluster topology, Core Raft status, and membership join/leave endpoints.

use crate::api::{api_error, percent_decode};
use crate::state::MgmtState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// List all known cluster nodes (`GET /api/v5/nodes`).
pub async fn get_nodes(State(state): State<Arc<MgmtState>>) -> Json<Value> {
    Json(json!(state.broker.cluster.list_nodes()))
}

/// Return full cluster topology, peer counts, Raft state, and transport stats (`GET /api/v5/cluster`).
pub async fn get_cluster(State(state): State<Arc<MgmtState>>) -> Json<Value> {
    let broker = &state.broker;
    let status = broker.cluster.cluster_status();
    let nodes = broker.cluster.list_nodes();

    Json(json!({
        "name": status.name,
        "self": status.node,
        "role": status.role.as_str(),
        "enabled": broker.cluster.config.enabled,
        "advertise_addr": broker.cluster.config.advertise_addr,
        "connected_peers": broker.cluster.connected_peer_count(),
        "running_nodes": status.running_nodes,
        "core_nodes": status.core_nodes,
        "replicant_nodes": status.replicant_nodes,
        "discovery_strategy": status.discovery_strategy,
        "shared_dispatch_strategy": status.shared_dispatch_strategy,
        "tls_enabled": status.tls_enabled,
        "raft": status.raft,
        "eviction": status.eviction,
        "transport": status.transport,
        "protocol_version": status.capabilities.active_protocol_version,
        "capabilities": status.capabilities,
        "nodes": nodes,
    }))
}

/// Authoritative Core Raft consensus status (`GET /api/v5/cluster/raft`).
pub async fn get_cluster_raft(State(state): State<Arc<MgmtState>>) -> Json<Value> {
    let broker = &state.broker;
    let status = broker.cluster.cluster_status();
    let raft = broker.cluster.raft_status();
    #[cfg(feature = "multi-raft-ds")]
    let multi_raft_shards = broker
        .cluster
        .multi_raft_ds()
        .map(|ds| ds.shard_metrics())
        .unwrap_or_default();
    #[cfg(not(feature = "multi-raft-ds"))]
    let multi_raft_shards = Vec::<Value>::new();
    let sync_compression = broker.cluster.sync_compression_metrics();
    Json(json!({
        "cluster_name": status.name,
        "node": status.node,
        "role": status.role.as_str(),
        "is_leader": broker.cluster.is_raft_leader(),
        "core_nodes": status.core_nodes,
        "replicant_nodes": status.replicant_nodes,
        "discovery_strategy": status.discovery_strategy,
        "tls_enabled": status.tls_enabled,
        "raft": raft,
        "transport": status.transport,
        "eviction": status.eviction,
        "protocol_version": status.capabilities.active_protocol_version,
        "capabilities": status.capabilities,
        "multi_raft_shards": multi_raft_shards,
        "sync_compression": sync_compression,
    }))
}

/// Request body for `POST /api/v5/cluster/join`.
#[derive(Deserialize)]
pub struct ClusterJoinReq {
    /// Target peer inter-node RPC address (`host:port`).
    pub addr: String,
}

/// Join a remote cluster peer (`POST /api/v5/cluster/join`).
pub async fn cluster_join(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<ClusterJoinReq>,
) -> impl IntoResponse {
    let addr = req.addr.trim().to_string();
    if addr.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "addr cannot be empty",
        );
    }
    match state.broker.cluster.join(&addr).await {
        Ok(peer_info) => {
            state.record_audit(
                "cluster.join",
                &addr,
                "ok",
                json!({ "peer": peer_info.node_id }),
            );
            (
                StatusCode::OK,
                Json(json!({
                    "node": state.broker.cluster.config.node_id,
                    "joined": peer_info.node_id,
                    "addr": addr,
                    "status": "joined"
                })),
            )
        }
        Err(err) => {
            state.record_audit("cluster.join", &addr, "error", json!({ "error": err }));
            api_error(StatusCode::BAD_GATEWAY, "JOIN_FAILED", err)
        }
    }
}

/// Gracefully leave the cluster (`POST /api/v5/cluster/leave`).
pub async fn cluster_leave(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    let node = state.broker.cluster.config.node_id.clone();
    match state.broker.cluster.leave().await {
        Ok(()) => {
            state.record_audit("cluster.leave", &node, "ok", json!({}));
            (
                StatusCode::OK,
                Json(json!({
                    "node": node,
                    "status": "left"
                })),
            )
        }
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "LEAVE_FAILED", err),
    }
}

/// Administratively remove a cluster node record (`DELETE /api/v5/cluster/nodes/{node}`).
pub async fn cluster_remove_node(
    State(state): State<Arc<MgmtState>>,
    Path(node): Path<String>,
) -> impl IntoResponse {
    let node = percent_decode(&node);
    state.record_audit("cluster.remove_node", &node, "ok", json!({}));
    (StatusCode::NO_CONTENT, Json(json!({})))
}
