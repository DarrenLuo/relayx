//! Dynamic runtime listener CRUD, lifecycle control, and TLS certificate hot-reload (`/api/v5/listeners`).

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_core::{ListenerError, ListenerInfo, ListenerPatch, ListenerSpec};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;

fn listener_info_json(info: &ListenerInfo, node: &str) -> Value {
    let mut val = serde_json::to_value(info).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("node".to_string(), json!(node));
        obj.insert("managed".to_string(), json!(true));
    }
    val
}

fn map_listener_error(err: ListenerError) -> (StatusCode, Json<Value>) {
    match err {
        ListenerError::AlreadyExists(_) => {
            api_error(StatusCode::CONFLICT, "ALREADY_EXISTS", err.to_string())
        }
        ListenerError::NotFound(_) => {
            api_error(StatusCode::NOT_FOUND, "NOT_FOUND", err.to_string())
        }
        ListenerError::InvalidConfig(_) => {
            api_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", err.to_string())
        }
        ListenerError::BindFailed { .. }
        | ListenerError::TlsFailed { .. }
        | ListenerError::QuicFailed { .. } => api_error(
            StatusCode::BAD_REQUEST,
            "LISTENER_START_FAILED",
            err.to_string(),
        ),
        ListenerError::BrokerUnavailable => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "BROKER_UNAVAILABLE",
            err.to_string(),
        ),
    }
}

/// Hot-reload TLS/mTLS listener certificates from disk without dropping existing connections.
pub async fn reload_tls_certs(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    match state.broker.reload_tls_certs() {
        Ok(generation) => {
            state.record_audit(
                "listeners.tls.reload",
                "tls",
                "ok",
                json!({ "generation": generation }),
            );
            (
                StatusCode::OK,
                Json(json!({
                    "status": "reloaded",
                    "generation": generation,
                })),
            )
        }
        Err(e) => {
            state.record_audit(
                "listeners.tls.reload",
                "tls",
                "error",
                json!({ "error": e.to_string() }),
            );
            api_error(StatusCode::BAD_REQUEST, "TLS_RELOAD_FAILED", e.to_string())
        }
    }
}

/// List all live managed listeners plus HTTP management and protocol gateway listeners (`GET /api/v5/listeners`).
pub async fn list_listeners(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let node = &state.broker.cluster.config.node_id;
    let managed = state.broker.listeners.list();
    let mut seen = HashSet::with_capacity(managed.len() + 8);
    let mut listeners = Vec::with_capacity(managed.len() + 8);

    for info in managed {
        seen.insert(info.id.clone());
        listeners.push(listener_info_json(&info, node));
    }

    if let Some(addr) = &state.broker.config_snapshot().stats_addr {
        if seen.insert("http:dashboard".to_string()) {
            listeners.push(json!({
                "id": "http:dashboard",
                "name": "dashboard",
                "kind": "http",
                "type": "http",
                "bind": addr,
                "bind_addr": addr,
                "enabled": true,
                "running": true,
                "managed": false,
                "node": node,
            }));
        }
    }

    for gw in state.broker.gateways.list_gateways() {
        let id = format!("gateway:{}", gw.name);
        if !seen.insert(id.clone()) {
            continue;
        }
        let running = matches!(gw.status, relayx_gateway::GatewayStatus::Running);
        let bind = gw.listen_addr.unwrap_or_else(|| "-".to_string());
        listeners.push(json!({
            "id": id,
            "name": gw.name,
            "kind": gw.name,
            "type": gw.name,
            "bind": bind,
            "bind_addr": bind,
            "enabled": running,
            "running": running,
            "current_connections": gw.connections_count,
            "managed": false,
            "node": node,
        }));
    }

    Json(paginated_json(listeners, p.page, p.limit))
}

/// Inspect a single dynamically managed listener (`GET /api/v5/listeners/{id}`).
pub async fn get_listener(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    let node = &state.broker.cluster.config.node_id;
    match state.broker.listeners.get(&id) {
        Some(info) => (StatusCode::OK, Json(listener_info_json(&info, node))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Listener '{}' not found", id),
        ),
    }
}

/// Dynamically create and optionally start a live broker listener (`POST /api/v5/listeners`).
pub async fn create_listener(
    State(state): State<Arc<MgmtState>>,
    Json(spec): Json<ListenerSpec>,
) -> impl IntoResponse {
    let id = spec.id.clone();
    let kind = spec.kind.as_str().to_string();
    let bind_addr = spec.bind_addr.clone();
    match state.broker.listeners.create(spec).await {
        Ok(info) => {
            let node = &state.broker.cluster.config.node_id;
            state.record_audit(
                "listeners.create",
                &id,
                "ok",
                json!({ "kind": kind, "bind": info.bind }),
            );
            (StatusCode::CREATED, Json(listener_info_json(&info, node)))
        }
        Err(err) => {
            state.record_audit(
                "listeners.create",
                &id,
                "error",
                json!({ "kind": kind, "bind_addr": bind_addr, "error": err.to_string() }),
            );
            map_listener_error(err)
        }
    }
}

/// Hot-update limits (`setopts`) or rebind an existing listener (`PUT /api/v5/listeners/{id}`).
pub async fn update_listener(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
    Json(patch): Json<ListenerPatch>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.listeners.update(&id, patch).await {
        Ok(info) => {
            let node = &state.broker.cluster.config.node_id;
            state.record_audit(
                "listeners.update",
                &id,
                "ok",
                json!({
                    "bind": info.bind,
                    "running": info.running,
                    "max_connections": info.max_connections,
                    "max_conn_rate": info.max_conn_rate,
                }),
            );
            (StatusCode::OK, Json(listener_info_json(&info, node)))
        }
        Err(err) => map_listener_error(err),
    }
}

/// Stop and remove a dynamically managed listener (`DELETE /api/v5/listeners/{id}`).
pub async fn delete_listener(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.listeners.delete(&id).await {
        Ok(_) => {
            state.record_audit("listeners.delete", &id, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Err(err) => map_listener_error(err),
    }
}

/// Start a stopped listener (`POST /api/v5/listeners/{id}/start`).
pub async fn start_listener(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.listeners.start(&id).await {
        Ok(info) => {
            let node = &state.broker.cluster.config.node_id;
            state.record_audit("listeners.start", &id, "ok", json!({ "bind": info.bind }));
            (StatusCode::OK, Json(listener_info_json(&info, node)))
        }
        Err(err) => map_listener_error(err),
    }
}

/// Gracefully stop a running listener accept loop (`POST /api/v5/listeners/{id}/stop`).
pub async fn stop_listener(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.listeners.stop(&id).await {
        Ok(info) => {
            let node = &state.broker.cluster.config.node_id;
            state.record_audit("listeners.stop", &id, "ok", json!({}));
            (StatusCode::OK, Json(listener_info_json(&info, node)))
        }
        Err(err) => map_listener_error(err),
    }
}

/// Restart a managed listener (`POST /api/v5/listeners/{id}/restart`).
pub async fn restart_listener(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.listeners.restart(&id).await {
        Ok(info) => {
            let node = &state.broker.cluster.config.node_id;
            state.record_audit("listeners.restart", &id, "ok", json!({ "bind": info.bind }));
            (StatusCode::OK, Json(listener_info_json(&info, node)))
        }
        Err(err) => map_listener_error(err),
    }
}
