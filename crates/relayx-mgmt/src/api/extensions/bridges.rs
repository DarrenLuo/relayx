//! Data Bridge CRUD and metrics REST handlers (`/api/v5/bridges`, backed by `broker.bridges`).

use crate::api::{api_error, paginated_json, percent_decode, run_lifecycle, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_bridges::{BridgeSpec, BridgeView};
use serde_json::{json, Value};
use std::sync::Arc;

fn bridge_view_to_json(b: BridgeView) -> Value {
    json!({
        "id": b.id,
        "name": b.name,
        "type": b.bridge_type,
        "bridge_type": b.bridge_type,
        "enable": b.enable,
        "status": b.status,
        "health": b.health,
        "circuit_state": b.circuit_state,
        "topics": b.topics,
        "metrics": {
            "matched": b.metrics.matched,
            "sent": b.metrics.sent,
            "success": b.metrics.sent,
            "failed": b.metrics.failed,
            "dropped": b.metrics.dropped,
            "retried": b.metrics.retried,
            "buffered": b.metrics.buffered,
            "received": b.metrics.received,
            "inflight": b.metrics.inflight,
            "last_success_ms": b.metrics.last_success_ms,
            "last_error": b.metrics.last_error,
        },
    })
}

fn parse_bridge_spec(mut raw: Value, forced_id: Option<&str>) -> Result<BridgeSpec, String> {
    let obj = raw
        .as_object_mut()
        .ok_or_else(|| "bridge payload must be a JSON object".to_string())?;

    let top_type = obj
        .get("type")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());
    let name = obj
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    if let Some(id) = forced_id {
        obj.insert("id".to_string(), Value::String(id.to_string()));
    } else {
        let cur_id = obj
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if cur_id.is_empty() {
            let kind = top_type
                .clone()
                .or_else(|| {
                    obj.get("config")
                        .and_then(|c| c.get("type"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_ascii_lowercase())
                })
                .unwrap_or_else(|| "bridge".to_string());
            if name.is_empty() {
                return Err("bridge 'name' is required".to_string());
            }
            obj.insert(
                "id".to_string(),
                Value::String(format!("{}:{}", kind, name)),
            );
        }
    }

    if let Some(cfg_obj) = obj.get_mut("config").and_then(|v| v.as_object_mut()) {
        if !cfg_obj.contains_key("type") {
            if let Some(t) = &top_type {
                cfg_obj.insert("type".to_string(), Value::String(t.clone()));
            }
        }
    }

    serde_json::from_value::<BridgeSpec>(raw).map_err(|e| format!("invalid bridge spec: {}", e))
}

/// List all configured Data Bridges with live metrics (`GET /api/v5/bridges`).
pub async fn list_bridges(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let data: Vec<Value> = state
        .broker
        .bridges
        .list()
        .into_iter()
        .map(bridge_view_to_json)
        .collect();
    Json(paginated_json(data, p.page, p.limit))
}

/// Fetch a single Data Bridge by ID (`GET /api/v5/bridges/{id}`).
pub async fn get_bridge(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.bridges.get(&id) {
        Some(b) => (StatusCode::OK, Json(bridge_view_to_json(b))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Bridge '{}' not found", id),
        ),
    }
}

/// Create or register a new Data Bridge (`POST /api/v5/bridges`).
pub async fn create_bridge(
    State(state): State<Arc<MgmtState>>,
    Json(raw): Json<Value>,
) -> impl IntoResponse {
    let spec = match parse_bridge_spec(raw, None) {
        Ok(s) => s,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, "BAD_BRIDGE", msg),
    };
    let id = spec.id.clone();
    match run_lifecycle(&state.broker.bridges, move |bridges| {
        bridges.create_or_update(spec)
    })
    .await
    {
        Ok(Ok(view)) => {
            state.record_audit(
                "bridge.create",
                &id,
                "ok",
                json!({ "type": view.bridge_type }),
            );
            (StatusCode::CREATED, Json(bridge_view_to_json(view)))
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, "BAD_BRIDGE", e.to_string()),
        Err(response) => response,
    }
}

/// Replace an existing Data Bridge configuration (`PUT /api/v5/bridges/{id}`).
pub async fn update_bridge(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
    Json(raw): Json<Value>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    let spec = match parse_bridge_spec(raw, Some(&id)) {
        Ok(s) => s,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, "BAD_BRIDGE", msg),
    };
    match run_lifecycle(&state.broker.bridges, move |bridges| {
        bridges.create_or_update(spec)
    })
    .await
    {
        Ok(Ok(view)) => {
            state.record_audit("bridge.update", &id, "ok", json!({ "enable": view.enable }));
            (StatusCode::OK, Json(bridge_view_to_json(view)))
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, "BAD_BRIDGE", e.to_string()),
        Err(response) => response,
    }
}

/// Remove a Data Bridge by ID (`DELETE /api/v5/bridges/{id}`).
pub async fn delete_bridge(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    let target = id.clone();
    match run_lifecycle(&state.broker.bridges, move |bridges| {
        bridges.delete(&target)
    })
    .await
    {
        Ok(true) => {
            state.record_audit("bridge.delete", &id, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Ok(false) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Bridge '{}' not found", id),
        ),
        Err(response) => response,
    }
}
