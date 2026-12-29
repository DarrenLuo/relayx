//! ExHook external extension server management REST handlers (`/api/v5/exhook`).

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_exhook::{ExHookError, ExHookServerConfig};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// List all registered ExHook servers (`GET /api/v5/exhook`).
pub async fn list_exhooks(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let servers = state.exhook.list_servers();
    Json(paginated_json(servers, p.page, p.limit))
}

/// Fetch status & metrics for a single ExHook server (`GET /api/v5/exhook/{name}`).
pub async fn get_exhook(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.exhook.get_server(&name) {
        Some(v) => (StatusCode::OK, Json(json!(v))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("ExHook server '{}' not found", name),
        ),
    }
}

/// Register a new ExHook extension server (`POST /api/v5/exhook`).
pub async fn create_exhook(
    State(state): State<Arc<MgmtState>>,
    Json(cfg): Json<ExHookServerConfig>,
) -> impl IntoResponse {
    let name = cfg.name.clone();
    match state.exhook.register_server(cfg).await {
        Ok(view) => {
            state.record_audit("exhook.create", &name, "ok", json!({ "url": view.url }));
            (StatusCode::CREATED, Json(json!(view)))
        }
        Err(ExHookError::AlreadyExists(n)) => api_error(
            StatusCode::CONFLICT,
            "ALREADY_EXISTS",
            format!("ExHook '{}' already exists", n),
        ),
        Err(e) => api_error(StatusCode::BAD_REQUEST, "BAD_EXHOOK", e.to_string()),
    }
}

/// Partial update request body for `PUT /api/v5/exhook/{name}`.
#[derive(Deserialize)]
pub struct UpdateExHookReq {
    /// Enable or disable hook invocation for this server.
    pub enable: Option<bool>,
    /// Replacement remote HTTP/gRPC-compat URL.
    pub url: Option<String>,
    /// Hook chain priority ordering.
    pub priority: Option<i32>,
    /// Per-call HTTP timeout in milliseconds.
    pub request_timeout_ms: Option<u64>,
    /// Circuit breaker failure threshold.
    pub failure_threshold: Option<u32>,
    /// Circuit breaker reset cooldown in milliseconds.
    pub reset_timeout_ms: Option<u64>,
}

/// Update or toggle an ExHook server (`PUT /api/v5/exhook/{name}`).
pub async fn update_exhook(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<UpdateExHookReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let Some(mut updated_cfg) = state.exhook.get_server_config(&name) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("ExHook server '{}' not found", name),
        );
    };

    let toggle_only = req.url.is_none()
        && req.priority.is_none()
        && req.request_timeout_ms.is_none()
        && req.failure_threshold.is_none()
        && req.reset_timeout_ms.is_none();
    if toggle_only {
        if let Some(en) = req.enable {
            return match state.exhook.set_server_enabled(&name, en).await {
                Ok(v) => {
                    state.record_audit("exhook.toggle", &name, "ok", json!({ "enable": en }));
                    (StatusCode::OK, Json(json!(v)))
                }
                Err(e) => api_error(StatusCode::BAD_REQUEST, "BAD_EXHOOK", e.to_string()),
            };
        }
    }

    if let Some(url) = req.url {
        updated_cfg.url = url;
    }
    if let Some(en) = req.enable {
        updated_cfg.enable = en;
    }
    if let Some(p) = req.priority {
        updated_cfg.priority = p;
    }
    if let Some(t) = req.request_timeout_ms {
        updated_cfg.request_timeout_ms = t;
    }
    if let Some(ft) = req.failure_threshold {
        updated_cfg.failure_threshold = ft;
    }
    if let Some(rt) = req.reset_timeout_ms {
        updated_cfg.reset_timeout_ms = rt;
    }

    match state.exhook.update_server(&name, updated_cfg).await {
        Ok(v) => {
            state.record_audit("exhook.update", &name, "ok", json!({}));
            (StatusCode::OK, Json(json!(v)))
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, "BAD_EXHOOK", e.to_string()),
    }
}

/// Unregister an ExHook server (`DELETE /api/v5/exhook/{name}`).
pub async fn delete_exhook(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.exhook.unregister_server(&name).await {
        Ok(()) => {
            state.record_audit("exhook.delete", &name, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Err(_) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("ExHook server '{}' not found", name),
        ),
    }
}

/// List hook points registered by an ExHook server (`GET /api/v5/exhook/{name}/hooks`).
pub async fn list_exhook_hooks(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.exhook.list_server_hooks(&name) {
        Some(hooks) => (StatusCode::OK, Json(paginated_json(hooks, None, None))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("ExHook server '{}' not found", name),
        ),
    }
}

/// Request body for `POST /api/v5/exhook/{name}/move`.
#[derive(Deserialize)]
pub struct MoveExHookReq {
    /// Target chain position (`"front"`, `"rear"`, `"before:<name>"`, or `"after:<name>"`).
    pub position: String,
}

/// Reorder an ExHook server in the priority execution chain (`POST /api/v5/exhook/{name}/move`).
pub async fn move_exhook(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<MoveExHookReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.exhook.move_server(&name, &req.position) {
        Ok(v) => {
            state.record_audit(
                "exhook.move",
                &name,
                "ok",
                json!({ "position": req.position }),
            );
            (StatusCode::OK, Json(json!(v)))
        }
        Err(ExHookError::NotFound(n)) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("ExHook '{}' not found", n),
        ),
        Err(e) => api_error(StatusCode::BAD_REQUEST, "BAD_POSITION", e.to_string()),
    }
}
