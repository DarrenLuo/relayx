//! Live Client/Topic/IP Packet Trace REST handlers (`/api/v5/trace`, backed by `broker.trace`).

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_core::TraceFilterType;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Request body for `POST /api/v5/trace`.
#[derive(Deserialize)]
pub struct CreateTraceReq {
    /// Unique trace session name.
    pub name: String,
    /// Filter selector type (`clientid`, `topic`, or `ip_address`).
    #[serde(rename = "type")]
    pub filter_type: String,
    /// Optional clientid target when `type = "clientid"`.
    pub clientid: Option<String>,
    /// Optional topic filter target when `type = "topic"`.
    pub topic: Option<String>,
    /// Optional IP address target when `type = "ip_address"`.
    pub ip_address: Option<String>,
    /// Generic filter value override.
    pub filter: Option<String>,
    /// Optional trace duration in seconds.
    #[serde(default)]
    pub duration_secs: Option<u64>,
}

/// List all live and stopped packet trace sessions (`GET /api/v5/trace`).
pub async fn list_traces(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let data: Vec<Value> = state
        .broker
        .trace
        .list()
        .into_iter()
        .map(|t| {
            let ftype = match t.filter_type {
                TraceFilterType::Clientid => "clientid",
                TraceFilterType::Topic => "topic",
                TraceFilterType::IpAddress => "ip_address",
            };
            json!({
                "name": t.name,
                "type": ftype,
                "filter_type": ftype,
                "filter": t.filter_value,
                "filter_value": t.filter_value,
                "status": t.status,
                "created_at_ms": t.created_at_ms,
                "expires_at_ms": t.expires_at_ms,
                "event_count": t.log_count,
                "log_count": t.log_count,
            })
        })
        .collect();
    Json(paginated_json(data, p.page, p.limit))
}

/// Start a new live packet trace session (`POST /api/v5/trace`).
pub async fn create_trace(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<CreateTraceReq>,
) -> impl IntoResponse {
    let filter = req
        .filter
        .or(req.clientid)
        .or(req.topic)
        .or(req.ip_address)
        .unwrap_or_default();
    let ft = match req.filter_type.to_ascii_lowercase().as_str() {
        "clientid" => TraceFilterType::Clientid,
        "topic" => TraceFilterType::Topic,
        "ip_address" | "ip" => TraceFilterType::IpAddress,
        other => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_TRACE_TYPE",
                format!(
                    "unsupported trace type '{}'; expected clientid|topic|ip_address",
                    other
                ),
            );
        }
    };

    match state.broker.trace.start_with_duration(
        req.name.clone(),
        ft,
        filter.clone(),
        req.duration_secs,
    ) {
        Ok(info) => {
            state.record_audit(
                "trace.start",
                &info.name,
                "ok",
                json!({ "type": req.filter_type, "filter": filter, "duration_secs": req.duration_secs }),
            );
            (
                StatusCode::CREATED,
                Json(json!({
                    "name": info.name,
                    "type": req.filter_type,
                    "filter": info.filter_value,
                    "status": info.status,
                    "created_at_ms": info.created_at_ms,
                    "expires_at_ms": info.expires_at_ms,
                    "event_count": info.log_count,
                })),
            )
        }
        Err(msg) => api_error(StatusCode::BAD_REQUEST, "BAD_TRACE", msg),
    }
}

/// Stop a running packet trace session (`PUT /api/v5/trace/{name}/stop`).
pub async fn stop_trace(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    if state.broker.trace.stop(&name) {
        state.record_audit("trace.stop", &name, "ok", json!({}));
        (
            StatusCode::OK,
            Json(json!({ "name": name, "status": "stopped" })),
        )
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Trace '{}' not found", name),
        )
    }
}

/// Retrieve captured packet events for a trace session (`GET /api/v5/trace/{name}/log`).
pub async fn get_trace_log(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.trace.get_log(&name) {
        Some(events) => {
            let status = state
                .broker
                .trace
                .list()
                .into_iter()
                .find(|t| t.name == name)
                .map(|t| t.status)
                .unwrap_or_else(|| "stopped".to_string());
            let count = events.len();
            (
                StatusCode::OK,
                Json(json!({
                    "name": name,
                    "status": status,
                    "data": events,
                    "meta": { "page": 1, "limit": count.max(1), "count": count, "hasnext": false }
                })),
            )
        }
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Trace '{}' not found", name),
        ),
    }
}

/// Delete a packet trace session (`DELETE /api/v5/trace/{name}`).
pub async fn delete_trace(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    if state.broker.trace.delete(&name) {
        state.record_audit("trace.delete", &name, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Trace '{}' not found", name),
        )
    }
}
