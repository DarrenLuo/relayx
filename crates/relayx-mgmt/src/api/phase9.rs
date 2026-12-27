//! Phase 9 Management REST APIs:
//! - External gRPC Connector Plugins (`/api/v5/connector_plugins*`)
//! - Enterprise SIEM Audit Log Export (`/api/v5/audit/export`, `/api/v5/audit/export/test`)

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_bridges::{BridgeError, ConnectorPluginSpec};
use relayx_security::AuditExportConfig;
use serde_json::{json, Value};
use std::sync::Arc;

fn map_plugin_grpc_error(err: BridgeError) -> (StatusCode, Json<Value>) {
    let msg = err.to_string();
    match err {
        BridgeError::Config(_) => {
            if msg.to_ascii_lowercase().contains("not found") {
                api_error(StatusCode::NOT_FOUND, "NOT_FOUND", msg)
            } else {
                api_error(StatusCode::BAD_REQUEST, "INVALID_PLUGIN_CONFIG", msg)
            }
        }
        BridgeError::Connection(_)
        | BridgeError::Protocol(_)
        | BridgeError::Http { .. }
        | BridgeError::Timeout
        | BridgeError::Io(_) => api_error(StatusCode::BAD_GATEWAY, "PLUGIN_UNREACHABLE", msg),
        other => api_error(StatusCode::BAD_REQUEST, "PLUGIN_ERROR", other.to_string()),
    }
}

// ============================================================================
// 1. External gRPC Connector Plugins (/api/v5/connector_plugins*)
// ============================================================================

/// List all registered external gRPC connector plugins (`GET /api/v5/connector_plugins`).
pub async fn list_connector_plugins(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let plugins = state.broker.bridges.plugin_registry().list();
    Json(paginated_json(plugins, p.page, p.limit))
}

/// Register and discover an external gRPC connector plugin via live `Describe()`
/// (`POST /api/v5/connector_plugins`).
pub async fn register_connector_plugin(
    State(state): State<Arc<MgmtState>>,
    Json(spec): Json<ConnectorPluginSpec>,
) -> impl IntoResponse {
    match state.broker.bridges.plugin_registry().register(spec).await {
        Ok(info) => {
            state.record_audit(
                "connector_plugin.register",
                &info.plugin_id,
                "ok",
                json!({
                    "endpoint": info.endpoint,
                    "version": info.version,
                    "capabilities": info.capabilities,
                }),
            );
            (StatusCode::CREATED, Json(json!(info)))
        }
        Err(err) => map_plugin_grpc_error(err),
    }
}

/// Retrieve metadata and discovered JSON Schema for a registered gRPC connector plugin
/// (`GET /api/v5/connector_plugins/{id}`).
pub async fn get_connector_plugin(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.bridges.plugin_registry().get(&id) {
        Some(info) => (StatusCode::OK, Json(json!(info))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Connector plugin '{id}' not found"),
        ),
    }
}

/// Re-run live `Describe()` on a registered gRPC connector plugin to refresh its schema and health
/// (`POST /api/v5/connector_plugins/{id}/refresh`).
pub async fn refresh_connector_plugin(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.bridges.plugin_registry().refresh(&id).await {
        Ok(info) => {
            state.record_audit(
                "connector_plugin.refresh",
                &id,
                "ok",
                json!({ "version": info.version, "healthy": info.healthy }),
            );
            (StatusCode::OK, Json(json!(info)))
        }
        Err(err) => map_plugin_grpc_error(err),
    }
}

/// Unregister an external gRPC connector plugin (`DELETE /api/v5/connector_plugins/{id}`).
pub async fn delete_connector_plugin(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    if state.broker.bridges.plugin_registry().unregister(&id) {
        state.record_audit("connector_plugin.delete", &id, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Connector plugin '{id}' not found"),
        )
    }
}

// ============================================================================
// 2. Enterprise SIEM Audit Log Export (/api/v5/audit/export*)
// ============================================================================

/// Return secret-redacted SIEM audit export configuration and telemetry counters
/// (`GET /api/v5/audit/export`).
pub async fn get_audit_export(State(state): State<Arc<MgmtState>>) -> Json<Value> {
    Json(json!(state.broker.security.audit.export_status()))
}

/// Configure asynchronous RFC 5424 Syslog (UDP/TCP) and HTTP Webhook SIEM audit export
/// (`PUT /api/v5/audit/export`).
pub async fn update_audit_export(
    State(state): State<Arc<MgmtState>>,
    Json(cfg): Json<AuditExportConfig>,
) -> impl IntoResponse {
    match state.broker.security.audit.configure_export(cfg) {
        Ok(view) => {
            state.record_audit(
                "audit.export.update",
                "siem",
                "ok",
                json!({
                    "enabled": view.enabled,
                    "has_syslog_udp": view.syslog_udp_addr.is_some(),
                    "has_syslog_tcp": view.syslog_tcp_addr.is_some(),
                    "has_webhook": view.webhook_url.is_some(),
                }),
            );
            (StatusCode::OK, Json(json!(view)))
        }
        Err(err) => api_error(StatusCode::BAD_REQUEST, "INVALID_AUDIT_EXPORT", err),
    }
}

/// Emit a live RFC 5424 Syslog / Webhook self-test audit event against configured SIEM targets
/// (`POST /api/v5/audit/export/test`).
pub async fn test_audit_export(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    let result = state.broker.security.audit.test_export().await;
    state.record_audit(
        "audit.export.test",
        "siem",
        if result.ok { "ok" } else { "error" },
        json!({ "latency_ms": result.latency_ms }),
    );
    (StatusCode::OK, Json(json!(result)))
}
