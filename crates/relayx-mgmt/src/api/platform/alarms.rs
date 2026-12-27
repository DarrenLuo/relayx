//! Alarms, Audit Log, and Slow Subscriptions REST handlers.

use crate::api::{api_error, paginated_json};
use crate::state::MgmtState;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_security::AuditFilter;
use relayx_storage::StoredAlarm;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Query parameters for `GET /api/v5/alarms`.
#[derive(Deserialize, Default)]
pub struct AlarmQuery {
    /// Filter by active (`Some(true)`), historical (`Some(false)`), or both (`None`).
    pub activated: Option<bool>,
    /// 1-based page number.
    pub page: Option<usize>,
    /// Maximum items per page.
    pub limit: Option<usize>,
}

fn alarm_to_json(a: StoredAlarm) -> Value {
    json!({
        "name": a.name,
        "node": a.node,
        "message": a.message,
        "details": a.details,
        "activated": a.active,
        "active": a.active,
        "activate_at": a.activated_at_ms,
        "activated_at_ms": a.activated_at_ms,
        "deactivate_at": a.deactivated_at_ms,
        "deactivated_at_ms": a.deactivated_at_ms,
    })
}

/// List active and/or deactivated broker alarms (`GET /api/v5/alarms`).
pub async fn list_alarms(
    State(state): State<Arc<MgmtState>>,
    Query(q): Query<AlarmQuery>,
) -> Json<Value> {
    let alarms_mgr = &state.broker.security.alarms;
    let items: Vec<Value> = match q.activated {
        Some(true) => alarms_mgr
            .list_active()
            .into_iter()
            .map(alarm_to_json)
            .collect(),
        Some(false) => alarms_mgr
            .list_history()
            .into_iter()
            .map(alarm_to_json)
            .collect(),
        None => {
            let mut all = alarms_mgr.list_active();
            all.extend(alarms_mgr.list_history());
            all.into_iter().map(alarm_to_json).collect()
        }
    };
    Json(paginated_json(items, q.page, q.limit))
}

/// Request body for `POST /api/v5/alarms`.
#[derive(Deserialize)]
pub struct CreateAlarmReq {
    /// Unique alarm identifier.
    pub name: String,
    /// Human-readable alert message.
    pub message: String,
    /// Optional structured metadata attached to the alarm.
    #[serde(default)]
    pub details: Value,
}

/// Activate a broker alarm (`POST /api/v5/alarms`).
pub async fn activate_alarm(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<CreateAlarmReq>,
) -> impl IntoResponse {
    if req.name.trim().is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "alarm name cannot be empty",
        );
    }
    let rec = state
        .broker
        .security
        .alarms
        .activate(&req.name, &req.message, req.details);
    state.record_audit("alarm.activate", &req.name, "ok", json!({}));
    (StatusCode::CREATED, Json(alarm_to_json(rec)))
}

/// Request body for `POST /api/v5/alarms/deactivate`.
#[derive(Deserialize)]
pub struct DeactivateAlarmReq {
    /// Name of the active alarm to clear.
    pub name: String,
}

/// Deactivate an active broker alarm (`POST /api/v5/alarms/deactivate`).
pub async fn deactivate_alarm(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<DeactivateAlarmReq>,
) -> impl IntoResponse {
    let updated = usize::from(state.broker.security.alarms.deactivate(&req.name).is_some());
    state.record_audit(
        "alarm.deactivate",
        &req.name,
        "ok",
        json!({ "updated": updated }),
    );
    (StatusCode::OK, Json(json!({ "deactivated": updated })))
}

/// Purge deactivated alarm history (`DELETE /api/v5/alarms`).
pub async fn clear_deactivated_alarms(State(state): State<Arc<MgmtState>>) -> StatusCode {
    state.broker.security.alarms.clear_history();
    StatusCode::NO_CONTENT
}

/// Query filters for `GET /api/v5/audit`.
#[derive(Deserialize, Default)]
pub struct AuditQuery {
    /// 1-based page number.
    pub page: Option<usize>,
    /// Maximum items per page.
    pub limit: Option<usize>,
    /// Filter by actor identity.
    pub actor: Option<String>,
    /// Filter by audit action name.
    pub action: Option<String>,
    /// Filter by outcome result (`ok`, `denied`, `error`).
    pub result: Option<String>,
}

/// Query structured management & security audit log entries (`GET /api/v5/audit`).
pub async fn list_audit(
    State(state): State<Arc<MgmtState>>,
    Query(q): Query<AuditQuery>,
) -> Json<Value> {
    let items: Vec<Value> = state
        .broker
        .security
        .audit
        .query(&AuditFilter {
            actor: q.actor,
            action: q.action,
            result: q.result,
            since_ms: None,
            until_ms: None,
            limit: Some(10_000),
        })
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id,
                "timestamp_ms": e.timestamp_ms,
                "actor": e.actor,
                "action": e.action,
                "resource": e.resource,
                "target": e.resource,
                "result": e.result,
                "source_ip": e.source_ip,
                "details": e.details,
            })
        })
        .collect();
    Json(paginated_json(items, q.page, Some(q.limit.unwrap_or(200))))
}

/// Query parameters for `GET /api/v5/slow_subscriptions`.
#[derive(Deserialize, Default)]
pub struct SlowSubQuery {
    /// 1-based page number.
    pub page: Option<usize>,
    /// Maximum items per page.
    pub limit: Option<usize>,
}

/// List top-K slowest MQTT delivery subscribers (`GET /api/v5/slow_subscriptions`).
pub async fn list_slow_subscriptions(
    State(state): State<Arc<MgmtState>>,
    Query(q): Query<SlowSubQuery>,
) -> Json<Value> {
    let subs = state.broker.security.slow_subs.top_k(None);
    Json(paginated_json(subs, q.page, q.limit))
}

/// Clear recorded slow subscription statistics (`DELETE /api/v5/slow_subscriptions`).
pub async fn clear_slow_subscriptions(State(state): State<Arc<MgmtState>>) -> StatusCode {
    state.broker.security.slow_subs.clear();
    StatusCode::NO_CONTENT
}

/// Fetch current slow subscription detector settings (`GET /api/v5/slow_subscriptions/settings`).
pub async fn get_slow_sub_settings(State(state): State<Arc<MgmtState>>) -> Json<Value> {
    let cfg = state.broker.security.slow_subs.config_snapshot();
    Json(json!({
        "enable": cfg.enabled,
        "enabled": cfg.enabled,
        "threshold_ms": cfg.threshold_ms,
        "top_k": cfg.top_k,
        "top_k_num": cfg.top_k,
        "expire_interval_secs": cfg.expire_interval_secs,
        "stats_type": cfg.stats_type,
    }))
}

/// Partial update request body for `PUT /api/v5/slow_subscriptions/settings`.
#[derive(Deserialize)]
pub struct UpdateSlowSubSettingsReq {
    /// Enable or disable slow subscription tracking.
    #[serde(alias = "enable")]
    pub enabled: Option<bool>,
    /// Delivery latency threshold in milliseconds.
    pub threshold_ms: Option<u64>,
    /// Maximum top-K entries retained.
    #[serde(alias = "top_k_num")]
    pub top_k: Option<usize>,
    /// Expiration interval in seconds for inactive entries.
    pub expire_interval_secs: Option<u64>,
}

/// Update slow subscription detector settings (`PUT /api/v5/slow_subscriptions/settings`).
pub async fn update_slow_sub_settings(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<UpdateSlowSubSettingsReq>,
) -> Json<Value> {
    let mut cfg = state.broker.security.slow_subs.config_snapshot();
    if let Some(en) = req.enabled {
        cfg.enabled = en;
    }
    if let Some(th) = req.threshold_ms {
        cfg.threshold_ms = th;
    }
    if let Some(k) = req.top_k {
        cfg.top_k = k.max(1);
    }
    if let Some(exp) = req.expire_interval_secs {
        cfg.expire_interval_secs = exp;
    }
    state.broker.security.slow_subs.update_config(&cfg);
    state.record_audit("slow_subs.update_settings", "settings", "ok", json!(cfg));
    get_slow_sub_settings(State(state)).await
}
