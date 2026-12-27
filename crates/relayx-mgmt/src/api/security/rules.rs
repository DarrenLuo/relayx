//! SQL Rule Engine CRUD & dry-run SQL testing REST handlers (`/api/v5/rules`, `/api/v5/rule_test`).

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_cluster::ReplicatedRule;
use relayx_rule_engine::{RuleEngine, RuleEvent};
use relayx_storage::StoredRule;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// List all SQL rules with execution counters (`GET /api/v5/rules`).
pub async fn list_rules(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    Json(paginated_json(
        state.broker.rules.list_rules(),
        p.page,
        p.limit,
    ))
}

/// Fetch a single SQL rule by ID (`GET /api/v5/rules/{id}`).
pub async fn get_rule(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    if let Some(r) = state
        .broker
        .rules
        .list_rules()
        .into_iter()
        .find(|r| r.id == id)
    {
        (StatusCode::OK, Json(json!(r)))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Rule '{}' not found", id),
        )
    }
}

fn replicate_rule_if_clustered(state: &MgmtState, rule: &StoredRule) {
    if state.broker.cluster.config.enabled {
        let actions_json: Vec<String> = rule
            .actions
            .iter()
            .filter_map(|v| serde_json::to_string(v).ok())
            .collect();
        state.broker.cluster.replicate_rule_put(ReplicatedRule {
            id: rule.id.clone(),
            name: rule.name.clone(),
            sql: rule.sql.clone(),
            actions_json,
            enable: rule.enable,
            description: rule.description.clone(),
        });
    }
}

/// Create or update an EMQX SQL rule (`POST /api/v5/rules`).
pub async fn create_rule(
    State(state): State<Arc<MgmtState>>,
    Json(rule): Json<StoredRule>,
) -> impl IntoResponse {
    let id = rule.id.clone();
    match state.broker.rules.create_or_update_rule(rule.clone()) {
        Ok(view) => {
            replicate_rule_if_clustered(&state, &rule);
            state.record_audit("rule.upsert", &id, "ok", json!({}));
            (StatusCode::CREATED, Json(json!(view)))
        }
        Err(msg) => api_error(StatusCode::BAD_REQUEST, "BAD_SQL", msg),
    }
}

/// Replace an existing SQL rule by ID (`PUT /api/v5/rules/{id}`).
pub async fn update_rule(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
    Json(mut rule): Json<StoredRule>,
) -> impl IntoResponse {
    rule.id = percent_decode(&id);
    match state.broker.rules.create_or_update_rule(rule.clone()) {
        Ok(view) => {
            replicate_rule_if_clustered(&state, &rule);
            state.record_audit("rule.update", &view.id, "ok", json!({}));
            (StatusCode::OK, Json(json!(view)))
        }
        Err(msg) => api_error(StatusCode::BAD_REQUEST, "BAD_SQL", msg),
    }
}

/// Delete a SQL rule by ID (`DELETE /api/v5/rules/{id}`).
pub async fn delete_rule(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    if state.broker.rules.delete_rule(&id) {
        if state.broker.cluster.config.enabled {
            state.broker.cluster.replicate_rule_del(id.clone());
        }
        state.record_audit("rule.delete", &id, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Rule '{}' not found", id),
        )
    }
}

/// Request body for `POST /api/v5/rule_test`.
#[derive(Deserialize)]
pub struct RuleTestReq {
    /// EMQX SQL query statement to dry-run.
    pub sql: String,
    /// Optional sample event JSON (`topic`, `payload`, `qos`, `retain`, `clientid`, `username`).
    #[serde(default)]
    pub context: Value,
}

/// Dry-run an EMQX SQL query against a sample event context (`POST /api/v5/rule_test`).
pub async fn test_rule_sql(Json(req): Json<RuleTestReq>) -> impl IntoResponse {
    let topic = req
        .context
        .get("topic")
        .and_then(|v| v.as_str())
        .unwrap_or("sensors/room1/temp")
        .to_string();
    let payload_bytes = match req.context.get("payload") {
        Some(Value::String(s)) => s.as_bytes().to_vec(),
        Some(v) => serde_json::to_vec(v).unwrap_or_default(),
        None => br#"{"temp":35.5}"#.to_vec(),
    };
    let qos = req.context.get("qos").and_then(|v| v.as_u64()).unwrap_or(1) as u8;
    let retain = req
        .context
        .get("retain")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let client_id = req
        .context
        .get("clientid")
        .and_then(|v| v.as_str())
        .unwrap_or("test_client")
        .to_string();
    let username = req
        .context
        .get("username")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let event = RuleEvent {
        topic,
        payload: payload_bytes,
        qos,
        retain,
        client_id,
        username,
    };

    match RuleEngine::test_sql(&req.sql, &event) {
        Ok(rows) => (
            StatusCode::OK,
            Json(json!({ "matched": !rows.is_empty(), "result": rows })),
        ),
        Err(msg) => api_error(StatusCode::BAD_REQUEST, "BAD_SQL", msg),
    }
}
