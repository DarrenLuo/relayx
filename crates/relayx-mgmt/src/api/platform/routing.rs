//! Topic Metrics, Auto-Subscribe, and Topic Rewrite REST handlers.

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_storage::{StoredAutoSubscribeRule, StoredTopicRewriteRule};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Request body for `POST /api/v5/topic_metrics`.
#[derive(Deserialize)]
pub struct CreateTopicMetricReq {
    /// Exact topic name to track per-topic ingress/egress/dropped metrics for.
    pub topic: String,
}

/// List all tracked topic metrics (`GET /api/v5/topic_metrics`).
pub async fn list_topic_metrics(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let data = state.broker.security.topic_metrics.list();
    Json(paginated_json(data, p.page, p.limit))
}

/// Register a topic for per-topic metrics tracking (`POST /api/v5/topic_metrics`).
pub async fn create_topic_metric(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<CreateTopicMetricReq>,
) -> impl IntoResponse {
    if req.topic.trim().is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_TOPIC",
            "topic cannot be empty",
        );
    }
    let _ = state
        .broker
        .security
        .topic_metrics
        .register(req.topic.clone());
    let snap = state.broker.security.topic_metrics.get(&req.topic);
    state.record_audit("topic_metrics.create", &req.topic, "ok", json!({}));
    (StatusCode::CREATED, Json(json!(snap)))
}

/// Fetch per-topic counters for a single topic (`GET /api/v5/topic_metrics/{*topic}`).
pub async fn get_topic_metric(
    State(state): State<Arc<MgmtState>>,
    Path(raw_topic): Path<String>,
) -> impl IntoResponse {
    let topic = percent_decode(&raw_topic);
    match state.broker.security.topic_metrics.get(&topic) {
        Some(snap) => (StatusCode::OK, Json(json!(snap))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Topic metric '{}' not found", topic),
        ),
    }
}

/// Unregister a tracked topic (`DELETE /api/v5/topic_metrics/{*topic}`).
pub async fn delete_topic_metric(
    State(state): State<Arc<MgmtState>>,
    Path(raw_topic): Path<String>,
) -> impl IntoResponse {
    let topic = percent_decode(&raw_topic);
    if state.broker.security.topic_metrics.unregister(&topic) {
        state.record_audit("topic_metrics.delete", &topic, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Topic metric '{}' not found", topic),
        )
    }
}

/// Reset counters for a tracked topic (`PUT /api/v5/topic_metrics/{*topic}`).
pub async fn reset_topic_metric(
    State(state): State<Arc<MgmtState>>,
    Path(raw_topic): Path<String>,
) -> impl IntoResponse {
    let decoded = percent_decode(&raw_topic);
    let tm = &state.broker.security.topic_metrics;
    let topic = if tm.get(&decoded).is_some() {
        decoded
    } else if let Some(stripped) = decoded.strip_suffix("/reset") {
        stripped.to_string()
    } else {
        decoded
    };
    if tm.get(&topic).is_some() {
        tm.reset(Some(&topic));
        let snap = tm.get(&topic);
        (StatusCode::OK, Json(json!(snap)))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Topic metric '{}' not found", topic),
        )
    }
}

/// Request body for `POST`/`PUT /api/v5/auto_subscribe`.
#[derive(Deserialize)]
pub struct AutoSubReq {
    /// Topic filter template (supports `${clientid}`, `${username}`, `${cert_cn}`).
    pub topic: String,
    /// Subscription QoS level (`0`, `1`, or `2`).
    #[serde(default)]
    pub qos: u8,
    /// Retain handling flag (`0`, `1`, or `2`).
    #[serde(default)]
    pub rh: u8,
    /// Retain-as-published flag (bool or `0`/`1`).
    #[serde(default)]
    pub rap: Value,
    /// No-local flag (bool or `0`/`1`).
    #[serde(default)]
    pub nl: Value,
}

fn val_to_bool(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_u64().unwrap_or(0) != 0,
        _ => false,
    }
}

impl From<AutoSubReq> for StoredAutoSubscribeRule {
    fn from(r: AutoSubReq) -> Self {
        Self {
            topic: r.topic,
            qos: r.qos.min(2),
            rh: r.rh.min(2),
            rap: val_to_bool(&r.rap),
            nl: val_to_bool(&r.nl),
        }
    }
}

/// List configured auto-subscribe rules (`GET /api/v5/auto_subscribe`).
pub async fn list_auto_subscribe(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let rules = state.broker.security.auto_subscribe.list_rules();
    Json(paginated_json(rules, p.page, p.limit))
}

/// Add a single auto-subscribe rule (`POST /api/v5/auto_subscribe`).
pub async fn add_auto_subscribe(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<AutoSubReq>,
) -> impl IntoResponse {
    if req.topic.trim().is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_TOPIC",
            "topic cannot be empty",
        );
    }
    let rule: StoredAutoSubscribeRule = req.into();
    state.broker.security.auto_subscribe.add_rule(rule.clone());
    state.record_audit("auto_subscribe.add", &rule.topic, "ok", json!(rule));
    (StatusCode::CREATED, Json(json!(rule)))
}

/// Replace all auto-subscribe rules atomically (`PUT /api/v5/auto_subscribe`).
pub async fn replace_auto_subscribe(
    State(state): State<Arc<MgmtState>>,
    Json(reqs): Json<Vec<AutoSubReq>>,
) -> Json<Value> {
    let rules: Vec<StoredAutoSubscribeRule> = reqs.into_iter().map(Into::into).collect();
    state
        .broker
        .security
        .auto_subscribe
        .set_rules(rules.clone());
    state.record_audit(
        "auto_subscribe.replace",
        "all",
        "ok",
        json!({ "count": rules.len() }),
    );
    Json(json!({ "data": rules }))
}

/// Delete an auto-subscribe rule by topic (`DELETE /api/v5/auto_subscribe/{*topic}`).
pub async fn delete_auto_subscribe(
    State(state): State<Arc<MgmtState>>,
    Path(raw_topic): Path<String>,
) -> impl IntoResponse {
    let topic = percent_decode(&raw_topic);
    if state.broker.security.auto_subscribe.remove_rule(&topic) {
        state.record_audit("auto_subscribe.delete", &topic, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Auto-subscribe rule '{}' not found", topic),
        )
    }
}

/// List configured topic rewrite rules (`GET /api/v5/topic_rewrite`).
pub async fn list_topic_rewrite(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let rules = state.broker.security.topic_rewrite.list_rules();
    Json(paginated_json(rules, p.page, p.limit))
}

/// Append a topic rewrite rule (`POST /api/v5/topic_rewrite`).
pub async fn add_topic_rewrite(
    State(state): State<Arc<MgmtState>>,
    Json(rule): Json<StoredTopicRewriteRule>,
) -> impl IntoResponse {
    if rule.source_topic.trim().is_empty() || rule.dest_topic.trim().is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "source_topic and dest_topic are required",
        );
    }
    match state.broker.security.topic_rewrite.add_rule(rule.clone()) {
        Ok(()) => {
            state.record_audit("topic_rewrite.add", &rule.source_topic, "ok", json!(rule));
            (StatusCode::CREATED, Json(json!(rule)))
        }
        Err(msg) => api_error(StatusCode::BAD_REQUEST, "BAD_REGEX", msg),
    }
}

/// Replace all topic rewrite rules atomically (`PUT /api/v5/topic_rewrite`).
pub async fn replace_topic_rewrite(
    State(state): State<Arc<MgmtState>>,
    Json(rules): Json<Vec<StoredTopicRewriteRule>>,
) -> impl IntoResponse {
    match state.broker.security.topic_rewrite.set_rules(rules.clone()) {
        Ok(()) => {
            state.record_audit(
                "topic_rewrite.replace",
                "all",
                "ok",
                json!({ "count": rules.len() }),
            );
            (StatusCode::OK, Json(json!({ "data": rules })))
        }
        Err(msg) => api_error(StatusCode::BAD_REQUEST, "BAD_REGEX", msg),
    }
}

/// Delete a topic rewrite rule by 0-based list index (`DELETE /api/v5/topic_rewrite/{index}`).
pub async fn delete_topic_rewrite(
    State(state): State<Arc<MgmtState>>,
    Path(index): Path<usize>,
) -> impl IntoResponse {
    let rules = state.broker.security.topic_rewrite.list_rules();
    if let Some(target) = rules.get(index) {
        if state
            .broker
            .security
            .topic_rewrite
            .remove_rule(&target.action, &target.source_topic)
        {
            state.record_audit(
                "topic_rewrite.delete",
                &target.source_topic,
                "ok",
                json!({}),
            );
            return (StatusCode::NO_CONTENT, Json(json!({})));
        }
    }
    api_error(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        format!("Topic rewrite rule index {} not found", index),
    )
}
