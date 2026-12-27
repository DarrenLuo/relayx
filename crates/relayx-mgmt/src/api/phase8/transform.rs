//! Message Transformation Pipeline REST API handlers (`/api/v5/message_transformation/*`).

use super::{decode_sample_payload, map_rule_err, MoveRuleReq, ReorderRulesReq, ToggleEnableReq};
use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_rule_engine::{MessageTransformRule, TransformMessage};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Sample message descriptor accepted by `POST /api/v5/message_transformation/test`.
#[derive(Debug, Deserialize)]
pub struct SampleTransformMessage {
    /// Sample MQTT publish topic.
    pub topic: String,
    /// Sample payload string (UTF-8 by default, or base64 when `payload_encoding = "base64"`).
    #[serde(default)]
    pub payload: String,
    /// Optional payload encoding (`"utf8"` default or `"base64"`).
    #[serde(default)]
    pub payload_encoding: Option<String>,
    /// Sample MQTT QoS level (`0`, `1`, or `2`).
    #[serde(default)]
    pub qos: u8,
    /// Sample retain flag.
    #[serde(default)]
    pub retain: bool,
    /// Optional publishing client ID (defaults to `"dry-run"`).
    #[serde(default)]
    pub client_id: Option<String>,
    /// Optional authenticated username.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional MQTT 5.0 User Properties (object map or `[[k, v], ...]` array).
    #[serde(default, alias = "user_properties")]
    pub user_props: Option<Value>,
    /// Optional MQTT 5.0 Content-Type.
    #[serde(default)]
    pub content_type: Option<String>,
}

/// Dry-run request payload for `POST /api/v5/message_transformation/test`.
#[derive(Debug, Deserialize)]
pub struct TestTransformReq {
    /// Inline transformation rule definition (optional when `rule_name` is provided).
    #[serde(default)]
    pub rule: Option<MessageTransformRule>,
    /// Name of an already-registered transformation rule when `rule` is omitted.
    #[serde(default)]
    pub rule_name: Option<String>,
    /// Sample message passed through the pipeline.
    pub message: SampleTransformMessage,
}

fn parse_user_props_value(raw: Option<Value>) -> Vec<(String, String)> {
    let Some(val) = raw else {
        return Vec::new();
    };
    match val {
        Value::Object(map) => map
            .into_iter()
            .map(|(k, v)| {
                let s = v
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| v.to_string());
                (k, s)
            })
            .collect(),
        Value::Array(items) => items
            .into_iter()
            .filter_map(|entry| {
                let arr = entry.as_array()?;
                let k = arr.first()?.as_str()?.to_string();
                let v = arr
                    .get(1)
                    .map(|val| {
                        val.as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| val.to_string())
                    })
                    .unwrap_or_default();
                Some((k, v))
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// List all message transformation rules in evaluation order (`GET /api/v5/message_transformation`).
pub async fn list_message_transforms(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let rules = state.broker.rules.transforms.list_rules();
    let agg = state.broker.rules.transforms.aggregate_metrics();
    let mut out = paginated_json(rules, p.page, p.limit);
    if let Some(obj) = out.as_object_mut() {
        obj.insert("metrics".to_string(), json!(agg));
    }
    Json(out)
}

/// Create a new message transformation pipeline rule (`POST /api/v5/message_transformation`).
pub async fn create_message_transform(
    State(state): State<Arc<MgmtState>>,
    Json(rule): Json<MessageTransformRule>,
) -> impl IntoResponse {
    let name = rule.name.clone();
    match state.broker.rules.transforms.create_rule(rule) {
        Ok(view) => {
            state.record_audit("message_transformation.create", &name, "ok", json!({}));
            (StatusCode::CREATED, Json(json!(view)))
        }
        Err(err) => map_rule_err(err),
    }
}

/// Retrieve a single message transformation rule by name (`GET /api/v5/message_transformation/{name}`).
pub async fn get_message_transform(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.rules.transforms.get_rule(&name) {
        Some(view) => (StatusCode::OK, Json(json!(view))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Message transformation rule '{name}' not found"),
        ),
    }
}

/// Update an existing message transformation rule (`PUT /api/v5/message_transformation/{name}`).
pub async fn update_message_transform(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(rule): Json<MessageTransformRule>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.rules.transforms.update_rule(&name, rule) {
        Ok(view) => {
            state.record_audit("message_transformation.update", &name, "ok", json!({}));
            (StatusCode::OK, Json(json!(view)))
        }
        Err(err) => map_rule_err(err),
    }
}

/// Delete a message transformation rule (`DELETE /api/v5/message_transformation/{name}`).
pub async fn delete_message_transform(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    if state.broker.rules.transforms.delete_rule(&name) {
        state.record_audit("message_transformation.delete", &name, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Message transformation rule '{name}' not found"),
        )
    }
}

/// Enable or disable a message transformation rule (`PUT /api/v5/message_transformation/{name}/enable`).
pub async fn set_message_transform_enabled(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<ToggleEnableReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.rules.transforms.set_enabled(&name, req.enable) {
        Some(view) => {
            state.record_audit(
                "message_transformation.enable",
                &name,
                "ok",
                json!({ "enable": req.enable }),
            );
            (StatusCode::OK, Json(json!(view)))
        }
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Message transformation rule '{name}' not found"),
        ),
    }
}

/// Replace evaluation order of all message transformation rules (`POST /api/v5/message_transformation/reorder`).
pub async fn reorder_message_transforms(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<ReorderRulesReq>,
) -> impl IntoResponse {
    match state.broker.rules.transforms.reorder_rules(&req.order) {
        Ok(rules) => {
            state.record_audit("message_transformation.reorder", "all", "ok", json!({}));
            (StatusCode::OK, Json(json!({ "data": rules })))
        }
        Err(err) => map_rule_err(err),
    }
}

/// Move a single message transformation rule (`POST /api/v5/message_transformation/{name}/move`).
pub async fn move_message_transform(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<MoveRuleReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state
        .broker
        .rules
        .transforms
        .move_rule(&name, &req.position)
    {
        Ok(rules) => {
            state.record_audit(
                "message_transformation.move",
                &name,
                "ok",
                json!({ "position": req.position }),
            );
            (StatusCode::OK, Json(json!({ "data": rules })))
        }
        Err(err) => map_rule_err(err),
    }
}

/// Return runtime counters for a message transformation rule (`GET /api/v5/message_transformation/{name}/metrics`).
pub async fn get_message_transform_metrics(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.rules.transforms.rule_metrics(&name) {
        Some(m) => (StatusCode::OK, Json(json!(m))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Message transformation rule '{name}' not found"),
        ),
    }
}

/// Dry-run a message transformation pipeline without mutating live rules or metrics
/// (`POST /api/v5/message_transformation/test`).
pub async fn test_message_transform(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<TestTransformReq>,
) -> impl IntoResponse {
    let payload_bytes = match decode_sample_payload(
        &req.message.payload,
        req.message.payload_encoding.as_deref(),
    ) {
        Ok(b) => b,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, "INVALID_PAYLOAD", err),
    };
    let rule = if let Some(inline) = req.rule {
        inline
    } else if let Some(ref rule_name) = req.rule_name {
        let Some(view) = state.broker.rules.transforms.get_rule(rule_name) else {
            return api_error(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("Message transformation rule '{rule_name}' not found"),
            );
        };
        MessageTransformRule {
            name: view.name,
            enable: view.enable,
            description: view.description,
            topics: view.topics,
            operations: view.operations,
            failure_action: view.failure_action,
            log_failure: false,
        }
    } else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "MISSING_RULE",
            "Either 'rule' or 'rule_name' must be provided",
        );
    };

    let msg = TransformMessage {
        topic: req.message.topic,
        payload: payload_bytes,
        qos: req.message.qos.min(2),
        retain: req.message.retain,
        client_id: req
            .message
            .client_id
            .unwrap_or_else(|| "dry-run".to_string()),
        username: req.message.username,
        user_properties: parse_user_props_value(req.message.user_props),
        content_type: req.message.content_type,
    };

    let result = state.broker.rules.transforms.dry_run_pipeline(&rule, &msg);
    (StatusCode::OK, Json(json!(result)))
}
