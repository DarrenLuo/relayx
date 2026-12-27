//! Topic-Level Schema Validation REST API handlers (`/api/v5/schema_validation/*`).

use super::{decode_sample_payload, map_rule_err, MoveRuleReq, ReorderRulesReq, ToggleEnableReq};
use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_rule_engine::{
    CheckKind, SchemaValidationCheck, SchemaValidationRule, ValidationCheck,
    ValidationFailureAction, ValidationRule, ValidationStrategy,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

fn default_true() -> bool {
    true
}

/// Flexible validation check input supporting both flat `{ type: "schema"|"sql"|"inline_json_schema", ... }`
/// and wrapped `{ kind: { type: "schema"|"sql", value: "..." } }` payloads.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ValidationCheckInput {
    /// Flat `ValidationCheck` format emitted by Dashboard UI and EMQX v5 clients.
    Flat(ValidationCheck),
    /// Wrapped `SchemaValidationCheck` format (`{ kind: { type, value } }`).
    Wrapped(SchemaValidationCheck),
}

impl From<ValidationCheckInput> for ValidationCheck {
    fn from(input: ValidationCheckInput) -> Self {
        match input {
            ValidationCheckInput::Flat(c) => c,
            ValidationCheckInput::Wrapped(w) => ValidationCheck::from(w),
        }
    }
}

/// Create/update request payload for `/api/v5/schema_validation` and dry-run tests.
#[derive(Debug, Clone, Deserialize)]
pub struct ValidationRuleReq {
    /// Unique validation rule name (overridden by URL path on `PUT`).
    #[serde(default)]
    pub name: String,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: String,
    /// Whether this rule is active (defaults to `true`).
    #[serde(default = "default_true")]
    pub enable: bool,
    /// MQTT topic filters matched by this rule.
    #[serde(default)]
    pub topics: Vec<String>,
    /// Multi-check strategy (`all_pass` or `any_pass`).
    #[serde(default)]
    pub strategy: ValidationStrategy,
    /// Ordered checks evaluated on matching messages.
    #[serde(default)]
    pub checks: Vec<ValidationCheckInput>,
    /// Enforcement action on validation failure (`drop`, `disconnect`, or `ignore`).
    #[serde(default)]
    pub failure_action: ValidationFailureAction,
    /// Whether failures emit a structured warning log (defaults to `true`).
    #[serde(default = "default_true")]
    pub log_failure: bool,
}

impl ValidationRuleReq {
    fn into_validation_rule(self) -> ValidationRule {
        ValidationRule {
            name: self.name,
            enable: self.enable,
            description: self.description,
            topics: self.topics,
            checks: self.checks.into_iter().map(ValidationCheck::from).collect(),
            strategy: self.strategy,
            failure_action: self.failure_action,
        }
    }

    fn try_into_schema_rule(&self) -> Option<SchemaValidationRule> {
        let mut checks = Vec::with_capacity(self.checks.len());
        for input in &self.checks {
            let flat = ValidationCheck::from(input.clone());
            match flat {
                ValidationCheck::Schema {
                    schema_name,
                    message_type: None,
                } => checks.push(SchemaValidationCheck {
                    kind: CheckKind::Schema(schema_name),
                }),
                ValidationCheck::Sql { expression } => checks.push(SchemaValidationCheck {
                    kind: CheckKind::Sql(expression),
                }),
                _ => return None,
            }
        }
        Some(SchemaValidationRule {
            name: self.name.clone(),
            description: self.description.clone(),
            enable: self.enable,
            topics: self.topics.clone(),
            strategy: self.strategy,
            checks,
            failure_action: self.failure_action,
            log_failure: self.log_failure,
        })
    }
}

/// Dry-run request payload for `POST /api/v5/schema_validation/test`.
#[derive(Debug, Deserialize)]
pub struct TestValidationReq {
    /// Inline rule definition to evaluate (optional when `rule_name` is provided).
    #[serde(default)]
    pub rule: Option<ValidationRuleReq>,
    /// Name of an already-registered validation rule to evaluate when `rule` is omitted.
    #[serde(default)]
    pub rule_name: Option<String>,
    /// Sample MQTT topic string.
    pub topic: String,
    /// Sample payload string (UTF-8 by default, or base64 when `payload_encoding = "base64"`).
    #[serde(default)]
    pub payload: String,
    /// Optional payload encoding (`"utf8"` default or `"base64"`).
    #[serde(default)]
    pub payload_encoding: Option<String>,
}

/// List all schema validation rules in evaluation order (`GET /api/v5/schema_validation`).
pub async fn list_schema_validations(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let rules = state.broker.rules.schemas.list_validations();
    let agg = state.broker.rules.schemas.validation_metrics();
    let mut out = paginated_json(rules, p.page, p.limit);
    if let Some(obj) = out.as_object_mut() {
        obj.insert("metrics".to_string(), json!(agg));
    }
    Json(out)
}

/// Create a new topic-level schema validation rule (`POST /api/v5/schema_validation`).
pub async fn create_schema_validation(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<ValidationRuleReq>,
) -> impl IntoResponse {
    let name = req.name.clone();
    let res = if let Some(schema_rule) = req.try_into_schema_rule() {
        state
            .broker
            .rules
            .schemas
            .create_schema_validation_rule(schema_rule)
    } else {
        state
            .broker
            .rules
            .schemas
            .create_validation(req.into_validation_rule())
    };
    match res {
        Ok(view) => {
            state.record_audit("schema_validation.create", &name, "ok", json!({}));
            (StatusCode::CREATED, Json(json!(view)))
        }
        Err(err) => map_rule_err(err),
    }
}

/// Retrieve a single schema validation rule by name (`GET /api/v5/schema_validation/{name}`).
pub async fn get_schema_validation(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.rules.schemas.get_validation(&name) {
        Some(view) => (StatusCode::OK, Json(json!(view))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Schema validation rule '{name}' not found"),
        ),
    }
}

/// Update an existing schema validation rule (`PUT /api/v5/schema_validation/{name}`).
pub async fn update_schema_validation(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(mut req): Json<ValidationRuleReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    req.name = name.clone();
    let res = if let Some(schema_rule) = req.try_into_schema_rule() {
        state
            .broker
            .rules
            .schemas
            .update_schema_validation_rule(&name, schema_rule)
    } else {
        state
            .broker
            .rules
            .schemas
            .update_validation(&name, req.into_validation_rule())
    };
    match res {
        Ok(view) => {
            state.record_audit("schema_validation.update", &name, "ok", json!({}));
            (StatusCode::OK, Json(json!(view)))
        }
        Err(err) => map_rule_err(err),
    }
}

/// Delete a schema validation rule (`DELETE /api/v5/schema_validation/{name}`).
pub async fn delete_schema_validation(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    if state.broker.rules.schemas.delete_validation(&name) {
        state.record_audit("schema_validation.delete", &name, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Schema validation rule '{name}' not found"),
        )
    }
}

/// Enable or disable a schema validation rule (`PUT /api/v5/schema_validation/{name}/enable`).
pub async fn set_schema_validation_enabled(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<ToggleEnableReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state
        .broker
        .rules
        .schemas
        .set_validation_enabled(&name, req.enable)
    {
        Some(view) => {
            state.record_audit(
                "schema_validation.enable",
                &name,
                "ok",
                json!({ "enable": req.enable }),
            );
            (StatusCode::OK, Json(json!(view)))
        }
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Schema validation rule '{name}' not found"),
        ),
    }
}

/// Replace the evaluation order of all schema validation rules (`POST /api/v5/schema_validation/reorder`).
pub async fn reorder_schema_validations(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<ReorderRulesReq>,
) -> impl IntoResponse {
    match state.broker.rules.schemas.reorder_validations(&req.order) {
        Ok(rules) => {
            state.record_audit("schema_validation.reorder", "all", "ok", json!({}));
            (StatusCode::OK, Json(json!({ "data": rules })))
        }
        Err(err) => map_rule_err(err),
    }
}

/// Move a single schema validation rule (`POST /api/v5/schema_validation/{name}/move`).
pub async fn move_schema_validation(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<MoveRuleReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state
        .broker
        .rules
        .schemas
        .move_validation(&name, &req.position)
    {
        Ok(rules) => {
            state.record_audit(
                "schema_validation.move",
                &name,
                "ok",
                json!({ "position": req.position }),
            );
            (StatusCode::OK, Json(json!({ "data": rules })))
        }
        Err(err) => map_rule_err(err),
    }
}

/// Return runtime counters for a single validation rule (`GET /api/v5/schema_validation/{name}/metrics`).
pub async fn get_schema_validation_metrics(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.rules.schemas.validation_rule_metrics(&name) {
        Some(m) => (StatusCode::OK, Json(json!(m))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Schema validation rule '{name}' not found"),
        ),
    }
}

/// Dry-run a schema validation rule without mutating live rules or metrics (`POST /api/v5/schema_validation/test`).
pub async fn test_schema_validation(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<TestValidationReq>,
) -> impl IntoResponse {
    let payload_bytes = match decode_sample_payload(&req.payload, req.payload_encoding.as_deref()) {
        Ok(b) => b,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, "INVALID_PAYLOAD", err),
    };
    let rule = if let Some(inline) = req.rule {
        inline.into_validation_rule()
    } else if let Some(ref rule_name) = req.rule_name {
        let Some(view) = state.broker.rules.schemas.get_validation(rule_name) else {
            return api_error(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("Schema validation rule '{rule_name}' not found"),
            );
        };
        ValidationRule {
            name: view.name,
            enable: view.enable,
            description: view.description,
            topics: view.topics,
            checks: view.checks,
            strategy: view.strategy,
            failure_action: view.failure_action,
        }
    } else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "MISSING_RULE",
            "Either 'rule' or 'rule_name' must be provided",
        );
    };

    match state
        .broker
        .rules
        .schemas
        .dry_run_validation(&rule, &req.topic, &payload_bytes)
    {
        Ok(result) => (StatusCode::OK, Json(json!(result))),
        Err(err) => api_error(StatusCode::BAD_REQUEST, "INVALID_RULE", err),
    }
}
