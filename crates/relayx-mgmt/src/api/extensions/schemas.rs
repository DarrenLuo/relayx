//! Schema Registry CRUD & payload validation REST handlers (`/api/v5/schemas`).

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_rule_engine::SchemaDefinition;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// List all registered schemas (`GET /api/v5/schemas`).
pub async fn list_schemas(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let data = state.broker.rules.schemas.list_schemas();
    Json(paginated_json(data, p.page, p.limit))
}

/// Fetch a single schema definition by name (`GET /api/v5/schemas/{name}`).
pub async fn get_schema(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.rules.schemas.get_schema(&name) {
        Some(s) => (StatusCode::OK, Json(json!(s))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Schema '{}' not found", name),
        ),
    }
}

/// Register or update a JSON/Protobuf/Avro schema (`POST /api/v5/schemas`).
pub async fn create_schema(
    State(state): State<Arc<MgmtState>>,
    Json(schema): Json<SchemaDefinition>,
) -> impl IntoResponse {
    let name = schema.name.clone();
    match state.broker.rules.schemas.upsert_schema(schema) {
        Ok(view) => {
            state.record_audit(
                "schema.create",
                &name,
                "ok",
                json!({ "type": view.schema_type }),
            );
            (StatusCode::CREATED, Json(json!(view)))
        }
        Err(msg) => api_error(StatusCode::BAD_REQUEST, "BAD_SCHEMA", msg),
    }
}

/// Delete a registered schema by name (`DELETE /api/v5/schemas/{name}`).
pub async fn delete_schema(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    if state.broker.rules.schemas.delete_schema(&name) {
        state.record_audit("schema.delete", &name, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Schema '{}' not found", name),
        )
    }
}

/// Request body for `POST /api/v5/schemas/validate`.
#[derive(Deserialize)]
pub struct ValidateSchemaReq {
    /// Target schema name in the registry.
    pub schema_name: String,
    /// Raw JSON value or string payload to validate.
    pub payload: Value,
    /// Optional Protobuf message type name.
    #[serde(default)]
    pub message_type: Option<String>,
}

/// Validate a sample payload against a registered schema (`POST /api/v5/schemas/validate`).
pub async fn validate_schema(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<ValidateSchemaReq>,
) -> impl IntoResponse {
    if state
        .broker
        .rules
        .schemas
        .get_schema(&req.schema_name)
        .is_none()
    {
        return api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Schema '{}' not found", req.schema_name),
        );
    }
    let bytes = match &req.payload {
        Value::String(s) => s.as_bytes().to_vec(),
        other => serde_json::to_vec(other).unwrap_or_default(),
    };
    match state.broker.rules.schemas.validate_with_schema(
        &req.schema_name,
        &bytes,
        req.message_type.as_deref(),
    ) {
        Ok(()) => (StatusCode::OK, Json(json!({ "valid": true, "errors": [] }))),
        Err(errs) => (
            StatusCode::OK,
            Json(json!({ "valid": false, "errors": errs })),
        ),
    }
}
