//! Ordered AuthN & AuthZ Multi-Source Chains and Bulk CSV Credential Import
//! (`/api/v5/authentication`, `/api/v5/authorization/sources`, `/api/v5/authentication/users/import_csv`).

use crate::api::{
    api_error, apply_config_patch, encrypt_config, paginated_json, percent_decode, PaginationQuery,
};
use crate::state::MgmtState;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use relayx_bridges::connector::redacted_config;
use relayx_security::{
    AuthnSource, AuthnSourceView, AuthzSource, AuthzSourceView, ChainError, Position,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

fn default_true() -> bool {
    true
}

/// Request body for `POST /api/v5/authentication`.
#[derive(Debug, Deserialize)]
pub struct CreateAuthnSourceReq {
    /// Unique AuthN source identifier (e.g. `"password_based:postgresql"`).
    pub id: String,
    /// Optional authentication mechanism (defaults to `"jwt"`, `"cinfo"`, or `"password_based"`).
    #[serde(default)]
    pub mechanism: Option<String>,
    /// Backend provider name (accepts `"backend"` or `"type"`).
    #[serde(alias = "type")]
    pub backend: String,
    /// Whether this source is actively evaluated (accepts `"enabled"` or `"enable"`).
    #[serde(default = "default_true", alias = "enable")]
    pub enabled: bool,
    /// Optional backend-specific JSON configuration.
    #[serde(default)]
    pub config: Value,
}

/// Request body for `POST /api/v5/authorization/sources`.
#[derive(Debug, Deserialize)]
pub struct CreateAuthzSourceReq {
    /// Unique AuthZ source identifier (e.g. `"postgresql"`, `"http"`).
    pub id: String,
    /// Authorization backend type (accepts `"type"`, `"backend"`, or `"kind"`).
    #[serde(rename = "type", alias = "backend", alias = "kind")]
    pub kind: String,
    /// Whether this source is actively evaluated (accepts `"enabled"` or `"enable"`).
    #[serde(default = "default_true", alias = "enable")]
    pub enabled: bool,
    /// Optional backend-specific JSON configuration.
    #[serde(default)]
    pub config: Value,
}

/// Request body for `PUT /api/v5/authentication/{id}` and `PUT /api/v5/authorization/sources/{id}`.
#[derive(Debug, Deserialize)]
pub struct UpdateChainSourceReq {
    /// Optional updated enable flag (accepts `"enabled"` or `"enable"`).
    #[serde(default, alias = "enable")]
    pub enabled: Option<bool>,
    /// Partial backend configuration. Omitted fields and masked credentials are preserved.
    #[serde(default)]
    pub config: Option<Value>,
}

/// Request body for `POST /api/v5/authentication/{id}/position` and
/// `POST /api/v5/authorization/sources/{id}/position`.
#[derive(Debug, Deserialize)]
pub struct MoveChainSourceReq {
    /// Target chain position (`"front"`, `"rear"`, `"before:<id>"`, or `"after:<id>"`).
    pub position: String,
}

/// JSON request envelope for `POST /api/v5/authentication/users/import_csv`.
#[derive(Debug, Deserialize)]
pub struct ImportUsersCsvReq {
    /// Raw RFC 4180 CSV content (`username,password,is_superuser[,salt]`).
    pub csv: String,
}

fn authn_view_json(view: &AuthnSourceView) -> Value {
    json!({
        "id": view.source.id,
        "mechanism": view.source.mechanism,
        "backend": view.source.backend,
        "type": view.source.backend,
        "enable": view.source.enable,
        "enabled": view.source.enable,
        "config": redacted_config(&view.source.config),
        "position": view.position,
        "metrics": view.metrics,
    })
}

fn authz_view_json(view: &AuthzSourceView) -> Value {
    json!({
        "id": view.source.id,
        "type": view.source.kind,
        "kind": view.source.kind,
        "backend": view.source.kind,
        "enable": view.source.enable,
        "enabled": view.source.enable,
        "config": redacted_config(&view.source.config),
        "position": view.position,
        "metrics": view.metrics,
    })
}

fn map_chain_error(err: ChainError) -> (StatusCode, Json<Value>) {
    match err {
        ChainError::DuplicateSource(_) => {
            api_error(StatusCode::CONFLICT, "ALREADY_EXISTS", err.to_string())
        }
        ChainError::NotFound(_) => api_error(StatusCode::NOT_FOUND, "NOT_FOUND", err.to_string()),
        ChainError::InvalidPosition(_) | ChainError::InvalidSource(_) => {
            api_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", err.to_string())
        }
    }
}

fn infer_authn_mechanism(mechanism: Option<String>, backend: &str) -> String {
    if let Some(m) = mechanism {
        let trimmed = m.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    match backend.trim().to_ascii_lowercase().as_str() {
        "jwt" => "jwt".to_string(),
        "cinfo" => "cinfo".to_string(),
        _ => "password_based".to_string(),
    }
}

/// List all ordered AuthN chain sources with live metrics (`GET /api/v5/authentication`).
pub async fn list_authn_sources(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let items: Vec<Value> = state
        .broker
        .security
        .authn_chain
        .list()
        .iter()
        .map(authn_view_json)
        .collect();
    Json(paginated_json(items, p.page, p.limit))
}

/// Append a new AuthN source to the authentication chain (`POST /api/v5/authentication`).
pub async fn create_authn_source(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<CreateAuthnSourceReq>,
) -> impl IntoResponse {
    let id = req.id.trim().to_string();
    let backend = req.backend.trim().to_string();
    let mechanism = infer_authn_mechanism(req.mechanism, &backend);
    let mut source = AuthnSource {
        id: id.clone(),
        mechanism,
        backend,
        enable: req.enabled,
        config: req.config,
    };
    if let Err(err) = state.broker.security.validate_authn_source(&source) {
        return map_chain_error(err);
    }
    if let Err(err) = encrypt_config(
        &state.broker.security.vault,
        &format!("authn:{id}"),
        &mut source.config,
    )
    .await
    {
        return err;
    }
    match state.broker.security.authn_chain.add_source(source) {
        Ok(view) => {
            state.record_audit("authn.chain.create", &id, "ok", json!({}));
            (StatusCode::CREATED, Json(authn_view_json(&view)))
        }
        Err(err) => map_chain_error(err),
    }
}

/// Inspect a single AuthN chain source by ID (`GET /api/v5/authentication/{id}`).
pub async fn get_authn_source(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.security.authn_chain.get(&id) {
        Some(view) => (StatusCode::OK, Json(authn_view_json(&view))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Authentication source '{}' not found", id),
        ),
    }
}

/// Update an AuthN chain source's enabled state or configuration (`PUT /api/v5/authentication/{id}`).
pub async fn update_authn_source(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
    Json(mut req): Json<UpdateChainSourceReq>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    let chain = &state.broker.security.authn_chain;
    if let Some(patch) = req.config {
        let Some(view) = chain.get(&id) else {
            return map_chain_error(ChainError::NotFound(id));
        };
        let mut cfg = view.source.config;
        apply_config_patch(&mut cfg, patch);
        if let Err(err) = encrypt_config(
            &state.broker.security.vault,
            &format!("authn:{id}"),
            &mut cfg,
        )
        .await
        {
            return err;
        }
        req.config = Some(cfg);
    }
    match chain.update_source(&id, req.enabled, req.config) {
        Ok(view) => {
            state.record_audit(
                "authn.chain.update",
                &id,
                "ok",
                json!({ "enabled": view.source.enable }),
            );
            (StatusCode::OK, Json(authn_view_json(&view)))
        }
        Err(err) => map_chain_error(err),
    }
}

/// Delete an AuthN chain source (`DELETE /api/v5/authentication/{id}`).
pub async fn delete_authn_source(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.security.authn_chain.remove_source(&id) {
        Ok(_) => {
            state.record_audit("authn.chain.delete", &id, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Err(err) => map_chain_error(err),
    }
}

/// Reorder an AuthN chain source (`POST /api/v5/authentication/{id}/position`).
pub async fn move_authn_source(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
    Json(req): Json<MoveChainSourceReq>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    let pos = match Position::parse_str(&req.position) {
        Ok(p) => p,
        Err(err) => return map_chain_error(err),
    };
    match state.broker.security.authn_chain.move_source(&id, pos) {
        Ok(new_index) => {
            state.record_audit(
                "authn.chain.move",
                &id,
                "ok",
                json!({ "position": req.position, "index": new_index }),
            );
            let ordered: Vec<Value> = state
                .broker
                .security
                .authn_chain
                .list()
                .iter()
                .map(authn_view_json)
                .collect();
            (
                StatusCode::OK,
                Json(json!({ "id": id, "position": new_index, "data": ordered })),
            )
        }
        Err(err) => map_chain_error(err),
    }
}

/// Bulk-import built-in MQTT AuthN users from RFC 4180 CSV (`POST /api/v5/authentication/users/import_csv`).
///
/// Accepts either JSON `{ "csv": "..." }` or raw `text/csv` / `text/plain` payloads.
pub async fn import_users_csv(
    State(state): State<Arc<MgmtState>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let Ok(_permit) = state.csv_import_sem.clone().try_acquire_owned() else {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "TOO_MANY_REQUESTS",
            "CSV import capacity reached",
        );
    };
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let csv = if content_type.starts_with("text/csv") || content_type.starts_with("text/plain") {
        match std::str::from_utf8(&body) {
            Ok(s) => s.to_string(),
            Err(_) => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "BAD_REQUEST",
                    "CSV payload must be valid UTF-8",
                );
            }
        }
    } else {
        match serde_json::from_slice::<ImportUsersCsvReq>(&body) {
            Ok(req) => req.csv,
            Err(err) => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "BAD_REQUEST",
                    format!("Expected JSON object with 'csv' field or text/csv body: {err}"),
                );
            }
        }
    };

    if csv.trim().is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "CSV content cannot be empty",
        );
    }

    let (report, users) = match state
        .broker
        .security
        .import_users_csv_with_users_async(csv)
        .await
    {
        Ok(result) => result,
        Err(err) => return super::admin_error(err),
    };
    if state.broker.cluster.config.enabled {
        for user in users {
            state
                .broker
                .cluster
                .replicate_user_put(super::replicated_user(user));
        }
    }
    let outcome = if report.failed == 0 {
        "ok"
    } else if report.imported > 0 {
        "partial"
    } else {
        "failed"
    };
    state.record_audit(
        "authn.users.import_csv",
        "built_in_database",
        outcome,
        json!({
            "total_rows": report.total_rows,
            "imported": report.imported,
            "failed": report.failed,
        }),
    );
    (StatusCode::OK, Json(json!(report)))
}

/// List all ordered AuthZ chain sources with live metrics (`GET /api/v5/authorization/sources`).
pub async fn list_authz_sources(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let items: Vec<Value> = state
        .broker
        .security
        .authz_chain
        .list()
        .iter()
        .map(authz_view_json)
        .collect();
    Json(paginated_json(items, p.page, p.limit))
}

/// Append a new AuthZ source to the authorization chain (`POST /api/v5/authorization/sources`).
pub async fn create_authz_source(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<CreateAuthzSourceReq>,
) -> impl IntoResponse {
    let id = req.id.trim().to_string();
    let kind = req.kind.trim().to_string();
    let mut source = AuthzSource {
        id: id.clone(),
        kind,
        enable: req.enabled,
        config: req.config,
    };
    if let Err(err) = state.broker.security.validate_authz_source(&source) {
        return map_chain_error(err);
    }
    if let Err(err) = encrypt_config(
        &state.broker.security.vault,
        &format!("authz:{id}"),
        &mut source.config,
    )
    .await
    {
        return err;
    }
    match state.broker.security.authz_chain.add_source(source) {
        Ok(view) => {
            state.record_audit("authz.chain.create", &id, "ok", json!({}));
            (StatusCode::CREATED, Json(authz_view_json(&view)))
        }
        Err(err) => map_chain_error(err),
    }
}

/// Inspect a single AuthZ chain source by ID (`GET /api/v5/authorization/sources/{id}`).
pub async fn get_authz_source(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.security.authz_chain.get(&id) {
        Some(view) => (StatusCode::OK, Json(authz_view_json(&view))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Authorization source '{}' not found", id),
        ),
    }
}

/// Update an AuthZ chain source's enabled state or configuration (`PUT /api/v5/authorization/sources/{id}`).
pub async fn update_authz_source(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
    Json(mut req): Json<UpdateChainSourceReq>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    let chain = &state.broker.security.authz_chain;
    if let Some(patch) = req.config {
        let Some(view) = chain.get(&id) else {
            return map_chain_error(ChainError::NotFound(id));
        };
        let mut cfg = view.source.config;
        apply_config_patch(&mut cfg, patch);
        if let Err(err) = encrypt_config(
            &state.broker.security.vault,
            &format!("authz:{id}"),
            &mut cfg,
        )
        .await
        {
            return err;
        }
        req.config = Some(cfg);
    }
    match chain.update_source(&id, req.enabled, req.config) {
        Ok(view) => {
            state.record_audit(
                "authz.chain.update",
                &id,
                "ok",
                json!({ "enabled": view.source.enable }),
            );
            (StatusCode::OK, Json(authz_view_json(&view)))
        }
        Err(err) => map_chain_error(err),
    }
}

/// Delete an AuthZ chain source (`DELETE /api/v5/authorization/sources/{id}`).
pub async fn delete_authz_source(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.security.authz_chain.remove_source(&id) {
        Ok(_) => {
            state.record_audit("authz.chain.delete", &id, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Err(err) => map_chain_error(err),
    }
}

/// Reorder an AuthZ chain source (`POST /api/v5/authorization/sources/{id}/position`).
pub async fn move_authz_source(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
    Json(req): Json<MoveChainSourceReq>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    let pos = match Position::parse_str(&req.position) {
        Ok(p) => p,
        Err(err) => return map_chain_error(err),
    };
    match state.broker.security.authz_chain.move_source(&id, pos) {
        Ok(new_index) => {
            state.record_audit(
                "authz.chain.move",
                &id,
                "ok",
                json!({ "position": req.position, "index": new_index }),
            );
            let ordered: Vec<Value> = state
                .broker
                .security
                .authz_chain
                .list()
                .iter()
                .map(authz_view_json)
                .collect();
            (
                StatusCode::OK,
                Json(json!({ "id": id, "position": new_index, "data": ordered })),
            )
        }
        Err(err) => map_chain_error(err),
    }
}
