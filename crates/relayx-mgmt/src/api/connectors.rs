//! Three-Layer EMQX v5 Data Integration Resource API:
//! Connectors (`/api/v5/connectors`), Outbound Actions (`/api/v5/actions`), and Inbound Sources (`/api/v5/sources`).

use crate::api::{
    api_error, encrypt_config, paginated_json, percent_decode, run_lifecycle, PaginationQuery,
};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_bridges::connector::{redact_url, SECRET_MASK};
use relayx_bridges::{
    ActionConfig, BridgeError, ConnectorConfig, ConnectorKind, ConnectorView, OAuth2Config,
    SourceConfig,
};
use relayx_security::SecretVault;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Query parameters for `DELETE /api/v5/connectors/{name}`.
#[derive(Debug, Default, Deserialize)]
pub struct DeleteConnectorQuery {
    /// When `true`, cascade-delete dependent Actions and Sources referencing this connector.
    #[serde(default)]
    pub force: bool,
}

/// Partial or full update request body for `PUT /api/v5/connectors/{name}`.
#[derive(Debug, Deserialize)]
pub struct UpdateConnectorReq {
    /// Optional replacement connector protocol kind (accepts `"kind"` or `"type"`).
    #[serde(default, alias = "type")]
    pub kind: Option<ConnectorKind>,
    /// Optional enable/disable flag.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Partial protocol config. Omitted fields and masked credentials are preserved.
    #[serde(default)]
    pub config: Option<Value>,
    /// Partial OAuth 2.0 configuration, validated after merging with stored credentials.
    #[serde(default)]
    pub oauth2: Option<Value>,
    /// Optional updated description.
    #[serde(default)]
    pub description: Option<String>,
}

/// Partial or full update request body for `PUT /api/v5/actions/{name}`.
#[derive(Debug, Deserialize)]
pub struct UpdateActionReq {
    /// Optional referenced connector name.
    #[serde(default)]
    pub connector: Option<String>,
    /// Optional enable/disable flag.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Optional action-specific parameter JSON.
    #[serde(default)]
    pub parameters: Option<Value>,
    /// Optional MQTT topic filters feeding this action.
    #[serde(default)]
    pub topics: Option<Vec<String>>,
    /// Optional updated description.
    #[serde(default)]
    pub description: Option<String>,
}

/// Partial or full update request body for `PUT /api/v5/sources/{name}`.
#[derive(Debug, Deserialize)]
pub struct UpdateSourceReq {
    /// Optional referenced connector name.
    #[serde(default)]
    pub connector: Option<String>,
    /// Optional enable/disable flag.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Optional source-specific parameter JSON.
    #[serde(default)]
    pub parameters: Option<Value>,
    /// Optional updated description.
    #[serde(default)]
    pub description: Option<String>,
}

fn connector_view_json(view: &ConnectorView) -> Value {
    let mut val = serde_json::to_value(view).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("type".to_string(), json!(view.kind.as_str()));
    }
    val
}

async fn encrypt_connector_secrets(
    vault: &SecretVault,
    cfg: &mut ConnectorConfig,
) -> Result<(), (StatusCode, Json<Value>)> {
    let aad_prefix = format!("connector:{}", cfg.name);
    encrypt_config(vault, &aad_prefix, &mut cfg.config).await?;
    if let Some(ref mut oauth2) = cfg.oauth2 {
        let aad = format!("{aad_prefix}:oauth2:client_secret");
        oauth2.client_secret = vault
            .encrypt_if_needed_async(&oauth2.client_secret, &aad)
            .await
            .map_err(|e| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "VAULT_ERROR",
                    format!("Failed to encrypt connector OAuth2 client_secret: {e}"),
                )
            })?;
    }
    Ok(())
}

fn map_bridge_error(err: BridgeError) -> (StatusCode, Json<Value>) {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("not found") {
        api_error(StatusCode::NOT_FOUND, "NOT_FOUND", msg)
    } else if lower.contains("already exists")
        || lower.contains("cannot be deleted while referenced")
        || lower.contains("cannot change kind")
    {
        api_error(StatusCode::CONFLICT, "CONFLICT", msg)
    } else {
        api_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", msg)
    }
}

// ----------------------------------------------------------------------------
// Connectors
// ----------------------------------------------------------------------------

/// List all registered connectors (`GET /api/v5/connectors`).
pub async fn list_connectors(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let items: Vec<Value> = state
        .broker
        .bridges
        .resources()
        .list_connectors()
        .iter()
        .map(connector_view_json)
        .collect();
    Json(paginated_json(items, p.page, p.limit))
}

/// Create a reusable external connector (`POST /api/v5/connectors`).
pub async fn create_connector(
    State(state): State<Arc<MgmtState>>,
    Json(mut cfg): Json<ConnectorConfig>,
) -> impl IntoResponse {
    if let Err(err) = encrypt_connector_secrets(&state.broker.security.vault, &mut cfg).await {
        return err;
    }
    let name = cfg.name.clone();
    let kind = cfg.kind.as_str().to_string();
    match run_lifecycle(state.broker.bridges.resources(), move |resources| {
        resources.create_connector(cfg)
    })
    .await
    {
        Ok(Ok(view)) => {
            state.record_audit("connector.create", &name, "ok", json!({ "kind": kind }));
            (StatusCode::CREATED, Json(connector_view_json(&view)))
        }
        Ok(Err(err)) => map_bridge_error(err),
        Err(response) => response,
    }
}

/// Retrieve a single connector by name (`GET /api/v5/connectors/{name}`).
pub async fn get_connector(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.bridges.resources().get_connector(&name) {
        Some(view) => (StatusCode::OK, Json(connector_view_json(&view))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Connector '{}' not found", name),
        ),
    }
}

// Match the array indices used in vault AAD. A view echoed back unchanged
// must not overwrite a credential or replace its URL with the sanitized one.
fn apply_connector_patch(stored: &mut Value, patch: Value) {
    match (stored, patch) {
        (_, Value::String(s)) if s == SECRET_MASK => {}
        (Value::String(old), Value::String(s)) if s == redact_url(old) => {}
        (Value::Object(old), Value::Object(fields)) => {
            for (key, value) in fields {
                apply_connector_patch(old.entry(key).or_insert(Value::Null), value);
            }
        }
        (Value::Array(old), Value::Array(items)) => {
            old.resize(items.len(), Value::Null);
            for (item, value) in old.iter_mut().zip(items) {
                apply_connector_patch(item, value);
            }
        }
        (old, value) => *old = value,
    }
}

/// Update an existing connector (`PUT /api/v5/connectors/{name}`).
pub async fn update_connector(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<UpdateConnectorReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let resources = state.broker.bridges.resources();
    let Some(mut existing) = resources.get_connector_raw(&name) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Connector '{}' not found", name),
        );
    };

    if req.kind.is_none()
        && req.config.is_none()
        && req.oauth2.is_none()
        && req.description.is_none()
    {
        if let Some(enabled) = req.enabled {
            let target = name.clone();
            return match run_lifecycle(resources, move |resources| {
                resources.set_connector_enabled(&target, enabled)
            })
            .await
            {
                Ok(Ok(view)) => {
                    state.record_audit(
                        "connector.update",
                        &name,
                        "ok",
                        json!({ "enabled": enabled }),
                    );
                    (StatusCode::OK, Json(connector_view_json(&view)))
                }
                Ok(Err(err)) => map_bridge_error(err),
                Err(response) => response,
            };
        }
    }

    if let Some(config) = req.config {
        apply_connector_patch(&mut existing.config, config);
    }
    if let Some(patch) = req.oauth2 {
        let mut oauth2 = json!(existing.oauth2);
        apply_connector_patch(&mut oauth2, patch);
        existing.oauth2 = match serde_json::from_value::<OAuth2Config>(oauth2) {
            Ok(cfg) => Some(cfg),
            Err(e) => {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "BAD_REQUEST",
                    format!("Invalid OAuth2 config: {e}"),
                )
            }
        };
    }
    let mut next = ConnectorConfig {
        kind: req.kind.unwrap_or(existing.kind),
        enabled: req.enabled.unwrap_or(existing.enabled),
        description: req.description.unwrap_or(existing.description),
        ..existing
    };
    if let Err(err) = encrypt_connector_secrets(&state.broker.security.vault, &mut next).await {
        return err;
    }
    let target = name.clone();
    match run_lifecycle(resources, move |resources| {
        resources.update_connector(&target, next)
    })
    .await
    {
        Ok(Ok(view)) => {
            state.record_audit("connector.update", &name, "ok", json!({}));
            (StatusCode::OK, Json(connector_view_json(&view)))
        }
        Ok(Err(err)) => map_bridge_error(err),
        Err(response) => response,
    }
}

/// Delete a connector (`DELETE /api/v5/connectors/{name}?force=false|true`).
pub async fn delete_connector(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Query(q): Query<DeleteConnectorQuery>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let target = name.clone();
    match run_lifecycle(state.broker.bridges.resources(), move |resources| {
        resources.delete_connector(&target, q.force)
    })
    .await
    {
        Ok(Ok(true)) => {
            state.record_audit("connector.delete", &name, "ok", json!({ "force": q.force }));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Ok(Ok(false)) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Connector '{}' not found", name),
        ),
        Ok(Err(err)) => map_bridge_error(err),
        Err(response) => response,
    }
}

/// Run a live connectivity and OAuth 2.0 health probe (`POST /api/v5/connectors/{name}/probe`).
pub async fn probe_connector(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state
        .broker
        .bridges
        .resources()
        .probe_connector(&name)
        .await
    {
        Ok(res) => {
            state.record_audit(
                "connector.probe",
                &name,
                if res.ok { "ok" } else { "error" },
                json!({ "status": res.status, "latency_ms": res.latency_ms }),
            );
            (StatusCode::OK, Json(json!(res)))
        }
        Err(err) => map_bridge_error(err),
    }
}

// ----------------------------------------------------------------------------
// Actions (Outbound Sinks)
// ----------------------------------------------------------------------------

/// List all registered outbound actions (`GET /api/v5/actions`).
pub async fn list_actions(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    Json(paginated_json(
        state.broker.bridges.resources().list_actions(),
        p.page,
        p.limit,
    ))
}

/// Create an outbound action bound to a connector (`POST /api/v5/actions`).
pub async fn create_action(
    State(state): State<Arc<MgmtState>>,
    Json(cfg): Json<ActionConfig>,
) -> impl IntoResponse {
    let name = cfg.name.clone();
    let connector = cfg.connector.clone();
    match run_lifecycle(state.broker.bridges.resources(), move |resources| {
        resources.create_action(cfg)
    })
    .await
    {
        Ok(Ok(view)) => {
            state.record_audit(
                "action.create",
                &name,
                "ok",
                json!({ "connector": connector }),
            );
            (StatusCode::CREATED, Json(json!(view)))
        }
        Ok(Err(err)) => map_bridge_error(err),
        Err(response) => response,
    }
}

/// Retrieve a single outbound action (`GET /api/v5/actions/{name}`).
pub async fn get_action(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.bridges.resources().get_action(&name) {
        Some(view) => (StatusCode::OK, Json(json!(view))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Action '{}' not found", name),
        ),
    }
}

/// Update an existing outbound action (`PUT /api/v5/actions/{name}`).
pub async fn update_action(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<UpdateActionReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let resources = state.broker.bridges.resources();
    let Some(existing) = resources.get_action(&name) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Action '{}' not found", name),
        );
    };
    let next = ActionConfig {
        name: name.clone(),
        connector: req.connector.unwrap_or(existing.connector),
        enabled: req.enabled.unwrap_or(existing.enabled),
        parameters: req.parameters.unwrap_or(existing.parameters),
        topics: req.topics.unwrap_or(existing.topics),
        description: req.description.unwrap_or(existing.description),
    };
    let target = name.clone();
    match run_lifecycle(resources, move |resources| {
        resources.update_action(&target, next)
    })
    .await
    {
        Ok(Ok(view)) => {
            state.record_audit("action.update", &name, "ok", json!({}));
            (StatusCode::OK, Json(json!(view)))
        }
        Ok(Err(err)) => map_bridge_error(err),
        Err(response) => response,
    }
}

/// Delete an outbound action (`DELETE /api/v5/actions/{name}`).
pub async fn delete_action(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let target = name.clone();
    match run_lifecycle(state.broker.bridges.resources(), move |resources| {
        resources.delete_action(&target)
    })
    .await
    {
        Ok(true) => {
            state.record_audit("action.delete", &name, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Ok(false) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Action '{}' not found", name),
        ),
        Err(response) => response,
    }
}

// ----------------------------------------------------------------------------
// Sources (Inbound Ingress)
// ----------------------------------------------------------------------------

/// List all registered inbound sources (`GET /api/v5/sources`).
pub async fn list_sources(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    Json(paginated_json(
        state.broker.bridges.resources().list_sources(),
        p.page,
        p.limit,
    ))
}

/// Create an inbound source bound to an ingress-capable connector (`POST /api/v5/sources`).
pub async fn create_source(
    State(state): State<Arc<MgmtState>>,
    Json(cfg): Json<SourceConfig>,
) -> impl IntoResponse {
    let name = cfg.name.clone();
    let connector = cfg.connector.clone();
    match run_lifecycle(state.broker.bridges.resources(), move |resources| {
        resources.create_source(cfg)
    })
    .await
    {
        Ok(Ok(view)) => {
            state.record_audit(
                "source.create",
                &name,
                "ok",
                json!({ "connector": connector }),
            );
            (StatusCode::CREATED, Json(json!(view)))
        }
        Ok(Err(err)) => map_bridge_error(err),
        Err(response) => response,
    }
}

/// Retrieve a single inbound source (`GET /api/v5/sources/{name}`).
pub async fn get_source(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.bridges.resources().get_source(&name) {
        Some(view) => (StatusCode::OK, Json(json!(view))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Source '{}' not found", name),
        ),
    }
}

/// Update an existing inbound source (`PUT /api/v5/sources/{name}`).
pub async fn update_source(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<UpdateSourceReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let resources = state.broker.bridges.resources();
    let Some(existing) = resources.get_source(&name) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Source '{}' not found", name),
        );
    };
    let next = SourceConfig {
        name: name.clone(),
        connector: req.connector.unwrap_or(existing.connector),
        enabled: req.enabled.unwrap_or(existing.enabled),
        parameters: req.parameters.unwrap_or(existing.parameters),
        description: req.description.unwrap_or(existing.description),
    };
    let target = name.clone();
    match run_lifecycle(resources, move |resources| {
        resources.update_source(&target, next)
    })
    .await
    {
        Ok(Ok(view)) => {
            state.record_audit("source.update", &name, "ok", json!({}));
            (StatusCode::OK, Json(json!(view)))
        }
        Ok(Err(err)) => map_bridge_error(err),
        Err(response) => response,
    }
}

/// Delete an inbound source (`DELETE /api/v5/sources/{name}`).
pub async fn delete_source(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let target = name.clone();
    match run_lifecycle(state.broker.bridges.resources(), move |resources| {
        resources.delete_source(&target)
    })
    .await
    {
        Ok(true) => {
            state.record_audit("source.delete", &name, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Ok(false) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Source '{}' not found", name),
        ),
        Err(response) => response,
    }
}
