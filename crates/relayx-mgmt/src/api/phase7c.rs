//! Phase 7C Management REST API handlers:
//! - TLS-PSK credential store & hot reload (`/api/v5/psk`, `/api/v5/psk/{id}`, `/api/v5/psk/reload`)
//! - A2A Agent Registry & discovery (`/api/v5/a2a/agents`, `/api/v5/a2a/discover`, `/heartbeat`)
//! - External Subscriptions manager (`/api/v5/extsub`, `/api/v5/extsub/{name}`, `/start`, `/stop`).

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_gateway::{A2aDiscoveryFilter, AgentCard, ExtSubSourceType, ExtSubSpec, GatewayError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path as FsPath;
use std::sync::Arc;

// ----------------------------------------------------------------------------
// TLS-PSK Store (`/api/v5/psk`)
// ----------------------------------------------------------------------------

/// Request body for `POST /api/v5/psk`.
#[derive(Debug, Deserialize)]
pub struct UpsertPskReq {
    /// PSK identity string (client ID or NB-IoT IMEI/IMSI).
    pub id: String,
    /// Optional raw or `hex:<hex>` secret string.
    #[serde(default)]
    pub secret: Option<String>,
    /// Optional explicit hex-encoded PSK secret.
    #[serde(default)]
    pub secret_hex: Option<String>,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Optional enabled toggle (defaults to `true`).
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Optional query parameters for `DELETE /api/v5/psk` (single-ID delete or full clear).
#[derive(Debug, Default, Deserialize)]
pub struct DeletePskQuery {
    /// When provided, removes only this PSK identity; when omitted, clears all PSK entries.
    pub id: Option<String>,
}

/// Request body for `POST /api/v5/psk/reload`.
#[derive(Debug, Default, Deserialize)]
pub struct ReloadPskReq {
    /// Inline CSV PSK table (`id:secret` or `id,secret`).
    #[serde(default)]
    pub csv: Option<String>,
    /// Inline JSON PSK payload (`{"id":"secret"}` object or record array).
    #[serde(default)]
    pub json: Option<Value>,
    /// Optional filesystem path to reload atomically (`.json` or CSV).
    #[serde(default)]
    pub file_path: Option<String>,
    /// CSV delimiter character (defaults to `':'`).
    #[serde(default)]
    pub separator: Option<char>,
}

fn map_gateway_error(err: GatewayError) -> (StatusCode, Json<Value>) {
    match err {
        GatewayError::AlreadyRunning(msg) => {
            api_error(StatusCode::CONFLICT, "ALREADY_RUNNING", msg)
        }
        GatewayError::NotRunning(msg) => {
            if msg.to_ascii_lowercase().contains("not found") {
                api_error(StatusCode::NOT_FOUND, "NOT_FOUND", msg)
            } else {
                api_error(StatusCode::CONFLICT, "NOT_RUNNING", msg)
            }
        }
        other => {
            let msg = other.to_string();
            let lower = msg.to_ascii_lowercase();
            if lower.contains("already exists") {
                api_error(StatusCode::CONFLICT, "ALREADY_EXISTS", msg)
            } else if lower.contains("not registered") || lower.contains("not found") {
                api_error(StatusCode::NOT_FOUND, "NOT_FOUND", msg)
            } else {
                api_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", msg)
            }
        }
    }
}

/// List stored TLS-PSK identities (secret bytes redacted) and store metrics (`GET /api/v5/psk`).
pub async fn list_psks(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let store = state.broker.gateways.psk_store();
    let mut body = paginated_json(store.list(), p.page, p.limit);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("metrics".to_string(), json!(store.metrics()));
    }
    Json(body)
}

/// Upsert a TLS-PSK identity (`POST /api/v5/psk`).
pub async fn upsert_psk(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<UpsertPskReq>,
) -> impl IntoResponse {
    let store = state.broker.gateways.psk_store();
    let id = req.id.trim().to_string();
    let res = if let Some(hex_val) = req.secret_hex.as_deref() {
        store.upsert_hex(&id, hex_val, req.description)
    } else if let Some(raw) = req.secret.as_deref() {
        store.upsert_encoded(&id, raw, req.description)
    } else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "either 'secret' or 'secret_hex' is required",
        );
    };

    match res {
        Ok(mut view) => {
            if let Some(false) = req.enabled {
                if let Ok(updated) = store.set_enabled(&id, false) {
                    view = updated;
                }
            }
            state.record_audit("psk.upsert", &id, "ok", json!({ "enabled": view.enabled }));
            (StatusCode::CREATED, Json(json!(view)))
        }
        Err(err) => map_gateway_error(err),
    }
}

/// Remove a single TLS-PSK identity by path ID (`DELETE /api/v5/psk/{id}`).
pub async fn delete_psk_by_id(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    if state.broker.gateways.psk_store().remove(&id) {
        state.record_audit("psk.delete", &id, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("PSK identity '{}' not found", id),
        )
    }
}

/// Delete a single PSK identity (`?id=...`) or clear the entire PSK store (`DELETE /api/v5/psk`).
pub async fn delete_psk(
    State(state): State<Arc<MgmtState>>,
    Query(q): Query<DeletePskQuery>,
) -> impl IntoResponse {
    let store = state.broker.gateways.psk_store();
    if let Some(id) = q.id {
        if store.remove(&id) {
            state.record_audit("psk.delete", &id, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        } else {
            api_error(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("PSK identity '{}' not found", id),
            )
        }
    } else {
        let prev = store.len();
        store.clear();
        state.record_audit("psk.clear", "*", "ok", json!({ "cleared": prev }));
        (StatusCode::NO_CONTENT, Json(json!({})))
    }
}

/// Atomically hot-reload the TLS-PSK store from JSON, CSV, or a disk file (`POST /api/v5/psk/reload`).
pub async fn reload_psks(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<ReloadPskReq>,
) -> impl IntoResponse {
    let store = state.broker.gateways.psk_store();
    let sep = req.separator.unwrap_or(':');
    let res = if let Some(fp) = req.file_path.filter(|s| !s.trim().is_empty()) {
        match crate::api::run_lifecycle(&store, move |store| {
            store.hot_reload_file(FsPath::new(&fp), sep)
        })
        .await
        {
            Ok(result) => result,
            Err(err) => return err,
        }
    } else if let Some(json_val) = req.json {
        let raw = match json_val {
            Value::String(s) => s,
            other => other.to_string(),
        };
        store.hot_reload_json(&raw)
    } else if let Some(csv) = req.csv.as_deref() {
        store.hot_reload_csv(csv, sep)
    } else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "provide 'csv', 'json', or 'file_path' for PSK hot reload",
        );
    };

    match res {
        Ok(reloaded) => {
            let metrics = store.metrics();
            state.record_audit("psk.reload", "store", "ok", json!({ "reloaded": reloaded }));
            (
                StatusCode::OK,
                Json(json!({ "reloaded": reloaded, "metrics": metrics })),
            )
        }
        Err(err) => map_gateway_error(err),
    }
}

// ----------------------------------------------------------------------------
// A2A Agent Registry (`/api/v5/a2a/*`)
// ----------------------------------------------------------------------------

/// Query parameters for `GET /api/v5/a2a/agents`.
#[derive(Debug, Default, Deserialize)]
pub struct A2aListQuery {
    /// Optional namespace filter.
    pub namespace: Option<String>,
    /// Optional 1-based page number.
    pub page: Option<usize>,
    /// Optional page size limit.
    pub limit: Option<usize>,
}

/// Query parameters for `DELETE /api/v5/a2a/agents` and `GET/DELETE /api/v5/a2a/agents/{id}`.
#[derive(Debug, Default, Deserialize)]
pub struct A2aAgentQuery {
    /// Target agent namespace (defaults to `"default"`).
    pub namespace: Option<String>,
    /// Optional `agent_id` when targeting collection `DELETE /api/v5/a2a/agents`.
    pub agent_id: Option<String>,
}

/// Optional JSON body for `POST /api/v5/a2a/agents/{id}/heartbeat`.
#[derive(Debug, Default, Deserialize)]
pub struct A2aHeartbeatReq {
    /// Optional namespace override (defaults to query param or `"default"`).
    #[serde(default)]
    pub namespace: Option<String>,
    /// Optional updated TTL in seconds.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Query parameters for `GET /api/v5/a2a/discover`.
#[derive(Debug, Default, Deserialize)]
pub struct A2aDiscoverQuery {
    /// Optional namespace filter.
    pub namespace: Option<String>,
    /// Optional capability filter (case-insensitive).
    pub capability: Option<String>,
    /// Optional skill ID, name, or tag filter (case-insensitive).
    pub skill: Option<String>,
    /// Optional substring query against `agent_id`, `name`, or `description`.
    pub query: Option<String>,
    /// Optional 1-based page number.
    pub page: Option<usize>,
    /// Optional page size limit.
    pub limit: Option<usize>,
}

/// List active A2A agent cards (`GET /api/v5/a2a/agents`).
pub async fn list_a2a_agents(
    State(state): State<Arc<MgmtState>>,
    Query(q): Query<A2aListQuery>,
) -> Json<Value> {
    let cards = state.broker.a2a.list(q.namespace.as_deref());
    let mut body = paginated_json(cards, q.page, q.limit);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("metrics".to_string(), json!(state.broker.a2a.metrics()));
    }
    Json(body)
}

/// Register or update an A2A [`AgentCard`] (`POST /api/v5/a2a/agents`).
pub async fn register_a2a_agent(
    State(state): State<Arc<MgmtState>>,
    Json(card): Json<AgentCard>,
) -> impl IntoResponse {
    match state.broker.register_a2a_agent(card) {
        Ok(registered) => {
            state.record_audit(
                "a2a.register",
                format!("{}/{}", registered.namespace, registered.agent_id),
                "ok",
                json!({ "ttl_secs": registered.ttl_secs }),
            );
            (StatusCode::CREATED, Json(json!(registered)))
        }
        Err(err) => api_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", err),
    }
}

/// Unregister an A2A agent card by query (`DELETE /api/v5/a2a/agents?agent_id=...&namespace=...`).
pub async fn delete_a2a_agent_query(
    State(state): State<Arc<MgmtState>>,
    Query(q): Query<A2aAgentQuery>,
) -> impl IntoResponse {
    let Some(agent_id) = q.agent_id.as_deref().filter(|s| !s.trim().is_empty()) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "query parameter 'agent_id' is required",
        );
    };
    let ns = q.namespace.as_deref().unwrap_or("default");
    if state.broker.unregister_a2a_agent(ns, agent_id) {
        state.record_audit(
            "a2a.unregister",
            format!("{ns}/{agent_id}"),
            "ok",
            json!({}),
        );
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("A2A agent '{ns}/{agent_id}' not found"),
        )
    }
}

/// Inspect a single active A2A agent card (`GET /api/v5/a2a/agents/{id}`).
pub async fn get_a2a_agent(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
    Query(q): Query<A2aAgentQuery>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    let ns = q.namespace.as_deref().unwrap_or("default");
    match state.broker.a2a.get(ns, &id) {
        Some(card) => (StatusCode::OK, Json(json!(card))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("A2A agent '{ns}/{id}' not found"),
        ),
    }
}

/// Unregister an A2A agent card by ID (`DELETE /api/v5/a2a/agents/{id}`).
pub async fn delete_a2a_agent(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
    Query(q): Query<A2aAgentQuery>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    let ns = q.namespace.as_deref().unwrap_or("default");
    if state.broker.unregister_a2a_agent(ns, &id) {
        state.record_audit("a2a.unregister", format!("{ns}/{id}"), "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("A2A agent '{ns}/{id}' not found"),
        )
    }
}

/// Refresh an A2A agent card's heartbeat & optional TTL (`POST /api/v5/a2a/agents/{id}/heartbeat`).
pub async fn heartbeat_a2a_agent(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
    Query(q): Query<A2aAgentQuery>,
    body: Option<Json<A2aHeartbeatReq>>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let ns = req
        .namespace
        .as_deref()
        .or(q.namespace.as_deref())
        .unwrap_or("default");
    match state.broker.a2a.heartbeat(ns, &id, req.ttl_secs) {
        Ok(card) => (StatusCode::OK, Json(json!(card))),
        Err(err) => map_gateway_error(err),
    }
}

/// Discover active A2A agent cards by namespace, capability, skill, or text query (`GET /api/v5/a2a/discover`).
pub async fn discover_a2a_agents(
    State(state): State<Arc<MgmtState>>,
    Query(q): Query<A2aDiscoverQuery>,
) -> Json<Value> {
    let filter = A2aDiscoveryFilter {
        namespace: q.namespace,
        capability: q.capability,
        skill: q.skill,
        query: q.query,
    };
    let cards = state.broker.a2a.discover(&filter);
    Json(paginated_json(cards, q.page, q.limit))
}

// ----------------------------------------------------------------------------
// External Subscriptions (`/api/v5/extsub`)
// ----------------------------------------------------------------------------

/// Partial or full update body for `PUT /api/v5/extsub/{name}`.
#[derive(Debug, Deserialize)]
pub struct UpdateExtSubReq {
    /// Optional replacement source protocol (`mqtt`, `kafka`, `rabbitmq`, `nats`).
    #[serde(default)]
    pub source_type: Option<ExtSubSourceType>,
    /// Optional replacement remote broker endpoint.
    #[serde(default)]
    pub remote_endpoint: Option<String>,
    /// Optional replacement remote topic/queue/subject.
    #[serde(default)]
    pub remote_topic: Option<String>,
    /// Optional replacement local topic prefix.
    #[serde(default)]
    pub local_topic_prefix: Option<String>,
    /// Optional replacement local publish QoS (`0`, `1`, `2`).
    #[serde(default)]
    pub qos: Option<u8>,
    /// Optional enable/disable lifecycle toggle.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Optional replacement source-specific config map.
    #[serde(default)]
    pub config: Option<HashMap<String, Value>>,
}

/// List all configured external subscriptions and aggregate metrics (`GET /api/v5/extsub`).
pub async fn list_extsubs(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let mut body = paginated_json(state.broker.extsub.list(), p.page, p.limit);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("metrics".to_string(), json!(state.broker.extsub.metrics()));
    }
    Json(body)
}

/// Create a new external subscription (`POST /api/v5/extsub`).
pub async fn create_extsub(
    State(state): State<Arc<MgmtState>>,
    Json(spec): Json<ExtSubSpec>,
) -> impl IntoResponse {
    let name = spec.name.clone();
    match state.broker.extsub.create(spec) {
        Ok(view) => {
            state.record_audit(
                "extsub.create",
                &name,
                "ok",
                json!({ "status": view.status }),
            );
            (StatusCode::CREATED, Json(json!(view)))
        }
        Err(err) => map_gateway_error(err),
    }
}

/// Inspect a single external subscription (`GET /api/v5/extsub/{name}`).
pub async fn get_extsub(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.extsub.get(&name) {
        Some(view) => (StatusCode::OK, Json(json!(view))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("External subscription '{}' not found", name),
        ),
    }
}

/// Update an existing external subscription (`PUT /api/v5/extsub/{name}`).
pub async fn update_extsub(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<UpdateExtSubReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let Some(existing) = state.broker.extsub.get(&name) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("External subscription '{}' not found", name),
        );
    };
    let next = ExtSubSpec {
        name: name.clone(),
        source_type: req.source_type.unwrap_or(existing.spec.source_type),
        remote_endpoint: req.remote_endpoint.unwrap_or(existing.spec.remote_endpoint),
        remote_topic: req.remote_topic.unwrap_or(existing.spec.remote_topic),
        local_topic_prefix: req
            .local_topic_prefix
            .unwrap_or(existing.spec.local_topic_prefix),
        qos: req.qos.unwrap_or(existing.spec.qos),
        enabled: req.enabled.unwrap_or(existing.spec.enabled),
        config: req.config.unwrap_or(existing.spec.config),
    };
    match state.broker.extsub.update(&name, next) {
        Ok(view) => {
            state.record_audit(
                "extsub.update",
                &name,
                "ok",
                json!({ "status": view.status }),
            );
            (StatusCode::OK, Json(json!(view)))
        }
        Err(err) => map_gateway_error(err),
    }
}

/// Delete an external subscription (`DELETE /api/v5/extsub/{name}`).
pub async fn delete_extsub(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.extsub.delete(&name) {
        Ok(_) => {
            state.record_audit("extsub.delete", &name, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Err(err) => map_gateway_error(err),
    }
}

/// Start a stopped external subscription (`POST /api/v5/extsub/{name}/start`).
pub async fn start_extsub(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.extsub.start(&name) {
        Ok(view) => {
            state.record_audit("extsub.start", &name, "ok", json!({}));
            (StatusCode::OK, Json(json!(view)))
        }
        Err(err) => map_gateway_error(err),
    }
}

/// Stop a running external subscription (`POST /api/v5/extsub/{name}/stop`).
pub async fn stop_extsub(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.extsub.stop(&name) {
        Ok(view) => {
            state.record_audit("extsub.stop", &name, "ok", json!({}));
            (StatusCode::OK, Json(json!(view)))
        }
        Err(err) => map_gateway_error(err),
    }
}
