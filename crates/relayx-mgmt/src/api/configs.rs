//! Hot Runtime Configuration Read & Cluster-Replicated Update (`/api/v5/configs`).

use crate::api::api_error;
use crate::state::MgmtState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_cluster::ClusterError;
use relayx_common::redact::{redacted_config, SECRET_MASK};
use relayx_core::{is_node_local_config_key, json_values_equivalent, HOT_RELOADABLE_CONFIG_KEYS};
use relayx_security::SlowSubsConfig;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

// The shared redactor handles passwords and URL credentials, but the broker
// also accepts JWT secrets and arbitrary collector header names.
fn redacted_broker_config(config: &Value) -> Value {
    let mut view = redacted_config(config);
    for key in ["jwt_secret", "redis_auth_url"] {
        if view["security"][key].is_string() {
            view["security"][key] = json!(SECRET_MASK);
        }
    }
    for ptr in ["/otel/headers", "/gateways/exproto/handler_headers"] {
        if let Some(headers) = view.pointer_mut(ptr).and_then(Value::as_object_mut) {
            for value in headers.values_mut() {
                *value = json!(SECRET_MASK);
            }
        }
    }
    view
}

/// `GET /api/v5/configs`: return live broker, dashboard auth, slow-subscription, and Raft cluster config.
pub async fn get_configs(State(state): State<Arc<MgmtState>>) -> Json<Value> {
    let mut cfg = redacted_broker_config(&json!(state.broker.get_config()));
    cfg["dashboard"] = json!({ "enforce_auth": state.auth.is_enforced() });
    cfg["slow_subscriptions"] = json!(state.broker.security.slow_subs.config_snapshot());
    cfg["cluster_config"] = json!(state.broker.cluster_config());
    Json(cfg)
}

/// Remove a cluster override and return the effective configuration.
pub async fn delete_cluster_config_key(
    State(state): State<Arc<MgmtState>>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let key = key.trim().to_owned();
    if key.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "BAD_CONFIG", "empty config key");
    }
    if let Err(err) = state.broker.unset_cluster_config(vec![key.clone()]).await {
        return map_cluster_config_error(err);
    }
    state.record_audit("configs.cluster_unset", &key, "ok", json!({"keys": [&key]}));
    (StatusCode::OK, get_configs(State(state)).await)
}

#[derive(Deserialize)]
struct DashboardPatch {
    enforce_auth: Option<bool>,
}

#[derive(Deserialize)]
struct ConfigPatch {
    dashboard: Option<DashboardPatch>,
    slow_subscriptions: Option<SlowSubsConfig>,
    #[serde(default)]
    cluster_config: Map<String, Value>,
    #[serde(flatten)]
    broker: Map<String, Value>,
}

/// `PUT /api/v5/configs`: validate, replicate via Raft cluster config, and hot-apply runtime settings.
pub async fn update_configs(
    State(state): State<Arc<MgmtState>>,
    Json(raw): Json<Value>,
) -> impl IntoResponse {
    let Some(obj) = raw.as_object() else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_CONFIG",
            "config update payload must be a JSON object",
        );
    };
    let changed_keys: Vec<_> = obj.keys().cloned().collect();
    let audit_patch = redacted_broker_config(&raw);
    let mut request = match serde_json::from_value::<ConfigPatch>(raw) {
        Ok(request) => request,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, "BAD_CONFIG", err.to_string()),
    };
    for key in request.cluster_config.keys() {
        if key.is_empty() || key.trim() != key {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_CONFIG",
                format!("invalid cluster config key '{key}'"),
            );
        }
    }
    let current = json!(state.broker.get_config());
    let (cluster_patch, unsets) = collect_cluster_patch(
        &mut request.broker,
        &current,
        request.cluster_config,
        &state.broker.cluster_config(),
    );
    for key in &unsets {
        if key.is_empty() || is_node_local_config_key(key) {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_CONFIG",
                format!("cannot unset cluster key '{key}'"),
            );
        }
        if request.broker.contains_key(key) || cluster_patch.contains_key(key) {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_CONFIG",
                format!("cannot set and unset '{key}' together"),
            );
        }
    }
    let mut patch = Value::Object(request.broker);
    if let Err(err) = state.broker.validate_config_patch(&patch) {
        return api_error(StatusCode::BAD_REQUEST, "BAD_CONFIG", err);
    }
    if !cluster_patch.is_empty() {
        if let Err(err) = state.broker.update_cluster_config(cluster_patch).await {
            return map_cluster_config_error(err);
        }
    }
    if !unsets.is_empty() {
        if let Err(err) = state.broker.unset_cluster_config(unsets).await {
            return map_cluster_config_error(err);
        }
    }

    // Raft applies committed changes through the broker callback. Standalone
    // brokers apply them inside update_cluster_config as well.
    let local = patch.as_object_mut().unwrap();
    local.retain(|key, _| is_node_local_config_key(key));
    if !local.is_empty() {
        if let Err(err) = state.broker.update_config(patch) {
            return api_error(StatusCode::BAD_REQUEST, "BAD_CONFIG", err);
        }
    }

    if let Some(enforce) = request.dashboard.and_then(|dash| dash.enforce_auth) {
        state.auth.set_enforced(enforce);
    }
    if let Some(slow) = request.slow_subscriptions {
        state.broker.sync_slow_subs_config(&slow);
    }
    state.record_audit(
        "configs.hot_update",
        "broker",
        "ok",
        json!({"keys":changed_keys, "patch":audit_patch}),
    );
    (StatusCode::OK, get_configs(State(state)).await)
}

fn collect_cluster_patch(
    broker: &mut Map<String, Value>,
    current: &Value,
    explicit: Map<String, Value>,
    existing: &BTreeMap<String, String>,
) -> (BTreeMap<String, String>, Vec<String>) {
    let mut patch = BTreeMap::new();
    let mut unsets = Vec::new();
    for (key, value) in explicit {
        if value.is_null() {
            unsets.push(key.trim().to_owned());
            continue;
        }
        // Broker settings also arrive as JSON-encoded cluster values. Subject them
        // to the same validation as top-level fields before submitting to Raft.
        if current.get(&key).is_some() {
            broker.entry(key).or_insert_with(|| match value {
                Value::String(raw) => serde_json::from_str(&raw).unwrap_or(Value::String(raw)),
                other => other,
            });
        } else {
            let encoded = match value {
                Value::String(raw) => raw,
                other => other.to_string(),
            };
            if existing.get(&key) != Some(&encoded) {
                patch.insert(key, encoded);
            }
        }
    }
    let redacted_current = redacted_broker_config(current);
    broker.retain(|key, value| {
        if !HOT_RELOADABLE_CONFIG_KEYS.contains(&key.as_str()) {
            // Dashboard JSON mode echoes read-only fields, including masked secrets and
            // JS-normalized numbers (e.g. `1.0` -> `1`). Leave actual edits in the patch
            // so validation reports the restart requirement.
            return !redacted_current
                .get(key)
                .is_some_and(|prev| json_values_equivalent(prev, value));
        }
        if let (Some(Value::Object(previous)), Value::Object(fields)) =
            (current.get(key), &mut *value)
        {
            for (field, old) in previous {
                fields.entry(field).or_insert_with(|| old.clone());
            }
        }
        if current
            .get(key)
            .is_some_and(|prev| json_values_equivalent(prev, value))
        {
            return false;
        }
        if !is_node_local_config_key(key) {
            patch.insert(key.clone(), value.to_string());
        }
        true
    });
    (patch, unsets)
}

fn map_cluster_config_error(err: ClusterError) -> (StatusCode, Json<Value>) {
    match err {
        ClusterError::NotLeader { leader_hint } => api_error(
            StatusCode::CONFLICT,
            "NOT_LEADER",
            format!("Node is not the Raft leader (hint: {:?})", leader_hint),
        ),
        ClusterError::InvalidConfig(msg) => api_error(StatusCode::BAD_REQUEST, "BAD_CONFIG", msg),
        ClusterError::Timeout(_) => {
            api_error(StatusCode::GATEWAY_TIMEOUT, "TIMEOUT", err.to_string())
        }
        other => api_error(
            StatusCode::BAD_GATEWAY,
            "CLUSTER_CONFIG_SYNC_FAILED",
            other.to_string(),
        ),
    }
}
