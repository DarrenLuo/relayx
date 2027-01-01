//! Hot Runtime Configuration Read & Cluster-Replicated Update (`/api/v5/configs`).

use crate::api::api_error;
use crate::state::MgmtState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_cluster::ClusterError;
use relayx_common::redact::redacted_config;
use relayx_security::SlowSubsConfig;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Node-local [`relayx_core::BrokerConfig`] fields that must never be broadcast across heterogeneous cluster nodes.
const NODE_LOCAL_KEYS: &[&str] = &[
    "listen_addr",
    "tls_listen_addr",
    "tls_cert_path",
    "tls_key_path",
    "tls_ca_cert_path",
    "ws_listen_addr",
    "wss_listen_addr",
    "stats_addr",
    "data_dir",
    "cluster",
    "storage",
    "gateways",
];

/// `GET /api/v5/configs`: return live broker, dashboard auth, slow-subscription, and Raft cluster config.
pub async fn get_configs(State(state): State<Arc<MgmtState>>) -> Json<Value> {
    let mut cfg = json!(state.broker.get_config());
    if let Some(obj) = cfg.as_object_mut() {
        obj.insert(
            "dashboard".to_string(),
            json!({
                "enforce_auth": state.auth.is_enforced(),
            }),
        );
        obj.insert(
            "slow_subscriptions".to_string(),
            json!(state.broker.security.slow_subs.config_snapshot()),
        );
        obj.insert(
            "cluster_config".to_string(),
            json!(state.broker.cluster_config()),
        );
    }
    Json(cfg)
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
    let audit_patch = redacted_config(&raw);
    let mut request = match serde_json::from_value::<ConfigPatch>(raw) {
        Ok(request) => request,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, "BAD_CONFIG", err.to_string()),
    };
    let current = json!(state.broker.get_config());
    let cluster_patch = collect_cluster_patch(
        &mut request.broker,
        &current,
        request.cluster_config,
        &state.broker.cluster_config(),
    );
    let has_broker_patch = !request.broker.is_empty();
    let patch = Value::Object(request.broker);
    if let Err(err) = state.broker.validate_config_patch(&patch) {
        return api_error(StatusCode::BAD_REQUEST, "BAD_CONFIG", err);
    }
    if !cluster_patch.is_empty() {
        if let Err(err) = state.broker.update_cluster_config(cluster_patch).await {
            return map_cluster_config_error(err);
        }
    }

    if has_broker_patch {
        if let Err(err) = state.broker.update_config(patch) {
            return api_error(StatusCode::BAD_REQUEST, "BAD_CONFIG", err);
        }
    }

    if let Some(enforce) = request.dashboard.and_then(|dash| dash.enforce_auth) {
        state.auth.set_enforced(enforce);
    }
    if let Some(slow) = request.slow_subscriptions {
        state.broker.security.slow_subs.update_config(&slow);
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
) -> BTreeMap<String, String> {
    let mut patch = BTreeMap::new();
    for (key, value) in explicit {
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
    for (key, value) in broker {
        if let (Some(Value::Object(previous)), Value::Object(fields)) =
            (current.get(key), &mut *value)
        {
            for (field, old) in previous {
                fields.entry(field).or_insert_with(|| old.clone());
            }
        }
        if !NODE_LOCAL_KEYS.contains(&key.as_str()) && current.get(key) != Some(value) {
            patch.insert(key.clone(), value.to_string());
        }
    }
    patch
}

fn map_cluster_config_error(err: ClusterError) -> (StatusCode, Json<Value>) {
    match err {
        ClusterError::NotLeader { leader_hint } => api_error(
            StatusCode::CONFLICT,
            "NOT_LEADER",
            format!("Node is not the Raft leader (hint: {:?})", leader_hint),
        ),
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
