//! Hot Runtime Configuration Read & Cluster-Replicated Update (`/api/v5/configs`).

use crate::api::api_error;
use crate::state::MgmtState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_cluster::ClusterError;
use relayx_core::BrokerConfig;
use relayx_security::SlowSubsConfig;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Node-local [`BrokerConfig`] fields that must never be broadcast across heterogeneous cluster nodes.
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
    let mut cfg = serde_json::to_value(state.broker.get_config()).unwrap_or_else(|_| json!({}));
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

/// `PUT /api/v5/configs`: validate, replicate via Raft cluster config, and hot-apply runtime settings.
pub async fn update_configs(
    State(state): State<Arc<MgmtState>>,
    Json(mut patch): Json<Value>,
) -> impl IntoResponse {
    let Some(obj) = patch.as_object_mut() else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_CONFIG",
            "config update payload must be a JSON object",
        );
    };

    let dashboard_patch = obj.remove("dashboard");
    let slow_sub_patch = obj.remove("slow_subscriptions");
    let explicit_cluster_kv = obj.remove("cluster_config");

    let current_json =
        serde_json::to_value(state.broker.get_config()).unwrap_or_else(|_| json!({}));
    let merged_broker_cfg = if !obj.is_empty() {
        let mut merged = current_json.clone();
        json_merge_object(&mut merged, obj);
        if let Err(err) = serde_json::from_value::<BrokerConfig>(merged.clone()) {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_CONFIG",
                format!("Invalid config update: {err}"),
            );
        }
        Some(merged)
    } else {
        None
    };

    let mut cluster_patch = collect_cluster_patch(
        obj,
        merged_broker_cfg.as_ref().and_then(Value::as_object),
        current_json.as_object(),
        explicit_cluster_kv.as_ref(),
        &state.broker.cluster_config(),
    );

    if !cluster_patch.is_empty() {
        if let Err(err) = state
            .broker
            .update_cluster_config(std::mem::take(&mut cluster_patch))
            .await
        {
            return map_cluster_config_error(err);
        }
    }

    if let Some(merged) = merged_broker_cfg {
        if let Err(err) = state.broker.update_config(merged) {
            return api_error(StatusCode::BAD_REQUEST, "BAD_CONFIG", err);
        }
    }

    apply_local_aux_patches(&state, dashboard_patch, slow_sub_patch);
    state.record_audit("configs.hot_update", "broker", "ok", patch);
    (StatusCode::OK, get_configs(State(state)).await)
}

fn collect_cluster_patch(
    obj: &Map<String, Value>,
    merged: Option<&Map<String, Value>>,
    current: Option<&Map<String, Value>>,
    explicit_cluster_kv: Option<&Value>,
    existing_cluster_kv: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut patch = BTreeMap::new();
    for (k, raw_v) in obj {
        if NODE_LOCAL_KEYS.contains(&k.as_str()) {
            continue;
        }
        let effective = merged.and_then(|m| m.get(k)).unwrap_or(raw_v);
        let unchanged = current
            .and_then(|c| c.get(k))
            .is_some_and(|cur| cur == effective);
        if !unchanged {
            if let Ok(encoded) = serde_json::to_string(effective) {
                patch.insert(k.clone(), encoded);
            }
        }
    }
    if let Some(Value::Object(kv_map)) = explicit_cluster_kv {
        for (k, v) in kv_map {
            let encoded = v
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| v.to_string());
            if existing_cluster_kv.get(k) != Some(&encoded) {
                patch.insert(k.clone(), encoded);
            }
        }
    }
    patch
}

fn apply_local_aux_patches(
    state: &MgmtState,
    dashboard_patch: Option<Value>,
    slow_sub_patch: Option<Value>,
) {
    if let Some(dash) = dashboard_patch {
        if let Some(enforce) = dash.get("enforce_auth").and_then(|v| v.as_bool()) {
            state.auth.set_enforced(enforce);
        }
    }
    if let Some(ss_val) = slow_sub_patch {
        if let Ok(ss) = serde_json::from_value::<SlowSubsConfig>(ss_val) {
            state.broker.security.slow_subs.update_config(&ss);
        }
    }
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

fn json_merge_object(base: &mut Value, patch: &Map<String, Value>) {
    if let Value::Object(b) = base {
        for (k, v) in patch {
            json_merge(b.entry(k.clone()).or_insert(Value::Null), v);
        }
    }
}

fn json_merge(base: &mut Value, patch: &Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                json_merge(b.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
        (b, p) => {
            *b = p.clone();
        }
    }
}
