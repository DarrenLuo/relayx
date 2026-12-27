//! External KMS Envelope Encryption REST API handlers (`/api/v5/vault/kms*`).

use crate::api::api_error;
use crate::state::MgmtState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_security::KmsConfig;
use serde_json::{json, Value};
use std::sync::Arc;

/// Return secret-redacted KMS Vault status (`GET /api/v5/vault/kms`).
pub async fn get_vault_kms(State(state): State<Arc<MgmtState>>) -> Json<Value> {
    Json(json!(state.broker.security.vault.kms_status()))
}

/// Configure active KMS backend (`local`, `vault`, or `aws_kms`) (`PUT /api/v5/vault/kms`).
pub async fn update_vault_kms(
    State(state): State<Arc<MgmtState>>,
    Json(cfg): Json<KmsConfig>,
) -> impl IntoResponse {
    match state.broker.security.vault.configure_kms(cfg) {
        Ok(view) => {
            state.record_audit(
                "vault.kms.update",
                view.provider.as_str(),
                "ok",
                json!({ "enabled": view.enabled }),
            );
            (StatusCode::OK, Json(json!(view)))
        }
        Err(err) => api_error(
            StatusCode::BAD_REQUEST,
            "INVALID_KMS_CONFIG",
            err.to_string(),
        ),
    }
}

/// Run a live roundtrip encrypt/decrypt self-test against the active KMS backend
/// (`POST /api/v5/vault/kms/test`).
pub async fn test_vault_kms(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    let result = state.broker.security.vault.self_test_kms().await;
    state.record_audit(
        "vault.kms.test",
        &result.provider,
        if result.ok { "ok" } else { "error" },
        json!({ "latency_ms": result.latency_ms }),
    );
    (StatusCode::OK, Json(json!(result)))
}
