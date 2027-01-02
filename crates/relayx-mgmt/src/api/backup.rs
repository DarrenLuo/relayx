//! Cluster Backup Export & Import (`/api/v5/data/export`, `/api/v5/data/import`).

use crate::api::api_error;
use crate::auth::now_ms;
use crate::state::MgmtState;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_core::BackupImportError;
pub use relayx_core::{BackupRetainedItem, BrokerBackupBundle, BACKUP_BUNDLE_FORMAT};
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// EMQX v5 `POST /api/v5/data/export`: export full broker configuration & security/rule/retained state.
pub async fn export_backup(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    let bundle = state.broker.export_backup_bundle(now_ms());
    state.record_audit(
        "data.export",
        &bundle.node,
        "ok",
        json!({
            "users": bundle.users.len(),
            "acl_rules": bundle.acl_rules.len(),
            "rules": bundle.rules.len(),
            "retained": bundle.retained.len(),
        }),
    );

    (StatusCode::OK, Json(bundle))
}

#[derive(Deserialize)]
struct BackupProbe {
    #[serde(rename = "snapshot")]
    _snapshot: IgnoredAny,
    #[serde(rename = "crc32")]
    _crc32: IgnoredAny,
}

/// EMQX v5 `POST /api/v5/data/import`: restore users, ACLs, banned, rules, routing, schemas, and retained state.
/// Supports both `BrokerBackupBundle` JSON (from `/api/v5/data/export`) and CRC32-verified
/// `StorageBackup` JSON (from `Broker::export_backup_json()`).
pub async fn import_backup(State(state): State<Arc<MgmtState>>, body: Bytes) -> impl IntoResponse {
    let Ok(text) = std::str::from_utf8(&body) else {
        return api_error(StatusCode::BAD_REQUEST, "BAD_BACKUP", "expected UTF-8 JSON");
    };
    if serde_json::from_str::<BackupProbe>(text).is_ok() {
        return import_storage_backup_crc32(&state, text);
    }
    let raw = match serde_json::from_slice::<Value>(&body) {
        Ok(raw) => raw,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, "BAD_BACKUP", err.to_string()),
    };
    let counts = match state.broker.import_backup_value(raw) {
        Ok(counts) => counts,
        Err(BackupImportError::Invalid(msg)) => {
            return api_error(StatusCode::BAD_REQUEST, "BAD_BACKUP", msg);
        }
        Err(BackupImportError::Security(err)) => {
            state.record_audit("data.import", "broker", "failed", json!({}));
            return super::security::admin_error(err);
        }
        Err(BackupImportError::Storage(err)) => {
            state.record_audit("data.import", "broker", "failed", json!({}));
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "STORAGE_ERROR",
                err.to_string(),
            );
        }
    };
    let outcome = counts.status();
    state.record_audit("data.import", "broker", outcome, json!(counts));
    (
        StatusCode::OK,
        Json(json!({
            "status": outcome,
            "imported": counts,
            "errors": counts.errors,
        })),
    )
}

fn import_storage_backup_crc32(state: &MgmtState, raw: &str) -> (StatusCode, Json<Value>) {
    match state.broker.import_backup_json(raw) {
        Ok(snap) => {
            let summary = json!({
                "users": snap.users.len(),
                "acl_rules": snap.acl_rules.len(),
                "banned": snap.banned.len(),
                "rules": snap.rules.len(),
                "retained": snap.retained.len(),
                "format": "storage_backup_crc32",
            });
            state.record_audit("data.import", "broker", "ok", summary.clone());
            (
                StatusCode::OK,
                Json(json!({ "status": "ok", "imported": summary, "errors": [] })),
            )
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, "BAD_BACKUP", e.to_string()),
    }
}
