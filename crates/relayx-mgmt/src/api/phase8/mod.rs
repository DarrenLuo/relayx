//! Phase 8 Management REST APIs:
//! - Topic-Level Schema Validation (`/api/v5/schema_validation/*`)
//! - Message Transformation Pipelines (`/api/v5/message_transformation/*`)
//! - External KMS Envelope Encryption (`/api/v5/vault/kms`, `/api/v5/vault/kms/test`)

mod kms;
mod transform;
mod validation;

pub use kms::{get_vault_kms, test_vault_kms, update_vault_kms};
pub use transform::{
    create_message_transform, delete_message_transform, get_message_transform,
    get_message_transform_metrics, list_message_transforms, move_message_transform,
    reorder_message_transforms, set_message_transform_enabled, test_message_transform,
    update_message_transform, SampleTransformMessage, TestTransformReq,
};
pub use validation::{
    create_schema_validation, delete_schema_validation, get_schema_validation,
    get_schema_validation_metrics, list_schema_validations, move_schema_validation,
    reorder_schema_validations, set_schema_validation_enabled, test_schema_validation,
    update_schema_validation, TestValidationReq, ValidationCheckInput, ValidationRuleReq,
};

use crate::api::api_error;
use axum::http::StatusCode;
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::Deserialize;
use serde_json::Value;

/// Enable/disable request body for `PUT /api/v5/{schema_validation|message_transformation}/{name}/enable`.
#[derive(Debug, Deserialize)]
pub struct ToggleEnableReq {
    /// Target enabled state (also accepts `"enabled"` alias).
    #[serde(alias = "enabled")]
    pub enable: bool,
}

/// Reorder request body for `POST /api/v5/{schema_validation|message_transformation}/reorder`.
#[derive(Debug, Deserialize)]
pub struct ReorderRulesReq {
    /// Complete ordered list of registered rule names (also accepts `"names"` alias).
    #[serde(alias = "names")]
    pub order: Vec<String>,
}

/// Move-position request body for `POST /api/v5/{schema_validation|message_transformation}/{name}/move`.
#[derive(Debug, Deserialize)]
pub struct MoveRuleReq {
    /// Target position (`"front"`, `"rear"`, `"before:<other>"`, or `"after:<other>"`).
    pub position: String,
}

pub(super) fn decode_sample_payload(
    payload: &str,
    encoding: Option<&str>,
) -> Result<Vec<u8>, String> {
    match encoding
        .unwrap_or("utf8")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "utf8" | "utf-8" | "plain" | "text" => Ok(payload.as_bytes().to_vec()),
        "base64" | "b64" => BASE64_STD
            .decode(payload.trim())
            .map_err(|e| format!("invalid base64 payload: {e}")),
        other => Err(format!(
            "unsupported payload_encoding '{other}'; expected 'utf8' or 'base64'"
        )),
    }
}

pub(super) fn map_rule_err(err: String) -> (StatusCode, Json<Value>) {
    if err.contains("already exists") {
        api_error(StatusCode::CONFLICT, "ALREADY_EXISTS", err)
    } else if err.contains("not found") {
        api_error(StatusCode::NOT_FOUND, "NOT_FOUND", err)
    } else {
        api_error(StatusCode::BAD_REQUEST, "INVALID_RULE", err)
    }
}
