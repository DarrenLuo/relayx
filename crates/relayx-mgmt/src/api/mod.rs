//! Modular EMQX v5 Management REST API handlers and standardized response envelopes.

pub mod backup;
pub mod configs;
pub mod connectors;
pub mod core;
pub mod enterprise_cluster;
pub mod enterprise_ops;
pub mod enterprise_telemetry;
pub mod extensions;
pub mod mq_streams;
pub mod phase7c;
pub mod phase8;
pub mod phase9;
pub mod platform;
pub mod security;
pub mod sso;

use crate::auth::cookie;
use crate::state::MgmtState;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use relayx_bridges::connector::{is_secret_field, redact_url, SECRET_MASK};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

// Match the array indices used in vault AAD. A view echoed back unchanged
// must not overwrite a credential or replace its URL with the sanitized one.
pub(crate) fn apply_config_patch(stored: &mut Value, patch: Value) {
    match (stored, patch) {
        (_, Value::String(s)) if s == SECRET_MASK => {}
        (Value::String(old), Value::String(s)) if s == redact_url(old) => {}
        (Value::Object(old), Value::Object(fields)) => {
            for (key, value) in fields {
                apply_config_patch(old.entry(key).or_insert(Value::Null), value);
            }
        }
        (Value::Array(old), Value::Array(items)) => {
            old.resize(items.len(), Value::Null);
            for (item, value) in old.iter_mut().zip(items) {
                apply_config_patch(item, value);
            }
        }
        (old, value) => *old = value,
    }
}

// Vault matching is exact. Use the original spelling for both lookup and AAD.
async fn encrypt_config(
    vault: &relayx_security::SecretVault,
    aad_prefix: &str,
    config: &mut Value,
) -> Result<(), (StatusCode, Json<Value>)> {
    fn collect_names(value: &Value, names: &mut std::collections::HashSet<String>) {
        match value {
            Value::Object(fields) => {
                for (key, child) in fields {
                    if is_secret_field(key) {
                        names.insert(key.clone());
                    }
                    collect_names(child, names);
                }
            }
            Value::Array(items) => {
                if let [Value::String(key), Value::String(_)] = items.as_slice() {
                    if is_secret_field(key) {
                        names.insert(key.clone());
                    }
                    return;
                }
                for child in items {
                    collect_names(child, names);
                }
            }
            _ => {}
        }
    }

    if !vault.is_enabled() {
        return Ok(());
    }
    let mut names = std::collections::HashSet::new();
    collect_names(config, &mut names);
    let fields: Vec<_> = names.iter().map(String::as_str).collect();
    vault
        .encrypt_json_fields_async(config, &fields, aad_prefix)
        .await
        .map_err(|e| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "VAULT_ERROR",
                format!("Failed to encrypt secret fields: {e}"),
            )
        })
}

fn session_response(headers: &HeaderMap, token: &str, body: impl Serialize) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        [(header::SET_COOKIE, cookie::session(headers, Some(token)))],
        Json(body),
    )
        .into_response()
}

/// Exchange one Basic API key credential for a scoped dashboard session.
pub(crate) async fn login_api_key(
    State(state): State<Arc<MgmtState>>,
    headers: HeaderMap,
) -> Response {
    let Some(principal) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| state.auth.authenticate_basic(value))
    else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "INVALID_API_KEY",
            "Invalid App ID or secret key.",
        )
        .into_response();
    };
    let Some(token) = state.auth.mint_api_key_session(&principal) else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "TOKEN_SIGN_FAILED",
            "Failed to mint dashboard session JWT",
        )
        .into_response();
    };
    session_response(
        &headers,
        &token,
        json!({
            "username": principal.identity,
            "role": principal.rbac_role.as_str(),
            "mode": "api_key",
        }),
    )
}

/// Public, uncached session discovery for browser startup and cross-tab changes.
pub(crate) async fn session(
    State(state): State<Arc<MgmtState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let enforced = state.auth.is_enforced();
    let body = match state.auth.authenticate_request(&headers) {
        Some(principal) => json!({
            "authenticated": true,
            "auth_enforced": enforced,
            "username": principal.identity,
            "role": principal.rbac_role.as_str(),
            "mode": if principal.api_key_id.is_some() { "api_key" } else { "jwt" },
        }),
        None => json!({ "authenticated": false, "auth_enforced": enforced }),
    };
    ([(header::CACHE_CONTROL, "no-store")], Json(body))
}

// Stopping or replacing a bridge or cluster link can synchronously join its workers.
async fn run_lifecycle<T, R>(
    handle: &Arc<T>,
    work: impl FnOnce(&T) -> R + Send + 'static,
) -> Result<R, (StatusCode, Json<Value>)>
where
    T: Send + Sync + 'static,
    R: Send + 'static,
{
    let handle = Arc::clone(handle);
    tokio::task::spawn_blocking(move || work(&handle))
        .await
        .map_err(|err| {
            tracing::error!(%err, "Lifecycle task failed");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "Lifecycle task failed",
            )
        })
}

/// Standard EMQX v5 pagination query parameters (`?page=1&limit=100`).
#[derive(Debug, Clone, Deserialize, Default)]
pub struct PaginationQuery {
    /// 1-based page number (defaults to `1`).
    pub page: Option<usize>,
    /// Maximum items per page (defaults to `1000`, clamped to `1..=10_000`).
    pub limit: Option<usize>,
}

/// Build a standardized EMQX v5 error response `{ "code": "...", "message": "..." }`.
pub fn api_error(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({
            "code": code,
            "message": message.into(),
        })),
    )
}

/// Build a standardized EMQX v5 paginated list response:
/// `{ "data": [...], "meta": { "page": N, "limit": M, "count": TOTAL, "hasnext": BOOL } }`.
pub fn paginated_json<T: Serialize>(
    items: Vec<T>,
    page: Option<usize>,
    limit: Option<usize>,
) -> Value {
    let total = items.len();
    let (page, limit, start) = normalize_pagination(page, limit);
    let page_items = items.into_iter().skip(start).take(limit).collect();
    paginated_window_json(page_items, total, page, limit)
}

fn bounded_str(s: &str, max_bytes: usize) -> &str {
    let mut end = s.len().min(max_bytes);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn normalize_pagination(page: Option<usize>, limit: Option<usize>) -> (usize, usize, usize) {
    let page = page.unwrap_or(1).max(1);
    let limit = limit.unwrap_or(1000).clamp(1, 10_000);
    (page, limit, (page - 1).saturating_mul(limit))
}

fn paginated_window_json<T: Serialize>(
    page_items: Vec<T>,
    total: usize,
    page: usize,
    limit: usize,
) -> Value {
    let hasnext = page.saturating_mul(limit) < total;
    json!({
        "data": page_items,
        "meta": {
            "page": page,
            "limit": limit,
            "count": total,
            "hasnext": hasnext,
        }
    })
}

/// Percent-decode a URL path segment or wildcard topic string (safe on malformed `%` sequences).
pub fn percent_decode(input: &str) -> String {
    relayx_common::url::percent_decode(input).unwrap_or_else(|_| input.to_string())
}
