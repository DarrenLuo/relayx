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

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

/// Verify Basic credentials before the dashboard switches sessions. This also
/// works when anonymous reads are enabled or the key lacks telemetry access.
pub(crate) async fn check_api_key(
    State(state): State<Arc<crate::state::MgmtState>>,
    headers: HeaderMap,
) -> StatusCode {
    let principal = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| state.auth.authenticate_basic(value));
    if principal.is_some() {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::UNAUTHORIZED
    }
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
    let page_num = page.unwrap_or(1).max(1);
    let page_limit = limit.unwrap_or(1000).clamp(1, 10_000);
    let start = page_num.saturating_sub(1).saturating_mul(page_limit);
    let page_items: Vec<T> = items.into_iter().skip(start).take(page_limit).collect();
    let hasnext = start.saturating_add(page_items.len()) < total;
    json!({
        "data": page_items,
        "meta": {
            "page": page_num,
            "limit": page_limit,
            "count": total,
            "hasnext": hasnext,
        }
    })
}

/// Percent-decode a URL path segment or wildcard topic string (safe on malformed `%` sequences).
pub fn percent_decode(input: &str) -> String {
    relayx_common::url::percent_decode(input).unwrap_or_else(|_| input.to_string())
}
