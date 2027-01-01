//! Dashboard JWT Login/Logout, Admin Password Change, and Scoped API Key REST handlers.

use crate::api::{api_error, paginated_json, percent_decode, session_response, PaginationQuery};
use crate::auth::cookie;
use crate::rbac::{RbacRole, RbacRule};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Request body for `POST /api/v5/login`.
#[derive(Deserialize)]
pub struct LoginReq {
    /// Dashboard administrator username.
    pub username: String,
    /// Dashboard administrator password.
    pub password: String,
}

/// Authenticate a dashboard user and issue a signed HS256 JWT (`POST /api/v5/login`).
pub async fn login(
    State(state): State<Arc<MgmtState>>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> impl IntoResponse {
    let username = crate::api::bounded_str(&req.username, 256);
    let session = if req.username.len() > 256 {
        None
    } else {
        state.auth.login(username, &req.password)
    };
    match session {
        Some((token, role)) => {
            state.record_audit_as(
                username,
                "dashboard.login",
                username,
                "ok",
                json!({ "role": role }),
            );
            session_response(
                &headers,
                &token,
                json!({
                    "token": token,
                    "username": req.username,
                    "role": role,
                    "version": env!("CARGO_PKG_VERSION"),
                    "license": { "edition": "open_source" }
                }),
            )
        }
        None => {
            state.record_audit_as(username, "dashboard.login", username, "denied", json!({}));
            api_error(
                StatusCode::UNAUTHORIZED,
                "BAD_USERNAME_OR_PWD",
                "Invalid username or password",
            )
            .into_response()
        }
    }
}

/// Revoke both presented sessions and expire the browser cookie.
pub async fn logout(State(state): State<Arc<MgmtState>>, headers: HeaderMap) -> impl IntoResponse {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|value| value.trim().split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim());
    for token in [bearer, cookie::token(&headers)].into_iter().flatten() {
        if let Err((status, code, msg)) = state.auth.logout(token) {
            return api_error(status, code, msg).into_response();
        }
    }
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, cookie::session(&headers, None))],
    )
        .into_response()
}

/// List configured dashboard administrator accounts (`GET /api/v5/users`).
pub async fn list_dashboard_users(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    Json(paginated_json(
        state.auth.list_dashboard_users(),
        p.page,
        p.limit,
    ))
}

/// Request body for `PUT /api/v5/users/{username}/change_pwd`.
#[derive(Deserialize)]
pub struct ChangePwdReq {
    /// Current account password.
    pub old_pwd: String,
    /// Replacement password (minimum 4 characters).
    pub new_pwd: String,
}

/// Change a dashboard user's password and invalidate prior JWTs (`PUT /api/v5/users/{username}/change_pwd`).
pub async fn change_dashboard_password(
    State(state): State<Arc<MgmtState>>,
    Path(username): Path<String>,
    Json(req): Json<ChangePwdReq>,
) -> impl IntoResponse {
    let username = percent_decode(&username);
    match state
        .auth
        .change_password(&username, &req.old_pwd, &req.new_pwd)
    {
        Ok(()) => {
            state.record_audit("dashboard.change_pwd", &username, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Err((status, code, msg)) => {
            state.record_audit(
                "dashboard.change_pwd",
                &username,
                if status.is_server_error() {
                    "failed"
                } else {
                    "denied"
                },
                json!({ "code": code }),
            );
            api_error(status, code, msg)
        }
    }
}

/// Request body for `POST /api/v5/api_keys`.
#[derive(Deserialize)]
pub struct CreateApiKeyReq {
    /// Unique API key display name.
    pub name: String,
    /// Optional RBAC role name (`admin`, `operator`, `viewer`, `auditor`, `read_only`, `custom:<name>`).
    #[serde(default)]
    pub role: Option<String>,
    /// Optional inline resource-domain RBAC rules.
    #[serde(default)]
    pub permissions: Vec<RbacRule>,
    /// Whether the key starts enabled (default `true`).
    #[serde(default = "default_true")]
    pub enable: bool,
    /// Optional Unix epoch expiration timestamp in milliseconds.
    pub expired_at: Option<u64>,
    /// Human-readable description.
    #[serde(default)]
    pub desc: String,
}

/// Partial update request body for `PUT /api/v5/api_keys/{name}`.
#[derive(Deserialize)]
pub struct UpdateApiKeyReq {
    /// Enable or disable this API key.
    pub enable: Option<bool>,
    /// Optional replacement RBAC role name.
    pub role: Option<String>,
    /// Optional replacement inline RBAC rules.
    pub permissions: Option<Vec<RbacRule>>,
    /// Optional updated description.
    pub desc: Option<String>,
    /// Optional updated expiration timestamp (`Some(None)` clears expiration).
    pub expired_at: Option<Option<u64>>,
}

fn default_true() -> bool {
    true
}

/// List all configured scoped API keys (`GET /api/v5/api_keys`).
pub async fn list_api_keys(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    Json(paginated_json(state.auth.list_api_keys(), p.page, p.limit))
}

/// Fetch a single scoped API key metadata view (`GET /api/v5/api_keys/{name}`).
pub async fn get_api_key(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.auth.get_api_key(&name) {
        Some(k) => (StatusCode::OK, Json(json!(k))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("API key '{}' not found", name),
        ),
    }
}

/// Create a new fine-grained RBAC-scoped API key (`POST /api/v5/api_keys`).
pub async fn create_api_key(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<CreateApiKeyReq>,
) -> impl IntoResponse {
    let rbac_role = match req.role.as_deref() {
        Some(r) => match RbacRole::parse(r) {
            Ok(parsed) => parsed,
            Err(err) => return api_error(StatusCode::BAD_REQUEST, "BAD_ROLE", err.to_string()),
        },
        None => RbacRole::Administrator,
    };

    match state.auth.create_api_key_with_rbac(
        req.name.clone(),
        rbac_role.clone(),
        req.permissions,
        req.enable,
        req.expired_at,
        req.desc,
    ) {
        Ok(created) => {
            state.record_audit(
                "api_key.create",
                &req.name,
                "ok",
                json!({ "role": rbac_role.as_str() }),
            );
            (StatusCode::CREATED, Json(json!(created)))
        }
        Err((status, code, msg)) => api_error(status, code, msg),
    }
}

/// Update an existing scoped API key (`PUT /api/v5/api_keys/{name}`).
pub async fn update_api_key(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<UpdateApiKeyReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let parsed_role = match req.role.as_deref() {
        Some(r) => match RbacRole::parse(r) {
            Ok(pr) => Some(pr),
            Err(err) => return api_error(StatusCode::BAD_REQUEST, "BAD_ROLE", err.to_string()),
        },
        None => None,
    };
    match state.auth.update_api_key_with_rbac(
        &name,
        req.enable,
        parsed_role,
        req.permissions,
        req.desc,
        req.expired_at,
    ) {
        Ok(updated) => {
            state.record_audit(
                "api_key.update",
                &name,
                "ok",
                json!({ "role": updated.role }),
            );
            (StatusCode::OK, Json(json!(updated)))
        }
        Err((status, code, msg)) => api_error(status, code, msg),
    }
}

/// Delete a scoped API key by name (`DELETE /api/v5/api_keys/{name}`).
pub async fn delete_api_key(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.auth.delete_api_key(&name) {
        Ok(()) => {
            state.record_audit("api_key.delete", &name, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Err((status, code, msg)) => api_error(status, code, msg),
    }
}
