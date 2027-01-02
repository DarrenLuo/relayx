//! Built-in MQTT AuthN Users, AuthZ ACL Rules, and Banned List REST handlers.

use super::admin_error;
use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_storage::StoredAclRule;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Request body for `POST /api/v5/authentication/users`.
#[derive(Deserialize)]
pub struct CreateUserReq {
    /// MQTT username.
    pub user_id: String,
    /// Plaintext password hashed via salted SHA-256 on the broker.
    pub password: String,
    /// Grant superuser ACL bypass privileges.
    #[serde(default)]
    pub is_superuser: bool,
}

/// List built-in MQTT AuthN users (`GET /api/v5/authentication/users`).
pub async fn list_users(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    Json(paginated_json(
        state.broker.security.list_users(),
        p.page,
        p.limit,
    ))
}

/// Create or update a built-in MQTT AuthN user (`POST /api/v5/authentication/users`).
pub async fn create_user(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<CreateUserReq>,
) -> impl IntoResponse {
    if let Err(err) =
        state
            .broker
            .upsert_user_replicated(&req.user_id, &req.password, req.is_superuser)
    {
        return admin_error(err);
    }
    state.record_audit(
        "authn.user.create",
        &req.user_id,
        "ok",
        json!({ "is_superuser": req.is_superuser }),
    );
    (
        StatusCode::CREATED,
        Json(json!({ "user_id": req.user_id, "is_superuser": req.is_superuser })),
    )
}

/// Delete a built-in MQTT AuthN user (`DELETE /api/v5/authentication/users/{username}`).
pub async fn delete_user(
    State(state): State<Arc<MgmtState>>,
    Path(username): Path<String>,
) -> impl IntoResponse {
    let username = percent_decode(&username);
    match state.broker.remove_user_replicated(&username) {
        Err(err) => admin_error(err),
        Ok(true) => {
            state.record_audit("authn.user.delete", &username, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Ok(false) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("User '{}' not found", username),
        ),
    }
}

/// List all built-in AuthZ ACL rules (`GET /api/v5/authorization/rules`).
pub async fn list_acl_rules(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    Json(paginated_json(
        state.broker.security.list_acl_rules(),
        p.page,
        p.limit,
    ))
}

/// Create or update an AuthZ ACL rule (`POST /api/v5/authorization/rules`).
pub async fn create_acl_rule(
    State(state): State<Arc<MgmtState>>,
    Json(rule): Json<StoredAclRule>,
) -> impl IntoResponse {
    let rule = match state.broker.add_acl_rule_replicated(rule) {
        Ok(rule) => rule,
        Err(err) => return admin_error(err),
    };
    state.record_audit(
        "authz.rule.create",
        &rule.id,
        "ok",
        json!({ "topic": rule.topic }),
    );
    (StatusCode::CREATED, Json(json!(rule)))
}

/// Replace the ordered ACL rule set (`PUT /api/v5/authorization/rules`).
pub async fn replace_acl_rules(
    State(state): State<Arc<MgmtState>>,
    Json(rules): Json<Vec<StoredAclRule>>,
) -> impl IntoResponse {
    let count = rules.len();
    if let Err(err) = state.broker.replace_acl_rules_replicated(rules) {
        return admin_error(err);
    }
    state.record_audit(
        "authz.rules.replace",
        "broker",
        "ok",
        json!({ "count": count }),
    );
    (StatusCode::NO_CONTENT, Json(json!({})))
}

/// Delete an AuthZ ACL rule by ID (`DELETE /api/v5/authorization/rules/{id}`).
pub async fn delete_acl_rule(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    match state.broker.remove_acl_rule_replicated(&id) {
        Err(err) => admin_error(err),
        Ok(true) => {
            state.record_audit("authz.rule.delete", &id, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Ok(false) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("ACL rule '{}' not found", id),
        ),
    }
}

/// Request body for `POST /api/v5/banned`.
#[derive(Deserialize)]
pub struct CreateBannedReq {
    /// Target identifier value (clientid, username, IP address, or CIDR block).
    pub who: String,
    /// Target classifier (`clientid`, `username`, `peerhost`, or `peerhost_net`).
    #[serde(rename = "as")]
    pub as_type: String,
    /// Human-readable reason for banning.
    #[serde(default)]
    pub reason: String,
    /// Optional Unix epoch expiration timestamp in milliseconds.
    pub until_ms: Option<u64>,
}

/// List all banned clients, usernames, and IP/CIDR entries (`GET /api/v5/banned`).
pub async fn list_banned(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    Json(paginated_json(
        state.broker.security.list_banned(),
        p.page,
        p.limit,
    ))
}

/// Ban a clientid, username, peer IP, or CIDR network (`POST /api/v5/banned`).
pub async fn create_banned(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<CreateBannedReq>,
) -> impl IntoResponse {
    let (as_type, who) =
        match state
            .broker
            .ban_replicated(&req.as_type, &req.who, req.reason.clone(), req.until_ms)
        {
            Ok(target) => target,
            Err(err) => return admin_error(err),
        };
    state.record_audit(
        "banned.create",
        format!("{}:{}", as_type, who),
        "ok",
        json!({ "reason": req.reason }),
    );
    (
        StatusCode::CREATED,
        Json(json!({ "who": who, "as": as_type })),
    )
}

/// Remove a banned entry (`DELETE /api/v5/banned/{as_type}/{who}`).
pub async fn delete_banned(
    State(state): State<Arc<MgmtState>>,
    Path((as_type, who)): Path<(String, String)>,
) -> impl IntoResponse {
    let as_type = percent_decode(&as_type);
    let who = percent_decode(&who);
    match state.broker.unban_replicated(&as_type, &who) {
        Err(err) => admin_error(err),
        Ok(true) => {
            state.record_audit(
                "banned.delete",
                format!("{}:{}", as_type, who),
                "ok",
                json!({}),
            );
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Ok(false) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Banned entry '{}:{}' not found", as_type, who),
        ),
    }
}
