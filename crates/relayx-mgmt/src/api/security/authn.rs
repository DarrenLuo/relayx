//! Built-in MQTT AuthN Users, AuthZ ACL Rules, and Banned List REST handlers.

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_cluster::{ReplicatedAclRule, ReplicatedBanned, ReplicatedUser};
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
    if req.user_id.trim().is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "user_id cannot be empty",
        );
    }
    state
        .broker
        .security
        .add_user(req.user_id.clone(), &req.password, req.is_superuser);
    if state.broker.cluster.config.enabled {
        if let Some(stored) = state.broker.security.get_stored_user(&req.user_id) {
            state.broker.cluster.replicate_user_put(ReplicatedUser {
                username: stored.username,
                password_hash: stored.password_hash,
                salt: stored.salt,
                is_superuser: stored.is_superuser,
            });
        }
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
    if state.broker.security.remove_user(&username) {
        if state.broker.cluster.config.enabled {
            state.broker.cluster.replicate_user_del(username.clone());
        }
        state.record_audit("authn.user.delete", &username, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("User '{}' not found", username),
        )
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
    if rule.id.trim().is_empty() || rule.topic.trim().is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "ACL rule 'id' and 'topic' are required",
        );
    }
    if !matches!(
        rule.permission.to_ascii_lowercase().as_str(),
        "allow" | "deny"
    ) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "ACL permission must be 'allow' or 'deny'",
        );
    }
    if !matches!(
        rule.action.to_ascii_lowercase().as_str(),
        "publish" | "subscribe" | "all"
    ) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "ACL action must be 'publish', 'subscribe', or 'all'",
        );
    }
    state.broker.security.add_acl_rule(rule.clone());
    if state.broker.cluster.config.enabled {
        state.broker.cluster.replicate_acl_put(ReplicatedAclRule {
            id: rule.id.clone(),
            permission: rule.permission.clone(),
            action: rule.action.clone(),
            username: rule.username.clone(),
            clientid: rule.clientid.clone(),
            ipaddr: rule.ipaddr.clone(),
            topic: rule.topic.clone(),
        });
    }
    state.record_audit(
        "authz.rule.create",
        &rule.id,
        "ok",
        json!({ "topic": rule.topic }),
    );
    (StatusCode::CREATED, Json(json!(rule)))
}

/// Delete an AuthZ ACL rule by ID (`DELETE /api/v5/authorization/rules/{id}`).
pub async fn delete_acl_rule(
    State(state): State<Arc<MgmtState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let id = percent_decode(&id);
    if state.broker.security.remove_acl_rule(&id) {
        if state.broker.cluster.config.enabled {
            state.broker.cluster.replicate_acl_del(id.clone());
        }
        state.record_audit("authz.rule.delete", &id, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("ACL rule '{}' not found", id),
        )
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
    if req.who.trim().is_empty()
        || !matches!(
            req.as_type.as_str(),
            "clientid" | "username" | "peerhost" | "peerhost_net"
        )
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "banned requires non-empty 'who' and 'as' in {clientid, username, peerhost, peerhost_net}",
        );
    }
    state.broker.security.ban(
        req.as_type.clone(),
        req.who.clone(),
        req.reason.clone(),
        req.until_ms,
    );
    if state.broker.cluster.config.enabled {
        let key = format!("{}:{}", req.as_type, req.who);
        state.broker.cluster.replicate_banned_put(
            key,
            ReplicatedBanned {
                who: req.who.clone(),
                as_type: req.as_type.clone(),
                reason: req.reason.clone(),
                until_ms: req.until_ms,
            },
        );
    }
    state.record_audit(
        "banned.create",
        format!("{}:{}", req.as_type, req.who),
        "ok",
        json!({ "reason": req.reason }),
    );
    (
        StatusCode::CREATED,
        Json(json!({ "who": req.who, "as": req.as_type })),
    )
}

/// Remove a banned entry (`DELETE /api/v5/banned/{as_type}/{who}`).
pub async fn delete_banned(
    State(state): State<Arc<MgmtState>>,
    Path((as_type, who)): Path<(String, String)>,
) -> impl IntoResponse {
    let as_type = percent_decode(&as_type);
    let who = percent_decode(&who);
    if state.broker.security.unban(&as_type, &who) {
        if state.broker.cluster.config.enabled {
            state
                .broker
                .cluster
                .replicate_banned_del(format!("{}:{}", as_type, who));
        }
        state.record_audit(
            "banned.delete",
            format!("{}:{}", as_type, who),
            "ok",
            json!({}),
        );
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Banned entry '{}:{}' not found", as_type, who),
        )
    }
}
