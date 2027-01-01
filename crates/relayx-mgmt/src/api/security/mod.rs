//! Dashboard Login/Logout, Scoped API Keys, MQTT AuthN/AuthZ/Banned, and SQL Rule REST handlers.

mod authn;
mod chains;
mod dashboard_auth;
mod rules;

pub use authn::{
    create_acl_rule, create_banned, create_user, delete_acl_rule, delete_banned, delete_user,
    list_acl_rules, list_banned, list_users, CreateBannedReq, CreateUserReq,
};
pub use chains::{
    create_authn_source, create_authz_source, delete_authn_source, delete_authz_source,
    get_authn_source, get_authz_source, import_users_csv, list_authn_sources, list_authz_sources,
    move_authn_source, move_authz_source, update_authn_source, update_authz_source,
    CreateAuthnSourceReq, CreateAuthzSourceReq, ImportUsersCsvReq, MoveChainSourceReq,
    UpdateChainSourceReq,
};
pub use dashboard_auth::{
    change_dashboard_password, create_api_key, delete_api_key, get_api_key, list_api_keys,
    list_dashboard_users, login, logout, update_api_key, ChangePwdReq, CreateApiKeyReq, LoginReq,
    UpdateApiKeyReq,
};
pub use rules::{
    create_rule, delete_rule, get_rule, list_rules, test_rule_sql, update_rule, RuleTestReq,
};

use axum::{http::StatusCode, Json};
use relayx_cluster::ReplicatedUser;
use relayx_security::SecurityAdminError;
use relayx_storage::StoredUser;
use serde_json::Value;

pub(super) fn admin_error(err: SecurityAdminError) -> (StatusCode, Json<Value>) {
    match err {
        SecurityAdminError::InvalidInput(msg) => {
            crate::api::api_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", msg)
        }
        SecurityAdminError::Storage(err) => crate::api::api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "STORAGE_ERROR",
            err.to_string(),
        ),
    }
}

pub(super) fn replicated_user(user: StoredUser) -> ReplicatedUser {
    ReplicatedUser {
        username: user.username,
        password_hash: user.password_hash,
        salt: user.salt,
        is_superuser: user.is_superuser,
    }
}
