//! Scoped API Key CRUD (`app_id` / `secret_key`), Basic Auth verification, and `Authorization` parsing.

use super::sync::storage_error;
use super::AuthError;
use super::{
    generate_hex_token, now_ms, sha256_salted, ApiKeyRole, AuthPrincipal, MgmtAuthManager,
};
use crate::rbac::{RbacRole, RbacRule};
use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone)]
pub(super) struct ApiKeyRecord {
    pub(super) name: String,
    pub(super) app_id: String,
    pub(super) secret_hash: String,
    pub(super) salt: String,
    pub(super) role: ApiKeyRole,
    pub(super) rbac_role: RbacRole,
    pub(super) permissions: Vec<RbacRule>,
    pub(super) enable: bool,
    pub(super) expired_at: Option<u64>,
    pub(super) desc: String,
    pub(super) created_at: u64,
}

impl ApiKeyRecord {
    pub(super) fn is_active(&self) -> bool {
        self.enable && self.expired_at.is_none_or(|exp| now_ms() < exp)
    }
}

/// Redacted API Key metadata returned by list/get/update endpoints (never exposes secret).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyView {
    /// Unique API key display name.
    pub name: String,
    /// Public key identifier (`app_id`).
    pub app_id: String,
    /// Legacy alias for `app_id`.
    pub api_key: String,
    /// Coarse API key role tag.
    pub role: ApiKeyRole,
    /// Fine-grained RBAC role.
    pub rbac_role: RbacRole,
    /// Optional inline RBAC permission rules.
    pub permissions: Vec<RbacRule>,
    /// Whether this API key is enabled.
    pub enable: bool,
    /// Optional Unix millisecond expiration timestamp.
    pub expired_at: Option<u64>,
    /// Human-readable description.
    pub desc: String,
    /// Creation timestamp in Unix milliseconds.
    pub created_at: u64,
}

/// API Key creation response including the one-time plaintext `secret_key`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyCreatedView {
    /// Unique API key display name.
    pub name: String,
    /// Public key identifier (`app_id`).
    pub app_id: String,
    /// One-time plaintext API secret key.
    pub secret_key: String,
    /// Legacy alias for `app_id`.
    pub api_key: String,
    /// Legacy alias for `secret_key`.
    pub api_secret: String,
    /// Coarse API key role tag.
    pub role: ApiKeyRole,
    /// Fine-grained RBAC role.
    pub rbac_role: RbacRole,
    /// Optional inline RBAC permission rules.
    pub permissions: Vec<RbacRule>,
    /// Whether this API key is enabled.
    pub enable: bool,
    /// Optional Unix millisecond expiration timestamp.
    pub expired_at: Option<u64>,
    /// Human-readable description.
    pub desc: String,
    /// Creation timestamp in Unix milliseconds.
    pub created_at: u64,
}

impl MgmtAuthManager {
    /// Create a new scoped API Key (`app_id` + `secret_key` pair).
    pub fn create_api_key(
        &self,
        name: String,
        role: ApiKeyRole,
        enable: bool,
        expired_at: Option<u64>,
        desc: String,
    ) -> Result<ApiKeyCreatedView, AuthError> {
        self.create_api_key_with_rbac(
            name,
            role.to_rbac_role(),
            Vec::new(),
            enable,
            expired_at,
            desc,
        )
    }

    /// Create a new fine-grained RBAC-scoped API Key with optional inline [`RbacRule`]s.
    pub fn create_api_key_with_rbac(
        &self,
        name: String,
        rbac_role: RbacRole,
        permissions: Vec<RbacRule>,
        enable: bool,
        expired_at: Option<u64>,
        desc: String,
    ) -> Result<ApiKeyCreatedView, AuthError> {
        if name.trim().is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "api_key name cannot be empty".into(),
            ));
        }

        let role = ApiKeyRole::from_rbac_role(&rbac_role);
        let now = now_ms();
        let app_id = format!("ak_{}", generate_hex_token::<8>());
        let secret_key = format!("sk_{}", generate_hex_token::<16>());
        let salt = generate_hex_token::<16>();
        let secret_hash = sha256_salted(&secret_key, &salt);

        let rec = ApiKeyRecord {
            name: name.clone(),
            app_id: app_id.clone(),
            secret_hash,
            salt,
            role,
            rbac_role: rbac_role.clone(),
            permissions: permissions.clone(),
            enable,
            expired_at,
            desc: desc.clone(),
            created_at: now,
        };

        let _write = self.writes.lock();
        if self.api_keys_by_name.contains_key(&name) {
            return Err((
                StatusCode::CONFLICT,
                "ALREADY_EXISTS",
                format!("api_key '{name}' already exists"),
            ));
        }
        self.commit_key(rec)?;

        Ok(ApiKeyCreatedView {
            name,
            app_id: app_id.clone(),
            secret_key: secret_key.clone(),
            api_key: app_id,
            api_secret: secret_key,
            role,
            rbac_role,
            permissions,
            enable,
            expired_at,
            desc,
            created_at: now,
        })
    }

    /// List all API keys sorted alphabetically by name.
    pub fn list_api_keys(&self) -> Vec<ApiKeyView> {
        let mut out: Vec<ApiKeyView> = self
            .api_keys_by_name
            .iter()
            .map(|e| rec_to_view(e.value()))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Fetch a single redacted API key view by `name`.
    pub fn get_api_key(&self, name: &str) -> Option<ApiKeyView> {
        self.api_keys_by_name
            .get(name)
            .map(|e| rec_to_view(e.value()))
    }

    /// Update an existing API key's enabled status, role, description, or expiration.
    pub fn update_api_key(
        &self,
        name: &str,
        enable: Option<bool>,
        role: Option<ApiKeyRole>,
        desc: Option<String>,
        expired_at: Option<Option<u64>>,
    ) -> Result<ApiKeyView, AuthError> {
        self.update_api_key_with_rbac(
            name,
            enable,
            role.map(|r| r.to_rbac_role()),
            None,
            desc,
            expired_at,
        )
    }

    /// Update an API key including optional fine-grained RBAC role and inline [`RbacRule`]s.
    pub fn update_api_key_with_rbac(
        &self,
        name: &str,
        enable: Option<bool>,
        rbac_role: Option<RbacRole>,
        permissions: Option<Vec<RbacRule>>,
        desc: Option<String>,
        expired_at: Option<Option<u64>>,
    ) -> Result<ApiKeyView, AuthError> {
        let _write = self.writes.lock();
        let mut rec = self
            .api_keys_by_name
            .get(name)
            .map(|r| r.clone())
            .ok_or_else(|| key_not_found(name))?;
        if let Some(en) = enable {
            rec.enable = en;
        }
        if let Some(r) = rbac_role {
            rec.role = ApiKeyRole::from_rbac_role(&r);
            rec.rbac_role = r;
        }
        if let Some(perms) = permissions {
            rec.permissions = perms;
        }
        if let Some(d) = desc {
            rec.desc = d;
        }
        if let Some(exp) = expired_at {
            rec.expired_at = exp;
        }
        let view = rec_to_view(&rec);
        self.commit_key(rec)?;
        Ok(view)
    }

    /// Delete an API key by name and revoke the associated sessions.
    pub fn delete_api_key(&self, name: &str) -> Result<(), AuthError> {
        let _write = self.writes.lock();
        let app_id = self
            .api_keys_by_name
            .get(name)
            .map(|key| key.app_id.clone())
            .ok_or_else(|| key_not_found(name))?;
        if let Some(broker) = self.broker() {
            broker
                .delete_api_key_replicated(&app_id)
                .map_err(storage_error)?;
        }
        self.remove_key(&app_id);
        Ok(())
    }

    /// Verify an API key `app_id` and `secret_key` pair in constant time.
    pub fn verify_api_key(&self, app_id: &str, secret_key: &str) -> Option<AuthPrincipal> {
        let name = self.api_keys_by_key.get(app_id)?.value().clone();
        let rec = self.api_keys_by_name.get(&name)?;
        if rec.app_id != app_id || !rec.is_active() {
            return None;
        }
        let expected = sha256_salted(secret_key, &rec.salt);
        if bool::from(expected.as_bytes().ct_eq(rec.secret_hash.as_bytes())) {
            Some(AuthPrincipal {
                identity: format!("apikey:{}", rec.name),
                role: rec.role,
                rbac_role: rec.rbac_role.clone(),
                permissions: rec.permissions.clone(),
                api_key_id: Some(rec.app_id.clone()),
            })
        } else {
            None
        }
    }

    /// Authenticate an HTTP `Authorization` header (Bearer JWT or Basic `app_id:secret_key`).
    pub fn authenticate_header(&self, auth_header: &str) -> Option<AuthPrincipal> {
        let trimmed = auth_header.trim();
        if let Some(token) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            return self.verify_jwt(token.trim());
        }
        self.authenticate_basic(trimmed)
    }

    pub(crate) fn authenticate_basic(&self, value: &str) -> Option<AuthPrincipal> {
        let (scheme, b64) = value.trim_start().split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let decoded = STANDARD.decode(b64.trim()).ok()?;
        let pair = std::str::from_utf8(&decoded).ok()?;
        let (k, s) = pair.split_once(':')?;
        self.verify_api_key(k, s)
    }
}

fn key_not_found(name: &str) -> AuthError {
    (
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        format!("API key '{name}' not found"),
    )
}

fn rec_to_view(r: &ApiKeyRecord) -> ApiKeyView {
    ApiKeyView {
        name: r.name.clone(),
        app_id: r.app_id.clone(),
        api_key: r.app_id.clone(),
        role: r.role,
        rbac_role: r.rbac_role.clone(),
        permissions: r.permissions.clone(),
        enable: r.enable,
        expired_at: r.expired_at,
        desc: r.desc.clone(),
        created_at: r.created_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::MgmtAuthConfig;

    #[test]
    fn key_sessions_cannot_outlive_key_access() {
        let auth = MgmtAuthManager::new(MgmtAuthConfig::default());
        let create = || {
            auth.create_api_key(
                "ops".into(),
                ApiKeyRole::Operator,
                true,
                None,
                String::new(),
            )
            .unwrap()
        };
        let key = create();
        let principal = auth.verify_api_key(&key.app_id, &key.secret_key).unwrap();
        let first = auth.mint_api_key_session(&principal).unwrap();
        let second = auth.mint_api_key_session(&principal).unwrap();
        auth.logout(&first).unwrap();
        assert!(auth.verify_jwt(&first).is_none());
        assert!(auth.verify_jwt(&second).is_some());
        auth.update_api_key("ops", Some(false), None, None, None)
            .unwrap();
        assert!(auth.verify_jwt(&second).is_none());
        auth.update_api_key("ops", Some(true), Some(ApiKeyRole::ReadOnly), None, None)
            .unwrap();
        assert!(auth.verify_jwt(&second).is_none());
        auth.delete_api_key("ops").unwrap();
        create();
        assert!(auth.verify_jwt(&second).is_none());
    }
}
