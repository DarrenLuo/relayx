//! Dashboard user records, salted password verification, and HS256 JWT issuance/validation.

use super::sync::storage_error;
use super::AuthError;
use super::{
    generate_hex_token, now_secs, sha256_salted, ApiKeyRole, AuthPrincipal, MgmtAuthManager,
};
use crate::rbac::{RbacRole, RbacRule};
use axum::http::StatusCode;
use dashmap::mapref::entry::Entry;
use relayx_common::jwt::{sign_hs256, verify_hs_jwt, JwtAlg};
use relayx_storage::StoredDashboardUser;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use subtle::ConstantTimeEq;

/// Safe, redacted representation of a Dashboard administrator user.
#[derive(Debug, Clone, Serialize)]
pub struct DashboardUserView {
    /// Dashboard login username.
    pub username: String,
    /// Assigned RBAC role name.
    pub role: String,
    /// Human-readable user description.
    pub description: String,
}

impl MgmtAuthManager {
    /// Create or replace a Dashboard user with a fresh salted SHA-256 password hash.
    pub fn upsert_dashboard_user(
        &self,
        username: &str,
        password: &str,
        role: &str,
        desc: &str,
    ) -> Result<(), AuthError> {
        let _write = self.writes.lock();
        let salt = generate_hex_token::<16>();
        let hash = sha256_salted(password, &salt);
        let next_ver = self
            .dashboard_users
            .get(username)
            .map(|u| u.password_version + 1)
            .unwrap_or(1);
        self.commit_user(StoredDashboardUser {
            username: username.to_string(),
            password_hash: hash,
            salt,
            role: role.to_string(),
            description: desc.to_string(),
            password_version: next_ver,
        })
    }

    /// Delete a dashboard user and invalidate their sessions on all replicas.
    pub fn delete_dashboard_user(&self, username: &str) -> Result<bool, AuthError> {
        let _write = self.writes.lock();
        if !self.dashboard_users.contains_key(username) {
            return Ok(false);
        }
        if let Some(broker) = self.broker() {
            broker
                .delete_dashboard_user_replicated(username)
                .map_err(storage_error)?;
        }
        self.dashboard_users.remove(username);
        Ok(true)
    }

    /// Return all Dashboard users sorted alphabetically by username.
    pub fn list_dashboard_users(&self) -> Vec<DashboardUserView> {
        let mut out: Vec<DashboardUserView> = self
            .dashboard_users
            .iter()
            .map(|e| DashboardUserView {
                username: e.username.clone(),
                role: e.role.clone(),
                description: e.description.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.username.cmp(&b.username));
        out
    }

    /// Change a dashboard user's password after constant-time verification of `old_pwd`.
    pub fn change_password(
        &self,
        username: &str,
        old_pwd: &str,
        new_pwd: &str,
    ) -> Result<(), AuthError> {
        if new_pwd.len() < 4 {
            return Err((
                StatusCode::BAD_REQUEST,
                "BAD_PASSWORD",
                "new_pwd must be at least 4 characters".to_string(),
            ));
        }
        let _write = self.writes.lock();
        let Some(mut entry) = self.dashboard_users.get(username).map(|u| u.clone()) else {
            return Err((
                StatusCode::NOT_FOUND,
                "USER_NOT_FOUND",
                format!("Dashboard user '{}' not found", username),
            ));
        };
        let candidate = sha256_salted(old_pwd, &entry.salt);
        if !bool::from(candidate.as_bytes().ct_eq(entry.password_hash.as_bytes())) {
            return Err((
                StatusCode::BAD_REQUEST,
                "BAD_PASSWORD",
                "old_pwd does not match current password".to_string(),
            ));
        }
        let new_salt = generate_hex_token::<16>();
        entry.password_hash = sha256_salted(new_pwd, &new_salt);
        entry.salt = new_salt;
        entry.password_version += 1;
        self.commit_user(entry)
    }

    /// Authenticate a dashboard user and return a signed HS256 JWT token and role name.
    pub fn login(&self, username: &str, password: &str) -> Option<(String, String)> {
        let user = self.dashboard_users.get(username)?;
        let candidate = sha256_salted(password, &user.salt);
        if !bool::from(candidate.as_bytes().ct_eq(user.password_hash.as_bytes())) {
            return None;
        }
        let token = self.sign_session(json!({
            "sub": user.username,
            "role": user.role,
            "pver": user.password_version,
        }))?;
        Some((token, user.role.clone()))
    }

    /// Revoke a currently valid Dashboard JWT until its TTL expires.
    pub fn logout(&self, token: &str) -> Result<(), AuthError> {
        let Some((_, jti, exp)) = self.verify_session(token) else {
            return Ok(());
        };
        if let Some(broker) = self.broker() {
            broker
                .revoke_jwt_jti_replicated(&jti, exp)
                .map_err(storage_error)?;
        }
        self.revoke(&jti, exp);
        Ok(())
    }

    fn prune_revocations(&self, now: u64) {
        let last = self.last_prune_secs.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= 60
            && self
                .last_prune_secs
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.revoked_tokens.retain(|_, expires| *expires > now);
        }
    }

    pub(super) fn revoke(&self, jti: &str, exp: u64) {
        let now = now_secs();
        if exp <= now {
            return;
        }
        self.prune_revocations(now);
        self.revoked_tokens
            .entry(jti.to_owned())
            .and_modify(|until| *until = (*until).max(exp))
            .or_insert(exp);
    }

    pub(crate) fn derive_ephemeral_key(&self, domain: &str) -> [u8; 32] {
        relayx_common::token::derive_aead_key(self.jwt_secret.read().as_bytes(), domain)
    }

    pub(crate) fn consume_ephemeral_jti(&self, key: &str, expires_at_secs: u64) -> bool {
        let now = now_secs();
        if expires_at_secs <= now {
            return false;
        }
        self.prune_revocations(now);
        // Keep the entry until the WAL accepts the claim. A rollback must never
        // erase a remote revocation that arrived during a failed write.
        let claim = match self.revoked_tokens.entry(key.to_owned()) {
            Entry::Occupied(entry) if *entry.get() > now => return false,
            entry => entry.insert_entry(expires_at_secs),
        };
        if let Some(broker) = self.broker() {
            if let Err(err) = broker.revoke_jwt_jti_replicated(key, expires_at_secs) {
                tracing::error!(%err, "Failed to persist single-use SSO token consumption");
                claim.remove();
                return false;
            }
        }
        true
    }

    /// Mint a signed Dashboard HS256 JWT for an externally authenticated OIDC SSO principal.
    pub fn mint_sso_token(&self, username: &str, role: RbacRole) -> Option<String> {
        self.sign_session(json!({
            "sub": username,
            "role": role.as_str(),
            "sso": true,
        }))
    }

    /// Exchange an authenticated API key for a scoped session without retaining its secret.
    pub(crate) fn mint_api_key_session(&self, principal: &AuthPrincipal) -> Option<String> {
        self.sign_session(json!({
            "sub": principal.identity,
            "role": principal.rbac_role.as_str(),
            "permissions": principal.permissions,
            "api_key_id": principal.api_key_id,
        }))
    }

    fn sign_session(&self, mut claims: Value) -> Option<String> {
        let now = now_secs();
        claims["iat"] = json!(now);
        claims["exp"] = json!(now + self.token_ttl_secs.load(Ordering::Relaxed));
        claims["iss"] = json!("relayx-mgmt");
        // Sessions issued in the same second must be independently revocable.
        claims["jti"] = json!(generate_hex_token::<16>());
        sign_hs256(&claims, self.jwt_secret.read().as_bytes()).ok()
    }

    /// Verify an HS256 Dashboard JWT against revocation, signature, expiry, and `pver`.
    pub fn verify_jwt(&self, token: &str) -> Option<AuthPrincipal> {
        self.verify_session(token)
            .map(|(principal, _, _)| principal)
    }

    fn verify_session(&self, token: &str) -> Option<(AuthPrincipal, String, u64)> {
        let claims = verify_hs_jwt(
            token,
            self.jwt_secret.read().as_bytes(),
            JwtAlg::Hs256,
            now_secs(),
        )
        .ok()?;
        let claims: SessionClaims = serde_json::from_value(claims).ok()?;
        if self.revoked_tokens.contains_key(&claims.jti) {
            return None;
        }
        let rbac_role = RbacRole::parse(&claims.role).ok()?;
        if let Some(id) = &claims.api_key_id {
            let key = self
                .api_keys_by_name
                .get(claims.sub.strip_prefix("apikey:")?)?;
            if !key.is_active()
                || key.app_id != *id
                || key.rbac_role != rbac_role
                || key.permissions != claims.permissions
            {
                return None;
            }
        } else if !claims.sso {
            let user = self.dashboard_users.get(&claims.sub)?;
            if claims.pver? != user.password_version {
                return None;
            }
        }
        Some((
            AuthPrincipal {
                identity: claims.sub,
                role: ApiKeyRole::from_rbac_role(&rbac_role),
                rbac_role,
                permissions: claims.permissions,
                api_key_id: claims.api_key_id,
            },
            claims.jti,
            claims.exp,
        ))
    }
}

#[derive(Deserialize)]
struct SessionClaims {
    jti: String,
    exp: u64,
    sub: String,
    role: String,
    pver: Option<u64>,
    #[serde(default)]
    sso: bool,
    api_key_id: Option<String>,
    #[serde(default)]
    permissions: Vec<RbacRule>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::MgmtAuthConfig;
    use std::time::Duration;

    #[test]
    fn logout_keeps_live_revocations_and_throttles_pruning_without_shard_deadlock() {
        let auth = MgmtAuthManager::new(MgmtAuthConfig::default());
        let token = auth.mint_sso_token("viewer", RbacRole::Viewer).unwrap();
        let (_, jti, exp) = auth.verify_session(&token).unwrap();
        assert_eq!(jti.len(), 32);
        auth.token_ttl_secs.store(100, Ordering::Relaxed);
        auth.revoked_tokens.insert("expired".into(), 1);
        for i in 0..10_000 {
            auth.revoked_tokens.insert(i.to_string(), u64::MAX);
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            auth.logout(&token).unwrap();
            assert!(!auth.revoked_tokens.contains_key(&token));
            assert!(!auth.revoked_tokens.contains_key("expired"));
            assert_eq!(*auth.revoked_tokens.get(&jti).unwrap(), exp);
            auth.revoked_tokens.insert("expired".into(), 1);
            auth.revoke("duplicate", exp);
            assert!(auth.revoked_tokens.contains_key("expired"));
            auth.last_prune_secs
                .store(now_secs() - 60, Ordering::Relaxed);
            auth.revoke("duplicate", exp);
            assert!(!auth.revoked_tokens.contains_key("expired"));
            tx.send((auth.revoked_tokens.len(), auth.verify_jwt(&token).is_none()))
                .unwrap();
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            (10_002, true)
        );
    }
}
