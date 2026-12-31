//! Dashboard user records, salted password verification, and HS256 JWT issuance/validation.

use super::{
    generate_hex_token, now_secs, sha256_salted, ApiKeyRole, AuthPrincipal, MgmtAuthManager,
};
use crate::rbac::{RbacRole, RbacRule};
use axum::http::StatusCode;
use relayx_common::jwt::{parse_jwt_numeric_date, sign_hs256, verify_hs_jwt, JwtAlg};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone)]
pub(super) struct DashboardUserRecord {
    pub(super) username: String,
    pub(super) password_hash: String,
    pub(super) salt: String,
    pub(super) role: String,
    pub(super) description: String,
    pub(super) password_version: u64,
}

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
    pub fn upsert_dashboard_user(&self, username: &str, password: &str, role: &str, desc: &str) {
        let salt = generate_hex_token::<16>();
        let hash = sha256_salted(password, &salt);
        let next_ver = self
            .dashboard_users
            .get(username)
            .map(|u| u.password_version.wrapping_add(1))
            .unwrap_or(1);
        self.dashboard_users.insert(
            username.to_string(),
            DashboardUserRecord {
                username: username.to_string(),
                password_hash: hash,
                salt,
                role: role.to_string(),
                description: desc.to_string(),
                password_version: next_ver,
            },
        );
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
    ) -> Result<(), (StatusCode, &'static str, String)> {
        if new_pwd.len() < 4 {
            return Err((
                StatusCode::BAD_REQUEST,
                "BAD_PASSWORD",
                "new_pwd must be at least 4 characters".to_string(),
            ));
        }
        let Some(mut entry) = self.dashboard_users.get_mut(username) else {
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
        entry.password_version = entry.password_version.wrapping_add(1);
        Ok(())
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
    pub fn logout(&self, token: &str) {
        if self.verify_jwt(token).is_none() {
            return;
        }
        let now = now_secs();
        if self.revoked_tokens.len() >= 1024 {
            self.revoked_tokens.retain(|_, exp| *exp > now);
        }
        if self.revoked_tokens.len() >= 10_000 {
            // Drop the iterator's shard read lock before removing from that same shard.
            let victim = self.revoked_tokens.iter().next().map(|e| e.key().clone());
            if let Some(victim) = victim {
                self.revoked_tokens.remove(&victim);
            }
        }
        let exp = now + self.token_ttl_secs.load(Ordering::Relaxed);
        self.revoked_tokens.insert(token.to_string(), exp);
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
        claims["jti"] = json!(self.seq.fetch_add(1, Ordering::Relaxed).to_string());
        sign_hs256(&claims, self.jwt_secret.read().as_bytes()).ok()
    }

    /// Verify an HS256 Dashboard JWT against revocation, signature, expiry, and `pver`.
    pub fn verify_jwt(&self, token: &str) -> Option<AuthPrincipal> {
        if self.revoked_tokens.contains_key(token) {
            return None;
        }
        let claims = verify_hs_jwt(
            token,
            self.jwt_secret.read().as_bytes(),
            JwtAlg::Hs256,
            now_secs(),
        )
        .ok()?;
        // verify_hs_jwt checks the deadline when present. Dashboard sessions require one.
        parse_jwt_numeric_date(&claims["exp"])?;
        let claims: SessionClaims = serde_json::from_value(claims).ok()?;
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
        Some(AuthPrincipal {
            identity: claims.sub,
            role: ApiKeyRole::from_rbac_role(&rbac_role),
            rbac_role,
            permissions: claims.permissions,
            api_key_id: claims.api_key_id,
        })
    }
}

#[derive(Deserialize)]
struct SessionClaims {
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
    fn logout_evicts_at_capacity_without_locking_its_own_shard() {
        let auth = MgmtAuthManager::new(MgmtAuthConfig::default());
        let token = auth.mint_sso_token("viewer", RbacRole::Viewer).unwrap();
        for i in 0..10_000 {
            auth.revoked_tokens.insert(i.to_string(), u64::MAX);
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            auth.logout(&token);
            tx.send((
                auth.revoked_tokens.len(),
                auth.revoked_tokens.contains_key(&token),
            ))
            .unwrap();
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            (10_000, true)
        );
    }
}
