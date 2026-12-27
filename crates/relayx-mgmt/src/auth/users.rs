//! Dashboard user records, salted password verification, and HS256 JWT issuance/validation.

use super::{now_ms, now_secs, sha256_salted, ApiKeyRole, AuthPrincipal, MgmtAuthManager};
use crate::rbac::RbacRole;
use axum::http::StatusCode;
use relayx_common::jwt::{parse_jwt_numeric_date, sign_hs256, verify_hs_jwt, JwtAlg};
use serde::Serialize;
use serde_json::json;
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
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let salt = format!("dash-{}-{:x}", seq, now_ms());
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
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let new_salt = format!("dash-{}-{:x}", seq, now_ms());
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
        let now = now_secs();
        let exp = now + self.token_ttl_secs.load(Ordering::Relaxed);
        let claims = json!({
            "sub": user.username,
            "role": user.role,
            "pver": user.password_version,
            "iat": now,
            "exp": exp,
            "iss": "relayx-mgmt",
        });
        let secret = self.jwt_secret.read().clone();
        let token = sign_hs256(&claims, secret.as_bytes()).ok()?;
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
            if let Some(first_key) = self.revoked_tokens.iter().next().map(|e| e.key().clone()) {
                self.revoked_tokens.remove(&first_key);
            }
        }
        let exp = now + self.token_ttl_secs.load(Ordering::Relaxed);
        self.revoked_tokens.insert(token.to_string(), exp);
    }

    /// Mint a signed Dashboard HS256 JWT for an externally authenticated OIDC SSO principal.
    pub fn mint_sso_token(&self, username: &str, role: RbacRole) -> Option<String> {
        let now = now_secs();
        let exp = now + self.token_ttl_secs.load(Ordering::Relaxed);
        let claims = json!({
            "sub": username,
            "role": role.as_str(),
            "sso": true,
            "iat": now,
            "exp": exp,
            "iss": "relayx-mgmt",
        });
        let secret = self.jwt_secret.read().clone();
        sign_hs256(&claims, secret.as_bytes()).ok()
    }

    /// Verify an HS256 Dashboard JWT against revocation, signature, expiry, and `pver`.
    pub fn verify_jwt(&self, token: &str) -> Option<AuthPrincipal> {
        if self.revoked_tokens.contains_key(token) {
            return None;
        }
        let secret = self.jwt_secret.read().clone();
        let (principal, pver, is_sso) = verify_dashboard_jwt(token, &secret)?;
        if is_sso {
            return Some(principal);
        }
        let pver = pver?;
        let user = self.dashboard_users.get(&principal.identity)?;
        if pver != user.password_version {
            return None;
        }
        Some(principal)
    }
}

fn verify_dashboard_jwt(token: &str, secret: &str) -> Option<(AuthPrincipal, Option<u64>, bool)> {
    let claims = verify_hs_jwt(token, secret.as_bytes(), JwtAlg::Hs256, now_secs()).ok()?;
    // Dashboard JWTs strictly require an `exp` claim (already checked against `now` by `verify_hs_jwt`).
    claims.get("exp").and_then(parse_jwt_numeric_date)?;
    let is_sso = claims.get("sso").and_then(|v| v.as_bool()).unwrap_or(false);
    let pver = claims.get("pver").and_then(|v| v.as_u64());
    let identity = claims.get("sub").and_then(|v| v.as_str())?.to_string();
    let rbac_role = claims
        .get("role")
        .and_then(|v| v.as_str())
        .and_then(|r| RbacRole::parse(r).ok())?;
    let role = ApiKeyRole::from_rbac_role(&rbac_role);
    Some((
        AuthPrincipal {
            identity,
            role,
            rbac_role,
            permissions: Vec::new(),
        },
        pver,
        is_sso,
    ))
}
