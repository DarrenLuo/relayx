//! Dashboard JWT Authentication, Scoped API Keys (`app_id` / `secret_key` Basic Auth),
//! and Admin User Management for EMQX v5 Management API.
//!
//! - Non-breaking by default (`enforce_auth = false`), allowing unauthenticated API access
//!   unless explicitly configured via [`MgmtAuthConfig`] or `RELAYX_DASHBOARD_AUTH=true`
//!   (with backward-compatible `RUST_EMQX_DASHBOARD_AUTH` fallback).
//! - Supports `POST /api/v5/login` issuing HS256 JWT tokens (`Authorization: Bearer <token>`).
//! - Supports `/api/v5/api_keys` (and legacy `/api/v5/api_key`) CRUD with RBAC role scopes
//!   and constant-time secret verification (`Authorization: Basic base64(app_id:secret_key)`).
//! - Supports `PUT /api/v5/users/{username}/change_pwd`.

mod api_keys;
pub(crate) mod cookie;
mod middleware;
mod sync;
mod users;

pub use api_keys::{ApiKeyCreatedView, ApiKeyView};
pub use middleware::auth_middleware;
pub use users::DashboardUserView;

use crate::rbac::{RbacRole, RbacRule};
use api_keys::ApiKeyRecord;
use dashmap::DashMap;
use relayx_cluster::ClusterEngine;
use relayx_common::time::{now_epoch_ms, now_epoch_secs};
use relayx_storage::{StorageBackend, StoredDashboardUser};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

/// HTTP status, error code and message for management credential mutations.
pub type AuthError = (axum::http::StatusCode, &'static str, String);

/// Coarse role tag assigned to a Dashboard API Key or JWT principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiKeyRole {
    /// Full administrative privileges across all Management API domains.
    #[default]
    Admin,
    /// Operational control privileges (messaging, cluster, bridges, plugins) without admin auth changes.
    Operator,
    /// Read-only observability access across broker metrics and listings.
    ReadOnly,
    /// Audit log and compliance inspection role.
    Auditor,
    /// Custom inline RBAC permission set.
    Custom,
}

impl ApiKeyRole {
    /// Return the snake_case wire representation of this role tag.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::ReadOnly => "read_only",
            Self::Auditor => "auditor",
            Self::Custom => "custom",
        }
    }

    /// Map this API key role tag to its corresponding fine-grained [`RbacRole`].
    pub fn to_rbac_role(self) -> RbacRole {
        match self {
            Self::Admin => RbacRole::Administrator,
            Self::Operator => RbacRole::Operator,
            Self::ReadOnly => RbacRole::Viewer,
            Self::Auditor => RbacRole::Auditor,
            Self::Custom => RbacRole::Custom("inline".to_string()),
        }
    }

    /// Convert a fine-grained [`RbacRole`] to its coarse [`ApiKeyRole`] tag.
    pub fn from_rbac_role(role: &RbacRole) -> Self {
        match role {
            RbacRole::Administrator => Self::Admin,
            RbacRole::Operator => Self::Operator,
            RbacRole::Viewer => Self::ReadOnly,
            RbacRole::Auditor => Self::Auditor,
            RbacRole::Custom(_) => Self::Custom,
        }
    }

    /// Parse a role name string into an [`ApiKeyRole`] (defaults to [`ApiKeyRole::Admin`] if empty).
    pub fn parse(s: &str) -> Result<Self, String> {
        if s.trim().is_empty() {
            return Ok(Self::Admin);
        }
        RbacRole::parse(s)
            .map(|r| Self::from_rbac_role(&r))
            .map_err(|e| e.to_string())
    }
}

/// Authenticated caller identity extracted from a Bearer JWT or Basic API Key header.
#[derive(Debug, Clone)]
pub struct AuthPrincipal {
    /// Principal identifier (dashboard username or `apikey:<name>`).
    pub identity: String,
    /// Coarse API key role tag.
    pub role: ApiKeyRole,
    /// Fine-grained RBAC role evaluated by [`crate::rbac::RbacPolicy`].
    pub rbac_role: RbacRole,
    /// Optional inline RBAC rules attached to a custom-scoped API key.
    pub permissions: Vec<RbacRule>,
    /// Public identifier binding this session to the original API key.
    pub(crate) api_key_id: Option<String>,
}

/// Startup configuration for Dashboard JWT and API Key authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MgmtAuthConfig {
    /// Whether `/api/v5/*` requires a valid JWT Bearer token or API Key Basic auth.
    /// Defaults to `false` for backward compatibility.
    pub enforce_auth: bool,
    /// Dashboard default administrator username (EMQX default: `"admin"`).
    pub admin_username: String,
    /// Dashboard default administrator password (EMQX default: `"public"`).
    pub admin_password: String,
    /// Secret used to sign and verify Dashboard HS256 JWTs.
    pub jwt_secret: String,
    /// JWT expiration in seconds (default 24 hours).
    pub token_ttl_secs: u64,
}

impl Default for MgmtAuthConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

impl MgmtAuthConfig {
    /// Load dashboard settings, enforcing authentication on configuration errors.
    pub fn from_env() -> Self {
        Self::from_env_checked().unwrap_or_else(|err| {
            tracing::error!("{err}. Enforcing dashboard authentication");
            Self::with_env_credentials(true)
        })
    }

    /// Load dashboard settings for startup, rejecting invalid authentication switches.
    pub fn from_env_checked() -> io::Result<Self> {
        let value = std::env::var_os("RELAYX_DASHBOARD_AUTH")
            .or_else(|| std::env::var_os("RUST_EMQX_DASHBOARD_AUTH"))
            .unwrap_or_default();
        let enforce = parse_dashboard_auth(&value.to_string_lossy())?;
        Ok(Self::with_env_credentials(enforce))
    }

    fn with_env_credentials(enforce_auth: bool) -> Self {
        let admin_username = env_with_fallback("RELAYX_DASHBOARD_USER", "RUST_EMQX_DASHBOARD_USER")
            .unwrap_or_else(|| "admin".to_string());
        let admin_password =
            env_with_fallback("RELAYX_DASHBOARD_PASSWORD", "RUST_EMQX_DASHBOARD_PASSWORD")
                .unwrap_or_else(|| "public".to_string());
        let jwt_secret = env_with_fallback(
            "RELAYX_DASHBOARD_JWT_SECRET",
            "RUST_EMQX_DASHBOARD_JWT_SECRET",
        )
        .unwrap_or_else(generate_hex_token::<32>);
        Self {
            enforce_auth,
            admin_username,
            admin_password,
            jwt_secret,
            token_ttl_secs: 86_400,
        }
    }
}

fn parse_dashboard_auth(value: &str) -> io::Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" | "" => Ok(false),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "RELAYX_DASHBOARD_AUTH must be 1, true, yes, 0, false, no or empty",
        )),
    }
}

fn env_with_fallback(primary: &str, legacy: &str) -> Option<String> {
    std::env::var(primary)
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var(legacy).ok().filter(|v| !v.is_empty()))
}

/// Thread-safe manager for Dashboard admin users, JWT sessions, revocation, and scoped API keys.
pub struct MgmtAuthManager {
    enforce_auth: AtomicBool,
    jwt_secret: parking_lot::RwLock<String>,
    token_ttl_secs: AtomicU64,
    dashboard_users: DashMap<String, StoredDashboardUser>,
    api_keys_by_name: DashMap<String, ApiKeyRecord>,
    api_keys_by_key: DashMap<String, String>,
    revoked_tokens: DashMap<String, u64>,
    last_prune_secs: AtomicU64,
    storage: Option<Arc<dyn StorageBackend>>,
    cluster: Option<Arc<ClusterEngine>>,
    // Serialize credential changes across the WAL and both API key indexes.
    writes: parking_lot::Mutex<()>,
}

impl MgmtAuthManager {
    /// Construct a new [`MgmtAuthManager`] seeded with the configured built-in admin user.
    pub fn new(cfg: MgmtAuthConfig) -> Self {
        let mgr = Self {
            enforce_auth: AtomicBool::new(cfg.enforce_auth),
            jwt_secret: parking_lot::RwLock::new(cfg.jwt_secret),
            token_ttl_secs: AtomicU64::new(cfg.token_ttl_secs.max(60)),
            dashboard_users: DashMap::new(),
            api_keys_by_name: DashMap::new(),
            api_keys_by_key: DashMap::new(),
            revoked_tokens: DashMap::new(),
            last_prune_secs: AtomicU64::new(0),
            storage: None,
            cluster: None,
            writes: parking_lot::Mutex::new(()),
        };
        mgr.upsert_dashboard_user(
            &cfg.admin_username,
            &cfg.admin_password,
            "administrator",
            "Built-in dashboard administrator",
        )
        .expect("seeding a new in-memory account cannot fail");
        mgr
    }

    /// Return whether authentication is currently enforced on `/api/v5/*` endpoints.
    pub fn is_enforced(&self) -> bool {
        self.enforce_auth.load(Ordering::Acquire)
    }

    /// Dynamically toggle authentication enforcement on `/api/v5/*` endpoints.
    pub fn set_enforced(&self, enforce: bool) {
        self.enforce_auth.store(enforce, Ordering::Release);
    }
}

pub(super) fn sha256_salted(secret: &str, salt: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(b":");
    h.update(secret.as_bytes());
    hex::encode(h.finalize())
}

pub(super) fn generate_hex_token<const N: usize>() -> String {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).expect("OS randomness unavailable for dashboard credentials");
    hex::encode(bytes)
}

/// Current Unix timestamp in whole seconds.
pub fn now_secs() -> u64 {
    now_epoch_secs()
}

/// Current Unix timestamp in milliseconds.
pub fn now_ms() -> u64 {
    now_epoch_ms()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashboard_auth_rejects_typos() {
        for value in ["1", "TrUe", "YES"] {
            assert!(parse_dashboard_auth(value).unwrap());
        }
        for value in ["0", "FALSE", "No", ""] {
            assert!(!parse_dashboard_auth(value).unwrap());
        }
        assert!(parse_dashboard_auth("ture").is_err());
    }
}
