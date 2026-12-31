//! Ordered multi-source Authentication (`AuthnChain`) and Authorization (`AuthzChain`)
//! management mirroring EMQX v5 `/api/v5/authentication` and `/api/v5/authorization/sources`.
//!
//! Provides thread-safe CRUD, deterministic repositioning (`Front`, `Rear`, `Before(id)`,
//! `After(id)`), live enable/disable toggles, lock-free per-source decision metrics, and
//! RFC 4180 bulk CSV credential import.

pub mod csv;
mod seed;
mod store;

#[cfg(test)]
mod tests;

pub use csv::{
    import_users_csv_with, parse_users_csv, CsvImportReport, CsvImportRowError, ParsedCsvUser,
};
pub(crate) use seed::{seed_authn_chain, seed_authz_chain};

use serde::{Deserialize, Serialize};
use std::sync::{atomic::AtomicU64, Arc};
use store::{ChainSnapshot, OrderedChain};
use thiserror::Error;

/// Canonical AuthN source ID for ClientInfo attribute authentication.
pub const AUTHN_SRC_CINFO: &str = "cinfo";
/// Canonical AuthN source ID for built-in database password authentication.
pub const AUTHN_SRC_BUILTIN: &str = "password_based:built_in_database";
/// Canonical AuthN source ID for HMAC/JWKS JWT authentication.
pub const AUTHN_SRC_JWT: &str = "jwt";
/// Canonical AuthN source ID for Redis password authentication.
pub const AUTHN_SRC_REDIS: &str = "password_based:redis";
/// Canonical AuthN source ID for PostgreSQL password authentication.
pub const AUTHN_SRC_POSTGRESQL: &str = "password_based:postgresql";
/// Canonical AuthN source ID for MySQL password authentication.
pub const AUTHN_SRC_MYSQL: &str = "password_based:mysql";
/// Canonical AuthN source ID for MongoDB password authentication.
pub const AUTHN_SRC_MONGODB: &str = "password_based:mongodb";
/// Canonical AuthN source ID for LDAP password authentication.
pub const AUTHN_SRC_LDAP: &str = "password_based:ldap";
/// Canonical AuthN source ID for HTTP Webhook password authentication.
pub const AUTHN_SRC_HTTP: &str = "password_based:http";
/// Canonical AuthN source ID / backend name for external gRPC connector plugins.
pub const AUTHN_SRC_GRPC_PLUGIN: &str = "grpc_plugin";

/// Canonical AuthZ source ID for JWT embedded ACL claims.
pub const AUTHZ_SRC_JWT: &str = "jwt_acl";
/// Canonical AuthZ source ID for built-in static ACL rules.
pub const AUTHZ_SRC_BUILTIN: &str = "built_in_database";
/// Canonical AuthZ source ID for PostgreSQL ACL queries.
pub const AUTHZ_SRC_POSTGRESQL: &str = "postgresql";
/// Canonical AuthZ source ID for MySQL ACL queries.
pub const AUTHZ_SRC_MYSQL: &str = "mysql";
/// Canonical AuthZ source ID for MongoDB ACL queries.
pub const AUTHZ_SRC_MONGODB: &str = "mongodb";
/// Canonical AuthZ source ID for LDAP ACL queries.
pub const AUTHZ_SRC_LDAP: &str = "ldap";
/// Canonical AuthZ source ID for HTTP Webhook ACL queries.
pub const AUTHZ_SRC_HTTP: &str = "http";
/// Canonical AuthZ source ID / kind name for external gRPC connector plugins.
pub const AUTHZ_SRC_GRPC_PLUGIN: &str = "grpc_plugin";

/// Target position when reordering a source inside [`AuthnChain`] or [`AuthzChain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Position {
    /// Move source to the first slot (index `0`).
    Front,
    /// Move source to the last slot.
    Rear,
    /// Place source immediately before the named target source ID.
    Before(String),
    /// Place source immediately after the named target source ID.
    After(String),
}

impl Position {
    /// Parse an EMQX v5 REST position expression (`"front"`, `"rear"`, `"before:<id>"`, `"after:<id>"`).
    pub fn parse_str(expr: &str) -> Result<Self, ChainError> {
        let trimmed = expr.trim();
        if trimmed.eq_ignore_ascii_case("front") {
            return Ok(Self::Front);
        }
        if trimmed.eq_ignore_ascii_case("rear") {
            return Ok(Self::Rear);
        }
        if let Some(target) = trimmed.strip_prefix("before:") {
            let target = target.trim();
            if target.is_empty() {
                return Err(ChainError::InvalidPosition("empty before target".into()));
            }
            return Ok(Self::Before(target.to_string()));
        }
        if let Some(target) = trimmed.strip_prefix("after:") {
            let target = target.trim();
            if target.is_empty() {
                return Err(ChainError::InvalidPosition("empty after target".into()));
            }
            return Ok(Self::After(target.to_string()));
        }
        Err(ChainError::InvalidPosition(format!(
            "unsupported position '{trimmed}'; expected front, rear, before:<id>, or after:<id>"
        )))
    }
}

/// Errors returned by [`AuthnChain`] and [`AuthzChain`] mutations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChainError {
    /// Source with the same ID already exists in the chain.
    #[error("chain source already exists: {0}")]
    DuplicateSource(String),
    /// Named source ID was not found in the chain.
    #[error("chain source not found: {0}")]
    NotFound(String),
    /// Repositioning request was invalid (e.g., relative to itself or bad syntax).
    #[error("invalid chain position: {0}")]
    InvalidPosition(String),
    /// Source metadata failed validation (e.g., empty ID or backend).
    #[error("invalid chain source: {0}")]
    InvalidSource(String),
}

/// Evaluation outcome recorded against a chain source's atomic metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceDecision {
    /// Source matched and allowed the request.
    Allow,
    /// Source matched and denied the request.
    Deny,
    /// Source did not match / returned ignore.
    Nomatch,
    /// Source encountered a transport or backend error.
    Failed,
}

/// Point-in-time metrics snapshot for a single AuthN or AuthZ source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMetricsSnapshot {
    /// Total evaluations that matched (`allow + deny`).
    pub matched: u64,
    /// Total allowed evaluations.
    pub allow: u64,
    /// Total denied evaluations.
    pub deny: u64,
    /// Total non-matching / ignored evaluations.
    pub nomatch: u64,
    /// Total backend errors during evaluation.
    pub failed: u64,
}

fn default_true() -> bool {
    true
}

/// Definition of an authentication source inside [`AuthnChain`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthnSource {
    /// Unique identifier (e.g., `"password_based:built_in_database"` or `"jwt"`).
    pub id: String,
    /// Authentication mechanism (e.g., `"password_based"`, `"jwt"`, `"scram"`, `"cinfo"`).
    pub mechanism: String,
    /// Backend provider name (e.g., `"built_in_database"`, `"redis"`, `"postgresql"`, `"mysql"`, `"ldap"`, `"http"`).
    pub backend: String,
    /// Whether this source is actively evaluated.
    #[serde(default = "default_true", alias = "enabled")]
    pub enable: bool,
    /// Arbitrary backend-specific JSON configuration (secrets may be vault-encrypted).
    #[serde(default)]
    pub config: serde_json::Value,
}

impl AuthnSource {
    /// Return `true` when this source delegates authentication to an external gRPC connector plugin.
    pub fn is_grpc_plugin(&self) -> bool {
        self.id == AUTHN_SRC_GRPC_PLUGIN
            || self.id.starts_with("grpc_plugin:")
            || self.backend == AUTHN_SRC_GRPC_PLUGIN
            || self.mechanism == AUTHN_SRC_GRPC_PLUGIN
    }
}

/// Serializable API view of an [`AuthnSource`] including chain position and live metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthnSourceView {
    /// Underlying source descriptor.
    #[serde(flatten)]
    pub source: AuthnSource,
    /// Zero-based evaluation order inside the chain.
    pub position: usize,
    /// Live atomic decision metrics.
    pub metrics: SourceMetricsSnapshot,
}

/// Definition of an authorization source inside [`AuthzChain`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthzSource {
    /// Unique identifier (e.g., `"built_in_database"`, `"postgresql"`, `"http"`).
    pub id: String,
    /// Authorization source type / backend name (`"built_in_database"`, `"jwt_acl"`, `"http"`, `"postgresql"`, `"mysql"`, `"ldap"`).
    #[serde(rename = "type", alias = "kind", alias = "backend")]
    pub kind: String,
    /// Whether this source is actively evaluated.
    #[serde(default = "default_true", alias = "enabled")]
    pub enable: bool,
    /// Arbitrary backend-specific JSON configuration.
    #[serde(default)]
    pub config: serde_json::Value,
}

impl AuthzSource {
    /// Return `true` when this source delegates authorization to an external gRPC connector plugin.
    pub fn is_grpc_plugin(&self) -> bool {
        self.id == AUTHZ_SRC_GRPC_PLUGIN
            || self.id.starts_with("grpc_plugin:")
            || self.kind == AUTHZ_SRC_GRPC_PLUGIN
    }
}

/// Serializable API view of an [`AuthzSource`] including chain position and live metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthzSourceView {
    /// Underlying source descriptor.
    #[serde(flatten)]
    pub source: AuthzSource,
    /// Zero-based evaluation order inside the chain.
    pub position: usize,
    /// Live atomic decision metrics.
    pub metrics: SourceMetricsSnapshot,
}

/// Ordered multi-source authentication chain with CRUD, reordering, and atomic metrics.
pub struct AuthnChain {
    inner: OrderedChain<AuthnSource>,
}

impl Default for AuthnChain {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthnChain {
    pub(crate) fn snapshot(&self) -> ChainSnapshot<AuthnSource> {
        self.inner.snapshot()
    }

    /// Create an empty [`AuthnChain`].
    pub fn new() -> Self {
        Self {
            inner: OrderedChain::new(),
        }
    }

    /// Create an [`AuthnChain`] seeded with an initial ordered source list.
    pub fn from_sources(sources: Vec<AuthnSource>) -> Self {
        Self {
            inner: OrderedChain::from_sources(sources),
        }
    }

    /// Return the number of registered AuthN sources.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Return `true` when no AuthN sources are registered.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Return all AuthN sources in evaluation order with live metrics.
    pub fn list(&self) -> Vec<AuthnSourceView> {
        self.inner
            .list()
            .into_iter()
            .map(|(source, position, metrics)| AuthnSourceView {
                source,
                position,
                metrics,
            })
            .collect()
    }

    /// Look up a single AuthN source by `id`.
    pub fn get(&self, id: &str) -> Option<AuthnSourceView> {
        self.inner
            .get(id)
            .map(|(source, position, metrics)| AuthnSourceView {
                source,
                position,
                metrics,
            })
    }

    /// Append a new AuthN source to the rear of the chain.
    pub fn add_source(&self, source: AuthnSource) -> Result<AuthnSourceView, ChainError> {
        self.inner
            .add(source)
            .map(|(source, position, metrics)| AuthnSourceView {
                source,
                position,
                metrics,
            })
    }

    /// Update an existing AuthN source's `enable` flag and/or `config` payload.
    pub fn update_source(
        &self,
        id: &str,
        enable: Option<bool>,
        config: Option<serde_json::Value>,
    ) -> Result<AuthnSourceView, ChainError> {
        self.inner
            .update(id, enable, config)
            .map(|(source, position, metrics)| AuthnSourceView {
                source,
                position,
                metrics,
            })
    }

    /// Remove an AuthN source by `id`, returning its final view.
    pub fn remove_source(&self, id: &str) -> Result<AuthnSourceView, ChainError> {
        self.inner
            .remove(id)
            .map(|(source, position, metrics)| AuthnSourceView {
                source,
                position,
                metrics,
            })
    }

    /// Reorder source `id` to `position`, returning its new zero-based index.
    pub fn move_source(&self, id: &str, position: Position) -> Result<usize, ChainError> {
        self.inner.move_source(id, position)
    }

    /// Toggle whether source `id` is enabled.
    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<AuthnSourceView, ChainError> {
        self.update_source(id, Some(enabled), None)
    }

    /// Return `true` if `id` is registered and enabled. Missing sources are disabled.
    pub fn is_source_enabled(&self, id: &str) -> bool {
        self.inner.is_source_enabled(id)
    }

    /// Return live atomic metrics for source `id`.
    pub fn metrics(&self, id: &str) -> Option<SourceMetricsSnapshot> {
        self.inner.metrics(id)
    }

    /// Record an evaluation decision against source `id`.
    pub fn record_outcome(&self, id: &str, decision: SourceDecision) {
        self.inner.record_outcome(id, decision);
    }

    /// Return enabled AuthN source IDs in current evaluation order.
    pub fn ordered_enabled_ids(&self) -> Vec<String> {
        self.inner.ordered_enabled_ids()
    }

    /// Return enabled AuthN source definitions in current evaluation order.
    pub fn ordered_enabled_sources(&self) -> Vec<AuthnSource> {
        self.inner.ordered_enabled_sources()
    }

    /// Lock-free ~1ns check returning `true` when at least one `grpc_plugin` AuthN source is enabled.
    #[inline]
    pub fn has_enabled_grpc_plugin(&self) -> bool {
        self.inner.has_enabled_grpc_plugin()
    }
}

/// Ordered multi-source authorization chain with CRUD, reordering, and atomic metrics.
pub struct AuthzChain {
    inner: OrderedChain<AuthzSource>,
}

impl Default for AuthzChain {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthzChain {
    pub(crate) fn with_cache_generation(mut self, generation: Arc<AtomicU64>) -> Self {
        self.inner.bind_authz_cache(generation);
        self
    }

    pub(crate) fn has_enabled_external(&self) -> bool {
        self.inner.has_enabled_external()
    }

    pub(crate) fn snapshot(&self) -> ChainSnapshot<AuthzSource> {
        self.inner.snapshot()
    }

    /// Create an empty [`AuthzChain`].
    pub fn new() -> Self {
        Self {
            inner: OrderedChain::new(),
        }
    }

    /// Create an [`AuthzChain`] seeded with an initial ordered source list.
    pub fn from_sources(sources: Vec<AuthzSource>) -> Self {
        Self {
            inner: OrderedChain::from_sources(sources),
        }
    }

    /// Return the number of registered AuthZ sources.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Return `true` when no AuthZ sources are registered.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Return all AuthZ sources in evaluation order with live metrics.
    pub fn list(&self) -> Vec<AuthzSourceView> {
        self.inner
            .list()
            .into_iter()
            .map(|(source, position, metrics)| AuthzSourceView {
                source,
                position,
                metrics,
            })
            .collect()
    }

    /// Look up a single AuthZ source by `id`.
    pub fn get(&self, id: &str) -> Option<AuthzSourceView> {
        self.inner
            .get(id)
            .map(|(source, position, metrics)| AuthzSourceView {
                source,
                position,
                metrics,
            })
    }

    /// Append a new AuthZ source to the rear of the chain.
    pub fn add_source(&self, source: AuthzSource) -> Result<AuthzSourceView, ChainError> {
        self.inner
            .add(source)
            .map(|(source, position, metrics)| AuthzSourceView {
                source,
                position,
                metrics,
            })
    }

    /// Update an existing AuthZ source's `enable` flag and/or `config` payload.
    pub fn update_source(
        &self,
        id: &str,
        enable: Option<bool>,
        config: Option<serde_json::Value>,
    ) -> Result<AuthzSourceView, ChainError> {
        self.inner
            .update(id, enable, config)
            .map(|(source, position, metrics)| AuthzSourceView {
                source,
                position,
                metrics,
            })
    }

    /// Remove an AuthZ source by `id`, returning its final view.
    pub fn remove_source(&self, id: &str) -> Result<AuthzSourceView, ChainError> {
        self.inner
            .remove(id)
            .map(|(source, position, metrics)| AuthzSourceView {
                source,
                position,
                metrics,
            })
    }

    /// Reorder source `id` to `position`, returning its new zero-based index.
    pub fn move_source(&self, id: &str, position: Position) -> Result<usize, ChainError> {
        self.inner.move_source(id, position)
    }

    /// Toggle whether source `id` is enabled.
    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<AuthzSourceView, ChainError> {
        self.update_source(id, Some(enabled), None)
    }

    /// Return `true` if `id` is registered and enabled. Missing sources are disabled.
    pub fn is_source_enabled(&self, id: &str) -> bool {
        self.inner.is_source_enabled(id)
    }

    /// Return live atomic metrics for source `id`.
    pub fn metrics(&self, id: &str) -> Option<SourceMetricsSnapshot> {
        self.inner.metrics(id)
    }

    /// Record an evaluation decision against source `id`.
    pub fn record_outcome(&self, id: &str, decision: SourceDecision) {
        self.inner.record_outcome(id, decision);
    }

    /// Return enabled AuthZ source IDs in current evaluation order.
    pub fn ordered_enabled_ids(&self) -> Vec<String> {
        self.inner.ordered_enabled_ids()
    }

    /// Return enabled AuthZ source definitions in current evaluation order.
    pub fn ordered_enabled_sources(&self) -> Vec<AuthzSource> {
        self.inner.ordered_enabled_sources()
    }

    /// Lock-free ~1ns check returning `true` when at least one `grpc_plugin` AuthZ source is enabled.
    #[inline]
    pub fn has_enabled_grpc_plugin(&self) -> bool {
        self.inner.has_enabled_grpc_plugin()
    }
}
