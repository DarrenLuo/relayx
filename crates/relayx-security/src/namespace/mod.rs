//! Multi-Tenant Hard Namespace Isolation (`emqx_namespace` parity).
//!
//! Provides tenant resolution, hard per-namespace session quotas, token-bucket
//! message/byte rate isolation, mountpoint prefixes, and live metrics views.
//!
//! When no namespaces are configured, [`NamespaceManager::has_namespaces`] returns
//! `false` via a single `Ordering::Acquire` atomic load (~1ns) so single-tenant
//! hot paths incur zero overhead.

pub mod quota;

#[cfg(test)]
mod tests;

pub use quota::{NamespaceConfig, NamespaceError, NamespaceMetricsView};

use crate::X509CertIdentity;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use quota::NamespaceSlot;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const MAX_NAMESPACE_NAME_LEN: usize = 128;

/// Multi-tenant namespace registry, resolver, and quota enforcer.
pub struct NamespaceManager {
    namespace_count: AtomicUsize,
    namespaces: DashMap<String, Arc<NamespaceSlot>>,
    prefix_index: DashMap<String, String>,
    username_map: DashMap<String, String>,
    clientid_map: DashMap<String, String>,
}

impl Default for NamespaceManager {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl NamespaceManager {
    /// Create a namespace manager pre-populated with initial [`NamespaceConfig`] entries.
    ///
    /// Invalid namespace names in startup configuration are skipped with a warning log.
    pub fn new(configs: Vec<NamespaceConfig>) -> Self {
        let mgr = Self {
            namespace_count: AtomicUsize::new(0),
            namespaces: DashMap::new(),
            prefix_index: DashMap::new(),
            username_map: DashMap::new(),
            clientid_map: DashMap::new(),
        };
        for cfg in configs {
            if let Err(err) = mgr.upsert(cfg) {
                tracing::warn!("skipping invalid namespace config: {}", err);
            }
        }
        mgr
    }

    /// Lock-free ~1ns fast-path guard returning `true` when at least one namespace exists.
    #[inline]
    pub fn has_namespaces(&self) -> bool {
        self.namespace_count.load(Ordering::Acquire) > 0
    }

    /// Create or update a namespace while preserving active session and traffic counters.
    pub fn upsert(&self, config: NamespaceConfig) -> Result<(), NamespaceError> {
        validate_namespace_name(&config.name)?;
        let name = config.name.clone();
        let new_prefix = normalize_prefix(&config.effective_mountpoint());

        match self.namespaces.entry(name.clone()) {
            Entry::Occupied(existing) => {
                let slot = existing.get();
                let old_prefix = normalize_prefix(&slot.effective_mountpoint());
                if old_prefix != new_prefix && !old_prefix.is_empty() {
                    self.prefix_index
                        .remove_if(&old_prefix, |_, owner| owner == &name);
                }
                slot.update_config(config);
            }
            Entry::Vacant(vacant) => {
                vacant.insert(Arc::new(NamespaceSlot::new(config)));
                self.namespace_count.fetch_add(1, Ordering::AcqRel);
            }
        }

        if !new_prefix.is_empty() {
            self.prefix_index.insert(new_prefix, name);
        }
        Ok(())
    }

    /// Remove a namespace and clean up its prefix and explicit identity bindings.
    pub fn remove(&self, name: &str) -> bool {
        let Some((_, slot)) = self.namespaces.remove(name) else {
            return false;
        };
        self.namespace_count.fetch_sub(1, Ordering::AcqRel);
        let prefix = normalize_prefix(&slot.effective_mountpoint());
        if !prefix.is_empty() {
            self.prefix_index
                .remove_if(&prefix, |_, owner| owner == name);
        }
        self.username_map.retain(|_, ns| ns != name);
        self.clientid_map.retain(|_, ns| ns != name);
        true
    }

    /// Fetch the configuration of a namespace by name.
    pub fn get(&self, name: &str) -> Option<NamespaceConfig> {
        self.namespaces.get(name).map(|s| s.config_clone())
    }

    /// Return all registered namespace configurations sorted by name.
    pub fn list(&self) -> Vec<NamespaceConfig> {
        let mut out: Vec<NamespaceConfig> = self
            .namespaces
            .iter()
            .map(|e| e.value().config_clone())
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Explicitly map a username to a registered namespace.
    pub fn bind_username(
        &self,
        username: impl Into<String>,
        namespace: impl Into<String>,
    ) -> Result<(), NamespaceError> {
        let ns = namespace.into();
        if !self.namespaces.contains_key(&ns) {
            return Err(NamespaceError::NotFound(ns));
        }
        self.username_map.insert(username.into(), ns);
        Ok(())
    }

    /// Remove an explicit username-to-namespace binding.
    pub fn unbind_username(&self, username: &str) -> bool {
        self.username_map.remove(username).is_some()
    }

    /// Explicitly map a client ID to a registered namespace.
    pub fn bind_client_id(
        &self,
        client_id: impl Into<String>,
        namespace: impl Into<String>,
    ) -> Result<(), NamespaceError> {
        let ns = namespace.into();
        if !self.namespaces.contains_key(&ns) {
            return Err(NamespaceError::NotFound(ns));
        }
        self.clientid_map.insert(client_id.into(), ns);
        Ok(())
    }

    /// Remove an explicit client-ID-to-namespace binding.
    pub fn unbind_client_id(&self, client_id: &str) -> bool {
        self.clientid_map.remove(client_id).is_some()
    }

    /// Resolve a connecting client's enabled tenant namespace.
    ///
    /// Precedence order:
    /// 1. Explicit prefix (matches namespace name or configured `mountpoint_prefix`)
    /// 2. Explicit `username` or `client_id` binding
    /// 3. Prefixed `username` (`"{ns}/user"` or `"{ns}:user"`)
    /// 4. Prefixed `client_id` (`"{ns}/cid"` or `"{ns}:cid"`)
    /// 5. X.509 certificate Subject `OU`, then Subject `CN`
    pub fn resolve_tenant(
        &self,
        explicit_prefix: Option<&str>,
        username: Option<&str>,
        client_id: &str,
        cert: Option<&X509CertIdentity>,
    ) -> Option<String> {
        if !self.has_namespaces() {
            return None;
        }
        if let Some(prefix) = explicit_prefix {
            if let Some(ns) = self.resolve_prefix_candidate(prefix) {
                return Some(ns);
            }
        }
        if let Some(user) = username {
            if let Some(mapped) = self.username_map.get(user) {
                if let Some(ns) = self.resolve_enabled_name(mapped.value()) {
                    return Some(ns);
                }
            }
        }
        if let Some(mapped) = self.clientid_map.get(client_id) {
            if let Some(ns) = self.resolve_enabled_name(mapped.value()) {
                return Some(ns);
            }
        }
        if let Some(user) = username {
            if let Some(prefix) = split_tenant_prefix(user) {
                if let Some(ns) = self.resolve_enabled_name(prefix) {
                    return Some(ns);
                }
            }
        }
        if let Some(prefix) = split_tenant_prefix(client_id) {
            if let Some(ns) = self.resolve_enabled_name(prefix) {
                return Some(ns);
            }
        }
        if let Some(id) = cert {
            if let Some(ou) = id.organizational_unit.as_deref() {
                if let Some(ns) = self.resolve_enabled_name(ou) {
                    return Some(ns);
                }
            }
            if let Some(cn) = id.common_name.as_deref() {
                if let Some(ns) = self.resolve_enabled_name(cn) {
                    return Some(ns);
                }
            }
        }
        None
    }

    /// Return the effective topic mountpoint prefix for an existing namespace.
    pub fn mountpoint_for(&self, namespace: &str) -> Option<String> {
        self.namespaces
            .get(namespace)
            .map(|s| s.effective_mountpoint())
    }

    /// Return whether anonymous authentication is permitted inside `namespace`.
    pub fn allow_anonymous(&self, namespace: &str) -> Option<bool> {
        self.namespaces.get(namespace).map(|s| s.allow_anonymous())
    }

    /// Enforce `max_sessions` and reserve one active session slot for `namespace`.
    ///
    /// Returns the updated active session count on success.
    pub fn try_acquire_session(&self, namespace: &str) -> Result<u64, NamespaceError> {
        let slot = self
            .namespaces
            .get(namespace)
            .ok_or_else(|| NamespaceError::NotFound(namespace.to_string()))?;
        slot.try_acquire_session()
    }

    /// Release one active session slot for `namespace` (saturating at `0`).
    pub fn release_session(&self, namespace: &str) -> u64 {
        let Some(slot) = self.namespaces.get(namespace) else {
            return 0;
        };
        slot.release_session()
    }

    /// Enforce per-namespace inbound message/s and byte/s token buckets.
    pub fn check_publish_rate(
        &self,
        namespace: &str,
        payload_bytes: usize,
    ) -> Result<(), NamespaceError> {
        let slot = self
            .namespaces
            .get(namespace)
            .ok_or_else(|| NamespaceError::NotFound(namespace.to_string()))?;
        slot.check_publish_rate(payload_bytes)
    }

    /// Record one outbound message delivered to a subscriber in `namespace`.
    #[inline]
    pub fn record_message_out(&self, namespace: &str) {
        if !self.has_namespaces() {
            return;
        }
        if let Some(slot) = self.namespaces.get(namespace) {
            slot.record_message_out();
        }
    }

    /// Return live quota and traffic metrics for a single namespace.
    pub fn metrics(&self, namespace: &str) -> Option<NamespaceMetricsView> {
        self.namespaces.get(namespace).map(|s| s.metrics_view())
    }

    /// Return live metrics for all registered namespaces sorted by name.
    pub fn all_metrics(&self) -> Vec<NamespaceMetricsView> {
        let mut out: Vec<NamespaceMetricsView> = self
            .namespaces
            .iter()
            .map(|e| e.value().metrics_view())
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Whether a namespace exists and currently accepts clients.
    pub fn is_namespace_enabled(&self, namespace: &str) -> bool {
        self.namespaces
            .get(namespace)
            .is_some_and(|slot| slot.is_enabled())
    }

    fn resolve_enabled_name(&self, candidate: &str) -> Option<String> {
        self.is_namespace_enabled(candidate)
            .then(|| candidate.to_string())
    }

    fn resolve_prefix_candidate(&self, raw: &str) -> Option<String> {
        let norm = normalize_prefix(raw);
        if norm.is_empty() {
            return None;
        }
        if let Some(ns) = self.resolve_enabled_name(&norm) {
            return Some(ns);
        }
        let mapped = self.prefix_index.get(&norm)?;
        self.resolve_enabled_name(mapped.value())
    }
}

fn validate_namespace_name(name: &str) -> Result<(), NamespaceError> {
    if name.is_empty() || name.len() > MAX_NAMESPACE_NAME_LEN {
        return Err(NamespaceError::InvalidName(name.to_string()));
    }
    let valid = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(NamespaceError::InvalidName(name.to_string()));
    }
    Ok(())
}

fn normalize_prefix(prefix: &str) -> String {
    prefix.trim().trim_matches('/').to_string()
}

fn split_tenant_prefix(identity: &str) -> Option<&str> {
    if let Some((prefix, rest)) = identity.split_once('/') {
        if !prefix.is_empty() && !rest.is_empty() {
            return Some(prefix);
        }
    }
    if let Some((prefix, rest)) = identity.split_once(':') {
        if !prefix.is_empty() && !rest.is_empty() {
            return Some(prefix);
        }
    }
    None
}
