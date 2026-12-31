//! Concurrent three-layer [`ResourceRegistry`] managing Connectors, Actions, and Sources
//! with referential integrity, live connectivity probing, OAuth2 token caching, per-resource
//! metrics, and optional runtime [`BridgeManager`] synchronization.

use super::oauth2::OAuth2TokenProvider;
use super::probe::probe_connector_live_with_plugins;
use super::{
    ActionConfig, ConnectorConfig, ConnectorKind, ConnectorStatus, ConnectorView, OAuth2View,
    ProbeResult, ResourceMetrics, SourceConfig,
};
use crate::manager::BridgeManager;
use crate::types::{now_ms, BridgeError};
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use std::sync::{Arc, Weak};

// Publish config and credentials together so in-flight probes keep a consistent snapshot.
pub(super) struct ManagedConnector {
    pub(super) config: ConnectorConfig,
    pub(super) status: RwLock<(ConnectorStatus, Option<String>)>,
    pub(super) oauth2: Option<Arc<OAuth2TokenProvider>>,
    pub(super) metrics: Arc<ResourceMetrics>,
    pub(super) created_at_ms: u64,
    pub(super) updated_at_ms: u64,
}

pub(super) struct ManagedAction {
    pub(super) config: ActionConfig,
    pub(super) connector_kind: ConnectorKind,
    pub(super) bridge_id: Option<String>,
    pub(super) metrics: Arc<ResourceMetrics>,
    pub(super) created_at_ms: u64,
    pub(super) updated_at_ms: u64,
}

pub(super) struct ManagedSource {
    pub(super) config: SourceConfig,
    pub(super) connector_kind: ConnectorKind,
    pub(super) bridge_id: Option<String>,
    pub(super) metrics: Arc<ResourceMetrics>,
    pub(super) created_at_ms: u64,
    pub(super) updated_at_ms: u64,
}

pub(super) enum BridgeManagerLink {
    None,
    Weak(Weak<BridgeManager>),
    Strong(Arc<BridgeManager>),
}

impl BridgeManagerLink {
    pub(super) fn upgrade(&self) -> Option<Arc<BridgeManager>> {
        match self {
            BridgeManagerLink::None => None,
            BridgeManagerLink::Weak(w) => w.upgrade(),
            BridgeManagerLink::Strong(a) => Some(Arc::clone(a)),
        }
    }
}

/// Thread-safe EMQX v5 three-layer registry for Connectors, Actions, and Sources.
pub struct ResourceRegistry {
    // Serializes parent/child mutations, including runtime synchronization.
    pub(super) lifecycle: Mutex<()>,
    pub(super) connectors: DashMap<String, Arc<ManagedConnector>>,
    pub(super) actions: DashMap<String, Arc<ManagedAction>>,
    pub(super) sources: DashMap<String, Arc<ManagedSource>>,
    pub(super) bridge_mgr: BridgeManagerLink,
}

impl Default for ResourceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ResourceRegistry {
    /// Create a standalone [`ResourceRegistry`] without an attached [`BridgeManager`].
    pub fn new() -> Self {
        Self {
            lifecycle: Mutex::new(()),
            connectors: DashMap::new(),
            actions: DashMap::new(),
            sources: DashMap::new(),
            bridge_mgr: BridgeManagerLink::None,
        }
    }

    /// Create a [`ResourceRegistry`] synchronized with an existing [`BridgeManager`].
    pub fn with_bridge_manager(mgr: Arc<BridgeManager>) -> Self {
        Self {
            bridge_mgr: BridgeManagerLink::Strong(mgr),
            ..Self::new()
        }
    }

    /// Internal constructor used by [`BridgeManager::new`] to avoid reference cycles.
    pub(crate) fn with_weak_bridge_manager(weak: Weak<BridgeManager>) -> Self {
        Self {
            bridge_mgr: BridgeManagerLink::Weak(weak),
            ..Self::new()
        }
    }

    /// Register a new connector. Fails if a connector with `cfg.name` already exists.
    pub fn create_connector(&self, cfg: ConnectorConfig) -> Result<ConnectorView, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        self.create_connector_locked(cfg)
    }

    fn create_connector_locked(&self, cfg: ConnectorConfig) -> Result<ConnectorView, BridgeError> {
        validate_resource_name(&cfg.name, "connector")?;
        if self.connectors.contains_key(&cfg.name) {
            return Err(BridgeError::Config(format!(
                "connector '{}' already exists",
                cfg.name
            )));
        }
        let oauth2 = build_oauth2_provider(&cfg)?;
        Ok(self.store_connector_locked(cfg, oauth2, None))
    }

    /// Create a new connector or update an existing one with the same name.
    pub fn upsert_connector(&self, cfg: ConnectorConfig) -> Result<ConnectorView, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        if self.connectors.contains_key(&cfg.name) {
            let name = cfg.name.clone();
            self.update_connector_locked(&name, cfg)
        } else {
            self.create_connector_locked(cfg)
        }
    }

    /// Update an existing connector's configuration (blocking `kind` changes while dependents exist).
    pub fn update_connector(
        &self,
        name: &str,
        cfg: ConnectorConfig,
    ) -> Result<ConnectorView, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        self.update_connector_locked(name, cfg)
    }

    fn update_connector_locked(
        &self,
        name: &str,
        mut cfg: ConnectorConfig,
    ) -> Result<ConnectorView, BridgeError> {
        validate_resource_name(name, "connector")?;
        cfg.name = name.to_string();
        let entry = self.get_connector_entry(name)?;
        if entry.config.kind != cfg.kind && self.has_dependents(name) {
            return Err(BridgeError::Config(format!(
                "cannot change kind of connector '{}' while actions or sources depend on it",
                name
            )));
        }
        let oauth2 = build_oauth2_provider(&cfg)?;
        self.resync_dependents_for_connector(&entry.config, &cfg)?;
        Ok(self.store_connector_locked(cfg, oauth2, Some(&entry)))
    }

    /// Enable or disable a connector and synchronize its dependent runtime bridges.
    pub fn set_connector_enabled(
        &self,
        name: &str,
        enabled: bool,
    ) -> Result<ConnectorView, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        let entry = self.get_connector_entry(name)?;
        let mut candidate = entry.config.clone();
        candidate.enabled = enabled;
        self.resync_dependents_for_connector(&entry.config, &candidate)?;
        Ok(self.store_connector_locked(candidate, entry.oauth2.clone(), Some(&entry)))
    }

    fn store_connector_locked(
        &self,
        cfg: ConnectorConfig,
        oauth2: Option<Arc<OAuth2TokenProvider>>,
        existing: Option<&ManagedConnector>,
    ) -> ConnectorView {
        let now = now_ms();
        let (created_at_ms, metrics) = match existing {
            Some(old) => (old.created_at_ms, Arc::clone(&old.metrics)),
            None => (now, Arc::new(ResourceMetrics::default())),
        };
        let status = match existing {
            _ if !cfg.enabled => (ConnectorStatus::Stopped, None),
            Some(old) if old.config.enabled => old.status.read().clone(),
            _ => (ConnectorStatus::Connecting, None),
        };
        let entry = Arc::new(ManagedConnector {
            config: cfg,
            status: RwLock::new(status),
            oauth2,
            metrics,
            created_at_ms,
            updated_at_ms: now,
        });
        self.connectors
            .insert(entry.config.name.clone(), Arc::clone(&entry));
        self.connector_view(&entry)
    }

    /// Delete a connector.
    ///
    /// Referential integrity: returns an error when dependent actions or sources exist unless
    /// `force` is `true`, in which case dependent actions and sources are cascade-deleted.
    pub fn delete_connector(&self, name: &str, force: bool) -> Result<bool, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        if !self.connectors.contains_key(name) {
            return Ok(false);
        }
        let (dep_actions, dep_sources) = self.dependent_names(name);
        if !force && (!dep_actions.is_empty() || !dep_sources.is_empty()) {
            return Err(BridgeError::Config(format!(
                "connector '{}' cannot be deleted while referenced by {} action(s) {:?} and {} source(s) {:?}; pass force=true to cascade",
                name,
                dep_actions.len(),
                dep_actions,
                dep_sources.len(),
                dep_sources
            )));
        }
        for act in dep_actions {
            self.delete_action_locked(&act);
        }
        for src in dep_sources {
            self.delete_source_locked(&src);
        }
        Ok(self.connectors.remove(name).is_some())
    }

    /// Snapshot the stored configuration for updates. Contains credentials and must never be served.
    pub fn get_connector_raw(&self, name: &str) -> Option<ConnectorConfig> {
        self.connectors.get(name).map(|entry| entry.config.clone())
    }

    /// Retrieve a single connector view by `name`.
    pub fn get_connector(&self, name: &str) -> Option<ConnectorView> {
        self.connectors
            .get(name)
            .map(|e| self.connector_view(e.value()))
    }

    /// List all registered connectors sorted alphabetically by name.
    pub fn list_connectors(&self) -> Vec<ConnectorView> {
        let mut out: Vec<ConnectorView> = self
            .connectors
            .iter()
            .map(|e| self.connector_view(e.value()))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Execute a live connectivity & auth probe for connector `name`, updating its status and metrics.
    pub async fn probe_connector(&self, name: &str) -> Result<ProbeResult, BridgeError> {
        let entry = self.get_connector_entry(name)?;
        let plugins = self
            .bridge_mgr
            .upgrade()
            .map(|m| Arc::clone(m.plugin_registry()));
        let result = probe_connector_live_with_plugins(
            name,
            entry.config.kind,
            &entry.config.config,
            entry.oauth2.as_deref(),
            plugins.as_ref(),
        )
        .await;

        *entry.status.write() = (result.status, (!result.ok).then(|| result.message.clone()));
        if result.ok {
            entry.metrics.record_success(1);
        } else {
            entry.metrics.record_failure(result.message.clone());
        }
        Ok(result)
    }

    /// Acquire the current OAuth 2.0 bearer token for connector `name`, if OAuth 2.0 is configured.
    pub async fn connector_oauth2_token(&self, name: &str) -> Result<Option<String>, BridgeError> {
        let entry = self.get_connector_entry(name)?;
        match &entry.oauth2 {
            Some(p) => Ok(Some(p.get_access_token().await?)),
            None => Ok(None),
        }
    }

    pub(super) fn get_connector_entry(
        &self,
        name: &str,
    ) -> Result<Arc<ManagedConnector>, BridgeError> {
        self.connectors
            .get(name)
            .map(|e| Arc::clone(e.value()))
            .ok_or_else(|| BridgeError::Config(format!("connector '{}' not found", name)))
    }

    pub(super) fn get_action_entry(&self, name: &str) -> Result<Arc<ManagedAction>, BridgeError> {
        self.actions
            .get(name)
            .map(|e| Arc::clone(e.value()))
            .ok_or_else(|| BridgeError::Config(format!("action '{}' not found", name)))
    }

    pub(super) fn get_source_entry(&self, name: &str) -> Result<Arc<ManagedSource>, BridgeError> {
        self.sources
            .get(name)
            .map(|e| Arc::clone(e.value()))
            .ok_or_else(|| BridgeError::Config(format!("source '{}' not found", name)))
    }

    pub(super) fn dependent_names(&self, connector_name: &str) -> (Vec<String>, Vec<String>) {
        let mut acts: Vec<String> = self
            .actions
            .iter()
            .filter(|e| e.value().config.connector == connector_name)
            .map(|e| e.key().clone())
            .collect();
        acts.sort();
        let mut srcs: Vec<String> = self
            .sources
            .iter()
            .filter(|e| e.value().config.connector == connector_name)
            .map(|e| e.key().clone())
            .collect();
        srcs.sort();
        (acts, srcs)
    }

    pub(super) fn has_dependents(&self, connector_name: &str) -> bool {
        self.actions
            .iter()
            .any(|e| e.value().config.connector == connector_name)
            || self
                .sources
                .iter()
                .any(|e| e.value().config.connector == connector_name)
    }

    pub(super) fn connector_view(&self, entry: &ManagedConnector) -> ConnectorView {
        let cfg = &entry.config;
        let (status, status_reason) = entry.status.read().clone();
        let (dependent_actions, dependent_sources) = self.dependent_names(&cfg.name);
        ConnectorView {
            name: cfg.name.clone(),
            kind: cfg.kind,
            enabled: cfg.enabled,
            status,
            status_reason,
            config: super::redacted_config(&cfg.config),
            oauth2: cfg.oauth2.as_ref().map(OAuth2View::from),
            oauth2_configured: cfg.oauth2.is_some(),
            description: cfg.description.clone(),
            dependent_actions,
            dependent_sources,
            metrics: entry.metrics.snapshot(),
            created_at_ms: entry.created_at_ms,
            updated_at_ms: entry.updated_at_ms,
        }
    }
}

pub(super) fn validate_resource_name(name: &str, label: &str) -> Result<(), BridgeError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::Config(format!("{label} name cannot be empty")));
    }
    if trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(BridgeError::Config(format!(
            "invalid {label} name '{}': use 1..=128 ASCII letters, digits, '_', '-', or '.'",
            name
        )));
    }
    Ok(())
}

fn build_oauth2_provider(
    cfg: &ConnectorConfig,
) -> Result<Option<Arc<OAuth2TokenProvider>>, BridgeError> {
    match &cfg.oauth2 {
        Some(o) => Ok(Some(Arc::new(OAuth2TokenProvider::new(o.clone())?))),
        None => Ok(None),
    }
}
