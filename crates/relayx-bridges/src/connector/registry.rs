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
use parking_lot::RwLock;
use std::sync::{Arc, Weak};

pub(super) struct ManagedConnector {
    pub(super) config: RwLock<ConnectorConfig>,
    pub(super) status: RwLock<ConnectorStatus>,
    pub(super) status_reason: RwLock<Option<String>>,
    pub(super) oauth2: RwLock<Option<Arc<OAuth2TokenProvider>>>,
    pub(super) metrics: Arc<ResourceMetrics>,
    pub(super) created_at_ms: u64,
    pub(super) updated_at_ms: RwLock<u64>,
}

pub(super) struct ManagedAction {
    pub(super) config: RwLock<ActionConfig>,
    pub(super) connector_kind: ConnectorKind,
    pub(super) bridge_id: RwLock<Option<String>>,
    pub(super) metrics: Arc<ResourceMetrics>,
    pub(super) created_at_ms: u64,
    pub(super) updated_at_ms: RwLock<u64>,
}

pub(super) struct ManagedSource {
    pub(super) config: RwLock<SourceConfig>,
    pub(super) connector_kind: ConnectorKind,
    pub(super) bridge_id: RwLock<Option<String>>,
    pub(super) metrics: Arc<ResourceMetrics>,
    pub(super) created_at_ms: u64,
    pub(super) updated_at_ms: RwLock<u64>,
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
            connectors: DashMap::new(),
            actions: DashMap::new(),
            sources: DashMap::new(),
            bridge_mgr: BridgeManagerLink::None,
        }
    }

    /// Create a [`ResourceRegistry`] synchronized with an existing [`BridgeManager`].
    pub fn with_bridge_manager(mgr: Arc<BridgeManager>) -> Self {
        Self {
            connectors: DashMap::new(),
            actions: DashMap::new(),
            sources: DashMap::new(),
            bridge_mgr: BridgeManagerLink::Strong(mgr),
        }
    }

    /// Internal constructor used by [`BridgeManager::new`] to avoid reference cycles.
    pub(crate) fn with_weak_bridge_manager(weak: Weak<BridgeManager>) -> Self {
        Self {
            connectors: DashMap::new(),
            actions: DashMap::new(),
            sources: DashMap::new(),
            bridge_mgr: BridgeManagerLink::Weak(weak),
        }
    }

    /// Register a new connector. Fails if a connector with `cfg.name` already exists.
    pub fn create_connector(&self, cfg: ConnectorConfig) -> Result<ConnectorView, BridgeError> {
        validate_resource_name(&cfg.name, "connector")?;
        if self.connectors.contains_key(&cfg.name) {
            return Err(BridgeError::Config(format!(
                "connector '{}' already exists",
                cfg.name
            )));
        }
        let oauth2 = build_oauth2_provider(&cfg)?;
        let now = now_ms();
        let initial_status = if cfg.enabled {
            ConnectorStatus::Connecting
        } else {
            ConnectorStatus::Stopped
        };
        let entry = Arc::new(ManagedConnector {
            config: RwLock::new(cfg.clone()),
            status: RwLock::new(initial_status),
            status_reason: RwLock::new(None),
            oauth2: RwLock::new(oauth2),
            metrics: Arc::new(ResourceMetrics::default()),
            created_at_ms: now,
            updated_at_ms: RwLock::new(now),
        });
        self.connectors.insert(cfg.name.clone(), Arc::clone(&entry));
        Ok(self.connector_view(&entry))
    }

    /// Create a new connector or update an existing one with the same name.
    pub fn upsert_connector(&self, cfg: ConnectorConfig) -> Result<ConnectorView, BridgeError> {
        if self.connectors.contains_key(&cfg.name) {
            let name = cfg.name.clone();
            self.update_connector(&name, cfg)
        } else {
            self.create_connector(cfg)
        }
    }

    /// Update an existing connector's configuration (blocking `kind` changes while dependents exist).
    pub fn update_connector(
        &self,
        name: &str,
        mut cfg: ConnectorConfig,
    ) -> Result<ConnectorView, BridgeError> {
        validate_resource_name(name, "connector")?;
        cfg.name = name.to_string();
        let entry = self.get_connector_entry(name)?;
        let old_kind = entry.config.read().kind;
        if old_kind != cfg.kind && self.has_dependents(name) {
            return Err(BridgeError::Config(format!(
                "cannot change kind of connector '{}' while actions or sources depend on it",
                name
            )));
        }
        let oauth2 = build_oauth2_provider(&cfg)?;
        let enabled = cfg.enabled;
        *entry.config.write() = cfg;
        *entry.oauth2.write() = oauth2;
        *entry.updated_at_ms.write() = now_ms();
        if !enabled {
            *entry.status.write() = ConnectorStatus::Stopped;
            *entry.status_reason.write() = None;
        }
        self.resync_dependents_for_connector(name);
        Ok(self.connector_view(&entry))
    }

    /// Enable or disable a connector and synchronize its dependent runtime bridges.
    pub fn set_connector_enabled(
        &self,
        name: &str,
        enabled: bool,
    ) -> Result<ConnectorView, BridgeError> {
        let entry = self.get_connector_entry(name)?;
        entry.config.write().enabled = enabled;
        *entry.updated_at_ms.write() = now_ms();
        *entry.status.write() = if enabled {
            ConnectorStatus::Connecting
        } else {
            ConnectorStatus::Stopped
        };
        *entry.status_reason.write() = None;
        self.resync_dependents_for_connector(name);
        Ok(self.connector_view(&entry))
    }

    /// Delete a connector.
    ///
    /// Referential integrity: returns an error when dependent actions or sources exist unless
    /// `force` is `true`, in which case dependent actions and sources are cascade-deleted.
    pub fn delete_connector(&self, name: &str, force: bool) -> Result<bool, BridgeError> {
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
            let _ = self.delete_action(&act);
        }
        for src in dep_sources {
            let _ = self.delete_source(&src);
        }
        Ok(self.connectors.remove(name).is_some())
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
        let (kind, config_json) = {
            let cfg = entry.config.read();
            (cfg.kind, cfg.config.clone())
        };
        let oauth2 = entry.oauth2.read().clone();
        let plugins = self
            .bridge_mgr
            .upgrade()
            .map(|m| Arc::clone(m.plugin_registry()));
        let result = probe_connector_live_with_plugins(
            name,
            kind,
            &config_json,
            oauth2.as_deref(),
            plugins.as_ref(),
        )
        .await;

        *entry.status.write() = result.status;
        *entry.status_reason.write() = if result.ok {
            None
        } else {
            Some(result.message.clone())
        };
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
        let provider = entry.oauth2.read().clone();
        match provider {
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
            .filter(|e| e.value().config.read().connector == connector_name)
            .map(|e| e.key().clone())
            .collect();
        acts.sort();
        let mut srcs: Vec<String> = self
            .sources
            .iter()
            .filter(|e| e.value().config.read().connector == connector_name)
            .map(|e| e.key().clone())
            .collect();
        srcs.sort();
        (acts, srcs)
    }

    pub(super) fn has_dependents(&self, connector_name: &str) -> bool {
        self.actions
            .iter()
            .any(|e| e.value().config.read().connector == connector_name)
            || self
                .sources
                .iter()
                .any(|e| e.value().config.read().connector == connector_name)
    }

    pub(super) fn connector_view(&self, entry: &ManagedConnector) -> ConnectorView {
        let cfg = entry.config.read().clone();
        let (dependent_actions, dependent_sources) = self.dependent_names(&cfg.name);
        ConnectorView {
            name: cfg.name,
            kind: cfg.kind,
            enabled: cfg.enabled,
            status: *entry.status.read(),
            status_reason: entry.status_reason.read().clone(),
            config: cfg.config,
            oauth2: cfg.oauth2.as_ref().map(OAuth2View::from),
            oauth2_configured: cfg.oauth2.is_some(),
            description: cfg.description,
            dependent_actions,
            dependent_sources,
            metrics: entry.metrics.snapshot(),
            created_at_ms: entry.created_at_ms,
            updated_at_ms: *entry.updated_at_ms.read(),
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
