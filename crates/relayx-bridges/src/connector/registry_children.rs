//! Action CRUD, Source CRUD, runtime [`BridgeManager`] synchronization, and view builders
//! for [`ResourceRegistry`].

use super::probe::{compile_action_bridge_config, compile_source_bridge_config};
use super::registry::{
    validate_resource_name, ManagedAction, ManagedConnector, ManagedSource, ResourceRegistry,
};
use super::{ActionConfig, ActionView, ConnectorStatus, ResourceMetrics, SourceConfig, SourceView};
use crate::types::{now_ms, BridgeError, BridgeSpec, BufferConfig, CircuitBreakerConfig};
use parking_lot::RwLock;
use std::sync::Arc;

impl ResourceRegistry {
    // ------------------------------------------------------------------------
    // Action CRUD
    // ------------------------------------------------------------------------

    /// Register a new egress action bound to an existing connector.
    pub fn create_action(&self, cfg: ActionConfig) -> Result<ActionView, BridgeError> {
        validate_resource_name(&cfg.name, "action")?;
        if self.actions.contains_key(&cfg.name) {
            return Err(BridgeError::Config(format!(
                "action '{}' already exists",
                cfg.name
            )));
        }
        let connector = self.get_connector_entry(&cfg.connector)?;
        let kind = connector.config.read().kind;
        let now = now_ms();
        let entry = Arc::new(ManagedAction {
            config: RwLock::new(cfg.clone()),
            connector_kind: kind,
            bridge_id: RwLock::new(None),
            metrics: Arc::new(ResourceMetrics::default()),
            created_at_ms: now,
            updated_at_ms: RwLock::new(now),
        });
        self.sync_action_bridge(&connector, &entry);
        self.actions.insert(cfg.name.clone(), Arc::clone(&entry));
        Ok(self.action_view(&entry))
    }

    /// Create a new action or update an existing one with the same name.
    pub fn upsert_action(&self, cfg: ActionConfig) -> Result<ActionView, BridgeError> {
        if self.actions.contains_key(&cfg.name) {
            let name = cfg.name.clone();
            self.update_action(&name, cfg)
        } else {
            self.create_action(cfg)
        }
    }

    /// Update an existing action's configuration and re-sync its runtime bridge.
    pub fn update_action(
        &self,
        name: &str,
        mut cfg: ActionConfig,
    ) -> Result<ActionView, BridgeError> {
        validate_resource_name(name, "action")?;
        cfg.name = name.to_string();
        let existing = self.get_action_entry(name)?;
        let connector = self.get_connector_entry(&cfg.connector)?;
        let kind = connector.config.read().kind;
        let now = now_ms();
        let created_at_ms = existing.created_at_ms;
        let old_bridge = existing.bridge_id.read().clone();
        let entry = Arc::new(ManagedAction {
            config: RwLock::new(cfg),
            connector_kind: kind,
            bridge_id: RwLock::new(old_bridge),
            metrics: Arc::clone(&existing.metrics),
            created_at_ms,
            updated_at_ms: RwLock::new(now),
        });
        self.sync_action_bridge(&connector, &entry);
        self.actions.insert(name.to_string(), Arc::clone(&entry));
        Ok(self.action_view(&entry))
    }

    /// Enable or disable an action.
    pub fn set_action_enabled(&self, name: &str, enabled: bool) -> Result<ActionView, BridgeError> {
        let entry = self.get_action_entry(name)?;
        let conn_name = {
            let mut cfg = entry.config.write();
            cfg.enabled = enabled;
            cfg.connector.clone()
        };
        *entry.updated_at_ms.write() = now_ms();
        if let Ok(conn) = self.get_connector_entry(&conn_name) {
            self.sync_action_bridge(&conn, &entry);
        }
        Ok(self.action_view(&entry))
    }

    /// Delete an action and tear down its linked runtime bridge, if any.
    pub fn delete_action(&self, name: &str) -> bool {
        if let Some((_, removed)) = self.actions.remove(name) {
            if let (Some(mgr), Some(bid)) =
                (self.bridge_mgr.upgrade(), removed.bridge_id.write().take())
            {
                mgr.delete(&bid);
            }
            true
        } else {
            false
        }
    }

    /// Retrieve a single action view by `name`.
    pub fn get_action(&self, name: &str) -> Option<ActionView> {
        self.actions.get(name).map(|e| self.action_view(e.value()))
    }

    /// List all registered actions sorted alphabetically by name.
    pub fn list_actions(&self) -> Vec<ActionView> {
        let mut out: Vec<ActionView> = self
            .actions
            .iter()
            .map(|e| self.action_view(e.value()))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Record an execution outcome on an action's metrics counters.
    pub fn record_action_result(&self, name: &str, ok: bool, err: Option<&str>) {
        if let Some(entry) = self.actions.get(name) {
            if ok {
                entry.metrics.record_success(1);
            } else {
                entry
                    .metrics
                    .record_failure(err.unwrap_or("action execution failed"));
            }
        }
    }

    /// Compile an action merged with its referenced connector into a standalone [`BridgeSpec`].
    pub fn compile_action_bridge_spec(&self, name: &str) -> Result<BridgeSpec, BridgeError> {
        let act = self.get_action_entry(name)?;
        let act_cfg = act.config.read().clone();
        let conn = self.get_connector_entry(&act_cfg.connector)?;
        let conn_cfg = conn.config.read().clone();
        let bridge_cfg = compile_action_bridge_config(
            conn_cfg.kind,
            &conn_cfg.config,
            &act_cfg.parameters,
            None,
        )?;
        Ok(BridgeSpec {
            id: format!("action:{}", act_cfg.name),
            name: act_cfg.name,
            enable: conn_cfg.enabled && act_cfg.enabled,
            topics: act_cfg.topics,
            buffer: BufferConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            config: bridge_cfg,
        })
    }

    /// Compile an action into a [`BridgeSpec`], asynchronously injecting a live OAuth 2.0 bearer
    /// token if the referenced connector has OAuth 2.0 configured.
    pub async fn compile_action_bridge_spec_with_oauth2(
        &self,
        name: &str,
    ) -> Result<BridgeSpec, BridgeError> {
        let act = self.get_action_entry(name)?;
        let act_cfg = act.config.read().clone();
        let conn = self.get_connector_entry(&act_cfg.connector)?;
        let conn_cfg = conn.config.read().clone();
        let oauth2 = conn.oauth2.read().clone();
        let bearer = match oauth2 {
            Some(provider) => Some(provider.get_access_token().await?),
            None => None,
        };
        let bridge_cfg = compile_action_bridge_config(
            conn_cfg.kind,
            &conn_cfg.config,
            &act_cfg.parameters,
            bearer.as_deref(),
        )?;
        Ok(BridgeSpec {
            id: format!("action:{}", act_cfg.name),
            name: act_cfg.name,
            enable: conn_cfg.enabled && act_cfg.enabled,
            topics: act_cfg.topics,
            buffer: BufferConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            config: bridge_cfg,
        })
    }

    // ------------------------------------------------------------------------
    // Source CRUD
    // ------------------------------------------------------------------------

    /// Register a new ingress source bound to an existing ingress-capable connector.
    pub fn create_source(&self, cfg: SourceConfig) -> Result<SourceView, BridgeError> {
        validate_resource_name(&cfg.name, "source")?;
        if self.sources.contains_key(&cfg.name) {
            return Err(BridgeError::Config(format!(
                "source '{}' already exists",
                cfg.name
            )));
        }
        let connector = self.get_connector_entry(&cfg.connector)?;
        let kind = connector.config.read().kind;
        if !kind.supports_source() {
            return Err(BridgeError::Config(format!(
                "connector '{}' of kind '{}' does not support ingress sources",
                cfg.connector, kind
            )));
        }
        let now = now_ms();
        let entry = Arc::new(ManagedSource {
            config: RwLock::new(cfg.clone()),
            connector_kind: kind,
            bridge_id: RwLock::new(None),
            metrics: Arc::new(ResourceMetrics::default()),
            created_at_ms: now,
            updated_at_ms: RwLock::new(now),
        });
        self.sync_source_bridge(&connector, &entry);
        self.sources.insert(cfg.name.clone(), Arc::clone(&entry));
        Ok(self.source_view(&entry))
    }

    /// Create a new source or update an existing one with the same name.
    pub fn upsert_source(&self, cfg: SourceConfig) -> Result<SourceView, BridgeError> {
        if self.sources.contains_key(&cfg.name) {
            let name = cfg.name.clone();
            self.update_source(&name, cfg)
        } else {
            self.create_source(cfg)
        }
    }

    /// Update an existing source's configuration and re-sync its runtime bridge.
    pub fn update_source(
        &self,
        name: &str,
        mut cfg: SourceConfig,
    ) -> Result<SourceView, BridgeError> {
        validate_resource_name(name, "source")?;
        cfg.name = name.to_string();
        let existing = self.get_source_entry(name)?;
        let connector = self.get_connector_entry(&cfg.connector)?;
        let kind = connector.config.read().kind;
        if !kind.supports_source() {
            return Err(BridgeError::Config(format!(
                "connector '{}' of kind '{}' does not support ingress sources",
                cfg.connector, kind
            )));
        }
        let now = now_ms();
        let created_at_ms = existing.created_at_ms;
        let old_bridge = existing.bridge_id.read().clone();
        let entry = Arc::new(ManagedSource {
            config: RwLock::new(cfg),
            connector_kind: kind,
            bridge_id: RwLock::new(old_bridge),
            metrics: Arc::clone(&existing.metrics),
            created_at_ms,
            updated_at_ms: RwLock::new(now),
        });
        self.sync_source_bridge(&connector, &entry);
        self.sources.insert(name.to_string(), Arc::clone(&entry));
        Ok(self.source_view(&entry))
    }

    /// Enable or disable a source.
    pub fn set_source_enabled(&self, name: &str, enabled: bool) -> Result<SourceView, BridgeError> {
        let entry = self.get_source_entry(name)?;
        let conn_name = {
            let mut cfg = entry.config.write();
            cfg.enabled = enabled;
            cfg.connector.clone()
        };
        *entry.updated_at_ms.write() = now_ms();
        if let Ok(conn) = self.get_connector_entry(&conn_name) {
            self.sync_source_bridge(&conn, &entry);
        }
        Ok(self.source_view(&entry))
    }

    /// Delete a source and stop its linked runtime bridge, if any.
    pub fn delete_source(&self, name: &str) -> bool {
        if let Some((_, removed)) = self.sources.remove(name) {
            if let (Some(mgr), Some(bid)) =
                (self.bridge_mgr.upgrade(), removed.bridge_id.write().take())
            {
                mgr.delete(&bid);
            }
            true
        } else {
            false
        }
    }

    /// Retrieve a single source view by `name`.
    pub fn get_source(&self, name: &str) -> Option<SourceView> {
        self.sources.get(name).map(|e| self.source_view(e.value()))
    }

    /// List all registered sources sorted alphabetically by name.
    pub fn list_sources(&self) -> Vec<SourceView> {
        let mut out: Vec<SourceView> = self
            .sources
            .iter()
            .map(|e| self.source_view(e.value()))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Compile a source merged with its referenced connector into a standalone [`BridgeSpec`].
    pub fn compile_source_bridge_spec(&self, name: &str) -> Result<BridgeSpec, BridgeError> {
        let src = self.get_source_entry(name)?;
        let src_cfg = src.config.read().clone();
        let conn = self.get_connector_entry(&src_cfg.connector)?;
        let conn_cfg = conn.config.read().clone();
        let bridge_cfg =
            compile_source_bridge_config(conn_cfg.kind, &conn_cfg.config, &src_cfg.parameters)?;
        Ok(BridgeSpec {
            id: format!("source:{}", src_cfg.name),
            name: src_cfg.name,
            enable: conn_cfg.enabled && src_cfg.enabled,
            topics: Vec::new(),
            buffer: BufferConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            config: bridge_cfg,
        })
    }

    // ------------------------------------------------------------------------
    // Synchronization & View Builders
    // ------------------------------------------------------------------------

    pub(super) fn resync_dependents_for_connector(&self, connector_name: &str) {
        let Ok(conn) = self.get_connector_entry(connector_name) else {
            return;
        };
        let (acts, srcs) = self.dependent_names(connector_name);
        for name in acts {
            if let Ok(act) = self.get_action_entry(&name) {
                self.sync_action_bridge(&conn, &act);
            }
        }
        for name in srcs {
            if let Ok(src) = self.get_source_entry(&name) {
                self.sync_source_bridge(&conn, &src);
            }
        }
    }

    fn sync_action_bridge(&self, conn: &ManagedConnector, act: &ManagedAction) {
        let Some(mgr) = self.bridge_mgr.upgrade() else {
            return;
        };
        let conn_cfg = conn.config.read().clone();
        let act_cfg = act.config.read().clone();
        let bid = format!("action:{}", act_cfg.name);
        match compile_action_bridge_config(
            conn_cfg.kind,
            &conn_cfg.config,
            &act_cfg.parameters,
            None,
        ) {
            Ok(bridge_cfg) => {
                let spec = BridgeSpec {
                    id: bid.clone(),
                    name: act_cfg.name,
                    enable: conn_cfg.enabled && act_cfg.enabled,
                    topics: act_cfg.topics,
                    buffer: BufferConfig::default(),
                    circuit_breaker: CircuitBreakerConfig::default(),
                    config: bridge_cfg,
                };
                if mgr.create_or_update(spec).is_ok() {
                    *act.bridge_id.write() = Some(bid);
                }
            }
            Err(_) => {
                if let Some(old) = act.bridge_id.write().take() {
                    mgr.delete(&old);
                }
            }
        }
    }

    fn sync_source_bridge(&self, conn: &ManagedConnector, src: &ManagedSource) {
        let Some(mgr) = self.bridge_mgr.upgrade() else {
            return;
        };
        let conn_cfg = conn.config.read().clone();
        let src_cfg = src.config.read().clone();
        let bid = format!("source:{}", src_cfg.name);
        match compile_source_bridge_config(conn_cfg.kind, &conn_cfg.config, &src_cfg.parameters) {
            Ok(bridge_cfg) => {
                let spec = BridgeSpec {
                    id: bid.clone(),
                    name: src_cfg.name,
                    enable: conn_cfg.enabled && src_cfg.enabled,
                    topics: Vec::new(),
                    buffer: BufferConfig::default(),
                    circuit_breaker: CircuitBreakerConfig::default(),
                    config: bridge_cfg,
                };
                if mgr.create_or_update(spec).is_ok() {
                    *src.bridge_id.write() = Some(bid);
                }
            }
            Err(_) => {
                if let Some(old) = src.bridge_id.write().take() {
                    mgr.delete(&old);
                }
            }
        }
    }

    fn action_view(&self, entry: &ManagedAction) -> ActionView {
        let cfg = entry.config.read().clone();
        let bridge_id = entry.bridge_id.read().clone();
        let status = self.effective_child_status(&cfg.connector, cfg.enabled, bridge_id.as_deref());
        let mut metrics = entry.metrics.snapshot();
        if let (Some(mgr), Some(bid)) = (self.bridge_mgr.upgrade(), bridge_id.as_deref()) {
            if let Some(bv) = mgr.get(bid) {
                metrics.matched = metrics.matched.saturating_add(bv.metrics.matched);
                metrics.success = metrics.success.saturating_add(bv.metrics.sent);
                metrics.failed = metrics.failed.saturating_add(bv.metrics.failed);
                metrics.retried = metrics.retried.saturating_add(bv.metrics.retried);
                metrics.dropped = metrics.dropped.saturating_add(bv.metrics.dropped);
            }
        }
        ActionView {
            name: cfg.name,
            connector: cfg.connector,
            connector_kind: entry.connector_kind,
            enabled: cfg.enabled,
            status,
            parameters: cfg.parameters,
            topics: cfg.topics,
            description: cfg.description,
            bridge_id,
            metrics,
            created_at_ms: entry.created_at_ms,
            updated_at_ms: *entry.updated_at_ms.read(),
        }
    }

    fn source_view(&self, entry: &ManagedSource) -> SourceView {
        let cfg = entry.config.read().clone();
        let bridge_id = entry.bridge_id.read().clone();
        let status = self.effective_child_status(&cfg.connector, cfg.enabled, bridge_id.as_deref());
        let mut metrics = entry.metrics.snapshot();
        if let (Some(mgr), Some(bid)) = (self.bridge_mgr.upgrade(), bridge_id.as_deref()) {
            if let Some(bv) = mgr.get(bid) {
                metrics.received = metrics.received.saturating_add(bv.metrics.received);
                metrics.failed = metrics.failed.saturating_add(bv.metrics.failed);
            }
        }
        SourceView {
            name: cfg.name,
            connector: cfg.connector,
            connector_kind: entry.connector_kind,
            enabled: cfg.enabled,
            status,
            parameters: cfg.parameters,
            description: cfg.description,
            bridge_id,
            metrics,
            created_at_ms: entry.created_at_ms,
            updated_at_ms: *entry.updated_at_ms.read(),
        }
    }

    fn effective_child_status(
        &self,
        connector_name: &str,
        enabled: bool,
        bridge_id: Option<&str>,
    ) -> ConnectorStatus {
        if !enabled {
            return ConnectorStatus::Stopped;
        }
        if let (Some(mgr), Some(bid)) = (self.bridge_mgr.upgrade(), bridge_id) {
            if let Some(bv) = mgr.get(bid) {
                return ConnectorStatus::from(&bv.health);
            }
        }
        self.connectors
            .get(connector_name)
            .map(|c| *c.status.read())
            .unwrap_or(ConnectorStatus::Disconnected)
    }
}
