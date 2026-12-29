//! Action CRUD, Source CRUD, runtime [`BridgeManager`] synchronization, and view builders
//! for [`ResourceRegistry`].

use super::probe::{
    compile_merged_action_config, compile_source_bridge_config, merge_json_objects,
};
use super::registry::{validate_resource_name, ManagedAction, ManagedSource, ResourceRegistry};
use super::{
    ActionConfig, ActionView, ConnectorConfig, ConnectorKind, ConnectorStatus, ResourceMetrics,
    SourceConfig, SourceView,
};
use crate::types::{now_ms, BridgeError, BridgeSpec, BufferConfig, CircuitBreakerConfig};
use std::sync::Arc;

impl ResourceRegistry {
    // ------------------------------------------------------------------------
    // Action CRUD
    // ------------------------------------------------------------------------

    /// Register a new egress action bound to an existing connector.
    pub fn create_action(&self, cfg: ActionConfig) -> Result<ActionView, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        if self.actions.contains_key(&cfg.name) {
            return Err(BridgeError::Config(format!(
                "action '{}' already exists",
                cfg.name
            )));
        }
        self.store_action_locked(cfg, None)
    }

    /// Create a new action or update an existing one with the same name.
    pub fn upsert_action(&self, cfg: ActionConfig) -> Result<ActionView, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        let existing = self
            .actions
            .get(&cfg.name)
            .map(|entry| Arc::clone(entry.value()));
        self.store_action_locked(cfg, existing.as_deref())
    }

    /// Update an existing action's configuration and re-sync its runtime bridge.
    pub fn update_action(
        &self,
        name: &str,
        mut cfg: ActionConfig,
    ) -> Result<ActionView, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        let existing = self.get_action_entry(name)?;
        cfg.name = name.to_string();
        self.store_action_locked(cfg, Some(&existing))
    }

    /// Enable or disable an action.
    pub fn set_action_enabled(&self, name: &str, enabled: bool) -> Result<ActionView, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        let entry = self.get_action_entry(name)?;
        let mut cfg = entry.config.clone();
        cfg.enabled = enabled;
        self.store_action_locked(cfg, Some(&entry))
    }

    fn store_action_locked(
        &self,
        cfg: ActionConfig,
        existing: Option<&ManagedAction>,
    ) -> Result<ActionView, BridgeError> {
        validate_resource_name(&cfg.name, "action")?;
        let connector = self.get_connector_entry(&cfg.connector)?;
        let bridge_id = self.sync_action_bridge(&connector.config, &cfg)?;
        let now = now_ms();
        let (created_at_ms, metrics) = match existing {
            Some(old) => (old.created_at_ms, Arc::clone(&old.metrics)),
            None => (now, Arc::new(ResourceMetrics::default())),
        };
        let entry = Arc::new(ManagedAction {
            config: cfg,
            connector_kind: connector.config.kind,
            bridge_id,
            metrics,
            created_at_ms,
            updated_at_ms: now,
        });
        self.actions
            .insert(entry.config.name.clone(), Arc::clone(&entry));
        Ok(self.action_view(&entry))
    }

    /// Delete an action and tear down its linked runtime bridge, if any.
    pub fn delete_action(&self, name: &str) -> bool {
        let _lifecycle = self.lifecycle.lock();
        self.delete_action_locked(name)
    }

    pub(super) fn delete_action_locked(&self, name: &str) -> bool {
        let Some((_, removed)) = self.actions.remove(name) else {
            return false;
        };
        if let (Some(mgr), Some(bid)) = (self.bridge_mgr.upgrade(), &removed.bridge_id) {
            mgr.delete(bid);
        }
        true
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
        let conn = self.get_connector_entry(&act.config.connector)?;
        action_spec(&conn.config, &act.config, None)
    }

    /// Compile an action into a [`BridgeSpec`], asynchronously injecting a live OAuth 2.0 bearer
    /// token if the referenced connector has OAuth 2.0 configured.
    pub async fn compile_action_bridge_spec_with_oauth2(
        &self,
        name: &str,
    ) -> Result<BridgeSpec, BridgeError> {
        let act = self.get_action_entry(name)?;
        let conn = self.get_connector_entry(&act.config.connector)?;
        let bearer = match &conn.oauth2 {
            Some(provider) => Some(provider.get_access_token().await?),
            None => None,
        };
        action_spec(&conn.config, &act.config, bearer.as_deref())
    }

    // ------------------------------------------------------------------------
    // Source CRUD
    // ------------------------------------------------------------------------

    /// Register a new ingress source bound to an existing connector.
    pub fn create_source(&self, cfg: SourceConfig) -> Result<SourceView, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        if self.sources.contains_key(&cfg.name) {
            return Err(BridgeError::Config(format!(
                "source '{}' already exists",
                cfg.name
            )));
        }
        self.store_source_locked(cfg, None)
    }

    /// Create a new source or update an existing one with the same name.
    pub fn upsert_source(&self, cfg: SourceConfig) -> Result<SourceView, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        let existing = self
            .sources
            .get(&cfg.name)
            .map(|entry| Arc::clone(entry.value()));
        self.store_source_locked(cfg, existing.as_deref())
    }

    /// Update an existing source's configuration and re-sync its runtime bridge.
    pub fn update_source(
        &self,
        name: &str,
        mut cfg: SourceConfig,
    ) -> Result<SourceView, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        let existing = self.get_source_entry(name)?;
        cfg.name = name.to_string();
        self.store_source_locked(cfg, Some(&existing))
    }

    /// Enable or disable a source.
    pub fn set_source_enabled(&self, name: &str, enabled: bool) -> Result<SourceView, BridgeError> {
        let _lifecycle = self.lifecycle.lock();
        let entry = self.get_source_entry(name)?;
        let mut cfg = entry.config.clone();
        cfg.enabled = enabled;
        self.store_source_locked(cfg, Some(&entry))
    }

    fn store_source_locked(
        &self,
        cfg: SourceConfig,
        existing: Option<&ManagedSource>,
    ) -> Result<SourceView, BridgeError> {
        validate_resource_name(&cfg.name, "source")?;
        let connector = self.get_connector_entry(&cfg.connector)?;
        let bridge_id = self.sync_source_bridge(&connector.config, &cfg)?;
        let now = now_ms();
        let (created_at_ms, metrics) = match existing {
            Some(old) => (old.created_at_ms, Arc::clone(&old.metrics)),
            None => (now, Arc::new(ResourceMetrics::default())),
        };
        let entry = Arc::new(ManagedSource {
            config: cfg,
            connector_kind: connector.config.kind,
            bridge_id,
            metrics,
            created_at_ms,
            updated_at_ms: now,
        });
        self.sources
            .insert(entry.config.name.clone(), Arc::clone(&entry));
        Ok(self.source_view(&entry))
    }

    /// Delete a source and tear down its linked runtime bridge, if any.
    pub fn delete_source(&self, name: &str) -> bool {
        let _lifecycle = self.lifecycle.lock();
        self.delete_source_locked(name)
    }

    pub(super) fn delete_source_locked(&self, name: &str) -> bool {
        let Some((_, removed)) = self.sources.remove(name) else {
            return false;
        };
        if let (Some(mgr), Some(bid)) = (self.bridge_mgr.upgrade(), &removed.bridge_id) {
            mgr.delete(bid);
        }
        true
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
        let conn = self.get_connector_entry(&src.config.connector)?;
        source_spec(&conn.config, &src.config)
    }

    // ------------------------------------------------------------------------
    // Synchronization & View Builders
    // ------------------------------------------------------------------------

    fn sync_action_bridge(
        &self,
        conn: &ConnectorConfig,
        act: &ActionConfig,
    ) -> Result<Option<String>, BridgeError> {
        let spec = action_spec(conn, act, None)?;
        self.apply_bridge(spec)
    }

    fn sync_source_bridge(
        &self,
        conn: &ConnectorConfig,
        src: &SourceConfig,
    ) -> Result<Option<String>, BridgeError> {
        let spec = source_spec(conn, src)?;
        self.apply_bridge(spec)
    }

    fn apply_bridge(&self, spec: BridgeSpec) -> Result<Option<String>, BridgeError> {
        let Some(mgr) = self.bridge_mgr.upgrade() else {
            return Ok(None);
        };
        Ok(Some(mgr.create_or_update(spec)?.id))
    }

    pub(super) fn resync_dependents_for_connector(
        &self,
        previous: &ConnectorConfig,
        candidate: &ConnectorConfig,
    ) -> Result<(), BridgeError> {
        let (actions, sources) = self.dependent_names(&candidate.name);
        let mut changes = Vec::with_capacity(actions.len() + sources.len());
        for name in actions {
            let action = self.get_action_entry(&name)?;
            changes.push((
                action_spec(candidate, &action.config, None)?,
                action_spec(previous, &action.config, None)?,
            ));
        }
        for name in sources {
            let source = self.get_source_entry(&name)?;
            changes.push((
                source_spec(candidate, &source.config)?,
                source_spec(previous, &source.config)?,
            ));
        }

        let Some(mgr) = self.bridge_mgr.upgrade() else {
            return Ok(());
        };
        let mut applied: Vec<BridgeSpec> = Vec::new();
        for (spec, old) in changes {
            if let Err(err) = mgr.create_or_update(spec) {
                let mut failures = Vec::new();
                for prior in applied.into_iter().rev() {
                    let id = prior.id.clone();
                    if let Err(rollback) = mgr.create_or_update(prior) {
                        failures.push(format!("{id}: {rollback}"));
                    }
                }
                if failures.is_empty() {
                    return Err(err);
                }
                return Err(BridgeError::Config(format!(
                    "{err}; rollback failed for {}",
                    failures.join(", ")
                )));
            }
            applied.push(old);
        }
        Ok(())
    }

    fn action_view(&self, entry: &ManagedAction) -> ActionView {
        let cfg = entry.config.clone();
        let bridge_id = entry.bridge_id.clone();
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
            updated_at_ms: entry.updated_at_ms,
        }
    }

    fn source_view(&self, entry: &ManagedSource) -> SourceView {
        let cfg = entry.config.clone();
        let bridge_id = entry.bridge_id.clone();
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
            updated_at_ms: entry.updated_at_ms,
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
            .map(|c| c.status.read().0)
            .unwrap_or(ConnectorStatus::Disconnected)
    }
}

fn action_spec(
    conn: &ConnectorConfig,
    act: &ActionConfig,
    bearer: Option<&str>,
) -> Result<BridgeSpec, BridgeError> {
    let mut merged = merge_json_objects(&conn.config, &act.parameters);
    if bearer.is_none()
        && matches!(
            conn.kind,
            ConnectorKind::Webhook | ConnectorKind::GcpPubSub | ConnectorKind::AzureEventHubs
        )
    {
        if let (Some(oauth2), Some(obj)) = (&conn.oauth2, merged.as_object_mut()) {
            obj.entry("oauth2")
                .or_insert_with(|| serde_json::json!(oauth2));
        }
    }
    let config = compile_merged_action_config(conn.kind, merged, bearer)?;
    Ok(BridgeSpec {
        id: format!("action:{}", act.name),
        name: act.name.clone(),
        enable: conn.enabled && act.enabled,
        topics: act.topics.clone(),
        buffer: BufferConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        config,
    })
}

fn source_spec(conn: &ConnectorConfig, src: &SourceConfig) -> Result<BridgeSpec, BridgeError> {
    let config = compile_source_bridge_config(conn.kind, &conn.config, &src.parameters)?;
    Ok(BridgeSpec {
        id: format!("source:{}", src.name),
        name: src.name.clone(),
        enable: conn.enabled && src.enabled,
        topics: Vec::new(),
        buffer: BufferConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        config,
    })
}
