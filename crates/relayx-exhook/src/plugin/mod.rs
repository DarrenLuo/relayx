//! Safe In-Process Plugin Runtime (`emqx_plugins`) and Sandboxed Script Manager.
//!
//! Architecture & invariants:
//! - Plugins implement [`EmqxPlugin`] (either native Rust structs or fuel-metered
//!   [`SandboxedScriptPlugin`] programs) and register into [`ExHookManager`] on `start()`.
//! - [`PluginManager::has_active_plugins`] provides a ~1ns atomic fast-path, and stopped/uninstalled
//!   plugins unregister all hooks from [`ExHookManager`] so its `active_mask` stays zero when idle.
//! - Zero `unsafe`, zero locks held across `.await`, and atomic reload preserving running state.

pub mod sandbox;
pub mod script;
#[cfg(test)]
mod tests;
pub mod wasm;
#[cfg(feature = "wasm")]
mod wasm_host;
mod wasm_pool;
#[cfg(all(test, feature = "wasm"))]
mod wasm_tests;

pub use sandbox::{
    FuelExhausted, SandboxEvalReport, SandboxedScriptPlugin, DEFAULT_MAX_FUEL,
    MAX_ACTIONS_PER_RULE, MAX_CONDITIONS_PER_RULE, MAX_OUTPUT_PAYLOAD_BYTES, MAX_RULES_PER_SCRIPT,
};
pub use script::{MatchField, MatchOp, RuleCondition, SandboxRule, SandboxScript, ScriptAction};
pub use wasm::{
    wasm_pooling_enabled, VmEvalReport, VmPlugin, VmProgram, WasmEvalReport, WasmPlugin,
    WasmProgram, DEFAULT_MAX_STATE_KEYS, DEFAULT_MAX_VALUE_BYTES, DEFAULT_MAX_WASM_MEMORY_BYTES,
    MAX_ALLOWED_STATE_KEYS, MAX_ALLOWED_VALUE_BYTES, MAX_ALLOWED_WASM_FUEL,
    MAX_ALLOWED_WASM_MEMORY_BYTES, MAX_WASM_SOURCE_BYTES,
};
pub use wasm_pool::{
    DEFAULT_POOL_KEEP_RESIDENT_BYTES, DEFAULT_POOL_MAX_CORE_INSTANCES, DEFAULT_POOL_MAX_MEMORIES,
    DEFAULT_POOL_MAX_MEMORIES_PER_MODULE, DEFAULT_POOL_MAX_TABLES,
    DEFAULT_POOL_MAX_TABLES_PER_MODULE, DEFAULT_WASM_TIMEOUT_MS, MAX_ALLOWED_WASM_TIMEOUT_MS,
    WASM_EPOCH_TICK_MS,
};

use crate::manager::{ExHookManager, HookCallback};
use crate::types::{priority, HookOutcome, HookPoint, HookRequest};
use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use thiserror::Error;

/// Typed error returned by [`PluginManager`] lifecycle and validation operations.
#[derive(Debug, Error)]
pub enum PluginError {
    /// Plugin with this name is already installed.
    #[error("plugin '{0}' is already installed")]
    AlreadyInstalled(String),
    /// Plugin with this name does not exist.
    #[error("plugin '{0}' not found")]
    NotFound(String),
    /// Attempted to start a plugin that is already running.
    #[error("plugin '{0}' is already running")]
    AlreadyRunning(String),
    /// Attempted to stop a plugin that is not currently running.
    #[error("plugin '{0}' is not running")]
    NotRunning(String),
    /// Manifest or script failed static validation.
    #[error("invalid plugin manifest: {0}")]
    InvalidManifest(String),
    /// Plugin `on_start` / `on_stop` hook returned an error.
    #[error("plugin lifecycle hook failed: {0}")]
    LifecycleFailed(String),
}

/// Lifecycle state of an installed plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginStatus {
    /// Installed and validated, hooks not yet attached to [`ExHookManager`].
    Installed,
    /// Running with hooks attached to [`ExHookManager`].
    Running,
    /// Explicitly stopped; hooks detached from [`ExHookManager`].
    Stopped,
}

/// Metadata manifest describing an in-process plugin (mirrors EMQX plugin metadata).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginManifest {
    /// Unique plugin identifier (alphanumeric, `-`, `_`, `.`).
    pub name: String,
    /// Semantic version string (e.g. `"1.0.0"`).
    pub version: String,
    /// Human-readable description of the plugin's purpose.
    pub description: String,
    /// Plugin author list.
    pub authors: Vec<String>,
    /// EMQX hook points intercepted by this plugin when running.
    pub hooks: Vec<HookPoint>,
    /// Optional MQTT topic filter scope applied to topic-bearing hooks.
    pub topics: Vec<String>,
    /// Hook chain execution priority (higher runs earlier).
    pub priority: i32,
    /// Maximum per-invocation fuel budget enforced for sandboxed script plugins.
    pub max_fuel: u64,
}

impl Default for PluginManifest {
    fn default() -> Self {
        Self {
            name: String::new(),
            version: "0.1.0".to_string(),
            description: String::new(),
            authors: Vec::new(),
            hooks: Vec::new(),
            topics: Vec::new(),
            priority: priority::DEFAULT,
            max_fuel: DEFAULT_MAX_FUEL,
        }
    }
}

/// Runtime execution, latency, pooling, and fuel-accounting counters exposed per plugin.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginMetricsView {
    /// Total number of hook invocations dispatched to this plugin.
    pub executions: u64,
    /// Total number of execution errors (including fuel exhaustion).
    pub errors: u64,
    /// Number of invocations terminated early due to fuel exhaustion.
    pub fuel_exhausted: u64,
    /// Cumulative fuel units consumed across all invocations.
    pub total_fuel_consumed: u64,
    /// Average per-invocation execution latency in microseconds (`0.0` before first execution).
    #[serde(default)]
    pub avg_exec_us: f64,
    /// Whether the Wasmtime pooling allocator is active for this plugin runtime.
    #[serde(default)]
    pub pooling_enabled: bool,
}

/// Compute average execution latency in microseconds rounded to nanosecond precision.
pub(super) fn compute_avg_exec_us(total_exec_ns: u64, executions: u64) -> f64 {
    if executions == 0 {
        return 0.0;
    }
    let us = (total_exec_ns as f64) / (executions as f64) / 1_000.0;
    (us * 1_000.0).round() / 1_000.0
}

/// Serializable status view returned by [`PluginManager::list`] and [`PluginManager::get`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginView {
    /// Plugin name.
    pub name: String,
    /// Plugin version.
    pub version: String,
    /// Plugin description.
    pub description: String,
    /// Plugin authors.
    pub authors: Vec<String>,
    /// Subscribed hook points.
    pub hooks: Vec<HookPoint>,
    /// Current lifecycle status.
    pub status: PluginStatus,
    /// Configured fuel ceiling.
    pub max_fuel: u64,
    /// Live execution metrics snapshot.
    pub metrics: PluginMetricsView,
}

/// Trait implemented by safe in-process Rust or sandboxed script EMQX plugins.
#[async_trait]
pub trait EmqxPlugin: Send + Sync + 'static {
    /// Return the static [`PluginManifest`] describing this plugin.
    fn manifest(&self) -> &PluginManifest;

    /// Optional lifecycle callback executed when transitioning to [`PluginStatus::Running`].
    fn on_start(&self) -> Result<(), PluginError> {
        Ok(())
    }

    /// Optional lifecycle callback executed when transitioning out of [`PluginStatus::Running`].
    fn on_stop(&self) -> Result<(), PluginError> {
        Ok(())
    }

    /// Execute hook logic for an intercepted EMQX lifecycle event.
    async fn on_hook(&self, hook: HookPoint, req: &HookRequest) -> HookOutcome;

    /// Handle a shared request without copying its payload into an owned runtime.
    async fn on_hook_shared(&self, hook: HookPoint, req: &Arc<HookRequest>) -> HookOutcome {
        self.on_hook(hook, req.as_ref()).await
    }

    /// Return current execution metrics for management APIs.
    fn metrics(&self) -> PluginMetricsView {
        PluginMetricsView::default()
    }
}

/// Thin adapter forwarding [`ExHookManager`] local hook callbacks to an [`EmqxPlugin`].
struct PluginHookAdapter {
    plugin: Arc<dyn EmqxPlugin>,
}

#[async_trait]
impl HookCallback for PluginHookAdapter {
    async fn on_hook(&self, hook: HookPoint, req: &HookRequest) -> HookOutcome {
        self.plugin.on_hook(hook, req).await
    }

    async fn on_hook_shared(&self, hook: HookPoint, req: &Arc<HookRequest>) -> HookOutcome {
        self.plugin.on_hook_shared(hook, req).await
    }
}

struct SlotState {
    status: PluginStatus,
    uninstalled: bool,
}

struct PluginSlot {
    plugin: RwLock<Arc<dyn EmqxPlugin>>,
    state: RwLock<SlotState>,
}

impl PluginSlot {
    fn view(&self) -> PluginView {
        let plugin = Arc::clone(&self.plugin.read());
        let status = self.state.read().status;
        let m = plugin.manifest();
        PluginView {
            name: m.name.clone(),
            version: m.version.clone(),
            description: m.description.clone(),
            authors: m.authors.clone(),
            hooks: m.hooks.clone(),
            status,
            max_fuel: m.max_fuel,
            metrics: plugin.metrics(),
        }
    }
}

/// In-process EMQX Plugin lifecycle manager integrated with [`ExHookManager`].
pub struct PluginManager {
    exhook: Arc<ExHookManager>,
    plugins: DashMap<String, Arc<PluginSlot>>,
    active_count: AtomicUsize,
}

impl PluginManager {
    /// Create a new [`PluginManager`] backed by `exhook`.
    pub fn new(exhook: Arc<ExHookManager>) -> Self {
        Self {
            exhook,
            plugins: DashMap::new(),
            active_count: AtomicUsize::new(0),
        }
    }

    /// Ultra-fast ~1ns atomic check indicating whether any plugin is currently running.
    #[inline]
    pub fn has_active_plugins(&self) -> bool {
        self.active_count.load(Ordering::Acquire) != 0
    }

    /// Number of currently running plugins.
    #[inline]
    pub fn active_plugin_count(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    /// Install an [`EmqxPlugin`] implementation in [`PluginStatus::Installed`] state.
    pub fn install(&self, plugin: Arc<dyn EmqxPlugin>) -> Result<PluginView, PluginError> {
        let manifest = plugin.manifest();
        validate_manifest(manifest)?;
        let name = manifest.name.clone();

        let slot = Arc::new(PluginSlot {
            plugin: RwLock::new(plugin),
            state: RwLock::new(SlotState {
                status: PluginStatus::Installed,
                uninstalled: false,
            }),
        });

        match self.plugins.entry(name.clone()) {
            dashmap::mapref::entry::Entry::Occupied(_) => Err(PluginError::AlreadyInstalled(name)),
            dashmap::mapref::entry::Entry::Vacant(v) => {
                let view = slot.view();
                v.insert(slot);
                Ok(view)
            }
        }
    }

    /// Convenience helper constructing and installing a [`SandboxedScriptPlugin`].
    pub fn install_script(
        &self,
        manifest: PluginManifest,
        script: SandboxScript,
    ) -> Result<PluginView, PluginError> {
        let plugin = Arc::new(SandboxedScriptPlugin::new(manifest, script)?);
        self.install(plugin)
    }

    /// Convenience helper constructing and installing a [`WasmPlugin`].
    pub fn install_wasm(
        &self,
        manifest: PluginManifest,
        program: WasmProgram,
    ) -> Result<PluginView, PluginError> {
        let plugin = Arc::new(WasmPlugin::new(manifest, program)?);
        self.install(plugin)
    }

    /// Convenience helper compiling `.wat` or base64 `.wasm` `source` and installing a [`WasmPlugin`].
    pub fn install_wasm_source(
        &self,
        manifest: PluginManifest,
        source: &str,
    ) -> Result<PluginView, PluginError> {
        let plugin = Arc::new(WasmPlugin::from_source(manifest, source)?);
        self.install(plugin)
    }

    /// Backward-compatible alias for [`Self::install_wasm`].
    pub fn install_vm(
        &self,
        manifest: PluginManifest,
        program: VmProgram,
    ) -> Result<PluginView, PluginError> {
        self.install_wasm(manifest, program)
    }

    /// Backward-compatible alias for [`Self::install_wasm_source`].
    pub fn install_vm_source(
        &self,
        manifest: PluginManifest,
        source: &str,
    ) -> Result<PluginView, PluginError> {
        self.install_wasm_source(manifest, source)
    }

    /// Start an installed or stopped plugin and attach its hooks to [`ExHookManager`].
    pub fn start(&self, name: &str) -> Result<PluginView, PluginError> {
        let slot = self.get_slot(name)?;
        let mut st = slot.state.write();
        if st.uninstalled {
            return Err(PluginError::NotFound(name.to_string()));
        }
        if st.status == PluginStatus::Running {
            return Err(PluginError::AlreadyRunning(name.to_string()));
        }

        let plugin = Arc::clone(&slot.plugin.read());
        plugin.on_start()?;
        self.attach_plugin_hooks(name, &plugin);
        st.status = PluginStatus::Running;
        drop(st);

        self.active_count.fetch_add(1, Ordering::AcqRel);
        Ok(slot.view())
    }

    /// Stop a running plugin and detach all of its hooks from [`ExHookManager`].
    pub fn stop(&self, name: &str) -> Result<PluginView, PluginError> {
        let slot = self.get_slot(name)?;
        let mut st = slot.state.write();
        if st.uninstalled {
            return Err(PluginError::NotFound(name.to_string()));
        }
        if st.status != PluginStatus::Running {
            return Err(PluginError::NotRunning(name.to_string()));
        }

        self.detach_plugin_hooks(name);
        let plugin = Arc::clone(&slot.plugin.read());
        let stop_res = plugin.on_stop();
        st.status = PluginStatus::Stopped;
        drop(st);

        self.active_count.fetch_sub(1, Ordering::AcqRel);
        stop_res?;
        Ok(slot.view())
    }

    /// Uninstall a plugin atomically under the slot lock, stopping it cleanly if running.
    pub fn uninstall(&self, name: &str) -> Result<(), PluginError> {
        let (_, slot) = self
            .plugins
            .remove(name)
            .ok_or_else(|| PluginError::NotFound(name.to_string()))?;

        let mut st = slot.state.write();
        let was_running = st.status == PluginStatus::Running;
        st.uninstalled = true;
        if was_running {
            self.detach_plugin_hooks(name);
            let plugin = Arc::clone(&slot.plugin.read());
            let _ = plugin.on_stop();
            st.status = PluginStatus::Stopped;
        }
        drop(st);

        if was_running {
            self.active_count.fetch_sub(1, Ordering::AcqRel);
        }
        Ok(())
    }

    /// Hot-reload an installed plugin with a new implementation while preserving running state.
    pub fn reload(
        &self,
        name: &str,
        new_plugin: Arc<dyn EmqxPlugin>,
    ) -> Result<PluginView, PluginError> {
        let manifest = new_plugin.manifest();
        validate_manifest(manifest)?;
        if manifest.name != name {
            return Err(PluginError::InvalidManifest(format!(
                "reload manifest name '{}' does not match target plugin '{}'",
                manifest.name, name
            )));
        }

        let slot = self.get_slot(name)?;
        let st = slot.state.write();
        if st.uninstalled {
            return Err(PluginError::NotFound(name.to_string()));
        }
        let was_running = st.status == PluginStatus::Running;
        if was_running {
            new_plugin.on_start()?;
            self.attach_plugin_hooks(name, &new_plugin);
        }
        let old_plugin = std::mem::replace(&mut *slot.plugin.write(), new_plugin);
        drop(st);

        if was_running {
            let _ = old_plugin.on_stop();
        }
        Ok(slot.view())
    }

    /// Convenience helper hot-reloading a [`SandboxedScriptPlugin`].
    pub fn reload_script(
        &self,
        manifest: PluginManifest,
        script: SandboxScript,
    ) -> Result<PluginView, PluginError> {
        let name = manifest.name.clone();
        let plugin = Arc::new(SandboxedScriptPlugin::new(manifest, script)?);
        self.reload(&name, plugin)
    }

    /// Convenience helper hot-reloading a [`WasmPlugin`].
    pub fn reload_wasm(
        &self,
        manifest: PluginManifest,
        program: WasmProgram,
    ) -> Result<PluginView, PluginError> {
        let name = manifest.name.clone();
        let plugin = Arc::new(WasmPlugin::new(manifest, program)?);
        self.reload(&name, plugin)
    }

    /// Convenience helper hot-reloading a [`WasmPlugin`] from `.wat` or base64 `.wasm` `source`.
    pub fn reload_wasm_source(
        &self,
        manifest: PluginManifest,
        source: &str,
    ) -> Result<PluginView, PluginError> {
        let name = manifest.name.clone();
        let plugin = Arc::new(WasmPlugin::from_source(manifest, source)?);
        self.reload(&name, plugin)
    }

    /// Backward-compatible alias for [`Self::reload_wasm`].
    pub fn reload_vm(
        &self,
        manifest: PluginManifest,
        program: VmProgram,
    ) -> Result<PluginView, PluginError> {
        self.reload_wasm(manifest, program)
    }

    /// Backward-compatible alias for [`Self::reload_wasm_source`].
    pub fn reload_vm_source(
        &self,
        manifest: PluginManifest,
        source: &str,
    ) -> Result<PluginView, PluginError> {
        self.reload_wasm_source(manifest, source)
    }

    /// List all installed plugins sorted deterministically by name.
    pub fn list(&self) -> Vec<PluginView> {
        let mut out: Vec<PluginView> = self.plugins.iter().map(|e| e.value().view()).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Retrieve a single plugin's status view by name.
    pub fn get(&self, name: &str) -> Option<PluginView> {
        self.plugins.get(name).map(|e| e.value().view())
    }

    fn get_slot(&self, name: &str) -> Result<Arc<PluginSlot>, PluginError> {
        self.plugins
            .get(name)
            .map(|e| Arc::clone(e.value()))
            .ok_or_else(|| PluginError::NotFound(name.to_string()))
    }

    fn attach_plugin_hooks(&self, name: &str, plugin: &Arc<dyn EmqxPlugin>) {
        let owner = plugin_owner_key(name);
        let manifest = plugin.manifest();
        let adapter: Arc<dyn HookCallback> = Arc::new(PluginHookAdapter {
            plugin: Arc::clone(plugin),
        });
        let entries = manifest
            .hooks
            .iter()
            .map(|&hook| {
                (
                    hook,
                    manifest.priority,
                    manifest.topics.clone(),
                    Arc::clone(&adapter),
                )
            })
            .collect();
        self.exhook.replace_local_hooks_by_owner(&owner, entries);
    }

    fn detach_plugin_hooks(&self, name: &str) {
        let owner = plugin_owner_key(name);
        self.exhook.remove_local_hooks_by_owner(&owner);
    }
}

fn plugin_owner_key(name: &str) -> String {
    format!("plugin:{}", name)
}

fn validate_manifest(manifest: &PluginManifest) -> Result<(), PluginError> {
    let name = manifest.name.trim();
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(PluginError::InvalidManifest(format!(
            "invalid plugin name '{}'",
            manifest.name
        )));
    }
    if manifest.version.trim().is_empty() {
        return Err(PluginError::InvalidManifest(
            "plugin version cannot be empty".into(),
        ));
    }
    validate_fuel(manifest.max_fuel)
}

fn validate_fuel(max_fuel: u64) -> Result<(), PluginError> {
    if !(1..=MAX_ALLOWED_WASM_FUEL).contains(&max_fuel) {
        return Err(PluginError::InvalidManifest(format!(
            "max_fuel must be in 1..={MAX_ALLOWED_WASM_FUEL}"
        )));
    }
    Ok(())
}
