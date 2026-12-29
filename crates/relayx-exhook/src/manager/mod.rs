//! Priority-ordered EMQX Hook Chain & External ExHook Server Manager (`emqx_hooks` + `emqx_exhook`).

mod breaker;
pub(crate) mod grpc;
mod hooks;
mod transport;
mod views;

use self::breaker::{AtomicMetrics, ServerBreaker};
use self::transport::{build_transport, RemoteTransport};
use self::views::{parse_hook_specs, server_to_view};
use crate::types::*;
use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::RwLock;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use thiserror::Error;

/// Errors returned by [`ExHookManager`] operations and remote RPC transport.
#[derive(Debug, Error)]
pub enum ExHookError {
    /// An external ExHook server with this name is already registered.
    #[error("exhook server '{0}' already exists")]
    AlreadyExists(String),
    /// No external ExHook server with this name exists.
    #[error("exhook server '{0}' not found")]
    NotFound(String),
    /// A hook specification or server name failed validation.
    #[error("invalid hook specification: {0}")]
    InvalidHook(String),
    /// Priority reordering position string was unrecognized.
    #[error("invalid position: {0}")]
    InvalidPosition(String),
    /// TLS certificate or HTTP client construction failed.
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    /// Remote HTTP or gRPC-compat RPC call failed or returned invalid data.
    #[error("remote rpc error: {0}")]
    RemoteRpc(String),
    /// Remote RPC exceeded its configured timeout in milliseconds.
    #[error("remote rpc timed out after {0}ms")]
    Timeout(u64),
    /// Remote server's circuit breaker is open and rejecting calls.
    #[error("circuit breaker is open for server '{0}'")]
    CircuitOpen(String),
}

/// Trait implemented by in-process Rust plugins/extensions hooking into EMQX lifecycle events.
#[async_trait]
pub trait HookCallback: Send + Sync + 'static {
    /// Handle an intercepted EMQX hook event and return its [`HookOutcome`].
    async fn on_hook(&self, hook: HookPoint, req: &HookRequest) -> HookOutcome;
}

struct ParsedRemoteHook {
    hook: HookPoint,
    topics: Vec<String>,
    request_timeout_ms: Option<u64>,
    metrics: Arc<AtomicMetrics>,
}

type LocalHookSpec = (HookPoint, i32, Vec<String>, Arc<dyn HookCallback>);

struct LocalHookEntry {
    id: String,
    owner: String,
    hook: HookPoint,
    priority: AtomicI32,
    seq: u64,
    enable: AtomicBool,
    topics: Vec<String>,
    callback: Arc<dyn HookCallback>,
    metrics: Arc<AtomicMetrics>,
}

struct RemoteServerEntry {
    config: RwLock<ExHookServerConfig>,
    transport: RwLock<RemoteTransport>,
    priority: AtomicI32,
    seq: u64,
    enable: AtomicBool,
    status: RwLock<String>,
    hooks: RwLock<Vec<ParsedRemoteHook>>,
    metrics: Arc<AtomicMetrics>,
    breaker: ServerBreaker,
}

enum ResolvedTarget {
    Local(Arc<LocalHookEntry>),
    Remote {
        server: Arc<RemoteServerEntry>,
        hook_metrics: Arc<AtomicMetrics>,
        hook_timeout_ms: Option<u64>,
        topics: Vec<String>,
    },
}

struct ChainItem {
    priority: i32,
    seq: u64,
    target: ResolvedTarget,
}

/// Central EMQX Hook & ExHook Extension Manager.
///
/// Designed for zero-overhead hot-path checks (`has_hook` is a single atomic load on a bitmask)
/// and lock-free async execution (no locks are ever held across `.await`).
pub struct ExHookManager {
    /// Bitmask of `HookPoint`s that currently have at least one enabled local or remote hook.
    active_mask: AtomicU32,
    node_name: RwLock<String>,
    local_hooks: RwLock<Vec<Arc<LocalHookEntry>>>,
    servers: DashMap<String, Arc<RemoteServerEntry>>,
    next_seq: AtomicU64,
}

impl Default for ExHookManager {
    fn default() -> Self {
        Self::new("relayx@127.0.0.1")
    }
}

impl ExHookManager {
    /// Create a new [`ExHookManager`] bound to `node_name`.
    pub fn new(node_name: impl Into<String>) -> Self {
        Self {
            active_mask: AtomicU32::new(0),
            node_name: RwLock::new(node_name.into()),
            local_hooks: RwLock::new(Vec::new()),
            servers: DashMap::new(),
            next_seq: AtomicU64::new(1),
        }
    }

    /// Update the advertised EMQX node name stamped onto outgoing hook metadata.
    pub fn set_node_name(&self, node: impl Into<String>) {
        *self.node_name.write() = node.into();
    }

    /// Ultra-fast O(1) atomic check (~1ns) for hot broker paths (`publish`, `connect`, etc.).
    #[inline]
    pub fn has_hook(&self, hook: HookPoint) -> bool {
        (self.active_mask.load(Ordering::Acquire) & hook.bit()) != 0
    }

    /// Returns true if any hook (local or external) is currently enabled.
    #[inline]
    pub fn has_any_hooks(&self) -> bool {
        self.active_mask.load(Ordering::Acquire) != 0
    }

    fn recompute_active_mask(&self) {
        let mut mask = 0u32;
        {
            let locals = self.local_hooks.read();
            for entry in locals.iter() {
                if entry.enable.load(Ordering::Acquire) {
                    mask |= entry.hook.bit();
                }
            }
        }
        for srv in self.servers.iter() {
            if srv.enable.load(Ordering::Acquire) {
                let hooks = srv.hooks.read();
                for h in hooks.iter() {
                    mask |= h.hook.bit();
                }
            }
        }
        self.active_mask.store(mask, Ordering::Release);
    }

    // -----------------------------------------------------------------------
    // Local In-Process Hook Chain (`emqx_hooks`)
    // -----------------------------------------------------------------------

    /// Register a local in-process hook callback with priority (higher runs first) and optional topic filters.
    pub fn add_local_hook(
        &self,
        owner: impl Into<String>,
        hook: HookPoint,
        priority: i32,
        topics: Vec<String>,
        callback: Arc<dyn HookCallback>,
    ) -> String {
        let entry = self.local_hook_entry(owner.into(), (hook, priority, topics, callback));
        let id = entry.id.clone();
        self.local_hooks.write().push(entry);
        self.recompute_active_mask();
        id
    }

    fn local_hook_entry(&self, owner: String, spec: LocalHookSpec) -> Arc<LocalHookEntry> {
        let (hook, priority, topics, callback) = spec;
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        Arc::new(LocalHookEntry {
            id: format!("{}:{}:{}", owner, hook.as_str(), seq),
            owner,
            hook,
            priority: AtomicI32::new(priority),
            seq,
            enable: AtomicBool::new(true),
            topics,
            callback,
            metrics: Arc::new(AtomicMetrics::default()),
        })
    }

    /// Replace all hooks for one owner in a single chain snapshot transition.
    pub fn replace_local_hooks_by_owner(&self, owner: &str, entries: Vec<LocalHookSpec>) {
        let replacements: Vec<_> = entries
            .into_iter()
            .map(|spec| self.local_hook_entry(owner.to_owned(), spec))
            .collect();
        {
            let mut locals = self.local_hooks.write();
            locals.retain(|entry| entry.owner != owner);
            locals.extend(replacements);
        }
        self.recompute_active_mask();
    }

    /// Remove a local hook by its registration ID.
    pub fn remove_local_hook(&self, id: &str) -> bool {
        let removed = {
            let mut locals = self.local_hooks.write();
            let before = locals.len();
            locals.retain(|h| h.id != id);
            locals.len() != before
        };
        if removed {
            self.recompute_active_mask();
        }
        removed
    }

    /// Enable or disable a local hook by its registration ID.
    pub fn set_local_hook_enabled(&self, id: &str, enable: bool) -> bool {
        let found = {
            let locals = self.local_hooks.read();
            if let Some(h) = locals.iter().find(|h| h.id == id) {
                h.enable.store(enable, Ordering::Release);
                true
            } else {
                false
            }
        };
        if found {
            self.recompute_active_mask();
        }
        found
    }

    /// Remove all local hooks owned by `owner`.
    pub fn remove_local_hooks_by_owner(&self, owner: &str) -> usize {
        let removed = {
            let mut locals = self.local_hooks.write();
            let before = locals.len();
            locals.retain(|h| h.owner != owner);
            before - locals.len()
        };
        if removed > 0 {
            self.recompute_active_mask();
        }
        removed
    }

    // -----------------------------------------------------------------------
    // External ExHook Server Management (`emqx_exhook`)
    // -----------------------------------------------------------------------

    /// Register an external ExHook server.
    /// If `config.hooks` is empty and `config.enable` is true, automatically invokes `OnProviderLoaded`
    /// on the remote server to discover its subscribed hook points and topic filters.
    pub async fn register_server(
        &self,
        mut config: ExHookServerConfig,
    ) -> Result<ExHookServerView, ExHookError> {
        if config.name.trim().is_empty() {
            return Err(ExHookError::InvalidHook(
                "server name cannot be empty".into(),
            ));
        }
        if self.servers.contains_key(&config.name) {
            return Err(ExHookError::AlreadyExists(config.name));
        }

        let server_transport = build_transport(&config)?;
        let mut status = if config.enable {
            "connected".to_string()
        } else {
            "stopped".to_string()
        };

        if config.enable && config.hooks.is_empty() {
            match self.call_provider_loaded(&server_transport, &config).await {
                Ok(loaded) => {
                    config.hooks = loaded.hooks;
                    status = "connected".to_string();
                }
                Err(e) => {
                    tracing::warn!(
                        server = %config.name,
                        error = %e,
                        "ExHook OnProviderLoaded failed; registering server in error state"
                    );
                    status = format!("error: {}", e);
                }
            }
        }

        let parsed_hooks = parse_hook_specs(&config.hooks)?;
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let enable = config.enable;
        let priority = config.priority;
        let name = config.name.clone();

        let failure_threshold = config.failure_threshold;
        let reset_timeout_ms = config.reset_timeout_ms;

        let entry = Arc::new(RemoteServerEntry {
            config: RwLock::new(config),
            transport: RwLock::new(server_transport),
            priority: AtomicI32::new(priority),
            seq,
            enable: AtomicBool::new(enable),
            status: RwLock::new(status),
            hooks: RwLock::new(parsed_hooks),
            metrics: Arc::new(AtomicMetrics::default()),
            breaker: ServerBreaker::new(failure_threshold, reset_timeout_ms),
        });

        match self.servers.entry(name) {
            dashmap::mapref::entry::Entry::Occupied(e) => {
                return Err(ExHookError::AlreadyExists(e.key().clone()));
            }
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(Arc::clone(&entry));
            }
        }
        self.recompute_active_mask();
        Ok(server_to_view(&entry))
    }

    /// Synchronously register a server with explicitly configured hooks (no remote discovery call).
    pub fn register_server_sync(
        &self,
        config: ExHookServerConfig,
    ) -> Result<ExHookServerView, ExHookError> {
        if config.name.trim().is_empty() {
            return Err(ExHookError::InvalidHook(
                "server name cannot be empty".into(),
            ));
        }
        if self.servers.contains_key(&config.name) {
            return Err(ExHookError::AlreadyExists(config.name));
        }
        let server_transport = build_transport(&config)?;
        let parsed_hooks = parse_hook_specs(&config.hooks)?;
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let enable = config.enable;
        let priority = config.priority;
        let status = if enable { "connected" } else { "stopped" }.to_string();
        let name = config.name.clone();

        let failure_threshold = config.failure_threshold;
        let reset_timeout_ms = config.reset_timeout_ms;

        let entry = Arc::new(RemoteServerEntry {
            config: RwLock::new(config),
            transport: RwLock::new(server_transport),
            priority: AtomicI32::new(priority),
            seq,
            enable: AtomicBool::new(enable),
            status: RwLock::new(status),
            hooks: RwLock::new(parsed_hooks),
            metrics: Arc::new(AtomicMetrics::default()),
            breaker: ServerBreaker::new(failure_threshold, reset_timeout_ms),
        });

        match self.servers.entry(name) {
            dashmap::mapref::entry::Entry::Occupied(e) => {
                return Err(ExHookError::AlreadyExists(e.key().clone()));
            }
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(Arc::clone(&entry));
            }
        }
        self.recompute_active_mask();
        Ok(server_to_view(&entry))
    }

    /// Update an existing external ExHook server configuration.
    pub async fn update_server(
        &self,
        name: &str,
        mut config: ExHookServerConfig,
    ) -> Result<ExHookServerView, ExHookError> {
        let Some(entry) = self.servers.get(name).map(|e| Arc::clone(e.value())) else {
            return Err(ExHookError::NotFound(name.to_string()));
        };
        config.name = name.to_string();

        let server_transport = build_transport(&config)?;
        let mut new_status = if config.enable {
            "connected".to_string()
        } else {
            "stopped".to_string()
        };

        if config.enable && config.hooks.is_empty() {
            match self.call_provider_loaded(&server_transport, &config).await {
                Ok(loaded) => {
                    config.hooks = loaded.hooks;
                }
                Err(e) => {
                    new_status = format!("error: {}", e);
                }
            }
        }

        let parsed_hooks = parse_hook_specs(&config.hooks)?;
        let failure_threshold = config.failure_threshold;
        let reset_timeout_ms = config.reset_timeout_ms;
        entry.priority.store(config.priority, Ordering::Release);
        entry.enable.store(config.enable, Ordering::Release);
        *entry.transport.write() = server_transport;
        *entry.config.write() = config;
        *entry.hooks.write() = parsed_hooks;
        *entry.status.write() = new_status;
        entry
            .breaker
            .reconfigure(failure_threshold, reset_timeout_ms);
        self.recompute_active_mask();
        Ok(server_to_view(&entry))
    }

    /// Unregister an external ExHook server (sending best-effort `OnProviderUnloaded`).
    pub async fn unregister_server(&self, name: &str) -> Result<(), ExHookError> {
        let Some((_, entry)) = self.servers.remove(name) else {
            return Err(ExHookError::NotFound(name.to_string()));
        };
        self.recompute_active_mask();
        let cfg = entry.config.read().clone();
        let transport = entry.transport.read().clone();
        if entry.enable.load(Ordering::Acquire) {
            let _ = self.call_provider_unloaded(&transport, &cfg).await;
        }
        Ok(())
    }

    /// Enable or disable an external ExHook server by name.
    pub async fn set_server_enabled(
        &self,
        name: &str,
        enable: bool,
    ) -> Result<ExHookServerView, ExHookError> {
        let Some(entry) = self.servers.get(name).map(|e| Arc::clone(e.value())) else {
            return Err(ExHookError::NotFound(name.to_string()));
        };
        let transport = entry.transport.read().clone();
        let cfg = entry.config.read().clone();
        if enable && entry.hooks.read().is_empty() {
            let discovered = self
                .call_provider_loaded(&transport, &cfg)
                .await
                .and_then(|loaded| {
                    let parsed = parse_hook_specs(&loaded.hooks)?;
                    Ok((loaded.hooks, parsed))
                });
            match discovered {
                Ok((specs, parsed)) => {
                    *entry.hooks.write() = parsed;
                    entry.config.write().hooks = specs;
                }
                Err(e) => {
                    entry.enable.store(false, Ordering::Release);
                    entry.config.write().enable = false;
                    *entry.status.write() = format!("error: {e}");
                    self.recompute_active_mask();
                    return Err(e);
                }
            }
        }
        entry.config.write().enable = enable;
        entry.enable.store(enable, Ordering::Release);
        *entry.status.write() = if enable { "connected" } else { "stopped" }.to_string();
        self.recompute_active_mask();
        if !enable && cfg.enable {
            if let Err(e) = self.call_provider_unloaded(&transport, &cfg).await {
                tracing::warn!(server = name, error = %e, "ExHook OnProviderUnloaded failed");
            }
        }
        Ok(server_to_view(&entry))
    }

    /// Reorder server priority (`"front"`, `"rear"`, `"before:<target>"`, `"after:<target>"`).
    pub fn move_server(&self, name: &str, position: &str) -> Result<ExHookServerView, ExHookError> {
        let Some(target) = self.servers.get(name).map(|e| Arc::clone(e.value())) else {
            return Err(ExHookError::NotFound(name.to_string()));
        };

        let mut all: Vec<Arc<RemoteServerEntry>> =
            self.servers.iter().map(|e| Arc::clone(e.value())).collect();
        all.sort_by(|a, b| {
            b.priority
                .load(Ordering::Acquire)
                .cmp(&a.priority.load(Ordering::Acquire))
                .then_with(|| a.seq.cmp(&b.seq))
        });

        let new_prio = match position {
            "front" => all
                .first()
                .map(|s| s.priority.load(Ordering::Acquire).saturating_add(10))
                .unwrap_or(10),
            "rear" => all
                .last()
                .map(|s| s.priority.load(Ordering::Acquire).saturating_sub(10))
                .unwrap_or(-10),
            p if p.starts_with("before:") => {
                let other_name = p.strip_prefix("before:").unwrap_or("");
                let Some(other) = self.servers.get(other_name) else {
                    return Err(ExHookError::NotFound(other_name.to_string()));
                };
                other.priority.load(Ordering::Acquire).saturating_add(1)
            }
            p if p.starts_with("after:") => {
                let other_name = p.strip_prefix("after:").unwrap_or("");
                let Some(other) = self.servers.get(other_name) else {
                    return Err(ExHookError::NotFound(other_name.to_string()));
                };
                other.priority.load(Ordering::Acquire).saturating_sub(1)
            }
            other => return Err(ExHookError::InvalidPosition(other.to_string())),
        };

        target.priority.store(new_prio, Ordering::Release);
        target.config.write().priority = new_prio;
        Ok(server_to_view(&target))
    }
}
