//! Priority-ordered EMQX Hook Chain & External ExHook Server Manager (`emqx_hooks` + `emqx_exhook`).

mod breaker;
#[cfg(feature = "grpc")]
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
use parking_lot::{Mutex, RwLock};
use relayx_common::circuit_breaker::CircuitBreaker;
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

    /// Handle a shared request without copying its payload into an owned runtime.
    async fn on_hook_shared(&self, hook: HookPoint, req: &Arc<HookRequest>) -> HookOutcome {
        self.on_hook(hook, req.as_ref()).await
    }
}

#[derive(Clone)]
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

#[derive(Clone)]
struct ServerGeneration {
    config: ExHookServerConfig,
    transport: RemoteTransport,
    hooks: Vec<ParsedRemoteHook>,
}

impl ServerGeneration {
    fn new(config: ExHookServerConfig) -> Result<Self, ExHookError> {
        let transport = build_transport(&config)?;
        let hooks = parse_hook_specs(&config.hooks)?;
        Ok(Self {
            config,
            transport,
            hooks,
        })
    }
}

struct RemoteServerEntry {
    generation: RwLock<Arc<ServerGeneration>>,
    seq: u64,
    connected: AtomicBool,
    status: RwLock<String>,
    metrics: Arc<AtomicMetrics>,
    breaker: ServerBreaker,
}

impl RemoteServerEntry {
    fn set_status(&self, status: String) {
        let mut current = self.status.write();
        self.connected
            .store(status == "connected", Ordering::Release);
        *current = status;
    }

    fn record_status(&self, generation: &Arc<ServerGeneration>, status: String) {
        let current = self.generation.read();
        if Arc::ptr_eq(&current, generation) {
            self.set_status(status);
        }
    }
}

struct RemoteTarget {
    server: Arc<RemoteServerEntry>,
    generation: Arc<ServerGeneration>,
    breaker: Arc<CircuitBreaker>,
    index: usize,
}

enum ResolvedTarget {
    Local(Arc<LocalHookEntry>),
    Remote(RemoteTarget),
}

struct ChainItem {
    priority: i32,
    seq: u64,
    target: ResolvedTarget,
}

// Publish the chain slot and its hook bits in the same atomic store. Writers
// only prepare the inactive slot, so a reader never needs to wait for a writer.
const SLOT_BIT: u32 = 1 << 31;

struct HookSnapshot {
    node: String,
    chains: [Arc<[ChainItem]>; HookPoint::COUNT],
}

/// Central EMQX Hook & ExHook Extension Manager.
///
/// Designed for zero-overhead hot-path checks (`has_hook` is a single atomic load on a bitmask)
/// and lock-free async execution (no locks are ever held across `.await`).
pub struct ExHookManager {
    /// Bitmask of `HookPoint`s that currently have at least one enabled local or remote hook.
    active_mask: AtomicU32,
    snapshots: [RwLock<Option<HookSnapshot>>; 2],
    mutation: Mutex<()>,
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
            snapshots: Default::default(),
            mutation: Mutex::new(()),
            node_name: RwLock::new(node_name.into()),
            local_hooks: RwLock::new(Vec::new()),
            servers: DashMap::new(),
            next_seq: AtomicU64::new(1),
        }
    }

    /// Update the advertised EMQX node name stamped onto outgoing hook metadata.
    pub fn set_node_name(&self, node: impl Into<String>) {
        let _mutation = self.mutation.lock();
        *self.node_name.write() = node.into();
        self.publish_chains();
    }

    /// Ultra-fast O(1) atomic check (~1ns) for hot broker paths (`publish`, `connect`, etc.).
    #[inline]
    pub fn has_hook(&self, hook: HookPoint) -> bool {
        (self.active_mask.load(Ordering::Acquire) & hook.bit()) != 0
    }

    /// Returns true if any hook (local or external) is currently enabled.
    #[inline]
    pub fn has_any_hooks(&self) -> bool {
        self.active_mask.load(Ordering::Acquire) & !SLOT_BIT != 0
    }

    // The caller serializes the mutation and this rebuild under mutation.
    fn publish_chains(&self) {
        let mut chains: [Vec<ChainItem>; HookPoint::COUNT] = Default::default();
        for local in self.local_hooks.read().iter() {
            if local.enable.load(Ordering::Relaxed) {
                chains[local.hook.index()].push(ChainItem {
                    priority: local.priority.load(Ordering::Relaxed),
                    seq: local.seq,
                    target: ResolvedTarget::Local(Arc::clone(local)),
                });
            }
        }
        for server in self.servers.iter() {
            let generation = server.generation.read();
            if !generation.config.enable {
                continue;
            }
            for (index, spec) in generation.hooks.iter().enumerate() {
                chains[spec.hook.index()].push(ChainItem {
                    priority: generation.config.priority,
                    seq: server.seq,
                    target: ResolvedTarget::Remote(RemoteTarget {
                        server: Arc::clone(server.value()),
                        generation: Arc::clone(&generation),
                        breaker: server.breaker.current(),
                        index,
                    }),
                });
            }
        }

        let slot = (self.active_mask.load(Ordering::Relaxed) ^ SLOT_BIT) & SLOT_BIT;
        let mut mask = slot;
        for hook in HookPoint::ALL {
            let chain = &mut chains[hook.index()];
            if !chain.is_empty() {
                mask |= hook.bit();
                chain.sort_by_key(|item| (std::cmp::Reverse(item.priority), item.seq));
            }
        }
        let snapshot = HookSnapshot {
            node: self.node_name.read().clone(),
            chains: chains.map(Arc::from),
        };
        let index = usize::from(slot != 0);
        *self.snapshots[index].write() = Some(snapshot);
        self.active_mask.store(mask, Ordering::Release);
        self.snapshots[1 - index].write().take();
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
        let _mutation = self.mutation.lock();
        self.local_hooks.write().push(entry);
        self.publish_chains();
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
        let _mutation = self.mutation.lock();
        {
            let mut locals = self.local_hooks.write();
            locals.retain(|entry| entry.owner != owner);
            locals.extend(replacements);
        }
        self.publish_chains();
    }

    /// Remove a local hook by its registration ID.
    pub fn remove_local_hook(&self, id: &str) -> bool {
        let _mutation = self.mutation.lock();
        let removed = {
            let mut locals = self.local_hooks.write();
            let before = locals.len();
            locals.retain(|h| h.id != id);
            locals.len() != before
        };
        if removed {
            self.publish_chains();
        }
        removed
    }

    /// Enable or disable a local hook by its registration ID.
    pub fn set_local_hook_enabled(&self, id: &str, enable: bool) -> bool {
        let _mutation = self.mutation.lock();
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
            self.publish_chains();
        }
        found
    }

    /// Remove all local hooks owned by `owner`.
    pub fn remove_local_hooks_by_owner(&self, owner: &str) -> usize {
        let _mutation = self.mutation.lock();
        let removed = {
            let mut locals = self.local_hooks.write();
            let before = locals.len();
            locals.retain(|h| h.owner != owner);
            before - locals.len()
        };
        if removed > 0 {
            self.publish_chains();
        }
        removed
    }

    // -----------------------------------------------------------------------
    // External ExHook Server Management (`emqx_exhook`)
    // -----------------------------------------------------------------------

    fn check_server_name(&self, name: &str) -> Result<(), ExHookError> {
        if name.trim().is_empty() {
            return Err(ExHookError::InvalidHook(
                "server name cannot be empty".into(),
            ));
        }
        if self.servers.contains_key(name) {
            return Err(ExHookError::AlreadyExists(name.to_owned()));
        }
        Ok(())
    }

    async fn discover(&self, generation: &mut ServerGeneration) -> Result<(), ExHookError> {
        let cfg = &mut generation.config;
        if cfg.enable && cfg.hooks.is_empty() {
            let loaded = self
                .call_provider_loaded(&generation.transport, cfg)
                .await?;
            generation.hooks = parse_hook_specs(&loaded.hooks)?;
            cfg.hooks = loaded.hooks;
        }
        Ok(())
    }

    /// Register an external server, discovering missing hook specs before publication.
    pub async fn register_server(
        &self,
        config: ExHookServerConfig,
    ) -> Result<ExHookServerView, ExHookError> {
        self.check_server_name(&config.name)?;
        let mut generation = ServerGeneration::new(config)?;
        self.discover(&mut generation).await?;
        self.install_server(generation)
    }

    /// Synchronously register a server with explicitly configured hooks (no discovery).
    pub fn register_server_sync(
        &self,
        config: ExHookServerConfig,
    ) -> Result<ExHookServerView, ExHookError> {
        self.install_server(ServerGeneration::new(config)?)
    }

    fn install_server(
        &self,
        generation: ServerGeneration,
    ) -> Result<ExHookServerView, ExHookError> {
        let cfg = &generation.config;
        let name = cfg.name.clone();
        let entry = Arc::new(RemoteServerEntry {
            seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
            connected: AtomicBool::new(cfg.enable),
            status: RwLock::new(if cfg.enable { "connected" } else { "stopped" }.into()),
            metrics: Arc::default(),
            breaker: ServerBreaker::new(cfg.failure_threshold, cfg.reset_timeout_ms),
            generation: RwLock::new(Arc::new(generation)),
        });

        let _mutation = self.mutation.lock();
        self.check_server_name(&name)?;
        self.servers.insert(name, Arc::clone(&entry));
        self.publish_chains();
        Ok(server_to_view(&entry))
    }

    fn server(&self, name: &str) -> Result<Arc<RemoteServerEntry>, ExHookError> {
        self.servers
            .get(name)
            .map(|e| Arc::clone(e.value()))
            .ok_or_else(|| ExHookError::NotFound(name.to_owned()))
    }

    /// Update a server only after the new transport and all hook specs are ready.
    pub async fn update_server(
        &self,
        name: &str,
        mut config: ExHookServerConfig,
    ) -> Result<ExHookServerView, ExHookError> {
        let entry = self.server(name)?;
        let previous = Arc::clone(&entry.generation.read());
        config.name = name.to_owned();
        let mut updated = ServerGeneration::new(config)?;
        self.discover(&mut updated).await?;
        self.replace_generation(&entry, &previous, updated).await
    }

    /// Unregister an external server and send best-effort OnProviderUnloaded.
    pub async fn unregister_server(&self, name: &str) -> Result<(), ExHookError> {
        let generation = {
            let _mutation = self.mutation.lock();
            let Some((_, entry)) = self.servers.remove(name) else {
                return Err(ExHookError::NotFound(name.to_owned()));
            };
            self.publish_chains();
            let generation = Arc::clone(&entry.generation.read());
            generation
        };
        if generation.config.enable {
            self.unload(&generation).await;
        }
        Ok(())
    }

    /// Enable or disable an external ExHook server by name.
    pub async fn set_server_enabled(
        &self,
        name: &str,
        enable: bool,
    ) -> Result<ExHookServerView, ExHookError> {
        let entry = self.server(name)?;
        let previous = Arc::clone(&entry.generation.read());
        let mut updated = (*previous).clone();
        updated.config.enable = enable;
        if let Err(err) = self.discover(&mut updated).await {
            let _mutation = self.mutation.lock();
            self.verify_current(&entry, &previous)?;
            entry.set_status(format!("error: {err}"));
            return Err(err);
        }
        self.replace_generation(&entry, &previous, updated).await
    }

    fn verify_current(
        &self,
        entry: &Arc<RemoteServerEntry>,
        previous: &Arc<ServerGeneration>,
    ) -> Result<(), ExHookError> {
        let name = &previous.config.name;
        if !Arc::ptr_eq(&self.server(name)?, entry) {
            return Err(ExHookError::NotFound(name.clone()));
        }
        if !Arc::ptr_eq(&entry.generation.read(), previous) {
            return Err(ExHookError::InvalidHook(format!(
                "server '{name}' changed during update"
            )));
        }
        Ok(())
    }

    async fn replace_generation(
        &self,
        entry: &Arc<RemoteServerEntry>,
        previous: &Arc<ServerGeneration>,
        updated: ServerGeneration,
    ) -> Result<ExHookServerView, ExHookError> {
        let enabled = updated.config.enable;
        let view = {
            let _mutation = self.mutation.lock();
            self.verify_current(entry, previous)?;
            {
                let mut current = entry.generation.write();
                let cfg = &updated.config;
                entry
                    .breaker
                    .reconfigure(cfg.failure_threshold, cfg.reset_timeout_ms);
                entry.set_status(if enabled { "connected" } else { "stopped" }.into());
                *current = Arc::new(updated);
            }
            self.publish_chains();
            server_to_view(entry)
        };
        if previous.config.enable && !enabled {
            self.unload(previous).await;
        }
        Ok(view)
    }

    async fn unload(&self, generation: &ServerGeneration) {
        if let Err(err) = self
            .call_provider_unloaded(&generation.transport, &generation.config)
            .await
        {
            tracing::warn!(server = %generation.config.name, error = %err, "ExHook OnProviderUnloaded failed");
        }
    }

    /// Reorder server priority with `front`, `rear`, `before:<target>`, or `after:<target>`.
    pub fn move_server(&self, name: &str, position: &str) -> Result<ExHookServerView, ExHookError> {
        let _mutation = self.mutation.lock();
        let target = self.server(name)?;
        let priorities = self
            .servers
            .iter()
            .map(|srv| srv.generation.read().config.priority);
        let new_prio = match position {
            "front" => priorities.max().unwrap().saturating_add(10),
            "rear" => priorities.min().unwrap().saturating_sub(10),
            p if p.starts_with("before:") => self
                .server(&p[7..])?
                .generation
                .read()
                .config
                .priority
                .saturating_add(1),
            p if p.starts_with("after:") => self
                .server(&p[6..])?
                .generation
                .read()
                .config
                .priority
                .saturating_sub(1),
            other => return Err(ExHookError::InvalidPosition(other.to_owned())),
        };
        Arc::make_mut(&mut target.generation.write())
            .config
            .priority = new_prio;
        self.publish_chains();
        Ok(server_to_view(&target))
    }
}
