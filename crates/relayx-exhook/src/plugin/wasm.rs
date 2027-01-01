//! Fuel-metered, memory-bounded WebAssembly plugin runtime powered by `wasmtime`.
//!
//! Safety & DoS invariants:
//! - Powered by Cranelift via `wasmtime` with `Config::consume_fuel(true)`, per-invocation
//!   `Store::set_fuel(manifest.max_fuel)`, and `StoreLimitsBuilder` linear-memory/table caps.
//! - Accepts BOTH WebAssembly Text (`.wat`) and compiled `.wasm` binary modules (including
//!   base64-encoded `.wasm` strings for JSON management APIs).
//! - Rejects disallowed host imports (zero WASI, zero filesystem, zero network) at install time.
//! - Zero `unsafe`, zero locks held across `.await`, and validated MQTT topic/payload mutations.

use super::sandbox::FuelExhausted;
use super::wasm_pool::DEFAULT_WASM_TIMEOUT_MS;
use super::{EmqxPlugin, PluginError, PluginManifest, PluginMetricsView};
use crate::types::{HookOutcome, HookPoint, HookRequest};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
#[cfg(feature = "wasm")]
use {
    super::compute_avg_exec_us,
    super::sandbox::EvalEffects,
    super::wasm_host::{decode_i64, register_host_functions, WasmHostState, ALLOWED_ENV_IMPORTS},
    super::wasm_pool::{
        shared_wasm_engine, DEFAULT_POOL_MAX_MEMORIES_PER_MODULE,
        DEFAULT_POOL_MAX_TABLES_PER_MODULE, DEFAULT_POOL_TABLE_ELEMENTS,
        MAX_ALLOWED_WASM_TIMEOUT_MS, WASM_EPOCH_TICK_MS,
    },
    dashmap::DashMap,
    std::sync::atomic::{AtomicU64, Ordering},
    std::time::Instant,
    wasmtime::{Engine, InstancePre, Linker, Module, Store, StoreLimitsBuilder, Trap},
};

pub use super::wasm_pool::wasm_pooling_enabled;

#[cfg(not(feature = "wasm"))]
mod disabled;
#[cfg(not(feature = "wasm"))]
pub use disabled::WasmPlugin;

/// Hard upper bound on Wasmtime fuel per invocation.
pub const MAX_ALLOWED_WASM_FUEL: u64 = 10_000_000;

fn default_wasm_timeout_ms() -> u64 {
    DEFAULT_WASM_TIMEOUT_MS
}

/// Default per-invocation linear memory ceiling for WebAssembly plugins (4 MiB).
pub const DEFAULT_MAX_WASM_MEMORY_BYTES: usize = 4 * 1024 * 1024;

/// Hard upper bound on configurable WebAssembly linear memory (16 MiB).
pub const MAX_ALLOWED_WASM_MEMORY_BYTES: usize = 16 * 1024 * 1024;

/// Hard upper bound on `.wat` or base64 `.wasm` plugin source size (2 MiB).
pub const MAX_WASM_SOURCE_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum number of persistent KV state keys retained per [`WasmPlugin`].
pub const DEFAULT_MAX_STATE_KEYS: usize = 1_024;

/// Default maximum byte length of a single KV state value (4 KiB).
pub const DEFAULT_MAX_VALUE_BYTES: usize = 4_096;

/// Hard upper bound on `WasmProgram::max_state_keys` to prevent unbounded state allocation.
pub const MAX_ALLOWED_STATE_KEYS: usize = 100_000;

/// Hard upper bound on `WasmProgram::max_value_bytes` (1 MiB).
pub const MAX_ALLOWED_VALUE_BYTES: usize = 1_048_576;

#[cfg(feature = "wasm")]
const WASM_MAGIC: &[u8; 4] = b"\0asm";

/// Serializable WebAssembly plugin program definition (`.wat` text or base64 `.wasm` binary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WasmProgram {
    /// WebAssembly Text (`.wat`) module source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wat: Option<String>,
    /// Base64-encoded compiled `.wasm` binary module.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_b64: Option<String>,
    /// Maximum linear memory permitted per invocation in bytes (default 4 MiB).
    pub max_memory_bytes: usize,
    /// Wall-clock execution budget in milliseconds, enforced at epoch boundaries.
    #[serde(default = "default_wasm_timeout_ms")]
    pub max_execution_ms: u64,
    /// Maximum number of persistent KV keys permitted per plugin instance.
    pub max_state_keys: usize,
    /// Maximum byte length of values stored in KV state or user properties.
    pub max_value_bytes: usize,
}

impl Default for WasmProgram {
    fn default() -> Self {
        Self {
            wat: None,
            wasm_b64: None,
            max_memory_bytes: DEFAULT_MAX_WASM_MEMORY_BYTES,
            max_execution_ms: default_wasm_timeout_ms(),
            max_state_keys: DEFAULT_MAX_STATE_KEYS,
            max_value_bytes: DEFAULT_MAX_VALUE_BYTES,
        }
    }
}

impl WasmProgram {
    /// Construct a [`WasmProgram`] from WebAssembly Text (`.wat`) source.
    pub fn from_wat(wat: impl Into<String>) -> Self {
        Self {
            wat: Some(wat.into()),
            ..Self::default()
        }
    }

    /// Construct a [`WasmProgram`] from raw `.wasm` binary bytes.
    pub fn from_wasm_bytes(bytes: &[u8]) -> Self {
        Self {
            wasm_b64: Some(BASE64.encode(bytes)),
            ..Self::default()
        }
    }
}

#[cfg(feature = "wasm")]
impl WasmProgram {
    /// Parse a management API source string containing either `.wat` text or base64 `.wasm`.
    pub fn from_source(source: &str) -> Result<Self, PluginError> {
        if source.len() > MAX_WASM_SOURCE_BYTES {
            return Err(PluginError::InvalidManifest(format!(
                "WebAssembly plugin source ({} bytes) exceeds limit {} bytes",
                source.len(),
                MAX_WASM_SOURCE_BYTES
            )));
        }
        let trimmed = source.trim();
        if trimmed.is_empty() {
            return Err(PluginError::InvalidManifest(
                "WebAssembly plugin source cannot be empty".into(),
            ));
        }
        if trimmed.starts_with('(') || trimmed.starts_with(";;") {
            // Validate WAT syntax immediately so malformed WAT fails fast with a clear error.
            let _ = wat::parse_str(trimmed).map_err(|e| {
                PluginError::InvalidManifest(format!("invalid WAT WebAssembly source: {}", e))
            })?;
            return Ok(Self::from_wat(trimmed));
        }
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(decoded) = BASE64.decode(&compact) {
            if decoded.starts_with(WASM_MAGIC) {
                return Ok(Self {
                    wasm_b64: Some(compact),
                    ..Self::default()
                });
            }
        }
        Err(PluginError::InvalidManifest(
            "invalid WebAssembly plugin source: expected WAT '(module ...)' or base64-encoded .wasm binary"
                .into(),
        ))
    }

    pub(super) fn store_limits(&self) -> wasmtime::StoreLimits {
        StoreLimitsBuilder::new()
            .memory_size(self.max_memory_bytes)
            .memories(DEFAULT_POOL_MAX_MEMORIES_PER_MODULE as usize)
            .tables(DEFAULT_POOL_MAX_TABLES_PER_MODULE as usize)
            .table_elements(DEFAULT_POOL_TABLE_ELEMENTS)
            .instances(2)
            .build()
    }

    /// Validate resource caps and resolve the WebAssembly binary module bytes.
    pub fn resolve_wasm_bytes(&self, max_fuel: u64) -> Result<Vec<u8>, PluginError> {
        super::validate_fuel(max_fuel)?;
        if !(1..=MAX_ALLOWED_WASM_TIMEOUT_MS).contains(&self.max_execution_ms) {
            return Err(PluginError::InvalidManifest(format!(
                "max_execution_ms must be in 1..={MAX_ALLOWED_WASM_TIMEOUT_MS}"
            )));
        }
        if self.max_memory_bytes == 0 || self.max_memory_bytes > MAX_ALLOWED_WASM_MEMORY_BYTES {
            return Err(PluginError::InvalidManifest(format!(
                "max_memory_bytes {} must be in 1..={}",
                self.max_memory_bytes, MAX_ALLOWED_WASM_MEMORY_BYTES
            )));
        }
        if self.max_state_keys > MAX_ALLOWED_STATE_KEYS {
            return Err(PluginError::InvalidManifest(format!(
                "max_state_keys {} exceeds limit {}",
                self.max_state_keys, MAX_ALLOWED_STATE_KEYS
            )));
        }
        if self.max_value_bytes > MAX_ALLOWED_VALUE_BYTES {
            return Err(PluginError::InvalidManifest(format!(
                "max_value_bytes {} exceeds limit {}",
                self.max_value_bytes, MAX_ALLOWED_VALUE_BYTES
            )));
        }

        match (&self.wat, &self.wasm_b64) {
            (Some(wat_src), None) => {
                if wat_src.len() > MAX_WASM_SOURCE_BYTES {
                    return Err(PluginError::InvalidManifest(format!(
                        "WAT source exceeds {} bytes",
                        MAX_WASM_SOURCE_BYTES
                    )));
                }
                wat::parse_str(wat_src)
                    .map_err(|e| PluginError::InvalidManifest(format!("invalid WAT source: {}", e)))
            }
            (None, Some(b64)) => {
                if b64.len() > MAX_WASM_SOURCE_BYTES {
                    return Err(PluginError::InvalidManifest(format!(
                        "base64 wasm exceeds {} bytes",
                        MAX_WASM_SOURCE_BYTES
                    )));
                }
                let compact: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
                let bytes = BASE64.decode(&compact).map_err(|e| {
                    PluginError::InvalidManifest(format!("invalid base64 wasm module: {}", e))
                })?;
                if !bytes.starts_with(WASM_MAGIC) {
                    return Err(PluginError::InvalidManifest(
                        "wasm_b64 does not contain a valid WebAssembly binary (missing \\0asm magic)"
                            .into(),
                    ));
                }
                Ok(bytes)
            }
            (Some(_), Some(_)) => Err(PluginError::InvalidManifest(
                "specify either 'wat' or 'wasm_b64', not both".into(),
            )),
            (None, None) => Err(PluginError::InvalidManifest(
                "WebAssembly program requires either 'wat' or 'wasm_b64'".into(),
            )),
        }
    }
}

/// Detailed report from a single [`WasmPlugin::evaluate`] execution.
#[derive(Debug, Clone)]
pub struct WasmEvalReport {
    /// Hook outcome emitted by the WebAssembly module.
    pub outcome: HookOutcome,
    /// Total Wasmtime fuel units consumed during execution.
    pub fuel_consumed: u64,
    /// Whether the WebAssembly module hit a non-fuel runtime trap (returning `Ignore`).
    pub trapped: bool,
}

#[cfg(feature = "wasm")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntrySignature {
    HookIdToCode,
    ZeroArgToCode,
    ZeroArgVoid,
}

/// Fuel-metered, memory-capped WebAssembly plugin implementing [`EmqxPlugin`].
#[cfg(feature = "wasm")]
pub struct WasmPlugin {
    manifest: PluginManifest,
    program: WasmProgram,
    engine: Engine,
    pooling_enabled: bool,
    instance_pre: InstancePre<WasmHostState>,
    entry_sig: EntrySignature,
    kv_state: Arc<DashMap<String, Vec<u8>>>,
    executions: AtomicU64,
    errors: AtomicU64,
    fuel_exhausted: AtomicU64,
    total_fuel_consumed: AtomicU64,
    total_exec_ns: AtomicU64,
}

#[cfg(feature = "wasm")]
impl WasmPlugin {
    /// Validate, compile, and construct a [`WasmPlugin`] from a [`WasmProgram`].
    pub fn new(manifest: PluginManifest, program: WasmProgram) -> Result<Self, PluginError> {
        let wasm_bytes = program.resolve_wasm_bytes(manifest.max_fuel)?;
        let shared = shared_wasm_engine()?;
        let engine = &shared.engine;
        let module = Module::new(engine, &wasm_bytes).map_err(|e| {
            PluginError::InvalidManifest(format!("WebAssembly compilation failed: {}", e))
        })?;
        validate_module_imports(&module)?;
        validate_initial_memory(&module, program.max_memory_bytes)?;
        let entry_sig = detect_entry_signature(&module)?;

        let mut linker = Linker::new(engine);
        register_host_functions(&mut linker)?;
        let instance_pre = linker.instantiate_pre(&module).map_err(|e| {
            PluginError::InvalidManifest(format!("WebAssembly import signature mismatch: {}", e))
        })?;

        Ok(Self {
            manifest,
            program,
            engine: engine.clone(),
            pooling_enabled: shared.pooling_enabled,
            instance_pre,
            entry_sig,
            kv_state: Arc::new(DashMap::new()),
            executions: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            fuel_exhausted: AtomicU64::new(0),
            total_fuel_consumed: AtomicU64::new(0),
            total_exec_ns: AtomicU64::new(0),
        })
    }

    /// Return whether the Wasmtime pooling instance allocator is active for this plugin.
    #[inline]
    pub fn is_pooling_enabled(&self) -> bool {
        self.pooling_enabled
    }

    /// Construct a [`WasmPlugin`] from `.wat` text or base64-encoded `.wasm` source.
    pub fn from_source(manifest: PluginManifest, source: &str) -> Result<Self, PluginError> {
        let program = WasmProgram::from_source(source)?;
        Self::new(manifest, program)
    }

    /// Construct a [`WasmPlugin`] directly from WebAssembly Text (`.wat`) source.
    pub fn from_wat(manifest: PluginManifest, wat: &str) -> Result<Self, PluginError> {
        Self::new(manifest, WasmProgram::from_wat(wat))
    }

    /// Construct a [`WasmPlugin`] directly from raw `.wasm` binary bytes.
    pub fn from_wasm_bytes(manifest: PluginManifest, bytes: &[u8]) -> Result<Self, PluginError> {
        Self::new(manifest, WasmProgram::from_wasm_bytes(bytes))
    }

    /// Read raw bytes for `key` from this plugin's bounded in-memory KV state.
    pub fn state_get(&self, key: &str) -> Option<Vec<u8>> {
        self.kv_state.get(key).map(|v| v.value().clone())
    }

    /// Read an integer counter for `key` from this plugin's bounded in-memory KV state.
    pub fn state_get_i64(&self, key: &str) -> Option<i64> {
        self.kv_state.get(key).map(|v| decode_i64(v.value()))
    }

    /// Return the number of keys currently stored in this plugin's KV state.
    pub fn state_len(&self) -> usize {
        self.kv_state.len()
    }

    /// Clear all keys in this plugin's KV state.
    pub fn clear_state(&self) {
        self.kv_state.clear();
    }

    /// Execute the WebAssembly plugin synchronously under strict Wasmtime fuel and memory limits.
    pub fn evaluate(
        &self,
        hook: HookPoint,
        req: &HookRequest,
    ) -> Result<WasmEvalReport, FuelExhausted> {
        self.evaluate_shared(hook, Arc::new(req.clone()))
    }

    /// Evaluate a shared request without cloning the message or its payload.
    pub fn evaluate_shared(
        &self,
        hook: HookPoint,
        req: Arc<HookRequest>,
    ) -> Result<WasmEvalReport, FuelExhausted> {
        let started = Instant::now();
        let result = self.run_wasm_invocation(hook, req);
        let elapsed_ns = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;

        self.executions.fetch_add(1, Ordering::Relaxed);
        self.total_exec_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
        match &result {
            Ok(report) => {
                if report.trapped {
                    self.errors.fetch_add(1, Ordering::Relaxed);
                }
                self.total_fuel_consumed
                    .fetch_add(report.fuel_consumed, Ordering::Relaxed);
            }
            Err(exhausted) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
                self.fuel_exhausted.fetch_add(1, Ordering::Relaxed);
                self.total_fuel_consumed
                    .fetch_add(exhausted.consumed, Ordering::Relaxed);
            }
        }
        result
    }

    fn run_wasm_invocation(
        &self,
        hook: HookPoint,
        req: Arc<HookRequest>,
    ) -> Result<WasmEvalReport, FuelExhausted> {
        let host_state = WasmHostState {
            limits: self.program.store_limits(),
            req,
            effects: EvalEffects::default(),
            kv_state: Arc::clone(&self.kv_state),
            max_state_keys: self.program.max_state_keys,
            max_value_bytes: self.program.max_value_bytes,
        };

        let mut store = Store::new(&self.engine, host_state);
        store.limiter(|s| &mut s.limits);
        let limit = self.manifest.max_fuel;
        store.set_fuel(limit).expect("fuel metering is enabled");
        store.epoch_deadline_trap();
        // One extra tick accounts for the phase of the shared ticker at entry.
        store.set_epoch_deadline(
            self.program
                .max_execution_ms
                .div_ceil(WASM_EPOCH_TICK_MS)
                .max(1)
                .saturating_add(1),
        );

        let instance = match self.instance_pre.instantiate(&mut store) {
            Ok(inst) => inst,
            Err(err) => return handle_wasm_error(err, &store, limit),
        };

        let call_res = match self.entry_sig {
            EntrySignature::HookIdToCode => instance
                .get_typed_func::<i32, i32>(&mut store, "on_hook")
                .and_then(|f| f.call(&mut store, hook_point_id(hook))),
            EntrySignature::ZeroArgToCode => instance
                .get_typed_func::<(), i32>(&mut store, "on_hook")
                .and_then(|f| f.call(&mut store, ())),
            EntrySignature::ZeroArgVoid => instance
                .get_typed_func::<(), ()>(&mut store, "on_hook")
                .and_then(|f| f.call(&mut store, ()))
                .map(|()| 0),
        };

        let ret_code = match call_res {
            Ok(code) => code,
            Err(err) => return handle_wasm_error(err, &store, limit),
        };

        let remaining = store.get_fuel().expect("fuel metering is enabled");
        let fuel_consumed = limit.saturating_sub(remaining);
        let mut effects = store.into_data().effects;
        apply_return_code(ret_code, &mut effects);

        Ok(WasmEvalReport {
            outcome: effects.into_outcome(),
            fuel_consumed,
            trapped: false,
        })
    }
}

#[cfg(feature = "wasm")]
#[async_trait]
impl EmqxPlugin for WasmPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    async fn on_hook(&self, hook: HookPoint, req: &HookRequest) -> HookOutcome {
        self.on_hook_shared(hook, &Arc::new(req.clone())).await
    }

    async fn on_hook_shared(&self, hook: HookPoint, req: &Arc<HookRequest>) -> HookOutcome {
        match self.evaluate_shared(hook, Arc::clone(req)) {
            Ok(report) => report.outcome,
            Err(exhausted) => {
                tracing::warn!(
                    plugin = %self.manifest.name,
                    hook = %hook,
                    consumed = exhausted.consumed,
                    limit = exhausted.limit,
                    "WebAssembly plugin exceeded fuel budget; returning Ignore"
                );
                HookOutcome::Ignore
            }
        }
    }

    fn metrics(&self) -> PluginMetricsView {
        let executions = self.executions.load(Ordering::Relaxed);
        let total_exec_ns = self.total_exec_ns.load(Ordering::Relaxed);
        PluginMetricsView {
            executions,
            errors: self.errors.load(Ordering::Relaxed),
            fuel_exhausted: self.fuel_exhausted.load(Ordering::Relaxed),
            total_fuel_consumed: self.total_fuel_consumed.load(Ordering::Relaxed),
            avg_exec_us: compute_avg_exec_us(total_exec_ns, executions),
            pooling_enabled: self.pooling_enabled,
        }
    }
}

/// Backward-compatible alias for [`WasmPlugin`].
pub type VmPlugin = WasmPlugin;

/// Backward-compatible alias for [`WasmProgram`].
pub type VmProgram = WasmProgram;

/// Backward-compatible alias for [`WasmEvalReport`].
pub type VmEvalReport = WasmEvalReport;

#[cfg(feature = "wasm")]
fn validate_module_imports(module: &Module) -> Result<(), PluginError> {
    for imp in module.imports() {
        if imp.module() != "env" || !ALLOWED_ENV_IMPORTS.contains(&imp.name()) {
            return Err(PluginError::InvalidManifest(format!(
                "disallowed WebAssembly import '{}::{}'",
                imp.module(),
                imp.name()
            )));
        }
    }
    Ok(())
}

#[cfg(feature = "wasm")]
fn validate_initial_memory(module: &Module, max_memory_bytes: usize) -> Result<(), PluginError> {
    for ext in module.exports() {
        if let Some(mem_ty) = ext.ty().memory() {
            let min_bytes = mem_ty.minimum().saturating_mul(65_536);
            if min_bytes > max_memory_bytes as u64 {
                return Err(PluginError::InvalidManifest(format!(
                    "WebAssembly exported memory minimum ({} bytes) exceeds limit ({} bytes)",
                    min_bytes, max_memory_bytes
                )));
            }
        }
    }
    Ok(())
}

#[cfg(feature = "wasm")]
fn detect_entry_signature(module: &Module) -> Result<EntrySignature, PluginError> {
    let Some(ext) = module.get_export("on_hook") else {
        return Err(PluginError::InvalidManifest(
            "WebAssembly module must export function 'on_hook'".into(),
        ));
    };
    let Some(ft) = ext.func() else {
        return Err(PluginError::InvalidManifest(
            "WebAssembly export 'on_hook' must be a function".into(),
        ));
    };
    let params: Vec<_> = ft.params().collect();
    let results: Vec<_> = ft.results().collect();
    match (params.as_slice(), results.as_slice()) {
        ([wasmtime::ValType::I32], [wasmtime::ValType::I32]) => Ok(EntrySignature::HookIdToCode),
        ([], [wasmtime::ValType::I32]) => Ok(EntrySignature::ZeroArgToCode),
        ([], []) => Ok(EntrySignature::ZeroArgVoid),
        _ => Err(PluginError::InvalidManifest(
            "WebAssembly 'on_hook' must have signature (i32) -> i32, () -> i32, or () -> ()".into(),
        )),
    }
}

#[cfg(feature = "wasm")]
fn handle_wasm_error(
    err: wasmtime::Error,
    store: &Store<WasmHostState>,
    limit: u64,
) -> Result<WasmEvalReport, FuelExhausted> {
    match err.downcast_ref::<Trap>() {
        Some(Trap::OutOfFuel) => {
            return Err(FuelExhausted {
                consumed: limit,
                limit,
            })
        }
        Some(Trap::Interrupt) => tracing::warn!("WebAssembly plugin execution timed out"),
        _ => tracing::warn!(error = %err, "WebAssembly plugin trapped during execution"),
    }
    let remaining = store.get_fuel().expect("fuel metering is enabled");
    Ok(WasmEvalReport {
        outcome: HookOutcome::Ignore,
        fuel_consumed: limit.saturating_sub(remaining),
        trapped: true,
    })
}

#[cfg(feature = "wasm")]
fn apply_return_code(code: i32, effects: &mut EvalEffects) {
    match code {
        1 => {
            effects.bool_decision = Some(true);
            effects.stopped = true;
        }
        2 => {
            effects.bool_decision = Some(false);
            effects.stopped = true;
        }
        3 => {
            effects.dropped = true;
            effects.stopped = true;
        }
        4 => {
            effects.stopped = true;
        }
        _ => {}
    }
}

#[cfg(feature = "wasm")]
fn hook_point_id(hook: HookPoint) -> i32 {
    hook as i32
}
