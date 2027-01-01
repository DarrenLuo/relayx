//! Wasmtime pooling instance allocator configuration with automatic `OnDemand` fallback.
//!
//! Pre-maps a fixed slab of core instances, linear memories, and tables once at startup so every
//! `InstancePre::instantiate` call reuses warm OS memory slots without per-invocation
//! `VirtualAlloc`/`mmap` syscalls while retaining clean linear memory isolation.

#[cfg(feature = "wasm")]
use {
    super::wasm::MAX_ALLOWED_WASM_MEMORY_BYTES,
    super::PluginError,
    std::sync::OnceLock,
    std::time::Duration,
    wasmtime::{Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig},
};

/// Pooling is unavailable without the WebAssembly runtime.
#[cfg(not(feature = "wasm"))]
pub fn wasm_pooling_enabled() -> bool {
    false
}

/// Default maximum concurrent core WebAssembly instances in the pooling allocator.
pub const DEFAULT_POOL_MAX_CORE_INSTANCES: u32 = 128;

/// Default maximum concurrent WebAssembly linear memories in the pooling allocator.
pub const DEFAULT_POOL_MAX_MEMORIES: u32 = 128;

/// Default maximum concurrent WebAssembly tables across all pooled instances.
pub const DEFAULT_POOL_MAX_TABLES: u32 = 512;

/// Default maximum linear memories permitted per WebAssembly plugin module.
pub const DEFAULT_POOL_MAX_MEMORIES_PER_MODULE: u32 = 1;

/// Default maximum tables permitted per WebAssembly plugin module.
pub const DEFAULT_POOL_MAX_TABLES_PER_MODULE: u32 = 4;

/// Linear memory bytes kept resident per warm slot for fast userspace zeroing on Linux (256 KiB).
pub const DEFAULT_POOL_KEEP_RESIDENT_BYTES: usize = 256 * 1024;

#[cfg(feature = "wasm")]
const DEFAULT_POOL_CORE_INSTANCE_BYTES: usize = 64 * 1024;
#[cfg(feature = "wasm")]
pub(super) const DEFAULT_POOL_TABLE_ELEMENTS: usize = 4_096;
#[cfg(feature = "wasm")]
const DEFAULT_POOL_WARM_SLOTS: u32 = 32;
#[cfg(feature = "wasm")]
const DEFAULT_POOL_TABLE_KEEP_RESIDENT_BYTES: usize = 16 * 1024;
#[cfg(feature = "wasm")]
const DEFAULT_POOL_GUARD_BYTES: u64 = 64 * 1024;

/// Interval between shared Wasmtime epoch ticks.
pub const WASM_EPOCH_TICK_MS: u64 = 10;
/// Default per-invocation execution timeout in milliseconds.
pub const DEFAULT_WASM_TIMEOUT_MS: u64 = 100;
/// Maximum permitted execution timeout in milliseconds.
pub const MAX_ALLOWED_WASM_TIMEOUT_MS: u64 = 1_000;

/// Process-wide shared Wasmtime engine paired with its active allocation mode.
#[cfg(feature = "wasm")]
pub(super) struct SharedWasmEngine {
    pub(super) engine: Engine,
    pub(super) pooling_enabled: bool,
}

#[cfg(feature = "wasm")]
static SHARED_ENGINE: OnceLock<Result<SharedWasmEngine, String>> = OnceLock::new();

/// Return the shared Wasmtime engine, initializing pooling allocation with graceful fallback.
#[cfg(feature = "wasm")]
pub(super) fn shared_wasm_engine() -> Result<&'static SharedWasmEngine, PluginError> {
    let res = SHARED_ENGINE.get_or_init(|| {
        let shared = init_engine_with_fallback(build_pooled_config())?;
        let engine = shared.engine.clone();
        std::thread::Builder::new()
            .name("relayx-wasm-epoch".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_millis(WASM_EPOCH_TICK_MS));
                engine.increment_epoch();
            })
            .map_err(|err| format!("failed to start Wasmtime epoch ticker: {err}"))?;
        Ok(shared)
    });
    res.as_ref()
        .map_err(|e| PluginError::InvalidManifest(format!("Wasmtime engine init failed: {}", e)))
}

/// Return whether the shared Wasmtime plugin runtime is actively using the pooling allocator.
#[cfg(feature = "wasm")]
pub fn wasm_pooling_enabled() -> bool {
    shared_wasm_engine()
        .map(|s| s.pooling_enabled)
        .unwrap_or(false)
}

/// Build the default fuel-metered Wasmtime [`Config`] backed by [`PoolingAllocationConfig`].
#[cfg(feature = "wasm")]
pub(super) fn build_pooled_config() -> Config {
    let mut pool = PoolingAllocationConfig::default();
    pool.total_component_instances(0)
        .total_core_instances(DEFAULT_POOL_MAX_CORE_INSTANCES)
        .total_memories(DEFAULT_POOL_MAX_MEMORIES)
        .max_memory_size(MAX_ALLOWED_WASM_MEMORY_BYTES)
        .total_tables(DEFAULT_POOL_MAX_TABLES)
        .max_memories_per_module(DEFAULT_POOL_MAX_MEMORIES_PER_MODULE)
        .max_tables_per_module(DEFAULT_POOL_MAX_TABLES_PER_MODULE)
        .max_core_instance_size(DEFAULT_POOL_CORE_INSTANCE_BYTES)
        .table_elements(DEFAULT_POOL_TABLE_ELEMENTS)
        .max_unused_warm_slots(DEFAULT_POOL_WARM_SLOTS)
        .linear_memory_keep_resident(DEFAULT_POOL_KEEP_RESIDENT_BYTES)
        .table_keep_resident(DEFAULT_POOL_TABLE_KEEP_RESIDENT_BYTES);

    let mut cfg = Config::new();
    cfg.consume_fuel(true);
    cfg.epoch_interruption(true);
    cfg.memory_reservation(MAX_ALLOWED_WASM_MEMORY_BYTES as u64);
    cfg.memory_reservation_for_growth(0);
    cfg.memory_guard_size(DEFAULT_POOL_GUARD_BYTES);
    cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    cfg
}

/// Build the fallback fuel-metered `OnDemand` Wasmtime [`Config`].
#[cfg(feature = "wasm")]
pub(super) fn build_on_demand_config() -> Config {
    let mut cfg = Config::new();
    cfg.consume_fuel(true);
    cfg.epoch_interruption(true);
    cfg.allocation_strategy(InstanceAllocationStrategy::OnDemand);
    cfg
}

/// Attempt to initialize a pooled Wasmtime engine, falling back to `OnDemand` if OS limits reject it.
#[cfg(feature = "wasm")]
pub(super) fn init_engine_with_fallback(pooled_cfg: Config) -> Result<SharedWasmEngine, String> {
    match Engine::new(&pooled_cfg) {
        Ok(engine) => {
            tracing::info!(
                instances = DEFAULT_POOL_MAX_CORE_INSTANCES,
                memories = DEFAULT_POOL_MAX_MEMORIES,
                max_memory_bytes = MAX_ALLOWED_WASM_MEMORY_BYTES,
                tables = DEFAULT_POOL_MAX_TABLES,
                "Wasmtime pooling allocator initialized"
            );
            Ok(SharedWasmEngine {
                engine,
                pooling_enabled: true,
            })
        }
        Err(pool_err) => {
            tracing::warn!(
                error = %pool_err,
                "Wasmtime pooling allocator unavailable; falling back to OnDemand allocation"
            );
            let engine = Engine::new(&build_on_demand_config()).map_err(|e| e.to_string())?;
            Ok(SharedWasmEngine {
                engine,
                pooling_enabled: false,
            })
        }
    }
}
