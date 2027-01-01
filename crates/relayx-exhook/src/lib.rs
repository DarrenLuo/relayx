//! EMQX-compatible Hook Engine (`emqx_hooks`), External Hook Server Manager (`emqx_exhook`),
//! and Safe In-Process Plugin Runtime (`emqx_plugins`).
//!
//! Features:
//! - All 14 EMQX v5 `HookPoint`s (`client.connect` .. `message.dropped`)
//! - Priority-ordered local, plugin, & external hook chains (`Continue`, `StopAndReturn`, `Ignore`)
//! - Zero-overhead O(1) atomic bitmask check (`has_hook`) for hot broker paths
//! - Per-server circuit breaker, per-hook timeouts, TLS/HTTPS support, metrics & priority reordering
//! - Remote HTTP/JSON + native HTTP/2 gRPC (`tonic` + `prost`) runner
//!   with automatic `OnProviderLoaded` / `OnProviderUnloaded` lifecycle RPCs and topic filter matching
//! - Safe zero-`unsafe` in-process plugin manager, declarative sandboxed script runtime,
//!   and fuel-metered WebAssembly (`wasmtime`) plugin sandbox.
//!
//! The default `full` feature enables `wasm` and `grpc`. Without them, configuration
//! types remain available and installing a Wasm plugin or registering a gRPC server
//! returns a feature error. HTTP hooks and sandboxed scripts remain available.

pub mod manager;
pub mod plugin;
pub mod topic;
pub mod types;

#[cfg(all(test, feature = "grpc"))]
mod grpc_tests;
#[cfg(test)]
mod tests;

pub use manager::{ExHookError, ExHookManager, HookCallback};
pub use plugin::{
    wasm_pooling_enabled, EmqxPlugin, FuelExhausted, MatchField, MatchOp, PluginError,
    PluginManager, PluginManifest, PluginMetricsView, PluginStatus, PluginView, RuleCondition,
    SandboxEvalReport, SandboxRule, SandboxScript, SandboxedScriptPlugin, ScriptAction,
    VmEvalReport, VmPlugin, VmProgram, WasmEvalReport, WasmPlugin, WasmProgram, DEFAULT_MAX_FUEL,
    DEFAULT_MAX_STATE_KEYS, DEFAULT_MAX_VALUE_BYTES, DEFAULT_MAX_WASM_MEMORY_BYTES,
    DEFAULT_POOL_KEEP_RESIDENT_BYTES, DEFAULT_POOL_MAX_CORE_INSTANCES, DEFAULT_POOL_MAX_MEMORIES,
    DEFAULT_POOL_MAX_MEMORIES_PER_MODULE, DEFAULT_POOL_MAX_TABLES,
    DEFAULT_POOL_MAX_TABLES_PER_MODULE, DEFAULT_WASM_TIMEOUT_MS, MAX_ALLOWED_STATE_KEYS,
    MAX_ALLOWED_VALUE_BYTES, MAX_ALLOWED_WASM_FUEL, MAX_ALLOWED_WASM_MEMORY_BYTES,
    MAX_ALLOWED_WASM_TIMEOUT_MS, MAX_WASM_SOURCE_BYTES, WASM_EPOCH_TICK_MS,
};
pub use topic::topic_matches_filter;
pub use types::{
    priority, CircuitState, ExHookMetricsView, ExHookProtocol, ExHookServerConfig,
    ExHookServerView, ExHookTlsConfig, FailedAction, HookAuthzAction, HookClientInfo, HookConnInfo,
    HookExecutionResult, HookMessage, HookMetricsView, HookOutcome, HookPoint, HookRequest,
    HookSpec, HookTopicFilter, HookValue, LoadedResponse, RegisteredHookView, RemoteHookResponse,
    RequestMeta,
};
