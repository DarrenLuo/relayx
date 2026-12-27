//! Lock-safe Circuit Breaker (`Closed` -> `Open` -> `HalfOpen` -> `Closed`) for Data Bridges.
//!
//! Delegates directly to [`relayx_common::circuit_breaker`] so Data Bridges, ExHook servers,
//! and AI Completion providers share a single audited implementation.

pub use relayx_common::circuit_breaker::{
    CircuitBreaker, CircuitBreakerConfig, CircuitBreakerMetrics, CircuitState, HalfOpenProbeGuard,
};
