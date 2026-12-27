//! Per-server metrics counters and shared circuit-breaker adapter for `ExHookManager`.
//!
//! Delegates all `Closed -> Open -> HalfOpen -> Closed` state transitions and cancellation-safe
//! RAII half-open probe management to [`relayx_common::circuit_breaker::CircuitBreaker`].

use crate::types::{CircuitState, ExHookMetricsView, HookMetricsView};
use parking_lot::RwLock;
use relayx_common::circuit_breaker::{
    CircuitBreaker as CommonCircuitBreaker, CircuitBreakerConfig, CircuitState as CommonState,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Default)]
pub(super) struct AtomicMetrics {
    matched: AtomicU64,
    succeed: AtomicU64,
    failed: AtomicU64,
    timeouts: AtomicU64,
    circuit_rejected: AtomicU64,
    total_latency_us: AtomicU64,
    max_latency_us: AtomicU64,
    last_latency_us: AtomicU64,
    last_error: RwLock<Option<String>>,
}

impl AtomicMetrics {
    fn update_latency(&self, elapsed_us: u64) {
        self.total_latency_us
            .fetch_add(elapsed_us, Ordering::Relaxed);
        self.last_latency_us.store(elapsed_us, Ordering::Relaxed);
        let mut cur_max = self.max_latency_us.load(Ordering::Relaxed);
        while elapsed_us > cur_max {
            match self.max_latency_us.compare_exchange_weak(
                cur_max,
                elapsed_us,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(v) => cur_max = v,
            }
        }
    }

    pub(super) fn record_success(&self, elapsed_us: u64) {
        self.matched.fetch_add(1, Ordering::Relaxed);
        self.succeed.fetch_add(1, Ordering::Relaxed);
        self.update_latency(elapsed_us);
    }

    pub(super) fn record_failure(&self, elapsed_us: u64, is_timeout: bool, err_msg: &str) {
        self.matched.fetch_add(1, Ordering::Relaxed);
        self.failed.fetch_add(1, Ordering::Relaxed);
        if is_timeout {
            self.timeouts.fetch_add(1, Ordering::Relaxed);
        }
        self.update_latency(elapsed_us);
        *self.last_error.write() = Some(err_msg.to_string());
    }

    pub(super) fn record_circuit_rejected(&self) {
        self.matched.fetch_add(1, Ordering::Relaxed);
        self.failed.fetch_add(1, Ordering::Relaxed);
        self.circuit_rejected.fetch_add(1, Ordering::Relaxed);
        *self.last_error.write() = Some("circuit breaker open".to_string());
    }

    pub(super) fn snapshot(&self) -> HookMetricsView {
        let matched = self.matched.load(Ordering::Relaxed);
        let succeed = self.succeed.load(Ordering::Relaxed);
        let failed = self.failed.load(Ordering::Relaxed);
        let total_us = self.total_latency_us.load(Ordering::Relaxed);
        HookMetricsView {
            succeed,
            failed,
            matched,
            avg_latency_us: total_us.checked_div(matched).unwrap_or(0),
        }
    }

    pub(super) fn server_snapshot(
        &self,
        circuit_state: CircuitState,
        consecutive_failures: u32,
    ) -> ExHookMetricsView {
        let matched = self.matched.load(Ordering::Relaxed);
        let succeed = self.succeed.load(Ordering::Relaxed);
        let failed = self.failed.load(Ordering::Relaxed);
        let timeouts = self.timeouts.load(Ordering::Relaxed);
        let circuit_rejected = self.circuit_rejected.load(Ordering::Relaxed);
        let total_us = self.total_latency_us.load(Ordering::Relaxed);
        let completed = succeed + failed.saturating_sub(circuit_rejected);
        ExHookMetricsView {
            succeed,
            failed,
            timeouts,
            circuit_rejected,
            matched,
            avg_latency_us: total_us.checked_div(completed).unwrap_or(0),
            max_latency_us: self.max_latency_us.load(Ordering::Relaxed),
            last_latency_us: self.last_latency_us.load(Ordering::Relaxed),
            consecutive_failures,
            circuit_state,
            last_error: self.last_error.read().clone(),
        }
    }
}

pub(super) fn map_circuit_state(st: CommonState) -> CircuitState {
    match st {
        CommonState::Closed => CircuitState::Closed,
        CommonState::Open => CircuitState::Open,
        CommonState::HalfOpen => CircuitState::HalfOpen,
    }
}

fn build_common_breaker(
    failure_threshold: u32,
    reset_timeout_ms: u64,
) -> Arc<CommonCircuitBreaker> {
    Arc::new(CommonCircuitBreaker::new(CircuitBreakerConfig {
        enabled: failure_threshold > 0,
        failure_threshold: failure_threshold.max(1),
        reset_timeout_ms: reset_timeout_ms.max(1),
        half_open_max_probes: 1,
    }))
}

/// Reconfigurable handle around [`relayx_common::circuit_breaker::CircuitBreaker`].
pub(super) struct ServerBreaker {
    inner: RwLock<Arc<CommonCircuitBreaker>>,
}

impl ServerBreaker {
    pub(super) fn new(failure_threshold: u32, reset_timeout_ms: u64) -> Self {
        Self {
            inner: RwLock::new(build_common_breaker(failure_threshold, reset_timeout_ms)),
        }
    }

    pub(super) fn current(&self) -> Arc<CommonCircuitBreaker> {
        Arc::clone(&self.inner.read())
    }

    pub(super) fn reconfigure(&self, failure_threshold: u32, reset_timeout_ms: u64) {
        *self.inner.write() = build_common_breaker(failure_threshold, reset_timeout_ms);
    }

    pub(super) fn snapshot_state(&self) -> (CircuitState, u32) {
        let m = self.current().metrics();
        (map_circuit_state(m.state), m.consecutive_failures)
    }

    pub(super) fn reset(&self) {
        self.current().reset();
    }
}
