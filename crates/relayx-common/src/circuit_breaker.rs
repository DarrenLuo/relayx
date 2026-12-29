//! Lock-free-across-await Circuit Breaker (`Closed` -> `Open` -> `HalfOpen` -> `Closed`).
//!
//! Provides a single audited implementation shared by Data Bridges, ExHook servers,
//! and AI Completion providers with cancellation-safe RAII half-open probe guards.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// Configuration for [`CircuitBreaker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CircuitBreakerConfig {
    /// Enable circuit breaker protection (when `false`, all requests are allowed).
    pub enabled: bool,
    /// Consecutive failures required to trip from [`CircuitState::Closed`] to [`CircuitState::Open`].
    pub failure_threshold: u32,
    /// Cooldown duration in milliseconds before transitioning from `Open` to `HalfOpen`.
    pub reset_timeout_ms: u64,
    /// Maximum concurrent probe requests admitted while [`CircuitState::HalfOpen`].
    pub half_open_max_probes: u32,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            failure_threshold: 5,
            reset_timeout_ms: 30_000,
            half_open_max_probes: 1,
        }
    }
}

/// Lifecycle state of a [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitState {
    /// Normal operation; requests flow through freely.
    Closed,
    /// Tripped after repeated failures; requests fail fast until cooldown expires.
    Open,
    /// Cooldown elapsed; bounded probe requests test downstream recovery.
    HalfOpen,
}

impl CircuitState {
    /// Return a stable lowercase label suitable for metrics and REST responses.
    #[inline]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }
}

/// Point-in-time snapshot of [`CircuitBreaker`] state and counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerMetrics {
    /// Current breaker state.
    pub state: CircuitState,
    /// Current consecutive failure streak while closed.
    pub consecutive_failures: u32,
    /// Number of half-open probes currently in flight.
    pub half_open_in_flight: u32,
    /// Consecutive successful probes completed in the current half-open window.
    pub half_open_successes: u32,
    /// Lifetime count of transitions into [`CircuitState::Open`].
    pub trip_count: u64,
}

struct Inner {
    state: CircuitState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    half_open_gen: u64,
    half_open_in_flight: u32,
    half_open_successes: u32,
    trip_count: u64,
}

/// Cancellation-safe RAII permit returned by [`CircuitBreaker::try_acquire`].
///
/// If a half-open probe future is dropped or cancelled before calling
/// [`HalfOpenProbeGuard::record_success`] or [`HalfOpenProbeGuard::record_failure`],
/// dropping this guard automatically releases the in-flight probe slot so recovery
/// is never permanently wedged.
#[must_use = "call record_success() or record_failure() on the probe guard"]
pub struct HalfOpenProbeGuard<'a> {
    breaker: &'a CircuitBreaker,
    half_open_gen: Option<u64>,
    settled: bool,
}

impl HalfOpenProbeGuard<'_> {
    /// Returns `true` when this permit represents a gated half-open recovery probe.
    #[inline]
    pub fn is_half_open_probe(&self) -> bool {
        self.half_open_gen.is_some()
    }

    fn is_current(&self, inner: &Inner) -> bool {
        self.half_open_gen == (inner.state == CircuitState::HalfOpen).then_some(inner.half_open_gen)
    }

    /// Record a successful downstream operation and consume this guard.
    pub fn record_success(mut self) {
        self.settled = true;
        self.breaker.complete_success(Some(&self));
    }

    /// Record a failed downstream operation and consume this guard.
    pub fn record_failure(mut self) {
        self.settled = true;
        self.breaker.complete_failure(Some(&self));
    }
}

impl Drop for HalfOpenProbeGuard<'_> {
    fn drop(&mut self) {
        if self.is_half_open_probe() && !self.settled {
            let mut guard = self.breaker.inner.lock();
            if self.is_current(&guard) {
                guard.half_open_in_flight = guard.half_open_in_flight.saturating_sub(1);
            }
        }
    }
}

/// Thread-safe circuit breaker whose internal mutex is never held across `.await`.
pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    inner: Mutex<Inner>,
}

impl CircuitBreaker {
    /// Create a new [`CircuitBreaker`] initialized in [`CircuitState::Closed`].
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            inner: Mutex::new(Inner {
                state: CircuitState::Closed,
                consecutive_failures: 0,
                opened_at: None,
                half_open_gen: 0,
                half_open_in_flight: 0,
                half_open_successes: 0,
                trip_count: 0,
            }),
        }
    }

    /// Borrow the breaker configuration.
    #[inline]
    pub fn config(&self) -> &CircuitBreakerConfig {
        &self.config
    }

    /// Attempt to admit a request, returning an RAII [`HalfOpenProbeGuard`] on success.
    ///
    /// Returns `None` while the circuit is open or all half-open probe slots are busy.
    pub fn try_acquire(&self) -> Option<HalfOpenProbeGuard<'_>> {
        if !self.config.enabled {
            return Some(HalfOpenProbeGuard {
                breaker: self,
                half_open_gen: None,
                settled: false,
            });
        }

        let mut guard = self.inner.lock();
        self.maybe_promote_open_to_half_open(&mut guard);

        match guard.state {
            CircuitState::Closed => Some(HalfOpenProbeGuard {
                breaker: self,
                half_open_gen: None,
                settled: false,
            }),
            CircuitState::Open => None,
            CircuitState::HalfOpen => {
                let max_probes = self.config.half_open_max_probes.max(1);
                if guard.half_open_in_flight < max_probes {
                    guard.half_open_in_flight += 1;
                    Some(HalfOpenProbeGuard {
                        breaker: self,
                        half_open_gen: Some(guard.half_open_gen),
                        settled: false,
                    })
                } else {
                    None
                }
            }
        }
    }

    /// Check whether a request is allowed to proceed without taking an RAII guard.
    ///
    /// Prefer [`Self::try_acquire`] for async call sites that can be cancelled mid-flight.
    pub fn allow_request(&self) -> bool {
        let Some(mut permit) = self.try_acquire() else {
            return false;
        };
        // Caller will explicitly invoke `record_success()` / `record_failure()`.
        permit.settled = true;
        true
    }

    /// Record a successful operation (pairs with [`Self::allow_request`]).
    pub fn record_success(&self) {
        self.complete_success(None);
    }

    /// Record a failed operation (pairs with [`Self::allow_request`]).
    pub fn record_failure(&self) {
        self.complete_failure(None);
    }

    fn complete_success(&self, permit: Option<&HalfOpenProbeGuard<'_>>) {
        if !self.config.enabled {
            return;
        }
        let mut guard = self.inner.lock();
        if permit.is_some_and(|p| !p.is_current(&guard)) {
            return;
        }
        match guard.state {
            CircuitState::Closed => {
                guard.consecutive_failures = 0;
            }
            CircuitState::HalfOpen => {
                guard.half_open_in_flight = guard.half_open_in_flight.saturating_sub(1);
                guard.half_open_successes += 1;
                if guard.half_open_successes >= self.config.half_open_max_probes.max(1) {
                    reset_inner_closed(&mut guard);
                }
            }
            CircuitState::Open => {}
        }
    }

    fn complete_failure(&self, permit: Option<&HalfOpenProbeGuard<'_>>) {
        if !self.config.enabled {
            return;
        }
        let mut guard = self.inner.lock();
        if permit.is_some_and(|p| !p.is_current(&guard)) {
            return;
        }
        match guard.state {
            CircuitState::Closed => {
                guard.consecutive_failures += 1;
                if guard.consecutive_failures >= self.config.failure_threshold.max(1) {
                    trip_inner_open(&mut guard);
                }
            }
            CircuitState::HalfOpen => trip_inner_open(&mut guard),
            CircuitState::Open => {
                guard.opened_at = Some(Instant::now());
            }
        }
    }

    /// Observe the current [`CircuitState`], promoting expired `Open` state to `HalfOpen`.
    pub fn state(&self) -> CircuitState {
        let mut guard = self.inner.lock();
        self.maybe_promote_open_to_half_open(&mut guard);
        guard.state
    }

    /// Return the cumulative number of times this breaker has tripped to `Open`.
    pub fn trip_count(&self) -> u64 {
        self.inner.lock().trip_count
    }

    /// Capture a consistent [`CircuitBreakerMetrics`] snapshot.
    pub fn metrics(&self) -> CircuitBreakerMetrics {
        let mut guard = self.inner.lock();
        self.maybe_promote_open_to_half_open(&mut guard);
        CircuitBreakerMetrics {
            state: guard.state,
            consecutive_failures: guard.consecutive_failures,
            half_open_in_flight: guard.half_open_in_flight,
            half_open_successes: guard.half_open_successes,
            trip_count: guard.trip_count,
        }
    }

    /// Reset the breaker immediately to [`CircuitState::Closed`].
    pub fn reset(&self) {
        let mut guard = self.inner.lock();
        reset_inner_closed(&mut guard);
    }

    fn maybe_promote_open_to_half_open(&self, guard: &mut Inner) {
        if guard.state == CircuitState::Open {
            let cooldown = Duration::from_millis(self.config.reset_timeout_ms);
            if guard.opened_at.is_some_and(|t| t.elapsed() >= cooldown) {
                guard.state = CircuitState::HalfOpen;
                guard.half_open_gen += 1;
                guard.half_open_in_flight = 0;
                guard.half_open_successes = 0;
            }
        }
    }
}

fn reset_inner_closed(guard: &mut Inner) {
    guard.state = CircuitState::Closed;
    guard.consecutive_failures = 0;
    guard.opened_at = None;
    guard.half_open_in_flight = 0;
    guard.half_open_successes = 0;
}

fn trip_inner_open(guard: &mut Inner) {
    guard.state = CircuitState::Open;
    guard.opened_at = Some(Instant::now());
    guard.half_open_in_flight = 0;
    guard.half_open_successes = 0;
    guard.trip_count += 1;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn two_probe_breaker() -> CircuitBreaker {
        CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 1,
            reset_timeout_ms: 0,
            half_open_max_probes: 2,
            ..Default::default()
        })
    }

    fn check_stale_probe(settle: impl FnOnce(HalfOpenProbeGuard<'_>)) {
        let cb = two_probe_breaker();
        cb.record_failure();
        let stale = cb.try_acquire().unwrap();
        cb.try_acquire().unwrap().record_failure();

        let active = cb.try_acquire().unwrap();
        cb.try_acquire().unwrap().record_success();
        let before = cb.metrics();
        assert_eq!(before.state, CircuitState::HalfOpen);
        assert_eq!(before.half_open_in_flight, 1);
        assert_eq!(before.half_open_successes, 1);
        settle(stale);
        assert_eq!(cb.metrics(), before);
        active.record_success();
        assert_eq!(cb.state(), CircuitState::Closed);
    }

    #[test]
    fn stale_probe_drop_preserves_current_slot() {
        check_stale_probe(|probe| drop(probe));
    }

    #[test]
    fn stale_probe_success_cannot_close_new_cycle() {
        check_stale_probe(|probe| probe.record_success());
    }

    #[test]
    fn stale_probe_failure_cannot_trip_new_cycle() {
        check_stale_probe(|probe| probe.record_failure());
    }

    #[test]
    fn stale_probe_failure_does_not_restart_cooldown() {
        let cb = two_probe_breaker();
        cb.record_failure();
        let stale = cb.try_acquire().unwrap();
        cb.try_acquire().unwrap().record_failure();
        let opened = Instant::now() - Duration::from_secs(1);
        cb.inner.lock().opened_at = Some(opened);
        stale.record_failure();
        assert_eq!(cb.inner.lock().opened_at, Some(opened));
    }

    #[test]
    fn direct_callers_can_trip_and_recover() {
        let cb = two_probe_breaker();
        assert!(cb.allow_request());
        cb.record_failure();
        assert!(cb.allow_request());
        cb.record_failure();
        assert_eq!(cb.trip_count(), 2);
        assert!(cb.allow_request());
        assert!(cb.allow_request());
        assert!(!cb.allow_request());
        cb.record_success();
        cb.record_success();
        assert_eq!(cb.state(), CircuitState::Closed);
    }

    #[test]
    fn test_trip_half_open_single_probe_and_cancellation_release() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 2,
            reset_timeout_ms: 15,
            half_open_max_probes: 1,
        });

        cb.try_acquire().expect("p1").record_failure();
        assert_eq!(cb.state(), CircuitState::Closed);
        cb.try_acquire().expect("p2").record_failure();
        assert_eq!(cb.state(), CircuitState::Open);
        assert_eq!(cb.trip_count(), 1);
        assert!(cb.try_acquire().is_none());

        std::thread::sleep(Duration::from_millis(25));
        // Only a single half-open probe is admitted; concurrent callers are rejected.
        let probe = cb.try_acquire().expect("single half-open probe");
        assert!(probe.is_half_open_probe());
        assert!(cb.try_acquire().is_none());

        // Dropping/cancelling the probe releases the slot cleanly.
        drop(probe);
        let probe2 = cb.try_acquire().expect("slot freed after drop");
        probe2.record_success();
        assert_eq!(cb.state(), CircuitState::Closed);
        assert_eq!(cb.metrics().consecutive_failures, 0);
    }

    #[test]
    fn test_disabled_breaker_always_admits() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            enabled: false,
            failure_threshold: 1,
            reset_timeout_ms: 60_000,
            half_open_max_probes: 1,
        });
        for _ in 0..5 {
            cb.try_acquire().expect("admitted").record_failure();
        }
        assert_eq!(cb.state(), CircuitState::Closed);
        assert_eq!(cb.trip_count(), 0);
    }

    #[test]
    fn test_stale_closed_guard_ignored_during_half_open() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 1,
            reset_timeout_ms: 15,
            half_open_max_probes: 1,
        });

        let stale_ok = cb.try_acquire().expect("closed guard 1");
        let stale_err = cb.try_acquire().expect("closed guard 2");
        assert!(!stale_ok.is_half_open_probe());
        assert!(!stale_err.is_half_open_probe());

        cb.try_acquire().expect("trip").record_failure();
        assert_eq!(cb.state(), CircuitState::Open);
        std::thread::sleep(Duration::from_millis(25));
        assert_eq!(cb.state(), CircuitState::HalfOpen);

        // Neither stale Closed-era guard may prematurely close or re-trip HalfOpen.
        let active_probe = cb.try_acquire().expect("active half-open probe");
        stale_ok.record_success();
        assert_eq!(cb.state(), CircuitState::HalfOpen);
        assert_eq!(cb.metrics().half_open_in_flight, 1);
        assert_eq!(cb.metrics().half_open_successes, 0);

        stale_err.record_failure();
        assert_eq!(cb.state(), CircuitState::HalfOpen);
        assert_eq!(cb.trip_count(), 1);

        active_probe.record_success();
        assert_eq!(cb.state(), CircuitState::Closed);
    }
}
