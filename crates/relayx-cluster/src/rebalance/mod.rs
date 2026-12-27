//! Automatic Cluster Connection Rebalance Coordinator (`emqx_rebalance` parity).
//!
//! Coordinates rate-limited connection and session migration from overloaded donor nodes to
//! newly joined Replicant nodes without causing reconnect storms (thundering herds):
//! - Computes deterministic transfer plans via [`compute_rebalance_plan`].
//! - Tracks active lifecycle phase (`Idle`, `Running`, `Completed`, `Stopped`) and atomic
//!   migration counters with zero locks held across `.await`.
//! - Paces connection eviction (`conn_evict_rate`) and session transfer (`sess_evict_rate`)
//!   smoothly and supports cooperative cancellation via [`RebalanceCoordinator::request_stop`].

pub mod planner;
#[cfg(test)]
mod tests;

pub use planner::{
    compute_rebalance_plan, NodeLoad, RebalanceConfig, RebalancePlan, RebalanceTransfer,
};

use crate::engine::ClusterEngine;
use crate::error::ClusterError;
use crate::protocol::{ClusterFrame, SessionTransfer};
use parking_lot::RwLock;
use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Execution phase of a [`RebalanceCoordinator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebalancePhase {
    /// No rebalance has been triggered or state has been reset.
    Idle,
    /// Donor eviction and session migration is actively executing.
    Running,
    /// Rebalance completed all planned transfers.
    Completed,
    /// Rebalance was cooperatively stopped prior to finishing all transfers.
    Stopped,
}

/// Live status snapshot exposed by [`RebalanceCoordinator::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebalanceStatus {
    /// Current coordinator execution phase.
    pub phase: RebalancePhase,
    /// Active or most recently executed rebalance plan.
    pub plan: Option<RebalancePlan>,
    /// Number of connections evicted and redirected so far.
    pub migrated_connections: u64,
    /// Number of persistent sessions successfully migrated to recipient nodes.
    pub migrated_sessions: u64,
    /// Number of session migration RPCs that failed or timed out.
    pub failed_migrations: u64,
    /// Unix epoch timestamp (ms) when the current/last rebalance began.
    pub started_at_ms: Option<u64>,
    /// Unix epoch timestamp (ms) when the last rebalance finished or stopped.
    pub completed_at_ms: Option<u64>,
}

impl Default for RebalanceStatus {
    fn default() -> Self {
        Self {
            phase: RebalancePhase::Idle,
            plan: None,
            migrated_connections: 0,
            migrated_sessions: 0,
            failed_migrations: 0,
            started_at_ms: None,
            completed_at_ms: None,
        }
    }
}

struct CoordinatorInner {
    phase: RebalancePhase,
    plan: Option<RebalancePlan>,
    started_at_ms: Option<u64>,
    completed_at_ms: Option<u64>,
}

/// RAII cancellation guard ensuring dropped/aborted rebalance futures never leave `running = true`.
struct RunGuard<'a> {
    coordinator: &'a RebalanceCoordinator,
    finished: bool,
}

impl<'a> RunGuard<'a> {
    fn complete(mut self) -> RebalanceStatus {
        self.finished = true;
        self.coordinator.finish_run(false)
    }
}

impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.coordinator.finish_run(true);
        }
    }
}

/// Stateful coordinator executing rate-limited connection rebalancing on a cluster node.
pub struct RebalanceCoordinator {
    running: AtomicBool,
    stop_requested: AtomicBool,
    migrated_connections: AtomicU64,
    migrated_sessions: AtomicU64,
    failed_migrations: AtomicU64,
    inner: RwLock<CoordinatorInner>,
}

impl Default for RebalanceCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl RebalanceCoordinator {
    /// Create a new idle rebalance coordinator.
    pub fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            stop_requested: AtomicBool::new(false),
            migrated_connections: AtomicU64::new(0),
            migrated_sessions: AtomicU64::new(0),
            failed_migrations: AtomicU64::new(0),
            inner: RwLock::new(CoordinatorInner {
                phase: RebalancePhase::Idle,
                plan: None,
                started_at_ms: None,
                completed_at_ms: None,
            }),
        }
    }

    /// Returns `true` if a rebalance run is currently executing.
    #[inline]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Cooperatively request an active rebalance to stop after its current client.
    pub fn request_stop(&self) {
        self.stop_requested.store(true, Ordering::Release);
    }

    /// Reset an idle/completed/stopped coordinator back to `RebalancePhase::Idle`.
    pub fn reset(&self) -> Result<(), ClusterError> {
        if self.is_running() {
            return Err(ClusterError::RebalanceBusy);
        }
        self.stop_requested.store(false, Ordering::Release);
        self.migrated_connections.store(0, Ordering::Release);
        self.migrated_sessions.store(0, Ordering::Release);
        self.failed_migrations.store(0, Ordering::Release);
        let mut guard = self.inner.write();
        guard.phase = RebalancePhase::Idle;
        guard.plan = None;
        guard.started_at_ms = None;
        guard.completed_at_ms = None;
        Ok(())
    }

    /// Capture a lock-safe diagnostic snapshot of the current rebalance status.
    pub fn status(&self) -> RebalanceStatus {
        let guard = self.inner.read();
        RebalanceStatus {
            phase: guard.phase,
            plan: guard.plan.clone(),
            migrated_connections: self.migrated_connections.load(Ordering::Relaxed),
            migrated_sessions: self.migrated_sessions.load(Ordering::Relaxed),
            failed_migrations: self.failed_migrations.load(Ordering::Relaxed),
            started_at_ms: guard.started_at_ms,
            completed_at_ms: guard.completed_at_ms,
        }
    }

    /// Execute all transfers in `plan` where `local_node_id` is the donor, pacing evictions
    /// according to `cfg` so clients migrate smoothly without thundering herds.
    pub async fn execute_local_donor_plan(
        &self,
        plan: RebalancePlan,
        local_node_id: &str,
        cfg: &RebalanceConfig,
        engine: &Arc<ClusterEngine>,
    ) -> Result<RebalanceStatus, ClusterError> {
        cfg.validate()?;
        let guard = self.begin_run(&plan)?;

        let local_transfers: Vec<RebalanceTransfer> = plan
            .transfers
            .iter()
            .filter(|t| t.donor_node == local_node_id && t.conn_quota > 0)
            .cloned()
            .collect();

        if local_transfers.is_empty() {
            return Ok(guard.complete());
        }

        let Some(callbacks) = engine.callbacks_snapshot() else {
            return Ok(guard.complete());
        };

        let mut clients = callbacks.on_evict_list_clients().await.into_iter();
        let conn_delay = rate_to_interval(cfg.conn_evict_rate);
        let sess_delay = rate_to_interval(cfg.sess_evict_rate);

        for transfer in &local_transfers {
            if self.stop_requested.load(Ordering::Acquire) {
                break;
            }
            self.execute_single_transfer(
                transfer,
                &mut clients,
                engine,
                &callbacks,
                conn_delay,
                sess_delay,
            )
            .await;
        }

        if cfg.wait_takeover_secs > 0 && !self.stop_requested.load(Ordering::Acquire) {
            self.wait_takeover_interruptible(cfg.wait_takeover_secs)
                .await;
        }

        Ok(guard.complete())
    }

    fn begin_run(&self, plan: &RebalancePlan) -> Result<RunGuard<'_>, ClusterError> {
        if self
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ClusterError::RebalanceBusy);
        }
        self.stop_requested.store(false, Ordering::Release);
        self.migrated_connections.store(0, Ordering::Release);
        self.migrated_sessions.store(0, Ordering::Release);
        self.failed_migrations.store(0, Ordering::Release);

        let now = now_epoch_ms();
        let mut guard = self.inner.write();
        guard.phase = RebalancePhase::Running;
        guard.plan = Some(plan.clone());
        guard.started_at_ms = Some(now);
        guard.completed_at_ms = None;
        Ok(RunGuard {
            coordinator: self,
            finished: false,
        })
    }

    fn finish_run(&self, cancelled_by_drop: bool) -> RebalanceStatus {
        let stopped = cancelled_by_drop || self.stop_requested.load(Ordering::Acquire);
        let phase = if stopped {
            RebalancePhase::Stopped
        } else {
            RebalancePhase::Completed
        };
        let now = now_epoch_ms();
        {
            let mut guard = self.inner.write();
            guard.phase = phase;
            guard.completed_at_ms = Some(now);
        }
        self.running.store(false, Ordering::Release);
        self.status()
    }

    async fn execute_single_transfer(
        &self,
        transfer: &RebalanceTransfer,
        clients: &mut std::vec::IntoIter<String>,
        engine: &Arc<ClusterEngine>,
        callbacks: &Arc<dyn crate::engine::ClusterCallbacks>,
        conn_delay: Option<Duration>,
        sess_delay: Option<Duration>,
    ) {
        let redirect = if transfer.recipient_mqtt_addr.is_empty() {
            None
        } else {
            Some(transfer.recipient_mqtt_addr.clone())
        };

        for _ in 0..transfer.conn_quota {
            if self.stop_requested.load(Ordering::Acquire) {
                break;
            }
            let Some(client_id) = clients.next() else {
                break;
            };
            let exported = callbacks
                .on_evict_disconnect_client(client_id, redirect.clone())
                .await;
            self.migrated_connections.fetch_add(1, Ordering::Relaxed);

            if let Some(session) = exported {
                self.migrate_session_to_recipient(engine, &transfer.recipient_node, session)
                    .await;
                if let Some(d) = sess_delay {
                    tokio::time::sleep(d).await;
                }
            }
            if let Some(d) = conn_delay {
                tokio::time::sleep(d).await;
            }
        }
    }

    async fn migrate_session_to_recipient(
        &self,
        engine: &Arc<ClusterEngine>,
        recipient_node: &str,
        session: SessionTransfer,
    ) {
        let accepted = matches!(
            engine
                .send_evict_session_rpc(recipient_node, session, Duration::from_secs(3))
                .await,
            Ok(ClusterFrame::EvictSessionResp { accepted: true, .. })
        );
        if accepted {
            self.migrated_sessions.fetch_add(1, Ordering::Relaxed);
        } else {
            self.failed_migrations.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn wait_takeover_interruptible(&self, secs: u64) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        while tokio::time::Instant::now() < deadline {
            if self.stop_requested.load(Ordering::Acquire) {
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            tokio::time::sleep(remaining.min(Duration::from_millis(100))).await;
        }
    }
}

fn rate_to_interval(per_sec: usize) -> Option<Duration> {
    if per_sec == 0 {
        return None;
    }
    Some(Duration::from_secs_f64(1.0 / per_sec as f64))
}
