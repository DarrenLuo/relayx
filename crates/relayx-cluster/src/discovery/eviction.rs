//! Graceful Session Eviction Agent (`emqx_eviction_agent` parity).
//!
//! Coordinates rate-limited client disconnection and persistent session migration to peer
//! Replicants prior to rolling upgrades or node shutdown.

use parking_lot::RwLock;
use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Configuration for graceful node draining / session eviction before shutdown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvictionConfig {
    /// Maximum client connections to evict per second (`0` = unlimited).
    pub conn_evict_rate: usize,
    /// Maximum sessions to migrate per second (`0` = unlimited).
    pub sess_evict_rate: usize,
    /// Optional explicit list of target peer node IDs (empty = auto-select healthy peer Replicants).
    pub migrate_to_nodes: Vec<String>,
    /// Optional MQTT 5.0 `ServerReference` address sent in `DISCONNECT(0x9D ServerMoved)`.
    pub server_reference: Option<String>,
    /// Grace wait in milliseconds after draining connections before completing eviction.
    pub wait_takeover_ms: u64,
}

impl Default for EvictionConfig {
    fn default() -> Self {
        Self {
            conn_evict_rate: 1000,
            sess_evict_rate: 500,
            migrate_to_nodes: Vec::new(),
            server_reference: None,
            wait_takeover_ms: 0,
        }
    }
}

/// Lifecycle phase of an [`EvictionAgent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvictionPhase {
    /// Node is accepting connections normally.
    Idle,
    /// Node is rejecting new connections and draining active clients/sessions.
    Evicting,
    /// Eviction finished draining all targeted clients/sessions.
    Completed,
    /// Eviction was cancelled and the node resumed accepting connections.
    Cancelled,
}

/// Live status snapshot of [`EvictionAgent`] (exposed in `/api/v5/cluster` & eviction APIs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvictionStatus {
    /// Current eviction lifecycle phase.
    pub phase: EvictionPhase,
    /// Whether this node is currently accepting new inbound MQTT client connections.
    pub accepting_connections: bool,
    /// Total local clients discovered when eviction started.
    pub total_clients: u64,
    /// Number of client connections disconnected so far.
    pub evicted_connections: u64,
    /// Number of persistent sessions successfully migrated to peer nodes.
    pub migrated_sessions: u64,
    /// Number of session migrations that failed.
    pub failed_migrations: u64,
    /// Target peer node IDs selected for session migration.
    pub target_nodes: Vec<String>,
    /// Unix epoch timestamp (ms) when eviction began.
    pub started_at_ms: Option<u64>,
    /// Unix epoch timestamp (ms) when eviction completed or was cancelled.
    pub completed_at_ms: Option<u64>,
}

impl Default for EvictionStatus {
    fn default() -> Self {
        Self {
            phase: EvictionPhase::Idle,
            accepting_connections: true,
            total_clients: 0,
            evicted_connections: 0,
            migrated_sessions: 0,
            failed_migrations: 0,
            target_nodes: Vec::new(),
            started_at_ms: None,
            completed_at_ms: None,
        }
    }
}

/// Summary report returned when `ClusterEngine::evict_all` finishes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvictionReport {
    /// Terminal phase (`Completed` or `Cancelled`).
    pub phase: EvictionPhase,
    /// Total local clients discovered at eviction start.
    pub total_clients: u64,
    /// Total client connections disconnected.
    pub evicted_connections: u64,
    /// Total persistent sessions successfully migrated.
    pub migrated_sessions: u64,
    /// Total failed session migrations.
    pub failed_migrations: u64,
    /// Target peer node IDs used for migration.
    pub target_nodes: Vec<String>,
    /// Elapsed eviction duration in milliseconds.
    pub elapsed_ms: u64,
}

/// Graceful node eviction controller (mirrors `emqx_eviction_agent`).
pub struct EvictionAgent {
    evicting: AtomicBool,
    cancelled: AtomicBool,
    total_clients: AtomicU64,
    evicted_connections: AtomicU64,
    migrated_sessions: AtomicU64,
    failed_migrations: AtomicU64,
    state: RwLock<EvictionInnerState>,
}

struct EvictionInnerState {
    phase: EvictionPhase,
    target_nodes: Vec<String>,
    server_reference: Option<String>,
    started_at_ms: Option<u64>,
    completed_at_ms: Option<u64>,
}

impl Default for EvictionAgent {
    fn default() -> Self {
        Self::new()
    }
}

impl EvictionAgent {
    /// Create a new idle [`EvictionAgent`].
    pub fn new() -> Self {
        Self {
            evicting: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            total_clients: AtomicU64::new(0),
            evicted_connections: AtomicU64::new(0),
            migrated_sessions: AtomicU64::new(0),
            failed_migrations: AtomicU64::new(0),
            state: RwLock::new(EvictionInnerState {
                phase: EvictionPhase::Idle,
                target_nodes: Vec::new(),
                server_reference: None,
                started_at_ms: None,
                completed_at_ms: None,
            }),
        }
    }

    /// Fast atomic check used by MQTT listeners to reject new connections while draining.
    #[inline]
    pub fn is_evicting(&self) -> bool {
        self.evicting.load(Ordering::Acquire)
    }

    /// Return `true` if cancellation has been requested for the active eviction.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Return the configured MQTT 5.0 `ServerReference` redirect address, if any.
    pub fn server_reference(&self) -> Option<String> {
        self.state.read().server_reference.clone()
    }

    /// Begin eviction mode (stops accepting new connections and resets progress counters).
    pub fn begin(
        &self,
        target_nodes: Vec<String>,
        server_reference: Option<String>,
        total: u64,
    ) -> Result<u64, String> {
        if self
            .evicting
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err("eviction already in progress".into());
        }
        self.cancelled.store(false, Ordering::Release);
        self.total_clients.store(total, Ordering::Release);
        self.evicted_connections.store(0, Ordering::Release);
        self.migrated_sessions.store(0, Ordering::Release);
        self.failed_migrations.store(0, Ordering::Release);

        let now = now_epoch_ms();
        let mut st = self.state.write();
        st.phase = EvictionPhase::Evicting;
        st.target_nodes = target_nodes;
        st.server_reference = server_reference;
        st.started_at_ms = Some(now);
        st.completed_at_ms = None;
        Ok(now)
    }

    /// Increment the counter of disconnected client connections.
    pub fn record_evicted(&self) {
        self.evicted_connections.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the counter of successfully migrated persistent sessions.
    pub fn record_migrated(&self) {
        self.migrated_sessions.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the counter of failed session migrations.
    pub fn record_failed(&self) {
        self.failed_migrations.fetch_add(1, Ordering::Relaxed);
    }

    /// Cancel an active eviction and re-enable accepting new connections.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.evicting.store(false, Ordering::Release);
        let mut st = self.state.write();
        if st.phase == EvictionPhase::Evicting {
            st.phase = EvictionPhase::Cancelled;
            st.completed_at_ms = Some(now_epoch_ms());
        }
    }

    /// Disable eviction mode and return to `Idle` (re-enables new connections).
    pub fn reset(&self) {
        self.cancelled.store(false, Ordering::Release);
        self.evicting.store(false, Ordering::Release);
        let mut st = self.state.write();
        st.phase = EvictionPhase::Idle;
        st.completed_at_ms = None;
    }

    /// Finalize eviction and build an [`EvictionReport`].
    pub fn finish(&self, started_at_ms: u64) -> EvictionReport {
        let was_cancelled = self.cancelled.load(Ordering::Acquire);
        let phase = if was_cancelled {
            EvictionPhase::Cancelled
        } else {
            EvictionPhase::Completed
        };
        if was_cancelled {
            self.evicting.store(false, Ordering::Release);
        }
        let now = now_epoch_ms();
        let target_nodes = {
            let mut st = self.state.write();
            st.phase = phase;
            st.completed_at_ms = Some(now);
            st.target_nodes.clone()
        };

        EvictionReport {
            phase,
            total_clients: self.total_clients.load(Ordering::Relaxed),
            evicted_connections: self.evicted_connections.load(Ordering::Relaxed),
            migrated_sessions: self.migrated_sessions.load(Ordering::Relaxed),
            failed_migrations: self.failed_migrations.load(Ordering::Relaxed),
            target_nodes,
            elapsed_ms: now.saturating_sub(started_at_ms),
        }
    }

    /// Capture a lock-safe diagnostic [`EvictionStatus`] snapshot.
    pub fn status(&self) -> EvictionStatus {
        let st = self.state.read();
        EvictionStatus {
            phase: st.phase,
            accepting_connections: !self.is_evicting(),
            total_clients: self.total_clients.load(Ordering::Relaxed),
            evicted_connections: self.evicted_connections.load(Ordering::Relaxed),
            migrated_sessions: self.migrated_sessions.load(Ordering::Relaxed),
            failed_migrations: self.failed_migrations.load(Ordering::Relaxed),
            target_nodes: st.target_nodes.clone(),
            started_at_ms: st.started_at_ms,
            completed_at_ms: st.completed_at_ms,
        }
    }
}
