//! Pure, deterministic connection rebalance planner (`emqx_rebalance` parity).
//!
//! Computes minimal donor -> recipient connection transfer quotas when new Replicant nodes
//! join an unbalanced cluster, respecting both absolute (`abs_conn_threshold`) and relative
//! (`rel_conn_threshold`) hysteresis thresholds so minor load fluctuations never trigger
//! unnecessary churn or oscillation.

use crate::error::ClusterError;
use crate::protocol::NodeRole;
use serde::{Deserialize, Serialize};

fn default_conn_evict_rate() -> usize {
    500
}
fn default_sess_evict_rate() -> usize {
    500
}
fn default_wait_takeover_secs() -> u64 {
    60
}
fn default_abs_conn_threshold() -> u64 {
    1_000
}
fn default_rel_conn_threshold() -> f64 {
    1.1
}

/// Configuration for automatic cluster connection rebalancing (`emqx_rebalance` parity).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RebalanceConfig {
    /// Maximum client connections evicted per second per donor node (`0` = unlimited).
    #[serde(default = "default_conn_evict_rate")]
    pub conn_evict_rate: usize,
    /// Maximum persistent sessions migrated per second per donor node (`0` = unlimited).
    #[serde(default = "default_sess_evict_rate")]
    pub sess_evict_rate: usize,
    /// Grace window in seconds after evicting connections for clients to reconnect & take over.
    #[serde(default = "default_wait_takeover_secs")]
    pub wait_takeover_secs: u64,
    /// Minimum absolute excess above cluster average (`donor - avg >= abs`) to trigger rebalance.
    #[serde(default = "default_abs_conn_threshold")]
    pub abs_conn_threshold: u64,
    /// Minimum relative ratio (`donor / avg >= rel`, must be `>= 1.0`) to trigger rebalance.
    #[serde(default = "default_rel_conn_threshold")]
    pub rel_conn_threshold: f64,
}

impl Default for RebalanceConfig {
    fn default() -> Self {
        Self {
            conn_evict_rate: default_conn_evict_rate(),
            sess_evict_rate: default_sess_evict_rate(),
            wait_takeover_secs: default_wait_takeover_secs(),
            abs_conn_threshold: default_abs_conn_threshold(),
            rel_conn_threshold: default_rel_conn_threshold(),
        }
    }
}

impl RebalanceConfig {
    /// Validate rebalance thresholds to reject NaN, infinite, or sub-1.0 relative ratios.
    pub fn validate(&self) -> Result<(), ClusterError> {
        if !self.rel_conn_threshold.is_finite() || self.rel_conn_threshold < 1.0 {
            return Err(ClusterError::InvalidConfig(format!(
                "rel_conn_threshold must be finite and >= 1.0, got {}",
                self.rel_conn_threshold
            )));
        }
        Ok(())
    }
}

/// Snapshot of a single cluster node's active client/session load for rebalance planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeLoad {
    /// Unique cluster node identifier.
    pub node_id: String,
    /// Role of this node in the Core + Replicant topology.
    pub role: NodeRole,
    /// Active MQTT client connections currently hosted on this node.
    pub connections: u64,
    /// Active/persistent MQTT sessions hosted on this node.
    pub sessions: u64,
    /// Advertised MQTT listener address used for MQTT 5.0 `ServerReference` redirect.
    pub mqtt_addr: String,
    /// Whether this node is healthy and eligible to donate or receive connections.
    pub eligible: bool,
}

/// Planned quota of client connections to migrate from one overloaded donor to one recipient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebalanceTransfer {
    /// Overloaded donor node ID that will evict `conn_quota` connections.
    pub donor_node: String,
    /// Underloaded recipient node ID (typically a newly joined Replicant).
    pub recipient_node: String,
    /// Recipient MQTT endpoint advertised via MQTT 5.0 `ServerReference`.
    pub recipient_mqtt_addr: String,
    /// Number of client connections to shift from `donor_node` to `recipient_node`.
    pub conn_quota: u64,
}

/// Complete deterministic rebalance execution plan across the cluster.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebalancePlan {
    /// Cluster-wide integer average connections across eligible nodes.
    pub average_connections: u64,
    /// Sum of all `conn_quota` transfers in this plan.
    pub total_to_migrate: u64,
    /// Ordered list of donor -> recipient transfer quotas.
    pub transfers: Vec<RebalanceTransfer>,
}

impl RebalancePlan {
    /// Returns `true` when no transfers are needed (cluster is balanced within thresholds).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.transfers.is_empty() || self.total_to_migrate == 0
    }
}

/// Compute a deterministic donor -> recipient connection rebalance plan from live node loads.
///
/// A donor triggers rebalancing only when its connection count exceeds the cluster average by
/// BOTH `cfg.abs_conn_threshold` AND `cfg.rel_conn_threshold`. Excess connections are matched
/// greedily against underloaded recipients' deficits (`avg - recipient.connections`).
pub fn compute_rebalance_plan(loads: &[NodeLoad], cfg: &RebalanceConfig) -> RebalancePlan {
    let eligible: Vec<&NodeLoad> = loads.iter().filter(|n| n.eligible).collect();
    if eligible.len() < 2 {
        return RebalancePlan::default();
    }

    let total_conns: u64 = eligible
        .iter()
        .fold(0u64, |acc, n| acc.saturating_add(n.connections));
    let avg = total_conns / (eligible.len() as u64);
    if avg == 0 {
        return RebalancePlan::default();
    }

    let mut donors: Vec<(&NodeLoad, u64)> = eligible
        .iter()
        .filter_map(|&node| donor_excess(node.connections, avg, cfg).map(|ex| (node, ex)))
        .collect();
    if donors.is_empty() {
        return RebalancePlan {
            average_connections: avg,
            total_to_migrate: 0,
            transfers: Vec::new(),
        };
    }

    let mut recipients: Vec<(&NodeLoad, u64)> = eligible
        .iter()
        .filter_map(|&node| {
            avg.checked_sub(node.connections)
                .filter(|&def| def > 0)
                .map(|def| (node, def))
        })
        .collect();
    if recipients.is_empty() {
        return RebalancePlan {
            average_connections: avg,
            total_to_migrate: 0,
            transfers: Vec::new(),
        };
    }

    // Deterministic ordering: largest excess/deficit first, tie-broken by node_id
    donors.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.node_id.cmp(&b.0.node_id)));
    recipients.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.node_id.cmp(&b.0.node_id)));

    let transfers = match_donors_to_recipients(&mut donors, &mut recipients);
    let total_to_migrate = transfers
        .iter()
        .fold(0u64, |acc, t| acc.saturating_add(t.conn_quota));

    RebalancePlan {
        average_connections: avg,
        total_to_migrate,
        transfers,
    }
}

fn donor_excess(conns: u64, avg: u64, cfg: &RebalanceConfig) -> Option<u64> {
    let excess = conns.checked_sub(avg)?;
    if excess == 0 || excess < cfg.abs_conn_threshold {
        return None;
    }
    let rel_ratio = cfg.rel_conn_threshold.max(1.0);
    if (conns as f64) < (avg as f64) * rel_ratio {
        return None;
    }
    Some(excess)
}

fn match_donors_to_recipients(
    donors: &mut [(&NodeLoad, u64)],
    recipients: &mut [(&NodeLoad, u64)],
) -> Vec<RebalanceTransfer> {
    let mut transfers = Vec::new();
    let mut di = 0usize;
    let mut ri = 0usize;

    while di < donors.len() && ri < recipients.len() {
        let (donor, ref mut excess) = donors[di];
        let (recipient, ref mut deficit) = recipients[ri];
        let quota = (*excess).min(*deficit);
        if quota > 0 {
            transfers.push(RebalanceTransfer {
                donor_node: donor.node_id.clone(),
                recipient_node: recipient.node_id.clone(),
                recipient_mqtt_addr: recipient.mqtt_addr.clone(),
                conn_quota: quota,
            });
            *excess -= quota;
            *deficit -= quota;
        }
        if *excess == 0 {
            di += 1;
        }
        if *deficit == 0 {
            ri += 1;
        }
    }
    transfers
}
