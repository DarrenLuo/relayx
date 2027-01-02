//! Rolling Upgrade Protocol Negotiation (`bpapi` parity).
//!
//! Mirrors EMQX's `emqx_bpapi` mixed-version cluster capability negotiation:
//! - Every node advertises `[protocol_min..=protocol_max]` and a bitmask of [`CapabilityFlags`]
//!   during the `ClusterFrame::Hello` / `HelloAck` handshake (with `serde(default)` and legacy
//!   `bincode` v1 wire compatibility).
//! - Each established peer session records the negotiated wire version (`min(local_max, remote_max)`)
//!   and intersected capabilities (`local_caps & remote_caps`).
//! - Cluster-wide active capabilities equal the bitwise intersection across the local node and all
//!   connected peers ([`ClusterCapabilitiesView`]), safely guarding newer `rlog` entries, snapshot
//!   fields, and RPC frames while mixed-version rolling upgrades are in progress.

use crate::error::ClusterError;
use crate::protocol::{ClusterFrame, ClusterSnapshot, RlogEntry};
use serde::{Deserialize, Serialize};
use std::ops::{BitAnd, BitOr};

/// Legacy pre-`bpapi` wire protocol version (`1`).
pub const LEGACY_PROTOCOL_VERSION: u16 = 1;

/// Current production cluster wire protocol version (`2`).
pub const CURRENT_PROTOCOL_VERSION: u16 = 2;

/// Default minimum protocol version advertised by current nodes (`1` to permit rolling upgrades).
pub fn default_protocol_min() -> u16 {
    LEGACY_PROTOCOL_VERSION
}

/// Default maximum protocol version advertised by current nodes.
pub fn default_protocol_max() -> u16 {
    CURRENT_PROTOCOL_VERSION
}

/// Bitflag set representing optional inter-node protocol capabilities negotiated via `bpapi`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CapabilityFlags(pub u64);

impl CapabilityFlags {
    /// OpenRaft v2 correlated RPCs (`RaftRpcReq` / `RaftRpcResp`).
    pub const OPENRAFT_V2: Self = Self(1 << 0);
    /// Durable MQTT Queues (`$q/`) metadata & DS replication (`QueuePut` / `QueueDel`).
    pub const MQ_QUEUES: Self = Self(1 << 1);
    /// Durable MQTT Streams (`$s/`) metadata & DS replication (`StreamPut` / `StreamDel`).
    pub const STREAMS: Self = Self(1 << 2);
    /// Multi-shard Raft-replicated Durable Storage (`DsAppendReq` / `DsReadReq` / `DsTimeRangeReq`).
    pub const REPLICATED_DS: Self = Self(1 << 3);
    /// Multi-Cluster WAN Link protocol & spillover metadata.
    pub const CLUSTER_LINK_WAN: Self = Self(1 << 4);
    /// Rolling upgrade `bpapi` negotiation and mixed-version frame guards.
    pub const ROLLING_UPGRADE: Self = Self(1 << 5);
    /// Exact v2 protobuf/avro schema & rule metadata encoding.
    pub const EXACT_SCHEMA_V2: Self = Self(1 << 6);
    /// Pure-Rust `flate2` compressed incremental route deltas & Core -> Replicant snapshots.
    pub const COMPRESSED_SYNC: Self = Self(1 << 7);
    /// Metadata snapshots split across sequential control frames.
    pub const CHUNKED_SNAPSHOT: Self = Self(1 << 8);
    /// Dedicated dashboard users, token revocations and API key replication.
    pub const MGMT_AUTH_SYNC: Self = Self(1 << 9);
    /// Unset live configuration overrides via Raft and replicate their deletion.
    pub const CLUSTER_CONFIG_UNSET: Self = Self(1 << 10);
    /// Sharded Multi-Raft LSM Durable Storage cross-node consensus (`ShardRaftRpcReq`/`Resp`).
    pub const MULTI_RAFT_DS: Self = Self(1 << 11);
    /// Shard-aware single-hop Multi-Raft DS data RPCs (`ShardDsWriteReq`/`ShardDsReadReq`).
    pub const SHARD_DS_RPC: Self = Self(1 << 12);

    /// Full capability set supported by the current RelayX release.
    pub const ALL_CURRENT: Self = Self(
        Self::OPENRAFT_V2.0
            | Self::MQ_QUEUES.0
            | Self::STREAMS.0
            | Self::REPLICATED_DS.0
            | Self::CLUSTER_LINK_WAN.0
            | Self::ROLLING_UPGRADE.0
            | Self::EXACT_SCHEMA_V2.0
            | Self::COMPRESSED_SYNC.0
            | Self::CHUNKED_SNAPSHOT.0
            | Self::MGMT_AUTH_SYNC.0
            | Self::CLUSTER_CONFIG_UNSET.0
            | Self::SHARD_DS_RPC.0
            | {
                #[cfg(feature = "multi-raft-ds")]
                {
                    Self::MULTI_RAFT_DS.0
                }
                #[cfg(not(feature = "multi-raft-ds"))]
                {
                    0
                }
            },
    );

    /// Baseline capabilities assumed for legacy v1 peers that omit `bpapi` fields.
    pub const LEGACY_V1: Self = Self(Self::OPENRAFT_V2.0 | Self::REPLICATED_DS.0);

    /// Empty capability mask.
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Raw `u64` bitmask representation.
    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Return `true` if no capability bits are set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Return `true` when every bit in `other` is set in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Return the bitwise intersection of `self` and `other`.
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Return the bitwise union of `self` and `other`.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Set all bits in `flag`.
    #[inline]
    pub fn insert(&mut self, flag: Self) {
        self.0 |= flag.0;
    }

    /// Clear all bits in `flag`.
    #[inline]
    pub fn remove(&mut self, flag: Self) {
        self.0 &= !flag.0;
    }

    /// Return canonical human-readable names for every set capability flag.
    pub fn names(self) -> Vec<&'static str> {
        const TABLE: [(CapabilityFlags, &str); 13] = [
            (CapabilityFlags::OPENRAFT_V2, "OPENRAFT_V2"),
            (CapabilityFlags::MQ_QUEUES, "MQ_QUEUES"),
            (CapabilityFlags::STREAMS, "STREAMS"),
            (CapabilityFlags::REPLICATED_DS, "REPLICATED_DS"),
            (CapabilityFlags::CLUSTER_LINK_WAN, "CLUSTER_LINK_WAN"),
            (CapabilityFlags::ROLLING_UPGRADE, "ROLLING_UPGRADE"),
            (CapabilityFlags::EXACT_SCHEMA_V2, "EXACT_SCHEMA_V2"),
            (CapabilityFlags::CHUNKED_SNAPSHOT, "CHUNKED_SNAPSHOT"),
            (CapabilityFlags::MGMT_AUTH_SYNC, "MGMT_AUTH_SYNC"),
            (CapabilityFlags::COMPRESSED_SYNC, "COMPRESSED_SYNC"),
            (
                CapabilityFlags::CLUSTER_CONFIG_UNSET,
                "CLUSTER_CONFIG_UNSET",
            ),
            (CapabilityFlags::MULTI_RAFT_DS, "MULTI_RAFT_DS"),
            (CapabilityFlags::SHARD_DS_RPC, "SHARD_DS_RPC"),
        ];
        TABLE
            .iter()
            .filter(|(flag, _)| self.contains(*flag))
            .map(|(_, name)| *name)
            .collect()
    }
}

impl BitOr for CapabilityFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitAnd for CapabilityFlags {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

/// Local `bpapi` protocol version range and advertised capabilities for a cluster node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpapiConfig {
    /// Minimum cluster wire protocol version accepted from peers (default `1`).
    #[serde(default = "default_protocol_min")]
    pub protocol_min: u16,
    /// Maximum cluster wire protocol version supported by this node (default `2`).
    #[serde(default = "default_protocol_max")]
    pub protocol_max: u16,
    /// Capability bitmask advertised by this node during `Hello` / `HelloAck`.
    #[serde(default = "default_all_capabilities")]
    pub capabilities: CapabilityFlags,
}

fn default_all_capabilities() -> CapabilityFlags {
    CapabilityFlags::ALL_CURRENT
}

impl Default for BpapiConfig {
    fn default() -> Self {
        Self {
            protocol_min: LEGACY_PROTOCOL_VERSION,
            protocol_max: CURRENT_PROTOCOL_VERSION,
            capabilities: CapabilityFlags::ALL_CURRENT,
        }
    }
}

/// Negotiated `bpapi` protocol session summary for a single connected cluster peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerNegotiation {
    /// Connected remote peer node identifier.
    pub node_id: String,
    /// Highest wire protocol version mutually supported with this peer.
    pub negotiated_version: u16,
    /// Remote peer's advertised minimum protocol version.
    pub remote_protocol_min: u16,
    /// Remote peer's advertised maximum protocol version.
    pub remote_protocol_max: u16,
    /// Full capability bitmask advertised by the remote peer.
    pub remote_capabilities: CapabilityFlags,
    /// Effective capability bitmask active on this peer link (`local & remote`).
    pub negotiated_capabilities: CapabilityFlags,
    /// Human-readable names of `negotiated_capabilities`.
    pub capability_names: Vec<String>,
}

impl PeerNegotiation {
    /// Build a [`PeerNegotiation`] record from negotiated handshake results.
    pub fn new(
        node_id: String,
        negotiated_version: u16,
        remote_protocol_min: u16,
        remote_protocol_max: u16,
        remote_capabilities: CapabilityFlags,
        negotiated_capabilities: CapabilityFlags,
    ) -> Self {
        let capability_names = negotiated_capabilities
            .names()
            .into_iter()
            .map(str::to_string)
            .collect();
        Self {
            node_id,
            negotiated_version,
            remote_protocol_min,
            remote_protocol_max,
            remote_capabilities,
            negotiated_capabilities,
            capability_names,
        }
    }
}

/// Cluster-wide active capability matrix returned by [`crate::ClusterEngine::cluster_capabilities`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterCapabilitiesView {
    /// Local node's minimum supported protocol version.
    pub local_protocol_min: u16,
    /// Local node's maximum supported protocol version.
    pub local_protocol_max: u16,
    /// Local node's advertised capability bitmask.
    pub local_capabilities: CapabilityFlags,
    /// Human-readable names of `local_capabilities`.
    pub local_capability_names: Vec<String>,
    /// Cluster-wide active wire protocol version (`min` across local and all connected peers).
    pub active_protocol_version: u16,
    /// Cluster-wide active capability intersection safe across every connected peer.
    pub active_capabilities: CapabilityFlags,
    /// Human-readable names of `active_capabilities`.
    pub active_capability_names: Vec<String>,
    /// `true` when at least one connected peer differs in protocol version or capabilities.
    pub mixed_version_rolling_upgrade: bool,
    /// Per-peer negotiated protocol sessions sorted by `node_id`.
    pub peers: Vec<PeerNegotiation>,
}

/// Negotiate the mutually supported wire protocol version and capability intersection.
///
/// Fails with [`ClusterError::IncompatibleProtocol`] when `[local_min..=local_max]` and
/// `[remote_min..=remote_max]` do not overlap or either range is inverted.
pub fn negotiate_protocol(
    local: &BpapiConfig,
    remote_min: u16,
    remote_max: u16,
    remote_caps: CapabilityFlags,
) -> Result<(u16, CapabilityFlags), ClusterError> {
    if local.protocol_min > local.protocol_max || remote_min > remote_max {
        return Err(ClusterError::IncompatibleProtocol {
            local_min: local.protocol_min,
            local_max: local.protocol_max,
            remote_min,
            remote_max,
        });
    }
    let overlap_min = local.protocol_min.max(remote_min);
    let overlap_max = local.protocol_max.min(remote_max);
    if overlap_min > overlap_max {
        return Err(ClusterError::IncompatibleProtocol {
            local_min: local.protocol_min,
            local_max: local.protocol_max,
            remote_min,
            remote_max,
        });
    }
    Ok((overlap_max, local.capabilities.intersection(remote_caps)))
}

/// Return the capability flag required for a remote peer to process `entry`.
pub fn required_capability_for_rlog(entry: &RlogEntry) -> CapabilityFlags {
    match entry {
        RlogEntry::DashboardUserPut(_)
        | RlogEntry::DashboardUserDel(_)
        | RlogEntry::JwtRevoke { .. }
        | RlogEntry::ApiKeyPut(_)
        | RlogEntry::ApiKeyDel(_) => CapabilityFlags::MGMT_AUTH_SYNC,
        RlogEntry::ClusterConfigDel(_) => CapabilityFlags::CLUSTER_CONFIG_UNSET,
        RlogEntry::QueuePut(_) | RlogEntry::QueueDel(_) => CapabilityFlags::MQ_QUEUES,
        RlogEntry::StreamPut(_) | RlogEntry::StreamDel(_) => CapabilityFlags::STREAMS,
        _ => CapabilityFlags::empty(),
    }
}

/// Return the capability flag required for a remote peer to process `frame`.
pub fn required_capability_for_frame(frame: &ClusterFrame) -> CapabilityFlags {
    match frame {
        ClusterFrame::MetadataWrite { entry, .. } => required_capability_for_rlog(entry),
        ClusterFrame::ConfigUnsetReq { .. } => CapabilityFlags::CLUSTER_CONFIG_UNSET,
        ClusterFrame::RaftRpcReq { .. } | ClusterFrame::RaftRpcResp { .. } => {
            CapabilityFlags::OPENRAFT_V2
        }
        ClusterFrame::ShardRaftRpcReq { .. } | ClusterFrame::ShardRaftRpcResp { .. } => {
            CapabilityFlags::MULTI_RAFT_DS
        }
        ClusterFrame::ShardDsWriteReq { .. }
        | ClusterFrame::ShardDsWriteResp { .. }
        | ClusterFrame::ShardDsReadReq { .. }
        | ClusterFrame::ShardDsReadResp { .. } => CapabilityFlags::SHARD_DS_RPC,
        ClusterFrame::DsAppendReq { .. }
        | ClusterFrame::DsAckReq { .. }
        | ClusterFrame::DsWriteResp { .. }
        | ClusterFrame::DsReadReq { .. }
        | ClusterFrame::DsTimeRangeReq { .. }
        | ClusterFrame::DsReadResp { .. } => CapabilityFlags::REPLICATED_DS,
        ClusterFrame::SnapshotChunk { .. } => CapabilityFlags::CHUNKED_SNAPSHOT,
        ClusterFrame::CompressedFrame { .. } => CapabilityFlags::COMPRESSED_SYNC,
        _ => CapabilityFlags::empty(),
    }
}

/// Filter an `rlog` batch down to only entries supported by `peer_caps`.
pub fn filter_rlog_for_peer(entries: &[RlogEntry], peer_caps: CapabilityFlags) -> Vec<RlogEntry> {
    entries
        .iter()
        .filter(|e| peer_caps.contains(required_capability_for_rlog(e)))
        .cloned()
        .collect()
}

/// Strip newer snapshot sections unsupported by a down-level peer during mixed-version rolling upgrade.
pub fn sanitize_snapshot_for_peer(
    mut snap: ClusterSnapshot,
    peer_caps: CapabilityFlags,
) -> ClusterSnapshot {
    if !peer_caps.contains(CapabilityFlags::MGMT_AUTH_SYNC) {
        snap.dashboard_users.clear();
        snap.revoked_jtis.clear();
        snap.api_keys.clear();
    }
    if !peer_caps.contains(CapabilityFlags::MQ_QUEUES) {
        snap.queues.clear();
    }
    if !peer_caps.contains(CapabilityFlags::STREAMS) {
        snap.streams.clear();
    }
    snap
}

/// Compute the cluster-wide [`ClusterCapabilitiesView`] from local config and connected peers.
pub fn compute_cluster_capabilities(
    local: &BpapiConfig,
    mut peers: Vec<PeerNegotiation>,
) -> ClusterCapabilitiesView {
    peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    let mut active_version = local.protocol_max;
    let mut active_caps = local.capabilities;
    let mut mixed = false;

    for peer in &peers {
        active_version = active_version.min(peer.negotiated_version);
        active_caps = active_caps.intersection(peer.negotiated_capabilities);
        if peer.negotiated_version != local.protocol_max
            || peer.remote_capabilities != local.capabilities
        {
            mixed = true;
        }
    }

    ClusterCapabilitiesView {
        local_protocol_min: local.protocol_min,
        local_protocol_max: local.protocol_max,
        local_capabilities: local.capabilities,
        local_capability_names: local
            .capabilities
            .names()
            .into_iter()
            .map(str::to_string)
            .collect(),
        active_protocol_version: active_version,
        active_capabilities: active_caps,
        active_capability_names: active_caps
            .names()
            .into_iter()
            .map(str::to_string)
            .collect(),
        mixed_version_rolling_upgrade: mixed,
        peers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mq::QueueConfig;
    use crate::streams::StreamConfig;

    #[test]
    fn test_bpapi_capability_bitops_and_negotiation() {
        let v2 = BpapiConfig::default();
        let v1_caps = CapabilityFlags::LEGACY_V1;
        let (ver, caps) = negotiate_protocol(&v2, 1, 1, v1_caps).unwrap();
        assert_eq!(ver, 1);
        assert_eq!(caps, CapabilityFlags::LEGACY_V1);
        assert!(caps.contains(CapabilityFlags::OPENRAFT_V2));
        assert!(!caps.contains(CapabilityFlags::MQ_QUEUES));
        assert!(!caps.contains(CapabilityFlags::STREAMS));

        // Disjoint protocol ranges MUST be rejected cleanly
        let v3_only = BpapiConfig {
            protocol_min: 3,
            protocol_max: 4,
            capabilities: CapabilityFlags::ALL_CURRENT,
        };
        let err = negotiate_protocol(&v3_only, 1, 2, CapabilityFlags::ALL_CURRENT);
        assert!(matches!(
            err,
            Err(ClusterError::IncompatibleProtocol { .. })
        ));

        #[cfg(feature = "multi-raft-ds")]
        {
            assert_eq!(CapabilityFlags::ALL_CURRENT.bits(), (1 << 13) - 1);
            assert_eq!(CapabilityFlags::ALL_CURRENT.names().len(), 13);
            assert!(CapabilityFlags::ALL_CURRENT.contains(CapabilityFlags::MULTI_RAFT_DS));
            assert!(CapabilityFlags::ALL_CURRENT.contains(CapabilityFlags::SHARD_DS_RPC));
        }
        #[cfg(not(feature = "multi-raft-ds"))]
        {
            assert_eq!(
                CapabilityFlags::ALL_CURRENT.bits(),
                ((1 << 11) - 1) | (1 << 12)
            );
            assert_eq!(CapabilityFlags::ALL_CURRENT.names().len(), 12);
            assert!(!CapabilityFlags::ALL_CURRENT.contains(CapabilityFlags::MULTI_RAFT_DS));
            assert!(CapabilityFlags::ALL_CURRENT.contains(CapabilityFlags::SHARD_DS_RPC));
        }
    }

    #[test]
    fn multi_raft_ds_capability_bit_and_frame_gate() {
        let flag = CapabilityFlags::MULTI_RAFT_DS;
        assert_eq!(flag.bits(), 1 << 11);
        assert_eq!(flag.names(), ["MULTI_RAFT_DS"]);
        let req = ClusterFrame::ShardRaftRpcReq {
            req_id: 1,
            shard_id: 0,
            from_node: "c1".into(),
            payload: vec![1, 2, 3],
        };
        let resp = ClusterFrame::ShardRaftRpcResp {
            req_id: 1,
            shard_id: 0,
            payload: Vec::new(),
            error: Some("disabled".into()),
        };
        assert_eq!(required_capability_for_frame(&req), flag);
        assert_eq!(required_capability_for_frame(&resp), flag);
    }

    #[test]
    fn cluster_config_unset_requires_negotiation() {
        let flag = CapabilityFlags::CLUSTER_CONFIG_UNSET;
        assert_eq!(flag.bits(), 1 << 10);
        assert_eq!(flag.names(), ["CLUSTER_CONFIG_UNSET"]);
        let keys = vec!["mqtt.max_inflight".into()];
        let entry = RlogEntry::ClusterConfigDel(keys.clone());
        let frame = ClusterFrame::ConfigUnsetReq { req_id: 7, keys };
        assert_eq!(required_capability_for_rlog(&entry), flag);
        assert_eq!(required_capability_for_frame(&frame), flag);
        assert!(filter_rlog_for_peer(&[entry], CapabilityFlags::LEGACY_V1).is_empty());
    }

    #[test]
    fn test_bpapi_rlog_filter_and_snapshot_sanitization() {
        let q = QueueConfig {
            name: "q1".into(),
            topic_filter: "q/#".into(),
            ..QueueConfig::default()
        };
        let s = StreamConfig {
            name: "s1".into(),
            topic_filter: "s/#".into(),
            ..StreamConfig::default()
        };
        let batch = vec![
            RlogEntry::RouteAdd {
                filter: "a/b".into(),
                node_id: "n1".into(),
            },
            RlogEntry::QueuePut(q.clone()),
            RlogEntry::StreamPut(s.clone()),
        ];

        // Peer supporting MQ_QUEUES but NOT STREAMS receives RouteAdd + QueuePut only
        let partial = CapabilityFlags::OPENRAFT_V2 | CapabilityFlags::MQ_QUEUES;
        let filtered = filter_rlog_for_peer(&batch, partial);
        assert_eq!(filtered.len(), 2);
        assert!(matches!(filtered[0], RlogEntry::RouteAdd { .. }));
        assert!(matches!(filtered[1], RlogEntry::QueuePut(_)));

        let snap = ClusterSnapshot {
            queues: vec![q],
            streams: vec![s],
            ..ClusterSnapshot::default()
        };
        let sanitized = sanitize_snapshot_for_peer(snap, partial);
        assert_eq!(sanitized.queues.len(), 1);
        assert!(sanitized.streams.is_empty());
    }

    #[test]
    fn test_bpapi_cluster_capabilities_intersection() {
        let local = BpapiConfig::default();
        let peer_v2 = PeerNegotiation::new(
            "core-2".into(),
            2,
            1,
            2,
            CapabilityFlags::ALL_CURRENT,
            CapabilityFlags::ALL_CURRENT,
        );
        let peer_v1 = PeerNegotiation::new(
            "core-1".into(),
            1,
            1,
            1,
            CapabilityFlags::LEGACY_V1,
            CapabilityFlags::LEGACY_V1,
        );
        let view = compute_cluster_capabilities(&local, vec![peer_v2, peer_v1]);
        assert_eq!(view.active_protocol_version, 1);
        assert_eq!(view.active_capabilities, CapabilityFlags::LEGACY_V1);
        assert!(view.mixed_version_rolling_upgrade);
        assert_eq!(view.peers[0].node_id, "core-1");
        assert_eq!(view.peers[1].node_id, "core-2");
    }
}
