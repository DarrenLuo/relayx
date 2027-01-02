//! Deterministic Core Raft state machine (`CoreStateMachine`).
//!
//! Applies committed [`RaftCommand`] entries in strict log-index order across all Core
//! replicas to maintain identical views of routes, retained messages, AuthN/AuthZ/Banned/Rule
//! tables, global client ownership, cluster membership, dynamic config, and replicated DS.

use super::types::{ApplyOutcome, ClusterMember, RaftCommand};
use crate::mq::{queue_dlq_stream_id, queue_ds_stream_id, QueueConfig};
use crate::protocol::{
    ClusterSnapshot, ForwardedMessage, NodeRole, ReplicatedAclRule, ReplicatedApiKey,
    ReplicatedBanned, ReplicatedDashboardUser, ReplicatedRule, ReplicatedUser, RlogEntry,
    SharedDispatchStrategy,
};
use crate::replicated_ds::DsState;
use crate::streams::{stream_ds_stream_id, StreamConfig};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Deterministic Core state machine applied in strict log index order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreStateMachine {
    /// Monotonic count of applied replication log mutations.
    pub rlog_seq: u64,
    /// Regular MQTT topic routes (`filter -> set of owning node IDs`).
    pub routes: BTreeMap<String, BTreeSet<String>>,
    /// Shared subscription routes (`(group, filter) -> set of owning node IDs`).
    pub shared_routes: BTreeMap<(String, String), BTreeSet<String>>,
    /// Authoritative retained MQTT messages (`topic -> message`).
    pub retained: BTreeMap<String, ForwardedMessage>,
    /// Replicated built-in AuthN users (`username -> user`).
    pub users: BTreeMap<String, ReplicatedUser>,
    /// Ordered AuthZ ACL rule list.
    pub acl_rules: Vec<ReplicatedAclRule>,
    /// Replicated banned entries (`key -> entry`).
    pub banned: BTreeMap<String, ReplicatedBanned>,
    /// Replicated SQL rule definitions (`rule_id -> rule`).
    pub rules: BTreeMap<String, ReplicatedRule>,
    /// Global client ownership registry (`client_id -> owner_node_id`).
    pub clients: BTreeMap<String, String>,
    /// Authoritative Core/Replicant cluster members (`node_id -> member`).
    pub members: BTreeMap<String, ClusterMember>,
    /// Active cluster-wide shared subscription dispatch strategy.
    pub shared_strategy: SharedDispatchStrategy,
    /// Replicated durable message streams & offline QoS 1/2 session queues.
    #[serde(default)]
    pub ds: DsState,
    /// Authoritative live cluster-wide configuration overrides.
    #[serde(default)]
    pub cluster_config: BTreeMap<String, String>,
    /// Replicated MQTT Queue (`$q/`) definitions.
    #[serde(default)]
    pub queues: BTreeMap<String, QueueConfig>,
    /// Replicated MQTT Stream (`$s/`) definitions.
    #[serde(default)]
    pub streams: BTreeMap<String, StreamConfig>,
    /// Dashboard users keyed by username.
    #[serde(default)]
    pub dashboard_users: BTreeMap<String, ReplicatedDashboardUser>,
    /// Revoked JWT identifiers and expiration times in Unix seconds.
    #[serde(default)]
    pub revoked_jtis: BTreeMap<String, u64>,
    /// Management API keys indexed by application ID.
    #[serde(default)]
    pub api_keys: BTreeMap<String, ReplicatedApiKey>,
}

// Bincode has no field names or struct length, so serde defaults alone cannot
// read the previous on-disk layout. The outer config follows the old state.
#[derive(Deserialize)]
#[serde(remote = "CoreStateMachine")]
pub(super) struct LegacyState {
    rlog_seq: u64,
    routes: BTreeMap<String, BTreeSet<String>>,
    shared_routes: BTreeMap<(String, String), BTreeSet<String>>,
    retained: BTreeMap<String, ForwardedMessage>,
    users: BTreeMap<String, ReplicatedUser>,
    acl_rules: Vec<ReplicatedAclRule>,
    banned: BTreeMap<String, ReplicatedBanned>,
    rules: BTreeMap<String, ReplicatedRule>,
    clients: BTreeMap<String, String>,
    members: BTreeMap<String, ClusterMember>,
    shared_strategy: SharedDispatchStrategy,
    ds: DsState,
    cluster_config: BTreeMap<String, String>,
    queues: BTreeMap<String, QueueConfig>,
    streams: BTreeMap<String, StreamConfig>,
    #[serde(skip)]
    dashboard_users: BTreeMap<String, ReplicatedDashboardUser>,
    #[serde(skip)]
    revoked_jtis: BTreeMap<String, u64>,
    #[serde(skip)]
    api_keys: BTreeMap<String, ReplicatedApiKey>,
}

impl CoreStateMachine {
    /// Apply a single committed command deterministically and return its side-effect summary.
    pub fn apply(&mut self, cmd: &RaftCommand) -> ApplyOutcome {
        match cmd {
            RaftCommand::NoOp => ApplyOutcome::None,
            RaftCommand::ApplyRlog {
                origin_node,
                entries,
            } => self.apply_rlog_batch(origin_node, entries),
            RaftCommand::RegisterClient { client_id, node_id } => {
                let previous_owner = self.clients.insert(client_id.clone(), node_id.clone());
                ApplyOutcome::ClientRegistered {
                    client_id: client_id.clone(),
                    new_owner: node_id.clone(),
                    previous_owner,
                }
            }
            RaftCommand::UnregisterClient { client_id, node_id } => {
                if self.clients.get(client_id).is_some_and(|o| o == node_id) {
                    self.clients.remove(client_id);
                }
                ApplyOutcome::ClientUnregistered {
                    client_id: client_id.clone(),
                }
            }
            RaftCommand::AddMember(member) => {
                self.members.insert(member.node_id.clone(), member.clone());
                ApplyOutcome::MemberAdded(member.clone())
            }
            RaftCommand::RemoveMember { node_id } => {
                self.members.remove(node_id);
                let purge = RlogEntry::PurgeNode(node_id.clone());
                self.rlog_seq += 1;
                self.apply_rlog_entry(&purge);
                ApplyOutcome::MemberRemoved {
                    node_id: node_id.clone(),
                    purge_entry: purge,
                }
            }
            RaftCommand::AddVoter {
                node_id,
                cluster_addr,
            } => self.apply_add_voter(node_id, cluster_addr),
            RaftCommand::RemoveVoter { node_id } => {
                self.members.remove(node_id);
                ApplyOutcome::VoterRemoved {
                    node_id: node_id.clone(),
                }
            }
            RaftCommand::DsAppendBatch {
                stream_id,
                records,
                max_retention,
            } => {
                let (first_seq, last_seq) =
                    self.ds.append_batch(stream_id, records, *max_retention);
                ApplyOutcome::DsBatchAppended {
                    stream_id: stream_id.clone(),
                    first_seq,
                    last_seq,
                }
            }
            RaftCommand::DsAckCursor {
                stream_id,
                consumer_id,
                ack_seq,
                prune_acked,
            } => {
                let updated = self
                    .ds
                    .ack_cursor(stream_id, consumer_id, *ack_seq, *prune_acked);
                ApplyOutcome::DsCursorAcked {
                    stream_id: stream_id.clone(),
                    consumer_id: consumer_id.clone(),
                    ack_seq: updated,
                }
            }
            RaftCommand::UpdateClusterConfig { patch } => {
                for (k, v) in patch {
                    self.cluster_config.insert(k.clone(), v.clone());
                }
                self.rlog_seq += 1;
                ApplyOutcome::ClusterConfigUpdated {
                    patch: patch.clone(),
                }
            }
            RaftCommand::SetSharedStrategy(strategy) => {
                self.shared_strategy = *strategy;
                self.rlog_seq += 1;
                ApplyOutcome::SharedStrategyChanged(*strategy)
            }
            RaftCommand::DeleteClusterConfigKeys { keys } => {
                let removed: Vec<_> = keys
                    .iter()
                    .filter(|key| self.cluster_config.remove(*key).is_some())
                    .cloned()
                    .collect();
                if !removed.is_empty() {
                    self.rlog_seq += 1;
                }
                ApplyOutcome::ClusterConfigKeysDeleted { keys: removed }
            }
        }
    }

    /// Apply a single [`RlogEntry`] mutation directly onto this state machine.
    pub fn apply_rlog_entry(&mut self, entry: &RlogEntry) {
        match entry {
            RlogEntry::RouteAdd { .. }
            | RlogEntry::RouteDel { .. }
            | RlogEntry::SharedAdd { .. }
            | RlogEntry::SharedDel { .. }
            | RlogEntry::RetainedPut(_)
            | RlogEntry::RetainedDel(_)
            | RlogEntry::PurgeNode(_) => self.apply_routing_rlog(entry),
            _ => self.apply_metadata_rlog(entry),
        }
    }

    /// Export a [`ClusterSnapshot`] suitable for bootstrapping Replicant nodes.
    pub fn to_cluster_snapshot(&self) -> ClusterSnapshot {
        ClusterSnapshot {
            seq: self.rlog_seq,
            routes: self
                .routes
                .iter()
                .map(|(f, nodes)| (f.clone(), nodes.iter().cloned().collect()))
                .collect(),
            shared_routes: self
                .shared_routes
                .iter()
                .map(|((g, f), nodes)| (g.clone(), f.clone(), nodes.iter().cloned().collect()))
                .collect(),
            retained: self.retained.values().cloned().collect(),
            users: self.users.values().cloned().collect(),
            acl_rules: self.acl_rules.clone(),
            banned: self
                .banned
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            rules: self.rules.values().cloned().collect(),
            shared_strategy: self.shared_strategy,
            cluster_config: self.cluster_config.clone(),
            queues: self.queues.values().cloned().collect(),
            streams: self.streams.values().cloned().collect(),
            dashboard_users: self.dashboard_users.values().cloned().collect(),
            revoked_jtis: self
                .revoked_jtis
                .iter()
                .map(|(jti, expiry)| (jti.clone(), *expiry))
                .collect(),
            api_keys: self.api_keys.values().cloned().collect(),
        }
    }

    fn apply_rlog_batch(
        &mut self,
        origin_node: &Option<String>,
        entries: &[RlogEntry],
    ) -> ApplyOutcome {
        if !entries.is_empty() {
            self.rlog_seq += 1;
            for entry in entries {
                self.apply_rlog_entry(entry);
            }
        }
        ApplyOutcome::RlogApplied {
            origin_node: origin_node.clone(),
            entries: entries.to_vec(),
        }
    }

    fn apply_add_voter(&mut self, node_id: &str, cluster_addr: &str) -> ApplyOutcome {
        let mqtt_addr = self
            .members
            .get(node_id)
            .map(|m| m.mqtt_addr.clone())
            .unwrap_or_default();
        self.members.insert(
            node_id.to_string(),
            ClusterMember {
                node_id: node_id.to_string(),
                role: NodeRole::Core,
                cluster_addr: cluster_addr.to_string(),
                mqtt_addr,
                active: true,
            },
        );
        ApplyOutcome::VoterAdded {
            node_id: node_id.to_string(),
            cluster_addr: cluster_addr.to_string(),
        }
    }

    fn apply_routing_rlog(&mut self, entry: &RlogEntry) {
        match entry {
            RlogEntry::RouteAdd { filter, node_id } => {
                self.routes
                    .entry(filter.clone())
                    .or_default()
                    .insert(node_id.clone());
            }
            RlogEntry::RouteDel { filter, node_id } => {
                if let Some(set) = self.routes.get_mut(filter) {
                    set.remove(node_id);
                    if set.is_empty() {
                        self.routes.remove(filter);
                    }
                }
            }
            RlogEntry::SharedAdd {
                group,
                filter,
                node_id,
            } => {
                self.shared_routes
                    .entry((group.clone(), filter.clone()))
                    .or_default()
                    .insert(node_id.clone());
            }
            RlogEntry::SharedDel {
                group,
                filter,
                node_id,
            } => {
                let key = (group.clone(), filter.clone());
                if let Some(set) = self.shared_routes.get_mut(&key) {
                    set.remove(node_id);
                    if set.is_empty() {
                        self.shared_routes.remove(&key);
                    }
                }
            }
            RlogEntry::RetainedPut(msg) => {
                self.retained.insert(msg.topic.clone(), msg.clone());
            }
            RlogEntry::RetainedDel(topic) => {
                self.retained.remove(topic);
            }
            RlogEntry::PurgeNode(dead_node) => self.purge_node_routes(dead_node),
            _ => {}
        }
    }

    fn purge_node_routes(&mut self, dead_node: &str) {
        self.routes.retain(|_, set| {
            set.remove(dead_node);
            !set.is_empty()
        });
        self.shared_routes.retain(|_, set| {
            set.remove(dead_node);
            !set.is_empty()
        });
        self.clients.retain(|_, owner| owner != dead_node);
    }

    fn apply_metadata_rlog(&mut self, entry: &RlogEntry) {
        match entry {
            RlogEntry::DashboardUserPut(user) => {
                self.dashboard_users
                    .insert(user.username.clone(), user.clone());
            }
            RlogEntry::DashboardUserDel(username) => {
                self.dashboard_users.remove(username);
            }
            RlogEntry::ApiKeyPut(key) => {
                self.api_keys.insert(key.app_id.clone(), key.clone());
            }
            RlogEntry::ApiKeyDel(app_id) => {
                self.api_keys.remove(app_id);
            }
            RlogEntry::JwtRevoke {
                jti,
                expires_at_secs,
            } => {
                record_revocation(&mut self.revoked_jtis, jti, *expires_at_secs);
            }
            RlogEntry::UserPut(user) => {
                self.users.insert(user.username.clone(), user.clone());
            }
            RlogEntry::UserDel(username) => {
                self.users.remove(username);
            }
            RlogEntry::AclSet(rules) => {
                self.acl_rules = rules.clone();
            }
            RlogEntry::AclPut(rule) => {
                self.acl_rules.retain(|r| r.id != rule.id);
                self.acl_rules.push(rule.clone());
            }
            RlogEntry::AclDel(rule_id) => {
                self.acl_rules.retain(|r| r.id != *rule_id);
            }
            RlogEntry::BannedPut { key, entry } => {
                self.banned.insert(key.clone(), entry.clone());
            }
            RlogEntry::BannedDel(key) => {
                self.banned.remove(key);
            }
            RlogEntry::RulePut(rule) => {
                self.rules.insert(rule.id.clone(), rule.clone());
            }
            RlogEntry::RuleDel(rule_id) => {
                self.rules.remove(rule_id);
            }
            RlogEntry::SharedStrategySet(strategy) => {
                self.shared_strategy = *strategy;
            }
            RlogEntry::ClusterConfigPatch(patch) => {
                for (k, v) in patch {
                    self.cluster_config.insert(k.clone(), v.clone());
                }
            }
            RlogEntry::ClusterConfigDel(keys) => {
                for key in keys {
                    self.cluster_config.remove(key);
                }
            }
            RlogEntry::QueuePut(cfg) => {
                self.queues.insert(cfg.name.clone(), cfg.clone());
            }
            RlogEntry::QueueDel(name) => {
                self.queues.remove(name);
                self.ds.delete_stream(&queue_ds_stream_id(name));
                self.ds.delete_stream(&queue_dlq_stream_id(name));
            }
            RlogEntry::StreamPut(cfg) => {
                self.streams.insert(cfg.name.clone(), cfg.clone());
            }
            RlogEntry::StreamDel(name) => {
                self.streams.remove(name);
                self.ds.delete_stream(&stream_ds_stream_id(name));
            }
            _ => {}
        }
    }
}

/// Apply the same bounded, clock-independent policy in Raft and its local mirror.
pub(crate) fn record_revocation(revoked: &mut BTreeMap<String, u64>, jti: &str, expiry: u64) {
    revoked.insert(jti.to_owned(), expiry);
    if revoked.len() > 10_000 {
        let (oldest, _) = revoked
            .iter()
            .min_by_key(|(id, expiry)| (*expiry, *id))
            .unwrap();
        revoked.remove(&oldest.clone());
    }
}

#[test]
fn revocation_limit_is_deterministic_across_apply_orders() {
    let mut a = CoreStateMachine::default();
    let mut b = CoreStateMachine::default();
    let revoke = |i| RlogEntry::JwtRevoke {
        jti: format!("jwt-{i:05}"),
        expires_at_secs: if i >= 9999 { 1 } else { 2 },
    };
    for i in 0..10_002 {
        a.apply_rlog_entry(&revoke(i));
        b.apply_rlog_entry(&revoke(10_001 - i));
    }
    assert_eq!(a, b);
    assert_eq!(a.revoked_jtis.len(), 10_000);
    assert!(!a.revoked_jtis.contains_key("jwt-09999"));
    assert!(!a.revoked_jtis.contains_key("jwt-10000"));
    assert_eq!(a.revoked_jtis["jwt-10001"], 1);
}
