//! Public cluster metadata (`rlog`) and DS replication facade methods on [`ClusterEngine`].

use super::ClusterEngine;
use crate::bpapi::{required_capability_for_rlog, CapabilityFlags};
use crate::protocol::{
    ClusterFrame, ForwardedMessage, NodeRole, ReplicatedAclRule, ReplicatedBanned, ReplicatedRule,
    ReplicatedUser, RlogEntry,
};
use crate::raft::RaftCommand;
use crate::replicated_ds::DsInputRecord;
use std::sync::atomic::Ordering;

impl ClusterEngine {
    /// Replicate a retained message update across the cluster.
    pub fn replicate_retained_put(&self, msg: ForwardedMessage) {
        if !self.config.enabled {
            return;
        }
        self.core_retained.insert(msg.topic.clone(), msg.clone());
        self.replicate_metadata_entry(RlogEntry::RetainedPut(msg));
    }

    /// Replicate a retained message deletion across the cluster.
    pub fn replicate_retained_del(&self, topic: String) {
        if !self.config.enabled {
            return;
        }
        self.core_retained.remove(&topic);
        self.replicate_metadata_entry(RlogEntry::RetainedDel(topic));
    }

    /// Replicate a built-in AuthN user creation/update across the cluster.
    pub fn replicate_user_put(&self, user: ReplicatedUser) {
        self.replicated_users
            .insert(user.username.clone(), user.clone());
        if self.config.enabled {
            self.replicate_metadata_entry(RlogEntry::UserPut(user));
        }
    }

    /// Replicate a built-in AuthN user deletion across the cluster.
    pub fn replicate_user_del(&self, username: String) {
        self.replicated_users.remove(&username);
        if self.config.enabled {
            self.replicate_metadata_entry(RlogEntry::UserDel(username));
        }
    }

    /// Replicate full AuthZ ACL rule list replacement across the cluster.
    pub fn replicate_acl_set(&self, rules: Vec<ReplicatedAclRule>) {
        *self.replicated_acl.write() = rules.clone();
        if self.config.enabled {
            self.replicate_metadata_entry(RlogEntry::AclSet(rules));
        }
    }

    /// Replicate single AuthZ ACL rule upsert across the cluster.
    pub fn replicate_acl_put(&self, rule: ReplicatedAclRule) {
        {
            let mut rules = self.replicated_acl.write();
            rules.retain(|r| r.id != rule.id);
            rules.push(rule.clone());
        }
        if self.config.enabled {
            self.replicate_metadata_entry(RlogEntry::AclPut(rule));
        }
    }

    /// Replicate single AuthZ ACL rule deletion across the cluster.
    pub fn replicate_acl_del(&self, rule_id: String) {
        self.replicated_acl.write().retain(|r| r.id != rule_id);
        if self.config.enabled {
            self.replicate_metadata_entry(RlogEntry::AclDel(rule_id));
        }
    }

    /// Replicate a Banned entry addition across the cluster.
    pub fn replicate_banned_put(&self, key: String, entry: ReplicatedBanned) {
        self.replicated_banned.insert(key.clone(), entry.clone());
        if self.config.enabled {
            self.replicate_metadata_entry(RlogEntry::BannedPut { key, entry });
        }
    }

    /// Replicate a Banned entry removal across the cluster.
    pub fn replicate_banned_del(&self, key: String) {
        self.replicated_banned.remove(&key);
        if self.config.enabled {
            self.replicate_metadata_entry(RlogEntry::BannedDel(key));
        }
    }

    /// Replicate a SQL Rule upsert across the cluster.
    pub fn replicate_rule_put(&self, rule: ReplicatedRule) {
        self.replicated_rules.insert(rule.id.clone(), rule.clone());
        if self.config.enabled {
            self.replicate_metadata_entry(RlogEntry::RulePut(rule));
        }
    }

    /// Replicate a SQL Rule deletion across the cluster.
    pub fn replicate_rule_del(&self, rule_id: String) {
        self.replicated_rules.remove(&rule_id);
        if self.config.enabled {
            self.replicate_metadata_entry(RlogEntry::RuleDel(rule_id));
        }
    }

    pub(crate) fn replicate_metadata_entry(&self, entry: RlogEntry) {
        if self.config.role == NodeRole::Core {
            self.submit_core_rlog(vec![entry], Some(self.config.node_id.clone()));
        } else if let Some(core) = self.pick_core_link() {
            let req = required_capability_for_rlog(&entry);
            if core.negotiation.negotiated_capabilities.contains(req) {
                let _ = core.ctrl_tx.try_send(ClusterFrame::MetadataWrite {
                    origin_node: self.config.node_id.clone(),
                    entry,
                });
            }
        }
    }

    pub(crate) fn replicate_ds_append(
        &self,
        stream_id: String,
        records: Vec<DsInputRecord>,
        max_retention: Option<usize>,
    ) {
        if !self.config.enabled || records.is_empty() {
            return;
        }
        if self.config.role == NodeRole::Core {
            let _ = self.raft_write_tx.send(RaftCommand::DsAppendBatch {
                stream_id,
                records,
                max_retention,
            });
        } else if let Some(core) = self.pick_core_link() {
            if core
                .negotiation
                .negotiated_capabilities
                .contains(CapabilityFlags::REPLICATED_DS)
            {
                let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
                let _ = core.ctrl_tx.try_send(ClusterFrame::DsAppendReq {
                    req_id,
                    stream_id,
                    records,
                    max_retention,
                });
            }
        }
    }

    pub(crate) fn replicate_ds_ack(
        &self,
        stream_id: String,
        consumer_id: String,
        ack_seq: u64,
        prune_acked: bool,
    ) {
        if !self.config.enabled {
            return;
        }
        if self.config.role == NodeRole::Core {
            let _ = self.raft_write_tx.send(RaftCommand::DsAckCursor {
                stream_id,
                consumer_id,
                ack_seq,
                prune_acked,
            });
        } else if let Some(core) = self.pick_core_link() {
            if core
                .negotiation
                .negotiated_capabilities
                .contains(CapabilityFlags::REPLICATED_DS)
            {
                let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
                let _ = core.ctrl_tx.try_send(ClusterFrame::DsAckReq {
                    req_id,
                    stream_id,
                    consumer_id,
                    ack_seq,
                    prune_acked,
                });
            }
        }
    }
}
