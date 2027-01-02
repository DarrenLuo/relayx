//! Public cluster metadata (`rlog`) and DS replication facade methods on [`ClusterEngine`].

use super::ClusterEngine;
use crate::bpapi::{required_capability_for_rlog, CapabilityFlags};
use crate::protocol::{
    ClusterFrame, ForwardedMessage, NodeRole, ReplicatedAclRule, ReplicatedApiKey,
    ReplicatedBanned, ReplicatedDashboardUser, ReplicatedRule, ReplicatedUser, RlogEntry,
};
use crate::raft::RaftCommand;
use crate::replicated_ds::{DsInputRecord, ShardDsCommand};
use std::sync::atomic::Ordering;
use std::sync::Arc;

impl ClusterEngine {
    /// Replicate a retained message update across the cluster.
    pub fn replicate_retained_put(&self, msg: ForwardedMessage) {
        if self.config.enabled {
            self.replicate_metadata_entry(RlogEntry::RetainedPut(msg));
        }
    }

    /// Replicate a retained message deletion across the cluster.
    pub fn replicate_retained_del(&self, topic: String) {
        if self.config.enabled {
            self.replicate_metadata_entry(RlogEntry::RetainedDel(topic));
        }
    }

    /// Replicate a dashboard account and its password version.
    pub fn replicate_dashboard_user_put(&self, user: ReplicatedDashboardUser) {
        self.replicate_metadata_entry(RlogEntry::DashboardUserPut(user));
    }

    /// Remove a dashboard account by username across the cluster.
    pub fn replicate_dashboard_user_del(&self, username: &str) {
        self.replicate_metadata_entry(RlogEntry::DashboardUserDel(username.to_owned()));
    }

    /// Replicate a dashboard token revocation with its expiration in Unix seconds.
    pub fn replicate_jwt_revoke(&self, jti: String, expires_at_secs: u64) {
        self.replicate_metadata_entry(RlogEntry::JwtRevoke {
            jti,
            expires_at_secs,
        });
    }

    /// Replicate a management API credential.
    pub fn replicate_api_key_put(&self, key: ReplicatedApiKey) {
        self.replicate_metadata_entry(RlogEntry::ApiKeyPut(key));
    }

    /// Remove a management API credential by application ID across the cluster.
    pub fn replicate_api_key_del(&self, app_id: &str) {
        self.replicate_metadata_entry(RlogEntry::ApiKeyDel(app_id.to_owned()));
    }

    /// Return the mirrored dashboard accounts.
    pub fn list_replicated_dashboard_users(&self) -> Vec<ReplicatedDashboardUser> {
        self.replicated_dashboard_users
            .iter()
            .map(|u| u.value().clone())
            .collect()
    }

    /// Return the mirrored revoked JWT identifiers and expiration times in Unix seconds.
    pub fn list_replicated_revoked_jtis(&self) -> Vec<(String, u64)> {
        self.replicated_revoked_jtis
            .read()
            .iter()
            .map(|(jti, expiry)| (jti.clone(), *expiry))
            .collect()
    }

    /// Return the mirrored management API credentials.
    pub fn list_replicated_api_keys(&self) -> Vec<ReplicatedApiKey> {
        self.replicated_api_keys
            .iter()
            .map(|key| key.value().clone())
            .collect()
    }

    /// Replicate a built-in AuthN user creation/update across the cluster.
    pub fn replicate_user_put(&self, user: ReplicatedUser) {
        self.replicate_metadata_entry(RlogEntry::UserPut(user));
    }

    /// Replicate a built-in AuthN user deletion across the cluster.
    pub fn replicate_user_del(&self, username: String) {
        self.replicate_metadata_entry(RlogEntry::UserDel(username));
    }

    /// Replicate full AuthZ ACL rule list replacement across the cluster.
    pub fn replicate_acl_set(&self, rules: Vec<ReplicatedAclRule>) {
        self.replicate_metadata_entry(RlogEntry::AclSet(rules));
    }

    /// Replicate single AuthZ ACL rule upsert across the cluster.
    pub fn replicate_acl_put(&self, rule: ReplicatedAclRule) {
        self.replicate_metadata_entry(RlogEntry::AclPut(rule));
    }

    /// Replicate single AuthZ ACL rule deletion across the cluster.
    pub fn replicate_acl_del(&self, rule_id: String) {
        self.replicate_metadata_entry(RlogEntry::AclDel(rule_id));
    }

    /// Replicate a Banned entry addition across the cluster.
    pub fn replicate_banned_put(&self, key: String, entry: ReplicatedBanned) {
        self.replicate_metadata_entry(RlogEntry::BannedPut { key, entry });
    }

    /// Replicate a Banned entry removal across the cluster.
    pub fn replicate_banned_del(&self, key: String) {
        self.replicate_metadata_entry(RlogEntry::BannedDel(key));
    }

    /// Replicate a SQL Rule upsert across the cluster.
    pub fn replicate_rule_put(&self, rule: ReplicatedRule) {
        self.replicate_metadata_entry(RlogEntry::RulePut(rule));
    }

    /// Replicate a SQL Rule deletion across the cluster.
    pub fn replicate_rule_del(&self, rule_id: String) {
        self.replicate_metadata_entry(RlogEntry::RuleDel(rule_id));
    }

    pub(crate) fn replicate_metadata_entry(&self, entry: RlogEntry) {
        if !self.config.enabled {
            self.apply_rlog_locally(&entry, false);
        } else if self.config.role == NodeRole::Core {
            self.submit_core_rlog(vec![entry], Some(self.config.node_id.clone()));
        } else if let Some(core) =
            self.pick_core_link_with_cap(required_capability_for_rlog(&entry))
        {
            if core
                .ctrl_tx
                .try_send(ClusterFrame::MetadataWrite {
                    origin_node: self.config.node_id.clone(),
                    entry,
                })
                .is_err()
            {
                tracing::warn!("Core unavailable, retry metadata write");
            }
        }
    }

    pub(crate) fn replicate_ds_append(
        self: &Arc<Self>,
        stream_id: String,
        records: Vec<DsInputRecord>,
        max_retention: Option<usize>,
    ) {
        self.replicate_ds_append_with_bytes(stream_id, records, max_retention, None);
    }

    pub(crate) fn replicate_ds_append_with_bytes(
        self: &Arc<Self>,
        stream_id: String,
        records: Vec<DsInputRecord>,
        max_records: Option<usize>,
        max_bytes: Option<usize>,
    ) {
        if !self.config.enabled || records.is_empty() {
            return;
        }
        if self.is_multi_raft_ds_active() {
            self.enqueue_shard_ds_write(ShardDsCommand::AppendBatch {
                stream_id,
                records,
                max_records,
                max_bytes,
            });
            return;
        }
        if self.config.role == NodeRole::Core {
            self.enqueue_raft_write(RaftCommand::DsAppendBatch {
                stream_id,
                records,
                max_retention: max_records,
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
                    max_retention: max_records,
                });
            }
        }
    }

    pub(crate) fn replicate_ds_ack(
        self: &Arc<Self>,
        stream_id: String,
        consumer_id: String,
        ack_seq: u64,
        prune_acked: bool,
    ) {
        if !self.config.enabled {
            return;
        }
        if self.is_multi_raft_ds_active() {
            self.enqueue_shard_ds_write(ShardDsCommand::AckCursor {
                stream_id,
                consumer_id,
                ack_seq,
                prune_acked,
            });
            return;
        }
        if self.config.role == NodeRole::Core {
            self.enqueue_raft_write(RaftCommand::DsAckCursor {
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

    pub(crate) fn replicate_ds_prune_retention(
        self: &Arc<Self>,
        stream_id: String,
        cutoff_ms: Option<u64>,
        max_records: Option<usize>,
        max_bytes: Option<usize>,
    ) {
        if !self.config.enabled || !self.is_multi_raft_ds_active() {
            return;
        }
        self.enqueue_shard_ds_write(ShardDsCommand::PruneRetention {
            stream_id,
            cutoff_ms,
            max_records,
            max_bytes,
        });
    }

    pub(crate) fn replicate_ds_delete_stream(self: &Arc<Self>, stream_id: String) {
        if !self.config.enabled || !self.is_multi_raft_ds_active() {
            return;
        }
        self.enqueue_shard_ds_write(ShardDsCommand::DeleteStream { stream_id });
    }
}
