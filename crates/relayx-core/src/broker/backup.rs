//! Durable storage statistics and CRC32-verified JSON backup export / import.

use super::cluster_cb::msg_to_forwarded;
use super::Broker;
use crate::router::Message;
use bytes::Bytes;
use relayx_cluster::{ReplicatedAclRule, ReplicatedBanned, ReplicatedRule, ReplicatedUser};
use relayx_proto::{MqttStr, PublishProperties, QoS};
use relayx_storage::{DurableStorageStats, StorageBackup, StorageSnapshot};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

impl Broker {
    /// Return live durable storage statistics (segment counts, disk usage, quota, sync mode, evictions).
    pub fn storage_stats(&self) -> Option<DurableStorageStats> {
        self.durable_storage.as_ref().map(|ds| ds.stats())
    }

    /// Export a CRC32-verified JSON backup of broker state (for `/api/v5/data/export` & CLI backup).
    ///
    /// Uses `SegmentedDurableStorage::export_backup_json()` when persistent storage is enabled,
    /// or synthesizes an atomic in-memory [`StorageBackup`] snapshot when running without `data_dir`.
    pub fn export_backup_json(&self) -> std::io::Result<String> {
        if let Some(ds) = &self.durable_storage {
            return ds.export_backup_json();
        }
        if let Some(st) = &self.storage {
            let snap = st.load_snapshot()?;
            return StorageBackup::from_snapshot(snap).to_json();
        }
        let mut snap = StorageSnapshot::default();
        for retained in self.retainer.export_raw_retained() {
            snap.retained.insert(retained.topic.clone(), retained);
        }
        for u_val in self.security.list_users() {
            if let Some(uid) = u_val.get("user_id").and_then(|v| v.as_str()) {
                if let Some(stored) = self.security.get_stored_user(uid) {
                    snap.users.insert(stored.username.clone(), stored);
                }
            }
        }
        for rule in self.security.list_acl_rules() {
            snap.acl_rules.push(rule);
        }
        for b in self.security.list_banned() {
            snap.banned.insert(format!("{}:{}", b.as_type, b.who), b);
        }
        for r in self.rules.list_rules() {
            snap.rules.insert(
                r.id.clone(),
                relayx_storage::StoredRule {
                    id: r.id,
                    name: r.name,
                    sql: r.sql,
                    actions: r.actions,
                    enable: r.enable,
                    description: r.description,
                },
            );
        }
        StorageBackup::from_snapshot(snap).to_json()
    }

    /// Import a CRC32-verified JSON backup (for `/api/v5/data/import` & CLI restore), persisting
    /// to durable storage when configured, immediately hydrating live broker state, and replicating
    /// restored metadata across the cluster when clustering is enabled.
    pub fn import_backup_json(&self, json: &str) -> std::io::Result<StorageSnapshot> {
        let snap = StorageBackup::parse_and_verify(json)?;
        // Validate SQL and actions before replacing any live or persisted state.
        if !snap.rules.is_empty() {
            let validator = relayx_rule_engine::RuleEngine::new(None);
            for rule in snap.rules.values() {
                validator
                    .create_or_update_rule(rule.clone())
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            }
        }
        if let Some(st) = &self.storage {
            st.compact(&snap)?;
        }

        let cluster_enabled = self.cluster.config.enabled;
        self.hydrate_backup_retained(&snap, cluster_enabled);
        self.hydrate_backup_security(&snap, cluster_enabled);
        self.hydrate_backup_rules(&snap, cluster_enabled);

        Ok(snap)
    }

    fn hydrate_backup_retained(&self, snap: &StorageSnapshot, cluster_enabled: bool) {
        for topic in self.retainer.clear() {
            if cluster_enabled && !snap.retained.contains_key(&topic) {
                self.cluster.replicate_retained_del(topic);
            }
        }
        self.metrics.retained_count.store(0, Ordering::Relaxed);
        for r in snap.retained.values() {
            let msg = Arc::new(Message {
                topic: MqttStr::from(r.topic.clone()),
                payload: Bytes::from(r.payload.clone()),
                qos: QoS::from_u8(r.qos).unwrap_or(QoS::AtMostOnce),
                retain: true,
                sender_session_id: 0,
                properties: (r.message_expiry_interval.is_some() || r.content_type.is_some()).then(
                    || {
                        Box::new(PublishProperties {
                            message_expiry_interval: r.message_expiry_interval,
                            content_type: r.content_type.clone().map(MqttStr::from),
                            ..Default::default()
                        })
                    },
                ),
                created_at: Instant::now(),
            });
            let cnt = self.retainer.store(Arc::clone(&msg));
            self.metrics
                .retained_count
                .store(cnt as u64, Ordering::Relaxed);
            if cluster_enabled {
                self.cluster.replicate_retained_put(msg_to_forwarded(
                    &msg,
                    &self.cluster.config.node_id,
                    None,
                ));
            }
        }
    }

    fn hydrate_backup_security(&self, snap: &StorageSnapshot, cluster_enabled: bool) {
        for user in self.security.list_users() {
            if let Some(id) = user["user_id"].as_str() {
                if !snap.users.contains_key(id) {
                    self.security.remove_user(id);
                    if cluster_enabled {
                        self.cluster.replicate_user_del(id.to_owned());
                    }
                }
            }
        }
        for b in self.security.list_banned() {
            let key = format!("{}:{}", b.as_type, b.who);
            if !snap.banned.contains_key(&key) {
                self.security.unban(&b.as_type, &b.who);
                if cluster_enabled {
                    self.cluster.replicate_banned_del(key);
                }
            }
        }
        for u in snap.users.values() {
            self.security.upsert_stored_user(u.clone());
            if cluster_enabled {
                self.cluster.replicate_user_put(ReplicatedUser {
                    username: u.username.clone(),
                    password_hash: u.password_hash.clone(),
                    salt: u.salt.clone(),
                    is_superuser: u.is_superuser,
                });
            }
        }
        self.security.replace_acl_rules(snap.acl_rules.clone());
        if cluster_enabled {
            let replicated = snap
                .acl_rules
                .iter()
                .map(|r| ReplicatedAclRule {
                    id: r.id.clone(),
                    permission: r.permission.clone(),
                    action: r.action.clone(),
                    username: r.username.clone(),
                    clientid: r.clientid.clone(),
                    ipaddr: r.ipaddr.clone(),
                    topic: r.topic.clone(),
                })
                .collect();
            self.cluster.replicate_acl_set(replicated);
        }
        for (key, b) in &snap.banned {
            self.security.ban(
                b.as_type.clone(),
                b.who.clone(),
                b.reason.clone(),
                b.until_ms,
            );
            if cluster_enabled {
                self.cluster.replicate_banned_put(
                    key.clone(),
                    ReplicatedBanned {
                        who: b.who.clone(),
                        as_type: b.as_type.clone(),
                        reason: b.reason.clone(),
                        until_ms: b.until_ms,
                    },
                );
            }
        }
    }

    fn hydrate_backup_rules(&self, snap: &StorageSnapshot, cluster_enabled: bool) {
        for rule in self.rules.list_rules() {
            if !snap.rules.contains_key(&rule.id) {
                self.rules.delete_rule(&rule.id);
                if cluster_enabled {
                    self.cluster.replicate_rule_del(rule.id);
                }
            }
        }
        for r in snap.rules.values() {
            let _ = self.rules.create_or_update_rule(r.clone());
            if cluster_enabled {
                let actions_json = r
                    .actions
                    .iter()
                    .filter_map(|v| serde_json::to_string(v).ok())
                    .collect();
                self.cluster.replicate_rule_put(ReplicatedRule {
                    id: r.id.clone(),
                    name: r.name.clone(),
                    sql: r.sql.clone(),
                    actions_json,
                    enable: r.enable,
                    description: r.description.clone(),
                });
            }
        }
    }
}
