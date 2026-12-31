//! Durable storage statistics and CRC32-verified JSON backup export / import.

use super::cluster_cb::msg_to_forwarded;
use super::Broker;
use crate::cm::now_epoch_ms;
use crate::retainer::Retainer;
use relayx_cluster::{ReplicatedAclRule, ReplicatedBanned, ReplicatedRule, ReplicatedUser};
use relayx_storage::{DurableStorageStats, StorageBackup, StorageSnapshot};
use std::sync::atomic::Ordering;
use std::sync::Arc;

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
        let mut snap = StorageBackup::parse_and_verify(json)?;
        // Validate SQL and actions before replacing any live or persisted state.
        if !snap.rules.is_empty() {
            let validator = relayx_rule_engine::RuleEngine::new(None);
            for rule in snap.rules.values() {
                validator
                    .create_or_update_rule(rule.clone())
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            }
        }
        let cluster_enabled = self.cluster.config.enabled;
        self.hydrate_backup_retained(&mut snap, cluster_enabled)?;
        self.hydrate_backup_security(&snap, cluster_enabled);
        self.hydrate_backup_rules(&snap, cluster_enabled);

        Ok(snap)
    }

    fn hydrate_backup_retained(
        &self,
        snap: &mut StorageSnapshot,
        cluster_enabled: bool,
    ) -> std::io::Result<()> {
        // Filter before compacting so storage and cluster reconciliation see the same set.
        let mut live = Vec::new();
        snap.retained.retain(|_, r| {
            let Some(msg) = Retainer::hydrate_stored(r.clone(), now_epoch_ms()) else {
                return false;
            };
            live.push(msg);
            true
        });
        let bytes: usize = live.iter().map(|msg| msg.payload.len()).sum();
        if (self.config.max_retained_messages != 0
            && live.len() > self.config.max_retained_messages)
            || (self.config.max_retained_bytes != 0 && bytes > self.config.max_retained_bytes)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "backup exceeds retained message limits",
            ));
        }
        if let Some(st) = &self.storage {
            st.compact(snap)?;
        }
        for topic in self.retainer.clear() {
            if cluster_enabled && !snap.retained.contains_key(&topic) {
                self.cluster.replicate_retained_del(topic);
            }
        }
        for msg in live {
            self.retainer
                .try_store(Arc::clone(&msg))
                .map_err(std::io::Error::other)?;
            if cluster_enabled {
                self.cluster.replicate_retained_put(msg_to_forwarded(
                    &msg,
                    &self.cluster.config.node_id,
                    None,
                ));
            }
        }
        self.metrics
            .retained_count
            .store(self.retainer.len() as u64, Ordering::Relaxed);
        Ok(())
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
