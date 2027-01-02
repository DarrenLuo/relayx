//! Durable storage statistics and CRC32-verified JSON backup export / import.

use super::Broker;
use crate::cm::now_epoch_ms;
use crate::retainer::Retainer;
use crate::router::Message;
use relayx_proto::{is_valid_topic_filter, is_valid_topic_name, QoS};
use relayx_rule_engine::SchemaDefinition;
use relayx_security::{
    normalize_and_validate_acl_rule, normalize_and_validate_ban, SecurityAdminError,
};
use relayx_storage::{
    DurableStorageStats, StorageBackup, StorageSnapshot, StoredAclRule, StoredAutoSubscribeRule,
    StoredBanned, StoredRule, StoredTopicRewriteRule, StoredUser,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

/// Schema identifier for portable broker backups, independent of the broker version.
pub const BACKUP_BUNDLE_FORMAT: &str = "relayx_backup_v1";

const BACKUP_SECTIONS: &[&str] = &[
    "users",
    "acl_rules",
    "banned",
    "rules",
    "auto_subscribe",
    "topic_rewrite",
    "schemas",
    "retained",
];

/// Retained message entry serialized inside a [`BrokerBackupBundle`].
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BackupRetainedItem {
    /// MQTT topic name.
    pub topic: String,
    /// UTF-8 message payload string.
    pub payload: String,
    /// MQTT QoS level (`0`, `1`, or `2`).
    #[serde(default)]
    pub qos: u8,
}

/// Complete portable snapshot of broker security, rules, routing, schemas, and retained state.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BrokerBackupBundle {
    /// Backup schema marker, absent in legacy exports.
    #[serde(default)]
    pub format: String,
    /// Broker crate version that produced the export.
    #[serde(default)]
    pub version: String,
    /// Export timestamp in Unix milliseconds.
    #[serde(default)]
    pub exported_at_ms: u64,
    /// Source broker cluster node ID.
    #[serde(default)]
    pub node: String,
    /// Exported MQTT authentication users.
    #[serde(default)]
    pub users: Vec<StoredUser>,
    /// Exported MQTT authorization ACL rules.
    #[serde(default)]
    pub acl_rules: Vec<StoredAclRule>,
    /// Exported banned client/user/IP entries.
    #[serde(default)]
    pub banned: Vec<StoredBanned>,
    /// Exported SQL rule engine definitions.
    #[serde(default)]
    pub rules: Vec<StoredRule>,
    /// Exported auto-subscribe rules.
    #[serde(default)]
    pub auto_subscribe: Vec<StoredAutoSubscribeRule>,
    /// Exported topic-rewrite rules.
    #[serde(default)]
    pub topic_rewrite: Vec<StoredTopicRewriteRule>,
    /// Exported payload schema registry definitions.
    #[serde(default)]
    pub schemas: Vec<SchemaDefinition>,
    /// Exported retained MQTT messages.
    #[serde(default)]
    pub retained: Vec<BackupRetainedItem>,
}

/// Successful row counts, serialized as the portable import response's imported object.
#[derive(Debug, Default, Serialize)]
pub struct BackupImportCounts {
    /// Accepted user credentials.
    pub users: usize,
    /// Merged ACL rules.
    pub acl_rules: usize,
    /// Installed bans.
    pub banned: usize,
    /// Compiled SQL rules.
    pub rules: usize,
    /// Installed auto-subscribe rules.
    pub auto_subscribe: usize,
    /// Compiled topic rewrites.
    pub topic_rewrite: usize,
    /// Installed schema definitions.
    pub schemas: usize,
    /// Restored retained messages.
    pub retained: usize,
    /// Rejected rows, reported separately from the counts.
    #[serde(skip)]
    pub errors: Vec<String>,
}

impl BackupImportCounts {
    /// Management response and audit outcome, including partial success.
    pub fn status(&self) -> &'static str {
        if self.errors.is_empty() {
            "ok"
        } else if self.users
            + self.acl_rules
            + self.banned
            + self.rules
            + self.auto_subscribe
            + self.topic_rewrite
            + self.schemas
            + self.retained
            > 0
        {
            "partial"
        } else {
            "failed"
        }
    }
}

/// A fatal envelope or persistence error. Invalid individual rows are reported in the counts.
#[derive(Debug, thiserror::Error)]
pub enum BackupImportError {
    /// Unrecognized, malformed, or unsupported portable backup.
    #[error("{0}")]
    Invalid(String),
    /// The local security store rejected a write.
    #[error(transparent)]
    Security(#[from] SecurityAdminError),
    /// The retained store could not accept a write.
    #[error(transparent)]
    Storage(#[from] std::io::Error),
}

// Deserialize each row independently, but leave non-array fields untouched for the
// bundle deserializer. No broker state changes until the envelope is valid.
fn read_rows<T: serde::de::DeserializeOwned>(
    raw: &mut Value,
    section: &str,
    errors: &mut Vec<String>,
    validate: impl Fn(T) -> Result<T, String>,
) -> Vec<T> {
    let Some(rows) = raw.get_mut(section).and_then(Value::as_array_mut) else {
        return Vec::new();
    };
    let mut accepted = Vec::with_capacity(rows.len());
    for (index, row) in rows.drain(..).enumerate() {
        let result = serde_json::from_value(row)
            .map_err(|err| err.to_string().chars().take(200).collect::<String>())
            .and_then(&validate);
        match result {
            Ok(entry) => accepted.push(entry),
            Err(reason) => errors.push(format!("{section}[{index}]: {reason}")),
        }
    }
    accepted
}

fn parse_backup_bundle(
    mut raw: Value,
    errors: &mut Vec<String>,
) -> serde_json::Result<BrokerBackupBundle> {
    Ok(BrokerBackupBundle {
        users: read_rows(&mut raw, "users", errors, |u: StoredUser| {
            if u.username.trim().is_empty() || u.password_hash.trim().is_empty() {
                return Err("username and password hash are required".into());
            }
            Ok(u)
        }),
        acl_rules: read_rows(&mut raw, "acl_rules", errors, |rule| {
            normalize_and_validate_acl_rule(rule).map_err(|err| err.to_string())
        }),
        banned: read_rows(&mut raw, "banned", errors, |mut ban: StoredBanned| {
            (ban.as_type, ban.who) = normalize_and_validate_ban(&ban.as_type, &ban.who)
                .map_err(|err| err.to_string())?;
            Ok(ban)
        }),
        auto_subscribe: read_rows(
            &mut raw,
            "auto_subscribe",
            errors,
            |a: StoredAutoSubscribeRule| {
                if a.topic.trim().is_empty() || !is_valid_topic_filter(&a.topic) {
                    return Err("invalid topic filter".into());
                }
                if a.qos > 2 || a.rh > 2 {
                    return Err("QoS and retain handling must be 0, 1, or 2".into());
                }
                Ok(a)
            },
        ),
        topic_rewrite: read_rows(
            &mut raw,
            "topic_rewrite",
            errors,
            |r: StoredTopicRewriteRule| {
                if !is_valid_topic_filter(&r.source_topic) || r.dest_topic.trim().is_empty() {
                    return Err("invalid source or destination topic".into());
                }
                Ok(r)
            },
        ),
        rules: read_rows(&mut raw, "rules", errors, Ok),
        schemas: read_rows(&mut raw, "schemas", errors, Ok),
        retained: read_rows(&mut raw, "retained", errors, Ok),
        ..serde_json::from_value(raw)?
    })
}

impl Broker {
    fn backup_users(&self) -> impl Iterator<Item = StoredUser> + '_ {
        self.security
            .list_users()
            .into_iter()
            .filter_map(|u| self.security.get_stored_user(u["user_id"].as_str()?))
    }

    fn backup_rules(&self) -> impl Iterator<Item = StoredRule> {
        self.rules.list_rules().into_iter().map(|r| StoredRule {
            id: r.id,
            name: r.name,
            sql: r.sql,
            actions: r.actions,
            enable: r.enable,
            description: r.description,
        })
    }

    /// Export a portable management bundle without the storage snapshot's binary metadata.
    pub fn export_backup_bundle(&self, exported_at_ms: u64) -> BrokerBackupBundle {
        let users = self.backup_users().collect();
        let rules = self.backup_rules().collect();
        let schemas: Vec<SchemaDefinition> = self
            .rules
            .schemas
            .list_schemas()
            .into_iter()
            .map(|s| SchemaDefinition {
                name: s.name,
                schema_type: s.schema_type,
                source: s.source,
                description: s.description,
                created_at_ms: s.created_at_ms,
                updated_at_ms: s.updated_at_ms,
            })
            .collect();

        let retained: Vec<BackupRetainedItem> = self
            .retainer
            .list_retained()
            .into_iter()
            .map(|m| BackupRetainedItem {
                topic: m.topic,
                payload: m.payload,
                qos: m.qos,
            })
            .collect();

        BrokerBackupBundle {
            format: BACKUP_BUNDLE_FORMAT.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            exported_at_ms,
            node: self.cluster.config.node_id.clone(),
            users,
            acl_rules: self.security.list_acl_rules(),
            banned: self.security.list_banned(),
            rules,
            auto_subscribe: self.security.auto_subscribe.list_rules(),
            topic_rewrite: self.security.topic_rewrite.list_rules(),
            schemas,
            retained,
        }
    }

    /// Validate and merge a typed bundle using the same row checks as JSON imports.
    pub fn import_backup_bundle(
        &self,
        bundle: BrokerBackupBundle,
    ) -> Result<BackupImportCounts, BackupImportError> {
        let raw = serde_json::to_value(bundle)
            .map_err(|err| BackupImportError::Invalid(err.to_string()))?;
        self.import_backup_value(raw)
    }

    /// Validate the original JSON envelope before defaults erase missing sections.
    /// Malformed rows do not prevent importing valid rows in the same section.
    pub fn import_backup_value(&self, raw: Value) -> Result<BackupImportCounts, BackupImportError> {
        let fields = raw
            .as_object()
            .ok_or_else(|| BackupImportError::Invalid("expected a backup object".into()))?;
        let has_metadata = fields.contains_key("version") && fields.contains_key("node");
        let has_section = BACKUP_SECTIONS
            .iter()
            .any(|key| fields.get(*key).is_some_and(Value::is_array));
        let mut counts = BackupImportCounts::default();
        let bundle = parse_backup_bundle(raw, &mut counts.errors)
            .map_err(|err| BackupImportError::Invalid(err.to_string()))?;
        match bundle.format.as_str() {
            BACKUP_BUNDLE_FORMAT => {}
            "" if has_metadata || has_section => {}
            "" => {
                return Err(BackupImportError::Invalid(
                    "unrecognized backup payload".into(),
                ))
            }
            _ => {
                return Err(BackupImportError::Invalid(
                    "unsupported backup format".into(),
                ))
            }
        }

        for user in bundle.users {
            let username = user.username.clone();
            match self.restore_user_replicated(user) {
                Ok(()) => counts.users += 1,
                Err(SecurityAdminError::InvalidInput(msg)) => {
                    counts.errors.push(format!("user '{username}': {msg}"))
                }
                Err(err) => return Err(err.into()),
            }
        }
        counts.acl_rules = bundle.acl_rules.len();
        if counts.acl_rules > 0 {
            self.security.try_upsert_acl_rules_batch(bundle.acl_rules)?;
            self.replicate_acl_snapshot();
        }
        for ban in bundle.banned {
            self.ban_replicated(&ban.as_type, &ban.who, ban.reason, ban.until_ms)?;
            counts.banned += 1;
        }
        for rule in bundle.rules {
            let id = rule.id.clone();
            match self.upsert_rule_replicated(rule) {
                Ok(_) => counts.rules += 1,
                Err(err) => counts.errors.push(format!("rule '{id}': {err}")),
            }
        }
        for rule in bundle.auto_subscribe {
            self.security.auto_subscribe.add_rule(rule);
            counts.auto_subscribe += 1;
        }
        for rule in bundle.topic_rewrite {
            let topic = rule.source_topic.clone();
            match self.security.topic_rewrite.add_rule(rule) {
                Ok(()) => counts.topic_rewrite += 1,
                Err(err) => counts
                    .errors
                    .push(format!("topic_rewrite '{topic}': {err}")),
            }
        }
        for schema in bundle.schemas {
            let name = schema.name.clone();
            match self.rules.schemas.upsert_schema(schema) {
                Ok(_) => counts.schemas += 1,
                Err(err) => counts.errors.push(format!("schema '{name}': {err}")),
            }
        }
        self.import_portable_retained(bundle.retained, &mut counts)?;
        Ok(counts)
    }

    fn import_portable_retained(
        &self,
        items: Vec<BackupRetainedItem>,
        counts: &mut BackupImportCounts,
    ) -> Result<(), BackupImportError> {
        for item in items {
            if !is_valid_topic_name(&item.topic) {
                counts
                    .errors
                    .push(format!("retained: invalid topic '{}'", item.topic));
                continue;
            }
            let Some(qos) = QoS::from_u8(item.qos) else {
                counts.errors.push(format!(
                    "retained '{}': invalid QoS {}",
                    item.topic, item.qos
                ));
                continue;
            };
            let msg = Arc::new(Message {
                topic: item.topic.into(),
                payload: item.payload.into(),
                qos,
                retain: true,
                sender_session_id: 0,
                properties: None,
                created_at: Instant::now(),
            });
            self.hydrate_backup_retained(msg, true)?;
            counts.retained += 1;
        }
        Ok(())
    }

    /// Return live durable storage statistics (segment counts, disk usage, quota, sync mode, evictions).
    pub fn storage_stats(&self) -> Option<DurableStorageStats> {
        self.durable_storage.as_ref().map(|ds| ds.stats())
    }

    /// Export a CRC32-verified JSON backup of broker state (for `/api/v5/data/export` & CLI backup).
    ///
    /// Delegate to the configured backend or build an in-memory [`StorageBackup`] without `data_dir`.
    pub fn export_backup_json(&self) -> std::io::Result<String> {
        if let Some(st) = &self.storage {
            return st.export_backup_json();
        }
        let mut snap = StorageSnapshot::default();
        for retained in self.retainer.export_raw_retained() {
            snap.retained.insert(retained.topic.clone(), retained);
        }
        for user in self.backup_users() {
            snap.users.insert(user.username.clone(), user);
        }
        snap.acl_rules = self.security.list_acl_rules();
        for b in self.security.list_banned() {
            snap.banned.insert(format!("{}:{}", b.as_type, b.who), b);
        }
        for r in self.backup_rules() {
            snap.rules.insert(r.id.clone(), r);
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
        self.restore_retained_snapshot(&mut snap)?;
        self.hydrate_backup_security(&snap)
            .map_err(std::io::Error::other)?;
        self.hydrate_backup_rules(&snap)?;

        Ok(snap)
    }

    fn restore_retained_snapshot(&self, snap: &mut StorageSnapshot) -> std::io::Result<()> {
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
        let cfg = self.config_snapshot();
        if (cfg.max_retained_messages != 0 && live.len() > cfg.max_retained_messages)
            || (cfg.max_retained_bytes != 0 && bytes > cfg.max_retained_bytes)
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
            if self.cluster.config.enabled && !snap.retained.contains_key(&topic) {
                self.cluster.replicate_retained_del(topic);
            }
        }
        for msg in live {
            self.hydrate_backup_retained(msg, false)?;
        }
        self.metrics
            .retained_count
            .store(self.retainer.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    // Portable imports merge individual records. A full snapshot has already been compacted.
    fn hydrate_backup_retained(&self, msg: Arc<Message>, append_wal: bool) -> std::io::Result<()> {
        let count = if append_wal {
            self.retainer
                .try_store_persisted(Arc::clone(&msg), |m| self.persist_retained(m))?
        } else {
            self.retainer.try_store(Arc::clone(&msg))?
        };
        self.metrics
            .retained_count
            .store(count as u64, Ordering::Relaxed);
        self.replicate_retained(&msg, None);
        Ok(())
    }

    fn hydrate_backup_security(&self, snap: &StorageSnapshot) -> Result<(), SecurityAdminError> {
        for user in self.security.list_users() {
            if let Some(id) = user["user_id"].as_str() {
                if !snap.users.contains_key(id) {
                    self.remove_user_replicated(id)?;
                }
            }
        }
        for b in self.security.list_banned() {
            if !snap
                .banned
                .contains_key(&format!("{}:{}", b.as_type, b.who))
            {
                self.unban_replicated(&b.as_type, &b.who)?;
            }
        }
        for user in snap.users.values() {
            self.restore_user_replicated(user.clone())?;
        }
        self.replace_acl_rules_replicated(snap.acl_rules.clone())?;
        for b in snap.banned.values() {
            self.ban_replicated(&b.as_type, &b.who, b.reason.clone(), b.until_ms)?;
        }
        Ok(())
    }

    fn hydrate_backup_rules(&self, snap: &StorageSnapshot) -> std::io::Result<()> {
        for rule in self.rules.list_rules() {
            if !snap.rules.contains_key(&rule.id) {
                self.delete_rule_replicated(&rule.id);
            }
        }
        for rule in snap.rules.values() {
            self.upsert_rule_replicated(rule.clone())
                .map_err(std::io::Error::other)?;
        }
        Ok(())
    }
}
