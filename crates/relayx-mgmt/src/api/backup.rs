//! Cluster Backup Export & Import (`/api/v5/data/export`, `/api/v5/data/import`).

use crate::api::api_error;
use crate::auth::now_ms;
use crate::state::MgmtState;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_cluster::{ReplicatedAclRule, ReplicatedBanned, ReplicatedRule};
use relayx_core::router::Message;
use relayx_proto::{is_valid_topic_filter, is_valid_topic_name, MqttStr, QoS};
use relayx_rule_engine::SchemaDefinition;
use relayx_security::{
    normalize_and_validate_acl_rule, normalize_and_validate_ban, SecurityAdminError,
};
use relayx_storage::{
    StoredAclRule, StoredAutoSubscribeRule, StoredBanned, StoredRule, StoredTopicRewriteRule,
    StoredUser,
};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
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

/// EMQX v5 `POST /api/v5/data/export`: export full broker configuration & security/rule/retained state.
pub async fn export_backup(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    let broker = &state.broker;

    let mut users = Vec::new();
    for u in broker.security.list_users() {
        if let Some(uid) = u.get("user_id").and_then(|v| v.as_str()) {
            if let Some(stored) = broker.security.get_stored_user(uid) {
                users.push(stored);
            }
        }
    }

    let rules: Vec<StoredRule> = broker
        .rules
        .list_rules()
        .into_iter()
        .map(|r| StoredRule {
            id: r.id,
            name: r.name,
            sql: r.sql,
            actions: r.actions,
            enable: r.enable,
            description: r.description,
        })
        .collect();

    let schemas: Vec<SchemaDefinition> = broker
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

    let retained: Vec<BackupRetainedItem> = broker
        .retainer
        .list_retained()
        .into_iter()
        .map(|m| BackupRetainedItem {
            topic: m.topic,
            payload: m.payload,
            qos: m.qos,
        })
        .collect();

    let bundle = BrokerBackupBundle {
        format: BACKUP_BUNDLE_FORMAT.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        exported_at_ms: now_ms(),
        node: broker.cluster.config.node_id.clone(),
        users,
        acl_rules: broker.security.list_acl_rules(),
        banned: broker.security.list_banned(),
        rules,
        auto_subscribe: broker.security.auto_subscribe.list_rules(),
        topic_rewrite: broker.security.topic_rewrite.list_rules(),
        schemas,
        retained,
    };

    state.record_audit(
        "data.export",
        &bundle.node,
        "ok",
        json!({
            "users": bundle.users.len(),
            "acl_rules": bundle.acl_rules.len(),
            "rules": bundle.rules.len(),
            "retained": bundle.retained.len(),
        }),
    );

    (StatusCode::OK, Json(bundle))
}

#[derive(Deserialize)]
struct BackupProbe {
    #[serde(rename = "snapshot")]
    _snapshot: IgnoredAny,
    #[serde(rename = "crc32")]
    _crc32: IgnoredAny,
}

/// EMQX v5 `POST /api/v5/data/import`: restore users, ACLs, banned, rules, routing, schemas, and retained state.
/// Supports both `BrokerBackupBundle` JSON (from `/api/v5/data/export`) and CRC32-verified
/// `StorageBackup` JSON (from `Broker::export_backup_json()`).
pub async fn import_backup(State(state): State<Arc<MgmtState>>, body: Bytes) -> impl IntoResponse {
    let Ok(text) = std::str::from_utf8(&body) else {
        return api_error(StatusCode::BAD_REQUEST, "BAD_BACKUP", "expected UTF-8 JSON");
    };
    if serde_json::from_str::<BackupProbe>(text).is_ok() {
        return import_storage_backup_crc32(&state, text);
    }
    let raw = match serde_json::from_slice::<Value>(&body) {
        Ok(raw) => raw,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, "BAD_BACKUP", err.to_string()),
    };
    import_bundle(&state, raw)
}

fn import_bundle(state: &MgmtState, raw: Value) -> (StatusCode, Json<Value>) {
    let Some(fields) = raw.as_object() else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_BACKUP",
            "expected a backup object",
        );
    };
    // Check presence before serde defaults erase the distinction between missing
    // and empty sections. Unknown extension arrays alone are not a backup.
    let has_metadata = fields.contains_key("version") && fields.contains_key("node");
    let has_section = BACKUP_SECTIONS
        .iter()
        .any(|key| fields.get(*key).is_some_and(Value::is_array));
    let mut errors = Vec::new();
    let bundle = match parse_backup_bundle(raw, &mut errors) {
        Ok(b) => b,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, "BAD_BACKUP", e.to_string()),
    };
    match bundle.format.as_str() {
        BACKUP_BUNDLE_FORMAT => {}
        "" if has_metadata || has_section => {}
        "" => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_BACKUP",
                "unrecognized backup payload",
            )
        }
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_BACKUP",
                "unsupported backup format",
            )
        }
    }

    let broker = &state.broker;
    let clustered = broker.cluster.config.enabled;

    let (users_imported, acls_imported, banned_imported) = match import_security_section(
        broker,
        clustered,
        bundle.users,
        bundle.acl_rules,
        bundle.banned,
        &mut errors,
    ) {
        Ok(counts) => counts,
        Err(err) => {
            state.record_audit("data.import", "broker", "failed", json!({}));
            return super::security::admin_error(err);
        }
    };
    let (rules_imported, auto_sub_imported, rewrite_imported, schemas_imported) =
        import_rules_and_routing(
            broker,
            clustered,
            bundle.rules,
            bundle.auto_subscribe,
            bundle.topic_rewrite,
            bundle.schemas,
            &mut errors,
        );
    let retained_imported = import_retained_messages(broker, bundle.retained, &mut errors);

    let summary = json!({
        "users": users_imported,
        "acl_rules": acls_imported,
        "banned": banned_imported,
        "rules": rules_imported,
        "auto_subscribe": auto_sub_imported,
        "topic_rewrite": rewrite_imported,
        "schemas": schemas_imported,
        "retained": retained_imported,
    });
    let total_imported = users_imported
        + acls_imported
        + banned_imported
        + rules_imported
        + auto_sub_imported
        + rewrite_imported
        + schemas_imported
        + retained_imported;
    let outcome = if errors.is_empty() {
        "ok"
    } else if total_imported > 0 {
        "partial"
    } else {
        "failed"
    };
    state.record_audit("data.import", "broker", outcome, summary.clone());

    (
        StatusCode::OK,
        Json(json!({
            "status": outcome,
            "imported": summary,
            "errors": errors,
        })),
    )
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

fn import_storage_backup_crc32(state: &MgmtState, raw: &str) -> (StatusCode, Json<Value>) {
    match state.broker.import_backup_json(raw) {
        Ok(snap) => {
            let summary = json!({
                "users": snap.users.len(),
                "acl_rules": snap.acl_rules.len(),
                "banned": snap.banned.len(),
                "rules": snap.rules.len(),
                "retained": snap.retained.len(),
                "format": "storage_backup_crc32",
            });
            state.record_audit("data.import", "broker", "ok", summary.clone());
            (
                StatusCode::OK,
                Json(json!({ "status": "ok", "imported": summary, "errors": [] })),
            )
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, "BAD_BACKUP", e.to_string()),
    }
}

fn import_security_section(
    broker: &relayx_core::Broker,
    clustered: bool,
    users: Vec<StoredUser>,
    acl_rules: Vec<StoredAclRule>,
    banned: Vec<StoredBanned>,
    errors: &mut Vec<String>,
) -> Result<(usize, usize, usize), SecurityAdminError> {
    let mut users_imported = 0;
    for user in users {
        match broker.security.try_upsert_stored_user(user.clone()) {
            Ok(()) => {
                if clustered {
                    broker
                        .cluster
                        .replicate_user_put(super::security::replicated_user(user));
                }
                users_imported += 1;
            }
            Err(SecurityAdminError::InvalidInput(msg)) => {
                errors.push(format!("user '{}': {msg}", user.username))
            }
            Err(err) => return Err(err),
        }
    }

    let acls_imported = acl_rules.len();
    broker.security.try_upsert_acl_rules_batch(acl_rules)?;
    if clustered && acls_imported > 0 {
        // Replicate the merged list, including pre-existing rules outside the backup.
        broker.cluster.replicate_acl_set(
            broker
                .security
                .list_acl_rules()
                .into_iter()
                .map(|r| ReplicatedAclRule {
                    id: r.id,
                    permission: r.permission,
                    action: r.action,
                    username: r.username,
                    clientid: r.clientid,
                    ipaddr: r.ipaddr,
                    topic: r.topic,
                })
                .collect(),
        );
    }

    let mut banned_imported = 0usize;
    for b in banned {
        broker.security.try_ban(
            b.as_type.clone(),
            b.who.clone(),
            b.reason.clone(),
            b.until_ms,
        )?;
        if clustered {
            let key = format!("{}:{}", b.as_type, b.who);
            broker.cluster.replicate_banned_put(
                key,
                ReplicatedBanned {
                    who: b.who,
                    as_type: b.as_type,
                    reason: b.reason,
                    until_ms: b.until_ms,
                },
            );
        }
        banned_imported += 1;
    }

    Ok((users_imported, acls_imported, banned_imported))
}

fn import_rules_and_routing(
    broker: &relayx_core::Broker,
    clustered: bool,
    rules: Vec<StoredRule>,
    auto_subscribe: Vec<StoredAutoSubscribeRule>,
    topic_rewrite: Vec<StoredTopicRewriteRule>,
    schemas: Vec<SchemaDefinition>,
    errors: &mut Vec<String>,
) -> (usize, usize, usize, usize) {
    let mut rules_imported = 0usize;
    for rule in rules {
        match broker.rules.create_or_update_rule(rule.clone()) {
            Ok(_) => {
                if clustered {
                    let actions_json: Vec<String> = rule
                        .actions
                        .iter()
                        .filter_map(|v| serde_json::to_string(v).ok())
                        .collect();
                    broker.cluster.replicate_rule_put(ReplicatedRule {
                        id: rule.id,
                        name: rule.name,
                        sql: rule.sql,
                        actions_json,
                        enable: rule.enable,
                        description: rule.description,
                    });
                }
                rules_imported += 1;
            }
            Err(e) => errors.push(format!("rule '{}': {}", rule.id, e)),
        }
    }

    let auto_sub_imported = auto_subscribe.len();
    for a in auto_subscribe {
        broker.security.auto_subscribe.add_rule(a);
    }

    let mut rewrite_imported = 0usize;
    for rw in topic_rewrite {
        match broker.security.topic_rewrite.add_rule(rw.clone()) {
            Ok(()) => rewrite_imported += 1,
            Err(e) => errors.push(format!("topic_rewrite '{}': {}", rw.source_topic, e)),
        }
    }

    let mut schemas_imported = 0usize;
    for sch in schemas {
        let name = sch.name.clone();
        match broker.rules.schemas.upsert_schema(sch) {
            Ok(_) => schemas_imported += 1,
            Err(e) => errors.push(format!("schema '{}': {}", name, e)),
        }
    }

    (
        rules_imported,
        auto_sub_imported,
        rewrite_imported,
        schemas_imported,
    )
}

fn import_retained_messages(
    broker: &relayx_core::Broker,
    retained: Vec<BackupRetainedItem>,
    errors: &mut Vec<String>,
) -> usize {
    let mut retained_imported = 0usize;
    for ret in retained {
        if !is_valid_topic_name(&ret.topic) {
            errors.push(format!("retained: invalid topic '{}'", ret.topic));
            continue;
        }
        let Some(qos) = QoS::from_u8(ret.qos) else {
            errors.push(format!("retained '{}': invalid QoS {}", ret.topic, ret.qos));
            continue;
        };
        let msg = Arc::new(Message {
            topic: MqttStr::from(ret.topic),
            payload: Bytes::from(ret.payload.into_bytes()),
            qos,
            retain: true,
            sender_session_id: 0,
            properties: None,
            created_at: Instant::now(),
        });
        broker.publish_from_client(msg, "backup_import", None);
        retained_imported += 1;
    }
    retained_imported
}
