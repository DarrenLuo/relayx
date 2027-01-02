//! Persisted domain models, snapshots, and WAL mutation operations for `relayx-storage`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const MAX_ALARM_HISTORY: usize = 10_000;
const MAX_AUDIT_LOGS: usize = 50_000;

fn default_true() -> bool {
    true
}

/// Persisted MQTT retained message associated with a concrete topic.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRetained {
    /// Concrete MQTT topic name.
    pub topic: String,
    /// Raw retained message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    pub qos: u8,
    /// Optional MQTT 5.0 message expiry interval in seconds.
    pub message_expiry_interval: Option<u32>,
    /// Optional MQTT 5.0 content-type property.
    pub content_type: Option<String>,
    /// Unix epoch timestamp in milliseconds when the message was stored.
    pub stored_at_ms: u64,
}

/// Persisted MQTT subscription entry belonging to an offline session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSub {
    /// MQTT topic filter (may include `+`/`#` wildcards or `$share/{group}/`).
    pub filter: String,
    /// Maximum subscribed QoS level (`0`, `1`, or `2`).
    pub qos: u8,
    /// MQTT 5.0 No Local subscription option.
    pub no_local: bool,
    /// MQTT 5.0 Retain As Published subscription option.
    pub retain_as_published: bool,
    /// MQTT 5.0 Retain Handling option (`0`, `1`, or `2`).
    pub retain_handling: u8,
    /// Optional MQTT 5.0 Subscription Identifier.
    pub sub_id: Option<u32>,
}

/// Persisted outbound MQTT message queued for an offline persistent session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMessage {
    /// Target MQTT topic name.
    pub topic: String,
    /// Raw message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    pub qos: u8,
    /// Retained flag propagated on delivery.
    pub retain: bool,
}

/// Persisted offline MQTT session state (subscriptions and queued messages).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSession {
    /// Authenticated principal bound to this session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_username: Option<String>,
    /// MQTT client identifier owning this session.
    pub client_id: String,
    /// Active topic subscriptions preserved across disconnects.
    pub subscriptions: Vec<StoredSub>,
    /// Offline messages awaiting redelivery upon client reconnect.
    pub queued_messages: Vec<StoredMessage>,
    /// MQTT 5.0 Session Expiry Interval in seconds.
    pub expiry_interval: u32,
    /// Unix epoch timestamp in milliseconds when the session snapshot was saved.
    pub saved_at_ms: u64,
}

/// Persisted built-in authentication user credential record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredUser {
    /// Unique username.
    pub username: String,
    /// Encoded password digest (`sha256:`, `sha512:`, `pbkdf2_sha256:`, or legacy hex).
    pub password_hash: String,
    /// Per-user random salt string.
    pub salt: String,
    /// Whether this user bypasses ACL authorization checks.
    pub is_superuser: bool,
}

/// Persisted static ACL authorization rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAclRule {
    /// Unique rule identifier.
    pub id: String,
    /// Rule decision: `"allow"` or `"deny"`.
    pub permission: String,
    /// Matched MQTT action: `"publish"`, `"subscribe"`, or `"all"`.
    pub action: String,
    /// Optional exact username match filter.
    pub username: Option<String>,
    /// Optional exact client identifier match filter.
    pub clientid: Option<String>,
    /// Optional peer IP address or CIDR range filter.
    pub ipaddr: Option<String>,
    /// MQTT topic filter pattern (supports `eq ` prefix and `${clientid}`/`${username}` placeholders).
    pub topic: String,
}

/// Persisted ban-list entry blocking client IDs, usernames, or peer IPs/CIDRs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredBanned {
    /// Target identifier value (client ID, username, IP address, or CIDR).
    pub who: String,
    /// Ban category: `"clientid"`, `"username"`, `"peerhost"`, or `"peerhost_net"`.
    pub as_type: String,
    /// Human-readable ban reason.
    pub reason: String,
    /// Optional Unix epoch expiration timestamp in milliseconds (`None` = permanent).
    pub until_ms: Option<u64>,
}

/// Persisted SQL rule-engine rule definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRule {
    /// Unique rule identifier.
    pub id: String,
    /// Human-readable rule name.
    pub name: String,
    /// EMQX-compatible SQL statement executed on matching events.
    pub sql: String,
    /// Configured action definitions triggered on rule match.
    pub actions: Vec<serde_json::Value>,
    /// Whether the rule is currently active.
    pub enable: bool,
    /// Optional operator description.
    pub description: String,
}

/// Persisted delayed publish message (`$delayed/{DelayInterval}/{TopicName}`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredDelayed {
    /// Authenticated username of the original sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Unique delayed message identifier.
    pub id: String,
    /// Target MQTT topic published when `publish_at_ms` arrives.
    pub topic: String,
    /// Raw delayed message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    pub qos: u8,
    /// Whether the delayed message should be published as retained.
    pub retain: bool,
    /// Scheduled Unix epoch publish time in milliseconds.
    pub publish_at_ms: u64,
    /// Unix epoch creation time in milliseconds.
    pub created_at_ms: u64,
    /// Optional publishing client identifier.
    #[serde(default)]
    pub from_client_id: Option<String>,
}

/// Persisted EMQX alarm record (active or historical).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredAlarm {
    /// Unique alarm name (e.g. `"high_cpu_usage"`).
    pub name: String,
    /// Broker node name that raised the alarm.
    pub node: String,
    /// Human-readable alarm message.
    pub message: String,
    /// Structured JSON diagnostic metadata.
    #[serde(default)]
    pub details: serde_json::Value,
    /// Unix epoch activation timestamp in milliseconds.
    pub activated_at_ms: u64,
    /// Unix epoch deactivation timestamp in milliseconds (`None` while active).
    #[serde(default)]
    pub deactivated_at_ms: Option<u64>,
    /// Whether the alarm is currently active.
    #[serde(default)]
    pub active: bool,
}

/// Persisted structured administrative or security audit trail entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredAuditEntry {
    /// Monotonically increasing audit record identifier.
    pub id: u64,
    /// Unix epoch timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Principal or subsystem performing the action.
    pub actor: String,
    /// Action verb (e.g. `"create_user"`, `"auto_ban_client"`).
    pub action: String,
    /// Target resource path or identifier.
    pub resource: String,
    /// Action outcome (`"success"` or `"failure"`).
    pub result: String,
    /// Optional client or operator source IP address.
    #[serde(default)]
    pub source_ip: Option<String>,
    /// Additional structured JSON context.
    #[serde(default)]
    pub details: serde_json::Value,
}

/// Persisted EMQX auto-subscribe rule applied automatically on client `CONNECT`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredAutoSubscribeRule {
    /// Topic filter template (supports `${clientid}`, `${username}`, `${peerhost}`, `${cert_cn}`).
    pub topic: String,
    /// Subscription QoS (`0`, `1`, or `2`).
    pub qos: u8,
    /// MQTT 5.0 Retain Handling option (`0`, `1`, or `2`).
    #[serde(default)]
    pub rh: u8,
    /// MQTT 5.0 Retain As Published flag.
    #[serde(default)]
    pub rap: bool,
    /// MQTT 5.0 No Local flag.
    #[serde(default)]
    pub nl: bool,
}

/// Persisted EMQX regex topic rewrite rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredTopicRewriteRule {
    /// Target MQTT operation: `"publish"`, `"subscribe"`, or `"all"`.
    pub action: String,
    /// MQTT topic filter pre-selecting candidate topics.
    pub source_topic: String,
    /// Regular expression pattern capturing segments from the incoming topic.
    pub re: String,
    /// Replacement template referencing `$1`, `$2`, etc.
    pub dest_topic: String,
}

/// Persisted data bridge configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StoredBridgeConfig {
    /// Unique bridge identifier.
    pub id: String,
    /// Bridge connector type (e.g. `"webhook"`, `"kafka"`, `"postgres"`).
    pub kind: String,
    /// Human-readable bridge name.
    pub name: String,
    /// Whether the bridge should be started automatically.
    #[serde(default = "default_true")]
    pub enable: bool,
    /// Connector-specific JSON configuration payload.
    #[serde(default)]
    pub config: serde_json::Value,
}

/// Persisted protocol gateway configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StoredGatewayConfig {
    /// Gateway name (e.g. `"coap"`, `"lwm2m"`, `"gbt32960"`, `"ocpp"`).
    pub name: String,
    /// Whether the gateway is enabled.
    #[serde(default = "default_true")]
    pub enable: bool,
    /// Gateway-specific JSON configuration payload.
    #[serde(default)]
    pub config: serde_json::Value,
}

/// Durable Stream / Persistent Message Queue record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamMessage {
    /// Monotonic stream sequence number assigned on append.
    #[serde(default)]
    pub seq: u64,
    /// Unix epoch publish timestamp in milliseconds.
    #[serde(default)]
    pub timestamp_ms: u64,
    /// Concrete MQTT topic name.
    pub topic: String,
    /// Raw message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    pub qos: u8,
    /// Whether the original message had the retain flag set.
    #[serde(default)]
    pub retain: bool,
    /// Optional publishing client identifier.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Optional serialized MQTT 5.0 properties.
    #[serde(default)]
    pub properties: Option<serde_json::Value>,
}

/// Durable Stream consumer cursor checkpoint per persistent session and topic filter.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamCursor {
    /// Persistent MQTT session or client identifier.
    pub session_id: String,
    /// Subscribed topic filter associated with this cursor.
    pub topic_filter: String,
    /// Last acknowledged stream sequence number.
    pub last_seq: u64,
    /// Timestamp of the last acknowledged message in milliseconds.
    pub last_ts_ms: u64,
    /// Unix epoch timestamp when this cursor checkpoint was updated.
    pub updated_at_ms: u64,
}

impl StreamCursor {
    /// Prefix the session's byte length so either component can contain colons.
    pub fn key(session_id: &str, topic_filter: &str) -> String {
        format!("{}:{session_id}:{topic_filter}", session_id.len())
    }
}

/// Dashboard account with a salted password hash and token invalidation version.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredDashboardUser {
    /// Unique login name.
    pub username: String,
    /// Salted password hash.
    pub password_hash: String,
    /// Password hashing salt.
    pub salt: String,
    /// Dashboard access role.
    pub role: String,
    /// Operator-provided account description.
    pub description: String,
    /// Version checked against the JWT `pver` claim.
    pub password_version: u64,
}

/// Management API credential containing only the hashed secret.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredApiKey {
    /// Display name.
    pub name: String,
    /// Unique application identifier.
    pub app_id: String,
    /// Salted API secret hash.
    pub secret_hash: String,
    /// Secret hashing salt.
    pub salt: String,
    /// Role used for access control.
    pub rbac_role: String,
    /// Serialized permission list.
    pub permissions_json: String,
    /// Whether this key can be used.
    pub enable: bool,
    /// Configured expiration timestamp, if any.
    pub expired_at: Option<u64>,
    /// Operator-provided key description.
    pub desc: String,
    /// Creation timestamp.
    pub created_at: u64,
}

/// Complete durable point-in-time snapshot of broker metadata and state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageSnapshot {
    /// Retained messages keyed by topic name.
    pub retained: HashMap<String, StoredRetained>,
    /// Persistent offline sessions keyed by client identifier.
    pub sessions: HashMap<String, StoredSession>,
    /// Built-in authentication users keyed by username.
    pub users: HashMap<String, StoredUser>,
    /// Ordered static ACL rules.
    pub acl_rules: Vec<StoredAclRule>,
    /// Banned entries keyed by `"{as_type}:{who}"`.
    pub banned: HashMap<String, StoredBanned>,
    /// SQL rules keyed by rule identifier.
    pub rules: HashMap<String, StoredRule>,
    /// Scheduled delayed messages keyed by delayed message ID.
    #[serde(default)]
    pub delayed: HashMap<String, StoredDelayed>,
    /// Currently active alarms keyed by alarm name.
    #[serde(default)]
    pub active_alarms: HashMap<String, StoredAlarm>,
    /// Historical deactivated alarms (bounded to 10,000 entries).
    #[serde(default)]
    pub alarm_history: Vec<StoredAlarm>,
    /// Administrative and security audit log entries (bounded to 50,000 entries).
    #[serde(default)]
    pub audit_logs: Vec<StoredAuditEntry>,
    /// Ordered auto-subscribe rules.
    #[serde(default)]
    pub auto_subscribes: Vec<StoredAutoSubscribeRule>,
    /// Ordered topic rewrite rules.
    #[serde(default)]
    pub topic_rewrites: Vec<StoredTopicRewriteRule>,
    /// Configured data bridges keyed by bridge ID.
    #[serde(default)]
    pub bridges: HashMap<String, StoredBridgeConfig>,
    /// Configured protocol gateways keyed by gateway name.
    #[serde(default)]
    pub gateways: HashMap<String, StoredGatewayConfig>,
    /// Durable stream cursor checkpoints keyed by [`StreamCursor::key`].
    #[serde(default)]
    pub stream_cursors: HashMap<String, StreamCursor>,
    /// Dashboard accounts keyed by username.
    #[serde(default)]
    pub dashboard_users: HashMap<String, StoredDashboardUser>,
    /// Revoked JWT identifiers and expiration times in Unix seconds.
    #[serde(default)]
    pub revoked_jtis: HashMap<String, u64>,
    /// Management API keys keyed by application ID.
    #[serde(default)]
    pub api_keys: HashMap<String, StoredApiKey>,
}

impl StorageSnapshot {
    pub(crate) fn normalize_stream_cursors(&mut self) {
        self.stream_cursors = std::mem::take(&mut self.stream_cursors)
            .into_values()
            .map(|cursor| {
                let key = StreamCursor::key(&cursor.session_id, &cursor.topic_filter);
                (key, cursor)
            })
            .collect();
    }
}

/// Atomic state mutation appended to the write-ahead log (WAL).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WalOp {
    /// Upsert a retained message.
    PutRetained(StoredRetained),
    /// Delete a retained message by topic.
    DelRetained(String),
    /// Upsert a persistent offline session.
    PutSession(StoredSession),
    /// Delete a persistent offline session by client ID.
    DelSession(String),
    /// Upsert a built-in authentication user.
    PutUser(StoredUser),
    /// Delete a built-in authentication user by username.
    DelUser(String),
    /// Atomically replace the full static ACL rule list.
    SetAclRules(Vec<StoredAclRule>),
    /// Upsert a ban entry with composite key `"{as_type}:{who}"`.
    PutBanned(String, StoredBanned),
    /// Remove a ban entry by composite key.
    DelBanned(String),
    /// Upsert a SQL rule definition.
    PutRule(StoredRule),
    /// Delete a SQL rule definition by ID.
    DelRule(String),
    /// Upsert a delayed publish message.
    PutDelayed(StoredDelayed),
    /// Delete a delayed publish message by ID.
    DelDelayed(String),
    /// Activate or update an alarm.
    PutAlarm(StoredAlarm),
    /// Deactivate an active alarm and move it to alarm history.
    DeactivateAlarm {
        /// Alarm name to deactivate.
        name: String,
        /// Unix epoch deactivation timestamp in milliseconds.
        deactivated_at_ms: u64,
    },
    /// Clear all historical deactivated alarms.
    ClearAlarmHistory,
    /// Append a structured audit trail entry.
    AppendAudit(StoredAuditEntry),
    /// Replace the auto-subscribe rule list.
    SetAutoSubscribes(Vec<StoredAutoSubscribeRule>),
    /// Replace the topic rewrite rule list.
    SetTopicRewrites(Vec<StoredTopicRewriteRule>),
    /// Upsert a data bridge configuration.
    PutBridge(StoredBridgeConfig),
    /// Delete a data bridge configuration by ID.
    DelBridge(String),
    /// Upsert a protocol gateway configuration.
    PutGateway(StoredGatewayConfig),
    /// Delete a protocol gateway configuration by name.
    DelGateway(String),
    /// Upsert a durable stream cursor checkpoint.
    PutStreamCursor(StreamCursor),
    /// Delete a durable stream cursor checkpoint by composite key.
    DelStreamCursor(String),
    /// Create or replace a dashboard account.
    PutDashboardUser(StoredDashboardUser),
    /// Delete a dashboard account by username.
    DelDashboardUser(String),
    /// Record a revoked dashboard token.
    RevokeJwtJti {
        /// JWT identifier.
        jti: String,
        /// Token expiration in Unix seconds.
        expires_at_secs: u64,
    },
    /// Create or replace a management API key.
    PutApiKey(StoredApiKey),
    /// Delete a management API key by application ID.
    DelApiKey(String),
}

/// Apply a single [`WalOp`] to a mutable [`StorageSnapshot`].
pub fn apply_wal_op(snap: &mut StorageSnapshot, op: WalOp) {
    match op {
        WalOp::PutRetained(r) => {
            snap.retained.insert(r.topic.clone(), r);
        }
        WalOp::DelRetained(t) => {
            snap.retained.remove(&t);
        }
        WalOp::PutSession(s) => {
            snap.sessions.insert(s.client_id.clone(), s);
        }
        WalOp::DelSession(cid) => {
            snap.sessions.remove(&cid);
        }
        WalOp::PutDashboardUser(user) => put_dashboard_user(snap, user),
        WalOp::DelDashboardUser(username) => {
            snap.dashboard_users.remove(&username);
        }
        WalOp::RevokeJwtJti {
            jti,
            expires_at_secs,
        } => record_revocation(&mut snap.revoked_jtis, jti, expires_at_secs),
        WalOp::PutApiKey(key) => {
            snap.api_keys.insert(key.app_id.clone(), key);
        }
        WalOp::DelApiKey(app_id) => {
            snap.api_keys.remove(&app_id);
        }
        WalOp::PutUser(u) => {
            snap.users.insert(u.username.clone(), u);
        }
        WalOp::DelUser(u) => {
            snap.users.remove(&u);
        }
        WalOp::SetAclRules(rules) => {
            snap.acl_rules = rules;
        }
        WalOp::PutBanned(k, b) => {
            snap.banned.insert(k, b);
        }
        WalOp::DelBanned(k) => {
            snap.banned.remove(&k);
        }
        WalOp::PutRule(r) => {
            snap.rules.insert(r.id.clone(), r);
        }
        WalOp::DelRule(id) => {
            snap.rules.remove(&id);
        }
        WalOp::PutDelayed(d) => {
            snap.delayed.insert(d.id.clone(), d);
        }
        WalOp::DelDelayed(id) => {
            snap.delayed.remove(&id);
        }
        WalOp::PutAlarm(a) => {
            snap.active_alarms.insert(a.name.clone(), a);
        }
        WalOp::DeactivateAlarm {
            name,
            deactivated_at_ms,
        } => deactivate_alarm_in_snapshot(snap, &name, deactivated_at_ms),
        WalOp::ClearAlarmHistory => {
            snap.alarm_history.clear();
        }
        WalOp::AppendAudit(entry) => {
            snap.audit_logs.push(entry);
            if snap.audit_logs.len() > MAX_AUDIT_LOGS {
                let excess = snap.audit_logs.len() - MAX_AUDIT_LOGS;
                snap.audit_logs.drain(0..excess);
            }
        }
        WalOp::SetAutoSubscribes(rules) => {
            snap.auto_subscribes = rules;
        }
        WalOp::SetTopicRewrites(rules) => {
            snap.topic_rewrites = rules;
        }
        WalOp::PutBridge(b) => {
            snap.bridges.insert(b.id.clone(), b);
        }
        WalOp::DelBridge(id) => {
            snap.bridges.remove(&id);
        }
        WalOp::PutGateway(g) => {
            snap.gateways.insert(g.name.clone(), g);
        }
        WalOp::DelGateway(name) => {
            snap.gateways.remove(&name);
        }
        WalOp::PutStreamCursor(cursor) => {
            let key = StreamCursor::key(&cursor.session_id, &cursor.topic_filter);
            snap.stream_cursors.insert(key, cursor);
        }
        WalOp::DelStreamCursor(key) => delete_stream_cursor(snap, &key),
    }
}

fn put_dashboard_user(snap: &mut StorageSnapshot, user: StoredDashboardUser) {
    if snap
        .dashboard_users
        .get(&user.username)
        .is_none_or(|cur| cur.password_version <= user.password_version)
    {
        snap.dashboard_users.insert(user.username.clone(), user);
    }
}

fn record_revocation(revoked: &mut HashMap<String, u64>, jti: String, expires_at_secs: u64) {
    revoked.insert(jti, expires_at_secs);
    if revoked.len() > 10_000 {
        let (oldest, _) = revoked
            .iter()
            .min_by_key(|(id, expiry)| (*expiry, *id))
            .unwrap();
        revoked.remove(&oldest.clone());
    }
}

fn delete_stream_cursor(snap: &mut StorageSnapshot, key: &str) {
    if snap.stream_cursors.remove(key).is_none() && key.contains("::") {
        // Legacy WAL deletes stored only the ambiguous delimiter-based key.
        snap.stream_cursors
            .retain(|_, cursor| format!("{}::{}", cursor.session_id, cursor.topic_filter) != key);
    }
}

fn deactivate_alarm_in_snapshot(snap: &mut StorageSnapshot, name: &str, deactivated_at_ms: u64) {
    let Some(mut alarm) = snap.active_alarms.remove(name) else {
        return;
    };
    alarm.active = false;
    alarm.deactivated_at_ms = Some(deactivated_at_ms);
    snap.alarm_history.push(alarm);
    if snap.alarm_history.len() > MAX_ALARM_HISTORY {
        let excess = snap.alarm_history.len() - MAX_ALARM_HISTORY;
        snap.alarm_history.drain(0..excess);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_auth_wal_and_snapshot_round_trip() {
        let user = StoredDashboardUser {
            username: "admin".into(),
            password_hash: "hash".into(),
            salt: "salt".into(),
            role: "administrator".into(),
            description: "ops".into(),
            password_version: 42,
        };
        let key = StoredApiKey {
            name: "agent".into(),
            app_id: "app".into(),
            secret_hash: "digest".into(),
            salt: "salt".into(),
            rbac_role: "viewer".into(),
            permissions_json: "[]".into(),
            enable: true,
            expired_at: Some(99),
            desc: "automation".into(),
            created_at: 1,
        };

        let mut snap = StorageSnapshot::default();
        let replay = |snap: &mut StorageSnapshot, op: WalOp| {
            let bytes = serde_json::to_vec(&op).unwrap();
            apply_wal_op(snap, serde_json::from_slice(&bytes).unwrap());
        };
        replay(&mut snap, WalOp::PutDashboardUser(user.clone()));
        replay(&mut snap, WalOp::PutApiKey(key.clone()));
        replay(
            &mut snap,
            WalOp::RevokeJwtJti {
                jti: "jwt".into(),
                expires_at_secs: 99,
            },
        );
        let mut snap: StorageSnapshot =
            serde_json::from_slice(&serde_json::to_vec(&snap).unwrap()).unwrap();
        assert_eq!(snap.dashboard_users["admin"], user);
        assert_eq!(snap.api_keys["app"], key);
        assert_eq!(snap.revoked_jtis["jwt"], 99);
        assert!(snap.users.is_empty());
        replay(&mut snap, WalOp::DelDashboardUser("admin".into()));
        replay(&mut snap, WalOp::DelApiKey("app".into()));
        assert!(snap.dashboard_users.is_empty() && snap.api_keys.is_empty());
    }

    #[test]
    fn wal_revocation_cap_orders_by_expiry_then_identifier() {
        let mut snap = StorageSnapshot::default();
        for i in 0..9999 {
            snap.revoked_jtis.insert(i.to_string(), 20);
        }
        for id in ["b", "a", "c"] {
            apply_wal_op(
                &mut snap,
                WalOp::RevokeJwtJti {
                    jti: id.into(),
                    expires_at_secs: 10,
                },
            );
        }
        assert_eq!(snap.revoked_jtis.len(), 10_000);
        assert!(!snap.revoked_jtis.contains_key("a"));
        assert!(!snap.revoked_jtis.contains_key("b"));
        assert_eq!(snap.revoked_jtis["c"], 10);
    }
}
