//! `ClusterCallbacks` implementation and cross-node message conversions for `Broker`.

use super::{Broker, PublishOrigin, RuleEvalPolicy};
use crate::router::Message;
use async_trait::async_trait;
use bytes::Bytes;
use relayx_cluster::{
    ClusterCallbacks, ForwardedMessage, NodeStatsSummary, ReplicatedAclRule, ReplicatedApiKey,
    ReplicatedBanned, ReplicatedDashboardUser, ReplicatedRule, ReplicatedUser, SessionTransfer,
};
use relayx_proto::{MqttStr, PublishProperties, QoS};
use relayx_storage::{StoredUser, WalOp};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::Instant;

impl Broker {
    fn mgmt_auth_hook(&self) -> Option<Arc<dyn super::MgmtAuthSyncHook>> {
        self.mgmt_auth_hook.read().as_ref().and_then(Weak::upgrade)
    }

    fn persist_headless_mgmt_auth(&self, op: WalOp) {
        if let Err(err) = self.persist_mgmt_auth_wal(&op) {
            tracing::error!(%err, "Failed to persist replicated management credentials");
        }
    }
}

#[async_trait]
impl ClusterCallbacks for Broker {
    fn on_remote_publish(&self, fwd: ForwardedMessage) {
        let msg = forwarded_to_msg(fwd);
        self.publish_with_options(
            msg,
            None,
            None,
            PublishOrigin::RemoteCluster,
            RuleEvalPolicy::Skip,
        );
    }

    fn on_remote_shared_publish(&self, group: String, filter: String, fwd: ForwardedMessage) {
        let sender_cid = fwd.sender_client_id.clone();
        let msg = forwarded_to_msg(fwd);
        self.metrics
            .messages_received
            .fetch_add(1, Ordering::Relaxed);
        self.security
            .topic_metrics
            .record_in(msg.topic.as_str(), msg.qos.as_u8());
        let res = self.with_parked_spill(|notify| {
            self.router
                .dispatch_local_shared_with(&group, &filter, &msg, notify)
        });
        if res.delivered > 0 {
            self.security.topic_metrics.record_out(
                msg.topic.as_str(),
                msg.qos.as_u8(),
                res.delivered as u64,
            );
        }
        if res.dropped > 0 {
            self.record_dropped_message(&msg, sender_cid.as_deref(), res.dropped as u64);
        }
    }

    fn on_remote_retained_put(&self, fwd: ForwardedMessage) {
        let msg = forwarded_to_msg(fwd);
        self.store_retained_publish(&msg, None, false);
    }

    fn on_remote_retained_del(&self, topic: String) {
        if self.retainer.delete(&topic) {
            if let Some(storage) = &self.storage {
                let _ = storage.append(&relayx_storage::WalOp::DelRetained(topic));
            }
        }
        self.metrics
            .retained_count
            .store(self.retainer.len() as u64, Ordering::Relaxed);
    }

    async fn on_remote_takeover(
        &self,
        client_id: String,
        clean_start: bool,
    ) -> Option<SessionTransfer> {
        self.takeover_local_inner(&client_id, clean_start).await
    }

    async fn on_remote_kick(&self, client_id: String) -> bool {
        self.cm.kick_local(&client_id).await
    }

    fn collect_local_stats(&self) -> NodeStatsSummary {
        let snap = self.metrics.snapshot();
        NodeStatsSummary {
            connections: snap.connections_active,
            sessions: snap.sessions_active,
            subscriptions: snap.subscriptions_active,
            messages_received: snap.messages_received,
            messages_sent: snap.messages_sent,
            uptime_secs: self.uptime_secs(),
        }
    }

    fn on_remote_dashboard_user_put(&self, user: ReplicatedDashboardUser) {
        if let Some(hook) = self.mgmt_auth_hook() {
            hook.on_dashboard_user_put(user);
        } else {
            self.persist_headless_mgmt_auth(WalOp::PutDashboardUser(
                Self::stored_dashboard_user_from_replicated(user),
            ));
        }
    }

    fn on_remote_dashboard_user_del(&self, username: &str) {
        if let Some(hook) = self.mgmt_auth_hook() {
            hook.on_dashboard_user_del(username);
        } else {
            self.persist_headless_mgmt_auth(WalOp::DelDashboardUser(username.into()));
        }
    }

    fn on_remote_jwt_revoke(&self, jti: &str, expires_at_secs: u64) {
        if let Some(hook) = self.mgmt_auth_hook() {
            hook.on_jwt_revoke(jti, expires_at_secs);
        } else {
            self.persist_headless_mgmt_auth(WalOp::RevokeJwtJti {
                jti: jti.into(),
                expires_at_secs,
            });
        }
    }

    fn on_remote_api_key_put(&self, key: ReplicatedApiKey) {
        if let Some(hook) = self.mgmt_auth_hook() {
            hook.on_api_key_put(key);
        } else {
            self.persist_headless_mgmt_auth(WalOp::PutApiKey(
                Self::stored_api_key_from_replicated(key),
            ));
        }
    }

    fn on_remote_api_key_del(&self, app_id: &str) {
        if let Some(hook) = self.mgmt_auth_hook() {
            hook.on_api_key_del(app_id);
        } else {
            self.persist_headless_mgmt_auth(WalOp::DelApiKey(app_id.into()));
        }
    }

    fn on_remote_user_put(&self, user: ReplicatedUser) {
        self.security.upsert_stored_user(StoredUser {
            username: user.username,
            password_hash: user.password_hash,
            salt: user.salt,
            is_superuser: user.is_superuser,
        });
    }

    fn on_remote_user_del(&self, username: String) {
        self.security.remove_user(&username);
    }

    fn on_remote_acl_set(&self, rules: Vec<ReplicatedAclRule>) {
        let stored = rules
            .into_iter()
            .map(|r| relayx_storage::StoredAclRule {
                id: r.id,
                permission: r.permission,
                action: r.action,
                username: r.username,
                clientid: r.clientid,
                ipaddr: r.ipaddr,
                topic: r.topic,
            })
            .collect();
        self.security.replace_acl_rules(stored);
    }

    fn on_remote_acl_put(&self, rule: ReplicatedAclRule) {
        self.security.add_acl_rule(relayx_storage::StoredAclRule {
            id: rule.id,
            permission: rule.permission,
            action: rule.action,
            username: rule.username,
            clientid: rule.clientid,
            ipaddr: rule.ipaddr,
            topic: rule.topic,
        });
    }

    fn on_remote_acl_del(&self, rule_id: String) {
        self.security.remove_acl_rule(&rule_id);
    }

    fn on_remote_banned_put(&self, _key: String, banned: ReplicatedBanned) {
        self.security
            .ban(banned.as_type, banned.who, banned.reason, banned.until_ms);
    }

    fn on_remote_banned_del(&self, key: String) {
        if let Some((as_type, who)) = key.split_once(':') {
            self.security.unban(as_type, who);
        }
    }

    fn on_remote_rule_put(&self, rule: ReplicatedRule) {
        let actions: Vec<serde_json::Value> = rule
            .actions_json
            .into_iter()
            .filter_map(|s| serde_json::from_str(&s).ok())
            .collect();
        let _ = self
            .rules
            .create_or_update_rule(relayx_storage::StoredRule {
                id: rule.id,
                name: rule.name,
                sql: rule.sql,
                actions,
                enable: rule.enable,
                description: rule.description,
            });
    }

    fn on_remote_rule_del(&self, rule_id: String) {
        self.rules.delete_rule(&rule_id);
    }

    async fn on_evict_list_clients(&self) -> Vec<String> {
        self.cm.list_all_client_ids()
    }

    async fn on_evict_disconnect_client(
        &self,
        client_id: String,
        redirect_addr: Option<String>,
    ) -> Option<SessionTransfer> {
        self.cm
            .evict_local_client(&client_id, redirect_addr, self)
            .await
    }

    async fn on_evict_commit_migration(&self, client_id: String) {
        self.cm.commit_evicted_session(&client_id, self).await;
    }

    async fn on_evict_restore_session(&self, session: SessionTransfer) -> bool {
        self.cm.restore_evicted_session(session, self).await
    }

    async fn on_evict_receive_session(&self, session: SessionTransfer) -> bool {
        self.cm.receive_evicted_session(session, self).await
    }

    fn on_remote_queue_deleted(&self, name: &str) {
        self.cleanup_queue_consumers(name);
    }

    fn on_remote_cluster_config(&self, patch: BTreeMap<String, String>) {
        self.apply_cluster_config_patch(&patch);
    }

    fn on_remote_cluster_config_del(&self, keys: Vec<String>) {
        self.revert_cluster_config_keys(&keys);
    }
}

impl Broker {
    async fn takeover_local_inner(
        &self,
        client_id: &str,
        clean_start: bool,
    ) -> Option<SessionTransfer> {
        self.cm
            .takeover_local_for_remote_ref(client_id, clean_start, self)
            .await
    }
}

pub(super) fn msg_to_forwarded(
    msg: &Message,
    node_id: &str,
    client_id: Option<&str>,
) -> ForwardedMessage {
    ForwardedMessage {
        topic: msg.topic.as_str().to_string(),
        payload: msg.payload.to_vec(),
        qos: msg.qos.as_u8(),
        retain: msg.retain,
        sender_node: node_id.to_string(),
        sender_client_id: client_id.map(|s| s.to_string()),
        message_expiry_interval: msg
            .properties
            .as_deref()
            .and_then(|p| p.message_expiry_interval),
        content_type: msg
            .properties
            .as_deref()
            .and_then(|p| p.content_type.as_ref())
            .map(|s| s.as_str().to_string()),
        response_topic: msg
            .properties
            .as_deref()
            .and_then(|p| p.response_topic.as_ref())
            .map(|s| s.as_str().to_string()),
        correlation_data: msg
            .properties
            .as_deref()
            .and_then(|p| p.correlation_data.as_ref())
            .map(|b| b.to_vec()),
        user_properties: msg
            .properties
            .as_deref()
            .map(|p| {
                p.user_properties
                    .iter()
                    .map(|(k, v)| (k.as_str().to_string(), v.as_str().to_string()))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

pub(super) fn forwarded_to_msg(fwd: ForwardedMessage) -> Arc<Message> {
    let has_props = fwd.message_expiry_interval.is_some()
        || fwd.content_type.is_some()
        || fwd.response_topic.is_some()
        || fwd.correlation_data.is_some()
        || !fwd.user_properties.is_empty();

    let properties = if has_props {
        Some(Box::new(PublishProperties {
            payload_format_indicator: None,
            message_expiry_interval: fwd.message_expiry_interval,
            topic_alias: None,
            response_topic: fwd.response_topic.map(MqttStr::from),
            correlation_data: fwd.correlation_data.map(Bytes::from),
            user_properties: fwd
                .user_properties
                .into_iter()
                .map(|(k, v)| (MqttStr::from(k), MqttStr::from(v)))
                .collect(),
            subscription_identifiers: Vec::new(),
            content_type: fwd.content_type.map(MqttStr::from),
        }))
    } else {
        None
    };

    Arc::new(Message {
        topic: MqttStr::from(fwd.topic),
        payload: Bytes::from(fwd.payload),
        qos: QoS::from_u8(fwd.qos).unwrap_or(QoS::AtMostOnce),
        retain: fwd.retain,
        sender_session_id: 0,
        properties,
        created_at: Instant::now(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MgmtAuthSyncHook;
    use parking_lot::Mutex;

    #[derive(Default)]
    struct AuthEvents(Mutex<Vec<String>>);

    impl MgmtAuthSyncHook for AuthEvents {
        fn on_dashboard_user_put(&self, user: ReplicatedDashboardUser) {
            self.0
                .lock()
                .push(format!("put {} {}", user.username, user.password_version));
        }

        fn on_dashboard_user_del(&self, username: &str) {
            self.0.lock().push(format!("del {username}"));
        }

        fn on_jwt_revoke(&self, jti: &str, expires_at_secs: u64) {
            self.0
                .lock()
                .push(format!("revoke {jti} {expires_at_secs}"));
        }

        fn on_api_key_put(&self, key: ReplicatedApiKey) {
            self.0
                .lock()
                .push(format!("put {} {}", key.app_id, key.rbac_role));
        }

        fn on_api_key_del(&self, app_id: &str) {
            self.0.lock().push(format!("del {app_id}"));
        }
    }

    #[test]
    fn replicated_credentials_use_the_hook_or_headless_wal() {
        let root = std::env::temp_dir().join(format!(
            "relayx-auth-sync-{}-{}",
            std::process::id(),
            crate::cm::now_epoch_ms()
        ));
        let cfg = crate::BrokerConfig {
            data_dir: Some(root.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let hook = Arc::new(AuthEvents::default());
        let broker = Broker::try_new(cfg.clone()).unwrap();
        let user = ReplicatedDashboardUser {
            username: "admin".into(),
            password_hash: "hash".into(),
            salt: "salt".into(),
            role: "admin".into(),
            description: "test".into(),
            password_version: 2,
        };
        let key = ReplicatedApiKey {
            name: "dashboard".into(),
            app_id: "app".into(),
            secret_hash: "keyhash".into(),
            salt: "salt".into(),
            rbac_role: "reader".into(),
            permissions_json: "[]".into(),
            enable: true,
            expired_at: None,
            desc: "test".into(),
            created_at: 10,
        };
        broker.on_remote_dashboard_user_put(user.clone());
        broker.on_remote_api_key_put(key.clone());
        broker.on_remote_jwt_revoke("token", 9_999_999_999);
        drop(broker);
        let broker = Broker::try_new(cfg.clone()).unwrap();
        let snap = broker.storage.as_ref().unwrap().load_snapshot().unwrap();
        assert_eq!(snap.dashboard_users["admin"].password_hash, "hash");
        assert_eq!(snap.api_keys["app"].secret_hash, "keyhash");
        assert_eq!(snap.revoked_jtis["token"], 9_999_999_999);
        broker.set_mgmt_auth_sync_hook(Arc::downgrade(&hook) as Weak<dyn MgmtAuthSyncHook>);
        broker.on_remote_dashboard_user_put(user);
        broker.on_remote_api_key_put(key);
        broker.on_remote_jwt_revoke("token", 9_999_999_999);
        broker.on_remote_dashboard_user_del("admin");
        broker.on_remote_api_key_del("app");
        assert_eq!(
            *hook.0.lock(),
            [
                "put admin 2",
                "put app reader",
                "revoke token 9999999999",
                "del admin",
                "del app"
            ]
        );
        let snap = broker.storage.as_ref().unwrap().load_snapshot().unwrap();
        assert!(snap.dashboard_users.contains_key("admin"));
        assert!(snap.api_keys.contains_key("app"));
        drop(hook);
        broker.on_remote_dashboard_user_del("admin");
        broker.on_remote_api_key_del("app");
        drop(broker);
        let broker = Broker::try_new(cfg).unwrap();
        let snap = broker.storage.as_ref().unwrap().load_snapshot().unwrap();
        assert!(snap.dashboard_users.is_empty());
        assert!(snap.api_keys.is_empty());
        drop(broker);
        std::fs::remove_dir_all(root).unwrap();
    }
}
