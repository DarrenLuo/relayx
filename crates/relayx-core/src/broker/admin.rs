//! Broker administrative writes. Replication follows successful local persistence.

use super::Broker;
use relayx_cluster::{
    ReplicatedAclRule, ReplicatedApiKey, ReplicatedBanned, ReplicatedDashboardUser, ReplicatedRule,
    ReplicatedUser,
};
use relayx_rule_engine::RuleView;
use relayx_security::{
    normalize_and_validate_acl_rule, normalize_and_validate_ban, CsvImportReport,
    SecurityAdminError,
};
use relayx_storage::{
    StoredAclRule, StoredApiKey, StoredDashboardUser, StoredRule, StoredUser, WalOp,
};
use std::io;

fn replicated_user(user: StoredUser) -> ReplicatedUser {
    ReplicatedUser {
        username: user.username,
        password_hash: user.password_hash,
        salt: user.salt,
        is_superuser: user.is_superuser,
    }
}

fn replicated_acl(rule: StoredAclRule) -> ReplicatedAclRule {
    ReplicatedAclRule {
        id: rule.id,
        permission: rule.permission,
        action: rule.action,
        username: rule.username,
        clientid: rule.clientid,
        ipaddr: rule.ipaddr,
        topic: rule.topic,
    }
}

impl Broker {
    /// Append a management credential mutation when durable storage is configured.
    pub fn persist_mgmt_auth_wal(&self, op: &WalOp) -> io::Result<()> {
        if let Some(storage) = &self.storage {
            storage.append(op)?;
        }
        Ok(())
    }

    /// Convert a replicated dashboard record to the management WAL representation.
    pub fn stored_dashboard_user_from_replicated(
        user: ReplicatedDashboardUser,
    ) -> StoredDashboardUser {
        StoredDashboardUser {
            username: user.username,
            password_hash: user.password_hash,
            salt: user.salt,
            role: user.role,
            description: user.description,
            password_version: user.password_version,
        }
    }

    /// Persist a dashboard user before replicating its credentials and role.
    pub fn put_dashboard_user_replicated(&self, user: StoredDashboardUser) -> io::Result<()> {
        self.persist_mgmt_auth_wal(&WalOp::PutDashboardUser(user.clone()))?;
        if self.cluster.config.enabled {
            self.cluster
                .replicate_dashboard_user_put(ReplicatedDashboardUser {
                    username: user.username,
                    password_hash: user.password_hash,
                    salt: user.salt,
                    role: user.role,
                    description: user.description,
                    password_version: user.password_version,
                });
        }
        Ok(())
    }

    /// Persist and replicate the removal of a dashboard account.
    pub fn delete_dashboard_user_replicated(&self, username: &str) -> io::Result<()> {
        self.persist_mgmt_auth_wal(&WalOp::DelDashboardUser(username.into()))?;
        if self.cluster.config.enabled {
            self.cluster.replicate_dashboard_user_del(username);
        }
        Ok(())
    }

    /// Persist and replicate a JWT revocation until its Unix expiration in seconds.
    pub fn revoke_jwt_jti_replicated(&self, jti: &str, expires_at_secs: u64) -> io::Result<()> {
        self.persist_mgmt_auth_wal(&WalOp::RevokeJwtJti {
            jti: jti.into(),
            expires_at_secs,
        })?;
        if self.cluster.config.enabled {
            self.cluster
                .replicate_jwt_revoke(jti.into(), expires_at_secs);
        }
        Ok(())
    }

    /// Convert a replicated API key to the management WAL representation.
    pub fn stored_api_key_from_replicated(key: ReplicatedApiKey) -> StoredApiKey {
        StoredApiKey {
            name: key.name,
            app_id: key.app_id,
            secret_hash: key.secret_hash,
            salt: key.salt,
            rbac_role: key.rbac_role,
            permissions_json: key.permissions_json,
            enable: key.enable,
            expired_at: key.expired_at,
            desc: key.desc,
            created_at: key.created_at,
        }
    }

    /// Persist a management API key before replicating its digest and policy.
    pub fn put_api_key_replicated(&self, key: StoredApiKey) -> io::Result<()> {
        self.persist_mgmt_auth_wal(&WalOp::PutApiKey(key.clone()))?;
        if self.cluster.config.enabled {
            self.cluster.replicate_api_key_put(ReplicatedApiKey {
                name: key.name,
                app_id: key.app_id,
                secret_hash: key.secret_hash,
                salt: key.salt,
                rbac_role: key.rbac_role,
                permissions_json: key.permissions_json,
                enable: key.enable,
                expired_at: key.expired_at,
                desc: key.desc,
                created_at: key.created_at,
            });
        }
        Ok(())
    }

    /// Persist and replicate the removal of a management API key.
    pub fn delete_api_key_replicated(&self, app_id: &str) -> io::Result<()> {
        self.persist_mgmt_auth_wal(&WalOp::DelApiKey(app_id.into()))?;
        if self.cluster.config.enabled {
            self.cluster.replicate_api_key_del(app_id);
        }
        Ok(())
    }

    /// Set credentials and replicate the stored digest, never the password.
    pub fn upsert_user_replicated(
        &self,
        username: &str,
        password: &str,
        is_superuser: bool,
    ) -> Result<(), SecurityAdminError> {
        self.security
            .try_add_user(username.to_owned(), password, is_superuser)?;
        if self.cluster.config.enabled {
            if let Some(user) = self.security.get_stored_user(username) {
                self.cluster.replicate_user_put(replicated_user(user));
            }
        }
        Ok(())
    }

    pub(super) fn restore_user_replicated(
        &self,
        user: StoredUser,
    ) -> Result<(), SecurityAdminError> {
        self.security.try_upsert_stored_user(user.clone())?;
        if self.cluster.config.enabled {
            self.cluster.replicate_user_put(replicated_user(user));
        }
        Ok(())
    }

    /// Delete a built-in user, replicating only an actual removal.
    pub fn remove_user_replicated(&self, username: &str) -> Result<bool, SecurityAdminError> {
        let removed = self.security.try_remove_user(username)?;
        if removed && self.cluster.config.enabled {
            self.cluster.replicate_user_del(username.to_owned());
        }
        Ok(removed)
    }

    /// Hash CSV credentials off the executor and replicate only accepted rows.
    pub async fn import_users_csv_replicated(
        &self,
        csv: String,
    ) -> Result<CsvImportReport, SecurityAdminError> {
        let (report, users) = self.security.import_users_csv_with_users_async(csv).await?;
        if self.cluster.config.enabled {
            for user in users {
                self.cluster.replicate_user_put(replicated_user(user));
            }
        }
        Ok(report)
    }

    /// Persist and replicate an ACL upsert, returning the normalized rule.
    pub fn add_acl_rule_replicated(
        &self,
        rule: StoredAclRule,
    ) -> Result<StoredAclRule, SecurityAdminError> {
        let rule = normalize_and_validate_acl_rule(rule)?;
        self.security.try_add_acl_rule(rule.clone())?;
        if self.cluster.config.enabled {
            self.cluster.replicate_acl_put(replicated_acl(rule.clone()));
        }
        Ok(rule)
    }

    /// Remove an ACL rule by identifier.
    pub fn remove_acl_rule_replicated(&self, id: &str) -> Result<bool, SecurityAdminError> {
        let removed = self.security.try_remove_acl_rule(id)?;
        if removed && self.cluster.config.enabled {
            self.cluster.replicate_acl_del(id.to_owned());
        }
        Ok(removed)
    }

    /// Install a complete ACL snapshot and replicate it in evaluation order.
    pub fn replace_acl_rules_replicated(
        &self,
        rules: Vec<StoredAclRule>,
    ) -> Result<(), SecurityAdminError> {
        self.security.try_replace_acl_rules(rules)?;
        self.replicate_acl_snapshot();
        Ok(())
    }

    pub(super) fn replicate_acl_snapshot(&self) {
        if self.cluster.config.enabled {
            self.cluster.replicate_acl_set(
                self.security
                    .list_acl_rules()
                    .into_iter()
                    .map(replicated_acl)
                    .collect(),
            );
        }
    }

    /// Persist a ban and return its canonical type and target.
    pub fn ban_replicated(
        &self,
        as_type: &str,
        who: &str,
        reason: String,
        until_ms: Option<u64>,
    ) -> Result<(String, String), SecurityAdminError> {
        let (as_type, who) = normalize_and_validate_ban(as_type, who)?;
        self.security
            .try_ban(as_type.clone(), who.clone(), reason.clone(), until_ms)?;
        if self.cluster.config.enabled {
            self.cluster.replicate_banned_put(
                format!("{as_type}:{who}"),
                ReplicatedBanned {
                    as_type: as_type.clone(),
                    who: who.clone(),
                    reason,
                    until_ms,
                },
            );
        }
        Ok((as_type, who))
    }

    /// Remove the ban using the same canonical key on every node.
    pub fn unban_replicated(&self, as_type: &str, who: &str) -> Result<bool, SecurityAdminError> {
        let (as_type, who) = normalize_and_validate_ban(as_type, who)?;
        let removed = self.security.try_unban(&as_type, &who)?;
        if removed && self.cluster.config.enabled {
            self.cluster
                .replicate_banned_del(format!("{as_type}:{who}"));
        }
        Ok(removed)
    }

    /// Compile and install a SQL rule before submitting its definition to peers.
    pub fn upsert_rule_replicated(&self, rule: StoredRule) -> Result<RuleView, String> {
        let view = self.rules.create_or_update_rule(rule)?;
        if self.cluster.config.enabled {
            self.cluster.replicate_rule_put(ReplicatedRule {
                id: view.id.clone(),
                name: view.name.clone(),
                sql: view.sql.clone(),
                actions_json: view.actions.iter().map(ToString::to_string).collect(),
                enable: view.enable,
                description: view.description.clone(),
            });
        }
        Ok(view)
    }

    /// Delete a SQL rule locally and replicate the deletion if it existed.
    pub fn delete_rule_replicated(&self, id: &str) -> bool {
        let removed = self.rules.delete_rule(id);
        if removed && self.cluster.config.enabled {
            self.cluster.replicate_rule_del(id.to_owned());
        }
        removed
    }
}
