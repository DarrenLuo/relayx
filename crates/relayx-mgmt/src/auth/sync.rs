//! Management credentials use dedicated WAL and replication records, never the config map.

use super::{ApiKeyRecord, ApiKeyRole, AuthError, MgmtAuthConfig, MgmtAuthManager};
use crate::rbac::RbacRole;
use axum::http::StatusCode;
use relayx_cluster::{ReplicatedApiKey, ReplicatedDashboardUser};
use relayx_core::{Broker, MgmtAuthSyncHook};
use relayx_storage::{StoredApiKey, StoredDashboardUser, WalOp};
use std::sync::Arc;

impl MgmtAuthManager {
    pub(crate) fn for_broker(broker: &Broker, cfg: MgmtAuthConfig) -> Arc<Self> {
        let mut manager = Self::new(cfg);
        manager.storage.clone_from(&broker.storage);
        manager.cluster = Some(broker.cluster.clone());
        let auth = Arc::new(manager);
        {
            // Subscribe before taking snapshots so concurrent updates cannot fall into a gap.
            let _write = auth.writes.lock();
            broker.set_mgmt_auth_sync_hook(auth.clone());
            if let Some(storage) = &auth.storage {
                let snapshot = storage
                    .load_snapshot()
                    .expect("cannot load management credentials");
                for user in snapshot.dashboard_users.into_values() {
                    auth.apply_user(user);
                }
                for key in snapshot.api_keys.into_values() {
                    auth.apply_key(
                        ApiKeyRecord::try_from(key).expect("invalid stored API key policy"),
                    );
                }
                for (jti, exp) in snapshot.revoked_jtis {
                    auth.revoke(&jti, exp);
                }
            }
            for user in broker.cluster.list_replicated_dashboard_users() {
                auth.apply_user(stored_user(user));
            }
            for key in broker.cluster.list_replicated_api_keys() {
                auth.apply_replicated_key(key);
            }
            for (jti, exp) in broker.cluster.list_replicated_revoked_jtis() {
                auth.revoke(&jti, exp);
            }
        }
        auth
    }

    pub(super) fn persist(&self, op: WalOp) -> Result<(), AuthError> {
        if let Some(storage) = &self.storage {
            storage.append(&op).map_err(|err| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "STORAGE_ERROR",
                    err.to_string(),
                )
            })?;
        }
        Ok(())
    }

    pub(super) fn commit_user(&self, user: StoredDashboardUser) -> Result<(), AuthError> {
        self.persist(WalOp::PutDashboardUser(user.clone()))?;
        self.dashboard_users
            .insert(user.username.clone(), user.clone());
        if let Some(cluster) = &self.cluster {
            cluster.replicate_dashboard_user_put(ReplicatedDashboardUser {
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

    fn apply_user(&self, user: StoredDashboardUser) {
        if self
            .dashboard_users
            .get(&user.username)
            .is_some_and(|current| current.password_version > user.password_version)
        {
            return;
        }
        self.dashboard_users.insert(user.username.clone(), user);
    }

    pub(super) fn commit_key(&self, key: ApiKeyRecord) -> Result<(), AuthError> {
        let stored = StoredApiKey {
            name: key.name.clone(),
            app_id: key.app_id.clone(),
            secret_hash: key.secret_hash.clone(),
            salt: key.salt.clone(),
            rbac_role: key.rbac_role.as_str(),
            permissions_json: serde_json::to_string(&key.permissions)
                .expect("RBAC rules serialize"),
            enable: key.enable,
            expired_at: key.expired_at,
            desc: key.desc.clone(),
            created_at: key.created_at,
        };
        self.persist(WalOp::PutApiKey(stored.clone()))?;
        self.apply_key(key);
        if let Some(cluster) = &self.cluster {
            cluster.replicate_api_key_put(ReplicatedApiKey {
                name: stored.name,
                app_id: stored.app_id,
                secret_hash: stored.secret_hash,
                salt: stored.salt,
                rbac_role: stored.rbac_role,
                permissions_json: stored.permissions_json,
                enable: stored.enable,
                expired_at: stored.expired_at,
                desc: stored.desc,
                created_at: stored.created_at,
            });
        }
        Ok(())
    }

    fn apply_replicated_key(&self, key: ReplicatedApiKey) {
        let stored = StoredApiKey {
            name: key.name,
            app_id: key.app_id.clone(),
            secret_hash: key.secret_hash,
            salt: key.salt,
            rbac_role: key.rbac_role,
            permissions_json: key.permissions_json,
            enable: key.enable,
            expired_at: key.expired_at,
            desc: key.desc,
            created_at: key.created_at,
        };
        match ApiKeyRecord::try_from(stored) {
            Ok(record) => self.apply_key(record),
            Err(err) => {
                self.remove_key(&key.app_id);
                tracing::error!(%err, "Rejected invalid replicated API key policy");
            }
        }
    }

    fn apply_key(&self, key: ApiKeyRecord) {
        let id = key.app_id.clone();
        let name = key.name.clone();
        if let Some(old) = self.api_keys_by_name.insert(name.clone(), key) {
            if old.app_id != id {
                self.api_keys_by_key.remove(&old.app_id);
            }
        }
        if let Some(old) = self.api_keys_by_key.insert(id, name.clone()) {
            if old != name {
                self.api_keys_by_name.remove(&old);
            }
        }
    }

    pub(super) fn remove_key(&self, id: &str) {
        if let Some((_, name)) = self.api_keys_by_key.remove(id) {
            self.api_keys_by_name.remove(&name);
        }
    }
}

fn stored_user(user: ReplicatedDashboardUser) -> StoredDashboardUser {
    StoredDashboardUser {
        username: user.username,
        password_hash: user.password_hash,
        salt: user.salt,
        role: user.role,
        description: user.description,
        password_version: user.password_version,
    }
}

impl TryFrom<StoredApiKey> for ApiKeyRecord {
    type Error = String;

    fn try_from(key: StoredApiKey) -> Result<Self, String> {
        let rbac_role = RbacRole::parse(&key.rbac_role).map_err(|err| err.to_string())?;
        Ok(Self {
            name: key.name,
            app_id: key.app_id,
            secret_hash: key.secret_hash,
            salt: key.salt,
            role: ApiKeyRole::from_rbac_role(&rbac_role),
            rbac_role,
            permissions: serde_json::from_str(&key.permissions_json)
                .map_err(|err| err.to_string())?,
            enable: key.enable,
            expired_at: key.expired_at,
            desc: key.desc,
            created_at: key.created_at,
        })
    }
}

impl MgmtAuthSyncHook for MgmtAuthManager {
    fn on_dashboard_user_put(&self, user: ReplicatedDashboardUser) {
        let _write = self.writes.lock();
        self.apply_user(stored_user(user));
    }

    fn on_dashboard_user_del(&self, username: &str) {
        let _write = self.writes.lock();
        self.dashboard_users.remove(username);
    }

    fn on_jwt_revoke(&self, jti: &str, expires_at_secs: u64) {
        self.revoke(jti, expires_at_secs);
    }

    fn on_api_key_put(&self, key: ReplicatedApiKey) {
        let _write = self.writes.lock();
        self.apply_replicated_key(key);
    }

    fn on_api_key_del(&self, app_id: &str) {
        let _write = self.writes.lock();
        self.remove_key(app_id);
    }
}
