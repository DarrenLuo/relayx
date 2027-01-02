//! Management credentials use dedicated WAL and replication records, never the config map.

use super::{now_secs, ApiKeyRecord, ApiKeyRole, AuthError, MgmtAuthConfig, MgmtAuthManager};
use crate::rbac::RbacRole;
use axum::http::StatusCode;
use relayx_cluster::{ReplicatedApiKey, ReplicatedDashboardUser};
use relayx_core::{Broker, MgmtAuthSyncHook};
use relayx_storage::{StoredApiKey, StoredDashboardUser, WalOp};
use std::sync::{Arc, Weak};

pub(super) fn storage_error(err: std::io::Error) -> AuthError {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "STORAGE_ERROR",
        err.to_string(),
    )
}

impl MgmtAuthManager {
    pub(crate) fn for_broker(broker: &Arc<Broker>, cfg: MgmtAuthConfig) -> Arc<Self> {
        let mut manager = Self::new(cfg);
        manager.broker = Some(Arc::downgrade(broker));
        let auth = Arc::new(manager);
        {
            // Subscribe before taking snapshots so concurrent updates cannot fall into a gap.
            let _write = auth.writes.lock();
            broker.set_mgmt_auth_sync_hook(Arc::downgrade(&auth) as Weak<dyn MgmtAuthSyncHook>);
            if let Some(storage) = &broker.storage {
                let snapshot = storage
                    .load_snapshot()
                    .expect("cannot load management credentials");
                for user in snapshot.dashboard_users.into_values() {
                    auth.dashboard_users.insert(user.username.clone(), user);
                }
                for key in snapshot.api_keys.into_values() {
                    let app_id = key.app_id.clone();
                    match ApiKeyRecord::try_from(key) {
                        Ok(record) => auth.apply_key(record),
                        Err(err) => {
                            tracing::error!(%err, %app_id, "Skipping invalid stored API key policy");
                            let _ = broker.persist_mgmt_auth_wal(&WalOp::DelApiKey(app_id));
                        }
                    }
                }
                for (jti, exp) in snapshot.revoked_jtis {
                    auth.revoke(&jti, exp);
                }
            }
            for user in broker.cluster.list_replicated_dashboard_users() {
                let user = Broker::stored_dashboard_user_from_replicated(user);
                if !auth.is_stale_user(&user) {
                    auth.dashboard_users.insert(user.username.clone(), user);
                }
            }
            for key in broker.cluster.list_replicated_api_keys() {
                let stored = Broker::stored_api_key_from_replicated(key);
                if let Some(record) = auth.validate_replicated_key(&stored) {
                    auth.apply_key(record);
                }
            }
            for (jti, exp) in broker.cluster.list_replicated_revoked_jtis() {
                auth.revoke(&jti, exp);
            }
        }
        auth
    }

    pub(super) fn broker(&self) -> Option<Arc<Broker>> {
        self.broker.as_ref().and_then(Weak::upgrade)
    }

    fn persist_remote(&self, op: WalOp) -> bool {
        let Some(broker) = self.broker() else {
            return false;
        };
        if let Err(err) = broker.persist_mgmt_auth_wal(&op) {
            tracing::error!(%err, "Failed to persist replicated management credentials");
            return false;
        }
        true
    }

    pub(super) fn commit_user(&self, user: StoredDashboardUser) -> Result<(), AuthError> {
        if let Some(broker) = self.broker() {
            broker
                .put_dashboard_user_replicated(user.clone())
                .map_err(storage_error)?;
        }
        self.dashboard_users.insert(user.username.clone(), user);
        Ok(())
    }

    fn is_stale_user(&self, user: &StoredDashboardUser) -> bool {
        self.dashboard_users
            .get(&user.username)
            .is_some_and(|current| current.password_version > user.password_version)
    }

    pub(super) fn commit_key(&self, key: ApiKeyRecord) -> Result<(), AuthError> {
        if let Some(broker) = self.broker() {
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
            broker
                .put_api_key_replicated(stored)
                .map_err(storage_error)?;
        }
        self.apply_key(key);
        Ok(())
    }

    fn validate_replicated_key(&self, stored: &StoredApiKey) -> Option<ApiKeyRecord> {
        match ApiKeyRecord::try_from(stored.clone()) {
            Ok(record) => Some(record),
            Err(err) => {
                tracing::error!(%err, "Rejected invalid replicated API key policy");
                // Fail closed even if the deletion cannot be made durable.
                if self.api_keys_by_key.contains_key(&stored.app_id) {
                    self.persist_remote(WalOp::DelApiKey(stored.app_id.clone()));
                    self.remove_key(&stored.app_id);
                }
                None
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
        let stored = Broker::stored_dashboard_user_from_replicated(user);
        if self.is_stale_user(&stored) {
            return;
        }
        if self.persist_remote(WalOp::PutDashboardUser(stored.clone())) {
            self.dashboard_users.insert(stored.username.clone(), stored);
        }
    }

    fn on_dashboard_user_del(&self, username: &str) {
        let _write = self.writes.lock();
        if self.persist_remote(WalOp::DelDashboardUser(username.into())) {
            self.dashboard_users.remove(username);
        }
    }

    fn on_jwt_revoke(&self, jti: &str, expires_at_secs: u64) {
        let _write = self.writes.lock();
        if expires_at_secs <= now_secs() {
            return;
        }
        if self.persist_remote(WalOp::RevokeJwtJti {
            jti: jti.into(),
            expires_at_secs,
        }) {
            self.revoke(jti, expires_at_secs);
        }
    }

    fn on_api_key_put(&self, key: ReplicatedApiKey) {
        let _write = self.writes.lock();
        let stored = Broker::stored_api_key_from_replicated(key);
        let Some(record) = self.validate_replicated_key(&stored) else {
            return;
        };
        if self.persist_remote(WalOp::PutApiKey(stored)) {
            self.apply_key(record);
        }
    }

    fn on_api_key_del(&self, app_id: &str) {
        let _write = self.writes.lock();
        if self.persist_remote(WalOp::DelApiKey(app_id.into())) {
            self.remove_key(app_id);
        }
    }
}
