//! Management CRUD APIs for built-in users, static ACL rules, and ban-list entries
//! with automatic WAL persistence.

use super::{now_ms, AuthRequest, SecurityEngine};
use crate::{
    generate_salt, hash_password_with_algo, import_users_csv_with, CsvImportReport,
    ExternalPluginAuthHook, PasswordHashAlgo,
};
use ipnet::IpNet;
use relayx_storage::{StoredAclRule, StoredBanned, StoredUser, WalOp};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

impl SecurityEngine {
    /// Add a built-in user using `config.default_hash_algo` (defaults to backward-compatible SHA-256).
    pub fn add_user(&self, username: String, password: &str, is_superuser: bool) {
        self.add_user_with_algo(
            username,
            password,
            is_superuser,
            self.config.default_hash_algo,
        );
    }

    /// Add a built-in user with an explicit hashing algorithm (`Sha256`, `Sha512`, or `Pbkdf2Sha256`).
    pub fn add_user_with_algo(
        &self,
        username: String,
        password: &str,
        is_superuser: bool,
        algo: PasswordHashAlgo,
    ) {
        let salt = generate_salt();
        let password_hash = hash_password_with_algo(password.as_bytes(), &salt, algo);
        let rec = StoredUser {
            username,
            password_hash,
            salt,
            is_superuser,
        };
        self.upsert_stored_user(rec);
    }

    /// Upsert an already-hashed [`StoredUser`] record directly (e.g., from cluster `rlog` replication
    /// without double-hashing) and persist it to WAL storage.
    pub fn upsert_stored_user(&self, rec: StoredUser) {
        self.users.insert(rec.username.clone(), rec.clone());
        if let Some(st) = &self.storage {
            let _ = st.append(&WalOp::PutUser(rec));
        }
    }

    /// Retrieve the stored user record (including hash and salt) for cluster replication.
    pub fn get_stored_user(&self, username: &str) -> Option<StoredUser> {
        self.users.get(username).map(|e| e.value().clone())
    }

    /// Remove a built-in user by username and persist deletion to WAL storage.
    pub fn remove_user(&self, username: &str) -> bool {
        let existed = self.users.remove(username).is_some();
        if existed {
            if let Some(st) = &self.storage {
                let _ = st.append(&WalOp::DelUser(username.to_string()));
            }
        }
        existed
    }

    /// Bulk-import built-in MQTT authentication users from RFC 4180 CSV data.
    ///
    /// Hashes plaintext passwords with `config.default_hash_algo`, validates and normalizes pre-hashed digests,
    /// and persists every imported [`StoredUser`] to WAL storage.
    pub fn import_users_csv(&self, csv: &str) -> CsvImportReport {
        import_users_csv_with(csv, self.config.default_hash_algo, |rec| {
            self.upsert_stored_user(rec);
        })
    }

    /// Return a redacted summary list of all built-in authentication users.
    pub fn list_users(&self) -> Vec<serde_json::Value> {
        self.users
            .iter()
            .map(|e| {
                serde_json::json!({
                    "user_id": e.value().username,
                    "is_superuser": e.value().is_superuser,
                })
            })
            .collect()
    }

    /// Upsert a static ACL rule by `id`, invalidate cached AuthZ decisions, and persist to WAL.
    pub fn add_acl_rule(&self, rule: StoredAclRule) {
        let mut rules = self.acl_rules.write();
        rules.retain(|r| r.id != rule.id);
        rules.push(rule);
        self.has_acl_rules
            .store(!rules.is_empty(), Ordering::Release);
        self.authz_cache.invalidate_all();
        if let Some(st) = &self.storage {
            let _ = st.append(&WalOp::SetAclRules(rules.clone()));
        }
    }

    /// Remove a static ACL rule by `id`, invalidate cached AuthZ decisions, and persist to WAL.
    pub fn remove_acl_rule(&self, id: &str) -> bool {
        let mut rules = self.acl_rules.write();
        let before = rules.len();
        rules.retain(|r| r.id != id);
        let removed = rules.len() != before;
        self.has_acl_rules
            .store(!rules.is_empty(), Ordering::Release);
        if removed {
            self.authz_cache.invalidate_all();
            if let Some(st) = &self.storage {
                let _ = st.append(&WalOp::SetAclRules(rules.clone()));
            }
        }
        removed
    }

    /// Return a cloned snapshot of all configured static ACL rules.
    pub fn list_acl_rules(&self) -> Vec<StoredAclRule> {
        self.acl_rules.read().clone()
    }

    /// Atomically replace the entire ACL rule list (e.g., from cluster `rlog` replication),
    /// invalidate all cached AuthZ decisions, and persist to WAL storage.
    pub fn replace_acl_rules(&self, new_rules: Vec<StoredAclRule>) {
        let mut rules = self.acl_rules.write();
        *rules = new_rules;
        self.has_acl_rules
            .store(!rules.is_empty(), Ordering::Release);
        self.authz_cache.invalidate_all();
        if let Some(st) = &self.storage {
            let _ = st.append(&WalOp::SetAclRules(rules.clone()));
        }
    }

    /// Ban a client ID, username, peer IP, or CIDR subnet (`peerhost_net`) with optional expiry.
    pub fn ban(&self, as_type: String, who: String, reason: String, until_ms: Option<u64>) {
        let key = format!("{as_type}:{who}");
        let rec = StoredBanned {
            who,
            as_type,
            reason,
            until_ms,
        };
        self.banned.insert(key.clone(), rec.clone());
        self.has_banned.store(true, Ordering::Release);
        if let Some(st) = &self.storage {
            let _ = st.append(&WalOp::PutBanned(key, rec));
        }
    }

    /// Remove an existing ban entry, returning `true` if it was present.
    pub fn unban(&self, as_type: &str, who: &str) -> bool {
        let key = format!("{as_type}:{who}");
        let existed = self.banned.remove(&key).is_some();
        self.has_banned
            .store(!self.banned.is_empty(), Ordering::Release);
        if existed {
            if let Some(st) = &self.storage {
                let _ = st.append(&WalOp::DelBanned(key));
            }
        }
        existed
    }

    /// Return all currently registered ban-list entries.
    pub fn list_banned(&self) -> Vec<StoredBanned> {
        self.banned.iter().map(|e| e.value().clone()).collect()
    }

    /// Register an [`ExternalPluginAuthHook`] used by `grpc_plugin` AuthN/AuthZ chain sources.
    pub fn set_plugin_auth_hook(&self, hook: Arc<dyn ExternalPluginAuthHook>) {
        *self.plugin_auth_hook.write() = Some(hook);
        self.has_plugin_auth_hook.store(true, Ordering::Release);
        self.authz_cache.invalidate_all();
    }

    /// Remove any registered [`ExternalPluginAuthHook`].
    pub fn clear_plugin_auth_hook(&self) {
        *self.plugin_auth_hook.write() = None;
        self.has_plugin_auth_hook.store(false, Ordering::Release);
        self.authz_cache.invalidate_all();
    }

    /// Return the currently registered [`ExternalPluginAuthHook`], if any.
    pub fn plugin_auth_hook(&self) -> Option<Arc<dyn ExternalPluginAuthHook>> {
        if !self.has_plugin_auth_hook.load(Ordering::Acquire) {
            return None;
        }
        self.plugin_auth_hook.read().clone()
    }

    pub(super) fn is_banned(&self, req: &AuthRequest<'_>) -> bool {
        let now = now_ms();
        let exact_keys = [
            format!("clientid:{}", req.client_id),
            format!("peerhost:{}", req.peer_ip),
        ];
        for key in exact_keys {
            if self.is_active_ban_key(&key, now) {
                return true;
            }
        }
        if let Some(u) = req.username {
            if self.is_active_ban_key(&format!("username:{u}"), now) {
                return true;
            }
        }
        self.is_cidr_banned(req.peer_ip, now)
    }

    fn is_active_ban_key(&self, key: &str, now: u64) -> bool {
        self.banned
            .get(key)
            .is_some_and(|b| b.until_ms.is_none_or(|u| u > now))
    }

    fn is_cidr_banned(&self, peer_ip: &str, now: u64) -> bool {
        let Ok(peer_addr) = peer_ip.parse::<IpAddr>() else {
            return false;
        };
        self.banned.iter().any(|entry| {
            let b = entry.value();
            let is_cidr =
                b.as_type == "peerhost_net" || (b.as_type == "peerhost" && b.who.contains('/'));
            is_cidr
                && b.until_ms.is_none_or(|u| u > now)
                && b.who
                    .parse::<IpNet>()
                    .is_ok_and(|net| net.contains(&peer_addr))
        })
    }
}
