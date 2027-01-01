//! Management CRUD APIs for built-in users, static ACL rules, and ban-list entries
//! with automatic WAL persistence.

use super::{now_ms, AclAction, AuthRequest, SecurityAdminError, SecurityEngine};
use crate::chain::{
    AuthnSource, AuthzSource, ChainError, AUTHN_SRC_BUILTIN, AUTHN_SRC_CINFO, AUTHN_SRC_HTTP,
    AUTHN_SRC_JWT, AUTHN_SRC_LDAP, AUTHN_SRC_MONGODB, AUTHN_SRC_MYSQL, AUTHN_SRC_POSTGRESQL,
    AUTHN_SRC_REDIS, AUTHZ_SRC_BUILTIN, AUTHZ_SRC_HTTP, AUTHZ_SRC_JWT, AUTHZ_SRC_LDAP,
    AUTHZ_SRC_MONGODB, AUTHZ_SRC_MYSQL, AUTHZ_SRC_POSTGRESQL,
};
use crate::{
    generate_salt, hash_password_with_algo, import_users_csv_with, CsvImportReport,
    ExternalPluginAuthHook, PasswordHashAlgo,
};
use ipnet::IpNet;
use relayx_storage::{StoredAclRule, StoredBanned, StoredUser, WalOp};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use SecurityAdminError::InvalidInput;

pub(super) struct CidrBan {
    key: String,
    net: IpNet,
    until_ms: Option<u64>,
}

fn ban_key(as_type: &str, who: &str) -> String {
    if as_type == "peerhost" {
        if let Ok(ip) = who.parse::<IpAddr>() {
            return format!("peerhost:{ip}");
        }
    }
    format!("{as_type}:{who}")
}

fn is_network(as_type: &str, who: &str) -> bool {
    as_type == "peerhost_net" || (as_type == "peerhost" && who.contains('/'))
}

#[derive(Clone)]
pub(super) struct CompiledAclRule {
    pub(super) raw: StoredAclRule,
    pub(super) action: Option<AclAction>,
    pub(super) allow: bool,
    pub(super) net: Option<IpNet>,
    pub(super) exact: bool,
    pub(super) templated: bool,
}

impl CompiledAclRule {
    pub(super) fn compile(mut raw: StoredAclRule) -> Result<Self, SecurityAdminError> {
        if raw.id.trim().is_empty() || raw.topic.trim().is_empty() {
            return Err(InvalidInput("ACL rule requires an id and topic".into()));
        }
        raw.permission.make_ascii_lowercase();
        raw.action.make_ascii_lowercase();
        let allow = match raw.permission.as_str() {
            "allow" => true,
            "deny" => false,
            _ => return Err(InvalidInput("invalid ACL permission".into())),
        };
        let action = match raw.action.as_str() {
            "publish" | "pub" => Some(AclAction::Publish),
            "subscribe" | "sub" => Some(AclAction::Subscribe),
            "all" | "*" => None,
            _ => return Err(InvalidInput("invalid ACL action".into())),
        };
        let net = raw
            .ipaddr
            .as_deref()
            .map(|ip| {
                ip.parse::<IpNet>()
                    .or_else(|_| ip.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| InvalidInput("invalid ACL address or subnet".into()))
            })
            .transpose()?;
        Ok(Self {
            allow,
            action,
            net,
            exact: raw.topic.starts_with("eq "),
            templated: raw.topic.contains("${"),
            raw,
        })
    }
}

/// Validate an ACL rule and normalize action and permission case before admission.
pub fn normalize_and_validate_acl_rule(
    rule: StoredAclRule,
) -> Result<StoredAclRule, SecurityAdminError> {
    Ok(CompiledAclRule::compile(rule)?.raw)
}

/// Validate a ban target and canonicalize peer IP addresses and network prefixes.
pub fn normalize_and_validate_ban(
    as_type: &str,
    who: &str,
) -> Result<(String, String), SecurityAdminError> {
    let kind = as_type.trim().to_ascii_lowercase();
    if who.trim().is_empty() {
        return Err(InvalidInput("empty ban target".into()));
    }
    let target = match kind.as_str() {
        "username" | "clientid" => who.to_owned(),
        "peerhost" if !who.contains('/') => who
            .parse::<IpAddr>()
            .map_err(|_| InvalidInput("invalid peer IP".into()))?
            .to_string(),
        "peerhost" | "peerhost_net" => who
            .parse::<IpNet>()
            .map_err(|_| InvalidInput("invalid peer subnet".into()))?
            .trunc()
            .to_string(),
        _ => return Err(InvalidInput("invalid ban type".into())),
    };
    Ok((kind, target))
}

impl SecurityEngine {
    /// Validate that an authentication source selects a configured provider.
    pub fn validate_authn_source(&self, source: &AuthnSource) -> Result<(), ChainError> {
        let valid = match source.id.as_str() {
            AUTHN_SRC_BUILTIN => true,
            AUTHN_SRC_CINFO => self.cinfo_auth.is_some(),
            AUTHN_SRC_JWT => self.jwt_auth.is_enabled(),
            #[cfg(feature = "external-db")]
            AUTHN_SRC_REDIS => self.redis_auth.is_some(),
            #[cfg(feature = "external-db")]
            AUTHN_SRC_POSTGRESQL => self
                .pg_auth
                .as_ref()
                .is_some_and(|p| p.config().authn_query.is_some()),
            #[cfg(feature = "external-db")]
            AUTHN_SRC_MYSQL => self
                .mysql_auth
                .as_ref()
                .is_some_and(|p| p.config().authn_query.is_some()),
            #[cfg(feature = "external-db")]
            AUTHN_SRC_MONGODB => self.mongo_auth.is_some(),
            #[cfg(feature = "external-db")]
            AUTHN_SRC_LDAP => self.ldap_auth.is_some(),
            #[cfg(not(feature = "external-db"))]
            AUTHN_SRC_REDIS | AUTHN_SRC_POSTGRESQL | AUTHN_SRC_MYSQL | AUTHN_SRC_MONGODB
            | AUTHN_SRC_LDAP => false,
            AUTHN_SRC_HTTP => self
                .config
                .http_auth_url
                .as_deref()
                .is_some_and(|url| !url.trim().is_empty()),
            _ => source.is_grpc_plugin(),
        };
        if valid {
            Ok(())
        } else {
            Err(ChainError::InvalidSource(format!(
                "unknown or unconfigured authenticator {}",
                source.id
            )))
        }
    }

    /// Validate that an authorization source selects a configured provider.
    pub fn validate_authz_source(&self, source: &AuthzSource) -> Result<(), ChainError> {
        let valid = match source.id.as_str() {
            AUTHZ_SRC_BUILTIN => true,
            AUTHZ_SRC_JWT => self.jwt_auth.is_enabled(),
            #[cfg(feature = "external-db")]
            AUTHZ_SRC_POSTGRESQL => self
                .pg_auth
                .as_ref()
                .is_some_and(|p| p.config().authz_query.is_some()),
            #[cfg(feature = "external-db")]
            AUTHZ_SRC_MYSQL => self
                .mysql_auth
                .as_ref()
                .is_some_and(|p| p.config().authz_query.is_some()),
            #[cfg(feature = "external-db")]
            AUTHZ_SRC_MONGODB => self.mongo_auth.as_ref().is_some_and(|p| p.has_authz()),
            #[cfg(feature = "external-db")]
            AUTHZ_SRC_LDAP => self.ldap_auth.as_ref().is_some_and(|p| p.has_authz()),
            #[cfg(not(feature = "external-db"))]
            AUTHZ_SRC_POSTGRESQL | AUTHZ_SRC_MYSQL | AUTHZ_SRC_MONGODB | AUTHZ_SRC_LDAP => false,
            AUTHZ_SRC_HTTP => self
                .config
                .http_authz_url
                .as_deref()
                .is_some_and(|url| !url.trim().is_empty()),
            _ => source.is_grpc_plugin(),
        };
        if valid {
            Ok(())
        } else {
            Err(ChainError::InvalidSource(format!(
                "unknown or unconfigured authorizer {}",
                source.id
            )))
        }
    }

    /// Count of failed WAL appends for security administration operations.
    pub fn storage_write_errors(&self) -> u64 {
        self.storage_write_errors.load(Ordering::Relaxed)
    }

    fn persist(&self, op: impl FnOnce() -> WalOp) -> Result<(), SecurityAdminError> {
        if let Some(st) = &self.storage {
            st.append(&op()).inspect_err(|_| {
                self.storage_write_errors.fetch_add(1, Ordering::Relaxed);
            })?;
        }
        Ok(())
    }

    /// Add a user with the configured hashing algorithm.
    pub fn add_user(&self, username: String, password: &str, is_superuser: bool) {
        if let Err(error) = self.try_add_user(username, password, is_superuser) {
            tracing::error!(%error, "cannot add user");
        }
    }

    /// Persist a built-in user before installing the credentials.
    pub fn try_add_user(
        &self,
        username: String,
        password: &str,
        is_superuser: bool,
    ) -> Result<(), SecurityAdminError> {
        self.try_add_user_with_algo(
            username,
            password,
            is_superuser,
            self.config.default_hash_algo,
        )
    }

    /// Add a user with an explicit password hashing algorithm.
    pub fn add_user_with_algo(
        &self,
        username: String,
        password: &str,
        is_superuser: bool,
        algo: PasswordHashAlgo,
    ) {
        if let Err(error) = self.try_add_user_with_algo(username, password, is_superuser, algo) {
            tracing::error!(%error, "cannot add user");
        }
    }

    /// Validate, hash and persist credentials using the selected algorithm.
    pub fn try_add_user_with_algo(
        &self,
        username: String,
        password: &str,
        is_superuser: bool,
        algo: PasswordHashAlgo,
    ) -> Result<(), SecurityAdminError> {
        if username.trim().is_empty() || password.is_empty() {
            return Err(InvalidInput(
                "username and password must be nonempty".into(),
            ));
        }
        let salt = generate_salt();
        let password_hash = hash_password_with_algo(password.as_bytes(), &salt, algo);
        self.try_store_user(StoredUser {
            username,
            password_hash,
            salt,
            is_superuser,
        })
    }

    /// Install an existing digest from replication without hashing it again.
    pub fn upsert_stored_user(&self, rec: StoredUser) {
        if let Err(error) = self.try_upsert_stored_user(rec) {
            tracing::error!(%error, "cannot upsert user");
        }
    }

    /// Validate and persist a replicated user record.
    pub fn try_upsert_stored_user(&self, rec: StoredUser) -> Result<(), SecurityAdminError> {
        if rec.username.trim().is_empty() {
            return Err(InvalidInput("username must be nonempty".into()));
        }
        crate::auth_ext::password::parse_digest(&rec.password_hash, &rec.salt)
            .map_err(InvalidInput)?;
        self.try_store_user(rec)
    }

    fn try_store_user(&self, rec: StoredUser) -> Result<(), SecurityAdminError> {
        let _guard = self.admin_write_lock.lock();
        self.persist(|| WalOp::PutUser(rec.clone()))?;
        self.users.insert(rec.username.clone(), rec);
        Ok(())
    }

    /// Retrieve the stored user record (including hash and salt) for cluster replication.
    pub fn get_stored_user(&self, username: &str) -> Option<StoredUser> {
        self.users.get(username).map(|e| e.value().clone())
    }

    /// Remove a built-in user by username and persist deletion to WAL storage.
    pub fn remove_user(&self, username: &str) -> bool {
        self.try_remove_user(username).unwrap_or_else(|error| {
            tracing::error!(%error, "cannot remove user");
            false
        })
    }

    /// Persist a deletion if the user exists.
    pub fn try_remove_user(&self, username: &str) -> Result<bool, SecurityAdminError> {
        let _guard = self.admin_write_lock.lock();
        if !self.users.contains_key(username) {
            return Ok(false);
        }
        self.persist(|| WalOp::DelUser(username.to_owned()))?;
        self.users.remove(username);
        Ok(true)
    }

    /// Import users synchronously, reporting failed WAL writes as rejected rows.
    pub fn import_users_csv(&self, csv: &str) -> CsvImportReport {
        let mut failures = 0;
        let mut report = import_users_csv_with(csv, self.config.default_hash_algo, |rec| {
            if let Err(error) = self.try_store_user(rec) {
                tracing::error!(%error, "cannot import user");
                failures += 1;
            }
        });
        report.imported -= failures;
        report.failed += failures;
        report
    }

    /// Parse and hash on a bounded blocking pool, returning exactly the durably accepted users for replication.
    pub async fn import_users_csv_with_users_async(
        &self,
        csv: String,
    ) -> Result<(CsvImportReport, Vec<StoredUser>), SecurityAdminError> {
        let algo = self.config.default_hash_algo;
        let (mut report, mut users) = crate::auth_ext::password::run_password_work(move || {
            let mut users = Vec::new();
            let report = import_users_csv_with(&csv, algo, |user| users.push(user));
            (report, users)
        })
        .await;
        users.retain(|rec| match self.try_store_user(rec.clone()) {
            Ok(()) => true,
            Err(error) => {
                tracing::error!(%error, "cannot import user");
                report.failed += 1;
                report.imported -= 1;
                false
            }
        });
        Ok((report, users))
    }

    /// Import users without running CSV parsing or password derivation on the async executor.
    pub async fn import_users_csv_async(
        &self,
        csv: String,
    ) -> Result<CsvImportReport, SecurityAdminError> {
        Ok(self.import_users_csv_with_users_async(csv).await?.0)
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
        if let Err(error) = self.try_add_acl_rule(rule) {
            tracing::error!(%error, "cannot add ACL rule");
        }
    }

    /// Validate and durably upsert one ACL rule.
    pub fn try_add_acl_rule(&self, rule: StoredAclRule) -> Result<(), SecurityAdminError> {
        self.try_upsert_acl_rules_batch(vec![rule])
    }

    /// Merge ACL rules in input order with last-write-wins semantics and one durable snapshot.
    pub fn try_upsert_acl_rules_batch(
        &self,
        rules: Vec<StoredAclRule>,
    ) -> Result<(), SecurityAdminError> {
        if rules.is_empty() {
            return Ok(());
        }
        let mut updates = rules
            .into_iter()
            .map(CompiledAclRule::compile)
            .collect::<Result<Vec<_>, _>>()?;
        let mut ids = HashSet::with_capacity(updates.len());
        updates.reverse();
        updates.retain(|r| ids.insert(r.raw.id.clone()));
        let _guard = self.acl_write_lock.lock();
        let current = self.acl_rules.read().clone();
        let merged = current
            .iter()
            .filter(|r| !ids.contains(&r.raw.id))
            .cloned()
            .chain(updates.into_iter().rev())
            .collect();
        self.commit_acl(merged)
    }

    /// Remove a rule by identifier.
    pub fn remove_acl_rule(&self, id: &str) -> bool {
        self.try_remove_acl_rule(id).unwrap_or_else(|error| {
            tracing::error!(%error, "cannot remove ACL rule");
            false
        })
    }

    /// Persist and publish the remaining rules if the identifier exists.
    pub fn try_remove_acl_rule(&self, id: &str) -> Result<bool, SecurityAdminError> {
        let _guard = self.acl_write_lock.lock();
        let current = self.acl_rules.read().clone();
        let rules: Arc<[_]> = current.iter().filter(|r| r.raw.id != id).cloned().collect();
        if current.len() == rules.len() {
            return Ok(false);
        }
        self.commit_acl(rules)?;
        Ok(true)
    }

    /// Return the current ACL snapshot.
    pub fn list_acl_rules(&self) -> Vec<StoredAclRule> {
        let current = self.acl_rules.read().clone();
        current.iter().map(|r| r.raw.clone()).collect()
    }

    /// Replace all static rules with a new snapshot.
    pub fn replace_acl_rules(&self, rules: Vec<StoredAclRule>) {
        if let Err(error) = self.try_replace_acl_rules(rules) {
            tracing::error!(%error, "cannot replace ACL rules");
        }
    }

    /// Validate and persist the entire rule set before publishing it to readers.
    pub fn try_replace_acl_rules(
        &self,
        rules: Vec<StoredAclRule>,
    ) -> Result<(), SecurityAdminError> {
        let compiled = rules
            .into_iter()
            .map(CompiledAclRule::compile)
            .collect::<Result<_, _>>()?;
        let _guard = self.acl_write_lock.lock();
        self.commit_acl(compiled)
    }

    fn commit_acl(&self, rules: Arc<[CompiledAclRule]>) -> Result<(), SecurityAdminError> {
        self.persist(|| WalOp::SetAclRules(rules.iter().map(|r| r.raw.clone()).collect()))?;
        let has_acl = !rules.is_empty();
        let previous = std::mem::replace(&mut *self.acl_rules.write(), rules);
        self.has_acl_rules.store(has_acl, Ordering::Release);
        self.authz_cache.invalidate_all();
        drop(previous);
        Ok(())
    }

    /// Ban a client ID, username, peer IP, or CIDR subnet with optional expiry.
    pub fn ban(&self, as_type: String, who: String, reason: String, until_ms: Option<u64>) {
        if let Err(error) = self.try_ban(as_type, who, reason, until_ms) {
            tracing::error!(%error, "cannot ban target");
        }
    }

    /// Validate and persist a ban before adding it to the lookup indexes.
    pub fn try_ban(
        &self,
        as_type: String,
        who: String,
        reason: String,
        until_ms: Option<u64>,
    ) -> Result<(), SecurityAdminError> {
        let (as_type, who) = normalize_and_validate_ban(&as_type, &who)?;
        let rec = StoredBanned {
            as_type,
            who,
            reason,
            until_ms,
        };
        let _guard = self.admin_write_lock.lock();
        self.persist(|| WalOp::PutBanned(ban_key(&rec.as_type, &rec.who), rec.clone()))?;
        self.insert_ban(rec);
        Ok(())
    }

    pub(super) fn insert_ban(&self, rec: StoredBanned) -> String {
        let key = ban_key(&rec.as_type, &rec.who);
        let network = is_network(&rec.as_type, &rec.who)
            .then(|| rec.who.parse::<IpNet>().ok())
            .flatten();
        let until_ms = rec.until_ms;
        let mut index = network.map(|_| self.cidr_bans.write());
        self.banned_count.fetch_add(1, Ordering::AcqRel);
        if self.banned.insert(key.clone(), rec).is_some() {
            self.banned_count.fetch_sub(1, Ordering::AcqRel);
            if let Some(bans) = &mut index {
                bans.retain(|b| b.key != key);
            }
        }
        if let (Some(net), Some(mut bans)) = (network, index) {
            bans.push(CidrBan {
                key: key.clone(),
                net,
                until_ms,
            });
            self.cidr_count.store(bans.len(), Ordering::Release);
        }
        key
    }

    /// Remove an existing ban entry, returning whether it was present.
    pub fn unban(&self, as_type: &str, who: &str) -> bool {
        self.try_unban(as_type, who).unwrap_or_else(|error| {
            tracing::error!(%error, "cannot unban target");
            false
        })
    }

    /// Persist removal of a ban before updating the lookup indexes.
    pub fn try_unban(&self, as_type: &str, who: &str) -> Result<bool, SecurityAdminError> {
        let (as_type, who) = normalize_and_validate_ban(as_type, who)?;
        let key = ban_key(&as_type, &who);
        let _guard = self.admin_write_lock.lock();
        if !self.banned.contains_key(&key) {
            return Ok(false);
        }
        self.persist(|| WalOp::DelBanned(key.clone()))?;
        let index = is_network(&as_type, &who).then(|| self.cidr_bans.write());
        self.banned.remove(&key);
        self.banned_count.fetch_sub(1, Ordering::AcqRel);
        if let Some(mut bans) = index {
            bans.retain(|b| b.key != key);
            self.cidr_count.store(bans.len(), Ordering::Release);
        }
        Ok(true)
    }

    /// Return all currently registered ban-list entries.
    pub fn list_banned(&self) -> Vec<StoredBanned> {
        self.banned.iter().map(|e| e.value().clone()).collect()
    }

    /// Register an [`ExternalPluginAuthHook`] used by `grpc_plugin` AuthN/AuthZ chain sources.
    pub fn set_plugin_auth_hook(&self, hook: Arc<dyn ExternalPluginAuthHook>) {
        let mut current = self.plugin_auth_hook.write();
        *current = Some(hook);
        self.has_plugin_auth_hook.store(true, Ordering::Release);
        self.authz_cache.invalidate_all();
    }

    /// Remove any registered [`ExternalPluginAuthHook`].
    pub fn clear_plugin_auth_hook(&self) {
        let mut current = self.plugin_auth_hook.write();
        *current = None;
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
        if self.is_active_ban_key(&format!("clientid:{}", req.client_id), now)
            || req
                .username
                .is_some_and(|u| self.is_active_ban_key(&format!("username:{u}"), now))
        {
            return true;
        }
        let Ok(ip) = req.peer_ip.parse::<IpAddr>() else {
            return self.is_active_ban_key(&format!("peerhost:{}", req.peer_ip), now);
        };
        self.is_active_ban_key(&format!("peerhost:{ip}"), now)
            || (self.cidr_count.load(Ordering::Acquire) > 0
                && self.cidr_bans.read().iter().any(|ban| {
                    ban.until_ms.is_none_or(|until| until > now) && ban.net.contains(&ip)
                }))
    }

    fn is_active_ban_key(&self, key: &str, now: u64) -> bool {
        self.banned
            .get(key)
            .is_some_and(|b| b.until_ms.is_none_or(|u| u > now))
    }
}
