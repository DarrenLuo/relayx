//! LDAP v3 Authentication & Authorization backend (`emqx_authn_ldap` / `emqx_authz_ldap`)
//! backed by the `ldap3` crate (`tls-rustls-ring`).
//!
//! Supports RFC 4511 Simple Bind, Search (including RFC 2696 Simple Paged Results), LDAPS TLS,
//! RFC 4511 StartTLS (`1.3.6.1.4.1.1466.20037`), and cancel-safe bounded service pooling.
//!
//! Security invariants:
//! - Usernames and client attributes are escaped with RFC 4515 (`ldap3::ldap_escape`) and
//!   RFC 4514 (`ldap3::dn_escape`) before interpolation.
//! - Filter placeholder expansion runs in a single left-to-right pass to prevent second-order
//!   placeholder expansion.
//! - Empty passwords are rejected in `Bind` mode to prevent RFC 4513 anonymous-bind bypass.
//! - Every network step is bounded by `timeout_ms` and search results are capped at `max_entries`.

pub mod pool;

#[cfg(all(test, feature = "external-db"))]
mod tests;

pub use pool::LdapPoolStats;
#[cfg(feature = "external-db")]
pub use pool::{LdapPool, PooledLdapConn};

use relayx_common::tls::ClientTlsConfig;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;
#[cfg(feature = "external-db")]
use {
    crate::{acl_topic_matches, action_matches, verify_password, AclAction, DbAuthOutcome},
    base64::engine::general_purpose::STANDARD as BASE64_STD,
    base64::Engine,
    pool::LdapHandle,
    sha2::{Digest, Sha256},
    std::sync::Arc,
    subtle::ConstantTimeEq,
};

/// RFC 4511 StartTLS Extended Operation OID (`1.3.6.1.4.1.1466.20037`).
pub const LDAP_STARTTLS_OID: &str = "1.3.6.1.4.1.1466.20037";
/// RFC 2696 Simple Paged Results Control OID (`1.2.840.113556.1.4.319`).
pub const LDAP_PAGED_RESULTS_OID: &str = "1.2.840.113556.1.4.319";

#[cfg(feature = "external-db")]
pub(crate) const LDAP_RESULT_SUCCESS: u32 = 0;
#[cfg(feature = "external-db")]
pub(crate) const LDAP_RESULT_NO_SUCH_OBJECT: u32 = 32;
#[cfg(feature = "external-db")]
pub(crate) const LDAP_RESULT_INVALID_CREDENTIALS: u32 = 49;

/// Escape untrusted text before interpolating it into an RFC 4515 LDAP search filter.
#[cfg(feature = "external-db")]
pub fn escape_ldap_filter_value(input: &str) -> String {
    ldap3::ldap_escape(input).into_owned()
}

/// Escape untrusted text before interpolating it into an RFC 4514 LDAP Distinguished Name (DN).
#[cfg(feature = "external-db")]
pub fn escape_ldap_dn_value(input: &str) -> String {
    ldap3::dn_escape(input).into_owned()
}

/// Expand `${username}`, `${clientid}`, `${peerhost}`, and `${cert_cn}` in an LDAP filter
/// template in a single left-to-right pass using RFC 4515 escaping so substituted values
/// can never trigger second-order placeholder expansion.
#[cfg(feature = "external-db")]
pub(crate) fn expand_ldap_filter(
    template: &str,
    client_id: &str,
    username: Option<&str>,
    peer_ip: &str,
    cert_cn: Option<&str>,
) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(pos) = rest.find("${") {
        out.push_str(&rest[..pos]);
        let after_prefix = &rest[pos..];
        let matched = if let Some(next) = after_prefix.strip_prefix("${username}") {
            out.push_str(&escape_ldap_filter_value(username.unwrap_or("")));
            Some(next)
        } else if let Some(next) = after_prefix.strip_prefix("${clientid}") {
            out.push_str(&escape_ldap_filter_value(client_id));
            Some(next)
        } else if let Some(next) = after_prefix.strip_prefix("${peerhost}") {
            out.push_str(&escape_ldap_filter_value(peer_ip));
            Some(next)
        } else if let Some(next) = after_prefix.strip_prefix("${cert_cn}") {
            out.push_str(&escape_ldap_filter_value(cert_cn.unwrap_or("")));
            Some(next)
        } else {
            None
        };
        match matched {
            Some(next) => rest = next,
            None => {
                out.push_str("${");
                rest = &after_prefix[2..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Errors returned by the LDAP v3 client.
#[derive(Debug, Error)]
pub enum LdapError {
    /// TCP or TLS transport I/O error.
    #[error("LDAP transport I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Operation exceeded the configured `timeout_ms`.
    #[error("LDAP operation timed out")]
    Timeout,
    /// TLS configuration or handshake error.
    #[error("LDAP TLS error: {0}")]
    Tls(String),
    /// Server sent an unexpected or malformed LDAP protocol PDU.
    #[error("LDAP protocol error: {0}")]
    Protocol(String),
    /// Search exceeded `max_entries` bound.
    #[error("LDAP search exceeded max_entries limit ({max})")]
    TooManyEntries {
        /// Configured hard entry cap.
        max: usize,
    },
}

/// Strategy used by `LdapAuthProvider` to verify user passwords.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LdapAuthMode {
    /// Bind with service credentials, search for the user entry, and verify `password_attribute`.
    #[default]
    Hash,
    /// Authenticate by executing an LDAP `BindRequest` as the user's DN.
    Bind,
}

/// Configuration for the LDAP v3 AuthN / AuthZ provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LdapAuthConfig {
    /// Enable LDAP authentication and/or authorization.
    pub enabled: bool,
    /// LDAP server `host:port` (e.g. `"127.0.0.1:389"` or `"ldap.example.com:636"`).
    pub server: String,
    /// Wrap the connection in TLS (LDAPS) via `rustls` + `ring`.
    pub use_tls: bool,
    /// Upgrade a plaintext LDAP TCP connection to TLS using RFC 4511 StartTLS (`1.3.6.1.4.1.1466.20037`).
    pub use_starttls: bool,
    /// Optional TLS client configuration (CA certs, client cert/key, SNI).
    pub tls: Option<ClientTlsConfig>,
    /// Optional service Bind DN used for search queries.
    pub bind_dn: Option<String>,
    /// Optional service Bind password.
    pub bind_password: Option<String>,
    /// Search base DN for user entries (e.g. `"ou=users,dc=example,dc=com"`).
    pub base_dn: String,
    /// Optional direct user DN template for `Bind` mode (e.g. `"uid=${username},ou=users,dc=example,dc=com"`).
    pub user_dn_template: Option<String>,
    /// RFC 4515 search filter template for AuthN (default `"(uid=${username})"`).
    pub filter: String,
    /// Attribute holding the password hash or secret in `Hash` mode.
    pub password_attribute: String,
    /// Optional attribute indicating superuser status (`"true"` or `"1"`).
    pub is_superuser_attribute: Option<String>,
    /// Password verification mode (`Hash` or `Bind`).
    pub auth_mode: LdapAuthMode,
    /// Enable LDAP-backed MQTT topic authorization (`authorize_async`).
    pub authz_enabled: bool,
    /// Optional base DN override for AuthZ searches (defaults to `base_dn`).
    pub authz_base_dn: Option<String>,
    /// Optional RFC 4515 filter template for AuthZ (defaults to `filter`).
    pub authz_filter: Option<String>,
    /// Attribute listing allowed publish topic patterns.
    pub publish_attribute: String,
    /// Attribute listing allowed subscribe topic patterns.
    pub subscribe_attribute: String,
    /// Attribute listing topic patterns allowed for both publish and subscribe.
    pub all_attribute: String,
    /// Optional structured ACL attribute (`"allow|deny:publish|subscribe|all:<topic>"`).
    pub acl_attribute: Option<String>,
    /// Per-operation network timeout in milliseconds.
    pub timeout_ms: u64,
    /// Maximum number of `SearchResultEntry` PDUs accepted per search.
    pub max_entries: usize,
    /// Maximum number of pooled service LDAP connections (`default = 8`).
    pub pool_size: usize,
    /// Idle timeout in seconds before pooled LDAP sockets are recycled (`default = 60`).
    pub pool_idle_timeout_secs: u64,
    /// Optional RFC 2696 Simple Paged Results page size (`0` = unpaged search).
    pub page_size: u32,
}

impl Default for LdapAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server: "127.0.0.1:389".to_string(),
            use_tls: false,
            use_starttls: false,
            tls: None,
            bind_dn: None,
            bind_password: None,
            base_dn: "dc=example,dc=com".to_string(),
            user_dn_template: None,
            filter: "(uid=${username})".to_string(),
            password_attribute: "userPassword".to_string(),
            is_superuser_attribute: Some("isSuperuser".to_string()),
            auth_mode: LdapAuthMode::Hash,
            authz_enabled: false,
            authz_base_dn: None,
            authz_filter: None,
            publish_attribute: "mqttPublishTopic".to_string(),
            subscribe_attribute: "mqttSubscribeTopic".to_string(),
            all_attribute: "mqttAllTopic".to_string(),
            acl_attribute: Some("mqttAcl".to_string()),
            timeout_ms: 5000,
            max_entries: 256,
            pool_size: 8,
            pool_idle_timeout_secs: 60,
            page_size: 0,
        }
    }
}

/// Single entry returned by an LDAP v3 `SearchRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LdapSearchEntry {
    /// Entry Distinguished Name.
    pub dn: String,
    /// Attribute map keyed by lower-cased attribute type name.
    pub attributes: HashMap<String, Vec<String>>,
}

impl LdapSearchEntry {
    /// Return the first value of an attribute using ASCII case-insensitive lookup.
    pub fn first_attr(&self, name: &str) -> Option<&str> {
        self.attributes
            .get(&name.to_ascii_lowercase())
            .and_then(|vals| vals.first())
            .map(String::as_str)
    }

    /// Return all values of an attribute using ASCII case-insensitive lookup.
    pub fn attr_values(&self, name: &str) -> &[String] {
        self.attributes
            .get(&name.to_ascii_lowercase())
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

/// LDAP v3 Authentication and Authorization provider with bounded service connection pooling.
#[derive(Debug, Clone)]
#[cfg(feature = "external-db")]
pub struct LdapAuthProvider {
    config: LdapAuthConfig,
    pool: Arc<LdapPool>,
}

#[cfg(feature = "external-db")]
impl LdapAuthProvider {
    /// Construct a new LDAP provider and bounded service-connection pool from `config`.
    pub fn new(config: LdapAuthConfig) -> Self {
        let pool = Arc::new(LdapPool::new(config.clone()));
        Self { config, pool }
    }

    /// Return current LDAP service-connection pool telemetry (hits, misses, idle count).
    pub fn pool_stats(&self) -> LdapPoolStats {
        self.pool.stats()
    }

    /// Return `true` when this LDAP provider is enabled.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Return `true` when LDAP AuthZ is enabled.
    #[inline]
    pub fn has_authz(&self) -> bool {
        self.config.enabled && self.config.authz_enabled
    }

    /// Borrow the provider configuration.
    pub fn config(&self) -> &LdapAuthConfig {
        &self.config
    }

    /// Authenticate `username` and `password` against the configured LDAP directory.
    pub async fn authenticate(&self, username: &str, password: &[u8]) -> DbAuthOutcome {
        if !self.config.enabled {
            return DbAuthOutcome::Ignore;
        }
        match self.config.auth_mode {
            LdapAuthMode::Bind => self.authenticate_bind_mode(username, password).await,
            LdapAuthMode::Hash => self.authenticate_hash_mode(username, password).await,
        }
    }

    /// Authorize an MQTT `PUBLISH` or `SUBSCRIBE` action via LDAP directory attributes.
    pub async fn authorize(
        &self,
        client_id: &str,
        username: Option<&str>,
        peer_ip: &str,
        cert_cn: Option<&str>,
        action: AclAction,
        topic: &str,
    ) -> Option<bool> {
        self.authorize_strict(client_id, username, peer_ip, cert_cn, action, topic)
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "ldap authorization failed");
                None
            })
    }

    /// Authorize while preserving backend errors separately from unmatched requests.
    pub async fn authorize_strict(
        &self,
        client_id: &str,
        username: Option<&str>,
        peer_ip: &str,
        cert_cn: Option<&str>,
        action: AclAction,
        topic: &str,
    ) -> Result<Option<bool>, LdapError> {
        if !self.has_authz() {
            return Ok(None);
        }
        let filter_tmpl = self
            .config
            .authz_filter
            .as_deref()
            .unwrap_or(&self.config.filter);
        let filter = expand_ldap_filter(filter_tmpl, client_id, username, peer_ip, cert_cn);
        let base_dn = self
            .config
            .authz_base_dn
            .as_deref()
            .unwrap_or(&self.config.base_dn);

        let mut attrs = vec![
            self.config.publish_attribute.as_str(),
            self.config.subscribe_attribute.as_str(),
            self.config.all_attribute.as_str(),
        ];
        if let Some(acl_attr) = self.config.acl_attribute.as_deref() {
            attrs.push(acl_attr);
        }

        let entries = self.service_search(base_dn, &filter, &attrs).await?;
        let ctx = LdapAuthzCtx {
            client_id,
            username,
            peer_ip,
            cert_cn,
            action,
            topic,
        };
        for entry in &entries {
            if let Some(decision) = self.evaluate_entry_authz(entry, &ctx) {
                return Ok(Some(decision));
            }
        }
        Ok(None)
    }

    async fn authenticate_bind_mode(&self, username: &str, password: &[u8]) -> DbAuthOutcome {
        let Ok(pw_str) = std::str::from_utf8(password) else {
            return DbAuthOutcome::Deny;
        };
        if pw_str.is_empty() {
            // RFC 4513 §5.1.2: empty Simple Bind password requests unauthenticated access.
            return DbAuthOutcome::Deny;
        }

        let (user_dn, is_superuser) = if let Some(tmpl) = &self.config.user_dn_template {
            let escaped = escape_ldap_dn_value(username);
            (tmpl.replace("${username}", &escaped), false)
        } else {
            let filter = expand_ldap_filter(&self.config.filter, "", Some(username), "", None);
            let mut attrs = Vec::new();
            if let Some(sup) = self.config.is_superuser_attribute.as_deref() {
                attrs.push(sup);
            }
            let Ok(entries) = self
                .service_search(&self.config.base_dn, &filter, &attrs)
                .await
            else {
                return DbAuthOutcome::Ignore;
            };
            let Some(entry) = entries.first() else {
                return DbAuthOutcome::Ignore;
            };
            (entry.dn.clone(), self.extract_is_superuser(entry))
        };

        let Ok(mut client) = LdapHandle::connect(&self.config).await else {
            return DbAuthOutcome::Ignore;
        };
        let outcome = match client.simple_bind(&user_dn, pw_str).await {
            Ok(LDAP_RESULT_SUCCESS) => DbAuthOutcome::Allow { is_superuser },
            Ok(LDAP_RESULT_INVALID_CREDENTIALS) => DbAuthOutcome::Deny,
            Ok(LDAP_RESULT_NO_SUCH_OBJECT) => DbAuthOutcome::Ignore,
            Ok(_) | Err(_) => DbAuthOutcome::Deny,
        };
        client.unbind().await;
        outcome
    }

    async fn authenticate_hash_mode(&self, username: &str, password: &[u8]) -> DbAuthOutcome {
        let filter = expand_ldap_filter(&self.config.filter, "", Some(username), "", None);
        let mut attrs = vec![self.config.password_attribute.as_str()];
        if let Some(sup) = self.config.is_superuser_attribute.as_deref() {
            attrs.push(sup);
        }

        let entries = match self
            .service_search(&self.config.base_dn, &filter, &attrs)
            .await
        {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!("LDAP AuthN search failed: {}", err);
                return DbAuthOutcome::Ignore;
            }
        };
        let Some(entry) = entries.first() else {
            return DbAuthOutcome::Ignore;
        };
        let pw_values = entry.attr_values(&self.config.password_attribute);
        for stored in pw_values {
            let valid = if crate::is_expensive_hash(stored) {
                crate::verify_password_async(password, "", stored).await
            } else {
                verify_ldap_password(password, stored)
            };
            if valid {
                return DbAuthOutcome::Allow {
                    is_superuser: self.extract_is_superuser(entry),
                };
            }
        }
        DbAuthOutcome::Deny
    }

    async fn service_search(
        &self,
        base_dn: &str,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<LdapSearchEntry>, LdapError> {
        let max_entries = self.config.max_entries.max(1);
        let page_size = self.config.page_size;

        for attempt in 0..2 {
            let mut conn = self.pool.acquire().await?;
            let reused = conn.is_reused();
            let res = match conn.handle_mut() {
                Some(handle) => {
                    handle
                        .search_paged(base_dn, filter, attrs, max_entries, page_size)
                        .await
                }
                None => Err(LdapError::Protocol(
                    "pooled LDAP client missing".to_string(),
                )),
            };
            match res {
                Ok(entries) => {
                    conn.mark_healthy();
                    return Ok(entries);
                }
                Err(err) => {
                    conn.mark_broken();
                    if reused && attempt == 0 {
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(LdapError::Protocol(
            "LDAP pooled search exhausted retries".to_string(),
        ))
    }

    fn extract_is_superuser(&self, entry: &LdapSearchEntry) -> bool {
        self.config
            .is_superuser_attribute
            .as_deref()
            .and_then(|attr| entry.first_attr(attr))
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
    }

    fn evaluate_entry_authz(
        &self,
        entry: &LdapSearchEntry,
        ctx: &LdapAuthzCtx<'_>,
    ) -> Option<bool> {
        if let Some(acl_attr) = self.config.acl_attribute.as_deref() {
            for raw in entry.attr_values(acl_attr) {
                let mut parts = raw.splitn(3, ':');
                let (Some(perm), Some(act), Some(pat)) = (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                if !action_matches(act, ctx.action) {
                    continue;
                }
                if acl_topic_matches(
                    pat,
                    ctx.topic,
                    ctx.client_id,
                    ctx.username,
                    ctx.peer_ip,
                    ctx.cert_cn,
                ) {
                    return Some(perm.eq_ignore_ascii_case("allow"));
                }
            }
        }

        let action_attr = match ctx.action {
            AclAction::Publish => &self.config.publish_attribute,
            AclAction::Subscribe => &self.config.subscribe_attribute,
        };
        for pat in entry
            .attr_values(action_attr)
            .iter()
            .chain(entry.attr_values(&self.config.all_attribute).iter())
        {
            if acl_topic_matches(
                pat,
                ctx.topic,
                ctx.client_id,
                ctx.username,
                ctx.peer_ip,
                ctx.cert_cn,
            ) {
                return Some(true);
            }
        }
        None
    }
}

#[cfg(feature = "external-db")]
struct LdapAuthzCtx<'a> {
    client_id: &'a str,
    username: Option<&'a str>,
    peer_ip: &'a str,
    cert_cn: Option<&'a str>,
    action: AclAction,
    topic: &'a str,
}

/// Verify an LDAP `userPassword` value supporting `{SHA256}`, `{SSHA256}`, `{PLAIN}`,
/// RelayX dollar-delimited digests, EMQX `sha256:`/`sha512:`/`pbkdf2_sha256:` hashes, and constant-time raw comparison.
#[cfg(feature = "external-db")]
pub fn verify_ldap_password(password: &[u8], stored: &str) -> bool {
    if password.is_empty() || stored.starts_with("$plain$") {
        return false;
    }
    if let Some(b64) = stored.strip_prefix("{SHA256}") {
        let Ok(expected) = BASE64_STD.decode(b64.trim()) else {
            return false;
        };
        let actual = Sha256::digest(password);
        return expected.len() == actual.len() && bool::from(expected.as_slice().ct_eq(&actual));
    }
    if let Some(b64) = stored.strip_prefix("{SSHA256}") {
        let Ok(raw) = BASE64_STD.decode(b64.trim()) else {
            return false;
        };
        if raw.len() <= 32 {
            return false;
        }
        let (expected_digest, salt) = raw.split_at(32);
        let mut h = Sha256::new();
        h.update(password);
        h.update(salt);
        let actual = h.finalize();
        return bool::from(expected_digest.ct_eq(&actual));
    }
    if let Some(plain) = stored.strip_prefix("{PLAIN}") {
        let b = plain.as_bytes();
        return b.len() == password.len() && bool::from(b.ct_eq(password));
    }
    if crate::auth_ext::password::has_digest_prefix(stored) {
        return verify_password(password, "", stored);
    }
    let b = stored.as_bytes();
    b.len() == password.len() && bool::from(b.ct_eq(password))
}
