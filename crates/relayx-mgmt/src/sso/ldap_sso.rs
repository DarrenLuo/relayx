//! Direct LDAP v3 Dashboard Single Sign-On (`POST /api/v5/sso/ldap/login`) backed by `ldap3 0.12`.
//!
//! Authentication flow:
//! 1. Optionally bind with service `bind_dn`/`bind_password` and search `base_dn` using an
//!    RFC 4515-escaped filter (`ldap3::ldap_escape`) to locate the user's DN and group attributes.
//! 2. Authenticate the user by performing an LDAP Simple Bind against the resolved user DN
//!    (rejecting empty passwords to prevent RFC 4513 anonymous-bind bypass).
//! 3. Map LDAP group DNs / CNs / attributes via `role_mapping` (or direct RBAC role names)
//!    into [`RbacRole`] so the Management API can mint a Dashboard HS256 JWT.

use crate::rbac::RbacRole;
use parking_lot::RwLock;
use relayx_common::tls::ClientTlsConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[cfg(feature = "sso")]
use {
    ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, StdStream},
    relayx_common::tls::{
        load_pem_certs, load_pem_certs_from_str, load_pem_key, load_pem_key_from_str,
        ring_provider, InsecureSkipVerifier,
    },
    rustls::{ClientConfig, RootCertStore},
    std::{sync::Arc, time::Duration},
    tokio::{net::TcpStream, task::JoinHandle},
};

#[cfg(not(feature = "sso"))]
const LDAP_UNAVAILABLE: &str = "LDAP SSO requires the `sso` feature of `relayx-mgmt`";

const DEFAULT_LDAP_TIMEOUT_MS: u64 = 5_000;
#[cfg(feature = "sso")]
const LDAP_RESULT_SUCCESS: u32 = 0;

/// Typed errors emitted by the Direct LDAP Dashboard SSO flow.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum LdapSsoError {
    /// LDAP Dashboard SSO is disabled in configuration.
    #[error("LDAP SSO is not enabled")]
    Disabled,
    /// Configuration lacks required LDAP server, search base, or role settings.
    #[error("LDAP SSO misconfigured: {0}")]
    Misconfigured(String),
    /// User was not found or user bind credentials were rejected.
    #[error("invalid LDAP username or password")]
    InvalidCredentials,
    /// LDAP server transport, TLS, or protocol failure.
    #[error("LDAP transport error: {0}")]
    Transport(String),
    /// LDAP connection or operation exceeded `timeout_ms`.
    #[error("LDAP operation timed out")]
    Timeout,
}

/// Configuration for Direct LDAP Dashboard SSO (`/api/v5/sso/ldap`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LdapSsoConfig {
    /// Whether Direct LDAP Dashboard SSO is enabled.
    pub enabled: bool,
    /// LDAP server `host:port` (e.g. `127.0.0.1:389` or `ldap.example.com:636`).
    pub server: String,
    /// Wrap the LDAP connection in TLS (LDAPS) via `rustls` + `ring`.
    pub use_tls: bool,
    /// Upgrade plaintext LDAP to TLS via RFC 4511 StartTLS.
    pub use_starttls: bool,
    /// Optional client TLS configuration (CA cert, SNI, client cert/key).
    pub tls: Option<ClientTlsConfig>,
    /// Optional service Bind DN used to search user entries.
    pub bind_dn: Option<String>,
    /// Optional service Bind password (never exposed in `GET /api/v5/sso/ldap`).
    pub bind_password: Option<String>,
    /// Base DN for subtree user search (e.g. `ou=users,dc=example,dc=com`).
    pub base_dn: String,
    /// Optional direct user DN template (e.g. `uid=${username},ou=users,dc=example,dc=com`).
    pub user_dn_template: Option<String>,
    /// RFC 4515 search filter template (default `"(uid=${username})"`).
    pub filter: String,
    /// LDAP attribute name carrying group membership or role values (default `"memberOf"`).
    pub group_attribute: String,
    /// Map of LDAP group DN/CN/value -> RelayX RBAC role (`administrator`, `operator`, `viewer`, `auditor`).
    pub role_mapping: BTreeMap<String, String>,
    /// Fallback RBAC role when no group matches `role_mapping` (default `"viewer"`).
    pub default_role: String,
    /// Per-operation LDAP timeout in milliseconds (default `5000`).
    pub timeout_ms: u64,
}

impl Default for LdapSsoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server: String::new(),
            use_tls: false,
            use_starttls: false,
            tls: None,
            bind_dn: None,
            bind_password: None,
            base_dn: String::new(),
            user_dn_template: None,
            filter: "(uid=${username})".to_string(),
            group_attribute: "memberOf".to_string(),
            role_mapping: BTreeMap::new(),
            default_role: "viewer".to_string(),
            timeout_ms: DEFAULT_LDAP_TIMEOUT_MS,
        }
    }
}

/// Redacted LDAP SSO configuration view safe for `GET /api/v5/sso/ldap`.
#[derive(Debug, Clone, Serialize)]
pub struct LdapSsoConfigView {
    /// Whether Direct LDAP Dashboard SSO is enabled.
    pub enabled: bool,
    /// Configured LDAP server `host:port`.
    pub server: String,
    /// Whether LDAPS TLS is enabled.
    pub use_tls: bool,
    /// Whether StartTLS is enabled.
    pub use_starttls: bool,
    /// Service Bind DN (if configured).
    pub bind_dn: Option<String>,
    /// Whether a service Bind password is stored (never returned in plaintext).
    pub has_bind_password: bool,
    /// Subtree search base DN.
    pub base_dn: String,
    /// Optional direct user DN template.
    pub user_dn_template: Option<String>,
    /// RFC 4515 user search filter template.
    pub filter: String,
    /// LDAP attribute inspected for group/role mapping.
    pub group_attribute: String,
    /// LDAP group -> RBAC role mapping table.
    pub role_mapping: BTreeMap<String, String>,
    /// Fallback RBAC role name.
    pub default_role: String,
    /// Timeout in milliseconds.
    pub timeout_ms: u64,
}

/// Request payload accepted by `POST /api/v5/sso/ldap/login`.
#[derive(Debug, Clone, Deserialize)]
pub struct LdapLoginReq {
    /// Dashboard username to look up and authenticate via LDAP.
    pub username: String,
    /// User password verified via LDAP Simple Bind.
    pub password: String,
}

/// Authenticated LDAP principal and resolved RBAC role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapIdentity {
    /// Authenticated username.
    pub username: String,
    /// Resolved LDAP Distinguished Name (DN).
    pub dn: String,
    /// Group / role attribute values returned by LDAP.
    pub groups: Vec<String>,
    /// Mapped RelayX RBAC role.
    pub role: RbacRole,
}

#[cfg(feature = "sso")]
struct LdapSessionGuard {
    ldap: Ldap,
    driver: JoinHandle<()>,
    timeout: Duration,
}

#[cfg(feature = "sso")]
impl Drop for LdapSessionGuard {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

#[cfg(feature = "sso")]
impl LdapSessionGuard {
    async fn connect(cfg: &LdapSsoConfig) -> Result<Self, LdapSsoError> {
        let _ = rustls::crypto::CryptoProvider::install_default((*ring_provider()).clone());
        let timeout = Duration::from_millis(cfg.timeout_ms.max(100));
        let default_port = if cfg.use_tls { 636 } else { 389 };
        let (connect_addr, host, port) = split_ldap_server(&cfg.server, default_port);

        let tcp = tokio::time::timeout(timeout, TcpStream::connect(&connect_addr))
            .await
            .map_err(|_| LdapSsoError::Timeout)?
            .map_err(|e| LdapSsoError::Transport(e.to_string()))?;
        let std_stream = tcp
            .into_std()
            .map_err(|e| LdapSsoError::Transport(e.to_string()))?;

        let mut settings = LdapConnSettings::new()
            .set_conn_timeout(timeout)
            .set_std_stream(StdStream::Tcp(std_stream));
        if !cfg.use_tls && cfg.use_starttls {
            settings = settings.set_starttls(true);
        }
        if cfg.use_tls || cfg.use_starttls {
            if let Some(tls_cfg) = &cfg.tls {
                let rustls_cfg = build_ldap_rustls_config(tls_cfg)
                    .map_err(|e| LdapSsoError::Transport(format!("TLS config error: {e}")))?;
                settings = settings.set_config(Arc::new(rustls_cfg));
                if tls_cfg.insecure_skip_verify {
                    settings = settings.set_no_tls_verify(true);
                }
            }
        }

        let sni_host = cfg
            .tls
            .as_ref()
            .and_then(|t| t.server_name.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or(&host);
        let url_host = if sni_host.contains(':') && !sni_host.starts_with('[') {
            format!("[{sni_host}]")
        } else {
            sni_host.to_string()
        };
        let scheme = if cfg.use_tls { "ldaps" } else { "ldap" };
        let url = format!("{scheme}://{url_host}:{port}");

        let (conn, ldap) = LdapConnAsync::with_settings(settings, &url)
            .await
            .map_err(|e| LdapSsoError::Transport(e.to_string()))?;
        let driver = tokio::spawn(async move {
            let _ = conn.drive().await;
        });

        Ok(Self {
            ldap,
            driver,
            timeout,
        })
    }

    async fn simple_bind(&mut self, dn: &str, pw: &str) -> Result<u32, LdapSsoError> {
        let res = self
            .ldap
            .with_timeout(self.timeout)
            .simple_bind(dn, pw)
            .await
            .map_err(|e| LdapSsoError::Transport(e.to_string()))?;
        Ok(res.rc)
    }

    async fn search_first(
        &mut self,
        base_dn: &str,
        filter: &str,
        group_attr: &str,
    ) -> Result<Option<(String, Vec<String>)>, LdapSsoError> {
        let attrs = vec![group_attr.to_string()];
        let ldap3::SearchResult(entries, res) = self
            .ldap
            .with_timeout(self.timeout)
            .with_search_options(ldap3::SearchOptions::new().sizelimit(2))
            .search(base_dn, Scope::Subtree, filter, attrs)
            .await
            .map_err(|e| LdapSsoError::Transport(e.to_string()))?;
        // RFC 4511 sizeLimitExceeded can accompany partial entries.
        if entries.len() > 1 || res.rc == 4 {
            tracing::warn!("Ambiguous LDAP user search");
            return Err(LdapSsoError::InvalidCredentials);
        }
        res.success()
            .map_err(|e| LdapSsoError::Transport(e.to_string()))?;
        let Some(first) = entries.into_iter().next() else {
            return Ok(None);
        };
        let se = SearchEntry::construct(first);
        let groups = extract_entry_groups(&se, group_attr);
        Ok(Some((se.dn, groups)))
    }

    async fn unbind(&mut self) {
        let _ = self.ldap.with_timeout(self.timeout).unbind().await;
    }
}

/// Thread-safe Direct LDAP Dashboard SSO manager backed by `ldap3 0.12`.
pub struct LdapSsoManager {
    config: RwLock<LdapSsoConfig>,
}

impl LdapSsoManager {
    /// Create a new [`LdapSsoManager`] initialized with `cfg`.
    pub fn new(cfg: LdapSsoConfig) -> Self {
        Self {
            config: RwLock::new(cfg),
        }
    }

    /// Return `true` when Direct LDAP Dashboard SSO is enabled.
    pub fn is_enabled(&self) -> bool {
        self.config.read().enabled
    }

    /// Return a redacted configuration snapshot safe for API responses.
    pub fn config_view(&self) -> LdapSsoConfigView {
        let cfg = self.config.read().clone();
        LdapSsoConfigView {
            enabled: cfg.enabled,
            server: cfg.server,
            use_tls: cfg.use_tls,
            use_starttls: cfg.use_starttls,
            bind_dn: cfg.bind_dn,
            has_bind_password: cfg.bind_password.as_deref().is_some_and(|s| !s.is_empty()),
            base_dn: cfg.base_dn,
            user_dn_template: cfg.user_dn_template,
            filter: cfg.filter,
            group_attribute: cfg.group_attribute,
            role_mapping: cfg.role_mapping,
            default_role: cfg.default_role,
            timeout_ms: cfg.timeout_ms,
        }
    }

    /// Validate and atomically update the live LDAP SSO configuration.
    pub fn update_config(&self, mut cfg: LdapSsoConfig) -> Result<LdapSsoConfigView, LdapSsoError> {
        #[cfg(not(feature = "sso"))]
        if cfg.enabled {
            return Err(LdapSsoError::Misconfigured(LDAP_UNAVAILABLE.into()));
        }
        if cfg.filter.trim().is_empty() {
            cfg.filter = "(uid=${username})".to_string();
        }
        if cfg.group_attribute.trim().is_empty() {
            cfg.group_attribute = "memberOf".to_string();
        }
        if cfg.default_role.trim().is_empty() {
            cfg.default_role = "viewer".to_string();
        }
        if RbacRole::parse(&cfg.default_role).is_err() {
            return Err(LdapSsoError::Misconfigured(format!(
                "invalid default_role '{}'",
                cfg.default_role
            )));
        }
        if cfg.timeout_ms == 0 {
            cfg.timeout_ms = DEFAULT_LDAP_TIMEOUT_MS;
        }
        #[cfg(feature = "sso")]
        if cfg.enabled {
            if cfg.server.trim().is_empty() {
                return Err(LdapSsoError::Misconfigured("server is required".into()));
            }
            let has_base = !cfg.base_dn.trim().is_empty();
            let has_tpl = cfg
                .user_dn_template
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if !has_base && !has_tpl {
                return Err(LdapSsoError::Misconfigured(
                    "either base_dn or user_dn_template is required".into(),
                ));
            }
        }
        {
            let mut cur = self.config.write();
            if cfg.bind_password.is_none() {
                if cfg.bind_dn == cur.bind_dn && ldap_endpoint(&cfg) == ldap_endpoint(&cur) {
                    cfg.bind_password.clone_from(&cur.bind_password);
                }
            } else if cfg
                .bind_password
                .as_deref()
                .is_some_and(|s| s.trim().is_empty())
            {
                cfg.bind_password = None;
            }
            *cur = cfg;
        }
        Ok(self.config_view())
    }

    /// LDAP authentication is unavailable in builds without `sso`.
    #[cfg(not(feature = "sso"))]
    pub async fn authenticate(&self, _: &str, _: &str) -> Result<LdapIdentity, LdapSsoError> {
        Err(if self.is_enabled() {
            LdapSsoError::Misconfigured(LDAP_UNAVAILABLE.into())
        } else {
            LdapSsoError::Disabled
        })
    }

    #[cfg(feature = "sso")]
    /// Authenticate a Dashboard user via LDAP search + Simple Bind and resolve their [`RbacRole`].
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<LdapIdentity, LdapSsoError> {
        let cfg = self.config.read().clone();
        if !cfg.enabled {
            return Err(LdapSsoError::Disabled);
        }
        let user = username.trim();
        // Reject empty passwords to block RFC 4513 anonymous-bind authentication bypass.
        if user.is_empty() || password.is_empty() {
            return Err(LdapSsoError::InvalidCredentials);
        }

        let (user_dn, groups) = resolve_user_dn_and_groups(&cfg, user).await?;

        let mut user_conn = LdapSessionGuard::connect(&cfg).await?;
        let rc = user_conn.simple_bind(&user_dn, password).await?;
        user_conn.unbind().await;
        if rc != LDAP_RESULT_SUCCESS {
            return Err(LdapSsoError::InvalidCredentials);
        }

        let default_role = RbacRole::parse(&cfg.default_role).unwrap_or(RbacRole::Viewer);
        let role = resolve_ldap_role(&groups, &cfg.role_mapping).unwrap_or(default_role);

        Ok(LdapIdentity {
            username: user.to_string(),
            dn: user_dn,
            groups,
            role,
        })
    }
}

#[cfg(feature = "sso")]
async fn resolve_user_dn_and_groups(
    cfg: &LdapSsoConfig,
    username: &str,
) -> Result<(String, Vec<String>), LdapSsoError> {
    if !cfg.base_dn.trim().is_empty() {
        let mut conn = LdapSessionGuard::connect(cfg).await?;
        if let Some(bind_dn) = cfg.bind_dn.as_deref().filter(|s| !s.trim().is_empty()) {
            let bind_pw = cfg.bind_password.as_deref().unwrap_or("");
            let rc = conn.simple_bind(bind_dn, bind_pw).await?;
            if rc != LDAP_RESULT_SUCCESS {
                conn.unbind().await;
                return Err(LdapSsoError::Transport(format!(
                    "service bind failed with LDAP result code {rc}"
                )));
            }
        }
        let filter = expand_username_filter(&cfg.filter, username);
        let found = conn
            .search_first(cfg.base_dn.trim(), &filter, cfg.group_attribute.trim())
            .await;
        conn.unbind().await;
        if let Some((dn, groups)) = found? {
            return Ok((dn, groups));
        }
    }

    if let Some(tpl) = cfg
        .user_dn_template
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let escaped = ldap3::dn_escape(username);
        return Ok((tpl.replace("${username}", escaped.as_ref()), Vec::new()));
    }

    Err(LdapSsoError::InvalidCredentials)
}

#[cfg(feature = "sso")]
fn expand_username_filter(template: &str, username: &str) -> String {
    let escaped = ldap3::ldap_escape(username);
    template.replace("${username}", escaped.as_ref())
}

#[cfg(feature = "sso")]
fn extract_entry_groups(entry: &SearchEntry, group_attr: &str) -> Vec<String> {
    let target = group_attr.to_ascii_lowercase();
    for (attr_name, vals) in &entry.attrs {
        if attr_name.to_ascii_lowercase() == target {
            return vals.clone();
        }
    }
    Vec::new()
}

#[cfg(feature = "sso")]
/// Resolve an [`RbacRole`] from LDAP group DNs/CNs/attributes using `role_mapping` or direct parse.
pub(crate) fn resolve_ldap_role(
    groups: &[String],
    mapping: &BTreeMap<String, String>,
) -> Option<RbacRole> {
    for group in groups {
        let trimmed = group.trim();
        let cn = extract_dn_cn(trimmed);
        for candidate in [Some(trimmed), cn.as_deref()].into_iter().flatten() {
            if let Some(mapped) = lookup_case_insensitive(mapping, candidate) {
                if let Ok(role) = RbacRole::parse(mapped) {
                    return Some(role);
                }
            }
            if let Ok(role) = RbacRole::parse(candidate) {
                return Some(role);
            }
        }
    }
    None
}

#[cfg(feature = "sso")]
fn lookup_case_insensitive<'a>(
    mapping: &'a BTreeMap<String, String>,
    key: &str,
) -> Option<&'a str> {
    if let Some(v) = mapping.get(key) {
        return Some(v.as_str());
    }
    let lower = key.to_ascii_lowercase();
    mapping
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase() == lower)
        .map(|(_, v)| v.as_str())
}

#[cfg(feature = "sso")]
fn extract_dn_cn(dn: &str) -> Option<String> {
    for part in dn.split(',') {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=') {
            if k.trim().eq_ignore_ascii_case("cn") {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn ldap_endpoint(cfg: &LdapSsoConfig) -> (String, u16, bool, bool) {
    let (_, host, port) = split_ldap_server(&cfg.server, if cfg.use_tls { 636 } else { 389 });
    (
        host.to_ascii_lowercase(),
        port,
        cfg.use_tls,
        cfg.use_starttls,
    )
}

fn split_ldap_server(server: &str, default_port: u16) -> (String, String, u16) {
    let trimmed = server
        .trim()
        .strip_prefix("ldaps://")
        .or_else(|| server.trim().strip_prefix("ldap://"))
        .unwrap_or(server.trim())
        .trim_end_matches('/');

    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (format!("[{host}]:{port}"), host.to_string(), port);
        }
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return (format!("{host}:{port}"), host.to_string(), port);
            }
        }
    }
    (
        format!("{trimmed}:{default_port}"),
        trimmed.to_string(),
        default_port,
    )
}

#[cfg(feature = "sso")]
fn build_ldap_rustls_config(cfg: &ClientTlsConfig) -> std::io::Result<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;

    let client_auth = match (
        &cfg.client_cert_path,
        &cfg.client_cert_pem,
        &cfg.client_key_path,
        &cfg.client_key_pem,
    ) {
        (Some(cp), _, Some(kp), _) => Some((load_pem_certs(cp)?, load_pem_key(kp)?)),
        (_, Some(cpem), _, Some(kpem)) => {
            Some((load_pem_certs_from_str(cpem)?, load_pem_key_from_str(kpem)?))
        }
        (None, None, None, None) => None,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "both client cert and client key must be provided for LDAP mTLS",
            ));
        }
    };

    if cfg.insecure_skip_verify {
        let dangerous = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerifier::new()));
        return match client_auth {
            Some((certs, key)) => dangerous
                .with_client_auth_cert(certs, key)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())),
            None => Ok(dangerous.with_no_client_auth()),
        };
    }

    let mut roots = RootCertStore::empty();
    if let Some(ca_path) = &cfg.ca_cert_path {
        for c in load_pem_certs(ca_path)? {
            roots
                .add(c)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        }
    }
    if let Some(ca_pem) = &cfg.ca_cert_pem {
        for c in load_pem_certs_from_str(ca_pem)? {
            roots
                .add(c)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        }
    }
    if roots.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "LDAP TLS verification requires ca_cert_path, ca_cert_pem, or insecure_skip_verify=true",
        ));
    }
    let with_roots = builder.with_root_certificates(roots);
    match client_auth {
        Some((certs, key)) => with_roots
            .with_client_auth_cert(certs, key)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())),
        None => Ok(with_roots.with_no_client_auth()),
    }
}
