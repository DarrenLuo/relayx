//! Core [`SecurityEngine`] orchestration wiring AuthN, AuthZ, LRU caching, rate limiting,
//! namespaces, certificate revocation, flapping detection, overload protection, slow-sub
//! monitoring, topic metrics, routing extensions, alarms, and audit logging.

mod admin;
mod authn;
mod authz;
#[cfg(test)]
mod tests;

use crate::chain::{seed_authn_chain, seed_authz_chain};
use crate::{
    extract_x509_identity_der, hash_password_sha256, sign_jwt, verify_jwt, AlarmManager,
    AuditLogger, AuthnChain, AuthzCache, AuthzCacheConfig, AuthzChain, AutoSubscribeManager,
    CinfoAuthConfig, CinfoAuthenticator, ExternalPluginAuthHook, FlappingBanEvent, FlappingConfig,
    FlappingDetector, JwksConfig, JwtAclRule, JwtAlgorithm, JwtAuthenticator, LdapAuthConfig,
    MongoAuthConfig, MountpointEngine, MysqlAuthConfig, NamespaceConfig, NamespaceManager,
    OverloadConfig, OverloadDecision, OverloadProtection, PasswordHashAlgo, PgAuthConfig,
    RateLimitConfig, RateLimiter, RedisAuthConfig, RevocationChecker, RevocationConfig,
    ScramCredential, SecretVault, SlowSubsConfig, SlowSubsMonitor, TopicMetricsRegistry,
    TopicRewriteEngine, VaultError, X509CertIdentity, X509Error,
};
#[cfg(feature = "external-db")]
use crate::{
    LdapAuthProvider, MongoAuthProvider, MysqlAuthProvider, PgAuthProvider, RedisAuthenticator,
};
#[cfg(not(feature = "external-db"))]
use crate::{
    AUTHN_SRC_LDAP, AUTHN_SRC_MONGODB, AUTHN_SRC_MYSQL, AUTHN_SRC_POSTGRESQL, AUTHN_SRC_REDIS,
    AUTHZ_SRC_LDAP, AUTHZ_SRC_MONGODB, AUTHZ_SRC_MYSQL, AUTHZ_SRC_POSTGRESQL,
};
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use relayx_common::time::now_epoch_ms;
use relayx_storage::{StorageBackend, StorageSnapshot, StoredBanned, StoredUser};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use admin::CompiledAclRule;
pub use admin::{normalize_and_validate_acl_rule, normalize_and_validate_ban};
#[cfg(any(test, feature = "external-db"))]
pub(crate) use authz::action_matches;

/// Failure to initialize the security engine from its configured trust and storage inputs.
#[derive(Debug, thiserror::Error)]
pub enum SecurityInitError {
    /// A configured security provider was omitted from this build.
    #[error("security provider '{provider}' requires the '{feature}' feature of relayx-security")]
    FeatureDisabled {
        provider: &'static str,
        feature: &'static str,
    },
    /// Invalid vault configuration.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// Cannot read the durable security state.
    #[error("security snapshot: {0}")]
    Storage(#[from] std::io::Error),
}

/// Failure to admit or persist a security administration change.
#[derive(Debug, thiserror::Error)]
pub enum SecurityAdminError {
    /// A submitted record is invalid.
    #[error("invalid security input: {0}")]
    InvalidInput(String),
    /// The write-ahead log rejected a change.
    #[error("security storage: {0}")]
    Storage(#[from] std::io::Error),
}

pub use authz::{acl_topic_matches, ip_matches};

/// Top-level security, authentication, authorization, and governance configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// Allow anonymous connections when no AuthN credentials match or no AuthN is configured.
    pub allow_anonymous: bool,
    /// Optional HMAC secret for JWT token authentication (HS256/HS384/HS512, passed via MQTT password).
    pub jwt_secret: Option<String>,
    /// Optional HTTP Webhook URL for external authentication (`POST` JSON `{clientid, username, password, peerhost}`).
    pub http_auth_url: Option<String>,
    /// Default ACL decision when no rule matches (`true` = allow, `false` = deny).
    pub acl_nomatch_allow: bool,
    /// Max connections per second across listener (0 = unlimited).
    pub max_conn_rate: u64,
    /// Max inbound publish messages per second per client (0 = unlimited).
    pub max_client_msg_rate: u64,
    /// Optional Redis URL for pure-Rust RESP2 AuthN (`redis://[:pass@]host:port[/db]`).
    pub redis_auth_url: Option<String>,
    /// Optional structured Redis AuthN config (takes precedence over `redis_auth_url`).
    pub redis_auth: Option<RedisAuthConfig>,
    /// Optional HTTP Webhook URL for external authorization (`POST` JSON `{clientid, username, peerhost, action, topic, cert_cn}`).
    pub http_authz_url: Option<String>,
    /// Per-client bounded AuthZ LRU cache configuration.
    pub authz_cache: AuthzCacheConfig,
    /// Flapping client auto-ban detector configuration.
    pub flapping: FlappingConfig,
    /// Overload protection (backpressure & connection shedding) configuration.
    pub overload: OverloadConfig,
    /// Slow subscriber monitor configuration.
    pub slow_subs: SlowSubsConfig,
    /// Optional multi-tenant mountpoint template (e.g. `"tenants/${username}/"`).
    pub mountpoint: Option<String>,
    /// Node identifier used in alarms and slow-subscriber records.
    pub node_name: String,
    /// Default password hashing algorithm for newly added built-in users.
    pub default_hash_algo: PasswordHashAlgo,
    /// Optional native PostgreSQL Wire v3 AuthN/AuthZ backend configuration.
    pub pg_auth: Option<PgAuthConfig>,
    /// Optional native MySQL 4.1 Wire Protocol AuthN/AuthZ backend configuration.
    pub mysql_auth: Option<MysqlAuthConfig>,
    /// Optional MongoDB AuthN/AuthZ backend configuration (`mongodb 3.10` + `rustls`/`ring`).
    pub mongo_auth: Option<MongoAuthConfig>,
    /// Optional remote JWKS configuration for RS256 JWT verification & auto-rotation.
    pub jwks: Option<JwksConfig>,
    /// Production token-bucket rate limiter (listener connections + per-client msgs/bytes).
    pub rate_limit: RateLimitConfig,
    /// Multi-tenant hard namespace isolation policies.
    pub namespaces: Vec<NamespaceConfig>,
    /// Optional ClientInfo attribute-based authenticator (`emqx_auth_cinfo`).
    pub cinfo_auth: Option<CinfoAuthConfig>,
    /// Optional pure-Rust LDAP v3 AuthN/AuthZ backend configuration.
    pub ldap_auth: Option<LdapAuthConfig>,
    /// X.509 peer certificate revocation checking (CRL & HTTP OCSP).
    pub revocation: RevocationConfig,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            allow_anonymous: true,
            jwt_secret: None,
            http_auth_url: None,
            acl_nomatch_allow: true,
            max_conn_rate: 0,
            max_client_msg_rate: 0,
            redis_auth_url: None,
            redis_auth: None,
            http_authz_url: None,
            authz_cache: AuthzCacheConfig::default(),
            flapping: FlappingConfig::default(),
            overload: OverloadConfig::default(),
            slow_subs: SlowSubsConfig::default(),
            mountpoint: None,
            node_name: "relayx@127.0.0.1".to_string(),
            default_hash_algo: PasswordHashAlgo::Sha256,
            pg_auth: None,
            mysql_auth: None,
            mongo_auth: None,
            jwks: None,
            rate_limit: RateLimitConfig::default(),
            namespaces: Vec::new(),
            cinfo_auth: None,
            ldap_auth: None,
            revocation: RevocationConfig::default(),
        }
    }
}

#[cfg(not(feature = "external-db"))]
fn configured_external_db_provider(config: &SecurityConfig) -> Option<&'static str> {
    [
        AUTHN_SRC_REDIS,
        AUTHN_SRC_POSTGRESQL,
        AUTHN_SRC_MYSQL,
        AUTHN_SRC_MONGODB,
        AUTHN_SRC_LDAP,
    ]
    .into_iter()
    .find_map(|id| external_db_provider_for_source(config, id))
}

#[cfg(not(feature = "external-db"))]
fn external_db_provider_for_source(config: &SecurityConfig, id: &str) -> Option<&'static str> {
    match id {
        AUTHN_SRC_REDIS => (config.redis_auth.is_some()
            || config
                .redis_auth_url
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty()))
        .then_some("redis"),
        AUTHN_SRC_POSTGRESQL | AUTHZ_SRC_POSTGRESQL => config
            .pg_auth
            .as_ref()
            .is_some_and(|c| c.enabled)
            .then_some("postgresql"),
        AUTHN_SRC_MYSQL | AUTHZ_SRC_MYSQL => config
            .mysql_auth
            .as_ref()
            .is_some_and(|c| c.enabled)
            .then_some("mysql"),
        AUTHN_SRC_MONGODB | AUTHZ_SRC_MONGODB => config
            .mongo_auth
            .as_ref()
            .is_some_and(|c| c.enabled)
            .then_some("mongodb"),
        AUTHN_SRC_LDAP | AUTHZ_SRC_LDAP => config
            .ldap_auth
            .as_ref()
            .is_some_and(|c| c.enabled)
            .then_some("ldap"),
        _ => None,
    }
}

/// MQTT operation subject to ACL authorization checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclAction {
    /// Publishing a message to a topic.
    Publish,
    /// Subscribing to a topic filter.
    Subscribe,
}

impl AclAction {
    /// Return the canonical lowercase EMQX action string (`"publish"` or `"subscribe"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Publish => "publish",
            Self::Subscribe => "subscribe",
        }
    }
}

/// Borrowed authentication request attributes extracted from an MQTT `CONNECT` packet.
#[derive(Debug, Clone)]
pub struct AuthRequest<'a> {
    /// MQTT client identifier.
    pub client_id: &'a str,
    /// Optional MQTT username.
    pub username: Option<&'a str>,
    /// Optional raw MQTT password bytes.
    pub password: Option<&'a [u8]>,
    /// Remote peer IP address string.
    pub peer_ip: &'a str,
}

/// Authentication decision emitted by [`SecurityEngine::authenticate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthResult {
    /// Allow the client connection.
    Allow {
        /// Whether this client bypasses ACL checks as a superuser.
        is_superuser: bool,
    },
    /// Reject the client credentials.
    Deny,
    /// Reject because the client, username, or IP/CIDR is currently banned.
    Banned,
}

/// Per-connection security context cached on an authenticated MQTT session.
#[derive(Debug, Clone)]
pub struct ClientSecurityCtx {
    /// MQTT client identifier.
    pub client_id: String,
    /// Optional authenticated username.
    pub username: Option<String>,
    /// Remote peer IP address string.
    pub peer_ip: String,
    /// Whether this client has superuser privileges.
    pub is_superuser: bool,
}

/// Authorization claims from a verified JWT.
#[derive(Debug, Clone)]
pub struct ClientJwtPolicy {
    /// Rules evaluated in claim order.
    pub rules: Vec<JwtAclRule>,
    /// Optional fallback when no rule matches.
    pub nomatch: Option<bool>,
}

/// Candidate identity and ACLs to install after a successful session takeover.
#[derive(Debug, Clone, Default)]
pub struct PendingClientSecurityState {
    /// Identity of the connecting peer.
    pub cert_identity: Option<X509CertIdentity>,
    /// ACL policy of the verified token, if present.
    pub jwt_policy: Option<ClientJwtPolicy>,
}

/// Authentication decision and uncommitted client state.
#[derive(Debug, Clone)]
pub struct StagedAuthOutcome {
    /// Authentication decision for the candidate connection.
    pub result: AuthResult,
    /// Commit only after an allow decision and successful session installation.
    pub pending: PendingClientSecurityState,
}

#[derive(Deserialize)]
#[serde(tag = "result", rename_all = "lowercase")]
enum HttpDecision {
    Allow {
        #[serde(default)]
        is_superuser: bool,
    },
    Deny,
    Ignore,
}

async fn http_decision(request: reqwest::RequestBuilder) -> Result<HttpDecision, ()> {
    let resp = request.send().await.map_err(|_| ())?;
    if !resp.status().is_success() {
        return Err(());
    }
    let bytes = relayx_common::http::read_bounded_body(resp, 64 * 1024)
        .await
        .map_err(|_| ())?;
    // Serde also accepts positional arrays for internally tagged enums.
    // The webhook protocol requires a JSON object with a named result.
    if !bytes.trim_ascii_start().starts_with(b"{") {
        return Err(());
    }
    serde_json::from_slice(&bytes).map_err(|_| ())
}

#[derive(Debug, Clone)]
pub(super) struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(rate_per_sec: u64) -> Self {
        let cap = (rate_per_sec as f64).max(1.0);
        Self {
            capacity: cap,
            tokens: cap,
            refill_per_sec: cap,
            last: Instant::now(),
        }
    }

    pub(super) fn take(&mut self, cost: f64) -> bool {
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.refill_per_sec).min(self.capacity);
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

/// Unified EMQX Enterprise security, AuthN/AuthZ, rate-limiting, and governance coordinator.
pub struct SecurityEngine {
    /// Active engine configuration.
    pub config: SecurityConfig,
    pub(super) users: DashMap<String, StoredUser>,
    pub(super) scram_users: DashMap<String, ScramCredential>,
    acl_rules: RwLock<Arc<[CompiledAclRule]>>,
    acl_write_lock: Mutex<()>,
    admin_write_lock: Mutex<()>,
    storage_write_errors: AtomicU64,
    pub(super) banned: DashMap<String, StoredBanned>,
    pub(super) jwt_acls: DashMap<String, ClientJwtPolicy>,
    pub(super) client_certs: DashMap<String, X509CertIdentity>,
    pub(super) has_acl_rules: AtomicBool,
    banned_count: AtomicUsize,
    cidr_bans: RwLock<Vec<admin::CidrBan>>,
    cidr_count: AtomicUsize,
    jwt_acl_count: AtomicUsize,
    cert_count: AtomicUsize,
    session_generations: DashMap<String, u64>,
    conn_limiter: Option<Mutex<TokenBucket>>,
    #[cfg(feature = "external-db")]
    pub(super) redis_auth: Option<RedisAuthenticator>,
    pub(super) http_client: reqwest::Client,
    pub(super) storage: Option<Arc<dyn StorageBackend>>,
    pub(super) plugin_auth_hook: RwLock<Option<Arc<dyn ExternalPluginAuthHook>>>,
    pub(super) has_plugin_auth_hook: AtomicBool,
    /// Unified HS*/RS256 + remote JWKS authenticator.
    pub jwt_auth: JwtAuthenticator,
    /// Optional ClientInfo attribute authenticator (`emqx_auth_cinfo`).
    pub cinfo_auth: Option<CinfoAuthenticator>,
    /// Optional native PostgreSQL Wire v3 AuthN/AuthZ provider.
    #[cfg(feature = "external-db")]
    pub pg_auth: Option<PgAuthProvider>,
    /// Optional native MySQL 4.1 Wire AuthN/AuthZ provider.
    #[cfg(feature = "external-db")]
    pub mysql_auth: Option<MysqlAuthProvider>,
    /// Optional MongoDB AuthN/AuthZ provider (`mongodb` + `rustls`/`ring`).
    #[cfg(feature = "external-db")]
    pub mongo_auth: Option<MongoAuthProvider>,
    /// Optional pure-Rust LDAP v3 AuthN/AuthZ provider.
    #[cfg(feature = "external-db")]
    pub ldap_auth: Option<LdapAuthProvider>,
    /// Listener and per-client token-bucket rate limiter.
    pub rate_limiter: RateLimiter,
    /// Multi-tenant hard namespace isolation manager.
    pub namespaces: NamespaceManager,
    /// X.509 peer certificate CRL and HTTP OCSP revocation checker.
    pub revocation: RevocationChecker,
    /// Per-client bounded AuthZ LRU cache.
    pub authz_cache: AuthzCache,
    /// Flapping disconnect auto-ban detector.
    pub flapping: FlappingDetector,
    /// Broker overload protection and connection-shedding monitor.
    pub overload: OverloadProtection,
    /// Top-K slow subscriber delivery latency monitor.
    pub slow_subs: SlowSubsMonitor,
    /// Per-topic message ingress/egress/dropped metrics registry.
    pub topic_metrics: TopicMetricsRegistry,
    /// Client auto-subscribe rule manager.
    pub auto_subscribe: AutoSubscribeManager,
    /// Regex topic rewrite engine.
    pub topic_rewrite: TopicRewriteEngine,
    /// Active and historical broker alarm registry.
    pub alarms: AlarmManager,
    /// Structured administrative and security audit trail logger.
    pub audit: AuditLogger,
    /// AES-256-GCM envelope encryption vault for persisted secrets.
    pub vault: SecretVault,
    /// Ordered multi-source authentication chain with CRUD and per-source metrics.
    pub authn_chain: AuthnChain,
    /// Ordered multi-source authorization chain with CRUD and per-source metrics.
    pub authz_chain: AuthzChain,
    /// Total successful client authentications.
    pub auth_success_cnt: AtomicU64,
    /// Total failed or banned client authentications.
    pub auth_failed_cnt: AtomicU64,
    /// Total denied publish/subscribe authorization checks.
    pub acl_denied_cnt: AtomicU64,
}

impl SecurityEngine {
    /// Construct and hydrate a [`SecurityEngine`] from `config` and optional durable `storage`.
    pub fn new(config: SecurityConfig, storage: Option<Arc<dyn StorageBackend>>) -> Arc<Self> {
        #[cfg(not(feature = "external-db"))]
        if let Some(provider) = configured_external_db_provider(&config) {
            tracing::error!(
                provider,
                "Security provider requires the external-db feature of relayx-security, denying unmatched requests"
            );
        }
        let vault = SecretVault::from_env().unwrap_or_else(|error| {
            tracing::error!(%error, "Invalid vault configuration, starting with encryption disabled");
            SecretVault::disabled()
        });
        let snap = Self::load_security_snapshot(storage.as_deref()).unwrap_or_else(|error| {
            tracing::error!(%error, "Cannot load security snapshot, starting without persisted state");
            Default::default()
        });
        Self::with_vault(config, storage, vault, snap)
    }

    /// Reject unavailable providers, an invalid master key, or an unreadable snapshot.
    pub fn try_new(
        config: SecurityConfig,
        storage: Option<Arc<dyn StorageBackend>>,
    ) -> Result<Arc<Self>, SecurityInitError> {
        #[cfg(not(feature = "external-db"))]
        if let Some(provider) = configured_external_db_provider(&config) {
            return Err(SecurityInitError::FeatureDisabled {
                provider,
                feature: "external-db",
            });
        }
        let vault = SecretVault::from_env()?;
        let snap =
            Self::load_security_snapshot(storage.as_deref()).map_err(SecurityInitError::Storage)?;
        Ok(Self::with_vault(config, storage, vault, snap))
    }

    fn load_security_snapshot(
        storage: Option<&dyn StorageBackend>,
    ) -> std::io::Result<(StorageSnapshot, Arc<[CompiledAclRule]>)> {
        let Some(st) = storage else {
            return Ok(Default::default());
        };
        let mut snap = st.load_snapshot()?;
        let rules = std::mem::take(&mut snap.acl_rules)
            .into_iter()
            .map(CompiledAclRule::compile)
            .collect::<Result<_, _>>()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok((snap, rules))
    }

    fn with_vault(
        config: SecurityConfig,
        storage: Option<Arc<dyn StorageBackend>>,
        vault: SecretVault,
        (snap, rules): (StorageSnapshot, Arc<[CompiledAclRule]>),
    ) -> Arc<Self> {
        let users = DashMap::new();
        for (u, rec) in snap.users {
            users.insert(u, rec);
        }
        let has_acl = !rules.is_empty();
        let authz_cache = AuthzCache::new(config.authz_cache.clone());
        let authz_chain =
            seed_authz_chain(&config).with_cache_generation(Arc::clone(&authz_cache.generation));
        let providers = build_auth_providers(&config);
        let engine = Arc::new(Self {
            conn_limiter: (config.max_conn_rate > 0)
                .then(|| Mutex::new(TokenBucket::new(config.max_conn_rate))),
            #[cfg(feature = "external-db")]
            redis_auth: providers.redis_auth,
            http_client: providers.http_client,
            jwt_auth: providers.jwt_auth,
            cinfo_auth: providers.cinfo_auth,
            #[cfg(feature = "external-db")]
            pg_auth: providers.pg_auth,
            #[cfg(feature = "external-db")]
            mysql_auth: providers.mysql_auth,
            #[cfg(feature = "external-db")]
            mongo_auth: providers.mongo_auth,
            #[cfg(feature = "external-db")]
            ldap_auth: providers.ldap_auth,
            rate_limiter: RateLimiter::new(config.rate_limit.clone()),
            namespaces: NamespaceManager::new(config.namespaces.clone()),
            revocation: RevocationChecker::new(config.revocation.clone()),
            authz_cache,
            flapping: FlappingDetector::new(config.flapping.clone()),
            overload: OverloadProtection::new(config.overload.clone()),
            slow_subs: SlowSubsMonitor::new(config.slow_subs.clone(), config.node_name.clone()),
            topic_metrics: TopicMetricsRegistry::new(),
            auto_subscribe: AutoSubscribeManager::new(snap.auto_subscribes, storage.clone()),
            topic_rewrite: TopicRewriteEngine::new(snap.topic_rewrites, storage.clone()),
            alarms: AlarmManager::new(
                config.node_name.clone(),
                snap.active_alarms,
                snap.alarm_history,
                storage.clone(),
            ),
            audit: AuditLogger::with_hostname(
                config.node_name.clone(),
                snap.audit_logs,
                storage.clone(),
            ),
            vault,
            authn_chain: seed_authn_chain(&config),
            authz_chain,
            config,
            users,
            scram_users: DashMap::new(),
            acl_rules: RwLock::new(rules),
            acl_write_lock: Mutex::new(()),
            admin_write_lock: Mutex::new(()),
            storage_write_errors: AtomicU64::new(0),
            banned: DashMap::new(),
            jwt_acls: DashMap::new(),
            client_certs: DashMap::new(),
            has_acl_rules: AtomicBool::new(has_acl),
            banned_count: AtomicUsize::new(0),
            cidr_bans: RwLock::new(Vec::new()),
            cidr_count: AtomicUsize::new(0),
            jwt_acl_count: AtomicUsize::new(0),
            cert_count: AtomicUsize::new(0),
            session_generations: DashMap::new(),
            plugin_auth_hook: RwLock::new(None),
            has_plugin_auth_hook: AtomicBool::new(false),
            storage,
            auth_success_cnt: AtomicU64::new(0),
            auth_failed_cnt: AtomicU64::new(0),
            acl_denied_cnt: AtomicU64::new(0),
        });
        for ban in snap.banned.into_values() {
            engine.insert_ban(ban);
        }
        engine
    }

    /// Check global connection rate limit AND overload protection shedding (returns `false` when throttled/shed).
    #[inline]
    pub fn check_conn_rate(&self) -> bool {
        if self.overload.is_enabled()
            && !matches!(
                self.overload.check_new_connection(),
                OverloadDecision::Allow
            )
        {
            return false;
        }
        if self.rate_limiter.listener.is_enabled() && !self.rate_limiter.listener.allow() {
            return false;
        }
        match &self.conn_limiter {
            Some(bucket) => bucket.lock().take(1.0),
            None => true,
        }
    }

    /// Create a per-client message rate limiter (if configured).
    #[inline]
    pub fn new_client_msg_limiter(&self) -> Option<ClientRateLimiter> {
        (self.config.max_client_msg_rate > 0).then(|| ClientRateLimiter {
            bucket: TokenBucket::new(self.config.max_client_msg_rate),
        })
    }

    /// Associate a parsed X.509 client certificate identity (CN / SANs) with a connecting client.
    pub fn set_client_cert_identity(&self, client_id: &str, identity: X509CertIdentity) {
        self.replace_cert(client_id, Some(identity));
        self.authz_cache.invalidate_client(client_id);
    }

    /// Remove a client's certificate identity and any decisions based on it.
    pub fn clear_client_cert_identity(&self, client_id: &str) {
        self.replace_cert(client_id, None);
        self.authz_cache.invalidate_client(client_id);
    }

    fn replace_cert(&self, client_id: &str, cert: Option<X509CertIdentity>) {
        if let Some(cert) = cert {
            self.cert_count.fetch_add(1, Ordering::AcqRel);
            if self
                .client_certs
                .insert(client_id.to_owned(), cert)
                .is_some()
            {
                self.cert_count.fetch_sub(1, Ordering::AcqRel);
            }
        } else if self.cert_count.load(Ordering::Acquire) > 0
            && self.client_certs.remove(client_id).is_some()
        {
            self.cert_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn install_state(&self, client_id: &str, state: PendingClientSecurityState) {
        self.replace_cert(client_id, state.cert_identity);
        if let Some(policy) = state.jwt_policy {
            self.jwt_acl_count.fetch_add(1, Ordering::AcqRel);
            if self.jwt_acls.insert(client_id.to_owned(), policy).is_some() {
                self.jwt_acl_count.fetch_sub(1, Ordering::AcqRel);
            }
        } else if self.jwt_acl_count.load(Ordering::Acquire) > 0
            && self.jwt_acls.remove(client_id).is_some()
        {
            self.jwt_acl_count.fetch_sub(1, Ordering::AcqRel);
        }
        self.authz_cache.invalidate_client(client_id);
    }

    /// Fence the displaced connection before signaling it, retaining its state until admission.
    pub fn claim_client_takeover(&self, client_id: &str, session_gen: u64) {
        self.session_generations
            .entry(client_id.to_owned())
            .and_modify(|generation| *generation = (*generation).max(session_gen))
            .or_insert(session_gen);
    }

    /// Install an accepted candidate while excluding disconnect cleanup for this client.
    pub fn commit_client_security_state(
        &self,
        client_id: &str,
        session_gen: u64,
        state: PendingClientSecurityState,
    ) {
        let mut generation = self
            .session_generations
            .entry(client_id.to_owned())
            .or_insert(session_gen);
        if *generation > session_gen {
            return;
        }
        *generation = session_gen;
        self.install_state(client_id, state);
    }

    /// Extract and associate an X.509 identity directly from raw DER peer certificate bytes.
    pub fn register_client_cert_der(
        &self,
        client_id: &str,
        der: &[u8],
    ) -> Result<X509CertIdentity, X509Error> {
        let id = extract_x509_identity_der(der)?;
        self.set_client_cert_identity(client_id, id.clone());
        Ok(id)
    }

    /// Retrieve the X.509 certificate identity associated with `client_id`, if present.
    pub fn get_client_cert_identity(&self, client_id: &str) -> Option<X509CertIdentity> {
        if self.cert_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.client_certs.get(client_id).map(|e| e.value().clone())
    }

    /// Resolve the active tenant namespace for a client using optional prefix, identity, or X.509 cert.
    pub fn resolve_client_namespace(
        &self,
        explicit_prefix: Option<&str>,
        client_id: &str,
        username: Option<&str>,
    ) -> Option<String> {
        if !self.namespaces.has_namespaces() {
            return None;
        }
        let cert = self.get_client_cert_identity(client_id);
        self.namespaces
            .resolve_tenant(explicit_prefix, username, client_id, cert.as_ref())
    }

    /// Resolve the effective multi-tenant mountpoint prefix for a connected client (empty string if none).
    pub fn resolve_mountpoint(
        &self,
        client_id: &str,
        username: Option<&str>,
        peer_ip: &str,
    ) -> String {
        if let Some(ns) = self.resolve_client_namespace(None, client_id, username) {
            if let Some(prefix) = self.namespaces.mountpoint_for(&ns) {
                return prefix;
            }
        }
        let Some(template) = self.config.mountpoint.as_deref() else {
            return String::new();
        };
        let cert_cn = self
            .get_client_cert_identity(client_id)
            .and_then(|c| c.common_name);
        MountpointEngine::resolve_prefix(template, client_id, username, peer_ip, cert_cn.as_deref())
    }

    /// Clean up only the installed generation. A displaced connection has no side effects.
    /// Return the flapping auto-ban event for replication when the threshold is reached.
    pub fn on_client_disconnected_gen(
        &self,
        client_id: &str,
        session_gen: u64,
    ) -> Option<FlappingBanEvent> {
        if !self.discard_client_security_state(client_id, session_gen) {
            return None;
        }
        self.record_disconnect(client_id)
    }

    /// Release a matching generation without counting a rejected handshake as a disconnect.
    pub fn discard_client_security_state(&self, client_id: &str, session_gen: u64) -> bool {
        self.session_generations
            .remove_if(client_id, |_, current| {
                if *current != session_gen {
                    return false;
                }
                self.clear_session(client_id);
                true
            })
            .is_some()
    }

    /// Clean up unconditionally for callers without session generations.
    /// Returns whether flapping detection auto-banned this client.
    pub fn on_client_disconnected(&self, client_id: &str) -> bool {
        self.install_untracked(client_id, None);
        self.record_disconnect(client_id).is_some()
    }

    fn install_untracked(&self, client_id: &str, state: Option<PendingClientSecurityState>) {
        let entry = self.session_generations.entry(client_id.to_owned());
        match state {
            Some(state) => self.install_state(client_id, state),
            None => self.clear_session(client_id),
        }
        if let dashmap::mapref::entry::Entry::Occupied(active) = entry {
            active.remove();
        }
    }

    fn clear_session(&self, client_id: &str) {
        self.install_state(client_id, PendingClientSecurityState::default());
        self.rate_limiter.client.remove_client(client_id);
    }

    fn record_disconnect(&self, client_id: &str) -> Option<FlappingBanEvent> {
        let ev = self.flapping.record_disconnect(client_id)?;
        self.ban(
            "clientid".to_string(),
            ev.client_id.clone(),
            ev.reason.clone(),
            Some(ev.ban_until_ms),
        );
        self.alarms.activate_with_ttl(
            format!("flapping_detected:{}", ev.client_id),
            ev.reason.clone(),
            serde_json::json!({
                "clientid": ev.client_id,
                "count": ev.disconnect_count,
                "window_secs": ev.window_time_secs,
                "ban_time_secs": ev.ban_time_secs,
            }),
            ev.ban_until_ms,
        );
        self.audit.record(
            "system:flapping",
            "auto_ban_client",
            format!("clientid:{}", ev.client_id),
            "success",
            None,
            serde_json::json!({
                "reason": ev.reason,
                "until_ms": ev.ban_until_ms,
            }),
        );
        Some(ev)
    }
}

struct BuiltAuthProviders {
    #[cfg(feature = "external-db")]
    redis_auth: Option<RedisAuthenticator>,
    http_client: reqwest::Client,
    jwt_auth: JwtAuthenticator,
    cinfo_auth: Option<CinfoAuthenticator>,
    #[cfg(feature = "external-db")]
    pg_auth: Option<PgAuthProvider>,
    #[cfg(feature = "external-db")]
    mysql_auth: Option<MysqlAuthProvider>,
    #[cfg(feature = "external-db")]
    mongo_auth: Option<MongoAuthProvider>,
    #[cfg(feature = "external-db")]
    ldap_auth: Option<LdapAuthProvider>,
}

fn build_auth_providers(config: &SecurityConfig) -> BuiltAuthProviders {
    #[cfg(feature = "external-db")]
    let redis_auth = config
        .redis_auth
        .clone()
        .or_else(|| {
            config
                .redis_auth_url
                .as_deref()
                .and_then(RedisAuthConfig::from_url)
        })
        .map(RedisAuthenticator::new);
    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .no_proxy()
        .build()
        .expect("build authentication HTTP client");
    BuiltAuthProviders {
        #[cfg(feature = "external-db")]
        redis_auth,
        http_client,
        jwt_auth: JwtAuthenticator::new(config.jwt_secret.clone(), config.jwks.clone()),
        cinfo_auth: config
            .cinfo_auth
            .clone()
            .filter(|c| c.enabled)
            .map(CinfoAuthenticator::from_config_lenient),
        #[cfg(feature = "external-db")]
        pg_auth: config
            .pg_auth
            .clone()
            .filter(|c| c.enabled)
            .map(PgAuthProvider::new),
        #[cfg(feature = "external-db")]
        mysql_auth: config
            .mysql_auth
            .clone()
            .filter(|c| c.enabled)
            .map(MysqlAuthProvider::new),
        #[cfg(feature = "external-db")]
        mongo_auth: config
            .mongo_auth
            .clone()
            .filter(|c| c.enabled)
            .map(MongoAuthProvider::new),
        #[cfg(feature = "external-db")]
        ldap_auth: config
            .ldap_auth
            .clone()
            .filter(|c| c.enabled)
            .map(LdapAuthProvider::new),
    }
}

/// Legacy single-client message-rate token bucket handle.
pub struct ClientRateLimiter {
    bucket: TokenBucket,
}

impl ClientRateLimiter {
    /// Attempt to consume one publish token for this client, returning `false` when rate-limited.
    #[inline]
    pub fn allow(&mut self) -> bool {
        self.bucket.take(1.0)
    }
}

/// Legacy-compatible salted SHA-256 password hash.
pub fn hash_password(password: &[u8], salt: &str) -> String {
    hash_password_sha256(password, salt)
}

/// Verify compact HMAC JWT (`HS256`/`HS384`/`HS512`), returning `Some(is_superuser)`.
/// Backward-compatible wrapper around [`verify_jwt`].
pub fn verify_hs256_jwt(
    token: &str,
    secret: &str,
    client_id: &str,
    username: Option<&str>,
) -> Option<bool> {
    verify_jwt(token, secret, client_id, username).map(|r| r.is_superuser)
}

/// Sign an HS256 JWT token (backward-compatible helper for tests and CLI tooling).
pub fn sign_hs256_jwt(claims: &serde_json::Value, secret: &str) -> String {
    sign_jwt(claims, secret, JwtAlgorithm::Hs256)
}

pub(super) fn now_ms() -> u64 {
    now_epoch_ms()
}
