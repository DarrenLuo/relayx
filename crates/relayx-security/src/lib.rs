//! Production EMQX Enterprise Security & Governance Engine mirroring:
//! - `emqx_auth` / `emqx_authn` (Built-in SHA-256/SHA-512/PBKDF2-SHA256, JWT HS256/384/512 + ACL claims,
//!   MQTT 5.0 SCRAM-SHA-256 Enhanced Auth, X.509 CN/SAN extraction, Redis RESP2, HTTP Webhook)
//! - `emqx_authz` / `emqx_authz_cache` (Per-client bounded LRU cache, CIDR matching, `eq` exact topic match,
//!   `${clientid}`/`${username}`/`${peerhost}`/`${cert_cn}` placeholders, HTTP AuthZ webhook)
//! - `emqx_banned`, `emqx_limiter`, `emqx_flapping`, `emqx_olp`, `emqx_slow_subs`,
//!   `emqx_topic_metrics`, `emqx_auto_subscribe`, `emqx_rewrite`, `emqx_mountpoint`,
//!   `emqx_alarm`, and `emqx_audit`.
//!
//! All hot-path checks are guarded by lock-free atomics (~1ns bypass when features are idle).
//!
//! The default `full` feature includes `external-db` for Redis, PostgreSQL, MySQL,
//! MongoDB, and LDAP. Without it, [`SecurityEngine::try_new`] rejects active
//! external database configurations. [`SecurityEngine::new`] logs the error and
//! denies requests that reach those sources or would use permissive defaults.

pub mod alarms;
pub mod auth_ext;
pub mod cache;
pub mod chain;
pub mod cinfo_auth;
pub mod flapping;
pub mod jwks;
pub mod ldap_auth;
pub mod mongo_auth;
pub mod mysql_auth;
pub mod namespace;
pub mod overload;
pub mod pg_auth;
pub mod plugin_auth;
pub mod ratelimit;
pub mod revocation;
pub mod routing_ext;
pub mod scram;
pub mod slow_subs;
pub mod topic_metrics;
pub mod vault;

pub mod engine;
pub use alarms::{
    format_rfc5424, AlarmManager, AuditExportConfig, AuditExportStatusView, AuditExportTestResult,
    AuditExporter, AuditFilter, AuditLogger,
};
pub use auth_ext::{
    extract_jwt_acl_claims, extract_x509_identity_der, extract_x509_identity_pem, generate_salt,
    hash_password_sha256, hash_password_with_algo, is_expensive_hash, pbkdf2_hmac_sha256, sign_jwt,
    verify_jwt, verify_password, verify_password_async, DbAclRow, DbAuthOutcome, JwtAclRule,
    JwtAlgorithm, JwtVerifyResult, PasswordHashAlgo, RedisAuthConfig, RedisAuthOutcome,
    X509CertIdentity, X509Error,
};
pub use cache::{AuthzCache, AuthzCacheConfig, AuthzCacheStats};
pub use chain::{
    import_users_csv_with, parse_users_csv, AuthnChain, AuthnSource, AuthnSourceView, AuthzChain,
    AuthzSource, AuthzSourceView, ChainError, CsvImportReport, CsvImportRowError, ParsedCsvUser,
    Position, SourceDecision, SourceMetricsSnapshot, AUTHN_SRC_BUILTIN, AUTHN_SRC_CINFO,
    AUTHN_SRC_GRPC_PLUGIN, AUTHN_SRC_HTTP, AUTHN_SRC_JWT, AUTHN_SRC_LDAP, AUTHN_SRC_MONGODB,
    AUTHN_SRC_MYSQL, AUTHN_SRC_POSTGRESQL, AUTHN_SRC_REDIS, AUTHZ_SRC_BUILTIN,
    AUTHZ_SRC_GRPC_PLUGIN, AUTHZ_SRC_HTTP, AUTHZ_SRC_JWT, AUTHZ_SRC_LDAP, AUTHZ_SRC_MONGODB,
    AUTHZ_SRC_MYSQL, AUTHZ_SRC_POSTGRESQL,
};
pub use cinfo_auth::{
    CinfoAuthConfig, CinfoAuthError, CinfoAuthenticator, CinfoCheck, CinfoDecision, CinfoField,
    CinfoMatcher, CinfoRule,
};
pub use flapping::{FlappingBanEvent, FlappingConfig, FlappingDetector};
pub use jwks::{
    verify_rs256_signature, JwksCache, JwksConfig, JwksStats, JwtAuthenticator, RsaPublicKey,
};
pub use ldap_auth::{
    LdapAuthConfig, LdapAuthMode, LdapError, LdapPoolStats, LdapSearchEntry,
    LDAP_PAGED_RESULTS_OID, LDAP_STARTTLS_OID,
};
pub use mongo_auth::MongoAuthConfig;
pub use mysql_auth::MysqlAuthConfig;
pub use namespace::{NamespaceConfig, NamespaceError, NamespaceManager, NamespaceMetricsView};
pub use overload::{OverloadConfig, OverloadDecision, OverloadProtection, OverloadStatus};
pub use pg_auth::PgAuthConfig;
pub use plugin_auth::{
    extract_plugin_id_and_config, AuthzRequest, BoxFuture, ExternalPluginAuthHook,
};
pub use ratelimit::{
    ClientLimiter, ClientLimiterConfig, ListenerLimiter, ListenerLimiterConfig, RateLimitConfig,
    RateLimitDecision, RateLimiter, RateLimiterStats,
};
pub use revocation::{
    encode_ocsp_request_der, extract_cert_revocation_info_der, extract_cert_serial_der,
    normalize_serial, parse_crl_auto, parse_crl_der, parse_crl_pem, parse_ocsp_response_der,
    parse_ocsp_response_der_for_issuer, verify_ocsp_response_der, CertRevocationInfo, CrlCache,
    CrlLoadState, OcspChecker, OcspConfig, ParsedCrl, RevocationChecker, RevocationConfig,
    RevocationError, RevocationStatus, VerifiedOcspStatus,
};
pub use routing_ext::{
    expand_auto_subscribe_placeholders, expand_client_placeholders, AutoSubscribeManager,
    ExpandedAutoSub, MountpointEngine, TopicRewriteEngine,
};
pub use scram::{
    ScramClientState, ScramCredential, ScramError, ScramServerState, ScramStepResult,
    DEFAULT_SCRAM_ITERATIONS, MAX_SCRAM_ITERATIONS, SCRAM_SHA_256_METHOD,
};
pub use slow_subs::{SlowSubRecord, SlowSubStatsType, SlowSubsConfig, SlowSubsMonitor};
pub use topic_metrics::{TopicMetricsRegistry, TopicMetricsSnapshot};
pub use vault::{
    decode_master_key, AwsKmsBackend, AwsKmsConfig, HashiCorpVaultConfig, HashiCorpVaultKms,
    KmsConfig, KmsProvider, KmsStatusView, KmsTestResult, SecretVault, VaultError,
    AWS_KMS_PREFIX_V1, LEGACY_MASTER_KEY_ENV, LEGACY_MASTER_KEY_ID_ENV, MASTER_KEY_ENV,
    MASTER_KEY_ID_ENV, VAULT_PREFIX_V1, VAULT_TRANSIT_PREFIX_V1,
};
#[cfg(feature = "external-db")]
pub use {
    auth_ext::RedisAuthenticator,
    ldap_auth::{
        escape_ldap_dn_value, escape_ldap_filter_value, verify_ldap_password, LdapAuthProvider,
        LdapPool, PooledLdapConn,
    },
    mongo_auth::{
        evaluate_mongo_acl_docs, evaluate_mongo_authn_doc, verify_mongo_password, MongoAuthProvider,
    },
    mysql_auth::MysqlAuthProvider,
    pg_auth::PgAuthProvider,
};

#[cfg(feature = "external-db")]
pub(crate) use engine::action_matches;
pub use engine::{
    acl_topic_matches, hash_password, ip_matches, normalize_and_validate_acl_rule,
    normalize_and_validate_ban, sign_hs256_jwt, verify_hs256_jwt, AclAction, AuthRequest,
    AuthResult, ClientJwtPolicy, ClientRateLimiter, ClientSecurityCtx, PendingClientSecurityState,
    SecurityAdminError, SecurityConfig, SecurityEngine, SecurityInitError, StagedAuthOutcome,
};

/// Alias for [SecurityEngine] for callers referencing SecurityManager.
pub type SecurityManager = SecurityEngine;

#[cfg(test)]
mod tests;
