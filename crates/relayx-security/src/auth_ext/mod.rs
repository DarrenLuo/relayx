//! Enhanced Authentication backends & cryptographic primitives:
//! - [`password`]: Multi-algorithm password hashing (`sha256`, `sha512`, pure-Rust `pbkdf2_sha256`)
//! - [`jwt`]: JWT verification & signing (`HS256`, `HS384`, `HS512`) with EMQX `acl` claim extraction
//! - [`x509`]: Pure-Rust ASN.1 DER / PEM X.509 client certificate CN & SAN extractor
//! - [`redis`]: Pure-Rust async Redis RESP2 AuthN client (`HMGET`, optional `AUTH` & `SELECT`)

pub mod jwt;
pub mod password;
pub mod redis;
pub mod x509;

#[cfg(test)]
mod tests;

pub use jwt::{
    extract_jwt_acl_claims, sign_jwt, verify_jwt, JwtAclRule, JwtAlgorithm, JwtVerifyResult,
};
pub use password::{
    generate_salt, hash_password_sha256, hash_password_with_algo, is_expensive_hash,
    pbkdf2_hmac_sha256, verify_password, verify_password_async, PasswordHashAlgo,
};
#[cfg(feature = "external-db")]
pub use redis::RedisAuthenticator;
pub use redis::{RedisAuthConfig, RedisAuthOutcome};
pub use x509::{extract_x509_identity_der, extract_x509_identity_pem, X509CertIdentity, X509Error};

use serde::{Deserialize, Serialize};

/// Shared AuthN outcome returned by external database and directory authenticators
/// (PostgreSQL, MySQL, LDAP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbAuthOutcome {
    /// Credentials matched; allow the client connection.
    Allow {
        /// Whether the matched account carries superuser privileges.
        is_superuser: bool,
    },
    /// Credentials explicitly failed verification.
    Deny,
    /// User was not found or backend was unavailable; continue to next authenticator.
    Ignore,
}

/// Shared ACL row fetched from external database authorization tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbAclRow {
    /// Matched MQTT operation: `"publish"`, `"subscribe"`, or `"all"`.
    pub action: String,
    /// Rule decision: `"allow"` or `"deny"`.
    pub permission: String,
    /// Topic filter pattern (supports `eq ` prefix and client placeholders).
    pub topic: String,
}
