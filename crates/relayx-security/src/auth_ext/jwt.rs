//! Compact JWT verification, signing (`HS256`/`HS384`/`HS512`), and EMQX `acl` claim extraction.
//!
//! Delegates JOSE header decoding, `HS256`/`HS384`/`HS512` signing & verification, and strict
//! RFC 7519 integer `exp`/`nbf` validation to [`relayx_common::jwt`] (`jsonwebtoken` + `ring`).

use relayx_common::jwt::{decode_jwt_header, sign_hs_jwt, verify_hs_jwt, JwtAlg};
use relayx_common::time::now_epoch_secs;
use serde::{Deserialize, Serialize};

/// Supported JWS signing algorithms for MQTT JWT authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JwtAlgorithm {
    /// HMAC-SHA256 (`HS256`).
    Hs256,
    /// HMAC-SHA384 (`HS384`).
    Hs384,
    /// HMAC-SHA512 (`HS512`).
    Hs512,
    /// RSASSA-PKCS1-v1_5 SHA-256 (`RS256`, verified via [`crate::JwksCache`]).
    Rs256,
}

impl JwtAlgorithm {
    /// Return the standard RFC 7518 JWS `alg` identifier string.
    pub fn as_str(&self) -> &'static str {
        self.to_common().as_str()
    }

    /// Parse a standard RFC 7518 JWS `alg` header string.
    pub fn parse(s: &str) -> Option<Self> {
        JwtAlg::parse_alg(s).ok().map(Self::from_common)
    }

    fn to_common(self) -> JwtAlg {
        match self {
            Self::Hs256 => JwtAlg::Hs256,
            Self::Hs384 => JwtAlg::Hs384,
            Self::Hs512 => JwtAlg::Hs512,
            Self::Rs256 => JwtAlg::Rs256,
        }
    }

    fn from_common(alg: JwtAlg) -> Self {
        match alg {
            JwtAlg::Hs256 => Self::Hs256,
            JwtAlg::Hs384 => Self::Hs384,
            JwtAlg::Hs512 => Self::Hs512,
            JwtAlg::Rs256 => Self::Rs256,
        }
    }
}

/// Extracted ACL rule from a verified JWT's `acl` claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtAclRule {
    /// Rule decision: `"allow"` or `"deny"`.
    pub permission: String,
    /// Matched MQTT operation: `"publish"`, `"subscribe"`, or `"all"`.
    pub action: String,
    /// Topic filter pattern (supports `eq ` prefix and client placeholders).
    pub topic: String,
}

/// Result of verifying a compact HMAC or RS256 JWT.
#[derive(Debug, Clone)]
pub struct JwtVerifyResult {
    /// Algorithm verified in the JWS header.
    pub algorithm: JwtAlgorithm,
    /// Whether the JWT claims grant superuser status.
    pub is_superuser: bool,
    /// Decoded JWT claims payload JSON object.
    pub claims: serde_json::Value,
    /// Extracted per-client ACL rules from the `acl` claim.
    pub acl_rules: Vec<JwtAclRule>,
    /// Optional per-token fallback ACL decision (`acl_nomatch` claim).
    pub acl_nomatch: Option<bool>,
}

/// Verify compact JWT supporting `HS256`, `HS384`, and `HS512`.
///
/// Checks header `alg`, HMAC signature, `exp`, `nbf`, optional `clientid` and `username`,
/// and extracts EMQX `acl` claim rules (supports both object map and array formats).
pub fn verify_jwt(
    token: &str,
    secret: &str,
    client_id: &str,
    username: Option<&str>,
) -> Option<JwtVerifyResult> {
    let header = decode_jwt_header(token).ok()?;
    let alg = JwtAlgorithm::parse(&header.alg)?;
    if alg == JwtAlgorithm::Rs256 {
        return None;
    }

    let claims = verify_hs_jwt(token, secret.as_bytes(), alg.to_common(), now_epoch_secs()).ok()?;
    if !validate_identity_claims(&claims, client_id, username) {
        return None;
    }

    Some(JwtVerifyResult {
        algorithm: alg,
        is_superuser: claims
            .get("is_superuser")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        acl_rules: extract_jwt_acl_claims(&claims),
        acl_nomatch: claims
            .get("acl_nomatch")
            .and_then(|v| v.as_str())
            .map(|s| s.eq_ignore_ascii_case("allow")),
        claims,
    })
}

fn validate_identity_claims(
    claims: &serde_json::Value,
    client_id: &str,
    username: Option<&str>,
) -> bool {
    if claims
        .get("clientid")
        .and_then(|v| v.as_str())
        .is_some_and(|c| c != client_id)
    {
        return false;
    }
    if claims
        .get("username")
        .and_then(|v| v.as_str())
        .is_some_and(|u| username != Some(u))
    {
        return false;
    }
    true
}

/// Extract EMQX-compatible `acl` rules from JWT claims.
///
/// Supports both EMQX JWT ACL claim styles:
/// 1. Object map style (EMQX v5 standard):
///    `{"acl": {"pub": ["sensors/+/temp"], "sub": ["cmd/#"], "all": ["eq status/1"]}}`
///    (Also accepts `"publish"` / `"subscribe"`, `"deny_pub"` / `"deny_sub"` / `"deny_all"`).
/// 2. Array of rule objects style:
///    `{"acl": [{"permission": "allow", "action": "publish", "topic": "a/#"}]}`
pub fn extract_jwt_acl_claims(claims: &serde_json::Value) -> Vec<JwtAclRule> {
    let Some(acl_val) = claims.get("acl") else {
        return Vec::new();
    };
    let mut rules = Vec::new();
    match acl_val {
        serde_json::Value::Object(map) => extract_acl_from_object(map, &mut rules),
        serde_json::Value::Array(arr) => extract_acl_from_array(arr, &mut rules),
        _ => {}
    }
    rules
}

fn extract_acl_from_object(
    map: &serde_json::Map<String, serde_json::Value>,
    rules: &mut Vec<JwtAclRule>,
) {
    const MAPPINGS: [(&str, &str, &str); 8] = [
        ("pub", "allow", "publish"),
        ("publish", "allow", "publish"),
        ("sub", "allow", "subscribe"),
        ("subscribe", "allow", "subscribe"),
        ("all", "allow", "all"),
        ("deny_pub", "deny", "publish"),
        ("deny_sub", "deny", "subscribe"),
        ("deny_all", "deny", "all"),
    ];
    for (key, perm, action) in MAPPINGS {
        let Some(arr) = map.get(key).and_then(|v| v.as_array()) else {
            continue;
        };
        for topic in arr.iter().filter_map(|v| v.as_str()) {
            rules.push(JwtAclRule {
                permission: perm.to_string(),
                action: action.to_string(),
                topic: topic.to_string(),
            });
        }
    }
}

fn extract_acl_from_array(arr: &[serde_json::Value], rules: &mut Vec<JwtAclRule>) {
    for item in arr {
        let Some(topic) = item.get("topic").and_then(|v| v.as_str()) else {
            continue;
        };
        let permission = item
            .get("permission")
            .and_then(|v| v.as_str())
            .unwrap_or("allow")
            .to_string();
        let raw_action = item.get("action").and_then(|v| v.as_str()).unwrap_or("all");
        let action = match raw_action {
            "pub" | "publish" => "publish",
            "sub" | "subscribe" => "subscribe",
            _ => "all",
        }
        .to_string();
        rules.push(JwtAclRule {
            permission,
            action,
            topic: topic.to_string(),
        });
    }
}

/// Sign a compact JWT with `HS256`, `HS384`, or `HS512`.
pub fn sign_jwt(claims: &serde_json::Value, secret: &str, alg: JwtAlgorithm) -> String {
    sign_hs_jwt(claims, secret.as_bytes(), alg.to_common()).unwrap_or_default()
}
