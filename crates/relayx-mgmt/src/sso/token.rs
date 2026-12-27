//! OIDC ID Token HS256/RS256 signature verification and standard claim validation.

use super::oidc::{OidcError, OidcIdentity, OidcSsoConfig};
use crate::rbac::RbacRole;
use relayx_common::jwt::{
    decode_jwt_header, parse_jwt_numeric_date, verify_hs_jwt, verify_rs256_jwt, JwtAlg, JwtError,
};
use relayx_security::jwks::JwksCache;
use serde_json::Value;
use subtle::ConstantTimeEq;

/// Verify an OIDC compact JWT ID Token using HS256 (`hs256_secret`) or RS256 (`JwksCache`).
pub(super) async fn verify_id_token(
    token: &str,
    cfg: &OidcSsoConfig,
    jwks: &JwksCache,
    now_secs: u64,
) -> Result<Value, OidcError> {
    let header = decode_jwt_header(token).map_err(|e| OidcError::InvalidToken(e.to_string()))?;
    let alg = JwtAlg::parse_alg(&header.alg).map_err(|e| OidcError::InvalidToken(e.to_string()))?;

    match alg {
        JwtAlg::Hs256 => verify_hs256_token(token, cfg, now_secs),
        JwtAlg::Rs256 => verify_rs256_token(token, header.kid.as_deref(), jwks, now_secs).await,
        other => Err(OidcError::InvalidToken(format!(
            "unsupported JWT algorithm '{}'",
            other.as_str()
        ))),
    }
}

fn verify_hs256_token(token: &str, cfg: &OidcSsoConfig, now_secs: u64) -> Result<Value, OidcError> {
    let secret = cfg
        .hs256_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            OidcError::InvalidToken("HS256 token rejected: hs256_secret not configured".into())
        })?;
    verify_hs_jwt(token, secret.as_bytes(), JwtAlg::Hs256, now_secs)
        .map_err(|e| OidcError::InvalidToken(e.to_string()))
}

async fn verify_rs256_token(
    token: &str,
    kid: Option<&str>,
    jwks: &JwksCache,
    now_secs: u64,
) -> Result<Value, OidcError> {
    let keys = jwks.resolve_keys(kid).await;
    if keys.is_empty() {
        return Err(OidcError::InvalidToken(
            "no matching JWKS RSA key available".into(),
        ));
    }
    for key in &keys {
        match verify_rs256_jwt(token, &key.n_b64, &key.e_b64, now_secs) {
            Ok(claims) => return Ok(claims),
            Err(JwtError::SignatureMismatch | JwtError::InvalidKey(_)) => continue,
            Err(err) => return Err(OidcError::InvalidToken(err.to_string())),
        }
    }
    Err(OidcError::InvalidToken("RS256 signature mismatch".into()))
}

/// Validate standard OIDC claims (`exp`, `nbf`, `iss`, `aud`, `nonce`).
pub(super) fn validate_oidc_claims(
    claims: &Value,
    cfg: &OidcSsoConfig,
    expected_nonce: &str,
    now_secs: u64,
) -> Result<(), OidcError> {
    let exp = claims
        .get("exp")
        .and_then(parse_jwt_numeric_date)
        .ok_or_else(|| OidcError::InvalidToken("missing or invalid exp claim".into()))?;
    if now_secs >= exp {
        return Err(OidcError::InvalidToken("token expired".into()));
    }
    if let Some(nbf_val) = claims.get("nbf") {
        let nbf = parse_jwt_numeric_date(nbf_val)
            .ok_or_else(|| OidcError::InvalidToken("invalid nbf claim".into()))?;
        if now_secs < nbf {
            return Err(OidcError::InvalidToken("token not yet valid".into()));
        }
    }
    let expected_iss = cfg.issuer.trim();
    if expected_iss.is_empty() {
        return Err(OidcError::Misconfigured("issuer is required".into()));
    }
    let iss = claims.get("iss").and_then(Value::as_str).unwrap_or("");
    if iss != expected_iss {
        return Err(OidcError::InvalidToken("issuer mismatch".into()));
    }
    if !audience_matches(claims.get("aud"), cfg) {
        return Err(OidcError::InvalidToken("audience mismatch".into()));
    }
    let nonce = claims
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or_else(|| OidcError::InvalidToken("missing or invalid nonce claim".into()))?;
    if !bool::from(nonce.as_bytes().ct_eq(expected_nonce.as_bytes())) {
        return Err(OidcError::InvalidToken("nonce mismatch".into()));
    }
    Ok(())
}

/// Extract subject, display username, and mapped [`RbacRole`] from verified OIDC claims.
pub(super) fn extract_identity(
    claims: &Value,
    cfg: &OidcSsoConfig,
) -> Result<OidcIdentity, OidcError> {
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| OidcError::InvalidToken("missing sub claim".into()))?
        .to_string();

    let username = claims
        .get("preferred_username")
        .or_else(|| claims.get("email"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&subject)
        .to_string();

    let default_role = RbacRole::parse(&cfg.default_role).unwrap_or(RbacRole::Viewer);
    let role = resolve_claim_role(claims.get(&cfg.role_claim), default_role);

    Ok(OidcIdentity {
        subject,
        username,
        role,
    })
}

fn audience_matches(aud_claim: Option<&Value>, cfg: &OidcSsoConfig) -> bool {
    let mut allowed: Vec<&str> = Vec::new();
    if !cfg.client_id.trim().is_empty() {
        allowed.push(cfg.client_id.trim());
    }
    for a in &cfg.allowed_audiences {
        if !a.trim().is_empty() {
            allowed.push(a.trim());
        }
    }
    if allowed.is_empty() {
        return false;
    }
    match aud_claim {
        Some(Value::String(s)) => allowed.contains(&s.as_str()),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .any(|s| allowed.contains(&s)),
        _ => false,
    }
}

fn resolve_claim_role(claim: Option<&Value>, fallback: RbacRole) -> RbacRole {
    match claim {
        Some(Value::String(s)) => RbacRole::parse(s).unwrap_or(fallback),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .find_map(|s| RbacRole::parse(s).ok())
            .unwrap_or(fallback),
        _ => fallback,
    }
}
