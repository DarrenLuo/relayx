//! Shared compact JWT (RFC 7519) header decoding, HMAC signing, and HS*/RS256 verification
//! backed by `jsonwebtoken` and `ring`.
//!
//! Centralizes JOSE header decoding, strict algorithm pinning (rejecting `alg: "none"` and
//! algorithm-confusion attacks), cryptographic HMAC-SHA-256/384/512 and RSASSA-PKCS1-v1_5
//! SHA-256 verification, and deterministic non-negative integer `exp`/`nbf` validation.

use jsonwebtoken::errors::{Error as JwError, ErrorKind};
use jsonwebtoken::{
    decode, decode_header, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Supported JWT signature algorithms backed directly by [`jsonwebtoken::Algorithm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JwtAlg {
    /// HMAC-SHA-256 (`HS256`).
    Hs256,
    /// HMAC-SHA-384 (`HS384`).
    Hs384,
    /// HMAC-SHA-512 (`HS512`).
    Hs512,
    /// RSASSA-PKCS1-v1_5 SHA-256 (`RS256`).
    Rs256,
}

impl JwtAlg {
    /// Convert this algorithm into the underlying [`jsonwebtoken::Algorithm`].
    #[inline]
    pub fn to_algorithm(self) -> Algorithm {
        match self {
            Self::Hs256 => Algorithm::HS256,
            Self::Hs384 => Algorithm::HS384,
            Self::Hs512 => Algorithm::HS512,
            Self::Rs256 => Algorithm::RS256,
        }
    }

    /// Return the RFC 7518 JWA header identifier.
    #[inline]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Hs384 => "HS384",
            Self::Hs512 => "HS512",
            Self::Rs256 => "RS256",
        }
    }

    /// Parse a JWA `alg` header string strictly (case-sensitive per RFC 7518).
    pub fn parse_alg(raw: &str) -> Result<Self, JwtError> {
        match raw {
            "HS256" => Ok(Self::Hs256),
            "HS384" => Ok(Self::Hs384),
            "HS512" => Ok(Self::Hs512),
            "RS256" => Ok(Self::Rs256),
            other => Err(JwtError::UnsupportedAlgorithm(other.to_string())),
        }
    }
}

impl From<JwtAlg> for Algorithm {
    #[inline]
    fn from(alg: JwtAlg) -> Self {
        alg.to_algorithm()
    }
}

impl TryFrom<Algorithm> for JwtAlg {
    type Error = JwtError;

    fn try_from(alg: Algorithm) -> Result<Self, Self::Error> {
        match alg {
            Algorithm::HS256 => Ok(Self::Hs256),
            Algorithm::HS384 => Ok(Self::Hs384),
            Algorithm::HS512 => Ok(Self::Hs512),
            Algorithm::RS256 => Ok(Self::Rs256),
            other => Err(JwtError::UnsupportedAlgorithm(
                algorithm_to_str(other).to_string(),
            )),
        }
    }
}

/// Decoded compact JWT JOSE header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtHeader {
    /// Signing algorithm (`HS256`, `HS384`, `HS512`, `RS256`, etc.).
    pub alg: String,
    /// Optional token type (typically `"JWT"`).
    #[serde(default)]
    pub typ: Option<String>,
    /// Optional Key ID (`kid`) for JWKS lookup.
    #[serde(default)]
    pub kid: Option<String>,
}

/// Errors returned while decoding, signing, or verifying JWTs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JwtError {
    /// Token did not consist of exactly 3 dot-separated compact JWS segments.
    #[error("malformed JWT structure")]
    MalformedToken,
    /// Header, payload, or signature segment failed URL-safe base64 decoding.
    #[error("invalid JWT base64 segment: {0}")]
    InvalidBase64(&'static str),
    /// Header or claims bytes were not valid JSON objects.
    #[error("invalid JWT JSON: {0}")]
    InvalidJson(&'static str),
    /// Token used an unknown, disallowed, mismatched, or `none` algorithm.
    #[error("unsupported or disallowed JWT algorithm '{0}'")]
    UnsupportedAlgorithm(String),
    /// HMAC secret was empty when signing or verifying an HMAC token.
    #[error("JWT signing secret must not be empty")]
    MissingSecret,
    /// RSA or JWK key material could not be parsed or was invalid.
    #[error("invalid JWT verification key: {0}")]
    InvalidKey(String),
    /// Cryptographic signature verification failed.
    #[error("JWT signature mismatch")]
    SignatureMismatch,
    /// Token `exp` claim is at or before `now_secs`.
    #[error("JWT token has expired")]
    Expired,
    /// Token `nbf` claim is strictly after `now_secs`.
    #[error("JWT token is not yet valid")]
    NotYetValid,
    /// Standard numeric date claim (`exp`/`nbf`) was negative, fractional, or non-integer.
    #[error("invalid JWT numeric date claim '{0}'")]
    InvalidClaim(&'static str),
}

/// Decode and validate the JOSE header of a 3-segment compact JWT via `jsonwebtoken`.
///
/// Rejects malformed segment counts and unsupported JOSE `alg` names such as `"none"`.
pub fn decode_jwt_header(token: &str) -> Result<JwtHeader, JwtError> {
    validate_compact_segments(token)?;
    let hdr = decode_header(token).map_err(|e| map_jw_error(&e, "header"))?;
    Ok(JwtHeader {
        alg: algorithm_to_str(hdr.alg).to_string(),
        typ: hdr.typ,
        kid: hdr.kid,
    })
}

/// Parse a strict non-negative integer RFC 7519 `NumericDate` JSON value.
///
/// Rejects negative integers, floating-point numbers, strings, booleans, and non-scalars.
#[inline]
pub fn parse_jwt_numeric_date(val: &Value) -> Option<u64> {
    val.as_u64()
}

/// Deterministically validate optional `exp` and `nbf` claims against `now_secs`.
///
/// Rejects negative, floating-point, or non-numeric `exp`/`nbf` values, expired tokens
/// (`exp <= now_secs`), and not-yet-valid tokens (`nbf > now_secs`).
pub fn validate_jwt_times(claims: &Value, now_secs: u64) -> Result<(), JwtError> {
    if let Some(exp_val) = claims.get("exp") {
        let exp = parse_jwt_numeric_date(exp_val).ok_or(JwtError::InvalidClaim("exp"))?;
        if exp <= now_secs {
            return Err(JwtError::Expired);
        }
    }
    if let Some(nbf_val) = claims.get("nbf") {
        let nbf = parse_jwt_numeric_date(nbf_val).ok_or(JwtError::InvalidClaim("nbf"))?;
        if nbf > now_secs {
            return Err(JwtError::NotYetValid);
        }
    }
    Ok(())
}

/// Sign a JSON object `claims` payload using `HS256` and return a compact 3-segment JWT.
pub fn sign_hs256(claims: &Value, secret: &[u8]) -> Result<String, JwtError> {
    sign_hs_jwt(claims, secret, JwtAlg::Hs256)
}

/// Sign a JSON object `claims` payload using an HMAC algorithm (`HS256`, `HS384`, or `HS512`).
pub fn sign_hs_jwt(claims: &Value, secret: &[u8], alg: JwtAlg) -> Result<String, JwtError> {
    if secret.is_empty() {
        return Err(JwtError::MissingSecret);
    }
    if alg == JwtAlg::Rs256 {
        return Err(JwtError::UnsupportedAlgorithm("RS256".into()));
    }
    if !claims.is_object() {
        return Err(JwtError::InvalidJson("claims"));
    }
    let header = Header::new(alg.to_algorithm());
    encode(&header, claims, &EncodingKey::from_secret(secret))
        .map_err(|e| map_jw_error(&e, "claims"))
}

/// Verify an HMAC JWT (`HS256`, `HS384`, or `HS512`) pinned strictly to `alg` at `now_secs`.
pub fn verify_hs_jwt(
    token: &str,
    secret: &[u8],
    alg: JwtAlg,
    now_secs: u64,
) -> Result<Value, JwtError> {
    if alg == JwtAlg::Rs256 {
        return Err(JwtError::UnsupportedAlgorithm("RS256".into()));
    }
    if secret.is_empty() {
        return Err(JwtError::MissingSecret);
    }
    let key = DecodingKey::from_secret(secret);
    verify_with_key(token, &key, alg, now_secs)
}

/// Verify an `RS256` JWT using base64url JWK RSA public components `(n_b64, e_b64)` at `now_secs`.
///
/// Backed by `jsonwebtoken::DecodingKey::from_rsa_components` and `ring`'s
/// `RSA_PKCS1_2048_8192_SHA256` verifier (enforcing >= 2048-bit RSA moduli).
pub fn verify_rs256_jwt(
    token: &str,
    n_b64: &str,
    e_b64: &str,
    now_secs: u64,
) -> Result<Value, JwtError> {
    if n_b64.is_empty() || e_b64.is_empty() {
        return Err(JwtError::InvalidKey(
            "RSA modulus and exponent must not be empty".into(),
        ));
    }
    let key = DecodingKey::from_rsa_components(n_b64, e_b64)
        .map_err(|e| JwtError::InvalidKey(e.to_string()))?;
    verify_with_key(token, &key, JwtAlg::Rs256, now_secs)
}

fn verify_with_key(
    token: &str,
    key: &DecodingKey,
    alg: JwtAlg,
    now_secs: u64,
) -> Result<Value, JwtError> {
    validate_compact_segments(token)?;
    let validation = strict_validation(alg);
    let data = decode::<Value>(token, key, &validation).map_err(|e| map_jw_error(&e, "token"))?;
    if !data.claims.is_object() {
        return Err(JwtError::InvalidJson("claims"));
    }
    validate_jwt_times(&data.claims, now_secs)?;
    Ok(data.claims)
}

fn strict_validation(alg: JwtAlg) -> Validation {
    let mut validation = Validation::new(alg.to_algorithm());
    validation.leeway = 0;
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    validation
}

fn validate_compact_segments(token: &str) -> Result<(), JwtError> {
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(_s), None) if !h.is_empty() && !p.is_empty() => Ok(()),
        _ => Err(JwtError::MalformedToken),
    }
}

fn algorithm_to_str(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::HS256 => "HS256",
        Algorithm::HS384 => "HS384",
        Algorithm::HS512 => "HS512",
        Algorithm::ES256 => "ES256",
        Algorithm::ES384 => "ES384",
        Algorithm::RS256 => "RS256",
        Algorithm::RS384 => "RS384",
        Algorithm::RS512 => "RS512",
        Algorithm::PS256 => "PS256",
        Algorithm::PS384 => "PS384",
        Algorithm::PS512 => "PS512",
        Algorithm::EdDSA => "EdDSA",
    }
}

fn map_jw_error(err: &JwError, ctx: &'static str) -> JwtError {
    match err.kind() {
        ErrorKind::InvalidToken => JwtError::MalformedToken,
        ErrorKind::InvalidSignature | ErrorKind::Crypto(_) => JwtError::SignatureMismatch,
        ErrorKind::InvalidAlgorithm
        | ErrorKind::InvalidAlgorithmName
        | ErrorKind::MissingAlgorithm => JwtError::UnsupportedAlgorithm(err.to_string()),
        ErrorKind::InvalidRsaKey(msg) => JwtError::InvalidKey(msg.clone()),
        ErrorKind::InvalidKeyFormat | ErrorKind::InvalidEcdsaKey | ErrorKind::RsaFailedSigning => {
            JwtError::InvalidKey(err.to_string())
        }
        ErrorKind::Base64(_) => JwtError::InvalidBase64(ctx),
        ErrorKind::Json(e) => {
            let msg = e.to_string();
            if msg.contains("unknown variant") && msg.contains("HS256") {
                JwtError::UnsupportedAlgorithm(msg)
            } else {
                JwtError::InvalidJson(ctx)
            }
        }
        ErrorKind::Utf8(_) => JwtError::InvalidJson(ctx),
        ErrorKind::ExpiredSignature => JwtError::Expired,
        ErrorKind::ImmatureSignature => JwtError::NotYetValid,
        _ => JwtError::MalformedToken,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEST_RSA_N: &str = "u-q10JDFCd884OwZ6_JeyZV5EbOrsaejXdaRsy1iCnA-sVP8BZA7EiVlMxWgQrX9Vj-rNim6Eu_e9hnV8gXwbgptg2j3xpg7b2jGZRNE7JEWQCuZ-kEJx_l7JvbQXzA-BlzY_c17Sx5XRX-JTk3Rjr9dfEsXK6lqvRTSTnn7rbbXn9xxa4XEns7TuDIP6HsulpqRSnZd3t1h1YrikTZS-QV1kGOJVZcdbiLjcKXhjlc5GhxAqTGh1fG-_eCSdzFHj-_vRzwsdEVauts-AEZ8Yohs-oF6P0DONY_d6fZdQk7ur2Ly9ez1vTucuXyxn1WcsBSXYUoRADZddlr4L2Bi_w";
    const TEST_RSA_E: &str = "AQAB";
    const TEST_RSA_PRIVATE_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\n\
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQC76rXQkMUJ3zzg\n\
7Bnr8l7JlXkRs6uxp6Nd1pGzLWIKcD6xU/wFkDsSJWUzFaBCtf1WP6s2KboS7972\n\
GdXyBfBuCm2DaPfGmDtvaMZlE0TskRZAK5n6QQnH+Xsm9tBfMD4GXNj9zXtLHldF\n\
f4lOTdGOv118SxcrqWq9FNJOefutttef3HFrhcSeztO4Mg/oey6WmpFKdl3e3WHV\n\
iuKRNlL5BXWQY4lVlx1uIuNwpeGOVzkaHECpMaHV8b794JJ3MUeP7+9HPCx0RVq6\n\
2z4ARnxiiGz6gXo/QM41j93p9l1CTu6vYvL17PW9O5y5fLGfVZywFJdhShEANl12\n\
WvgvYGL/AgMBAAECggEAM7QwsmIi1MSHi5tqxnC5g92MokI9S3REjt0q2ZHzF8wq\n\
c8AX56/3kNaZMaURo0lPmxuJkC2K9Qrq3evd4emgbaaQ20dWZV4dfFnnvIfAvxZs\n\
eNuGUkTy3ALYz6+5RXeQmU+SpMKU2eZPPOAKd3ER56TfpANFLM5AgCXqd404omLj\n\
jRNNLIaF+2XF+WybDNVKhkJIJ46xb1sgmagNFfgS2+ImhSGVqgjZ/Nzg49hADg26\n\
TG6mcZrIfAyMZEmSOLAy3CWrBrKw6PZPKuZ97EjpdfkMtzUA9re+zpmWXjvN1hyF\n\
KBKXnJgkpBZKiuuDg29nqGSfHUV7iw5UMfTES1DAgQKBgQDr3Y0gIqOuu0pwzfL/\n\
WBU47bHYkD6+OkcCT+cHYqM9JzpFCPeJiG7lwgce9NARcUY/RWnKl2kVUV5Ml3V9\n\
COwUu+3ACPuvbJLn8saHGYlKqfmq+Pd5PLA+Anir/DF/B0BBApgIzAamC7NzitY1\n\
HWttsFhlPk4jX921AOn31kP6OwKBgQDL9VJaJWUdz9CwnMBAIcVCReqPs042C4ky\n\
7rBA+VkJRR2cjMIp4vwXyjjf9XVx+7TcYlAQTUecUk3RkJV3+4Y6Jh3Lkz0zRHii\n\
66nT7/SJpPypPioHqH0tTGmUoPX9GJxC2TRRTVa73wi/ihtDvAYxYw2jARK+01C3\n\
5qmzV60qDQKBgQDqcZ+zT3sPVU7a7XsZ3/3IRku+jTIwd1DZtX5YUu0a/gDnWdBi\n\
vmAstD3LwV+H1uYSQfazzug+rlBjJTE9BT9UJLBfbw5tAijLsP8wjmtu8aEfFrU1\n\
puMv39j+aoDwWM6/T8q7A8GgDoVi1Z+xz/pWXzCeAd49Py7qmWv2Ut3ivQKBgQCk\n\
25WGMgXKlAi+SOWIsQNN70+Kecd1Hdv3JEGpMyNJv+kQeiITU1qrLBTOygv1Zxwo\n\
qvrGQoDolQo7ox99zPwREnAw9cGZJ/ZO0igCnElP3OExN4Mnj4Qm0kXhEj3jJzpf\n\
Okv0j4vU7ZGXqN0i4d8rmkISiLKLNilfjH2M7giVHQKBgQDfBdbBnQVN7eV1mF8t\n\
zSbSp6WXd6bSPLQJ7qUzcIv+GD9Gqg9nF1u16hHBWvnamlKLhyLqaKLLbN+EXLSH\n\
EYhE6i5KoNdkX9h3sl5nLvdtT1vWd8xsKO85xjBFPXhw+7zuOTrPSWlHksfGg4CF\n\
gdl+2Hd/Nw9bIblzNlFLfmNV9w==\n\
-----END PRIVATE KEY-----\n";

    #[test]
    fn test_hs_jwt_roundtrip_expiry_and_alg_rejection() {
        let now = 1_700_000_000u64;
        let tok = sign_hs256(
            &json!({"sub": "alice", "exp": now + 300, "nbf": now - 10}),
            b"s3cr3t",
        )
        .expect("sign HS256");

        let hdr = decode_jwt_header(&tok).expect("decode header");
        assert_eq!(hdr.alg, "HS256");
        assert_eq!(hdr.typ.as_deref(), Some("JWT"));

        let claims = verify_hs_jwt(&tok, b"s3cr3t", JwtAlg::Hs256, now).expect("verify valid");
        assert_eq!(claims["sub"], "alice");

        assert!(matches!(
            verify_hs_jwt(&tok, b"wrong", JwtAlg::Hs256, now),
            Err(JwtError::SignatureMismatch)
        ));
        assert!(matches!(
            verify_hs_jwt(&tok, b"s3cr3t", JwtAlg::Hs512, now),
            Err(JwtError::UnsupportedAlgorithm(_))
        ));
        assert!(matches!(
            verify_hs_jwt(&tok, b"s3cr3t", JwtAlg::Hs256, now + 300),
            Err(JwtError::Expired)
        ));
        assert!(matches!(
            verify_hs_jwt(&tok, b"s3cr3t", JwtAlg::Hs256, now - 11),
            Err(JwtError::NotYetValid)
        ));

        // Reject alg: "none" tokens strictly.
        let alg_none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhbGljZSJ9.";
        assert!(matches!(
            decode_jwt_header(alg_none),
            Err(JwtError::UnsupportedAlgorithm(_))
        ));
        assert!(matches!(
            verify_hs_jwt(alg_none, b"s3cr3t", JwtAlg::Hs256, now),
            Err(JwtError::UnsupportedAlgorithm(_))
        ));

        // Strict non-negative integer NumericDate checks.
        assert_eq!(
            parse_jwt_numeric_date(&json!(1_700_000_000)),
            Some(1_700_000_000)
        );
        assert_eq!(parse_jwt_numeric_date(&json!(-5)), None);
        assert_eq!(parse_jwt_numeric_date(&json!(1_700_000_000.5)), None);
        assert_eq!(parse_jwt_numeric_date(&json!("1700000000")), None);

        let float_exp =
            sign_hs_jwt(&json!({"exp": 1_700_000_500.5}), b"s3cr3t", JwtAlg::Hs384).expect("sign");
        assert!(matches!(
            verify_hs_jwt(&float_exp, b"s3cr3t", JwtAlg::Hs384, now),
            Err(JwtError::InvalidClaim("exp"))
        ));
    }

    #[test]
    fn test_rs256_jwt_verify_tamper_and_alg_confusion_rejection() {
        let now = 1_700_000_000u64;
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-rsa-1".to_string());
        let enc_key = EncodingKey::from_rsa_pem(TEST_RSA_PRIVATE_PEM).expect("rsa pem");
        let tok = encode(
            &header,
            &json!({"sub": "device-1", "exp": now + 60, "nbf": now}),
            &enc_key,
        )
        .expect("sign RS256");

        let hdr = decode_jwt_header(&tok).expect("decode RS256 header");
        assert_eq!(hdr.alg, "RS256");
        assert_eq!(hdr.kid.as_deref(), Some("test-rsa-1"));

        let claims =
            verify_rs256_jwt(&tok, TEST_RSA_N, TEST_RSA_E, now).expect("verify RS256 valid");
        assert_eq!(claims["sub"], "device-1");

        // Expired at exact boundary (exp <= now).
        assert!(matches!(
            verify_rs256_jwt(&tok, TEST_RSA_N, TEST_RSA_E, now + 60),
            Err(JwtError::Expired)
        ));

        // Tampered signature must fail.
        let mut tampered = tok.clone();
        let last = tampered.pop().expect("non-empty token");
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(matches!(
            verify_rs256_jwt(&tampered, TEST_RSA_N, TEST_RSA_E, now),
            Err(JwtError::SignatureMismatch)
        ));

        // Algorithm confusion: HS256 token submitted to RS256 verifier must fail.
        let hs_tok =
            sign_hs256(&json!({"sub": "attacker", "exp": now + 60}), b"pub").expect("sign HS256");
        assert!(matches!(
            verify_rs256_jwt(&hs_tok, TEST_RSA_N, TEST_RSA_E, now),
            Err(JwtError::UnsupportedAlgorithm(_))
        ));
    }
}
