//! Audited RFC 8017 RS256 (RSASSA-PKCS1-v1_5 + SHA-256) verification backed by `ring`.
//!
//! Enforces RSA moduli in the `2048..=8192`-bit range (`RSA_PKCS1_2048_8192_SHA256`) and
//! odd public exponents `e >= 3`, eliminating all hand-rolled big-integer arithmetic.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use serde::{Deserialize, Serialize};

/// Minimum accepted RSA modulus length in bytes (2048 bits, matching `ring`).
const MIN_RSA_MODULUS_BYTES: usize = 256;
/// Maximum accepted RSA modulus length in bytes (8192 bits, matching `ring`).
const MAX_RSA_MODULUS_BYTES: usize = 1024;
/// Maximum accepted RSA public exponent length in bytes.
const MAX_RSA_EXPONENT_BYTES: usize = 32;

/// RSA public key parsed from a JWK entry for audited RFC 8017 RS256 verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsaPublicKey {
    /// Optional JWK Key ID (`kid`) used for key lookup and rotation.
    pub kid: Option<String>,
    /// URL-safe base64 (no padding) RSA modulus (`n`, validated `>= 2048` bits).
    pub n_b64: String,
    /// URL-safe base64 (no padding) RSA public exponent (`e`, odd `>= 3`).
    pub e_b64: String,
    /// Big-endian unsigned RSA modulus bytes (`n`, stripped of leading zeros).
    pub n_bytes: Vec<u8>,
    /// Big-endian unsigned RSA public exponent bytes (`e`, stripped of leading zeros).
    pub e_bytes: Vec<u8>,
}

impl RsaPublicKey {
    /// Construct an RSA public key from JWK base64url-encoded `n` (modulus) and `e` (exponent).
    pub fn from_jwk_b64(kid: Option<String>, n_b64: &str, e_b64: &str) -> Result<Self, String> {
        let n_bytes = URL_SAFE_NO_PAD
            .decode(n_b64.trim())
            .map_err(|e| format!("invalid JWK n base64url: {}", e))?;
        let e_bytes = URL_SAFE_NO_PAD
            .decode(e_b64.trim())
            .map_err(|e| format!("invalid JWK e base64url: {}", e))?;
        Self::from_raw_bytes(kid, n_bytes, e_bytes)
    }

    /// Construct an RSA public key from big-endian unsigned modulus & exponent bytes.
    pub fn from_raw_bytes(
        kid: Option<String>,
        n_bytes: Vec<u8>,
        e_bytes: Vec<u8>,
    ) -> Result<Self, String> {
        let (n_trim, e_trim) = validate_rsa_components(&n_bytes, &e_bytes)?;
        Ok(Self {
            kid,
            n_b64: URL_SAFE_NO_PAD.encode(n_trim),
            e_b64: URL_SAFE_NO_PAD.encode(e_trim),
            n_bytes: n_trim.to_vec(),
            e_bytes: e_trim.to_vec(),
        })
    }

    /// Verify an RS256 (RSASSA-PKCS1-v1_5 + SHA-256) signature over `message`.
    pub fn verify_rs256(&self, message: &[u8], signature: &[u8]) -> bool {
        verify_rs256_signature(&self.n_bytes, &self.e_bytes, message, signature)
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let idx = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[idx..]
}

fn validate_rsa_components<'a>(
    n_bytes: &'a [u8],
    e_bytes: &'a [u8],
) -> Result<(&'a [u8], &'a [u8]), String> {
    let n_trim = strip_leading_zeros(n_bytes);
    let e_trim = strip_leading_zeros(e_bytes);
    if n_trim.len() < MIN_RSA_MODULUS_BYTES || n_trim.len() > MAX_RSA_MODULUS_BYTES {
        return Err(format!(
            "RSA modulus length {} bytes outside supported range {}..={} (2048..=8192 bits)",
            n_trim.len(),
            MIN_RSA_MODULUS_BYTES,
            MAX_RSA_MODULUS_BYTES
        ));
    }
    if e_trim.is_empty() || e_trim.len() > MAX_RSA_EXPONENT_BYTES {
        return Err("invalid RSA public exponent length".into());
    }
    if (n_trim.last().copied().unwrap_or(0) & 1) == 0 {
        return Err("RSA modulus must be odd".into());
    }
    let e_odd = (e_trim.last().copied().unwrap_or(0) & 1) == 1;
    let e_too_small = e_trim.len() == 1 && e_trim[0] < 3;
    if !e_odd || e_too_small {
        return Err("RSA public exponent must be an odd integer >= 3".into());
    }
    Ok((n_trim, e_trim))
}

/// Strict RFC 8017 Section 8.2.2 RSASSA-PKCS1-v1_5 + SHA-256 verification backed by `ring`.
///
/// Enforces `2048..=8192`-bit odd RSA moduli and odd public exponents `>= 3`.
pub fn verify_rs256_signature(
    n_bytes: &[u8],
    e_bytes: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let Ok((n_trim, e_trim)) = validate_rsa_components(n_bytes, e_bytes) else {
        return false;
    };
    if signature.len() != n_trim.len() {
        return false;
    }
    RsaPublicKeyComponents {
        n: n_trim,
        e: e_trim,
    }
    .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
    .is_ok()
}
