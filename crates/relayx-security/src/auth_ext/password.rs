//! Multi-algorithm password hashing (`SHA-256`, `SHA-512`, `PBKDF2-HMAC-SHA256`) and
//! constant-time verification for built-in and database authenticators.
//!
//! Backed by `ring::pbkdf2` (`PBKDF2_HMAC_SHA256`), `sha2`, and `subtle::ConstantTimeEq`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::num::NonZeroU32;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Derive a key of `dk_len` bytes using audited `ring::pbkdf2` (`PBKDF2-HMAC-SHA256`).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    if dk_len == 0 {
        return Vec::new();
    }
    let Some(iters) = NonZeroU32::new(iterations) else {
        return Vec::new();
    };
    let mut out = vec![0u8; dk_len];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        salt,
        password,
        &mut out,
    );
    out
}

#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Password hashing algorithm selected for built-in user accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PasswordHashAlgo {
    /// Legacy-compatible salted SHA-256 hex digest.
    Sha256,
    /// Salted SHA-512 digest prefixed with `$sha512$`.
    Sha512,
    /// RFC 2898 PBKDF2-HMAC-SHA256 prefixed with `$pbkdf2-sha256$i=<N>$`.
    Pbkdf2Sha256 {
        /// PBKDF2 iteration count (clamped to `>= 1` on hash, capped at `2_000_000` on verify).
        iterations: u32,
    },
}

impl Default for PasswordHashAlgo {
    fn default() -> Self {
        Self::Pbkdf2Sha256 { iterations: 10_000 }
    }
}

/// Generate a cryptographically random 16-byte hex salt.
pub fn generate_salt() -> String {
    let mut buf = [0u8; 16];
    if getrandom::getrandom(&mut buf).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        buf.copy_from_slice(&nanos.to_le_bytes());
    }
    hex::encode(buf)
}

/// Legacy-compatible salted SHA-256 hash (`hex(sha256(salt + ":" + password))`).
pub fn hash_password_sha256(password: &[u8], salt: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(password);
    hex::encode(hasher.finalize())
}

/// Hash a password with the chosen algorithm.
///
/// Format:
/// - `Sha256`: bare 64-char hex (backward-compatible with existing stored users)
/// - `Sha512`: `$sha512$<128-char-hex>`
/// - `Pbkdf2Sha256`: `$pbkdf2-sha256$i=<iterations>$<64-char-hex>`
pub fn hash_password_with_algo(password: &[u8], salt: &str, algo: PasswordHashAlgo) -> String {
    match algo {
        PasswordHashAlgo::Sha256 => hash_password_sha256(password, salt),
        PasswordHashAlgo::Sha512 => {
            let mut hasher = Sha512::new();
            hasher.update(salt.as_bytes());
            hasher.update(b":");
            hasher.update(password);
            format!("$sha512${}", hex::encode(hasher.finalize()))
        }
        PasswordHashAlgo::Pbkdf2Sha256 { iterations } => {
            let iters = iterations.max(1);
            let dk = pbkdf2_hmac_sha256(password, salt.as_bytes(), iters, 32);
            format!("$pbkdf2-sha256$i={}${}", iters, hex::encode(dk))
        }
    }
}

/// Constant-time password verification supporting `sha256`, `$sha256$`, `$sha512$`,
/// `$pbkdf2-sha256$i=<N>$`, and plain (when prefixed with `$plain$`).
pub fn verify_password(password: &[u8], salt: &str, stored_hash: &str) -> bool {
    if let Some(rest) = stored_hash.strip_prefix("$pbkdf2-sha256$") {
        return verify_pbkdf2(password, salt, rest);
    }
    if let Some(expected_hex) = stored_hash.strip_prefix("$sha512$") {
        return verify_sha512(password, salt, expected_hex);
    }
    if let Some(expected_hex) = stored_hash.strip_prefix("$sha256$") {
        return verify_sha256_salted(password, salt, expected_hex);
    }
    if let Some(plain) = stored_hash.strip_prefix("$plain$") {
        return ct_eq(password, plain.as_bytes());
    }
    verify_sha256_salted(password, salt, stored_hash)
}

fn verify_pbkdf2(password: &[u8], salt: &str, rest: &str) -> bool {
    let mut parts = rest.split('$');
    let (Some(iter_part), Some(expected_hex), None) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let iter_str = iter_part.strip_prefix("i=").unwrap_or(iter_part);
    let Ok(iterations) = iter_str.parse::<u32>() else {
        return false;
    };
    if iterations == 0 || iterations > 2_000_000 {
        return false;
    }
    let Ok(expected_bytes) = hex::decode(expected_hex) else {
        return false;
    };
    if expected_bytes.is_empty() || expected_bytes.len() > 128 {
        return false;
    }
    let computed = pbkdf2_hmac_sha256(password, salt.as_bytes(), iterations, expected_bytes.len());
    ct_eq(&computed, &expected_bytes)
}

fn verify_sha512(password: &[u8], salt: &str, expected_hex: &str) -> bool {
    let mut hasher = Sha512::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(password);
    let computed = hasher.finalize();
    match hex::decode(expected_hex) {
        Ok(exp) => ct_eq(computed.as_slice(), &exp),
        Err(_) => false,
    }
}

fn verify_sha256_salted(password: &[u8], salt: &str, expected_hex: &str) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(password);
    let computed = hasher.finalize();
    if let Ok(exp) = hex::decode(expected_hex) {
        if ct_eq(computed.as_slice(), &exp) {
            return true;
        }
    }
    if salt.is_empty() {
        let c2 = Sha256::digest(password);
        if let Ok(exp) = hex::decode(expected_hex) {
            if ct_eq(c2.as_slice(), &exp) {
                return true;
            }
        }
    }
    false
}
