//! RFC 4279 / RFC 8446 TLS-PSK cryptographic binder and pre-master secret helpers.
//!
//! Provides pure-Rust, constant-time (`subtle::ConstantTimeEq`) implementations of:
//! - RFC 8446 §4.2.11.2 / §7.1 TLS 1.3 `HKDF-Extract`, `HKDF-Expand-Label`, and PSK binder
//!   computation/verification (`"ext binder"` and `"res binder"`).
//! - RFC 4279 §2 TLS-PSK pre-master secret framing for NB-IoT / constrained devices.

use crate::bridge::GatewayError;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// SHA-256 digest length in bytes (`32`).
pub const PSK_BINDER_LEN: usize = 32;

/// RFC 8446 §4.2.11.2 PSK binder classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PskBinderKind {
    /// Out-of-band / pre-provisioned external PSK (`"ext binder"`).
    External,
    /// Session-ticket resumption PSK (`"res binder"`).
    Resumption,
}

impl PskBinderKind {
    fn label(self) -> &'static [u8] {
        match self {
            Self::External => b"ext binder",
            Self::Resumption => b"res binder",
        }
    }
}

/// RFC 5869 `HKDF-Extract(salt, ikm)` using HMAC-SHA-256.
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let key = if salt.is_empty() {
        &[0u8; 32][..]
    } else {
        salt
    };
    hmac_sha256(key, ikm)
}

/// RFC 8446 §7.1 `HKDF-Expand-Label(secret, label, context, 32)` using HMAC-SHA-256.
pub fn hkdf_expand_label_sha256(secret: &[u8], label: &[u8], context: &[u8]) -> [u8; 32] {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len() + 1);
    info.extend_from_slice(&32u16.to_be_bytes());
    info.push(full_label_len.min(255) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len().min(255) as u8);
    info.extend_from_slice(context);
    // HKDF-Expand single block counter = 0x01 for 32-byte SHA-256 output.
    info.push(1u8);
    hmac_sha256(secret, &info)
}

/// Compute an RFC 8446 §4.2.11.2 TLS 1.3 PSK binder (`32` bytes) over `transcript`.
///
/// Follows the exact TLS 1.3 key schedule:
/// 1. `early_secret = HKDF-Extract(0^32, psk)`
/// 2. `binder_key = Derive-Secret(early_secret, "ext binder" | "res binder", "")`
/// 3. `finished_key = HKDF-Expand-Label(binder_key, "finished", "", 32)`
/// 4. `binder = HMAC-SHA256(finished_key, SHA-256(transcript))`
pub fn compute_tls13_psk_binder(psk: &[u8], kind: PskBinderKind, transcript: &[u8]) -> [u8; 32] {
    let early_secret = hkdf_extract_sha256(&[0u8; 32], psk);
    let empty_hash = Sha256::digest([]);
    let binder_key = hkdf_expand_label_sha256(&early_secret, kind.label(), &empty_hash);
    let finished_key = hkdf_expand_label_sha256(&binder_key, b"finished", &[]);
    let transcript_hash = Sha256::digest(transcript);
    hmac_sha256(&finished_key, &transcript_hash)
}

/// Verify an RFC 8446 PSK binder in constant time via [`subtle::ConstantTimeEq`].
pub fn verify_tls13_psk_binder(
    psk: &[u8],
    kind: PskBinderKind,
    transcript: &[u8],
    presented_binder: &[u8],
) -> bool {
    if presented_binder.len() != PSK_BINDER_LEN {
        return false;
    }
    let expected = compute_tls13_psk_binder(psk, kind, transcript);
    bool::from(expected.ct_eq(presented_binder))
}

/// Construct an RFC 4279 §2 TLS-PSK Pre-Master Secret:
/// `[u16 BE len(N), 0x00 * N, u16 BE len(psk), psk]`.
pub fn build_rfc4279_premaster_secret(
    other_secret: Option<&[u8]>,
    psk: &[u8],
) -> Result<Vec<u8>, GatewayError> {
    if psk.is_empty() || psk.len() > u16::MAX as usize {
        return Err(GatewayError::Protocol(
            "RFC 4279 PSK length must be in 1..=65535 bytes".into(),
        ));
    }
    let other_len = other_secret.map_or(psk.len(), <[u8]>::len);
    if other_len > u16::MAX as usize {
        return Err(GatewayError::Protocol(
            "RFC 4279 other_secret exceeds 65535 bytes".into(),
        ));
    }
    let mut out = Vec::with_capacity(4 + other_len + psk.len());
    out.extend_from_slice(&(other_len as u16).to_be_bytes());
    match other_secret {
        Some(other) => out.extend_from_slice(other),
        None => out.resize(out.len() + other_len, 0u8),
    }
    out.extend_from_slice(&(psk.len() as u16).to_be_bytes());
    out.extend_from_slice(psk);
    Ok(out)
}

/// Compute a 32-byte mutual PSK session authentication binder over `challenge || psk_identity`.
pub fn compute_psk_challenge_binder(psk: &[u8], psk_identity: &str, challenge: &[u8]) -> [u8; 32] {
    let mut transcript = Vec::with_capacity(challenge.len() + 2 + psk_identity.len());
    transcript.extend_from_slice(challenge);
    transcript.extend_from_slice(&(psk_identity.len().min(u16::MAX as usize) as u16).to_be_bytes());
    transcript.extend_from_slice(psk_identity.as_bytes());
    compute_tls13_psk_binder(psk, PskBinderKind::External, &transcript)
}

/// Verify a 32-byte mutual PSK session challenge binder in constant time.
pub fn verify_psk_challenge_binder(
    psk: &[u8],
    psk_identity: &str,
    challenge: &[u8],
    presented_binder: &[u8],
) -> bool {
    if presented_binder.len() != PSK_BINDER_LEN {
        return false;
    }
    let expected = compute_psk_challenge_binder(psk, psk_identity, challenge);
    bool::from(expected.ct_eq(presented_binder))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(mut mac) = HmacSha256::new_from_slice(key) {
        mac.update(data);
        out.copy_from_slice(&mac.finalize().into_bytes());
    }
    out
}
