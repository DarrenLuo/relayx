//! Stateless authenticated tokens for short-lived exchanges between replicas.
//! Callers enforce expiry and any single-use requirements after authentication.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::digest::{Context, SHA256};
use ring::rand::{SecureRandom, SystemRandom};

/// Wire format version prefix for stateless AEAD-sealed ephemeral tokens.
pub const EPHEMERAL_TOKEN_VERSION: u8 = 1;
const HEADER_LEN: usize = 1 + NONCE_LEN;

/// Derive a 32-byte AES-256-GCM key as `SHA-256(domain || 0x00 || secret)`.
///
/// Use a distinct domain for each purpose (SSO exchange, OIDC state, SAML RelayState)
/// when sharing a high-entropy cluster secret.
pub fn derive_aead_key(secret: &[u8], domain: &str) -> [u8; 32] {
    let mut hash = Context::new(&SHA256);
    hash.update(domain.as_bytes());
    hash.update(&[0]);
    hash.update(secret);
    let mut key = [0; 32];
    key.copy_from_slice(hash.finish().as_ref());
    key
}

fn aead_key(key: &[u8; 32]) -> Result<LessSafeKey, &'static str> {
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| "failed to initialize AES-256-GCM key")
}

/// Seal `plaintext` with AES-256-GCM, binding it to the additional authenticated data `aad`.
///
/// The unpadded base64url token encodes a version byte, a random 12-byte nonce,
/// the ciphertext and a 16-byte authentication tag.
pub fn seal_ephemeral_token(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<String, &'static str> {
    let mut nonce = [0; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "failed to generate token nonce")?;

    let mut wire = Vec::with_capacity(HEADER_LEN + plaintext.len() + AES_256_GCM.tag_len());
    wire.push(EPHEMERAL_TOKEN_VERSION);
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(plaintext);
    let tag = aead_key(key)?
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut wire[HEADER_LEN..],
        )
        .map_err(|_| "failed to seal token")?;
    wire.extend_from_slice(tag.as_ref());
    Ok(URL_SAFE_NO_PAD.encode(wire))
}

/// Decrypt and authenticate a token produced by [`seal_ephemeral_token`].
///
/// Returns `None` for malformed base64url, invalid length or version, mismatched
/// keys or AAD, and tampered tokens.
pub fn open_ephemeral_token(key: &[u8; 32], aad: &[u8], token: &str) -> Option<Vec<u8>> {
    let mut wire = URL_SAFE_NO_PAD.decode(token).ok()?;
    if wire.len() < HEADER_LEN + AES_256_GCM.tag_len() || wire[0] != EPHEMERAL_TOKEN_VERSION {
        return None;
    }
    let nonce = Nonce::try_assume_unique_for_key(&wire[1..HEADER_LEN]).ok()?;
    let len = aead_key(key)
        .ok()?
        .open_within(nonce, Aad::from(aad), &mut wire, HEADER_LEN..)
        .ok()?
        .len();
    wire.truncate(len);
    Some(wire)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_derivation_uses_nul_separated_domain_and_secret() {
        let key = derive_aead_key(b"secret", "oidc");
        assert_eq!(key, ring::digest::digest(&SHA256, b"oidc\0secret").as_ref());
    }

    #[test]
    fn round_trips_json_and_empty_payloads() {
        let key = derive_aead_key(b"secret", "oidc");
        let json = br#"{"nonce":"abc","exp":1800000000}"#;
        for payload in [json.as_slice(), b""] {
            let token = seal_ephemeral_token(&key, b"state", payload).unwrap();
            assert_eq!(
                open_ephemeral_token(&key, b"state", &token).unwrap(),
                payload
            );
        }
    }

    #[test]
    fn compact_relay_state_fits_saml_limit() {
        let key = derive_aead_key(b"secret", "saml");
        let mut payload = [0xff; 24];
        payload[16..].copy_from_slice(&1_800_000_000_u64.to_le_bytes());
        let token = seal_ephemeral_token(&key, b"relay", &payload).unwrap();
        assert_eq!(token.len(), 71);
        assert!(token.len() <= 80);
        let wire = URL_SAFE_NO_PAD.decode(&token).unwrap();
        assert_eq!(wire.len(), 29 + payload.len());
        assert_eq!(wire[0], 1);
        assert_eq!(
            open_ephemeral_token(&key, b"relay", &token).unwrap(),
            payload
        );
    }

    #[test]
    fn repeated_seals_use_distinct_nonces_and_ciphertexts() {
        let key = derive_aead_key(b"secret", "sso");
        let seal = || {
            let token = seal_ephemeral_token(&key, b"code", b"same payload").unwrap();
            URL_SAFE_NO_PAD.decode(token).unwrap()
        };
        let first = seal();
        let second = seal();
        assert_ne!(&first[1..13], &second[1..13]);
        assert_ne!(&first[13..first.len() - 16], &second[13..second.len() - 16]);
    }

    #[test]
    fn rejects_wrong_key_domain_or_aad() {
        let key = derive_aead_key(b"secret", "sso");
        let token = seal_ephemeral_token(&key, b"code", b"payload").unwrap();
        let other_key = derive_aead_key(b"other", "sso");
        let other_domain = derive_aead_key(b"secret", "oidc");
        assert!(open_ephemeral_token(&other_key, b"code", &token).is_none());
        assert!(open_ephemeral_token(&other_domain, b"code", &token).is_none());
        assert!(open_ephemeral_token(&key, b"state", &token).is_none());
    }

    #[test]
    fn rejects_malformed_truncated_or_modified_tokens() {
        let key = derive_aead_key(b"secret", "sso");
        let token = seal_ephemeral_token(&key, b"code", b"payload").unwrap();
        let wire = URL_SAFE_NO_PAD.decode(token).unwrap();
        assert!(open_ephemeral_token(&key, b"code", "!invalid!").is_none());
        // Exercise every byte of the version, nonce, ciphertext and tag.
        for i in 0..wire.len() {
            let truncated = URL_SAFE_NO_PAD.encode(&wire[..i]);
            assert!(open_ephemeral_token(&key, b"code", &truncated).is_none());
            let mut modified = wire.clone();
            modified[i] ^= 1;
            let tampered = URL_SAFE_NO_PAD.encode(modified);
            assert!(open_ephemeral_token(&key, b"code", &tampered).is_none());
        }
    }
}
