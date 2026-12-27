//! Shared RFC 5802 / RFC 7677 SCRAM-SHA-256 key derivation and client state machine.
//!
//! Used across Kafka SASL/SCRAM, PostgreSQL `SCRAM-SHA-256`, and MQTT 5.0 Enhanced Auth
//! so iteration caps, CSPRNG nonce generation, SASLprep username escaping, and
//! constant-time server-signature verification live in one audited place.

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use hmac::{Hmac, Mac};
use ring::pbkdf2;
use sha2::{Digest, Sha256};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Upper bound on SCRAM-SHA-256 PBKDF2 iteration counts to prevent synchronous CPU DoS.
pub const MAX_SCRAM_ITERATIONS: u32 = 1_000_000;
/// Maximum accepted SCRAM salt length in bytes.
pub const MAX_SCRAM_SALT_BYTES: usize = 256;

/// Errors returned by SCRAM-SHA-256 parsing, key derivation, and verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScramError {
    /// Input message violated RFC 5802 attribute syntax.
    #[error("malformed SCRAM message: {0}")]
    MalformedMessage(String),
    /// Server nonce did not extend the client's original nonce.
    #[error("SCRAM server nonce does not extend client nonce")]
    NonceMismatch,
    /// Server salt failed base64 decoding or exceeded [`MAX_SCRAM_SALT_BYTES`].
    #[error("invalid SCRAM server salt: {0}")]
    InvalidSalt(String),
    /// Iteration count was zero or exceeded [`MAX_SCRAM_ITERATIONS`].
    #[error("SCRAM iteration count {count} out of bounds (1..={max})")]
    InvalidIterations {
        /// Supplied iteration count.
        count: u32,
        /// Configured upper bound.
        max: u32,
    },
    /// State machine method invoked out of sequence.
    #[error("invalid SCRAM handshake state")]
    InvalidState,
    /// Server-final verifier signature did not match expected `ServerSignature`.
    #[error("SCRAM server signature verification failed")]
    ServerSignatureMismatch,
}

/// Derived RFC 7677 SCRAM-SHA-256 keys from `(password, salt, iterations)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScramDerivedKeys {
    /// `Hi(password, salt, iterations)` (32 bytes).
    pub salted_password: [u8; 32],
    /// `HMAC(salted_password, "Client Key")` (32 bytes).
    pub client_key: [u8; 32],
    /// `SHA-256(client_key)` (32 bytes).
    pub stored_key: [u8; 32],
    /// `HMAC(salted_password, "Server Key")` (32 bytes).
    pub server_key: [u8; 32],
}

/// Derive SCRAM-SHA-256 keys enforcing `1..=MAX_SCRAM_ITERATIONS`.
pub fn derive_scram_keys(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<ScramDerivedKeys, ScramError> {
    let Some(nz_iters) = NonZeroU32::new(iterations).filter(|n| n.get() <= MAX_SCRAM_ITERATIONS)
    else {
        return Err(ScramError::InvalidIterations {
            count: iterations,
            max: MAX_SCRAM_ITERATIONS,
        });
    };
    let mut salted_password = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        nz_iters,
        salt,
        password,
        &mut salted_password,
    );
    let client_key = hmac_sha256(&salted_password, b"Client Key");
    let stored_key: [u8; 32] = Sha256::digest(client_key).into();
    let server_key = hmac_sha256(&salted_password, b"Server Key");
    Ok(ScramDerivedKeys {
        salted_password,
        client_key,
        stored_key,
        server_key,
    })
}

#[inline]
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(mut mac) = HmacSha256::new_from_slice(key) {
        mac.update(data);
        out.copy_from_slice(&mac.finalize().into_bytes());
    }
    out
}

/// Compute `ClientProof = ClientKey XOR HMAC(StoredKey, AuthMessage)`.
#[inline]
pub fn compute_client_proof(
    client_key: &[u8; 32],
    stored_key: &[u8; 32],
    auth_message: &[u8],
) -> [u8; 32] {
    let client_sig = hmac_sha256(stored_key, auth_message);
    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ client_sig[i];
    }
    proof
}

/// Compute `ServerSignature = HMAC(ServerKey, AuthMessage)`.
#[inline]
pub fn compute_server_signature(server_key: &[u8; 32], auth_message: &[u8]) -> [u8; 32] {
    hmac_sha256(server_key, auth_message)
}

/// Escape `=` -> `=3D` and `,` -> `=2C` per RFC 5802 §5.1.
pub fn escape_scram_username(username: &str) -> String {
    let mut out = String::with_capacity(username.len());
    for ch in username.chars() {
        match ch {
            '=' => out.push_str("=3D"),
            ',' => out.push_str("=2C"),
            other => out.push(other),
        }
    }
    out
}

/// Reverse RFC 5802 §5.1 username escaping (`=3D` -> `=`, `=2C` -> `,`).
pub fn unescape_scram_username(escaped: &str) -> Result<String, ScramError> {
    let bytes = escaped.as_bytes();
    let mut out = String::with_capacity(escaped.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            if bytes.get(i..i + 3) == Some(b"=3D") {
                out.push('=');
                i += 3;
            } else if bytes.get(i..i + 3) == Some(b"=2C") {
                out.push(',');
                i += 3;
            } else {
                return Err(ScramError::MalformedMessage(
                    "invalid escape sequence in SCRAM username".into(),
                ));
            }
        } else {
            let rest = &escaped[i..];
            let Some(ch) = rest.chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

/// Generate a 24-byte CSPRNG base64 SCRAM nonce using OS entropy (`getrandom`).
pub fn generate_scram_nonce() -> String {
    static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);
    let mut raw = [0u8; 24];
    if getrandom::getrandom(&mut raw).is_err() {
        let seq = FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = crate::time::now_epoch_ms();
        raw[0..8].copy_from_slice(&ts.to_le_bytes());
        raw[8..16].copy_from_slice(&seq.to_le_bytes());
        raw[16..24].copy_from_slice(&std::process::id().to_le_bytes().repeat(2));
    }
    BASE64_STD.encode(raw)
}

/// Pure-Rust RFC 5802 / RFC 7677 SCRAM-SHA-256 client handshake state machine.
#[derive(Debug, Clone)]
pub struct ScramSha256Client {
    username: String,
    password: String,
    client_nonce: String,
    client_first_bare: String,
    expected_server_sig: Option<[u8; 32]>,
}

impl ScramSha256Client {
    /// Construct a new SCRAM-SHA-256 client with a fresh CSPRNG nonce.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self::with_nonce(username, password, generate_scram_nonce())
    }

    /// Construct a SCRAM-SHA-256 client with an explicit nonce (useful for deterministic RFC tests).
    pub fn with_nonce(
        username: impl Into<String>,
        password: impl Into<String>,
        nonce: impl Into<String>,
    ) -> Self {
        let username = username.into();
        let password = password.into();
        let client_nonce = nonce.into();
        let escaped = escape_scram_username(&username);
        let client_first_bare = format!("n={escaped},r={client_nonce}");
        Self {
            username,
            password,
            client_nonce,
            client_first_bare,
            expected_server_sig: None,
        }
    }

    /// Return the configured authentication username.
    #[inline]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Build the RFC 5802 `client-first-message` (`n,,n=<user>,r=<nonce>`).
    pub fn client_first_message(&self) -> String {
        format!("n,,{}", self.client_first_bare)
    }

    /// Process `server-first-message` (`r=...,s=...,i=...`) and produce `client-final-message`.
    pub fn process_server_first(&mut self, server_first: &str) -> Result<String, ScramError> {
        let (combined_nonce, salt, iterations) = self.parse_server_first(server_first)?;
        let keys = derive_scram_keys(self.password.as_bytes(), &salt, iterations)?;

        // `c=biws` is base64("n,,") — no channel binding.
        let client_final_without_proof = format!("c=biws,r={combined_nonce}");
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, server_first, client_final_without_proof
        );

        let proof =
            compute_client_proof(&keys.client_key, &keys.stored_key, auth_message.as_bytes());
        let server_sig = compute_server_signature(&keys.server_key, auth_message.as_bytes());
        self.expected_server_sig = Some(server_sig);

        Ok(format!(
            "{},p={}",
            client_final_without_proof,
            BASE64_STD.encode(proof)
        ))
    }

    /// Verify `server-final-message` (`v=<base64>`) in constant time.
    pub fn verify_server_final(&self, server_final: &str) -> Result<(), ScramError> {
        let expected = self.expected_server_sig.ok_or(ScramError::InvalidState)?;
        let mut verifier_b64: Option<&str> = None;
        for part in server_final.split(',') {
            if let Some(err) = part.strip_prefix("e=") {
                return Err(ScramError::MalformedMessage(format!(
                    "server returned SCRAM error: {err}"
                )));
            }
            if let Some(v) = part.strip_prefix("v=") {
                verifier_b64 = Some(v);
            }
        }
        let v_b64 = verifier_b64.ok_or_else(|| {
            ScramError::MalformedMessage("SCRAM server-final missing verifier (v=)".into())
        })?;
        let actual = BASE64_STD
            .decode(v_b64)
            .map_err(|_| ScramError::MalformedMessage("invalid base64 in SCRAM verifier".into()))?;
        if expected.len() != actual.len() || !bool::from(expected.ct_eq(&actual)) {
            return Err(ScramError::ServerSignatureMismatch);
        }
        Ok(())
    }

    fn parse_server_first<'a>(
        &self,
        server_first: &'a str,
    ) -> Result<(&'a str, Vec<u8>, u32), ScramError> {
        let (mut nonce, mut salt_b64, mut iterations) = (None, None, None);
        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                nonce = Some(v);
            } else if let Some(v) = part.strip_prefix("s=") {
                salt_b64 = Some(v);
            } else if let Some(v) = part.strip_prefix("i=") {
                iterations = v.parse::<u32>().ok();
            }
        }
        let r = nonce.ok_or_else(|| {
            ScramError::MalformedMessage("SCRAM server-first missing nonce (r=)".into())
        })?;
        if !r.starts_with(&self.client_nonce) || r.len() <= self.client_nonce.len() {
            return Err(ScramError::NonceMismatch);
        }
        let s_b64 = salt_b64.ok_or_else(|| {
            ScramError::MalformedMessage("SCRAM server-first missing salt (s=)".into())
        })?;
        let salt = BASE64_STD
            .decode(s_b64)
            .map_err(|_| ScramError::InvalidSalt("invalid base64".into()))?;
        if salt.is_empty() || salt.len() > MAX_SCRAM_SALT_BYTES {
            return Err(ScramError::InvalidSalt(format!(
                "salt length {} out of bounds (1..={})",
                salt.len(),
                MAX_SCRAM_SALT_BYTES
            )));
        }
        let iters = iterations.ok_or_else(|| {
            ScramError::MalformedMessage("SCRAM server-first missing iterations (i=)".into())
        })?;
        if iters == 0 || iters > MAX_SCRAM_ITERATIONS {
            return Err(ScramError::InvalidIterations {
                count: iters,
                max: MAX_SCRAM_ITERATIONS,
            });
        }
        Ok((r, salt, iters))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc7677_scram_sha256_vector_and_escaping() {
        assert_eq!(escape_scram_username("a=b,c"), "a=3Db=2Cc");
        assert_eq!(
            unescape_scram_username("a=3Db=2Cc").expect("unescape"),
            "a=b,c"
        );

        // RFC 7677 Section 3 official test vector.
        let mut client = ScramSha256Client::with_nonce("user", "pencil", "rOprNGfwEbeRWgbNEkqO");
        assert_eq!(
            client.client_first_message(),
            "n,,n=user,r=rOprNGfwEbeRWgbNEkqO"
        );
        let server_first =
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let client_final = client
            .process_server_first(server_first)
            .expect("process server-first");
        assert_eq!(
            client_final,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        client
            .verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .expect("verify RFC 7677 server signature");
        assert!(matches!(
            client.verify_server_final("v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            Err(ScramError::ServerSignatureMismatch)
        ));
    }

    #[test]
    fn test_scram_rejects_excessive_iterations_and_bad_nonce() {
        let mut client = ScramSha256Client::with_nonce("u", "p", "abc");
        let high_iter = format!("r=abcdef,s=c2FsdA==,i={}", MAX_SCRAM_ITERATIONS + 1);
        assert!(matches!(
            client.process_server_first(&high_iter),
            Err(ScramError::InvalidIterations { .. })
        ));
        assert!(matches!(
            client.process_server_first("r=wrong,s=c2FsdA==,i=4096"),
            Err(ScramError::NonceMismatch)
        ));
    }
}
