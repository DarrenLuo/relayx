//! MQTT 5.0 Enhanced Authentication — SCRAM-SHA-256 State Machine (RFC 5802 / RFC 7677).
//!
//! Designed for direct integration with MQTT 5.0 `CONNECT` (Authentication Method = `"SCRAM-SHA-256"`,
//! Authentication Data = client-first-message) and `AUTH` packets (`0x18` ContinueAuthentication,
//! `0x19` ReAuthenticate, `0x00` Success).
//!
//! Delegates RFC 5802 / RFC 7677 key derivation, proof/signature math, nonce generation, and
//! username escaping to [`relayx_common::scram`].
//!
//! Includes both:
//! - [`ScramServerState`]: broker-side challenge-response state machine
//! - [`ScramClientState`]: RFC 7677 client-side state machine (for mutual server-signature verification & testing)

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use hmac::{Hmac, Mac};
use relayx_common::scram::{
    compute_client_proof, compute_server_signature, derive_scram_keys, escape_scram_username,
    generate_scram_nonce, unescape_scram_username, MAX_SCRAM_SALT_BYTES,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Standard MQTT 5.0 Enhanced Authentication method name for SCRAM-SHA-256.
pub const SCRAM_SHA_256_METHOD: &str = "SCRAM-SHA-256";
/// Default PBKDF2-HMAC-SHA256 iteration count recommended by RFC 7677.
pub const DEFAULT_SCRAM_ITERATIONS: u32 = 4096;
/// Hard upper bound on SCRAM-SHA-256 PBKDF2 iteration counts to prevent CPU DoS on client handshakes.
pub const MAX_SCRAM_ITERATIONS: u32 = relayx_common::scram::MAX_SCRAM_ITERATIONS;

/// Stored SCRAM-SHA-256 user credential (never stores plaintext password).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScramCredential {
    /// Raw per-user cryptographic salt bytes.
    pub salt: Vec<u8>,
    /// PBKDF2-HMAC-SHA256 iteration count (clamped to `4096..=MAX_SCRAM_ITERATIONS`).
    pub iterations: u32,
    /// Derived `StoredKey = SHA-256(HMAC(SaltedPassword, "Client Key"))`.
    pub stored_key: [u8; 32],
    /// Derived `ServerKey = HMAC(SaltedPassword, "Server Key")`.
    pub server_key: [u8; 32],
    /// Whether this SCRAM user holds MQTT superuser privileges.
    pub is_superuser: bool,
}

impl ScramCredential {
    /// Derive SCRAM-SHA-256 `StoredKey` and `ServerKey` from a plaintext password and salt.
    pub fn from_password(
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        is_superuser: bool,
    ) -> Self {
        let iterations = iterations.clamp(DEFAULT_SCRAM_ITERATIONS, MAX_SCRAM_ITERATIONS);
        let keys =
            derive_scram_keys(password, salt, iterations).unwrap_or_else(|_| fallback_zero_keys());
        Self {
            salt: salt.to_vec(),
            iterations,
            stored_key: keys.stored_key,
            server_key: keys.server_key,
            is_superuser,
        }
    }

    /// Derive credential with a freshly generated 16-byte random salt.
    pub fn generate(password: &[u8], iterations: u32, is_superuser: bool) -> Self {
        let mut salt = [0u8; 16];
        let _ = getrandom::getrandom(&mut salt);
        Self::from_password(password, &salt, iterations, is_superuser)
    }
}

fn fallback_zero_keys() -> relayx_common::scram::ScramDerivedKeys {
    relayx_common::scram::ScramDerivedKeys {
        salted_password: [0u8; 32],
        client_key: [0u8; 32],
        stored_key: [0u8; 32],
        server_key: [0u8; 32],
    }
}

/// Errors produced during SCRAM-SHA-256 server or client handshake steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScramError {
    /// Client or server SCRAM message violated RFC 5802 syntax or safety bounds.
    MalformedMessage(&'static str),
    /// Client requested TLS channel binding (`p=...`), which is not enabled.
    UnsupportedChannelBinding,
    /// Lookup callback did not find a stored credential for the presented username.
    UnknownUser,
    /// Handshake step was called in an invalid phase (already finished or failed).
    InvalidState,
    /// Client or server nonce did not match the expected combined nonce.
    NonceMismatch,
    /// Client proof verification failed (wrong password or tampered `AuthMessage`).
    InvalidProof,
    /// Server-final verifier signature did not match expected `ServerSignature`.
    ServerSignatureMismatch,
}

impl std::fmt::Display for ScramError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for ScramError {}

/// Output of each step in [`ScramServerState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScramStepResult {
    /// Send MQTT 5.0 `AUTH` packet with `ReasonCode::ContinueAuthentication (0x18)` and `auth_data`.
    Continue {
        /// Server-first challenge bytes to place in MQTT 5.0 `Authentication Data`.
        auth_data: Vec<u8>,
    },
    /// Authentication succeeded; send `CONNACK(Success)` (or `AUTH(Success)` on re-auth) with `server_final_data`.
    Success {
        /// Authenticated MQTT username (unescaped per RFC 5802).
        username: String,
        /// Whether the authenticated account is a superuser.
        is_superuser: bool,
        /// Server-final verifier bytes (`v=...`) for mutual authentication.
        server_final_data: Vec<u8>,
    },
    /// Authentication failed; reject with `BadUserNameOrPassword (0x86)` / `NotAuthorized (0x87)`.
    Failed(ScramError),
}

#[derive(Debug, Clone)]
enum ServerPhase {
    Initial,
    AwaitingClientFinal {
        username: String,
        gs2_header: String,
        client_first_bare: String,
        server_first: String,
        combined_nonce: String,
        credential: ScramCredential,
    },
    Authenticated {
        username: String,
        is_superuser: bool,
    },
    Failed,
}

/// Per-connection MQTT 5.0 SCRAM-SHA-256 server state machine.
#[derive(Debug, Clone)]
pub struct ScramServerState {
    phase: ServerPhase,
}

impl Default for ScramServerState {
    fn default() -> Self {
        Self::new()
    }
}

impl ScramServerState {
    /// Construct a new server state machine awaiting `client-first-message`.
    pub fn new() -> Self {
        Self {
            phase: ServerPhase::Initial,
        }
    }

    /// Return `true` after the SCRAM handshake has completed successfully.
    pub fn is_authenticated(&self) -> bool {
        matches!(self.phase, ServerPhase::Authenticated { .. })
    }

    /// Return `(username, is_superuser)` once authenticated, or `None` otherwise.
    pub fn authenticated_user(&self) -> Option<(&str, bool)> {
        match &self.phase {
            ServerPhase::Authenticated {
                username,
                is_superuser,
            } => Some((username.as_str(), *is_superuser)),
            _ => None,
        }
    }

    /// Reset state machine for MQTT 5.0 Re-Authentication (`AUTH` with `ReasonCode::ReAuthenticate 0x19`).
    pub fn reset_for_reauth(&mut self) {
        self.phase = ServerPhase::Initial;
    }

    /// Unified step handler: processes `client-first-message` on initial step and
    /// `client-final-message` on continuation step.
    pub fn step<F>(&mut self, auth_data: &[u8], lookup: F) -> ScramStepResult
    where
        F: Fn(&str) -> Option<ScramCredential>,
    {
        match self.phase {
            ServerPhase::Initial => self.handle_client_first(auth_data, lookup),
            ServerPhase::AwaitingClientFinal { .. } => self.handle_client_final(auth_data),
            ServerPhase::Authenticated { .. } | ServerPhase::Failed => {
                ScramStepResult::Failed(ScramError::InvalidState)
            }
        }
    }

    /// Step 1: Process `client-first-message` (`n,,n=<user>,r=<client_nonce>`).
    pub fn handle_client_first<F>(&mut self, data: &[u8], lookup: F) -> ScramStepResult
    where
        F: Fn(&str) -> Option<ScramCredential>,
    {
        if !matches!(self.phase, ServerPhase::Initial) {
            self.phase = ServerPhase::Failed;
            return ScramStepResult::Failed(ScramError::InvalidState);
        }
        let parsed = match parse_client_first(data) {
            Ok(p) => p,
            Err(err) => {
                self.phase = ServerPhase::Failed;
                return ScramStepResult::Failed(err);
            }
        };
        let Some(cred) = lookup(&parsed.username) else {
            self.phase = ServerPhase::Failed;
            return ScramStepResult::Failed(ScramError::UnknownUser);
        };

        let server_nonce = generate_scram_nonce();
        let combined_nonce = format!("{}{}", parsed.client_nonce, server_nonce);
        let salt_b64 = BASE64_STD.encode(&cred.salt);
        let server_first = format!("r={},s={},i={}", combined_nonce, salt_b64, cred.iterations);

        self.phase = ServerPhase::AwaitingClientFinal {
            username: parsed.username,
            gs2_header: parsed.gs2_header,
            client_first_bare: parsed.client_first_bare,
            server_first: server_first.clone(),
            combined_nonce,
            credential: cred,
        };

        ScramStepResult::Continue {
            auth_data: server_first.into_bytes(),
        }
    }

    /// Step 2: Process `client-final-message` (`c=<b64(gs2)>,r=<combined_nonce>,p=<b64(proof)>`).
    pub fn handle_client_final(&mut self, data: &[u8]) -> ScramStepResult {
        let state = std::mem::replace(&mut self.phase, ServerPhase::Failed);
        let ServerPhase::AwaitingClientFinal {
            username,
            gs2_header,
            client_first_bare,
            server_first,
            combined_nonce,
            credential,
        } = state
        else {
            return ScramStepResult::Failed(ScramError::InvalidState);
        };

        let (without_proof, client_proof) =
            match parse_client_final(data, &combined_nonce, &gs2_header) {
                Ok(v) => v,
                Err(err) => return ScramStepResult::Failed(err),
            };

        let auth_message = format!("{},{},{}", client_first_bare, server_first, without_proof);
        let Ok(mut mac) = HmacSha256::new_from_slice(&credential.stored_key) else {
            return ScramStepResult::Failed(ScramError::InvalidProof);
        };
        mac.update(auth_message.as_bytes());
        let client_sig = mac.finalize().into_bytes();
        let mut recovered_client_key = [0u8; 32];
        for i in 0..32 {
            recovered_client_key[i] = client_proof[i] ^ client_sig[i];
        }
        let computed_stored_key = Sha256::digest(recovered_client_key);
        if !bool::from(computed_stored_key.as_slice().ct_eq(&credential.stored_key)) {
            return ScramStepResult::Failed(ScramError::InvalidProof);
        }

        let server_sig = compute_server_signature(&credential.server_key, auth_message.as_bytes());
        let server_final = format!("v={}", BASE64_STD.encode(server_sig));
        self.phase = ServerPhase::Authenticated {
            username: username.clone(),
            is_superuser: credential.is_superuser,
        };

        ScramStepResult::Success {
            username,
            is_superuser: credential.is_superuser,
            server_final_data: server_final.into_bytes(),
        }
    }
}

struct ParsedClientFirst {
    username: String,
    gs2_header: String,
    client_first_bare: String,
    client_nonce: String,
}

fn parse_client_first(data: &[u8]) -> Result<ParsedClientFirst, ScramError> {
    let msg = std::str::from_utf8(data)
        .map_err(|_| ScramError::MalformedMessage("non-utf8 client-first"))?;
    let mut split = msg.splitn(3, ',');
    let cb_flag = split
        .next()
        .ok_or(ScramError::MalformedMessage("missing gs2 flag"))?;
    let authzid = split
        .next()
        .ok_or(ScramError::MalformedMessage("missing gs2 authzid"))?;
    let bare = split
        .next()
        .ok_or(ScramError::MalformedMessage("missing client-first-bare"))?;

    if cb_flag.starts_with("p=") {
        return Err(ScramError::UnsupportedChannelBinding);
    }
    if cb_flag != "n" && cb_flag != "y" {
        return Err(ScramError::MalformedMessage("invalid gs2 cb flag"));
    }

    let (mut raw_user, mut client_nonce) = (None, None);
    for part in bare.split(',') {
        if let Some(u) = part.strip_prefix("n=") {
            raw_user = Some(u);
        } else if let Some(r) = part.strip_prefix("r=") {
            client_nonce = Some(r);
        }
    }
    let (Some(raw_user), Some(client_nonce)) = (raw_user, client_nonce) else {
        return Err(ScramError::MalformedMessage("missing n= or r="));
    };
    if client_nonce.is_empty() || client_nonce.contains(',') {
        return Err(ScramError::MalformedMessage("invalid client nonce"));
    }
    let username = unescape_scram_username(raw_user)
        .map_err(|_| ScramError::MalformedMessage("invalid escaped username"))?;

    Ok(ParsedClientFirst {
        username,
        gs2_header: format!("{cb_flag},{authzid},"),
        client_first_bare: bare.to_string(),
        client_nonce: client_nonce.to_string(),
    })
}

fn parse_client_final<'a>(
    data: &'a [u8],
    combined_nonce: &str,
    gs2_header: &str,
) -> Result<(&'a str, [u8; 32]), ScramError> {
    let msg = std::str::from_utf8(data)
        .map_err(|_| ScramError::MalformedMessage("non-utf8 client-final"))?;
    let (without_proof, proof_b64) = msg
        .rsplit_once(",p=")
        .ok_or(ScramError::MalformedMessage("missing proof attribute"))?;

    let (mut c_attr, mut r_attr) = (None, None);
    for part in without_proof.split(',') {
        if let Some(c) = part.strip_prefix("c=") {
            c_attr = Some(c);
        } else if let Some(r) = part.strip_prefix("r=") {
            r_attr = Some(r);
        }
    }
    let (Some(c_val), Some(r_val)) = (c_attr, r_attr) else {
        return Err(ScramError::MalformedMessage("missing c= or r="));
    };
    if r_val != combined_nonce {
        return Err(ScramError::NonceMismatch);
    }
    let expected_c = BASE64_STD.encode(gs2_header.as_bytes());
    if c_val != expected_c {
        return Err(ScramError::MalformedMessage("channel binding mismatch"));
    }

    let decoded = BASE64_STD
        .decode(proof_b64)
        .map_err(|_| ScramError::MalformedMessage("invalid proof base64"))?;
    let proof: [u8; 32] = decoded.try_into().map_err(|_| ScramError::InvalidProof)?;
    Ok((without_proof, proof))
}

/// Client-side SCRAM-SHA-256 state machine (for mutual authentication & testing).
#[derive(Debug, Clone)]
pub struct ScramClientState {
    username: String,
    password: Vec<u8>,
    client_nonce: String,
    client_first_bare: String,
    server_signature: Option<[u8; 32]>,
}

impl ScramClientState {
    /// Construct a new SCRAM-SHA-256 client with a fresh CSPRNG nonce.
    pub fn new(username: impl Into<String>, password: impl Into<Vec<u8>>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            client_nonce: generate_scram_nonce(),
            client_first_bare: String::new(),
            server_signature: None,
        }
    }

    /// Generate the RFC 5802 `client-first-message` (`n,,n=<user>,r=<client_nonce>`).
    pub fn client_first_message(&mut self) -> Vec<u8> {
        let escaped = escape_scram_username(&self.username);
        self.client_first_bare = format!("n={},r={}", escaped, self.client_nonce);
        format!("n,,{}", self.client_first_bare).into_bytes()
    }

    /// Process `server-first-message` and produce `client-final-message` containing `ClientProof`.
    pub fn handle_server_first(&mut self, data: &[u8]) -> Result<Vec<u8>, ScramError> {
        let server_first = std::str::from_utf8(data)
            .map_err(|_| ScramError::MalformedMessage("non-utf8 server-first"))?;
        let (combined_nonce, salt, iterations) =
            parse_server_first(server_first, &self.client_nonce)?;

        let keys = derive_scram_keys(&self.password, &salt, iterations).map_err(|_| {
            ScramError::MalformedMessage("SCRAM iteration count out of safe bounds")
        })?;
        let without_proof = format!("c={},r={}", BASE64_STD.encode(b"n,,"), combined_nonce);
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, server_first, without_proof
        );

        let proof =
            compute_client_proof(&keys.client_key, &keys.stored_key, auth_message.as_bytes());
        self.server_signature = Some(compute_server_signature(
            &keys.server_key,
            auth_message.as_bytes(),
        ));

        Ok(format!("{},p={}", without_proof, BASE64_STD.encode(proof)).into_bytes())
    }

    /// Verify `server-final-message` (`v=<base64>`) against the expected `ServerSignature`.
    pub fn verify_server_final(&self, data: &[u8]) -> Result<(), ScramError> {
        let expected = self.server_signature.ok_or(ScramError::InvalidState)?;
        let msg = std::str::from_utf8(data)
            .map_err(|_| ScramError::MalformedMessage("non-utf8 server-final"))?;
        let v_b64 = msg
            .strip_prefix("v=")
            .ok_or(ScramError::MalformedMessage("missing v= attribute"))?;
        let got = BASE64_STD
            .decode(v_b64)
            .map_err(|_| ScramError::MalformedMessage("bad server signature base64"))?;
        if got.len() == expected.len() && bool::from(got.as_slice().ct_eq(&expected)) {
            Ok(())
        } else {
            Err(ScramError::ServerSignatureMismatch)
        }
    }
}

fn parse_server_first<'a>(
    server_first: &'a str,
    client_nonce: &str,
) -> Result<(&'a str, Vec<u8>, u32), ScramError> {
    let (mut nonce, mut salt_b64, mut iters) = (None, None, None);
    for part in server_first.split(',') {
        if let Some(r) = part.strip_prefix("r=") {
            nonce = Some(r);
        } else if let Some(s) = part.strip_prefix("s=") {
            salt_b64 = Some(s);
        } else if let Some(i) = part.strip_prefix("i=") {
            iters = i.parse::<u32>().ok();
        }
    }
    let (Some(combined_nonce), Some(salt_b64), Some(iterations)) = (nonce, salt_b64, iters) else {
        return Err(ScramError::MalformedMessage("incomplete server-first"));
    };
    if iterations == 0 || iterations > MAX_SCRAM_ITERATIONS {
        return Err(ScramError::MalformedMessage(
            "SCRAM iteration count out of safe bounds",
        ));
    }
    if !combined_nonce.starts_with(client_nonce) || combined_nonce.len() <= client_nonce.len() {
        return Err(ScramError::NonceMismatch);
    }
    let salt = BASE64_STD
        .decode(salt_b64)
        .map_err(|_| ScramError::MalformedMessage("bad salt base64"))?;
    if salt.is_empty() || salt.len() > MAX_SCRAM_SALT_BYTES {
        return Err(ScramError::MalformedMessage(
            "SCRAM salt length out of bounds",
        ));
    }
    Ok((combined_nonce, salt, iterations))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_scram_sha256_full_handshake_and_reauth() {
        let mut users = HashMap::new();
        users.insert(
            "alice,ops=1".to_string(),
            ScramCredential::generate(b"s3cret-scram-pw", 4096, true),
        );

        let mut client = ScramClientState::new("alice,ops=1", b"s3cret-scram-pw".to_vec());
        let mut server = ScramServerState::new();

        let c1 = client.client_first_message();
        let s1 = match server.step(&c1, |u| users.get(u).cloned()) {
            ScramStepResult::Continue { auth_data } => auth_data,
            other => panic!("expected Continue, got {:?}", other),
        };

        let c2 = client.handle_server_first(&s1).unwrap();
        let s2 = match server.step(&c2, |u| users.get(u).cloned()) {
            ScramStepResult::Success {
                username,
                is_superuser,
                server_final_data,
            } => {
                assert_eq!(username, "alice,ops=1");
                assert!(is_superuser);
                server_final_data
            }
            other => panic!("expected Success, got {:?}", other),
        };

        client.verify_server_final(&s2).unwrap();
        assert!(server.is_authenticated());

        server.reset_for_reauth();
        let mut bad_client = ScramClientState::new("alice,ops=1", b"wrong-pw".to_vec());
        let bc1 = bad_client.client_first_message();
        let bs1 = match server.step(&bc1, |u| users.get(u).cloned()) {
            ScramStepResult::Continue { auth_data } => auth_data,
            other => panic!("expected Continue, got {:?}", other),
        };
        let bc2 = bad_client.handle_server_first(&bs1).unwrap();
        assert_eq!(
            server.step(&bc2, |u| users.get(u).cloned()),
            ScramStepResult::Failed(ScramError::InvalidProof)
        );
    }

    #[test]
    fn test_scram_client_rejects_unbounded_or_zero_iterations() {
        let mut client = ScramClientState::new("alice", b"pw".to_vec());
        let c1 = client.client_first_message();
        let c1_str = std::str::from_utf8(&c1).unwrap();
        let nonce = c1_str.split("r=").nth(1).unwrap();

        let zero_msg = format!("r={}srv,s=c2FsdA==,i=0", nonce);
        assert!(matches!(
            client.handle_server_first(zero_msg.as_bytes()),
            Err(ScramError::MalformedMessage(_))
        ));

        let dos_msg = format!("r={}srv,s=c2FsdA==,i={}", nonce, u32::MAX);
        assert!(matches!(
            client.handle_server_first(dos_msg.as_bytes()),
            Err(ScramError::MalformedMessage(_))
        ));
    }
}
