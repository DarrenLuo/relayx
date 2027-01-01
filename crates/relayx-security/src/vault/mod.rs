//! Authenticated envelope encryption vault (`SecretVault`) supporting:
//! - **Local AEAD (`enc:v1:<base64>`)**: `ring::aead::AES_256_GCM` + 96-bit CSPRNG nonces,
//!   AAD context binding, multi-key rotation, and safe passthrough when unconfigured.
//! - **HashiCorp Vault Transit (`enc:vault:v1:<base64>`)**: remote Transit encrypt/decrypt API.
//! - **AWS KMS (`enc:awskms:v1:<base64>`)**: SigV4-signed `GenerateDataKey`/`Decrypt` envelope
//!   encryption with TTL DEK caching and local `AES_256_GCM` sealing.

mod aws_kms;
mod hashicorp;
mod kms;

#[cfg(test)]
mod tests;

pub use aws_kms::{AwsKmsBackend, AwsKmsConfig};
pub use hashicorp::{HashiCorpVaultConfig, HashiCorpVaultKms};
pub use kms::{KmsConfig, KmsProvider, KmsStatusView, KmsTestResult};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use kms::KmsState;
use parking_lot::RwLock;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;

/// Version prefix identifying local `AES-256-GCM` ciphertexts sealed by [`SecretVault`].
pub const VAULT_PREFIX_V1: &str = "enc:v1:";
/// Version prefix identifying HashiCorp Vault Transit ciphertexts.
pub const VAULT_TRANSIT_PREFIX_V1: &str = "enc:vault:v1:";
/// Version prefix identifying AWS KMS envelope-encrypted ciphertexts.
pub const AWS_KMS_PREFIX_V1: &str = "enc:awskms:v1:";
/// Primary environment variable holding a 32-byte master key encoded as 64-char hex or base64.
pub const MASTER_KEY_ENV: &str = "RELAYX_MASTER_KEY";
/// Legacy environment variable fallback for [`MASTER_KEY_ENV`].
pub const LEGACY_MASTER_KEY_ENV: &str = "RUST_EMQX_MASTER_KEY";
/// Optional primary environment variable specifying the active master key ID (defaults to `"default"`).
pub const MASTER_KEY_ID_ENV: &str = "RELAYX_MASTER_KEY_ID";
/// Legacy environment variable fallback for [`MASTER_KEY_ID_ENV`].
pub const LEGACY_MASTER_KEY_ID_ENV: &str = "RUST_EMQX_MASTER_KEY_ID";

const DEFAULT_KEY_ID: &str = "default";
const MAX_KEY_ID_LEN: usize = 64;
const GCM_TAG_LEN: usize = 16;

/// Errors returned by [`SecretVault`] and external KMS operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    /// Master key material failed length or encoding validation.
    #[error("invalid vault master key: {0}")]
    InvalidKey(String),
    /// Key identifier was empty or exceeded the 64-byte ASCII bound.
    #[error("invalid vault key id: {0}")]
    InvalidKeyId(String),
    /// Ciphertext was malformed, truncated, or failed base64 decoding.
    #[error("invalid vault ciphertext: {0}")]
    InvalidCiphertext(&'static str),
    /// Ciphertext referenced a key ID not registered in the keyring.
    #[error("unknown vault key id: {0}")]
    UnknownKeyId(String),
    /// AES-256-GCM sealing, opening, or CSPRNG nonce generation failed.
    #[error("vault AEAD cryptographic failure")]
    CryptoError,
    /// Attempted to decrypt a sealed ciphertext while no matching key/KMS backend is configured.
    #[error("vault is not configured; set RELAYX_MASTER_KEY or configure KMS to decrypt secrets")]
    NotConfigured,
    /// Decrypted plaintext bytes were not valid UTF-8.
    #[error("decrypted vault secret is not valid UTF-8")]
    InvalidUtf8,
    /// External KMS configuration failed validation.
    #[error("invalid KMS configuration: {0}")]
    KmsConfig(String),
    /// External KMS network request or remote service returned an error.
    #[error("external KMS error: {0}")]
    KmsBackend(String),
}

struct VaultInner {
    active_key_id: Option<String>,
    keys: HashMap<String, LessSafeKey>,
}

/// Thread-safe envelope encryption vault supporting local `AES-256-GCM`, HashiCorp Vault Transit,
/// and AWS KMS with key-id rotation, AAD context binding, and safe passthrough when unconfigured.
#[derive(Clone)]
pub struct SecretVault {
    inner: Arc<RwLock<VaultInner>>,
    kms: Arc<RwLock<KmsState>>,
    rng: SystemRandom,
}

impl fmt::Debug for SecretVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.inner.read();
        let kms_guard = self.kms.read();
        let mut key_ids: Vec<&str> = guard.keys.keys().map(String::as_str).collect();
        key_ids.sort_unstable();
        f.debug_struct("SecretVault")
            .field("provider", &kms_guard.provider)
            .field(
                "enabled",
                &(guard.active_key_id.is_some() || kms_guard.has_active_external()),
            )
            .field("active_key_id", &guard.active_key_id)
            .field("key_ids", &key_ids)
            .finish()
    }
}

impl Default for SecretVault {
    fn default() -> Self {
        Self::disabled()
    }
}

impl SecretVault {
    /// Construct an unconfigured vault operating in safe passthrough mode.
    ///
    /// - [`Self::encrypt`] returns plaintext unchanged.
    /// - [`Self::decrypt`] returns unprefixed plaintext unchanged, and rejects sealed ciphertexts
    ///   with [`VaultError::NotConfigured`] so encrypted secrets fail closed.
    pub fn disabled() -> Self {
        Self {
            inner: Arc::new(RwLock::new(VaultInner {
                active_key_id: None,
                keys: HashMap::new(),
            })),
            kms: Arc::new(RwLock::new(KmsState::default())),
            rng: SystemRandom::new(),
        }
    }

    /// Construct an enabled local vault using an explicit 32-byte master key under key ID `"default"`.
    pub fn from_master_key(key: [u8; 32]) -> Result<Self, VaultError> {
        Self::from_key_with_id(DEFAULT_KEY_ID, key)
    }

    /// Construct an enabled local vault with an explicit `key_id` and 32-byte master key.
    pub fn from_key_with_id(key_id: impl Into<String>, key: [u8; 32]) -> Result<Self, VaultError> {
        let vault = Self::disabled();
        vault.rotate_primary_key(key_id, key)?;
        Ok(vault)
    }

    /// Construct an enabled local vault from a hex (64 chars) or base64 encoded 32-byte key string.
    pub fn from_encoded_key(encoded: &str) -> Result<Self, VaultError> {
        let key = decode_master_key(encoded)?;
        Self::from_master_key(key)
    }

    /// Initialize a vault from `RELAYX_MASTER_KEY` (falling back to legacy `RUST_EMQX_MASTER_KEY`)
    /// and optional `RELAYX_MASTER_KEY_ID` (falling back to `RUST_EMQX_MASTER_KEY_ID`).
    ///
    /// Returns [`Self::disabled`] when both master-key environment variables are unset or blank.
    pub fn from_env() -> Result<Self, VaultError> {
        let Some(raw) = env_non_empty(MASTER_KEY_ENV, LEGACY_MASTER_KEY_ENV) else {
            return Ok(Self::disabled());
        };
        let key = decode_master_key(&raw)?;
        let key_id = env_non_empty(MASTER_KEY_ID_ENV, LEGACY_MASTER_KEY_ID_ENV)
            .unwrap_or_else(|| DEFAULT_KEY_ID.to_string());
        Self::from_key_with_id(key_id, key)
    }

    /// Return `true` when either a local master key or an external KMS backend is active.
    pub fn is_enabled(&self) -> bool {
        self.inner.read().active_key_id.is_some() || self.kms.read().has_active_external()
    }

    /// Return `true` when `value` carries any recognized RelayX vault/KMS ciphertext prefix.
    pub fn is_encrypted(value: &str) -> bool {
        value.starts_with(VAULT_PREFIX_V1)
            || value.starts_with(VAULT_TRANSIT_PREFIX_V1)
            || value.starts_with(AWS_KMS_PREFIX_V1)
    }

    /// Return the currently active local primary key ID, or `None` when no local key is installed.
    pub fn active_key_id(&self) -> Option<String> {
        self.inner.read().active_key_id.clone()
    }

    /// Return all registered local key IDs (sorted) available for decryption.
    pub fn key_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.inner.read().keys.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Register an additional local key without changing the active primary key.
    pub fn add_key(&self, key_id: impl Into<String>, key: [u8; 32]) -> Result<(), VaultError> {
        let key_id = validate_key_id(key_id.into())?;
        let aead_key = build_aead_key(&key)?;
        let mut guard = self.inner.write();
        guard.keys.insert(key_id.clone(), aead_key);
        if guard.active_key_id.is_none() {
            guard.active_key_id = Some(key_id);
        }
        Ok(())
    }

    /// Install a new local primary key under `key_id` while retaining prior keys for decryption.
    pub fn rotate_primary_key(
        &self,
        key_id: impl Into<String>,
        key: [u8; 32],
    ) -> Result<(), VaultError> {
        let key_id = validate_key_id(key_id.into())?;
        let aead_key = build_aead_key(&key)?;
        let mut guard = self.inner.write();
        guard.keys.insert(key_id.clone(), aead_key);
        guard.active_key_id = Some(key_id);
        Ok(())
    }

    /// Configure the active KMS provider (`Local`, `Vault`, or `AwsKms`) and return redacted status.
    ///
    /// Existing stored remote credentials (`vault_token`, `secret_access_key`) are preserved when
    /// omitted or blank in `config`.
    pub fn configure_kms(&self, config: KmsConfig) -> Result<KmsStatusView, VaultError> {
        if config.effective_provider() == KmsProvider::Local {
            if let Some(raw_key) = config
                .master_key
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                let key_bytes = decode_master_key(raw_key)?;
                let kid = config
                    .active_key_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(DEFAULT_KEY_ID);
                self.rotate_primary_key(kid, key_bytes)?;
            } else if let Some(kid) = config
                .active_key_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                let mut guard = self.inner.write();
                if guard.keys.contains_key(kid) {
                    guard.active_key_id = Some(kid.to_string());
                } else if !guard.keys.is_empty() {
                    return Err(VaultError::UnknownKeyId(kid.to_string()));
                }
            }
        }
        self.kms.write().apply_config(config)?;
        Ok(self.kms_status())
    }

    /// Return a secret-redacted [`KmsStatusView`] suitable for `GET /api/v5/vault/kms`.
    pub fn kms_status(&self) -> KmsStatusView {
        let active_key_id = self.active_key_id();
        let key_ids = self.key_ids();
        self.kms.read().status_view(active_key_id, key_ids)
    }

    /// Encrypt `plaintext` synchronously using the local `AES-256-GCM` keyring.
    ///
    /// Only a disabled vault permits plaintext passthrough. External KMS requires async I/O.
    pub fn encrypt(&self, plaintext: &str, aad: &str) -> Result<String, VaultError> {
        let guard = self.inner.read();
        if self.kms.read().has_active_external() {
            return Err(VaultError::KmsConfig(
                "external KMS requires encrypt_async".into(),
            ));
        }
        let Some(key_id) = guard.active_key_id.as_deref() else {
            return Ok(plaintext.to_string());
        };
        let Some(key) = guard.keys.get(key_id) else {
            return Err(VaultError::UnknownKeyId(key_id.to_string()));
        };

        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| VaultError::CryptoError)?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let aad_bytes = build_aad(key_id, aad);

        let mut in_out = plaintext.as_bytes().to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(&aad_bytes), &mut in_out)
            .map_err(|_| VaultError::CryptoError)?;

        let kid_bytes = key_id.as_bytes();
        let mut blob = Vec::with_capacity(1 + kid_bytes.len() + NONCE_LEN + in_out.len());
        blob.push(kid_bytes.len() as u8);
        blob.extend_from_slice(kid_bytes);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&in_out);

        Ok(format!("{VAULT_PREFIX_V1}{}", BASE64_STD.encode(&blob)))
    }

    /// Encrypt `value` synchronously only if it does not already carry an encrypted prefix.
    pub fn encrypt_if_needed(&self, value: &str, aad: &str) -> Result<String, VaultError> {
        if Self::is_encrypted(value) {
            return Ok(value.to_string());
        }
        self.encrypt(value, aad)
    }

    /// Decrypt a local `enc:v1:<base64>` ciphertext synchronously with context `aad`.
    pub fn decrypt(&self, value: &str, aad: &str) -> Result<String, VaultError> {
        if value.starts_with(VAULT_TRANSIT_PREFIX_V1) || value.starts_with(AWS_KMS_PREFIX_V1) {
            return Err(VaultError::KmsConfig(
                "external KMS ciphertexts require decrypt_async".to_string(),
            ));
        }
        let Some(b64) = value.strip_prefix(VAULT_PREFIX_V1) else {
            return Ok(value.to_string());
        };

        let guard = self.inner.read();
        if guard.active_key_id.is_none() && guard.keys.is_empty() {
            return Err(VaultError::NotConfigured);
        }

        let blob = BASE64_STD
            .decode(b64)
            .map_err(|_| VaultError::InvalidCiphertext("invalid base64"))?;
        if blob.is_empty() {
            return Err(VaultError::InvalidCiphertext("empty payload"));
        }
        let kid_len = blob[0] as usize;
        if kid_len == 0 || kid_len > MAX_KEY_ID_LEN {
            return Err(VaultError::InvalidCiphertext("invalid key id length"));
        }
        let min_len = 1 + kid_len + NONCE_LEN + GCM_TAG_LEN;
        if blob.len() < min_len {
            return Err(VaultError::InvalidCiphertext("truncated payload"));
        }

        let key_id = std::str::from_utf8(&blob[1..1 + kid_len])
            .map_err(|_| VaultError::InvalidCiphertext("non-utf8 key id"))?;
        let nonce_start = 1 + kid_len;
        let nonce_bytes: [u8; NONCE_LEN] = blob[nonce_start..nonce_start + NONCE_LEN]
            .try_into()
            .map_err(|_| VaultError::InvalidCiphertext("invalid nonce slice"))?;
        let mut ct = blob[nonce_start + NONCE_LEN..].to_vec();

        let key = guard
            .keys
            .get(key_id)
            .ok_or_else(|| VaultError::UnknownKeyId(key_id.to_string()))?;
        let aad_bytes = build_aad(key_id, aad);
        let plaintext = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad_bytes),
                &mut ct,
            )
            .map_err(|_| VaultError::CryptoError)?;

        String::from_utf8(plaintext.to_vec()).map_err(|_| VaultError::InvalidUtf8)
    }

    /// Encrypt `plaintext` asynchronously using the active KMS provider (`Local`, `Vault`, or `AwsKms`).
    pub async fn encrypt_async(&self, plaintext: &str, aad: &str) -> Result<String, VaultError> {
        let (provider, vault_client, aws_client) = {
            let guard = self.kms.read();
            (
                guard.provider,
                guard.hashicorp.clone(),
                guard.aws_kms.clone(),
            )
        };
        match provider {
            KmsProvider::Local => self.encrypt(plaintext, aad),
            KmsProvider::Vault => {
                let client = vault_client.ok_or(VaultError::NotConfigured)?;
                client.encrypt(plaintext, aad).await
            }
            KmsProvider::AwsKms => {
                let client = aws_client.ok_or(VaultError::NotConfigured)?;
                client.encrypt(plaintext, aad).await
            }
        }
    }

    /// Encrypt plaintext once using the active provider.
    pub async fn encrypt_if_needed_async(
        &self,
        value: &str,
        aad: &str,
    ) -> Result<String, VaultError> {
        if Self::is_encrypted(value) {
            return Ok(value.to_owned());
        }
        self.encrypt_async(value, aad).await
    }

    /// Encrypt matching string fields at any depth. Nested AAD uses dotted
    /// paths and array indices, for example `connector:wh_prod:headers[0].api_key`.
    pub async fn encrypt_json_fields_async(
        &self,
        obj: &mut serde_json::Value,
        fields: &[&str],
        aad_prefix: &str,
    ) -> Result<(), VaultError> {
        let enabled = self.is_enabled();
        for (value, aad) in secret_fields(obj, fields, aad_prefix) {
            let ciphertext = self.encrypt_if_needed_async(value, &aad).await?;
            // A provider may have been disabled between two fields.
            if enabled && !Self::is_encrypted(&ciphertext) {
                return Err(VaultError::NotConfigured);
            }
            *value = ciphertext;
        }
        Ok(())
    }

    /// Decrypt matching local and external ciphertexts using the original field paths.
    pub async fn decrypt_json_fields_async(
        &self,
        obj: &mut serde_json::Value,
        fields: &[&str],
        aad_prefix: &str,
    ) -> Result<(), VaultError> {
        for (value, aad) in secret_fields(obj, fields, aad_prefix) {
            if Self::is_encrypted(value) {
                *value = self.decrypt_async(value, &aad).await?;
            }
        }
        Ok(())
    }

    /// Decrypt any local or external KMS ciphertext asynchronously, routing by ciphertext prefix.
    pub async fn decrypt_async(&self, value: &str, aad: &str) -> Result<String, VaultError> {
        if value.starts_with(VAULT_TRANSIT_PREFIX_V1) {
            let client = self
                .kms
                .read()
                .hashicorp
                .clone()
                .ok_or(VaultError::NotConfigured)?;
            return client.decrypt(value, aad).await;
        }
        if value.starts_with(AWS_KMS_PREFIX_V1) {
            let client = self
                .kms
                .read()
                .aws_kms
                .clone()
                .ok_or(VaultError::NotConfigured)?;
            return client.decrypt(value, aad).await;
        }
        self.decrypt(value, aad)
    }

    /// Run a live roundtrip encrypt/decrypt self-test against the active KMS backend.
    pub async fn self_test_kms(&self) -> KmsTestResult {
        let provider = self.kms.read().provider;
        let started = Instant::now();
        let probe = "relayx-kms-self-test-probe";
        let aad = "relayx:kms:self_test";

        if provider == KmsProvider::Local && !self.is_enabled() {
            let ms = started.elapsed().as_millis() as u64;
            return KmsTestResult::failure(
                provider,
                ms,
                "local master key not configured (set RELAYX_MASTER_KEY or configure master_key)"
                    .to_string(),
            );
        }

        match self.encrypt_async(probe, aad).await {
            Ok(ct) => match self.decrypt_async(&ct, aad).await {
                Ok(plain) if plain == probe => {
                    let ms = started.elapsed().as_millis() as u64;
                    KmsTestResult::success(provider, ms, redact_ciphertext_preview(&ct))
                }
                Ok(_) => {
                    let ms = started.elapsed().as_millis() as u64;
                    KmsTestResult::failure(
                        provider,
                        ms,
                        "decrypted plaintext did not match self-test probe".to_string(),
                    )
                }
                Err(e) => {
                    let ms = started.elapsed().as_millis() as u64;
                    KmsTestResult::failure(provider, ms, e.to_string())
                }
            },
            Err(e) => {
                let ms = started.elapsed().as_millis() as u64;
                KmsTestResult::failure(provider, ms, e.to_string())
            }
        }
    }

    /// Decrypt `value` (with whichever local key sealed it) and re-seal under the active primary key.
    pub fn reencrypt(&self, value: &str, aad: &str) -> Result<String, VaultError> {
        let plain = self.decrypt(value, aad)?;
        self.encrypt(&plain, aad)
    }

    /// Encrypt named string fields in a JSON object in place (skipping already-encrypted values).
    pub fn encrypt_json_fields(
        &self,
        obj: &mut serde_json::Value,
        fields: &[&str],
        aad_prefix: &str,
    ) -> Result<(), VaultError> {
        let Some(map) = obj.as_object_mut() else {
            return Ok(());
        };
        for field in fields {
            if let Some(val) = map.get_mut(*field) {
                if let Some(s) = val.as_str() {
                    if !s.is_empty() && !Self::is_encrypted(s) {
                        let aad = format!("{aad_prefix}:{field}");
                        *val = serde_json::Value::String(self.encrypt(s, &aad)?);
                    }
                }
            }
        }
        Ok(())
    }

    /// Decrypt named `enc:v1:` string fields in a JSON object in place.
    pub fn decrypt_json_fields(
        &self,
        obj: &mut serde_json::Value,
        fields: &[&str],
        aad_prefix: &str,
    ) -> Result<(), VaultError> {
        let Some(map) = obj.as_object_mut() else {
            return Ok(());
        };
        for field in fields {
            if let Some(val) = map.get_mut(*field) {
                if let Some(s) = val.as_str() {
                    if Self::is_encrypted(s) {
                        let aad = format!("{aad_prefix}:{field}");
                        *val = serde_json::Value::String(self.decrypt(s, &aad)?);
                    }
                }
            }
        }
        Ok(())
    }
}

fn secret_fields<'a>(
    obj: &'a mut serde_json::Value,
    fields: &[&str],
    aad_prefix: &str,
) -> Vec<(&'a mut String, String)> {
    use serde_json::Value;
    let mut secrets = Vec::new();
    let mut stack = vec![(obj, format!("{aad_prefix}:"))];
    while let Some((node, path)) = stack.pop() {
        match node {
            Value::Object(map) => {
                for (key, child) in map {
                    match child {
                        Value::String(value) => {
                            if !value.is_empty() && fields.contains(&key.as_str()) {
                                secrets.push((value, format!("{path}{key}")));
                            }
                        }
                        Value::Object(_) => stack.push((child, format!("{path}{key}."))),
                        Value::Array(_) => stack.push((child, format!("{path}{key}"))),
                        _ => {}
                    }
                }
            }
            Value::Array(items) => match items.as_mut_slice() {
                [Value::String(key), Value::String(value)] => {
                    if !value.is_empty() && fields.contains(&key.as_str()) {
                        secrets.push((value, format!("{path}[1]")));
                    }
                }
                items => {
                    for (index, child) in items.iter_mut().enumerate() {
                        let suffix = if child.is_object() { "." } else { "" };
                        stack.push((child, format!("{path}[{index}]{suffix}")));
                    }
                }
            },
            _ => {}
        }
    }
    secrets
}

/// Decode a 32-byte AES-256 master key from either 64-character hex or standard base64.
pub fn decode_master_key(encoded: &str) -> Result<[u8; 32], VaultError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidKey("empty key".to_string()));
    }
    let bytes = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed).map_err(|e| VaultError::InvalidKey(e.to_string()))?
    } else {
        BASE64_STD
            .decode(trimmed)
            .map_err(|e| VaultError::InvalidKey(format!("expected 64-char hex or base64: {e}")))?
    };
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| VaultError::InvalidKey(format!("expected 32 bytes, got {}", v.len())))
}

fn validate_key_id(key_id: String) -> Result<String, VaultError> {
    let trimmed = key_id.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_KEY_ID_LEN {
        return Err(VaultError::InvalidKeyId(format!(
            "key_id length must be 1..={MAX_KEY_ID_LEN}"
        )));
    }
    if !trimmed.is_ascii() {
        return Err(VaultError::InvalidKeyId("key_id must be ASCII".to_string()));
    }
    Ok(trimmed.to_string())
}

fn build_aead_key(key: &[u8; 32]) -> Result<LessSafeKey, VaultError> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| VaultError::CryptoError)?;
    Ok(LessSafeKey::new(unbound))
}

fn build_aad(key_id: &str, context_aad: &str) -> Vec<u8> {
    let kid = key_id.as_bytes();
    let ctx = context_aad.as_bytes();
    let mut out = Vec::with_capacity(VAULT_PREFIX_V1.len() + 1 + kid.len() + 1 + ctx.len());
    out.extend_from_slice(VAULT_PREFIX_V1.as_bytes());
    out.push(kid.len() as u8);
    out.extend_from_slice(kid);
    out.push(b':');
    out.extend_from_slice(ctx);
    out
}

fn redact_ciphertext_preview(ct: &str) -> String {
    if ct.len() <= 32 {
        ct.to_string()
    } else {
        format!("{}...({}B)", &ct[..28], ct.len())
    }
}

fn env_non_empty(primary: &str, legacy: &str) -> Option<String> {
    std::env::var(primary)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var(legacy).ok().filter(|s| !s.trim().is_empty()))
}
