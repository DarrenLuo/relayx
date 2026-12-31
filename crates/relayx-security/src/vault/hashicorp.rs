//! HashiCorp Vault Transit secrets engine client (`/v1/{mount}/encrypt|decrypt/{key}`).
//!
//! Binds the caller's AAD context inside the Transit plaintext envelope so AAD mismatches
//! are rejected even on standard non-derived Vault Transit keys, and seals outputs with the
//! versioned `enc:vault:v1:<base64>` prefix.

use super::{VaultError, VAULT_TRANSIT_PREFIX_V1};
use crate::pg_auth::ensure_rustls_ring_provider;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use relayx_common::url::validate_http_url;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;
use subtle::ConstantTimeEq;

/// Configuration for [`HashiCorpVaultKms`].
#[derive(Clone, Serialize, Deserialize)]
pub struct HashiCorpVaultConfig {
    /// Vault server base URL (e.g., `"https://vault.internal:8200"`).
    pub addr: String,
    /// Transit secrets engine mount path (default `"transit"`).
    pub mount: String,
    /// Transit encryption key name (e.g., `"relayx"`).
    pub key_name: String,
    /// Vault authentication token sent via `X-Vault-Token`.
    pub token: String,
    /// Optional Vault Enterprise namespace sent via `X-Vault-Namespace`.
    pub namespace: Option<String>,
    /// Per-request HTTP timeout in milliseconds.
    pub timeout_ms: u64,
}

impl fmt::Debug for HashiCorpVaultConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashiCorpVaultConfig")
            .field("addr", &self.addr)
            .field("mount", &self.mount)
            .field("key_name", &self.key_name)
            .field("namespace", &self.namespace)
            .field("has_token", &(!self.token.is_empty()))
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct TransitEnvelope<'a> {
    aad: &'a str,
    pt: &'a str,
}

#[derive(Deserialize)]
struct TransitEnvelopeOwned {
    aad: String,
    pt: String,
}

/// Async client talking to HashiCorp Vault Transit HTTP API (`POST /v1/{mount}/encrypt|decrypt/{key}`).
pub struct HashiCorpVaultKms {
    config: HashiCorpVaultConfig,
    http: reqwest::Client,
}

impl HashiCorpVaultKms {
    /// Construct a new [`HashiCorpVaultKms`] backend after validating config parameters.
    pub fn new(mut config: HashiCorpVaultConfig) -> Result<Self, VaultError> {
        ensure_rustls_ring_provider();
        if config.addr.bytes().any(|b| b < 0x20 || b == 0x7F)
            || config.mount.bytes().any(|b| b < 0x20 || b == 0x7F)
            || config.key_name.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return Err(VaultError::KmsConfig(
                "vault_addr, vault_mount, and vault_key_name must not contain control characters"
                    .to_string(),
            ));
        }
        config.addr = config.addr.trim().trim_end_matches('/').to_string();
        config.mount = config.mount.trim().trim_matches('/').to_string();
        config.key_name = config.key_name.trim().trim_matches('/').to_string();
        validate_http_url(&config.addr)
            .map_err(|e| VaultError::KmsConfig(format!("invalid vault_addr: {e}")))?;
        if config.addr.contains('?') || config.addr.contains('#') {
            return Err(VaultError::KmsConfig(
                "vault_addr must not contain query or fragment components".to_string(),
            ));
        }
        validate_vault_path(&config.mount, "vault_mount", true)?;
        validate_vault_path(&config.key_name, "vault_key_name", false)?;
        if config.token.trim().is_empty() {
            return Err(VaultError::KmsConfig(
                "vault token must be non-empty".to_string(),
            ));
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(config.timeout_ms.max(200)))
            .no_proxy()
            .build()
            .map_err(|e| VaultError::KmsBackend(e.to_string()))?;
        Ok(Self { config, http })
    }

    /// Borrow the underlying [`HashiCorpVaultConfig`].
    pub fn config(&self) -> &HashiCorpVaultConfig {
        &self.config
    }

    /// Encrypt `plaintext` via `POST /v1/{mount}/encrypt/{key}`, returning `enc:vault:v1:<base64>`.
    pub async fn encrypt(&self, plaintext: &str, aad: &str) -> Result<String, VaultError> {
        let envelope = serde_json::to_vec(&TransitEnvelope { aad, pt: plaintext })
            .map_err(|_| VaultError::CryptoError)?;
        let url = format!(
            "{}/v1/{}/encrypt/{}",
            self.config.addr, self.config.mount, self.config.key_name
        );
        let body = serde_json::json!({
            "plaintext": BASE64_STD.encode(&envelope),
        });
        let resp_json = self.post_transit(&url, &body).await?;
        let vault_ct = resp_json
            .get("data")
            .and_then(|d| d.get("ciphertext"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                VaultError::KmsBackend(
                    "Vault Transit encrypt response missing data.ciphertext".into(),
                )
            })?;
        Ok(format!(
            "{VAULT_TRANSIT_PREFIX_V1}{}",
            BASE64_STD.encode(vault_ct.as_bytes())
        ))
    }

    /// Decrypt an `enc:vault:v1:<base64>` ciphertext via `POST /v1/{mount}/decrypt/{key}` and verify AAD.
    pub async fn decrypt(&self, value: &str, aad: &str) -> Result<String, VaultError> {
        let Some(b64_ct) = value.strip_prefix(VAULT_TRANSIT_PREFIX_V1) else {
            return Err(VaultError::InvalidCiphertext(
                "expected enc:vault:v1: prefix",
            ));
        };
        let raw_ct = BASE64_STD
            .decode(b64_ct)
            .map_err(|_| VaultError::InvalidCiphertext("invalid vault ciphertext base64"))?;
        let vault_ct = String::from_utf8(raw_ct)
            .map_err(|_| VaultError::InvalidCiphertext("non-utf8 vault ciphertext"))?;

        let url = format!(
            "{}/v1/{}/decrypt/{}",
            self.config.addr, self.config.mount, self.config.key_name
        );
        let body = serde_json::json!({ "ciphertext": vault_ct });
        let resp_json = self.post_transit(&url, &body).await?;
        let pt_b64 = resp_json
            .get("data")
            .and_then(|d| d.get("plaintext"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                VaultError::KmsBackend(
                    "Vault Transit decrypt response missing data.plaintext".into(),
                )
            })?;
        let raw_envelope = BASE64_STD
            .decode(pt_b64)
            .map_err(|_| VaultError::InvalidCiphertext("invalid transit plaintext base64"))?;
        let envelope: TransitEnvelopeOwned = serde_json::from_slice(&raw_envelope)
            .map_err(|_| VaultError::InvalidCiphertext("corrupted transit envelope"))?;

        if envelope.aad.len() != aad.len()
            || !bool::from(envelope.aad.as_bytes().ct_eq(aad.as_bytes()))
        {
            return Err(VaultError::CryptoError);
        }
        Ok(envelope.pt)
    }

    async fn post_transit(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, VaultError> {
        let mut req = self
            .http
            .post(url)
            .header("X-Vault-Token", &self.config.token)
            .json(body);
        if let Some(ns) = self.config.namespace.as_deref() {
            req = req.header("X-Vault-Namespace", ns);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| VaultError::KmsBackend(format!("Vault Transit request failed: {e}")))?;
        let status = resp.status();
        let body = relayx_common::http::read_bounded_body(resp, 1024 * 1024)
            .await
            .map_err(|e| VaultError::KmsBackend(format!("Vault Transit read failed: {e}")))?;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&body);
            return Err(VaultError::KmsBackend(format!(
                "Vault Transit HTTP {status}: {text}"
            )));
        }
        serde_json::from_slice(&body)
            .map_err(|e| VaultError::KmsBackend(format!("Vault Transit invalid JSON: {e}")))
    }
}

fn validate_vault_path(value: &str, field: &str, allow_slash: bool) -> Result<(), VaultError> {
    if value.is_empty() {
        return Err(VaultError::KmsConfig(format!("{field} must be non-empty")));
    }
    if value.contains("..")
        || value
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'?' | b'#' | b'\\' | b'%'))
    {
        return Err(VaultError::KmsConfig(format!(
            "{field} contains forbidden path or control characters"
        )));
    }
    if !allow_slash && value.contains('/') {
        return Err(VaultError::KmsConfig(format!(
            "{field} must be a single path segment without '/'"
        )));
    }
    if value
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(VaultError::KmsConfig(format!(
            "{field} contains invalid path segment"
        )));
    }
    Ok(())
}
