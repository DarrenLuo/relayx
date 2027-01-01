//! KMS provider configuration, state orchestration, and redacted status/self-test views
//! backing `/api/v5/vault/kms` and `/api/v5/vault/kms/test`.

use super::{AwsKmsBackend, AwsKmsConfig, HashiCorpVaultConfig, HashiCorpVaultKms, VaultError};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Active Key Management Service backend selected for [`super::SecretVault`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KmsProvider {
    /// Local in-process `ring::aead::AES_256_GCM` keyring.
    #[default]
    Local,
    /// HashiCorp Vault Transit secrets engine (`/v1/{mount}/encrypt|decrypt/{key}`).
    Vault,
    /// AWS KMS (`TrentService.GenerateDataKey`/`Decrypt`) envelope encryption with TTL DEK cache.
    AwsKms,
}

impl KmsProvider {
    /// Return canonical snake_case provider string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Vault => "vault",
            Self::AwsKms => "aws_kms",
        }
    }
}

/// Unified KMS configuration payload accepted by [`super::SecretVault::configure_kms`] and
/// `PUT /api/v5/vault/kms`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct KmsConfig {
    /// Selected KMS backend (`"local"`, `"vault"`, or `"aws_kms"`).
    pub provider: KmsProvider,
    /// Optional compatibility alias (`"backend"`), accepted simultaneously with `provider`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<KmsProvider>,
    /// Optional local primary key ID when configuring `provider = "local"`.
    #[serde(alias = "key_id")]
    pub active_key_id: Option<String>,
    /// Optional 64-char hex or base64 32-byte master key to rotate/install on `provider = "local"`.
    pub master_key: Option<String>,
    /// HashiCorp Vault base URL (e.g., `"https://vault.internal:8200"`).
    pub vault_addr: Option<String>,
    /// HashiCorp Vault Transit mount path (default `"transit"`).
    pub vault_mount: Option<String>,
    /// HashiCorp Vault Transit key name (e.g., `"relayx"`).
    pub vault_key_name: Option<String>,
    /// Optional HashiCorp Vault Enterprise namespace (`X-Vault-Namespace`).
    pub vault_namespace: Option<String>,
    /// HashiCorp Vault auth token (`X-Vault-Token`); blank preserves the token for the same origin and namespace.
    pub vault_token: Option<String>,
    /// AWS region (e.g., `"us-east-1"`).
    pub aws_region: Option<String>,
    /// AWS KMS key ID, ARN, or alias (e.g., `"alias/relayx"`).
    pub aws_key_id: Option<String>,
    /// Optional custom AWS KMS endpoint URL (e.g., LocalStack or VPC endpoint).
    pub aws_endpoint: Option<String>,
    /// AWS IAM access key ID; blank preserves existing stored credentials.
    #[serde(alias = "aws_access_key_id")]
    pub access_key_id: Option<String>,
    /// AWS IAM secret access key; blank preserves the secret only for the same origin, region and access key.
    #[serde(alias = "aws_secret_access_key")]
    pub secret_access_key: Option<String>,
    /// Optional AWS temporary STS session token (`X-Amz-Security-Token`).
    #[serde(alias = "aws_session_token")]
    pub session_token: Option<String>,
    /// Local DEK cache TTL in seconds for AWS KMS envelope encryption (default `300`).
    #[serde(alias = "dek_cache_ttl_secs")]
    pub cache_ttl_secs: Option<u64>,
    /// Per-request HTTP timeout in milliseconds for remote KMS calls (default `5000`).
    pub timeout_ms: Option<u64>,
}

impl KmsConfig {
    /// Resolve the effective KMS provider when callers send `provider`, `backend`, or both.
    pub fn effective_provider(&self) -> KmsProvider {
        if self.provider != KmsProvider::Local {
            self.provider
        } else {
            self.backend.unwrap_or(KmsProvider::Local)
        }
    }
}

/// Secret-redacted KMS status response returned by [`super::SecretVault::kms_status`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KmsStatusView {
    /// Active provider identifier (`"local"`, `"vault"`, or `"aws_kms"`).
    pub provider: KmsProvider,
    /// Alias matching frontend `backend` field.
    pub backend: KmsProvider,
    /// Whether encryption is currently active for the selected provider.
    pub enabled: bool,
    /// Active local key ID (or remote key identifier).
    pub active_key_id: Option<String>,
    /// Alias matching frontend `key_id` field.
    pub key_id: Option<String>,
    /// Registered local key IDs available for decryption.
    pub key_ids: Vec<String>,
    /// Configured HashiCorp Vault base URL.
    pub vault_addr: Option<String>,
    /// Configured HashiCorp Vault Transit mount.
    pub vault_mount: Option<String>,
    /// Configured HashiCorp Vault Transit key name.
    pub vault_key_name: Option<String>,
    /// Optional HashiCorp Vault namespace.
    pub vault_namespace: Option<String>,
    /// `true` when a non-empty Vault token is stored (token itself is never returned).
    pub has_vault_token: bool,
    /// Configured AWS region.
    pub aws_region: Option<String>,
    /// Configured AWS KMS key ID/ARN.
    pub aws_key_id: Option<String>,
    /// Optional custom AWS KMS endpoint.
    pub aws_endpoint: Option<String>,
    /// `true` when AWS credentials are stored (secret key itself is never returned).
    pub has_aws_credentials: bool,
    /// Active AWS KMS DEK cache TTL in seconds.
    pub cache_ttl_secs: u64,
}

/// Result returned by [`super::SecretVault::self_test_kms`] (`POST /api/v5/vault/kms/test`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KmsTestResult {
    /// `true` when encrypt + decrypt roundtrip succeeded and matched the probe.
    pub ok: bool,
    /// Alias matching frontend `passed` field.
    pub passed: bool,
    /// Provider tested (`"local"`, `"vault"`, or `"aws_kms"`).
    pub provider: String,
    /// Redacted preview of the produced ciphertext on success.
    pub ciphertext: Option<String>,
    /// End-to-end roundtrip latency in milliseconds.
    pub latency_ms: u64,
    /// Alias matching frontend `roundtrip_ms` field.
    pub roundtrip_ms: u64,
    /// Error message when self-test failed.
    pub error: Option<String>,
}

impl KmsTestResult {
    pub(super) fn success(provider: KmsProvider, ms: u64, ciphertext_preview: String) -> Self {
        Self {
            ok: true,
            passed: true,
            provider: provider.as_str().to_string(),
            ciphertext: Some(ciphertext_preview),
            latency_ms: ms,
            roundtrip_ms: ms,
            error: None,
        }
    }

    pub(super) fn failure(provider: KmsProvider, ms: u64, error: String) -> Self {
        Self {
            ok: false,
            passed: false,
            provider: provider.as_str().to_string(),
            ciphertext: None,
            latency_ms: ms,
            roundtrip_ms: ms,
            error: Some(error),
        }
    }
}

#[derive(Default)]
pub(super) struct KmsState {
    pub(super) provider: KmsProvider,
    pub(super) hashicorp: Option<Arc<HashiCorpVaultKms>>,
    pub(super) aws_kms: Option<Arc<AwsKmsBackend>>,
}

impl KmsState {
    pub(super) fn has_active_external(&self) -> bool {
        match self.provider {
            KmsProvider::Local => false,
            KmsProvider::Vault => self.hashicorp.is_some(),
            KmsProvider::AwsKms => self.aws_kms.is_some(),
        }
    }

    pub(super) fn apply_config(&mut self, cfg: KmsConfig) -> Result<(), VaultError> {
        match cfg.effective_provider() {
            KmsProvider::Local => {
                self.provider = KmsProvider::Local;
                Ok(())
            }
            KmsProvider::Vault => {
                let prev = self.hashicorp.as_ref().map(|h| h.config());
                let addr = pick_non_empty(cfg.vault_addr, prev.map(|p| p.addr.clone()))
                    .ok_or_else(|| VaultError::KmsConfig("vault_addr is required".into()))?;
                let key_name = pick_non_empty(cfg.vault_key_name, prev.map(|p| p.key_name.clone()))
                    .ok_or_else(|| VaultError::KmsConfig("vault_key_name is required".into()))?;
                let mount = pick_non_empty(cfg.vault_mount, prev.map(|p| p.mount.clone()))
                    .unwrap_or_else(|| "transit".to_string());
                let namespace = cfg
                    .vault_namespace
                    .or_else(|| prev.and_then(|p| p.namespace.clone()))
                    .filter(|s| !s.trim().is_empty());
                let trusted =
                    prev.filter(|p| p.namespace == namespace && same_origin(&addr, &p.addr));
                let token = pick_non_empty(cfg.vault_token, trusted.map(|p| p.token.clone()))
                    .ok_or_else(|| VaultError::KmsConfig("vault_token is required".into()))?;
                let timeout_ms = cfg
                    .timeout_ms
                    .or_else(|| prev.map(|p| p.timeout_ms))
                    .unwrap_or(5_000);

                let backend = HashiCorpVaultKms::new(HashiCorpVaultConfig {
                    addr,
                    mount,
                    key_name,
                    token,
                    namespace,
                    timeout_ms,
                })?;
                self.hashicorp = Some(Arc::new(backend));
                self.provider = KmsProvider::Vault;
                Ok(())
            }
            KmsProvider::AwsKms => {
                let prev = self.aws_kms.as_ref().map(|a| a.config());
                let region = pick_non_empty(cfg.aws_region, prev.map(|p| p.region.clone()))
                    .ok_or_else(|| VaultError::KmsConfig("aws_region is required".into()))?;
                let key_id = pick_non_empty(cfg.aws_key_id, prev.map(|p| p.key_id.clone()))
                    .ok_or_else(|| VaultError::KmsConfig("aws_key_id is required".into()))?;
                let access_key_id =
                    pick_non_empty(cfg.access_key_id, prev.map(|p| p.access_key_id.clone()))
                        .ok_or_else(|| VaultError::KmsConfig("access_key_id is required".into()))?;
                let endpoint = cfg
                    .aws_endpoint
                    .or_else(|| prev.and_then(|p| p.endpoint.clone()))
                    .filter(|s| !s.trim().is_empty());
                let trusted = prev.filter(|p| {
                    p.region == region && p.access_key_id == access_key_id && {
                        let default_endpoint = format!("https://kms.{region}.amazonaws.com");
                        same_origin(
                            p.endpoint.as_deref().unwrap_or(&default_endpoint),
                            endpoint.as_deref().unwrap_or(&default_endpoint),
                        )
                    }
                });
                let secret_access_key = pick_non_empty(
                    cfg.secret_access_key,
                    trusted.map(|p| p.secret_access_key.clone()),
                )
                .ok_or_else(|| VaultError::KmsConfig("secret_access_key is required".into()))?;
                let session_token = cfg
                    .session_token
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| trusted.and_then(|p| p.session_token.clone()));
                let cache_ttl_secs = cfg
                    .cache_ttl_secs
                    .or_else(|| prev.map(|p| p.cache_ttl_secs))
                    .unwrap_or(300);
                let timeout_ms = cfg
                    .timeout_ms
                    .or_else(|| prev.map(|p| p.timeout_ms))
                    .unwrap_or(5_000);

                let backend = AwsKmsBackend::new(AwsKmsConfig {
                    region,
                    key_id,
                    endpoint,
                    access_key_id,
                    secret_access_key,
                    session_token,
                    cache_ttl_secs,
                    timeout_ms,
                })?;
                self.aws_kms = Some(Arc::new(backend));
                self.provider = KmsProvider::AwsKms;
                Ok(())
            }
        }
    }

    pub(super) fn status_view(
        &self,
        local_active_key_id: Option<String>,
        key_ids: Vec<String>,
    ) -> KmsStatusView {
        let hc = self.hashicorp.as_ref().map(|h| h.config());
        let aws = self.aws_kms.as_ref().map(|a| a.config());
        let enabled = match self.provider {
            KmsProvider::Local => local_active_key_id.is_some(),
            KmsProvider::Vault => hc.is_some(),
            KmsProvider::AwsKms => aws.is_some(),
        };
        let effective_key_id = match self.provider {
            KmsProvider::Local => local_active_key_id.clone(),
            KmsProvider::Vault => hc.map(|c| c.key_name.clone()),
            KmsProvider::AwsKms => aws.map(|c| c.key_id.clone()),
        };

        KmsStatusView {
            provider: self.provider,
            backend: self.provider,
            enabled,
            active_key_id: effective_key_id.clone(),
            key_id: effective_key_id,
            key_ids,
            vault_addr: hc.map(|c| c.addr.clone()),
            vault_mount: hc.map(|c| c.mount.clone()),
            vault_key_name: hc.map(|c| c.key_name.clone()),
            vault_namespace: hc.and_then(|c| c.namespace.clone()),
            has_vault_token: hc.is_some_and(|c| !c.token.is_empty()),
            aws_region: aws.map(|c| c.region.clone()),
            aws_key_id: aws.map(|c| c.key_id.clone()),
            aws_endpoint: aws.and_then(|c| c.endpoint.clone()),
            has_aws_credentials: aws
                .is_some_and(|c| !c.access_key_id.is_empty() && !c.secret_access_key.is_empty()),
            cache_ttl_secs: aws.map_or(300, |c| c.cache_ttl_secs),
        }
    }
}

fn pick_non_empty(preferred: Option<String>, fallback: Option<String>) -> Option<String> {
    preferred
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| fallback.filter(|s| !s.trim().is_empty()))
}

fn same_origin(a: &str, b: &str) -> bool {
    matches!((reqwest::Url::parse(a),reqwest::Url::parse(b)), (Ok(a), Ok(b)) if a.origin() == b.origin())
}
