//! AWS KMS envelope encryption backend (`TrentService.GenerateDataKey` / `TrentService.Decrypt`)
//! with real AWS SigV4 signing (`ring::hmac` + `sha2::Sha256`), local `AES-256-GCM` sealing,
//! and TTL-bounded DEK caching.
//!
//! Ciphertext wire format:
//! `enc:awskms:v1:<base64([edek_len: u16_be][edek_bytes][nonce: 12B][gcm_ciphertext + 16B tag])>`

use super::{VaultError, AWS_KMS_PREFIX_V1};
use crate::pg_auth::ensure_rustls_ring_provider;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use parking_lot::Mutex;
use relayx_common::url::validate_http_url;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_CACHED_DEKS: usize = 256;
const GCM_TAG_LEN: usize = 16;

/// Configuration for [`AwsKmsBackend`].
#[derive(Clone, Serialize, Deserialize)]
pub struct AwsKmsConfig {
    /// AWS region (e.g., `"us-east-1"`).
    pub region: String,
    /// AWS KMS key ID, ARN, or alias.
    pub key_id: String,
    /// Optional custom KMS endpoint URL (defaults to `https://kms.{region}.amazonaws.com`).
    pub endpoint: Option<String>,
    /// AWS IAM access key ID.
    pub access_key_id: String,
    /// AWS IAM secret access key.
    pub secret_access_key: String,
    /// Optional AWS STS session token (`X-Amz-Security-Token`).
    pub session_token: Option<String>,
    /// Local DEK cache TTL in seconds (`0` disables caching).
    pub cache_ttl_secs: u64,
    /// Per-request HTTP timeout in milliseconds.
    pub timeout_ms: u64,
}

impl fmt::Debug for AwsKmsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsKmsConfig")
            .field("region", &self.region)
            .field("key_id", &self.key_id)
            .field("endpoint", &self.endpoint)
            .field(
                "has_credentials",
                &(!self.access_key_id.is_empty() && !self.secret_access_key.is_empty()),
            )
            .field("cache_ttl_secs", &self.cache_ttl_secs)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

struct CachedEncryptDek {
    plaintext: [u8; 32],
    encrypted: Vec<u8>,
    expires_at: Instant,
}

struct CachedDecryptDek {
    plaintext: [u8; 32],
    expires_at: Instant,
}

#[derive(Default)]
struct DekCache {
    encrypt: HashMap<String, CachedEncryptDek>,
    decrypt: HashMap<[u8; 32], CachedDecryptDek>,
}

impl DekCache {
    fn insert_encrypt(&mut self, key: String, entry: CachedEncryptDek, now: Instant) {
        if self.encrypt.len() >= MAX_CACHED_DEKS {
            self.encrypt.retain(|_, v| v.expires_at > now);
            if self.encrypt.len() >= MAX_CACHED_DEKS {
                self.encrypt.clear();
            }
        }
        self.encrypt.insert(key, entry);
    }

    fn insert_decrypt(&mut self, key: [u8; 32], entry: CachedDecryptDek, now: Instant) {
        if self.decrypt.len() >= MAX_CACHED_DEKS {
            self.decrypt.retain(|_, v| v.expires_at > now);
            if self.decrypt.len() >= MAX_CACHED_DEKS {
                self.decrypt.clear();
            }
        }
        self.decrypt.insert(key, entry);
    }
}

/// Async AWS KMS envelope encryption client with SigV4 signing and TTL DEK caching.
pub struct AwsKmsBackend {
    config: AwsKmsConfig,
    endpoint_url: String,
    host_header: String,
    http: reqwest::Client,
    cache: Mutex<DekCache>,
    rng: SystemRandom,
}

impl AwsKmsBackend {
    /// Construct a new [`AwsKmsBackend`] after validating region, key, endpoint, and credentials.
    pub fn new(mut config: AwsKmsConfig) -> Result<Self, VaultError> {
        ensure_rustls_ring_provider();
        config.region = config.region.trim().to_string();
        config.key_id = config.key_id.trim().to_string();
        if config.region.is_empty() || config.key_id.is_empty() {
            return Err(VaultError::KmsConfig(
                "aws_region and aws_key_id must be non-empty".to_string(),
            ));
        }
        if config
            .region
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err(VaultError::KmsConfig(
                "aws_region contains invalid characters".to_string(),
            ));
        }
        if config.access_key_id.trim().is_empty() || config.secret_access_key.trim().is_empty() {
            return Err(VaultError::KmsConfig(
                "AWS access_key_id and secret_access_key are required".to_string(),
            ));
        }

        if config
            .endpoint
            .as_deref()
            .is_some_and(|e| e.bytes().any(|b| b < 0x20 || b == 0x7F))
        {
            return Err(VaultError::KmsConfig(
                "aws_endpoint must not contain control characters".to_string(),
            ));
        }
        let endpoint_url = config
            .endpoint
            .as_deref()
            .map(|e| e.trim().trim_end_matches('/').to_string())
            .filter(|e| !e.is_empty())
            .unwrap_or_else(|| format!("https://kms.{}.amazonaws.com", config.region));
        let host_header = extract_host_header(&endpoint_url)?;

        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(config.timeout_ms.max(200)))
            .no_proxy()
            .build()
            .map_err(|e| VaultError::KmsBackend(e.to_string()))?;

        Ok(Self {
            config,
            endpoint_url,
            host_header,
            http,
            cache: Mutex::new(DekCache::default()),
            rng: SystemRandom::new(),
        })
    }

    /// Borrow the underlying [`AwsKmsConfig`].
    pub fn config(&self) -> &AwsKmsConfig {
        &self.config
    }

    /// Envelope-encrypt `plaintext` using a cached or newly generated KMS DEK, returning `enc:awskms:v1:<base64>`.
    pub async fn encrypt(&self, plaintext: &str, aad: &str) -> Result<String, VaultError> {
        let (dek, edek) = self.get_or_generate_dek(aad).await?;
        let edek_len = u16::try_from(edek.len())
            .map_err(|_| VaultError::KmsBackend("AWS KMS encrypted DEK exceeds 64 KiB".into()))?;

        let unbound = UnboundKey::new(&AES_256_GCM, &dek).map_err(|_| VaultError::CryptoError)?;
        let aead_key = LessSafeKey::new(unbound);

        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| VaultError::CryptoError)?;
        let aad_bytes = build_aws_aad(&edek, aad);

        let mut in_out = plaintext.as_bytes().to_vec();
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad_bytes),
                &mut in_out,
            )
            .map_err(|_| VaultError::CryptoError)?;

        let mut blob = Vec::with_capacity(2 + edek.len() + NONCE_LEN + in_out.len());
        blob.extend_from_slice(&edek_len.to_be_bytes());
        blob.extend_from_slice(&edek);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&in_out);
        Ok(format!("{AWS_KMS_PREFIX_V1}{}", BASE64_STD.encode(&blob)))
    }

    /// Envelope-decrypt an `enc:awskms:v1:<base64>` ciphertext via AWS KMS + local `AES-256-GCM`.
    pub async fn decrypt(&self, value: &str, aad: &str) -> Result<String, VaultError> {
        let Some(b64) = value.strip_prefix(AWS_KMS_PREFIX_V1) else {
            return Err(VaultError::InvalidCiphertext(
                "expected enc:awskms:v1: prefix",
            ));
        };
        let blob = BASE64_STD
            .decode(b64)
            .map_err(|_| VaultError::InvalidCiphertext("invalid awskms base64"))?;
        if blob.len() < 2 {
            return Err(VaultError::InvalidCiphertext("truncated awskms header"));
        }
        let edek_len = u16::from_be_bytes([blob[0], blob[1]]) as usize;
        if edek_len == 0 || blob.len() < 2 + edek_len + NONCE_LEN + GCM_TAG_LEN {
            return Err(VaultError::InvalidCiphertext("truncated awskms payload"));
        }
        let edek = &blob[2..2 + edek_len];
        let nonce_start = 2 + edek_len;
        let nonce_bytes: [u8; NONCE_LEN] = blob[nonce_start..nonce_start + NONCE_LEN]
            .try_into()
            .map_err(|_| VaultError::InvalidCiphertext("invalid awskms nonce"))?;
        let mut ct = blob[nonce_start + NONCE_LEN..].to_vec();

        let dek = self.get_or_decrypt_dek(edek, aad).await?;
        let unbound = UnboundKey::new(&AES_256_GCM, &dek).map_err(|_| VaultError::CryptoError)?;
        let aead_key = LessSafeKey::new(unbound);
        let aad_bytes = build_aws_aad(edek, aad);
        let plain = aead_key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&aad_bytes),
                &mut ct,
            )
            .map_err(|_| VaultError::CryptoError)?;

        String::from_utf8(plain.to_vec()).map_err(|_| VaultError::InvalidUtf8)
    }

    async fn get_or_generate_dek(&self, aad: &str) -> Result<([u8; 32], Vec<u8>), VaultError> {
        let cache_key = format!("{}|{aad}", self.config.key_id);
        let now = Instant::now();
        if self.config.cache_ttl_secs > 0 {
            let guard = self.cache.lock();
            if let Some(entry) = guard.encrypt.get(&cache_key) {
                if entry.expires_at > now {
                    return Ok((entry.plaintext, entry.encrypted.clone()));
                }
            }
        }

        let payload = serde_json::json!({
            "KeyId": self.config.key_id,
            "KeySpec": "AES_256",
            "EncryptionContext": { "relayx_aad": aad },
        });
        let resp = self
            .kms_rpc("TrentService.GenerateDataKey", &payload)
            .await?;
        let pt_b64 = resp
            .get("Plaintext")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| VaultError::KmsBackend("AWS KMS missing Plaintext".into()))?;
        let ct_b64 = resp
            .get("CiphertextBlob")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| VaultError::KmsBackend("AWS KMS missing CiphertextBlob".into()))?;
        let pt_vec = BASE64_STD
            .decode(pt_b64)
            .map_err(|_| VaultError::KmsBackend("AWS KMS invalid Plaintext base64".into()))?;
        let dek: [u8; 32] = pt_vec
            .try_into()
            .map_err(|_| VaultError::KmsBackend("AWS KMS DEK must be 32 bytes".into()))?;
        let edek = BASE64_STD
            .decode(ct_b64)
            .map_err(|_| VaultError::KmsBackend("AWS KMS invalid CiphertextBlob base64".into()))?;

        if self.config.cache_ttl_secs > 0 {
            let expires_at = Instant::now() + Duration::from_secs(self.config.cache_ttl_secs);
            let mut guard = self.cache.lock();
            guard.insert_encrypt(
                cache_key,
                CachedEncryptDek {
                    plaintext: dek,
                    encrypted: edek.clone(),
                    expires_at,
                },
                now,
            );
            let dec_key = decrypt_cache_key(&edek, aad);
            guard.insert_decrypt(
                dec_key,
                CachedDecryptDek {
                    plaintext: dek,
                    expires_at,
                },
                now,
            );
        }

        Ok((dek, edek))
    }

    async fn get_or_decrypt_dek(&self, edek: &[u8], aad: &str) -> Result<[u8; 32], VaultError> {
        let dec_key = decrypt_cache_key(edek, aad);
        let now = Instant::now();
        if self.config.cache_ttl_secs > 0 {
            let guard = self.cache.lock();
            if let Some(entry) = guard.decrypt.get(&dec_key) {
                if entry.expires_at > now {
                    return Ok(entry.plaintext);
                }
            }
        }

        let payload = serde_json::json!({
            "CiphertextBlob": BASE64_STD.encode(edek),
            "KeyId": self.config.key_id,
            "EncryptionContext": { "relayx_aad": aad },
        });
        let resp = self.kms_rpc("TrentService.Decrypt", &payload).await?;
        let pt_b64 = resp
            .get("Plaintext")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| VaultError::KmsBackend("AWS KMS Decrypt missing Plaintext".into()))?;
        let pt_vec = BASE64_STD
            .decode(pt_b64)
            .map_err(|_| VaultError::KmsBackend("AWS KMS Decrypt invalid base64".into()))?;
        let dek: [u8; 32] = pt_vec
            .try_into()
            .map_err(|_| VaultError::KmsBackend("AWS KMS decrypted DEK must be 32 bytes".into()))?;

        if self.config.cache_ttl_secs > 0 {
            let expires_at = Instant::now() + Duration::from_secs(self.config.cache_ttl_secs);
            let mut guard = self.cache.lock();
            guard.insert_decrypt(
                dec_key,
                CachedDecryptDek {
                    plaintext: dek,
                    expires_at,
                },
                now,
            );
        }
        Ok(dek)
    }

    async fn kms_rpc(
        &self,
        target: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, VaultError> {
        let body_bytes =
            serde_json::to_vec(body).map_err(|e| VaultError::KmsBackend(e.to_string()))?;
        let (amz_date, date_stamp) = utc_amz_timestamps();
        let payload_hash = hex::encode(Sha256::digest(&body_bytes));

        let (canonical_headers, signed_headers) = match self.config.session_token.as_deref() {
            Some(tok) => (
                format!(
                    "content-type:application/x-amz-json-1.1\nhost:{}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\nx-amz-security-token:{tok}\nx-amz-target:{target}\n",
                    self.host_header
                ),
                "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target",
            ),
            None => (
                format!(
                    "content-type:application/x-amz-json-1.1\nhost:{}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\nx-amz-target:{target}\n",
                    self.host_header
                ),
                "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-target",
            ),
        };

        let canonical_request =
            format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
        let cred_scope = format!("{date_stamp}/{}/kms/aws4_request", self.config.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{cred_scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let signature = sign_sigv4(
            &self.config.secret_access_key,
            &date_stamp,
            &self.config.region,
            "kms",
            &string_to_sign,
        );
        let auth_header = format!(
            "AWS4-HMAC-SHA256 Credential={}/{cred_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.config.access_key_id
        );

        let mut req = self
            .http
            .post(&self.endpoint_url)
            .header("Content-Type", "application/x-amz-json-1.1")
            .header("X-Amz-Target", target)
            .header("X-Amz-Date", &amz_date)
            .header("X-Amz-Content-Sha256", &payload_hash)
            .header("Authorization", auth_header)
            .body(body_bytes);
        if let Some(tok) = self.config.session_token.as_deref() {
            req = req.header("X-Amz-Security-Token", tok);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| VaultError::KmsBackend(format!("AWS KMS request failed: {e}")))?;
        let status = resp.status();
        let body = relayx_common::http::read_bounded_body(resp, 1024 * 1024)
            .await
            .map_err(|e| VaultError::KmsBackend(format!("AWS KMS read failed: {e}")))?;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&body);
            return Err(VaultError::KmsBackend(format!(
                "AWS KMS HTTP {status}: {text}"
            )));
        }
        serde_json::from_slice(&body)
            .map_err(|e| VaultError::KmsBackend(format!("AWS KMS invalid JSON: {e}")))
    }
}

fn sign_sigv4(
    secret: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
    string_to_sign: &str,
) -> String {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, data).as_ref().to_vec()
}

fn build_aws_aad(edek: &[u8], context_aad: &str) -> Vec<u8> {
    let ctx = context_aad.as_bytes();
    let mut out = Vec::with_capacity(AWS_KMS_PREFIX_V1.len() + edek.len() + 1 + ctx.len());
    out.extend_from_slice(AWS_KMS_PREFIX_V1.as_bytes());
    out.extend_from_slice(edek);
    out.push(b':');
    out.extend_from_slice(ctx);
    out
}

fn decrypt_cache_key(edek: &[u8], aad: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(edek);
    h.update([0u8]);
    h.update(aad.as_bytes());
    h.finalize().into()
}

fn extract_host_header(url: &str) -> Result<String, VaultError> {
    validate_http_url(url)
        .map_err(|e| VaultError::KmsConfig(format!("invalid aws_endpoint: {e}")))?;
    let rest = if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        &url[8..]
    } else {
        &url[7..]
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return Err(VaultError::KmsConfig("aws_endpoint missing host".into()));
    }
    Ok(host.to_string())
}

#[cfg(test)]
impl AwsKmsBackend {
    pub(super) fn dek_cache_sizes(&self) -> (usize, usize) {
        let guard = self.cache.lock();
        (guard.encrypt.len(), guard.decrypt.len())
    }
}

fn utc_amz_timestamps() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (amz_date, date_stamp)
}

/// Convert days since Unix epoch (1970-01-01) to proleptic Gregorian `(year, month, day)`.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}
