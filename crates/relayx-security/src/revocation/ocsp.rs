//! RFC 6960 HTTP OCSP revocation status checker backed by `x509-ocsp`, `x509-cert`, and `der`.
//!
//! Encodes SHA-256 `OCSPRequest` DER payloads, reads HTTP responses through
//! [`relayx_common::http::read_bounded_body`], parses `BasicOCSPResponse` `SingleResponse`
//! entries matching the queried serial and issuer hash, and caches results in a bounded TTL cache.

use super::crl::{normalize_serial, CertRevocationInfo, RevocationError};
use dashmap::DashMap;
use der::asn1::{Null, ObjectIdentifier, OctetString, Uint};
use der::{Decode, DecodePem, Encode};
use relayx_common::http::read_bounded_body;
use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponse, OcspResponseStatus, Request,
    TbsRequest, Version,
};

/// RFC 5912 OID `2.16.840.1.101.3.4.2.1` (`id-sha256`).
pub(crate) const OID_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
/// RFC 6960 OID `1.3.6.1.5.5.7.48.1.1` (`id-pkix-ocsp-basic`).
pub(crate) const OID_OCSP_BASIC: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");

/// Certificate revocation status reported by CRL and OCSP checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationStatus {
    /// Certificate is not revoked.
    Good,
    /// Certificate serial appears in a CRL or OCSP responder returned `revoked`.
    Revoked,
    /// Status could not be conclusively determined (responder error, timeout, or OCSP `unknown`).
    Unknown,
}

/// Configuration for the HTTP OCSP status checker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OcspConfig {
    /// Enable live HTTP OCSP status queries.
    pub enabled: bool,
    /// Static OCSP responder URL (overrides any AIA OCSP URL embedded in the peer certificate).
    pub responder_url: Option<String>,
    /// Optional issuer certificate PEM used to compute RFC 6960 `issuerKeyHash`.
    pub issuer_cert_pem: Option<String>,
    /// HTTP request timeout in milliseconds.
    pub timeout_ms: u64,
    /// Positive/negative OCSP response cache TTL in seconds.
    pub cache_ttl_secs: u64,
    /// Hard cap on cached OCSP responses.
    pub max_cache_entries: usize,
    /// Hard cap on HTTP OCSP response body size in bytes.
    pub max_response_bytes: usize,
    /// Reject certificates with [`RevocationStatus::Unknown`] when `true` (fail-closed).
    pub fail_closed: bool,
}

impl Default for OcspConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            responder_url: None,
            issuer_cert_pem: None,
            timeout_ms: 3000,
            cache_ttl_secs: 300,
            max_cache_entries: 10_000,
            max_response_bytes: 65_536,
            fail_closed: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OcspCacheKey {
    issuer_name_hash: [u8; 32],
    serial: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct CachedOcspEntry {
    status: RevocationStatus,
    expires_at_ms: u64,
}

/// HTTP OCSP client with TTL caching and bounded response reading.
pub struct OcspChecker {
    config: OcspConfig,
    http_client: reqwest::Client,
    issuer_key_hash: [u8; 32],
    cache: DashMap<OcspCacheKey, CachedOcspEntry>,
}

impl OcspChecker {
    /// Construct a new [`OcspChecker`] from `config`.
    pub fn new(config: OcspConfig) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.timeout_ms.max(100)))
            .no_proxy()
            .build()
            .unwrap_or_default();
        let issuer_key_hash = config
            .issuer_cert_pem
            .as_deref()
            .and_then(|pem| extract_issuer_key_hash_pem(pem).ok())
            .unwrap_or([0u8; 32]);
        Self {
            config,
            http_client,
            issuer_key_hash,
            cache: DashMap::new(),
        }
    }

    /// Return `true` when HTTP OCSP verification is enabled.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Borrow the underlying [`OcspConfig`].
    pub fn config(&self) -> &OcspConfig {
        &self.config
    }

    /// Return the number of entries currently stored in the OCSP TTL cache.
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// Clear all cached OCSP responses.
    pub fn clear_cache(&self) {
        self.cache.clear();
    }

    /// Query the OCSP responder (or TTL cache) for the status of `info`.
    pub async fn check_cert(&self, info: &CertRevocationInfo) -> RevocationStatus {
        if !self.config.enabled {
            return RevocationStatus::Good;
        }
        let issuer_name_hash: [u8; 32] = Sha256::digest(&info.issuer_der).into();
        let cache_key = OcspCacheKey {
            issuer_name_hash,
            serial: info.serial.clone(),
        };
        let now = now_epoch_ms();
        if let Some(entry) = self.cache.get(&cache_key) {
            if entry.expires_at_ms > now {
                return entry.status;
            }
        }

        let Some(url) = self.select_responder_url(info) else {
            return RevocationStatus::Unknown;
        };

        let req_der =
            encode_ocsp_request_der(&issuer_name_hash, &self.issuer_key_hash, &info.serial);
        if req_der.is_empty() {
            return RevocationStatus::Unknown;
        }

        match self
            .send_ocsp_request(url, &req_der, &issuer_name_hash, &info.serial)
            .await
        {
            Ok(status) => {
                self.insert_cache(cache_key, status, now);
                status
            }
            Err(err) => {
                tracing::warn!("OCSP query to {} failed: {}", url, err);
                RevocationStatus::Unknown
            }
        }
    }

    fn select_responder_url<'a>(&'a self, info: &'a CertRevocationInfo) -> Option<&'a str> {
        if let Some(configured) = self.config.responder_url.as_deref() {
            return is_safe_http_url(configured).then_some(configured);
        }
        info.ocsp_urls
            .iter()
            .map(String::as_str)
            .find(|u| is_safe_http_url(u))
    }

    async fn send_ocsp_request(
        &self,
        url: &str,
        req_der: &[u8],
        expected_issuer_name_hash: &[u8; 32],
        expected_serial: &[u8],
    ) -> Result<RevocationStatus, RevocationError> {
        let resp = self
            .http_client
            .post(url)
            .header("Content-Type", "application/ocsp-request")
            .header("Accept", "application/ocsp-response")
            .body(req_der.to_vec())
            .send()
            .await
            .map_err(|e| RevocationError::Http(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(RevocationError::Http(format!(
                "responder returned HTTP {}",
                resp.status()
            )));
        }

        let max_bytes = self.config.max_response_bytes.max(1024);
        let body = read_bounded_body(resp, max_bytes)
            .await
            .map_err(|e| RevocationError::Http(e.to_string()))?;

        parse_ocsp_response_der_for_issuer(&body, Some(expected_issuer_name_hash), expected_serial)
    }

    fn insert_cache(&self, key: OcspCacheKey, status: RevocationStatus, now_ms: u64) {
        let ttl_ms = self.config.cache_ttl_secs.saturating_mul(1000);
        if ttl_ms == 0 || self.config.max_cache_entries == 0 {
            return;
        }
        if self.cache.len() >= self.config.max_cache_entries {
            self.cache.retain(|_, v| v.expires_at_ms > now_ms);
            if self.cache.len() >= self.config.max_cache_entries {
                let victim = self.cache.iter().next().map(|e| e.key().clone());
                if let Some(victim) = victim {
                    self.cache.remove(&victim);
                }
            }
        }
        self.cache.insert(
            key,
            CachedOcspEntry {
                status,
                expires_at_ms: now_ms.saturating_add(ttl_ms),
            },
        );
    }
}

fn is_safe_http_url(raw: &str) -> bool {
    relayx_common::url::validate_http_url(raw.trim()).is_ok()
}

pub(crate) fn serial_number_from_bytes(serial: &[u8]) -> Result<SerialNumber, der::Error> {
    let norm = normalize_serial(serial);
    if let Ok(sn) = SerialNumber::new(&norm) {
        return Ok(sn);
    }
    let uint = Uint::new(&norm)?;
    let der_bytes = uint.to_der()?;
    SerialNumber::from_der(&der_bytes)
}

/// Encode an RFC 6960 DER `OCSPRequest` using SHA-256 `CertID` hashes via `x509-ocsp`.
pub fn encode_ocsp_request_der(
    issuer_name_hash: &[u8],
    issuer_key_hash: &[u8],
    serial: &[u8],
) -> Vec<u8> {
    let Ok(name_hash) = OctetString::new(issuer_name_hash) else {
        return Vec::new();
    };
    let Ok(key_hash) = OctetString::new(issuer_key_hash) else {
        return Vec::new();
    };
    let Ok(serial_number) = serial_number_from_bytes(serial) else {
        return Vec::new();
    };
    let req = OcspRequest {
        tbs_request: TbsRequest {
            version: Version::V1,
            requestor_name: None,
            request_list: vec![Request {
                req_cert: CertId {
                    hash_algorithm: AlgorithmIdentifierOwned {
                        oid: OID_SHA256,
                        parameters: Some(Null.into()),
                    },
                    issuer_name_hash: name_hash,
                    issuer_key_hash: key_hash,
                    serial_number,
                },
                single_request_extensions: None,
            }],
            request_extensions: None,
        },
        optional_signature: None,
    };
    req.to_der().unwrap_or_default()
}

/// Parse an RFC 6960 DER `OCSPResponse` and extract the [`RevocationStatus`] for `expected_serial`.
pub fn parse_ocsp_response_der(
    der: &[u8],
    expected_serial: &[u8],
) -> Result<RevocationStatus, RevocationError> {
    parse_ocsp_response_der_for_issuer(der, None, expected_serial)
}

/// Parse an RFC 6960 DER `OCSPResponse` via `x509-ocsp`, verifying both `serialNumber` and
/// (when provided) SHA-256 `issuerNameHash` in `SingleResponse.certID`.
pub fn parse_ocsp_response_der_for_issuer(
    der: &[u8],
    expected_issuer_name_hash: Option<&[u8; 32]>,
    expected_serial: &[u8],
) -> Result<RevocationStatus, RevocationError> {
    let resp = OcspResponse::from_der(der)
        .map_err(|e| RevocationError::InvalidOcspResponse(e.to_string()))?;
    if resp.response_status != OcspResponseStatus::Successful {
        return Ok(RevocationStatus::Unknown);
    }
    let resp_bytes = resp.response_bytes.ok_or_else(|| {
        RevocationError::InvalidOcspResponse(
            "successful OCSP response missing responseBytes".into(),
        )
    })?;
    if resp_bytes.response_type != OID_OCSP_BASIC {
        return Err(RevocationError::InvalidOcspResponse(
            "unsupported OCSP responseType OID".to_string(),
        ));
    }
    let basic = BasicOcspResponse::from_der(resp_bytes.response.as_bytes())
        .map_err(|e| RevocationError::InvalidOcspResponse(e.to_string()))?;

    let expected = normalize_serial(expected_serial);
    for single in &basic.tbs_response_data.responses {
        if normalize_serial(single.cert_id.serial_number.as_bytes()) != expected {
            continue;
        }
        if let Some(exp_issuer) = expected_issuer_name_hash {
            if single.cert_id.hash_algorithm.oid != OID_SHA256
                || single.cert_id.issuer_name_hash.as_bytes() != exp_issuer.as_slice()
            {
                continue;
            }
        }
        return Ok(match single.cert_status {
            CertStatus::Good(_) => RevocationStatus::Good,
            CertStatus::Revoked(_) => RevocationStatus::Revoked,
            CertStatus::Unknown(_) => RevocationStatus::Unknown,
        });
    }

    Ok(RevocationStatus::Unknown)
}

fn extract_issuer_key_hash_pem(pem: &str) -> Result<[u8; 32], RevocationError> {
    let cert = Certificate::from_pem(pem).map_err(|_| RevocationError::InvalidPem)?;
    let key_bits = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    Ok(Sha256::digest(key_bits).into())
}

#[test]
fn capacity_evicts_unexpired_ocsp_result() {
    let checker = OcspChecker::new(OcspConfig {
        max_cache_entries: 1,
        ..Default::default()
    });
    let key = |serial| OcspCacheKey {
        issuer_name_hash: [0; 32],
        serial: vec![serial],
    };
    checker.insert_cache(key(1), RevocationStatus::Good, 0);
    checker.insert_cache(key(2), RevocationStatus::Revoked, 1);
    assert_eq!(checker.cache_len(), 1);
    assert_eq!(
        checker.cache.get(&key(2)).unwrap().status,
        RevocationStatus::Revoked
    );
}
