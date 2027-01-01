//! RFC 6960 HTTP OCSP revocation status checker backed by `x509-ocsp`, `x509-cert`, and `der`.
//!
//! Encodes SHA-256 `OCSPRequest` DER payloads, reads HTTP responses through
//! [`relayx_common::http::read_bounded_body`], parses `BasicOCSPResponse` `SingleResponse`
//! entries matching the queried serial and issuer hash, and caches results in a bounded TTL cache.

use super::crl::{normalize_serial, CertRevocationInfo, RevocationError};
use super::signature::{parse_issuers, signed_payload, verify_signature, ParsedIssuerCert};
use dashmap::DashMap;
use der::asn1::{Null, ObjectIdentifier, OctetString, Uint};
use der::{asn1::AnyRef, Decode, Encode, Reader, SliceReader};
use relayx_common::http::read_bounded_body;
use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use x509_cert::ext::pkix::ExtendedKeyUsage;
use x509_ocsp::{ResponderId, SingleResponse};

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
    issuers: HashMap<Vec<u8>, ParsedIssuerCert>,
    cache: DashMap<OcspCacheKey, CachedOcspEntry>,
}

impl OcspChecker {
    /// Construct a new [`OcspChecker`] from `config`.
    pub fn new(config: OcspConfig) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.timeout_ms.max(100)))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("build OCSP client");
        let issuers = match config.issuer_cert_pem.as_deref() {
            Some(pem) => parse_issuers(pem).unwrap_or_else(|error| {
                tracing::warn!(%error, "invalid OCSP issuer bundle");
                HashMap::new()
            }),
            None => HashMap::new(),
        };
        Self {
            config,
            http_client,
            issuers,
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
        let Some(issuer) = self.issuers.get(&info.issuer_der) else {
            return RevocationStatus::Unknown;
        };
        let issuer_name_hash = issuer.name_sha256;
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

        let req_der = encode_ocsp_request_der(&issuer_name_hash, &issuer.key_sha256, &info.serial);
        if req_der.is_empty() {
            return RevocationStatus::Unknown;
        }

        match self
            .send_ocsp_request(url, &req_der, issuer, &info.serial)
            .await
        {
            Ok(status) => {
                self.insert_cache(cache_key, status, now_epoch_ms());
                status.status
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
        issuer: &ParsedIssuerCert,
        expected_serial: &[u8],
    ) -> Result<VerifiedOcspStatus, RevocationError> {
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

        verify_response(
            &body,
            std::iter::once(issuer),
            expected_serial,
            now_epoch_ms(),
        )
    }

    fn insert_cache(&self, key: OcspCacheKey, verified: VerifiedOcspStatus, now_ms: u64) {
        let ttl_ms = self.config.cache_ttl_secs.saturating_mul(1000);
        let expires_at_ms = now_ms
            .saturating_add(ttl_ms)
            .min(verified.next_update_ms.unwrap_or(u64::MAX));
        if expires_at_ms <= now_ms || self.config.max_cache_entries == 0 {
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
                status: verified.status,
                expires_at_ms,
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

/// Decode without authenticating the signer. Use [verify_ocsp_response_der] for trust decisions.
/// Extract the [`RevocationStatus`] for `expected_serial`.
pub fn parse_ocsp_response_der(
    der: &[u8],
    expected_serial: &[u8],
) -> Result<RevocationStatus, RevocationError> {
    parse_ocsp_response_der_for_issuer(der, None, expected_serial)
}

/// Parse an RFC 6960 DER `OCSPResponse` via `x509-ocsp`, verifying both `serialNumber` and
/// (when provided) the SHA-256 issuer name hash. This parser does not authenticate the signature.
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

const MAX_CLOCK_SKEW_MS: u64 = 300_000;
const MAX_RESPONSE_AGE_MS: u64 = 24 * 60 * 60 * 1000;
const OID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");

/// A signed, issuer-bound and fresh RFC 6960 status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedOcspStatus {
    /// Decision reported by the authorized responder.
    pub status: RevocationStatus,
    /// Responder's refresh deadline in Unix milliseconds, when supplied.
    pub next_update_ms: Option<u64>,
}

/// Authenticate an OCSP response for the given serial against a trusted issuer PEM bundle.
/// Responses without a next update are accepted for at most 24 hours after this update.
pub fn verify_ocsp_response_der(
    der: &[u8],
    issuer_cert_pem: &str,
    expected_serial: &[u8],
    now_ms: u64,
) -> Result<VerifiedOcspStatus, RevocationError> {
    let issuers = parse_issuers(issuer_cert_pem)?;
    verify_response(der, issuers.values(), expected_serial, now_ms)
}

fn invalid(reason: &str) -> RevocationError {
    RevocationError::InvalidOcspResponse(reason.into())
}

fn verify_response<'a>(
    der: &[u8],
    issuers: impl Iterator<Item = &'a ParsedIssuerCert>,
    expected_serial: &[u8],
    now_ms: u64,
) -> Result<VerifiedOcspStatus, RevocationError> {
    let response = OcspResponse::from_der(der)?;
    if response.response_status != OcspResponseStatus::Successful {
        return Err(invalid("unsuccessful responder status"));
    }
    let bytes = response
        .response_bytes
        .filter(|resp| resp.response_type == OID_OCSP_BASIC)
        .ok_or_else(|| invalid("missing basic response"))?;
    let raw = bytes.response.as_bytes();
    let basic = BasicOcspResponse::from_der(raw)?;
    let expected = normalize_serial(expected_serial);
    for issuer in issuers {
        let mut matches = basic.tbs_response_data.responses.iter().filter(|single| {
            let id = &single.cert_id;
            if normalize_serial(id.serial_number.as_bytes()) != expected {
                return false;
            }
            let (name, key): (&[u8], &[u8]) = match id.hash_algorithm.oid {
                OID_SHA256 => (&issuer.name_sha256, &issuer.key_sha256),
                OID_SHA1 => (&issuer.name_sha1, &issuer.key_sha1),
                _ => return false,
            };
            id.issuer_name_hash.as_bytes() == name && id.issuer_key_hash.as_bytes() == key
        });
        let Some(single) = matches.next() else {
            continue;
        };
        if matches.next().is_some() {
            return Err(invalid("ambiguous certificate status"));
        }
        authenticate_responder(&basic, raw, issuer, now_ms)?;
        return fresh_status(single, now_ms);
    }
    Err(invalid("no matching serial and issuer hashes"))
}

fn fresh_status(single: &SingleResponse, now: u64) -> Result<VerifiedOcspStatus, RevocationError> {
    let this = single.this_update.0.to_unix_duration().as_secs() * 1000;
    let next = single
        .next_update
        .map(|t| t.0.to_unix_duration().as_secs() * 1000);
    if this > now.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(invalid("future thisUpdate"));
    }
    match next {
        Some(end) if end < this || now > end.saturating_add(MAX_CLOCK_SKEW_MS) => {
            return Err(invalid("invalid or expired nextUpdate"))
        }
        None if now > this.saturating_add(MAX_RESPONSE_AGE_MS) => {
            return Err(invalid("response too old"))
        }
        _ => {}
    }
    let status = match single.cert_status {
        CertStatus::Good(_) => RevocationStatus::Good,
        CertStatus::Revoked(_) => RevocationStatus::Revoked,
        CertStatus::Unknown(_) => RevocationStatus::Unknown,
    };
    Ok(VerifiedOcspStatus {
        status,
        next_update_ms: next,
    })
}

fn matches_id(id: &ResponderId, signer: &ParsedIssuerCert) -> der::Result<bool> {
    Ok(match id {
        ResponderId::ByName(name) => name.to_der()? == signer.subject_der,
        ResponderId::ByKey(hash) => hash.as_bytes() == signer.key_sha1,
    })
}

fn authenticate_responder(
    basic: &BasicOcspResponse,
    raw: &[u8],
    issuer: &ParsedIssuerCert,
    now: u64,
) -> Result<(), RevocationError> {
    let id = &basic.tbs_response_data.responder_id;
    let tbs = signed_payload(raw)?;
    let sig = basic
        .signature
        .as_bytes()
        .ok_or_else(|| invalid("unaligned signature"))?;
    let verify =
        |signer: &ParsedIssuerCert| verify_signature(signer, &basic.signature_algorithm, tbs, sig);
    if matches_id(id, issuer)? && verify(issuer).is_ok() {
        return Ok(());
    }
    let certs = basic
        .certs
        .as_deref()
        .ok_or_else(|| invalid("no authorized responder"))?;
    let mut originals = raw_responder_certs(raw)?;
    for cert in certs {
        let cert_raw = originals.tlv_bytes()?;
        let signer = ParsedIssuerCert::from_cert(cert)?;
        if matches_id(id, &signer)?
            && authorized_delegate(cert, cert_raw, issuer, now)?
            && verify(&signer).is_ok()
        {
            return Ok(());
        }
    }
    Err(invalid("responder signature or delegation invalid"))
}

// Skip the three already-decoded BasicOCSPResponse fields to the explicit
// certificate sequence. Preserve the exact bytes covered by each CA signature.
fn raw_responder_certs(raw: &[u8]) -> der::Result<SliceReader<'_>> {
    let mut outer = SliceReader::new(AnyRef::from_der(raw)?.value())?;
    outer.tlv_bytes()?;
    outer.tlv_bytes()?;
    outer.tlv_bytes()?;
    let explicit = outer.decode::<AnyRef<'_>>()?;
    SliceReader::new(AnyRef::from_der(explicit.value())?.value())
}

fn authorized_delegate(
    cert: &Certificate,
    raw: &[u8],
    issuer: &ParsedIssuerCert,
    now: u64,
) -> Result<bool, RevocationError> {
    let tbs = &cert.tbs_certificate;
    let validity = &tbs.validity;
    if tbs.issuer.to_der()? != issuer.subject_der
        || tbs.signature != cert.signature_algorithm
        || now < validity.not_before.to_unix_duration().as_secs() * 1000
        || now > validity.not_after.to_unix_duration().as_secs() * 1000
        || !tbs
            .get::<ExtendedKeyUsage>()?
            .is_some_and(|(_, eku)| eku.0.contains(&OCSP_SIGNING))
    {
        return Ok(false);
    }
    let sig = cert
        .signature
        .as_bytes()
        .ok_or_else(|| invalid("unaligned delegate signature"))?;
    Ok(verify_signature(issuer, &cert.signature_algorithm, signed_payload(raw)?, sig).is_ok())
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
    let good = VerifiedOcspStatus {
        status: RevocationStatus::Good,
        next_update_ms: Some(100),
    };
    checker.insert_cache(key(1), good, 100);
    assert_eq!(checker.cache_len(), 0);
    checker.insert_cache(key(1), good, 0);
    assert_eq!(checker.cache.get(&key(1)).unwrap().expires_at_ms, 100);
    checker.insert_cache(
        key(2),
        VerifiedOcspStatus {
            status: RevocationStatus::Revoked,
            next_update_ms: None,
        },
        1,
    );
    assert_eq!(checker.cache_len(), 1);
    assert_eq!(
        checker.cache.get(&key(2)).unwrap().status,
        RevocationStatus::Revoked
    );
}
