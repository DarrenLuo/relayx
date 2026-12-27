//! X.509 DER certificate serial/AIA extractor and RFC 5280 CRL parser/cache
//! backed by `x509-parser` and `x509-cert`.

use parking_lot::RwLock;
use relayx_common::time::now_epoch_ms;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use thiserror::Error;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::{parse_x509_certificate, parse_x509_crl};

/// Errors returned by CRL parsing, certificate DER extraction, and OCSP decoding.
#[derive(Debug, Error)]
pub enum RevocationError {
    /// PEM armor or base64 content was missing or malformed.
    #[error("invalid PEM encoding")]
    InvalidPem,
    /// ASN.1 DER structure was truncated, mistagged, or malformed.
    #[error("invalid ASN.1 DER: {0}")]
    InvalidDer(&'static str),
    /// Filesystem I/O error when loading a CRL file.
    #[error("revocation I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// HTTP transport or bounded body failure during an OCSP lookup.
    #[error("OCSP HTTP error: {0}")]
    Http(String),
    /// OCSP response payload was invalid or did not match the requested serial.
    #[error("invalid OCSP response: {0}")]
    InvalidOcspResponse(String),
}

/// Extracted certificate metadata required for CRL and OCSP revocation checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertRevocationInfo {
    /// Canonical positive big-endian certificate serial number (leading zero padding removed).
    pub serial: Vec<u8>,
    /// Raw DER TLV bytes of the certificate's `issuer Name` (`SEQUENCE`).
    pub issuer_der: Vec<u8>,
    /// Optional OCSP responder URIs advertised in the Authority Information Access extension.
    pub ocsp_urls: Vec<String>,
}

/// Parsed RFC 5280 Certificate Revocation List.
#[derive(Debug, Clone, Default)]
pub struct ParsedCrl {
    /// Canonical revoked certificate serial numbers.
    pub revoked_serials: HashSet<Vec<u8>>,
}

/// Normalize an ASN.1 `INTEGER` serial number by removing leading `0x00` sign-padding octets.
pub fn normalize_serial(bytes: &[u8]) -> Vec<u8> {
    let trimmed = bytes
        .iter()
        .position(|&b| b != 0)
        .map_or(&[0u8][..], |i| &bytes[i..]);
    trimmed.to_vec()
}

/// Extract the canonical serial number from a DER-encoded X.509 certificate.
pub fn extract_cert_serial_der(der: &[u8]) -> Result<Vec<u8>, RevocationError> {
    Ok(extract_cert_revocation_info_der(der)?.serial)
}

/// Extract canonical serial, raw issuer Name DER, and AIA OCSP URIs from a DER X.509 certificate.
pub fn extract_cert_revocation_info_der(der: &[u8]) -> Result<CertRevocationInfo, RevocationError> {
    let (_, cert) = parse_x509_certificate(der)
        .map_err(|_| RevocationError::InvalidDer("malformed X.509 certificate"))?;

    let raw_serial = cert.raw_serial();
    if raw_serial.is_empty() {
        return Err(RevocationError::InvalidDer("empty certificate serial"));
    }
    let serial = normalize_serial(raw_serial);
    let issuer_der = cert.issuer().as_raw().to_vec();

    let mut ocsp_urls = Vec::new();
    for ext in cert.iter_extensions() {
        if let ParsedExtension::AuthorityInfoAccess(aia) = ext.parsed_extension() {
            for desc in &aia.accessdescs {
                if desc.access_method == OID_PKIX_ACCESS_DESCRIPTOR_OCSP {
                    if let GeneralName::URI(uri) = desc.access_location {
                        ocsp_urls.push(uri.to_string());
                    }
                }
            }
        }
    }

    Ok(CertRevocationInfo {
        serial,
        issuer_der,
        ocsp_urls,
    })
}

/// Parse a DER-encoded RFC 5280 X.509 CRL into a [`ParsedCrl`].
pub fn parse_crl_der(der: &[u8]) -> Result<ParsedCrl, RevocationError> {
    let (_, crl) =
        parse_x509_crl(der).map_err(|_| RevocationError::InvalidDer("malformed X.509 CRL"))?;

    let mut revoked_serials = HashSet::new();
    for entry in crl.iter_revoked_certificates() {
        if !entry.raw_serial().is_empty() {
            revoked_serials.insert(normalize_serial(entry.raw_serial()));
        }
    }
    Ok(ParsedCrl { revoked_serials })
}

/// Parse a PEM-encoded RFC 5280 X.509 CRL (`-----BEGIN X509 CRL-----`).
pub fn parse_crl_pem(pem: &str) -> Result<ParsedCrl, RevocationError> {
    let (_, block) = parse_x509_pem(pem.as_bytes()).map_err(|_| RevocationError::InvalidPem)?;
    if block.label != "X509 CRL" {
        return Err(RevocationError::InvalidPem);
    }
    parse_crl_der(&block.contents)
}

/// Auto-detect PEM or DER CRL bytes and parse them into a [`ParsedCrl`].
pub fn parse_crl_auto(data: &[u8]) -> Result<ParsedCrl, RevocationError> {
    if let Ok(text) = std::str::from_utf8(data) {
        if text.contains("-----BEGIN X509 CRL-----") {
            return parse_crl_pem(text);
        }
    }
    parse_crl_der(data)
}

/// Thread-safe O(1) CRL revoked-serial cache with live reload support.
pub struct CrlCache {
    has_revoked: AtomicBool,
    revoked: RwLock<HashSet<Vec<u8>>>,
    crl_path: RwLock<Option<PathBuf>>,
    last_loaded_ms: AtomicU64,
}

impl Default for CrlCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CrlCache {
    /// Create an empty CRL cache.
    pub fn new() -> Self {
        Self {
            has_revoked: AtomicBool::new(false),
            revoked: RwLock::new(HashSet::new()),
            crl_path: RwLock::new(None),
            last_loaded_ms: AtomicU64::new(0),
        }
    }

    /// Configure the filesystem path used by [`CrlCache::reload`].
    pub fn set_path(&self, path: PathBuf) {
        *self.crl_path.write() = Some(path);
    }

    /// Replace the cached revoked serial set from DER CRL bytes.
    pub fn load_der(&self, der: &[u8]) -> Result<usize, RevocationError> {
        let parsed = parse_crl_der(der)?;
        Ok(self.replace_set(parsed.revoked_serials))
    }

    /// Replace the cached revoked serial set from PEM CRL text.
    pub fn load_pem(&self, pem: &str) -> Result<usize, RevocationError> {
        let parsed = parse_crl_pem(pem)?;
        Ok(self.replace_set(parsed.revoked_serials))
    }

    /// Load (and remember) a PEM or DER CRL file from disk.
    pub fn load_file(&self, path: &Path) -> Result<usize, RevocationError> {
        let bytes = std::fs::read(path)?;
        let parsed = parse_crl_auto(&bytes)?;
        *self.crl_path.write() = Some(path.to_path_buf());
        Ok(self.replace_set(parsed.revoked_serials))
    }

    /// Reload the CRL from the previously configured path.
    pub fn reload(&self) -> Result<usize, RevocationError> {
        let path = self
            .crl_path
            .read()
            .clone()
            .ok_or(RevocationError::InvalidDer("no CRL path configured"))?;
        self.load_file(&path)
    }

    /// Insert a single revoked serial number (useful for dynamic revocation or tests).
    pub fn add_revoked_serial(&self, serial: &[u8]) {
        let mut set = self.revoked.write();
        set.insert(normalize_serial(serial));
        self.has_revoked.store(true, Ordering::Release);
        self.last_loaded_ms.store(now_epoch_ms(), Ordering::Relaxed);
    }

    /// O(1) revoked-serial lookup with a ~1ns atomic empty-set bypass.
    #[inline]
    pub fn is_revoked(&self, serial: &[u8]) -> bool {
        if !self.has_revoked.load(Ordering::Acquire) {
            return false;
        }
        let norm = normalize_serial(serial);
        self.revoked.read().contains(&norm)
    }

    /// Number of revoked serial numbers currently cached.
    pub fn revoked_count(&self) -> usize {
        self.revoked.read().len()
    }

    /// Epoch timestamp in milliseconds of the most recent successful CRL load.
    pub fn last_loaded_ms(&self) -> u64 {
        self.last_loaded_ms.load(Ordering::Relaxed)
    }

    fn replace_set(&self, next: HashSet<Vec<u8>>) -> usize {
        let count = next.len();
        *self.revoked.write() = next;
        self.has_revoked.store(count > 0, Ordering::Release);
        self.last_loaded_ms.store(now_epoch_ms(), Ordering::Relaxed);
        count
    }
}
