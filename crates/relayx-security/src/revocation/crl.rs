//! X.509 DER certificate serial/AIA extractor and RFC 5280 CRL parser/cache
//! backed by `x509-parser` and `x509-cert`.

use super::{
    signature::{parse_issuers, verify_signature, ParsedIssuerCert},
    RevocationStatus,
};
use der::{asn1::BitStringRef, Reader, SliceReader};
use parking_lot::RwLock;
use relayx_common::time::now_epoch_ms;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use x509_cert::spki::AlgorithmIdentifierOwned;
const MAX_CRL_FILE_BYTES: u64 = 16 * 1024 * 1024;
use std::path::{Path, PathBuf};

use thiserror::Error;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP;
use x509_parser::pem::Pem;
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
    /// An ASN.1 element failed strict DER decoding.
    #[error("invalid DER: {0}")]
    Decode(#[from] der::Error),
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
#[derive(Debug, Clone)]
pub struct ParsedCrl {
    /// Raw DER of the CRL issuer name.
    pub issuer_der: Vec<u8>,
    /// Start of this list's validity, in Unix milliseconds.
    pub this_update_ms: u64,
    /// Mandatory freshness deadline for authoritative decisions.
    pub next_update_ms: Option<u64>,
    tbs: Vec<u8>,
    algorithm: AlgorithmIdentifierOwned,
    signature: Vec<u8>,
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
    let (trailing, cert) = parse_x509_certificate(der)
        .map_err(|_| RevocationError::InvalidDer("malformed X.509 certificate"))?;

    if !trailing.is_empty() {
        return Err(RevocationError::InvalidDer("trailing certificate data"));
    }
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
    let (trailing, crl) =
        parse_x509_crl(der).map_err(|_| RevocationError::InvalidDer("malformed X.509 CRL"))?;

    let mut revoked_serials = HashSet::new();
    for entry in crl.iter_revoked_certificates() {
        if !entry.raw_serial().is_empty() {
            revoked_serials.insert(normalize_serial(entry.raw_serial()));
        }
    }
    if !trailing.is_empty() || crl.signature_algorithm != crl.tbs_cert_list.signature {
        return Err(RevocationError::InvalidDer(
            "invalid CRL signature structure",
        ));
    }
    let (tbs, algorithm, signature) = SliceReader::new(der)?.sequence(|r| {
        Ok((
            r.tlv_bytes()?,
            r.decode::<AlgorithmIdentifierOwned>()?,
            r.decode::<BitStringRef<'_>>()?,
        ))
    })?;
    let millis = |t: x509_parser::time::ASN1Time| t.timestamp().max(0) as u64 * 1000;
    Ok(ParsedCrl {
        revoked_serials,
        issuer_der: crl.issuer().as_raw().to_vec(),
        this_update_ms: millis(crl.last_update()),
        next_update_ms: crl.next_update().map(millis),
        tbs: tbs.to_vec(),
        algorithm,
        signature: signature
            .as_bytes()
            .ok_or(RevocationError::InvalidDer("unaligned CRL signature"))?
            .to_vec(),
    })
}

/// Parse a PEM-encoded RFC 5280 X.509 CRL (`-----BEGIN X509 CRL-----`).
pub fn parse_crl_pem(pem: &str) -> Result<ParsedCrl, RevocationError> {
    let mut bundle = parse_bundle(pem.as_bytes())?;
    if bundle.len() != 1 {
        return Err(RevocationError::InvalidDer("expected one CRL"));
    }
    Ok(bundle.remove(0))
}

fn parse_bundle(data: &[u8]) -> Result<Vec<ParsedCrl>, RevocationError> {
    let mut lists = Vec::new();
    for item in Pem::iter_from_buffer(data) {
        let block = item.map_err(|_| RevocationError::InvalidPem)?;
        if block.label != "X509 CRL" {
            return Err(RevocationError::InvalidPem);
        }
        lists.push(parse_crl_der(&block.contents)?);
    }
    if lists.is_empty() {
        return Err(RevocationError::InvalidPem);
    }
    Ok(lists)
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

/// State of the last configured CRL load.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CrlLoadState {
    /// No revocation list was supplied.
    #[default]
    Unconfigured,
    /// All configured lists were parsed and any required signatures verified.
    Loaded,
    /// The last load failed and cannot authorize certificates.
    LoadFailed,
}

struct CrlValidity {
    start: u64,
    end: Option<u64>,
}

#[derive(Default)]
struct CrlState {
    load_state: CrlLoadState,
    revoked_by_issuer: HashSet<(Vec<u8>, Vec<u8>)>,
    issuers: HashMap<Vec<u8>, CrlValidity>,
    dynamic_revoked: HashSet<Vec<u8>>,
    signers: Option<HashMap<Vec<u8>, ParsedIssuerCert>>,
    path: Option<PathBuf>,
    last_loaded_ms: u64,
}

/// Issuer-scoped CRL index with atomic bundle replacement.
#[derive(Default)]
pub struct CrlCache {
    state: RwLock<CrlState>,
}

impl CrlCache {
    /// Create an empty CRL cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Configure trusted signing certificates and require a new verified load.
    pub fn set_issuer_pem(&self, pem: &str) -> Result<(), RevocationError> {
        let mut state = self.state.write();
        state.load_state = CrlLoadState::LoadFailed;
        state.signers = Some(HashMap::new());
        state.signers = Some(parse_issuers(pem)?);
        state.load_state = CrlLoadState::Unconfigured;
        Ok(())
    }

    /// Return the outcome of the last load.
    pub fn load_state(&self) -> CrlLoadState {
        self.state.read().load_state
    }

    /// Invalidate the last loaded snapshot following a configuration or reload failure.
    pub fn mark_load_failed(&self) {
        self.state.write().load_state = CrlLoadState::LoadFailed;
    }

    /// Set the file used by subsequent reloads.
    pub fn set_path(&self, path: PathBuf) {
        self.state.write().path = Some(path);
    }

    /// Replace the current list from DER.
    pub fn load_der(&self, der: &[u8]) -> Result<usize, RevocationError> {
        self.install(parse_crl_der(der).map(|list| vec![list]))
    }

    /// Atomically replace the current lists from a PEM bundle.
    pub fn load_pem(&self, pem: &str) -> Result<usize, RevocationError> {
        self.install(parse_bundle(pem.as_bytes()))
    }

    /// Load a bounded PEM or DER file and remember its path for reloads.
    pub fn load_file(&self, path: &Path) -> Result<usize, RevocationError> {
        self.set_path(path.to_owned());
        self.install(Self::read_file(path))
    }

    fn read_file(path: &Path) -> Result<Vec<ParsedCrl>, RevocationError> {
        let file = std::fs::File::open(path)?;
        let too_large = RevocationError::InvalidDer("CRL file exceeds 16 MiB");
        if file.metadata()?.len() > MAX_CRL_FILE_BYTES {
            return Err(too_large);
        }
        let mut data = Vec::new();
        file.take(MAX_CRL_FILE_BYTES + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_CRL_FILE_BYTES {
            return Err(too_large);
        }
        if data.trim_ascii_start().starts_with(b"-----BEGIN") {
            parse_bundle(&data)
        } else {
            Ok(vec![parse_crl_der(&data)?])
        }
    }

    /// Reload the previously configured file.
    pub fn reload(&self) -> Result<usize, RevocationError> {
        let path = self
            .state
            .read()
            .path
            .clone()
            .ok_or(RevocationError::InvalidDer("no CRL path configured"))?;
        self.load_file(&path)
    }

    fn install(
        &self,
        lists: Result<Vec<ParsedCrl>, RevocationError>,
    ) -> Result<usize, RevocationError> {
        let mut revoked = HashSet::new();
        let mut issuers = HashMap::new();
        let mut state = self.state.write();
        state.load_state = CrlLoadState::LoadFailed;
        for list in lists? {
            if let Some(signers) = &state.signers {
                let signer = signers
                    .get(&list.issuer_der)
                    .ok_or(RevocationError::InvalidDer("untrusted CRL issuer"))?;
                verify_signature(signer, &list.algorithm, &list.tbs, &list.signature)?;
            }
            let validity = CrlValidity {
                start: list.this_update_ms,
                end: list.next_update_ms,
            };
            if issuers.insert(list.issuer_der.clone(), validity).is_some() {
                return Err(RevocationError::InvalidDer(
                    "duplicate issuer in CRL bundle",
                ));
            }
            revoked.extend(
                list.revoked_serials
                    .into_iter()
                    .map(|sn| (list.issuer_der.clone(), sn)),
            );
        }
        state.issuers = issuers;
        state.revoked_by_issuer = revoked;
        state.last_loaded_ms = now_epoch_ms();
        state.load_state = CrlLoadState::Loaded;
        Ok(state.revoked_by_issuer.len())
    }

    /// Revoke a serial explicitly across all issuers, independently of list reloads.
    pub fn add_revoked_serial(&self, serial: &[u8]) {
        let mut state = self.state.write();
        state.dynamic_revoked.insert(normalize_serial(serial));
        state.last_loaded_ms = now_epoch_ms();
    }

    /// Check explicit revocations, issuer coverage and validity before returning a list decision.
    pub fn check_cert(&self, info: &CertRevocationInfo) -> RevocationStatus {
        let state = self.state.read();
        if state.dynamic_revoked.contains(&info.serial) {
            return RevocationStatus::Revoked;
        }
        let Some(validity) = state.issuers.get(&info.issuer_der) else {
            return RevocationStatus::Unknown;
        };
        let now = now_epoch_ms();
        if state.load_state != CrlLoadState::Loaded
            || now < validity.start
            || validity.end.is_none_or(|end| now >= end)
        {
            return RevocationStatus::Unknown;
        }
        if state
            .revoked_by_issuer
            .contains(&(info.issuer_der.clone(), info.serial.clone()))
        {
            RevocationStatus::Revoked
        } else {
            RevocationStatus::Good
        }
    }

    /// Check serial membership across all issuers. Use check_cert for trust decisions.
    pub fn is_revoked(&self, serial: &[u8]) -> bool {
        let state = self.state.read();
        let serial = normalize_serial(serial);
        state.dynamic_revoked.contains(&serial)
            || state.issuers.keys().any(|issuer| {
                state
                    .revoked_by_issuer
                    .contains(&(issuer.clone(), serial.clone()))
            })
    }

    /// Number of explicit and issuer-scoped revocations.
    pub fn revoked_count(&self) -> usize {
        let state = self.state.read();
        state.dynamic_revoked.len() + state.revoked_by_issuer.len()
    }

    /// Unix milliseconds of the last successful update.
    pub fn last_loaded_ms(&self) -> u64 {
        self.state.read().last_loaded_ms
    }
}
