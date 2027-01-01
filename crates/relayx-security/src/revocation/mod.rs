//! X.509 Certificate Revocation Checking (CRL & HTTP OCSP).
//!
//! Combines a local O(1) PEM/DER [`CrlCache`] with an async TTL-cached HTTP
//! [`OcspChecker`]. Exposed on `SecurityEngine::revocation` with a lock-free ~1ns
//! [`RevocationChecker::is_enabled`] guard so non-mTLS and revocation-disabled
//! connections incur zero overhead.

pub mod crl;
pub mod ocsp;
mod signature;

#[cfg(test)]
mod tests;

pub use crl::{
    extract_cert_revocation_info_der, extract_cert_serial_der, normalize_serial, parse_crl_auto,
    parse_crl_der, parse_crl_pem, CertRevocationInfo, CrlCache, CrlLoadState, ParsedCrl,
    RevocationError,
};
pub use ocsp::{
    encode_ocsp_request_der, parse_ocsp_response_der, parse_ocsp_response_der_for_issuer,
    verify_ocsp_response_der, OcspChecker, OcspConfig, RevocationStatus, VerifiedOcspStatus,
};

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// Unified X.509 certificate revocation configuration (CRL + OCSP).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RevocationConfig {
    /// Master switch enabling revocation checks on mTLS handshakes.
    pub enabled: bool,
    /// Optional path to a PEM or DER CRL file loaded at startup and refreshable via `reload_crl`.
    pub crl_path: Option<String>,
    /// Optional inline PEM CRL string loaded at startup.
    pub crl_pem: Option<String>,
    /// Trusted CRL signers. Defaults to the OCSP issuer bundle when omitted.
    #[serde(default)]
    pub crl_issuer_cert_pem: Option<String>,
    /// Optional HTTP OCSP responder configuration.
    pub ocsp: OcspConfig,
    /// Reject certificates whose status is [`RevocationStatus::Unknown`] when `true`.
    pub fail_closed: bool,
}

/// Combined CRL + OCSP peer certificate revocation checker.
pub struct RevocationChecker {
    enabled: AtomicBool,
    /// Local O(1) CRL serial cache.
    pub crl: CrlCache,
    /// Async HTTP OCSP status checker.
    pub ocsp: OcspChecker,
    fail_closed: bool,
}

impl Default for RevocationChecker {
    fn default() -> Self {
        Self::new(RevocationConfig::default())
    }
}

impl RevocationChecker {
    /// Build a [`RevocationChecker`] and hydrate any configured inline or file-backed CRL.
    pub fn new(config: RevocationConfig) -> Self {
        let crl = CrlCache::new();
        let mut failed = false;
        if let Some(pem) = config
            .crl_issuer_cert_pem
            .as_deref()
            .or(config.ocsp.issuer_cert_pem.as_deref())
        {
            if let Err(error) = crl.set_issuer_pem(pem) {
                tracing::warn!(%error, "invalid CRL signer configuration");
                failed = true;
            }
        }
        if let Some(pem) = config.crl_pem.as_deref() {
            if let Err(err) = crl.load_pem(pem) {
                failed = true;
                tracing::warn!("failed to load inline CRL PEM: {}", err);
            }
        }
        if let Some(path) = config.crl_path.as_deref() {
            if let Err(err) = crl.load_file(Path::new(path)) {
                failed = true;
                tracing::warn!("failed to load CRL file '{}': {}", path, err);
            }
        }
        if failed {
            crl.mark_load_failed();
        }
        let active = config.enabled
            || config.ocsp.enabled
            || config.crl_path.is_some()
            || config.crl_pem.is_some();
        let fail_closed = config.fail_closed || config.ocsp.fail_closed;
        let ocsp = OcspChecker::new(config.ocsp);
        Self {
            enabled: AtomicBool::new(active),
            crl,
            ocsp,
            fail_closed,
        }
    }

    /// Lock-free ~1ns guard returning `true` when CRL or OCSP checking is active.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Dynamically enable or disable revocation checks.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    /// Return whether `status` permits the peer certificate to connect under `fail_closed` policy.
    #[inline]
    pub fn is_permitted(&self, status: RevocationStatus) -> bool {
        match status {
            RevocationStatus::Good => true,
            RevocationStatus::Revoked => false,
            RevocationStatus::Unknown => !self.fail_closed,
        }
    }

    /// Reload the configured CRL file from disk and return the updated revoked serial count.
    pub fn reload_crl(&self) -> Result<usize, RevocationError> {
        let count = self.crl.reload()?;
        self.enabled.store(true, Ordering::Release);
        Ok(count)
    }

    /// Synchronous CRL-only check on raw DER peer certificate bytes.
    pub fn check_crl_der(&self, der: &[u8]) -> RevocationStatus {
        if !self.is_enabled() {
            return RevocationStatus::Good;
        }
        let Ok(info) = extract_cert_revocation_info_der(der) else {
            return RevocationStatus::Unknown;
        };
        self.crl.check_cert(&info)
    }

    /// Full async revocation check on raw DER peer certificate bytes (CRL first, then OCSP).
    pub async fn check_peer_cert_der(&self, der: &[u8]) -> RevocationStatus {
        if !self.is_enabled() {
            return RevocationStatus::Good;
        }
        let Ok(info) = extract_cert_revocation_info_der(der) else {
            return RevocationStatus::Unknown;
        };
        let crl_status = self.crl.check_cert(&info);
        if crl_status == RevocationStatus::Revoked {
            return RevocationStatus::Revoked;
        }
        if self.ocsp.is_enabled() {
            return self.ocsp.check_cert(&info).await;
        }
        crl_status
    }
}
