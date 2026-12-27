//! Shared pure-Rust TLS (`tokio-rustls` / `rustls`) client builders, SCRAM-SHA-256 client
//! state machine, constant-time byte comparison, and audited hash/MAC helpers used by bridge
//! connectors.
//!
//! Low-level TLS/PEM loading and SCRAM-SHA-256 state machines delegate to `relayx-common`,
//! while cryptographic primitives use the audited `ring`, `sha2`, and `subtle` crates.

use crate::types::BridgeError;
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest as _, Sha256};
use std::num::NonZeroU32;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

pub use relayx_common::scram::{ScramError, ScramSha256Client, MAX_SCRAM_ITERATIONS};
pub use relayx_common::tls::{extract_host_from_addr, ClientTlsConfig};

/// Install the `ring` crypto provider as the process-wide `rustls` default (idempotent).
pub fn install_rustls_ring_provider() {
    let provider = (*relayx_common::tls::ring_provider()).clone();
    let _ = provider.install_default();
}

/// Split a `host:port` (or `[ipv6]:port`) server string into `(host, port)`, using `default_port`
/// when no explicit port is present.
pub fn split_host_port(addr: &str, default_port: u16) -> Result<(String, u16), BridgeError> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::Config("server address cannot be empty".into()));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(BridgeError::Config(format!(
                "invalid IPv6 server address '{}'",
                addr
            )));
        };
        let port = match after.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| BridgeError::Config(format!("invalid port in '{}'", addr)))?,
            None => default_port,
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, p)) = trimmed.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| BridgeError::Config(format!("invalid port in '{}'", addr)))?;
        if host.is_empty() {
            return Err(BridgeError::Config(format!("empty host in '{}'", addr)));
        }
        Ok((host.to_string(), port))
    } else {
        Ok((trimmed.to_string(), default_port))
    }
}

/// Build a `rustls::ClientConfig` from [`ClientTlsConfig`] using the `ring` crypto provider.
pub fn build_tls_client_config(cfg: &ClientTlsConfig) -> Result<ClientConfig, BridgeError> {
    install_rustls_ring_provider();
    let provider = relayx_common::tls::ring_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| BridgeError::Config(e.to_string()))?;

    let client_auth = load_client_auth(cfg)?;
    if cfg.insecure_skip_verify {
        let dangerous = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(
                relayx_common::tls::InsecureSkipVerifier::new(),
            ));
        return match client_auth {
            Some((certs, key)) => dangerous
                .with_client_auth_cert(certs, key)
                .map_err(|e| BridgeError::Config(e.to_string())),
            None => Ok(dangerous.with_no_client_auth()),
        };
    }

    let mut roots = RootCertStore::empty();
    if let Some(ca_path) = &cfg.ca_cert_path {
        for c in relayx_common::tls::load_pem_certs(ca_path)
            .map_err(|e| BridgeError::Config(e.to_string()))?
        {
            roots
                .add(c)
                .map_err(|e| BridgeError::Config(e.to_string()))?;
        }
    }
    if let Some(ca_pem) = &cfg.ca_cert_pem {
        for c in relayx_common::tls::load_pem_certs_from_str(ca_pem)
            .map_err(|e| BridgeError::Config(e.to_string()))?
        {
            roots
                .add(c)
                .map_err(|e| BridgeError::Config(e.to_string()))?;
        }
    }
    if roots.is_empty() {
        return Err(BridgeError::Config(
            "TLS verification requires ca_cert_path, ca_cert_pem, or insecure_skip_verify=true"
                .into(),
        ));
    }
    let with_roots = builder.with_root_certificates(roots);
    match client_auth {
        Some((certs, key)) => with_roots
            .with_client_auth_cert(certs, key)
            .map_err(|e| BridgeError::Config(e.to_string())),
        None => Ok(with_roots.with_no_client_auth()),
    }
}

fn load_client_auth(
    cfg: &ClientTlsConfig,
) -> Result<
    Option<(
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    )>,
    BridgeError,
> {
    let certs = match (&cfg.client_cert_path, &cfg.client_cert_pem) {
        (Some(p), _) => Some(
            relayx_common::tls::load_pem_certs(p)
                .map_err(|e| BridgeError::Config(e.to_string()))?,
        ),
        (None, Some(pem)) => Some(
            relayx_common::tls::load_pem_certs_from_str(pem)
                .map_err(|e| BridgeError::Config(e.to_string()))?,
        ),
        (None, None) => None,
    };
    let key = match (&cfg.client_key_path, &cfg.client_key_pem) {
        (Some(p), _) => Some(
            relayx_common::tls::load_pem_key(p).map_err(|e| BridgeError::Config(e.to_string()))?,
        ),
        (None, Some(pem)) => Some(
            relayx_common::tls::load_pem_key_from_str(pem)
                .map_err(|e| BridgeError::Config(e.to_string()))?,
        ),
        (None, None) => None,
    };
    match (certs, key) {
        (Some(c), Some(k)) => Ok(Some((c, k))),
        (None, None) => Ok(None),
        _ => Err(BridgeError::Config(
            "both client cert and client key must be provided for mTLS".into(),
        )),
    }
}

/// Build a `tokio_rustls::TlsConnector` from [`ClientTlsConfig`] using the `ring` crypto provider.
pub fn build_tls_connector(cfg: &ClientTlsConfig) -> Result<TlsConnector, BridgeError> {
    install_rustls_ring_provider();
    relayx_common::tls::build_tls_connector(cfg).map_err(|e| BridgeError::Config(e.to_string()))
}

/// Upgrade a `TcpStream` to TLS using `connector` and `server_name` (or parsed `host` from `addr`).
pub async fn upgrade_to_tls(
    stream: TcpStream,
    connector: &TlsConnector,
    addr: &str,
    server_name_override: Option<&str>,
) -> Result<TlsStream<TcpStream>, BridgeError> {
    let host = extract_host_from_addr(addr);
    let sni = relayx_common::tls::resolve_server_name(&host, server_name_override)
        .map_err(|e| BridgeError::Config(e.to_string()))?;
    connector
        .connect(sni, stream)
        .await
        .map_err(|e| BridgeError::Connection(format!("TLS handshake failed: {}", e)))
}

/// Constant-time byte-slice equality comparison backed by `subtle::ConstantTimeEq`.
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Compute a 32-byte HMAC-SHA-256 tag using `ring::hmac`.
#[inline]
pub fn hmac_sha256_32(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let tag = ring::hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Compute a 32-byte SHA-256 digest using `sha2::Sha256`.
#[inline]
pub fn sha256_32(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Compute a 32-byte PBKDF2-HMAC-SHA256 derived key using `ring::pbkdf2`.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iters = NonZeroU32::new(iterations.max(1)).unwrap_or(NonZeroU32::MIN);
    let mut out = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        salt,
        password,
        &mut out,
    );
    out
}
