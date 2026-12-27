//! Centralized pure-Rust TLS / mTLS (`tokio-rustls` + `ring`) configuration helpers.
//!
//! Consolidates PEM loading, `RootCertStore` construction, `ClientConfig` / `ServerConfig`
//! builders, and the single audited [`InsecureSkipVerifier`] across all crates so no downstream
//! crate duplicates `rustls-pemfile` loaders or `#[allow(deprecated)]` attributes.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, BufReader, Cursor};
use std::net::IpAddr;
use std::sync::Arc;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Shared `ring` crypto provider for `rustls`.
#[allow(deprecated)]
pub fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Common TLS client configuration shared across bridges and database AuthN/AuthZ providers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientTlsConfig {
    /// Optional path to a PEM CA certificate bundle verifying the server.
    pub ca_cert_path: Option<String>,
    /// Optional inline PEM CA certificate bundle verifying the server.
    pub ca_cert_pem: Option<String>,
    /// Optional path to a client PEM certificate chain for mTLS.
    pub client_cert_path: Option<String>,
    /// Optional inline client PEM certificate chain for mTLS.
    pub client_cert_pem: Option<String>,
    /// Optional path to a client PEM private key for mTLS.
    pub client_key_path: Option<String>,
    /// Optional inline client PEM private key for mTLS.
    pub client_key_pem: Option<String>,
    /// Optional SNI server name override.
    pub server_name: Option<String>,
    /// Accept self-signed or unverified server certificates (for dev/test or private PKI).
    /// TLS 1.2/1.3 handshake signatures are still verified using the `ring` crypto provider.
    pub insecure_skip_verify: bool,
}

/// Single audited `ServerCertVerifier` skipping chain verification while still verifying
/// TLS 1.2 / 1.3 handshake signatures via `rustls::crypto::verify_tls12/13_signature`.
#[derive(Debug)]
pub struct InsecureSkipVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl InsecureSkipVerifier {
    /// Construct a new [`InsecureSkipVerifier`] backed by the `ring` crypto provider.
    pub fn new() -> Self {
        Self {
            provider: ring_provider(),
        }
    }
}

impl Default for InsecureSkipVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerCertVerifier for InsecureSkipVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Load one or more PEM-encoded X.509 certificates from `path`.
pub fn load_pem_certs(path: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    let f = File::open(path)?;
    let mut reader = BufReader::new(f);
    let certs: Result<Vec<_>, _> = rustls_pemfile::certs(&mut reader).collect();
    let certs = certs?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no certificates found in {}", path),
        ));
    }
    Ok(certs)
}

/// Load one or more PEM-encoded X.509 certificates from an in-memory PEM string.
pub fn load_pem_certs_from_str(pem: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut cursor = Cursor::new(pem.as_bytes());
    let certs: Result<Vec<_>, _> = rustls_pemfile::certs(&mut cursor).collect();
    let certs = certs?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no certificates found in PEM",
        ));
    }
    Ok(certs)
}

/// Load a PEM-encoded private key (PKCS#8, PKCS#1, or SEC1) from `path`.
pub fn load_pem_key(path: &str) -> io::Result<PrivateKeyDer<'static>> {
    let f = File::open(path)?;
    let mut reader = BufReader::new(f);
    rustls_pemfile::private_key(&mut reader)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no private key found in {}", path),
        )
    })
}

/// Load a PEM-encoded private key from an in-memory PEM string.
pub fn load_pem_key_from_str(pem: &str) -> io::Result<PrivateKeyDer<'static>> {
    let mut cursor = Cursor::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut cursor)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no private key found in PEM"))
}

/// Build a `RootCertStore` from parsed DER certificates.
pub fn build_root_cert_store(certs: Vec<CertificateDer<'static>>) -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for c in certs {
        roots
            .add(c)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    }
    Ok(roots)
}

/// Load CA certificates from a PEM file into a `RootCertStore`.
pub fn build_root_cert_store_from_path(ca_path: &str) -> io::Result<RootCertStore> {
    build_root_cert_store(load_pem_certs(ca_path)?)
}

/// Load CA certificates from an in-memory PEM string into a `RootCertStore`.
pub fn build_root_cert_store_from_pem(ca_pem: &str) -> io::Result<RootCertStore> {
    build_root_cert_store(load_pem_certs_from_str(ca_pem)?)
}

/// Build a `rustls::ServerConfig` from server cert/key PEM paths and optional client CA (for mTLS).
pub fn build_server_config(
    cert_path: &str,
    key_path: &str,
    ca_cert_path: Option<&str>,
) -> io::Result<ServerConfig> {
    let provider = ring_provider();
    let certs = load_pem_certs(cert_path)?;
    let key = load_pem_key(key_path)?;

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    if let Some(ca_path) = ca_cert_path {
        let roots = build_root_cert_store_from_path(ca_path)?;
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
    }
}

/// Build a `tokio_rustls::TlsAcceptor` from PEM cert chain, private key, and optional client CA.
pub fn build_tls_acceptor(
    cert_path: &str,
    key_path: &str,
    ca_cert_path: Option<&str>,
) -> io::Result<TlsAcceptor> {
    Ok(TlsAcceptor::from(Arc::new(build_server_config(
        cert_path,
        key_path,
        ca_cert_path,
    )?)))
}

/// Build a `tokio_rustls::TlsConnector` from [`ClientTlsConfig`].
pub fn build_tls_connector(cfg: &ClientTlsConfig) -> io::Result<TlsConnector> {
    let provider = ring_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    let client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> = match (
        &cfg.client_cert_path,
        &cfg.client_cert_pem,
        &cfg.client_key_path,
        &cfg.client_key_pem,
    ) {
        (Some(cp), _, Some(kp), _) => Some((load_pem_certs(cp)?, load_pem_key(kp)?)),
        (_, Some(cpem), _, Some(kpem)) => {
            Some((load_pem_certs_from_str(cpem)?, load_pem_key_from_str(kpem)?))
        }
        (Some(cp), _, _, Some(kpem)) => Some((load_pem_certs(cp)?, load_pem_key_from_str(kpem)?)),
        (_, Some(cpem), Some(kp), _) => Some((load_pem_certs_from_str(cpem)?, load_pem_key(kp)?)),
        (None, None, None, None) => None,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "both client cert and client key must be provided for mTLS",
            ));
        }
    };

    let client_cfg = if cfg.insecure_skip_verify {
        let dangerous = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerifier::new()));
        match client_auth {
            Some((certs, key)) => dangerous
                .with_client_auth_cert(certs, key)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?,
            None => dangerous.with_no_client_auth(),
        }
    } else {
        let mut roots = RootCertStore::empty();
        if let Some(ca_path) = &cfg.ca_cert_path {
            for c in load_pem_certs(ca_path)? {
                roots
                    .add(c)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            }
        }
        if let Some(ca_pem) = &cfg.ca_cert_pem {
            for c in load_pem_certs_from_str(ca_pem)? {
                roots
                    .add(c)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            }
        }
        if roots.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS verification requires ca_cert_path, ca_cert_pem, or insecure_skip_verify=true",
            ));
        }
        let with_roots = builder.with_root_certificates(roots);
        match client_auth {
            Some((certs, key)) => with_roots
                .with_client_auth_cert(certs, key)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?,
            None => with_roots.with_no_client_auth(),
        }
    };

    Ok(TlsConnector::from(Arc::new(client_cfg)))
}

/// Extract the host portion (stripping `:port` and IPv6 brackets) from a `host:port` string.
pub fn extract_host_from_addr(addr: &str) -> String {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    if let Some((host, _port)) = trimmed.rsplit_once(':') {
        host.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Resolve an SNI `ServerName` from an optional override or a host/IP string.
pub fn resolve_server_name(
    host: &str,
    override_name: Option<&str>,
) -> io::Result<ServerName<'static>> {
    let raw = override_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(host)
        .trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(raw.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SNI: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pem_loading_and_connector_builders() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
        let pem = cert.cert.pem();
        let key = cert.key_pair.serialize_pem();

        let certs = load_pem_certs_from_str(&pem).expect("load certs");
        assert_eq!(certs.len(), 1);
        let _ = load_pem_key_from_str(&key).expect("load key");
        let roots = build_root_cert_store_from_pem(&pem).expect("roots");
        assert_eq!(roots.len(), 1);

        let cfg = ClientTlsConfig {
            ca_cert_pem: Some(pem),
            ..ClientTlsConfig::default()
        };
        let _ = build_tls_connector(&cfg).expect("connector with CA");

        let insecure = ClientTlsConfig {
            insecure_skip_verify: true,
            ..ClientTlsConfig::default()
        };
        let _ = build_tls_connector(&insecure).expect("insecure connector");

        assert!(build_tls_connector(&ClientTlsConfig::default()).is_err());
        assert!(resolve_server_name("127.0.0.1", None).is_ok());
        assert!(resolve_server_name("broker.local", None).is_ok());
    }
}
