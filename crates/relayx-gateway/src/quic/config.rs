//! MQTT-over-QUIC configuration, TLS 1.3 certificate helpers, and `quinn::ServerConfig` builders.

use crate::udp_guard::UdpGuardConfig;
use serde::{Deserialize, Serialize};
#[cfg(feature = "quic")]
use {
    crate::bridge::GatewayError,
    quinn::crypto::rustls::QuicServerConfig,
    relayx_common::tls::{load_pem_certs, load_pem_key, ring_provider},
    rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    std::io::ErrorKind,
    std::sync::Arc,
    std::time::Duration,
};

/// ALPN protocol tokens advertised by the MQTT-over-QUIC listener.
pub const QUIC_ALPN_PROTOCOLS: &[&[u8]] = &[b"mqtt", b"mqttv5", b"mqttv3.1"];

/// MQTT-over-QUIC listener configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QuicConfig {
    /// UDP bind address (EMQX default `0.0.0.0:14567`).
    pub listen_addr: String,
    /// Optional PEM certificate chain path. If omitted, a self-signed `rcgen` cert is generated.
    pub cert_path: Option<String>,
    /// Optional PEM private key path.
    pub key_path: Option<String>,
    /// Self-signed certificate SAN hostnames used when `cert_path` is omitted.
    pub self_signed_hosts: Vec<String>,
    /// Enable TLS 1.3 0-RTT early data on the QUIC server.
    pub enable_0rtt: bool,
    /// Replay-safety guard: reject non-idempotent traffic arriving in unconfirmed 0-RTT early data.
    pub zero_rtt_qos0_only: bool,
    /// Idle timeout in milliseconds (backward-compatible alias for `max_idle_timeout_ms`).
    pub idle_timeout_ms: u64,
    /// Optional override for QUIC max idle timeout in milliseconds (takes precedence if set).
    pub max_idle_timeout_ms: Option<u64>,
    /// Maximum concurrent bidirectional MQTT streams per QUIC connection.
    pub max_concurrent_bidi_streams: u32,
    /// Maximum concurrent unidirectional streams per QUIC connection (0 for MQTT).
    pub max_concurrent_uni_streams: u32,
    /// Hard cap on concurrent QUIC connections (`0` = unlimited).
    pub max_connections: usize,
    /// Maximum MQTT packet size in bytes.
    pub max_packet_size: usize,
    /// Per-session outbound delivery queue capacity.
    pub channel_capacity: usize,
    /// Per-source-IP flood guard applied to incoming QUIC handshakes.
    pub udp_guard: UdpGuardConfig,
}

impl QuicConfig {
    /// Return the effective QUIC idle timeout in milliseconds (`max_idle_timeout_ms` or `idle_timeout_ms`).
    #[inline]
    pub fn effective_idle_timeout_ms(&self) -> u64 {
        self.max_idle_timeout_ms.unwrap_or(self.idle_timeout_ms)
    }
}

impl Default for QuicConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:14567".to_string(),
            cert_path: None,
            key_path: None,
            self_signed_hosts: vec!["localhost".to_string(), "127.0.0.1".to_string()],
            enable_0rtt: true,
            zero_rtt_qos0_only: false,
            idle_timeout_ms: 60_000,
            max_idle_timeout_ms: None,
            max_concurrent_bidi_streams: 128,
            max_concurrent_uni_streams: 0,
            max_connections: 10_000,
            max_packet_size: 1024 * 1024,
            channel_capacity: 256,
            udp_guard: UdpGuardConfig::default(),
        }
    }
}

/// Generate a self-signed TLS certificate & PKCS#8 private key via `rcgen`.
#[cfg(feature = "quic")]
pub fn generate_self_signed_cert(
    sans: &[String],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), GatewayError> {
    let names: Vec<String> = if sans.is_empty() {
        vec!["localhost".to_string()]
    } else {
        sans.to_vec()
    };
    let certified = rcgen::generate_simple_self_signed(names)
        .map_err(|e| GatewayError::Tls(format!("rcgen self-signed cert failed: {}", e)))?;
    let cert_der = certified.cert.der().clone();
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    Ok((vec![cert_der], key_der))
}

/// Load certificate chain & private key from PEM files.
#[cfg(feature = "quic")]
pub fn load_pem_cert_and_key(
    cert_path: &str,
    key_path: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), GatewayError> {
    let map_err = |e: std::io::Error| {
        if e.kind() == ErrorKind::InvalidData {
            GatewayError::Tls(e.to_string())
        } else {
            GatewayError::Io(e)
        }
    };
    let certs = load_pem_certs(cert_path).map_err(map_err)?;
    let key = load_pem_key(key_path).map_err(map_err)?;
    Ok((certs, key))
}

/// Build a `quinn::ServerConfig` backed by `rustls` TLS 1.3 + `ring` provider with 0-RTT support.
#[cfg(feature = "quic")]
pub fn build_quic_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    enable_0rtt: bool,
    idle_timeout_ms: u64,
) -> Result<quinn::ServerConfig, GatewayError> {
    let cfg = QuicConfig {
        enable_0rtt,
        idle_timeout_ms,
        ..Default::default()
    };
    build_quic_server_config_from(certs, key, &cfg)
}

/// Build a hardened `quinn::ServerConfig` applying all `QuicConfig` transport limits.
#[cfg(feature = "quic")]
pub fn build_quic_server_config_from(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    config: &QuicConfig,
) -> Result<quinn::ServerConfig, GatewayError> {
    let mut server_crypto = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| GatewayError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| GatewayError::Tls(e.to_string()))?;

    server_crypto.alpn_protocols = QUIC_ALPN_PROTOCOLS.iter().map(|&p| p.to_vec()).collect();
    if config.enable_0rtt {
        server_crypto.max_early_data_size = u32::MAX;
    }

    let quic_crypto = QuicServerConfig::try_from(server_crypto)
        .map_err(|e| GatewayError::Tls(format!("QuicServerConfig error: {}", e)))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));

    let mut transport = quinn::TransportConfig::default();
    let idle_ms = config.effective_idle_timeout_ms();
    if let Ok(timeout) = quinn::IdleTimeout::try_from(Duration::from_millis(idle_ms)) {
        transport.max_idle_timeout(Some(timeout));
    }
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(
        config.max_concurrent_bidi_streams.max(1),
    ));
    transport
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(config.max_concurrent_uni_streams));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    server_config.transport_config(Arc::new(transport));

    Ok(server_config)
}
