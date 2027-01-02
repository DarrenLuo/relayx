//! Shared zero-domain infrastructure primitives for the `relayx` workspace.
//!
//! Default features pull only lightweight pure-Rust audited crypto, time, and URL dependencies
//! so leaf crates like `relayx-storage` and `relayx-rule-engine` stay minimal:
//! - [`circuit_breaker`]: lock-free-across-await circuit breaker with RAII half-open probe guards.
//! - [`jwt`]: compact JWT (RFC 7519) header decoding, HS256/384/512 signing, and HS*/RS256
//!   verification backed by `jsonwebtoken` and `ring`.
//! - [`redact`]: credential and endpoint redaction for management views.
//! - [`scram`]: RFC 5802 / RFC 7677 SCRAM-SHA-256 key derivation (`ring::pbkdf2`, `hmac`, `sha2`,
//!   `subtle`) and client handshake state machine.
//! - [`time`]: Unix epoch millisecond / second clock helpers.
//! - [`token`]: stateless AES-256-GCM tokens for short-lived, cross-replica exchanges.
//! - [`url`]: strict HTTP(S) URL validation and RFC 3986 percent-encoding helpers.
//!
//! Optional feature-gated modules:
//! - `tls`: centralized `rustls` (`ring` provider) PEM certificate/key loaders,
//!   `RootCertStore` builders, `tls::ClientTlsConfig`, `tls::build_tls_connector`,
//!   `tls::build_server_config`, and a single audited `tls::InsecureSkipVerifier`.
//! - `http`: bounded streaming `reqwest::Response` body reader preserving
//!   timeout classification and preventing OOM on oversized/chunked responses.

pub mod circuit_breaker;
#[cfg(feature = "http")]
pub mod http;
pub mod jwt;
pub mod redact;
pub mod scram;
pub mod time;
#[cfg(feature = "tls")]
pub mod tls;
pub mod token;
pub mod url;
