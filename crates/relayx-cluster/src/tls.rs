//! Inter-Node mTLS Encryption & Peer Authentication (`src/tls.rs`).
//!
//! Powered by `relayx-common::tls` (`tokio-rustls` + `rustls` ring crypto provider):
//! - Mutual TLS (mTLS) verification against cluster CA (`verify_peer = true` by default)
//! - Abstract [`ClusterStream`] (`Plain` vs `TlsServer` vs `TlsClient`) with zero-overhead
//!   lockless `TcpStream::into_split()` preserved on plain TCP and safe `tokio::io::split` on TLS
//! - Used uniformly by BOTH primary control links AND all 4 sharded data channels.

use relayx_common::tls::{
    build_tls_acceptor, build_tls_connector, extract_host_from_addr, resolve_server_name,
    ClientTlsConfig,
};
use serde::{Deserialize, Serialize};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn default_verify_peer() -> bool {
    true
}

/// Optional inter-node mTLS configuration for `ClusterOptions::tls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterTlsConfig {
    /// PEM certificate chain for this cluster node (used for both inbound server & outbound client auth).
    pub cert_path: String,
    /// PEM private key for this cluster node.
    pub key_path: String,
    /// PEM cluster CA certificate bundle used to verify remote peer certificates.
    pub ca_cert_path: String,
    /// Require and verify remote peer client certificates against `ca_cert_path` (default: `true`).
    #[serde(default = "default_verify_peer")]
    pub verify_peer: bool,
    /// Optional SNI DNS name or IP literal presented when dialing peers (e.g. `"cluster.emqx.local"`).
    /// When `None`, derived from the peer dial address host component.
    #[serde(default)]
    pub server_name: Option<String>,
}

/// Pre-loaded `rustls` server acceptor & client connector for inter-node mTLS.
#[derive(Clone)]
pub struct ClusterTlsContext {
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    server_name: Option<String>,
}

impl ClusterTlsContext {
    /// Load PEM certificates, private key, and cluster CA into a ready-to-use mTLS context.
    pub fn from_config(cfg: &ClusterTlsConfig) -> io::Result<Self> {
        let ca_for_server = if cfg.verify_peer {
            Some(cfg.ca_cert_path.as_str())
        } else {
            None
        };
        let acceptor = build_tls_acceptor(&cfg.cert_path, &cfg.key_path, ca_for_server)?;

        let client_cfg = ClientTlsConfig {
            ca_cert_path: Some(cfg.ca_cert_path.clone()),
            client_cert_path: Some(cfg.cert_path.clone()),
            client_key_path: Some(cfg.key_path.clone()),
            server_name: cfg.server_name.clone(),
            insecure_skip_verify: false,
            ..ClientTlsConfig::default()
        };
        let connector = build_tls_connector(&client_cfg)?;

        Ok(Self {
            acceptor,
            connector,
            server_name: cfg.server_name.clone(),
        })
    }

    /// Perform server-side mTLS handshake on an accepted TCP connection.
    pub async fn accept(&self, stream: TcpStream) -> io::Result<ClusterStream> {
        let tls = self.acceptor.accept(stream).await?;
        Ok(ClusterStream::TlsServer(Box::new(tls)))
    }

    /// Perform client-side mTLS handshake on an outbound TCP connection.
    pub async fn connect(&self, peer_addr: &str, stream: TcpStream) -> io::Result<ClusterStream> {
        let host = extract_host_from_addr(peer_addr);
        let sni = resolve_server_name(&host, self.server_name.as_deref())?;
        let tls = self.connector.connect(sni, stream).await?;
        Ok(ClusterStream::TlsClient(Box::new(tls)))
    }
}

/// Unified cluster transport stream supporting Plain TCP and `tokio-rustls` mTLS.
pub enum ClusterStream {
    /// Unencrypted TCP transport stream.
    Plain(TcpStream),
    /// Server-accepted mTLS stream wrapping `TcpStream`.
    TlsServer(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    /// Client-initiated mTLS stream wrapping `TcpStream`.
    TlsClient(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

/// Split read half of [`ClusterStream`] (lockless `OwnedReadHalf` on plain TCP).
pub enum ClusterReadHalf {
    /// Lock-free TCP read half.
    Plain(OwnedReadHalf),
    /// Split read half of an encrypted TLS stream.
    Tls(ReadHalf<ClusterStream>),
}

/// Split write half of [`ClusterStream`] (lockless `OwnedWriteHalf` on plain TCP).
pub enum ClusterWriteHalf {
    /// Lock-free TCP write half.
    Plain(OwnedWriteHalf),
    /// Split write half of an encrypted TLS stream.
    Tls(WriteHalf<ClusterStream>),
}

impl ClusterStream {
    /// Split this stream into independent read and write halves for full-duplex I/O.
    pub fn into_split(self) -> (ClusterReadHalf, ClusterWriteHalf) {
        match self {
            ClusterStream::Plain(tcp) => {
                let (rd, wr) = tcp.into_split();
                (ClusterReadHalf::Plain(rd), ClusterWriteHalf::Plain(wr))
            }
            tls_stream => {
                let (rd, wr) = tokio::io::split(tls_stream);
                (ClusterReadHalf::Tls(rd), ClusterWriteHalf::Tls(wr))
            }
        }
    }
}

impl AsyncRead for ClusterStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ClusterStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            ClusterStream::TlsServer(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            ClusterStream::TlsClient(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClusterStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            ClusterStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            ClusterStream::TlsServer(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            ClusterStream::TlsClient(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ClusterStream::Plain(s) => Pin::new(s).poll_flush(cx),
            ClusterStream::TlsServer(s) => Pin::new(s.as_mut()).poll_flush(cx),
            ClusterStream::TlsClient(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ClusterStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            ClusterStream::TlsServer(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            ClusterStream::TlsClient(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

impl AsyncRead for ClusterReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ClusterReadHalf::Plain(s) => Pin::new(s).poll_read(cx, buf),
            ClusterReadHalf::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClusterWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            ClusterWriteHalf::Plain(s) => Pin::new(s).poll_write(cx, buf),
            ClusterWriteHalf::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ClusterWriteHalf::Plain(s) => Pin::new(s).poll_flush(cx),
            ClusterWriteHalf::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ClusterWriteHalf::Plain(s) => Pin::new(s).poll_shutdown(cx),
            ClusterWriteHalf::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}
