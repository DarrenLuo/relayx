//! Multi-Protocol MQTT Listeners & Connection Handlers:
//! - Plain TCP (`serve`): single-task full-duplex batched `try_read_buf`/`try_write` (7M+ msg/s)
//! - TLS / mTLS (`serve_tls`, `serve_tls_reloadable`): `tokio-rustls` encrypted transport
//! - WebSocket / WSS (`serve_ws`, `serve_ws_reloadable`): `tokio-tungstenite` RFC 6455 with `mqtt`/`mqttv3.1` subprotocol
//!
//! All transports share the exact same AuthN/AuthZ/Banned/RateLimit checks, `process_read_buffer`,
//! `Session` state machine, local & cross-node Session Takeover (`0x8E`), and administrative Kick.

mod backpressure;
mod control;
mod dispatch;
mod handshake;
mod loop_runner;
mod tcp;
mod tls_stream;
mod ws;

pub use tcp::serve;
pub(crate) use tcp::serve_tcp_managed;
pub(crate) use tls_stream::serve_tls_managed;
pub use tls_stream::{serve_tls, serve_tls_reloadable};
pub(crate) use ws::serve_ws_managed;
pub use ws::{serve_ws, serve_ws_reloadable};

use crate::broker::Broker;
use bytes::BytesMut;
use handshake::HandshakeSession;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpSocket};

const READ_BATCH_LIMIT: usize = 16 * 1024;
const WRITE_HIGH_WATER: usize = 256 * 1024;
const MAX_OUTBOUND_BATCH: usize = 256;
const SHRINK_THRESHOLD: usize = 256 * 1024;

/// Bind a high-backlog TCP listener for the configured MQTT TCP address.
pub fn bind_listener(broker: &Broker) -> io::Result<TcpListener> {
    bind_addr(&broker.config.listen_addr, broker.config.tcp_backlog)
}

/// Bind a TCP listener with `SO_REUSEADDR` and the given listen backlog.
pub fn bind_addr(addr_str: &str, backlog: u32) -> io::Result<TcpListener> {
    let addr: SocketAddr = addr_str
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(backlog)
}

#[cold]
async fn finish_connection(
    broker: &Arc<Broker>,
    hs: HandshakeSession,
    normal_disconnect: bool,
    disconnect_reason: &'static str,
) {
    broker.metrics.on_disconnect();
    broker.emit_client_disconnected(
        &hs.sec_ctx.client_id,
        hs.sec_ctx.username.as_deref(),
        &hs.sec_ctx.peer_ip,
        disconnect_reason,
    );
    broker
        .cm
        .close_session(hs.conn_id, hs.session, !normal_disconnect, broker)
        .await;
}

fn peer_cert_der_from_tls<T>(tls_stream: &tokio_rustls::server::TlsStream<T>) -> Option<Vec<u8>> {
    tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref().to_vec())
}

/// Stream adapter that replays buffered bytes (e.g. coalesced TLS ClientHello after a
/// Proxy Protocol header) before delegating reads to the underlying socket.
struct PrefixedStream<S> {
    prefix: BytesMut,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::handshake::HandshakeSession;
    use super::tcp::handle_tcp_connection;
    use crate::broker::Broker;
    use crate::session::Session;
    use crate::BrokerConfig;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tokio::net::TcpStream;

    #[test]
    fn test_tcp_connection_future_size_is_compact() {
        // Verify boxing handshake + cold async handlers keeps the per-connection TCP future lean.
        fn measure_future_size<F: std::future::Future>(
            _: fn(Arc<Broker>, TcpStream, SocketAddr) -> F,
        ) -> usize {
            std::mem::size_of::<F>()
        }
        let fut_size = measure_future_size(handle_tcp_connection);
        let hs_size = std::mem::size_of::<HandshakeSession>();
        let sess_size = std::mem::size_of::<Session>();
        eprintln!(
            "Per-connection sizes: handle_tcp_connection future={} B, HandshakeSession={} B, Session={} B",
            fut_size, hs_size, sess_size
        );
        // Unboxed futures with reqwest/exhook/connect exceeded 6-10 KB; boxed must stay <= 2048 B.
        assert!(
            fut_size <= 2048,
            "handle_tcp_connection future bloated to {} bytes (limit 2048)",
            fut_size
        );
        let _ = BrokerConfig::default();
    }
}
