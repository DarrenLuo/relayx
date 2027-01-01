//! TLS / mTLS listeners and generic `AsyncRead + AsyncWrite` [`ConnTransport`] adapter.

use super::backpressure::{
    flush_all_blocking, flush_stream_checked, trigger_force_shutdown_generic, FlushOutcome,
};
use super::control::finish_loop_exit;
use super::handshake::{
    read_connect_packet, resolve_client_id, run_enhanced_auth_stream, send_connack_reject,
    setup_handshake, HandshakeInput, HandshakeSession,
};
use super::loop_runner::{run_connection_loop, ConnTransport, IoReady, ReadOutcome};
use super::{peer_cert_der_from_tls, PrefixedStream};
use crate::broker::Broker;
use crate::listener_mgr::ListenerRuntimeOpts;
use crate::metrics::BrokerMetrics;
use crate::session::Session;
use crate::tls::ReloadableTlsAcceptor;
use bytes::BytesMut;
use relayx_gateway::read_proxy_header;
use relayx_proto::{CodecError, ProtocolVersion, ReasonCode};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

/// Serve MQTT over TLS / mTLS (`rustls`) with a static `TlsAcceptor`.
pub async fn serve_tls(
    broker: Arc<Broker>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    serve_tls_reloadable(
        broker,
        listener,
        ReloadableTlsAcceptor::from_acceptor(acceptor),
        shutdown_rx,
    )
    .await
}

/// Serve MQTT over TLS / mTLS (`rustls`) with hot-reloadable certificate rotation.
///
/// Snapshots the active `Arc<TlsAcceptor>` per accepted connection without holding any lock
/// across `.await`, and boxes the connection handler so per-task memory stays minimal.
pub async fn serve_tls_reloadable(
    broker: Arc<Broker>,
    listener: TcpListener,
    acceptor: ReloadableTlsAcceptor,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let local_addr = listener.local_addr()?;
    tracing::info!("relayx MQTT TLS/mTLS listener started on {}", local_addr);

    loop {
        tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        if !broker.is_accepting() || !broker.security.check_conn_rate() {
                            drop(stream);
                            continue;
                        }
                        let cfg = broker.config_snapshot();
                        if cfg.tcp_nodelay {
                            let _ = stream.set_nodelay(true);
                        }
                        let broker_c = Arc::clone(&broker);
                        let acc = acceptor.current();
                        if cfg.proxy_protocol {
                            tokio::spawn(Box::pin(accept_tls_proxy_connection(broker_c, stream, peer, acc)));
                        } else {
                            tokio::spawn(Box::pin(accept_tls_direct_connection(broker_c, stream, peer, acc)));
                        }
                    }
                    Err(e) => {
                        tracing::warn!("TLS accept error: {}", e);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Serve MQTT over TLS / mTLS under [`crate::ListenerManager`] control with per-listener limits.
pub(crate) async fn serve_tls_managed(
    broker: Arc<Broker>,
    listener: TcpListener,
    acceptor: ReloadableTlsAcceptor,
    opts: Arc<ListenerRuntimeOpts>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let local_addr = listener.local_addr()?;
    tracing::info!(
        "relayx managed MQTT TLS/mTLS listener started on {}",
        local_addr
    );

    loop {
        tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        if !broker.is_accepting() || !broker.security.check_conn_rate() {
                            drop(stream);
                            continue;
                        }
                        let Some(guard) = opts.try_accept_connection() else {
                            drop(stream);
                            continue;
                        };
                        if broker.config_snapshot().tcp_nodelay {
                            let _ = stream.set_nodelay(true);
                        }
                        let broker_c = Arc::clone(&broker);
                        let acc = acceptor.current();
                        let proxy = opts.proxy_protocol;
                        tokio::spawn(Box::pin(async move {
                            let _conn_guard = guard;
                            if proxy {
                                accept_tls_proxy_connection(broker_c, stream, peer, acc).await;
                            } else {
                                accept_tls_direct_connection(broker_c, stream, peer, acc).await;
                            }
                        }));
                    }
                    Err(e) => {
                        tracing::warn!("Managed TLS accept error: {}", e);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("Stopping managed MQTT TLS listener on {}", local_addr);
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn accept_tls_direct_connection(
    broker: Arc<Broker>,
    stream: TcpStream,
    peer: SocketAddr,
    acc: Arc<TlsAcceptor>,
) {
    if let Ok(Ok(tls_stream)) =
        tokio::time::timeout(Duration::from_secs(10), acc.accept(stream)).await
    {
        let peer_cert_der = peer_cert_der_from_tls(&tls_stream);
        Box::pin(handle_async_stream(
            broker,
            tls_stream,
            peer,
            "tls",
            peer_cert_der,
        ))
        .await;
    }
}

async fn accept_tls_proxy_connection(
    broker: Arc<Broker>,
    mut stream: TcpStream,
    peer: SocketAddr,
    acc: Arc<TlsAcceptor>,
) {
    let mut pre_buf = BytesMut::with_capacity(128);
    let handshake_timeout = Duration::from_secs(broker.config_snapshot().handshake_timeout_secs);
    if let Ok(Ok((_hdr, real_peer))) = tokio::time::timeout(
        handshake_timeout,
        read_proxy_header(&mut stream, &mut pre_buf, peer),
    )
    .await
    {
        let wrapped = PrefixedStream {
            prefix: pre_buf,
            inner: stream,
        };
        if let Ok(Ok(tls_stream)) =
            tokio::time::timeout(Duration::from_secs(10), acc.accept(wrapped)).await
        {
            let peer_cert_der = peer_cert_der_from_tls(&tls_stream);
            Box::pin(handle_async_stream(
                broker,
                tls_stream,
                real_peer,
                "tls",
                peer_cert_der,
            ))
            .await;
        }
    }
}

struct AsyncStreamTransport<S> {
    stream: S,
    transport: &'static str,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ConnTransport for AsyncStreamTransport<S> {
    const SUPPORTS_ASYNC_WRITABLE: bool = false;

    async fn next_io_event(
        &mut self,
        _want_write: bool,
        read_buf: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) -> IoReady {
        match self.stream.read_buf(read_buf).await {
            Ok(0) | Err(_) => IoReady::Read(ReadOutcome::Closed),
            Ok(n) => {
                metrics
                    .bytes_received
                    .fetch_add(n as u64, Ordering::Relaxed);
                IoReady::Read(ReadOutcome::Data {
                    bytes: n,
                    hit_batch_limit: false,
                    eof: false,
                })
            }
        }
    }

    fn flush_blocking<'a>(
        &'a mut self,
        write_buf: &'a mut BytesMut,
        metrics: &'a BrokerMetrics,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(flush_all_blocking(&mut self.stream, write_buf, metrics))
    }

    fn flush_outbound<'a>(
        &'a mut self,
        write_buf: &'a mut BytesMut,
        session: &'a Session,
        metrics: &'a BrokerMetrics,
        fs_max_mailbox: usize,
    ) -> Pin<Box<dyn Future<Output = FlushOutcome> + Send + 'a>> {
        Box::pin(flush_stream_checked(
            &mut self.stream,
            write_buf,
            session,
            metrics,
            fs_max_mailbox,
        ))
    }

    fn force_shutdown(
        &mut self,
        broker: &Broker,
        hs: &mut HandshakeSession,
        write_buf: &mut BytesMut,
        msgs: u64,
        _write_stalled: bool,
    ) {
        trigger_force_shutdown_generic(broker, hs, write_buf, msgs, self.transport);
    }
}

async fn async_stream_handshake<S>(
    broker: &Arc<Broker>,
    stream: &mut S,
    peer: SocketAddr,
    transport: &'static str,
    peer_cert_der: Option<Vec<u8>>,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
) -> Option<HandshakeSession>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let cfg = broker.config_snapshot();
    let handshake_timeout = Duration::from_secs(cfg.handshake_timeout_secs);
    let connect_pkt = match tokio::time::timeout(
        handshake_timeout,
        read_connect_packet(stream, read_buf, cfg.max_packet_size),
    )
    .await
    {
        Ok(Ok(pkt)) => pkt,
        Ok(Err(CodecError::UnsupportedProtocolVersion)) => {
            send_connack_reject(
                broker,
                stream,
                ProtocolVersion::V311,
                ReasonCode::UnsupportedProtocolVersion,
            )
            .await;
            return None;
        }
        _ => return None,
    };

    let (client_id, assigned_client_id) = match resolve_client_id(&connect_pkt) {
        Ok(ids) => ids,
        Err((ver, rc)) => {
            send_connack_reject(broker, stream, ver, rc).await;
            return None;
        }
    };
    let peer_ip_str = peer.ip().to_string();
    let enhanced_auth = match run_enhanced_auth_stream(
        broker,
        stream,
        read_buf,
        &connect_pkt,
        client_id.as_str(),
        &peer_ip_str,
        handshake_timeout,
    )
    .await
    {
        Ok(ea) => ea,
        Err((ver, rc)) => {
            send_connack_reject(broker, stream, ver, rc).await;
            return None;
        }
    };

    match setup_handshake(
        broker,
        HandshakeInput {
            connect_pkt,
            client_id,
            assigned_client_id,
            enhanced_auth,
            peer_cert_der,
            peer,
            transport,
        },
        write_buf,
    )
    .await
    {
        Ok(h) => Some(h),
        Err((ver, rc)) => {
            send_connack_reject(broker, stream, ver, rc).await;
            None
        }
    }
}

async fn handle_async_stream<S>(
    broker: Arc<Broker>,
    mut stream: S,
    peer: SocketAddr,
    transport: &'static str,
    peer_cert_der: Option<Vec<u8>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut read_buf = BytesMut::with_capacity(1024);
    let mut write_buf = BytesMut::with_capacity(512);

    let Some(mut hs) = Box::pin(async_stream_handshake(
        &broker,
        &mut stream,
        peer,
        transport,
        peer_cert_der,
        &mut read_buf,
        &mut write_buf,
    ))
    .await
    else {
        return;
    };

    let exit = run_connection_loop(
        &broker,
        AsyncStreamTransport { stream, transport },
        &mut hs,
        &mut read_buf,
        &mut write_buf,
    )
    .await;
    Box::pin(finish_loop_exit(&broker, hs, exit)).await;
}

#[tokio::test]
async fn kick_interrupts_partial_tls_transport_connack() {
    use relayx_proto::{encode_packet, ConnectPacket, Packet};
    use tokio::io::AsyncWriteExt;
    let broker = Broker::new(crate::BrokerConfig {
        write_timeout_secs: 0,
        ..Default::default()
    });
    let (mut peer, stream) = tokio::io::duplex(1);
    let task = tokio::spawn(handle_async_stream(
        broker.clone(),
        stream,
        "127.0.0.1:8883".parse().unwrap(),
        "tls",
        None,
    ));
    let mut buf = BytesMut::new();
    encode_packet(
        &Packet::Connect(ConnectPacket {
            protocol_version: ProtocolVersion::V5,
            client_id: "stalled".into(),
            clean_start: true,
            keep_alive: 0,
            username: None,
            password: None,
            will: None,
            properties: None,
        }),
        ProtocolVersion::V5,
        &mut buf,
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        peer.write_all(&buf).await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 0x20);
        assert!(broker.cm.kick_local("stalled").await);
        task.await.unwrap();
    })
    .await
    .unwrap();
    let mut tail = Vec::new();
    peer.read_to_end(&mut tail).await.unwrap();
    assert!(tail.len() <= 1);
}
