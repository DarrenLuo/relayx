//! High-speed plain TCP listener and thin [`ConnTransport`] adapter for `TcpStream`.

use super::backpressure::{
    flush_all_blocking, flush_try_write, trigger_force_shutdown_tcp, FlushOutcome,
};
use super::control::finish_loop_exit;
use super::handshake::{
    read_connect_packet, resolve_client_id, run_enhanced_auth_stream, send_connack_reject,
    setup_handshake, HandshakeInput, HandshakeSession,
};
use super::loop_runner::{run_connection_loop, ConnTransport, IoReady, ReadOutcome};
use super::READ_BATCH_LIMIT;
use crate::broker::Broker;
use crate::listener_mgr::ListenerRuntimeOpts;
use crate::metrics::BrokerMetrics;
use crate::session::Session;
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
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// Serve MQTT over plain TCP until `shutdown_rx` signals.
pub async fn serve(
    broker: Arc<Broker>,
    listener: TcpListener,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let local_addr = listener.local_addr()?;
    tracing::info!("relayx MQTT TCP listener started on {}", local_addr);

    broker.spawn_sys_publisher(shutdown_rx.clone());

    loop {
        tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        if !broker.is_accepting() || !broker.security.check_conn_rate() {
                            drop(stream);
                            continue;
                        }
                        if broker.config_snapshot().tcp_nodelay {
                            let _ = stream.set_nodelay(true);
                        }
                        let broker_c = Arc::clone(&broker);
                        let task = broker.cm.begin_connection_task();
                        tokio::spawn(async move {
                            let _task = task;
                            handle_tcp_connection(broker_c, stream, peer).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!("TCP accept error: {}", e);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("Shutting down relayx TCP listener...");
                    broker.shutdown_subsystems();
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Serve MQTT over plain TCP under [`crate::ListenerManager`] control with per-listener
/// `max_connections` / `max_conn_rate` enforcement and isolated single-listener shutdown.
pub(crate) async fn serve_tcp_managed(
    broker: Arc<Broker>,
    listener: TcpListener,
    opts: Arc<ListenerRuntimeOpts>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let local_addr = listener.local_addr()?;
    tracing::info!("relayx managed MQTT TCP listener started on {}", local_addr);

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
                        let proxy_protocol = opts.proxy_protocol;
                        let task = broker.cm.begin_connection_task();
                        tokio::spawn(async move {
                            let _task = task;
                            let _conn_guard = guard;
                            if proxy_protocol == broker_c.config.proxy_protocol {
                                handle_tcp_connection(broker_c, stream, peer).await;
                            } else {
                                Box::pin(handle_tcp_connection_with_proxy(
                                    broker_c,
                                    stream,
                                    peer,
                                    proxy_protocol,
                                ))
                                .await;
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!("Managed TCP accept error: {}", e);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("Stopping managed MQTT TCP listener on {}", local_addr);
                    break;
                }
            }
        }
    }

    Ok(())
}

struct TcpTransport {
    stream: TcpStream,
}

impl ConnTransport for TcpTransport {
    const SUPPORTS_ASYNC_WRITABLE: bool = true;

    async fn next_io_event(
        &mut self,
        want_write: bool,
        read_buf: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) -> IoReady {
        tokio::select! {
            res = self.stream.writable(), if want_write => {
                if res.is_ok() {
                    IoReady::Writable
                } else {
                    IoReady::Read(ReadOutcome::Closed)
                }
            }
            res = self.stream.readable() => {
                if res.is_err() {
                    return IoReady::Read(ReadOutcome::Closed);
                }
                IoReady::Read(read_tcp_batch(&self.stream, read_buf, metrics))
            }
        }
    }

    #[inline]
    fn try_flush_sync(
        &mut self,
        write_buf: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) -> Option<io::Result<()>> {
        Some(flush_try_write(&self.stream, write_buf, metrics))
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
        _write_buf: &'a mut BytesMut,
        _session: &'a Session,
        _metrics: &'a BrokerMetrics,
        _fs_max_mailbox: usize,
    ) -> Pin<Box<dyn Future<Output = FlushOutcome> + Send + 'a>> {
        Box::pin(async { FlushOutcome::Ok })
    }

    fn force_shutdown(
        &mut self,
        broker: &Broker,
        hs: &mut HandshakeSession,
        write_buf: &mut BytesMut,
        msgs: u64,
        write_stalled: bool,
    ) {
        trigger_force_shutdown_tcp(broker, hs, write_buf, msgs, &self.stream, write_stalled);
    }
}

fn read_tcp_batch(
    stream: &TcpStream,
    read_buf: &mut BytesMut,
    metrics: &BrokerMetrics,
) -> ReadOutcome {
    let mut eof = false;
    let mut total_read = 0usize;
    let mut hit_batch_limit = false;
    loop {
        match stream.try_read_buf(read_buf) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(n) => {
                total_read += n;
                if read_buf.len() >= READ_BATCH_LIMIT {
                    hit_batch_limit = true;
                    break;
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => return ReadOutcome::Closed,
        }
    }
    if total_read > 0 {
        metrics
            .bytes_received
            .fetch_add(total_read as u64, Ordering::Relaxed);
    } else if eof {
        return ReadOutcome::Closed;
    }
    ReadOutcome::Data {
        bytes: total_read,
        hit_batch_limit,
        eof,
    }
}

async fn tcp_handshake(
    broker: &Arc<Broker>,
    stream: &mut TcpStream,
    mut peer: SocketAddr,
    proxy_protocol: bool,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
) -> Option<HandshakeSession> {
    let cfg = broker.config_snapshot();
    let handshake_timeout = Duration::from_secs(cfg.handshake_timeout_secs);
    if proxy_protocol {
        match tokio::time::timeout(handshake_timeout, read_proxy_header(stream, read_buf, peer))
            .await
        {
            Ok(Ok((_hdr, real_peer))) => peer = real_peer,
            _ => return None,
        }
    }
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
            peer_cert_der: None,
            peer,
            transport: "tcp",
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

pub(super) async fn handle_tcp_connection(
    broker: Arc<Broker>,
    mut stream: TcpStream,
    peer: SocketAddr,
) {
    let mut read_buf = BytesMut::with_capacity(512);
    let mut write_buf = BytesMut::with_capacity(256);

    // Box the entire handshake future so `ConnectPacket`, `EnhancedAuthState`, `setup_handshake`,
    // and `reqwest` AuthN futures are NOT retained in the steady-state per-connection task slab.
    let proxy_protocol = broker.config.proxy_protocol;
    let Some(mut hs) = Box::pin(tcp_handshake(
        &broker,
        &mut stream,
        peer,
        proxy_protocol,
        &mut read_buf,
        &mut write_buf,
    ))
    .await
    else {
        return;
    };

    let exit = Box::pin(run_connection_loop(
        &broker,
        TcpTransport { stream },
        &mut hs,
        &mut read_buf,
        &mut write_buf,
    ))
    .await;
    Box::pin(finish_loop_exit(&broker, hs, exit)).await;
}

async fn handle_tcp_connection_with_proxy(
    broker: Arc<Broker>,
    mut stream: TcpStream,
    peer: SocketAddr,
    proxy_protocol: bool,
) {
    let mut read_buf = BytesMut::with_capacity(512);
    let mut write_buf = BytesMut::with_capacity(256);

    let Some(mut hs) = Box::pin(tcp_handshake(
        &broker,
        &mut stream,
        peer,
        proxy_protocol,
        &mut read_buf,
        &mut write_buf,
    ))
    .await
    else {
        return;
    };

    let exit = Box::pin(run_connection_loop(
        &broker,
        TcpTransport { stream },
        &mut hs,
        &mut read_buf,
        &mut write_buf,
    ))
    .await;
    Box::pin(finish_loop_exit(&broker, hs, exit)).await;
}
