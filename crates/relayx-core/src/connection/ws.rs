//! WebSocket (`ws://`) and WSS (`wss://`) listeners and RFC 6455 [`ConnTransport`] adapter.

use super::backpressure::{flush_ws_checked, trigger_force_shutdown_generic, FlushOutcome};
use super::control::finish_loop_exit;
use super::handshake::{
    resolve_client_id, run_enhanced_auth_ws, setup_handshake, HandshakeInput, HandshakeSession,
};
use super::loop_runner::{run_connection_loop, ConnTransport, IoReady, ReadOutcome};
use super::{peer_cert_der_from_tls, PrefixedStream};
use crate::broker::Broker;
use crate::listener_mgr::ListenerRuntimeOpts;
use crate::metrics::BrokerMetrics;
use crate::session::Session;
use crate::tls::ReloadableTlsAcceptor;
use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt};
use relayx_gateway::read_proxy_header;
use relayx_proto::{
    decode_packet, encode_packet, CodecError, ConnAckPacket, DecodeOptions, Packet,
    ProtocolVersion, ReasonCode,
};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;

/// Serve MQTT over WebSocket (`ws://host:8083/mqtt`) or WSS (`wss://host:8084/mqtt`) with a static acceptor.
pub async fn serve_ws(
    broker: Arc<Broker>,
    listener: TcpListener,
    tls_acceptor: Option<TlsAcceptor>,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    serve_ws_reloadable(
        broker,
        listener,
        tls_acceptor.map(ReloadableTlsAcceptor::from_acceptor),
        shutdown_rx,
    )
    .await
}

/// Serve MQTT over WebSocket (`ws://`) or WSS (`wss://`) with hot-reloadable TLS certificates.
pub async fn serve_ws_reloadable(
    broker: Arc<Broker>,
    listener: TcpListener,
    tls_acceptor: Option<ReloadableTlsAcceptor>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let local_addr = listener.local_addr()?;
    let label = if tls_acceptor.is_some() { "WSS" } else { "WS" };
    tracing::info!(
        "relayx MQTT {} listener started on {}{}",
        label,
        local_addr,
        broker.config.ws_path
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
                        if broker.config.tcp_nodelay {
                            let _ = stream.set_nodelay(true);
                        }
                        let broker_c = Arc::clone(&broker);
                        let acc = tls_acceptor.as_ref().map(ReloadableTlsAcceptor::current);
                        let ws_path = broker_c.config.ws_path.clone();
                        if broker_c.config.proxy_protocol {
                            tokio::spawn(Box::pin(accept_ws_proxy_connection(broker_c, stream, peer, acc, ws_path)));
                        } else if let Some(tls) = acc {
                            tokio::spawn(Box::pin(accept_wss_direct_connection(broker_c, stream, peer, tls, ws_path)));
                        } else {
                            tokio::spawn(Box::pin(handle_ws_connection(broker_c, stream, peer, "ws", None, ws_path)));
                        }
                    }
                    Err(e) => {
                        tracing::warn!("{} accept error: {}", label, e);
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

/// Serve MQTT over WebSocket (`ws://`) or WSS (`wss://`) under [`crate::ListenerManager`] control.
pub(crate) async fn serve_ws_managed(
    broker: Arc<Broker>,
    listener: TcpListener,
    tls_acceptor: Option<ReloadableTlsAcceptor>,
    opts: Arc<ListenerRuntimeOpts>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let local_addr = listener.local_addr()?;
    let label = if tls_acceptor.is_some() { "WSS" } else { "WS" };
    tracing::info!(
        "relayx managed MQTT {} listener started on {}{}",
        label,
        local_addr,
        opts.ws_path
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
                        if broker.config.tcp_nodelay {
                            let _ = stream.set_nodelay(true);
                        }
                        let broker_c = Arc::clone(&broker);
                        let acc = tls_acceptor.as_ref().map(ReloadableTlsAcceptor::current);
                        let proxy = opts.proxy_protocol;
                        let ws_path = opts.ws_path.clone();
                        tokio::spawn(Box::pin(async move {
                            let _conn_guard = guard;
                            if proxy {
                                accept_ws_proxy_connection(broker_c, stream, peer, acc, ws_path).await;
                            } else if let Some(tls) = acc {
                                accept_wss_direct_connection(broker_c, stream, peer, tls, ws_path).await;
                            } else {
                                handle_ws_connection(broker_c, stream, peer, "ws", None, ws_path).await;
                            }
                        }));
                    }
                    Err(e) => {
                        tracing::warn!("Managed {} accept error: {}", label, e);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("Stopping managed MQTT {} listener on {}", label, local_addr);
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn accept_wss_direct_connection(
    broker: Arc<Broker>,
    stream: TcpStream,
    peer: SocketAddr,
    tls: Arc<TlsAcceptor>,
    ws_path: String,
) {
    if let Ok(Ok(tls_s)) = tokio::time::timeout(Duration::from_secs(10), tls.accept(stream)).await {
        let peer_cert_der = peer_cert_der_from_tls(&tls_s);
        Box::pin(handle_ws_connection(
            broker,
            tls_s,
            peer,
            "wss",
            peer_cert_der,
            ws_path,
        ))
        .await;
    }
}

async fn accept_ws_proxy_connection(
    broker: Arc<Broker>,
    mut stream: TcpStream,
    peer: SocketAddr,
    acc: Option<Arc<TlsAcceptor>>,
    ws_path: String,
) {
    let mut pre_buf = BytesMut::with_capacity(128);
    let handshake_timeout = Duration::from_secs(broker.config.handshake_timeout_secs);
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
        if let Some(tls) = acc {
            if let Ok(Ok(tls_s)) =
                tokio::time::timeout(Duration::from_secs(10), tls.accept(wrapped)).await
            {
                let peer_cert_der = peer_cert_der_from_tls(&tls_s);
                Box::pin(handle_ws_connection(
                    broker,
                    tls_s,
                    real_peer,
                    "wss",
                    peer_cert_der,
                    ws_path,
                ))
                .await;
            }
        } else {
            Box::pin(handle_ws_connection(
                broker, wrapped, real_peer, "ws", None, ws_path,
            ))
            .await;
        }
    }
}

struct WsTransport<S> {
    ws: WebSocketStream<S>,
    transport: &'static str,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ConnTransport for WsTransport<S> {
    const SUPPORTS_ASYNC_WRITABLE: bool = false;

    async fn next_io_event(
        &mut self,
        _want_write: bool,
        read_buf: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) -> IoReady {
        match self.ws.next().await {
            Some(Ok(WsMessage::Binary(data))) => {
                let len = data.len();
                metrics
                    .bytes_received
                    .fetch_add(len as u64, Ordering::Relaxed);
                read_buf.extend_from_slice(&data);
                IoReady::Read(ReadOutcome::Data {
                    bytes: len,
                    hit_batch_limit: false,
                    eof: false,
                })
            }
            Some(Ok(WsMessage::Ping(p))) => {
                let _ = self.ws.send(WsMessage::Pong(p)).await;
                IoReady::Read(ReadOutcome::KeepAliveActivity)
            }
            Some(Ok(WsMessage::Pong(_))) => IoReady::Read(ReadOutcome::KeepAliveActivity),
            _ => IoReady::Read(ReadOutcome::Closed),
        }
    }

    fn flush_blocking<'a>(
        &'a mut self,
        write_buf: &'a mut BytesMut,
        metrics: &'a BrokerMetrics,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if write_buf.is_empty() {
                return Ok(());
            }
            let len = write_buf.len() as u64;
            self.ws
                .send(WsMessage::Binary(write_buf.split().freeze()))
                .await
                .map_err(io::Error::other)?;
            metrics.bytes_sent.fetch_add(len, Ordering::Relaxed);
            Ok(())
        })
    }

    fn flush_outbound<'a>(
        &'a mut self,
        write_buf: &'a mut BytesMut,
        session: &'a Session,
        metrics: &'a BrokerMetrics,
        fs_max_mailbox: usize,
    ) -> Pin<Box<dyn Future<Output = FlushOutcome> + Send + 'a>> {
        Box::pin(flush_ws_checked(
            &mut self.ws,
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

async fn send_ws_connack_reject<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    write_buf: &mut BytesMut,
    ver: ProtocolVersion,
    rc: ReasonCode,
) {
    encode_packet(
        &Packet::ConnAck(ConnAckPacket {
            session_present: false,
            reason_code: rc,
            properties: None,
        }),
        ver,
        write_buf,
    );
    let _ = ws.send(WsMessage::Binary(write_buf.split().freeze())).await;
}

async fn ws_handshake<S>(
    broker: &Arc<Broker>,
    ws: &mut WebSocketStream<S>,
    peer: SocketAddr,
    transport: &'static str,
    peer_cert_der: Option<Vec<u8>>,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
) -> Option<HandshakeSession>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let handshake_timeout = Duration::from_secs(broker.config.handshake_timeout_secs);
    let connect_opts = DecodeOptions {
        protocol_version: ProtocolVersion::V311,
        max_packet_size: broker.config.max_packet_size,
    };
    let connect_pkt = match tokio::time::timeout(handshake_timeout, async {
        loop {
            if let Some(pkt) = decode_packet(read_buf, connect_opts)? {
                return match pkt {
                    Packet::Connect(c) => Ok(c),
                    _ => Err(CodecError::ProtocolError("first packet must be CONNECT")),
                };
            }
            match ws.next().await {
                Some(Ok(WsMessage::Binary(data))) => read_buf.extend_from_slice(&data),
                Some(Ok(WsMessage::Ping(p))) => {
                    let _ = ws.send(WsMessage::Pong(p)).await;
                }
                _ => return Err(CodecError::MalformedPacket("WS closed during handshake")),
            }
        }
    })
    .await
    {
        Ok(Ok(pkt)) => pkt,
        _ => return None,
    };

    let (client_id, assigned_client_id) = match resolve_client_id(&connect_pkt) {
        Ok(ids) => ids,
        Err((ver, rc)) => {
            send_ws_connack_reject(ws, write_buf, ver, rc).await;
            return None;
        }
    };
    let peer_ip_str = peer.ip().to_string();
    let enhanced_auth = match run_enhanced_auth_ws(
        broker,
        ws,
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
            send_ws_connack_reject(ws, write_buf, ver, rc).await;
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
            send_ws_connack_reject(ws, write_buf, ver, rc).await;
            None
        }
    }
}

async fn handle_ws_connection<S>(
    broker: Arc<Broker>,
    stream: S,
    peer: SocketAddr,
    transport: &'static str,
    peer_cert_der: Option<Vec<u8>>,
    expected_path: String,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let callback = move |req: &Request, mut resp: Response| -> Result<Response, ErrorResponse> {
        let path = req.uri().path();
        if !expected_path.is_empty() && path != expected_path && path != "/" {
            let mut err = ErrorResponse::new(Some("Not Found".to_string()));
            *err.status_mut() = tokio_tungstenite::tungstenite::http::StatusCode::NOT_FOUND;
            return Err(err);
        }
        // Negotiate MQTT WebSocket subprotocol (`mqtt`, `mqttv3.1`, `mqttv3.1.1`)
        if let Some(proto_hdr) = req.headers().get("sec-websocket-protocol") {
            if let Ok(val) = proto_hdr.to_str() {
                let chosen = val
                    .split(',')
                    .map(|s| s.trim())
                    .find(|p| p.eq_ignore_ascii_case("mqtt") || p.starts_with("mqtt"))
                    .unwrap_or("mqtt");
                if let Ok(hv) = chosen.parse() {
                    resp.headers_mut().insert("sec-websocket-protocol", hv);
                }
            }
        }
        Ok(resp)
    };

    let Ok(mut ws) = Box::pin(tokio_tungstenite::accept_hdr_async(stream, callback)).await else {
        return;
    };

    let mut read_buf = BytesMut::with_capacity(1024);
    let mut write_buf = BytesMut::with_capacity(512);

    let Some(mut hs) = Box::pin(ws_handshake(
        &broker,
        &mut ws,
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
        WsTransport { ws, transport },
        &mut hs,
        &mut read_buf,
        &mut write_buf,
    )
    .await;
    Box::pin(finish_loop_exit(&broker, hs, exit)).await;
}
