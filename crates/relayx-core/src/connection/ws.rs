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
use tokio_tungstenite::tungstenite::{protocol::WebSocketConfig, Message as WsMessage};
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
    let ws_path_default = broker.config_snapshot().ws_path.clone();
    let label = if tls_acceptor.is_some() { "WSS" } else { "WS" };
    tracing::info!(
        "relayx MQTT {} listener started on {}{}",
        label,
        local_addr,
        ws_path_default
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
                        let cfg = broker.config_snapshot();
                        if cfg.tcp_nodelay {
                            let _ = stream.set_nodelay(true);
                        }
                        let broker_c = Arc::clone(&broker);
                        let acc = tls_acceptor.as_ref().map(ReloadableTlsAcceptor::current);
                        let ws_path = ws_path_default.clone();
                        if cfg.proxy_protocol {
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
                        if broker.config_snapshot().tcp_nodelay {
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
    if let Ok(Ok(tls_s)) = tokio::time::timeout(
        Duration::from_secs(broker.config_snapshot().handshake_timeout_secs),
        tls.accept(stream),
    )
    .await
    {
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
        if let Some(tls) = acc {
            if let Ok(Ok(tls_s)) =
                tokio::time::timeout(handshake_timeout, tls.accept(wrapped)).await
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

use super::backpressure::with_write_timeout;

struct WsTransport<S> {
    write_timeout_secs: u64,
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
                if !matches!(
                    with_write_timeout(self.write_timeout_secs, self.ws.send(WsMessage::Pong(p)))
                        .await,
                    Ok(Ok(()))
                ) {
                    return IoReady::Read(ReadOutcome::Closed);
                }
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
    broker: &Broker,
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
    let _ = with_write_timeout(
        broker.config_snapshot().write_timeout_secs,
        ws.send(WsMessage::Binary(write_buf.split().freeze())),
    )
    .await;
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
    let cfg = broker.config_snapshot();
    let handshake_timeout = Duration::from_secs(cfg.handshake_timeout_secs);
    let connect_opts = DecodeOptions {
        protocol_version: ProtocolVersion::V311,
        max_packet_size: cfg.max_packet_size,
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
                    if !matches!(
                        with_write_timeout(cfg.write_timeout_secs, ws.send(WsMessage::Pong(p)))
                            .await,
                        Ok(Ok(()))
                    ) {
                        return Err(CodecError::MalformedPacket("WS pong failed"));
                    }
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
            send_ws_connack_reject(broker, ws, write_buf, ver, rc).await;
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
            send_ws_connack_reject(broker, ws, write_buf, ver, rc).await;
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
            send_ws_connack_reject(broker, ws, write_buf, ver, rc).await;
            None
        }
    }
}

async fn accept_upgrade<S: AsyncRead + AsyncWrite + Unpin>(
    broker: &Broker,
    stream: S,
    expected_path: String,
) -> Option<WebSocketStream<S>> {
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

    let cfg = broker.config_snapshot();
    let limit = cfg.max_packet_size.max(256);
    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(limit);
    ws_cfg.max_frame_size = Some(limit);
    tokio::time::timeout(
        Duration::from_secs(cfg.handshake_timeout_secs),
        tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_cfg)),
    )
    .await
    .ok()?
    .ok()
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
    let Some(mut ws) = Box::pin(accept_upgrade(&broker, stream, expected_path)).await else {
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
        WsTransport {
            ws,
            transport,
            write_timeout_secs: broker.config_snapshot().write_timeout_secs,
        },
        &mut hs,
        &mut read_buf,
        &mut write_buf,
    )
    .await;
    Box::pin(finish_loop_exit(&broker, hs, exit)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio_tungstenite::tungstenite::Error;

    #[tokio::test]
    async fn incomplete_upgrade_times_out() {
        let broker = Broker::new(crate::BrokerConfig {
            handshake_timeout_secs: 1,
            ..Default::default()
        });
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(b"GET /mqtt HTTP/1.1\r\n").await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            accept_upgrade(&broker, server, "/mqtt".into()),
        )
        .await
        .unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn oversized_binary_frame_fails_before_mqtt_copy() {
        let broker = Broker::new(crate::BrokerConfig {
            max_packet_size: 512,
            ..Default::default()
        });
        let (client, server) = tokio::io::duplex(4096);
        let (client, server) = tokio::join!(
            tokio_tungstenite::client_async("ws://localhost/mqtt", client),
            accept_upgrade(&broker, server, "/mqtt".into()),
        );
        let (mut client, _) = client.unwrap();
        let mut ws = server.unwrap();
        assert_eq!(ws.get_config().max_message_size, Some(512));
        assert_eq!(ws.get_config().max_frame_size, Some(512));
        client
            .send(WsMessage::Binary(vec![0; 513].into()))
            .await
            .unwrap();
        assert!(matches!(ws.next().await, Some(Err(Error::Capacity(_)))));
    }
}
