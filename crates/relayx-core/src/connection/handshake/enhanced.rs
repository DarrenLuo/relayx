//! MQTT 5.0 Enhanced Authentication (`AUTH` packet `0x18`) handshake loop over stream & WS transports.

use super::{read_auth_packet, EnhancedAuthResult, HandshakeErr};
use crate::broker::Broker;
use crate::connection::backpressure::{flush_all_blocking, with_write_timeout};
use crate::enhanced_auth::{build_auth_packet, EnhancedAuthOutcome, EnhancedAuthState};
use bytes::{Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use relayx_proto::{
    decode_packet, encode_packet, AuthPacket, CodecError, ConnectPacket, DecodeOptions, Packet,
    ProtocolVersion, ReasonCode,
};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;

type EnhancedAuthInit = (EnhancedAuthState, Option<Bytes>);

trait EnhancedAuthIo {
    async fn send_packet(&mut self, broker: &Broker, buf: &mut BytesMut) -> Result<(), ()>;
    async fn read_packet(
        &mut self,
        read_buf: &mut BytesMut,
        opts: DecodeOptions,
    ) -> Result<AuthPacket, CodecError>;
}

struct StreamAuthIo<'a, S>(&'a mut S);

impl<S: AsyncRead + AsyncWrite + Unpin> EnhancedAuthIo for StreamAuthIo<'_, S> {
    async fn send_packet(&mut self, broker: &Broker, buf: &mut BytesMut) -> Result<(), ()> {
        flush_all_blocking(self.0, buf, &broker.metrics)
            .await
            .map_err(|_| ())
    }

    async fn read_packet(
        &mut self,
        read_buf: &mut BytesMut,
        opts: DecodeOptions,
    ) -> Result<AuthPacket, CodecError> {
        read_auth_packet(self.0, read_buf, opts).await
    }
}

struct WsAuthIo<'a, S>(&'a mut WebSocketStream<S>, u64);

impl<S: AsyncRead + AsyncWrite + Unpin> EnhancedAuthIo for WsAuthIo<'_, S> {
    async fn send_packet(&mut self, broker: &Broker, buf: &mut BytesMut) -> Result<(), ()> {
        let len = buf.len() as u64;
        self.0
            .send(WsMessage::Binary(buf.split().freeze()))
            .await
            .map_err(|_| ())?;
        broker.metrics.bytes_sent.fetch_add(len, Ordering::Relaxed);
        Ok(())
    }

    async fn read_packet(
        &mut self,
        read_buf: &mut BytesMut,
        opts: DecodeOptions,
    ) -> Result<AuthPacket, CodecError> {
        loop {
            if let Some(pkt) = decode_packet(read_buf, opts)? {
                return match pkt {
                    Packet::Auth(a) => Ok(a),
                    _ => Err(CodecError::ProtocolError("expected AUTH packet")),
                };
            }
            match self.0.next().await {
                Some(Ok(WsMessage::Binary(data))) => read_buf.extend_from_slice(&data),
                Some(Ok(WsMessage::Ping(p))) => {
                    if !matches!(
                        with_write_timeout(self.1, self.0.send(WsMessage::Pong(p))).await,
                        Ok(Ok(()))
                    ) {
                        return Err(CodecError::MalformedPacket("WS pong failed during AUTH"));
                    }
                }
                _ => return Err(CodecError::MalformedPacket("WS closed during AUTH")),
            }
        }
    }
}

pub(in crate::connection) async fn run_enhanced_auth_stream<S: AsyncRead + AsyncWrite + Unpin>(
    broker: &Broker,
    stream: &mut S,
    read_buf: &mut BytesMut,
    connect_pkt: &ConnectPacket,
    client_id: &str,
    peer_ip: &str,
    timeout: Duration,
) -> Result<Option<EnhancedAuthResult>, HandshakeErr> {
    run_enhanced_auth_loop(
        broker,
        &mut StreamAuthIo(stream),
        read_buf,
        connect_pkt,
        client_id,
        peer_ip,
        timeout,
    )
    .await
}

pub(in crate::connection) async fn run_enhanced_auth_ws<S: AsyncRead + AsyncWrite + Unpin>(
    broker: &Broker,
    ws: &mut WebSocketStream<S>,
    read_buf: &mut BytesMut,
    connect_pkt: &ConnectPacket,
    client_id: &str,
    peer_ip: &str,
    timeout: Duration,
) -> Result<Option<EnhancedAuthResult>, HandshakeErr> {
    run_enhanced_auth_loop(
        broker,
        &mut WsAuthIo(ws, broker.config.write_timeout_secs),
        read_buf,
        connect_pkt,
        client_id,
        peer_ip,
        timeout,
    )
    .await
}

async fn run_enhanced_auth_loop<T: EnhancedAuthIo>(
    broker: &Broker,
    io: &mut T,
    read_buf: &mut BytesMut,
    connect_pkt: &ConnectPacket,
    client_id: &str,
    peer_ip: &str,
    timeout: Duration,
) -> Result<Option<EnhancedAuthResult>, HandshakeErr> {
    let Some((mut state, mut current_data)) = init_enhanced_auth(connect_pkt, client_id, peer_ip)?
    else {
        return Ok(None);
    };
    let v5_opts = DecodeOptions {
        protocol_version: ProtocolVersion::V5,
        max_packet_size: broker.config.max_packet_size,
    };

    loop {
        match state.step(broker, current_data.as_deref()).await {
            EnhancedAuthOutcome::Continue {
                method,
                server_data,
            } => {
                let mut wbuf = BytesMut::with_capacity(64);
                encode_packet(
                    &build_auth_packet(
                        ReasonCode::ContinueAuthentication,
                        method,
                        Some(server_data),
                    ),
                    ProtocolVersion::V5,
                    &mut wbuf,
                );
                if !matches!(
                    with_write_timeout(
                        broker.config.write_timeout_secs,
                        io.send_packet(broker, &mut wbuf)
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    return Err((ProtocolVersion::V5, ReasonCode::UnspecifiedError));
                }
                broker.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);

                let auth_pkt = tokio::time::timeout(timeout, io.read_packet(read_buf, v5_opts))
                    .await
                    .map_err(|_| (ProtocolVersion::V5, ReasonCode::UnspecifiedError))?
                    .map_err(|e| (ProtocolVersion::V5, e.reason_code()))?;
                current_data = validate_continue_auth_packet(&state, auth_pkt)?;
            }
            EnhancedAuthOutcome::Success {
                method,
                username,
                is_superuser,
                jwt_policy,
                final_data,
            } => {
                return Ok(Some(EnhancedAuthResult {
                    method,
                    username,
                    is_superuser,
                    jwt_policy,
                    final_data,
                }));
            }
            EnhancedAuthOutcome::Failed(rc) => {
                return Err((ProtocolVersion::V5, rc));
            }
        }
    }
}

fn init_enhanced_auth(
    connect_pkt: &ConnectPacket,
    client_id: &str,
    peer_ip: &str,
) -> Result<Option<EnhancedAuthInit>, HandshakeErr> {
    if !connect_pkt.protocol_version.is_v5() {
        return Ok(None);
    }
    let props = connect_pkt.properties.as_deref();
    let auth_method = props.and_then(|p| p.authentication_method.clone());
    let initial_data = props.and_then(|p| p.authentication_data.clone());
    let Some(method) = auth_method else {
        if initial_data.is_some() {
            return Err((ProtocolVersion::V5, ReasonCode::ProtocolError));
        }
        return Ok(None);
    };

    let state = EnhancedAuthState::new(
        method,
        client_id.to_string(),
        peer_ip.to_string(),
        connect_pkt
            .username
            .as_ref()
            .map(|u| u.as_str().to_string()),
    )
    .map_err(|rc| (ProtocolVersion::V5, rc))?;

    Ok(Some((state, initial_data)))
}

fn validate_continue_auth_packet(
    state: &EnhancedAuthState,
    auth_pkt: AuthPacket,
) -> Result<Option<Bytes>, HandshakeErr> {
    if auth_pkt.reason_code != ReasonCode::ContinueAuthentication {
        return Err((ProtocolVersion::V5, ReasonCode::ProtocolError));
    }
    if let Some(m) = auth_pkt
        .properties
        .as_deref()
        .and_then(|p| p.authentication_method.as_ref())
    {
        if *m != state.method {
            return Err((ProtocolVersion::V5, ReasonCode::BadAuthenticationMethod));
        }
    }
    Ok(auth_pkt
        .properties
        .as_deref()
        .and_then(|p| p.authentication_data.clone()))
}
