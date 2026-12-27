//! Cold-path control signal (`Takeover`, `Kick`, `Evict`, `Shutdown`), loop exit handoff,
//! and keepalive/retry tick handlers.

use super::finish_connection;
use super::handshake::HandshakeSession;
use super::loop_runner::{flush_after_read, ConnTransport, LoopState};
use crate::broker::Broker;
use crate::cm::{destroy_session_routes, ControlSignal};
use crate::session::Session;
use bytes::BytesMut;
use relayx_proto::{
    encode_packet, DisconnectPacket, DisconnectProperties, MqttStr, Packet, ProtocolVersion,
    ReasonCode,
};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

/// Reason the steady-state connection event loop terminated.
pub(super) enum LoopExit {
    /// Normal or error disconnect requiring standard session teardown.
    Close {
        normal_disconnect: bool,
        reason: &'static str,
    },
    /// Active session was taken over by a newer connection with the same client ID.
    Takeover {
        clean_start: bool,
        reply: oneshot::Sender<Option<Session>>,
    },
    /// Active session was evicted during rebalance or graceful drain.
    Evict {
        reply: oneshot::Sender<Option<Session>>,
    },
}

/// Process a broker-initiated control signal (sending MQTT 5.0 DISCONNECT when applicable)
/// without moving [`HandshakeSession`] into the cold handler frame.
#[cold]
pub(super) async fn handle_control_signal<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    version: ProtocolVersion,
    write_buf: &mut BytesMut,
    sig: ControlSignal,
) -> LoopExit {
    let is_v5 = version.is_v5();
    match sig {
        ControlSignal::Takeover { clean_start, reply } => {
            if is_v5 {
                encode_and_flush_disconnect(
                    broker,
                    transport,
                    version,
                    ReasonCode::SessionTakenOver,
                    None,
                    write_buf,
                )
                .await;
            }
            LoopExit::Takeover { clean_start, reply }
        }
        ControlSignal::Kick { reply } => {
            if is_v5 {
                encode_and_flush_disconnect(
                    broker,
                    transport,
                    version,
                    ReasonCode::AdministrativeAction,
                    None,
                    write_buf,
                )
                .await;
            }
            let _ = reply.send(true);
            LoopExit::Close {
                normal_disconnect: true,
                reason: "kicked",
            }
        }
        ControlSignal::Evict {
            redirect_addr,
            reply,
        } => {
            if is_v5 {
                let props = redirect_addr.map(|sr| {
                    Box::new(DisconnectProperties {
                        server_reference: Some(MqttStr::from(sr)),
                        ..Default::default()
                    })
                });
                let rc = if props.is_some() {
                    ReasonCode::ServerMoved
                } else {
                    ReasonCode::ServerShuttingDown
                };
                encode_and_flush_disconnect(broker, transport, version, rc, props, write_buf).await;
            }
            LoopExit::Evict { reply }
        }
        ControlSignal::Shutdown => {
            if is_v5 {
                encode_and_flush_disconnect(
                    broker,
                    transport,
                    version,
                    ReasonCode::ServerShuttingDown,
                    None,
                    write_buf,
                )
                .await;
            }
            LoopExit::Close {
                normal_disconnect: true,
                reason: "server_shutting_down",
            }
        }
    }
}

/// Finalize session handoff or teardown after [`super::loop_runner::run_connection_loop`] returns.
#[cold]
pub(super) async fn finish_loop_exit(broker: &Arc<Broker>, hs: HandshakeSession, exit: LoopExit) {
    match exit {
        LoopExit::Close {
            normal_disconnect,
            reason,
        } => {
            finish_connection(broker, hs, normal_disconnect, reason).await;
        }
        LoopExit::Takeover { clean_start, reply } => {
            if clean_start {
                destroy_session_routes(&hs.session, broker);
                broker
                    .metrics
                    .sessions_active
                    .fetch_sub(1, Ordering::Relaxed);
                let _ = reply.send(None);
            } else {
                let _ = reply.send(Some(hs.session));
            }
            emit_handoff_disconnect(broker, &hs.sec_ctx, "takenover");
        }
        LoopExit::Evict { reply } => {
            let _ = reply.send(Some(hs.session));
            emit_handoff_disconnect(broker, &hs.sec_ctx, "evicted");
        }
    }
}

#[cold]
pub(super) async fn handle_tick<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
    retry_interval: Duration,
) -> bool {
    if let Some(ka) = hs.keep_alive_timeout {
        if state.last_recv.elapsed() >= ka {
            if hs.version.is_v5() {
                encode_and_flush_disconnect(
                    broker,
                    transport,
                    hs.version,
                    ReasonCode::KeepAliveTimeout,
                    None,
                    write_buf,
                )
                .await;
            }
            state.disconnect_reason = "keepalive_timeout";
            return false;
        }
    }
    if hs.session.has_inflight() {
        hs.session.retry_expired(
            retry_interval,
            hs.version,
            hs.client_max_packet_size,
            write_buf,
            &broker.metrics,
        );
        return flush_after_read(broker, transport, write_buf).await;
    }
    true
}

async fn encode_and_flush_disconnect<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    version: ProtocolVersion,
    reason_code: ReasonCode,
    properties: Option<Box<DisconnectProperties>>,
    write_buf: &mut BytesMut,
) {
    encode_packet(
        &Packet::Disconnect(DisconnectPacket {
            reason_code,
            properties,
        }),
        version,
        write_buf,
    );
    let _ = transport.flush_blocking(write_buf, &broker.metrics).await;
}

fn emit_handoff_disconnect(
    broker: &Broker,
    sec_ctx: &relayx_security::ClientSecurityCtx,
    reason: &'static str,
) {
    broker.metrics.on_disconnect();
    broker.emit_client_disconnected(
        &sec_ctx.client_id,
        sec_ctx.username.as_deref(),
        &sec_ctx.peer_ip,
        reason,
    );
}
