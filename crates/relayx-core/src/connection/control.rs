//! Cold-path control signal (`Takeover`, `Kick`, `Evict`, `Shutdown`), loop exit handoff,
//! and keepalive/retry tick handlers.

use super::backpressure::DISCONNECT_FLUSH_TIMEOUT;
use super::finish_connection;
use super::handshake::HandshakeSession;
use super::loop_runner::ConnTransport;
use crate::broker::Broker;
use crate::cm::ControlSignal;
use crate::session::Session;
use bytes::BytesMut;
use relayx_proto::{
    encode_packet, DisconnectPacket, DisconnectProperties, MqttStr, Packet, ProtocolVersion,
    ReasonCode,
};
use std::sync::Arc;
use tokio::sync::oneshot;

/// Reason the steady-state connection event loop terminated.
pub(super) enum LoopExit {
    /// Normal or error disconnect requiring standard session teardown.
    Close {
        normal_disconnect: bool,
        reason: &'static str,
    },
    /// Active session was evicted during rebalance or graceful drain.
    Evict {
        reply: oneshot::Sender<Option<Session>>,
    },
    /// Active session was taken over by a newer connection with the same client ID.
    Takeover {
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
    if version.is_v5() {
        let mut props = None;
        let reason = match &sig {
            ControlSignal::Takeover { .. } => ReasonCode::SessionTakenOver,
            ControlSignal::Kick { .. } => ReasonCode::AdministrativeAction,
            ControlSignal::Evict {
                redirect_addr: Some(addr),
                ..
            } => {
                props = Some(Box::new(DisconnectProperties {
                    server_reference: Some(MqttStr::from(addr.as_str())),
                    ..Default::default()
                }));
                ReasonCode::ServerMoved
            }
            ControlSignal::Evict { .. } | ControlSignal::Shutdown => ReasonCode::ServerShuttingDown,
        };
        encode_and_flush_disconnect(broker, transport, version, reason, props, write_buf).await;
    }
    control_exit(sig)
}

// Also used when cancelling a TLS/WS write: the stream may end mid-frame,
// so no more bytes may be sent on that connection.
pub(super) fn control_exit(sig: ControlSignal) -> LoopExit {
    match sig {
        ControlSignal::Takeover { reply, .. } => LoopExit::Takeover { reply },
        ControlSignal::Evict { reply, .. } => LoopExit::Evict { reply },
        ControlSignal::Kick { reply } => {
            let _ = reply.send(true);
            LoopExit::Close {
                normal_disconnect: false,
                reason: "kicked",
            }
        }
        ControlSignal::Shutdown => LoopExit::Close {
            normal_disconnect: false,
            reason: "server_shutting_down",
        },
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
        LoopExit::Takeover { reply } => {
            // The stripe owner decides whether to resume or end the old session.
            if let Err(Some(orphaned)) = reply.send(Some(hs.session)) {
                broker.cm.cleanup_orphaned_handoff(orphaned, broker).await;
            }
            // A local successor already owns the generation. A remote one leaves
            // the donor's generation to release, without counting a flap.
            broker
                .security
                .discard_client_security_state(&hs.sec_ctx.client_id, hs.conn_id);
            emit_handoff_disconnect(broker, &hs.sec_ctx, "takenover");
        }
        LoopExit::Evict { reply } => {
            if let Err(Some(orphaned)) = reply.send(Some(hs.session)) {
                broker.cm.cleanup_orphaned_handoff(orphaned, broker).await;
            }
            broker
                .security
                .discard_client_security_state(&hs.sec_ctx.client_id, hs.conn_id);
            emit_handoff_disconnect(broker, &hs.sec_ctx, "evicted");
        }
    }
}

pub(super) async fn encode_and_flush_disconnect<T: ConnTransport>(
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
    let _ = tokio::time::timeout(
        DISCONNECT_FLUSH_TIMEOUT,
        transport.flush_blocking(write_buf, &broker.metrics),
    )
    .await;
}

fn emit_handoff_disconnect(
    broker: &Broker,
    sec_ctx: &relayx_security::ClientSecurityCtx,
    reason: &'static str,
) {
    broker.metrics.on_disconnect();
    broker.emit_disconnect_events(
        &sec_ctx.client_id,
        sec_ctx.username.as_deref(),
        &sec_ctx.peer_ip,
        reason,
    );
}
