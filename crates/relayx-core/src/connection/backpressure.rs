//! Outbound write flushing and EMQX-style slow-consumer `force_shutdown` backpressure helpers.

use super::handshake::HandshakeSession;
use super::{SHRINK_THRESHOLD, WRITE_HIGH_WATER};
use crate::broker::Broker;
use crate::config::ForceShutdownConfig;
use crate::metrics::BrokerMetrics;
use crate::session::Session;
use bytes::{Buf, BytesMut};
use futures_util::SinkExt;
use relayx_proto::{encode_packet, DisconnectPacket, Packet, ReasonCode};
use std::io;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;

pub(super) const DISCONNECT_FLUSH_TIMEOUT: Duration = Duration::from_millis(500);

pub(super) async fn with_write_timeout<F: std::future::Future>(
    seconds: u64,
    write: F,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    if seconds == 0 {
        return Ok(write.await);
    }
    tokio::time::timeout(Duration::from_secs(seconds), write).await
}

/// Pre-computed per-connection `force_shutdown` backpressure thresholds.
#[derive(Clone, Copy)]
pub(super) struct BackpressureLimits {
    pub fs_max_mailbox: usize,
    pub fs_max_heap: usize,
    pub fs_enabled: bool,
    pub write_high_water: usize,
}

impl BackpressureLimits {
    pub(super) fn from_config(cfg: &ForceShutdownConfig) -> Self {
        let fs_max_mailbox = if cfg.enable { cfg.max_mailbox_size } else { 0 };
        let fs_max_heap = if cfg.enable { cfg.max_heap_size } else { 0 };
        let fs_enabled = fs_max_mailbox > 0 || fs_max_heap > 0;
        let write_high_water = if fs_max_heap > 0 {
            if fs_max_mailbox == 0 {
                fs_max_heap
            } else {
                WRITE_HIGH_WATER.min(fs_max_heap)
            }
        } else {
            WRITE_HIGH_WATER
        };
        Self {
            fs_max_mailbox,
            fs_max_heap,
            fs_enabled,
            write_high_water,
        }
    }
}

pub(super) enum FlushOutcome {
    Ok,
    IoErr,
    ForceShutdown,
}

#[cold]
pub(super) fn trigger_force_shutdown_tcp(
    broker: &Broker,
    hs: &mut HandshakeSession,
    write_buf: &mut BytesMut,
    write_buf_msgs: u64,
    stream: &TcpStream,
    write_stalled: bool,
) {
    let dropped = account_force_shutdown_drops(broker, hs, write_buf, write_buf_msgs);
    if hs.version.is_v5() && !write_stalled {
        encode_packet(
            &Packet::Disconnect(DisconnectPacket {
                reason_code: ReasonCode::QuotaExceeded,
                properties: None,
            }),
            hs.version,
            write_buf,
        );
        let _ = flush_try_write(stream, write_buf, &broker.metrics);
        write_buf.clear();
    }
    tracing::warn!(
        client_id = %hs.sec_ctx.client_id,
        dropped_messages = dropped,
        "Force-shutting down stalled TCP consumer exceeding outbound backlog limit"
    );
}

#[cold]
pub(super) fn trigger_force_shutdown_generic(
    broker: &Broker,
    hs: &mut HandshakeSession,
    write_buf: &mut BytesMut,
    write_buf_msgs: u64,
    transport: &'static str,
) {
    let dropped = account_force_shutdown_drops(broker, hs, write_buf, write_buf_msgs);
    tracing::warn!(
        client_id = %hs.sec_ctx.client_id,
        transport,
        dropped_messages = dropped,
        "Force-shutting down stalled consumer exceeding outbound backlog limit"
    );
}

fn account_force_shutdown_drops(
    broker: &Broker,
    hs: &mut HandshakeSession,
    write_buf: &mut BytesMut,
    write_buf_msgs: u64,
) -> u64 {
    hs.session.stream_receipts.discard_unflushed();
    let mut dropped = hs.session.drain_and_drop_backlog(&broker.metrics);
    let buf_dropped = if write_buf_msgs > 0 {
        write_buf_msgs
    } else if !write_buf.is_empty() {
        1
    } else {
        0
    };
    if buf_dropped > 0 {
        broker
            .metrics
            .messages_dropped
            .fetch_add(buf_dropped, Ordering::Relaxed);
        broker
            .metrics
            .messages_mqueue_dropped
            .fetch_add(buf_dropped, Ordering::Relaxed);
        dropped += buf_dropped;
    }
    broker
        .metrics
        .clients_force_shutdown
        .fetch_add(1, Ordering::Relaxed);
    write_buf.clear();
    dropped
}

#[inline]
pub(super) fn flush_try_write(
    stream: &TcpStream,
    write_buf: &mut BytesMut,
    metrics: &BrokerMetrics,
) -> io::Result<()> {
    let mut total_written = 0u64;
    while !write_buf.is_empty() {
        match stream.try_write(write_buf) {
            Ok(0) => {
                if total_written > 0 {
                    metrics
                        .bytes_sent
                        .fetch_add(total_written, Ordering::Relaxed);
                }
                return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero"));
            }
            Ok(n) => {
                write_buf.advance(n);
                total_written += n as u64;
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => {
                if total_written > 0 {
                    metrics
                        .bytes_sent
                        .fetch_add(total_written, Ordering::Relaxed);
                }
                return Err(e);
            }
        }
    }
    if total_written > 0 {
        metrics
            .bytes_sent
            .fetch_add(total_written, Ordering::Relaxed);
    }
    if write_buf.is_empty() && write_buf.capacity() > SHRINK_THRESHOLD {
        *write_buf = BytesMut::with_capacity(2048);
    }
    Ok(())
}

pub(super) async fn flush_all_blocking<W: AsyncWrite + Unpin>(
    stream: &mut W,
    write_buf: &mut BytesMut,
    metrics: &BrokerMetrics,
) -> io::Result<()> {
    if !write_buf.is_empty() {
        let len = write_buf.len() as u64;
        stream.write_all(write_buf).await?;
        stream.flush().await?;
        write_buf.advance(len as usize);
        metrics.bytes_sent.fetch_add(len, Ordering::Relaxed);
    }
    Ok(())
}

#[cold]
pub(super) async fn flush_stream_checked<W: AsyncWrite + Unpin>(
    stream: &mut W,
    write_buf: &mut BytesMut,
    session: &Session,
    metrics: &BrokerMetrics,
    fs_max_mailbox: usize,
) -> FlushOutcome {
    if write_buf.is_empty() {
        return FlushOutcome::Ok;
    }
    if fs_max_mailbox == 0 {
        return match flush_all_blocking(stream, write_buf, metrics).await {
            Ok(()) => FlushOutcome::Ok,
            Err(_) => FlushOutcome::IoErr,
        };
    }
    let write_fut = flush_all_blocking(stream, write_buf, metrics);
    tokio::pin!(write_fut);
    let mut check = tokio::time::interval(Duration::from_millis(50));
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    check.tick().await;
    loop {
        tokio::select! {
            res = &mut write_fut => {
                return match res {
                    Ok(()) => FlushOutcome::Ok,
                    Err(_) => FlushOutcome::IoErr,
                };
            }
            _ = check.tick() => {
                if session.mailbox_len() + session.mqueue_len() >= fs_max_mailbox {
                    return FlushOutcome::ForceShutdown;
                }
            }
        }
    }
}

#[cold]
pub(super) async fn flush_ws_checked<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut tokio_tungstenite::WebSocketStream<S>,
    write_buf: &mut BytesMut,
    session: &Session,
    metrics: &BrokerMetrics,
    fs_max_mailbox: usize,
) -> FlushOutcome {
    if write_buf.is_empty() {
        return FlushOutcome::Ok;
    }
    let len = write_buf.len() as u64;
    let payload = write_buf.split().freeze();
    if fs_max_mailbox == 0 {
        return match ws.send(WsMessage::Binary(payload)).await {
            Ok(()) => {
                metrics.bytes_sent.fetch_add(len, Ordering::Relaxed);
                FlushOutcome::Ok
            }
            Err(_) => FlushOutcome::IoErr,
        };
    }
    let send_fut = ws.send(WsMessage::Binary(payload));
    tokio::pin!(send_fut);
    let mut check = tokio::time::interval(Duration::from_millis(50));
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    check.tick().await;
    loop {
        tokio::select! {
            res = &mut send_fut => {
                return match res {
                    Ok(()) => {
                        metrics.bytes_sent.fetch_add(len, Ordering::Relaxed);
                        FlushOutcome::Ok
                    }
                    Err(_) => FlushOutcome::IoErr,
                };
            }
            _ = check.tick() => {
                if session.mailbox_len() + session.mqueue_len() >= fs_max_mailbox {
                    return FlushOutcome::ForceShutdown;
                }
            }
        }
    }
}
