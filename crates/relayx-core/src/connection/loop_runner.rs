//! Unified transport-agnostic MQTT connection event loop shared by TCP, TLS/mTLS, and WS/WSS.
//!
//! Plain TCP uses synchronous non-blocking `try_read_buf` / `try_write` fast paths with zero
//! per-packet heap allocation, while TLS and WebSocket plug in via the [`ConnTransport`] trait.
//! Cold-path control handlers are boxed and [`HandshakeSession`] is borrowed by reference so the
//! per-connection TCP coroutine stays `<= 2,048 B`.

use super::backpressure::{BackpressureLimits, FlushOutcome};
use super::control::{handle_control_signal, handle_tick, LoopExit};
use super::dispatch::{
    handle_auth_step_to_buf, handle_publish_async_to_buf, handle_subscribe_async_to_buf,
    observe_outbound_delivery, process_read_buffer, LoopControl,
};
use super::handshake::HandshakeSession;
use super::MAX_OUTBOUND_BATCH;
use crate::broker::Broker;
use crate::metrics::BrokerMetrics;
use crate::session::Session;
use ahash::AHashMap;
use bytes::BytesMut;
use relayx_proto::MqttStr;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::{Duration, Instant};

/// Outcome of reading a batch or frame from an MQTT transport.
pub(super) enum ReadOutcome {
    /// Decoded `bytes` appended into `read_buf`.
    Data {
        bytes: usize,
        hit_batch_limit: bool,
        eof: bool,
    },
    /// Transport-level keepalive activity (e.g. WebSocket Ping/Pong) with no MQTT payload bytes.
    KeepAliveActivity,
    /// Peer closed the connection or encountered a transport read error.
    Closed,
}

/// Next I/O readiness event produced by [`ConnTransport::next_io_event`].
pub(super) enum IoReady {
    /// Underlying non-blocking socket is writable and ready to drain `write_buf`.
    Writable,
    /// Read event or connection closure.
    Read(ReadOutcome),
}

/// Transport abstraction unifying plain TCP, TLS/mTLS streams, and WebSocket/WSS connections.
pub(super) trait ConnTransport: Send {
    /// Whether the event loop should enable non-blocking writable readiness and backpressure timers.
    const SUPPORTS_ASYNC_WRITABLE: bool;

    /// Wait for either writable readiness (when `want_write` is true) or incoming data/frames.
    fn next_io_event(
        &mut self,
        want_write: bool,
        read_buf: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) -> impl Future<Output = IoReady> + Send;

    /// Fast synchronous non-blocking flush for plain TCP (`Some(...)`), or `None` for async-only transports.
    fn try_flush_sync(
        &mut self,
        _write_buf: &mut BytesMut,
        _metrics: &BrokerMetrics,
    ) -> Option<io::Result<()>> {
        None
    }

    /// Blocking flush boxed so cold disconnect/auth paths do not bloat the hot connection future.
    fn flush_blocking<'a>(
        &'a mut self,
        write_buf: &'a mut BytesMut,
        metrics: &'a BrokerMetrics,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

    /// Checked outbound flush with slow-consumer mailbox monitoring (used when `try_flush_sync` is `None`).
    fn flush_outbound<'a>(
        &'a mut self,
        write_buf: &'a mut BytesMut,
        session: &'a Session,
        metrics: &'a BrokerMetrics,
        fs_max_mailbox: usize,
    ) -> Pin<Box<dyn Future<Output = FlushOutcome> + Send + 'a>>;

    /// Force-shutdown a stalled consumer and drop its queued outbound backlog.
    fn force_shutdown(
        &mut self,
        broker: &Broker,
        hs: &mut HandshakeSession,
        write_buf: &mut BytesMut,
        msgs: u64,
        write_stalled: bool,
    );
}

enum OutboundSyncStep {
    Done,
    NeedsAsyncFlush(u64),
    Close,
}

enum DrainStep {
    Ok,
    Close,
    AsyncFlush,
    Cold(Box<LoopControl>),
}

pub(super) struct LoopState {
    pub(super) inbound_topic_aliases: AHashMap<u16, MqttStr>,
    pub(super) last_recv: Instant,
    pub(super) normal_disconnect: bool,
    pub(super) disconnect_reason: &'static str,
    pub(super) write_buf_msgs: u64,
    pub(super) bp: BackpressureLimits,
    pub(super) bp_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

/// Drive the unified MQTT steady-state connection loop after a successful handshake.
pub(super) async fn run_connection_loop<T: ConnTransport>(
    broker: &Broker,
    mut transport: T,
    hs: &mut HandshakeSession,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
) -> LoopExit {
    let mut state = LoopState {
        inbound_topic_aliases: AHashMap::new(),
        last_recv: Instant::now(),
        normal_disconnect: false,
        disconnect_reason: "closed",
        write_buf_msgs: 0,
        bp: BackpressureLimits::from_config(&broker.config.force_shutdown),
        bp_sleep: None,
    };

    if !Box::pin(flush_initial_and_prefetched(
        broker,
        &mut transport,
        hs,
        read_buf,
        write_buf,
        &mut state,
    ))
    .await
    {
        return close_exit(&state);
    }

    let retry_interval = Duration::from_secs(broker.config.retry_interval_secs);
    let mut tick_interval = tokio::time::interval(Duration::from_secs(1));
    tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let want_write = T::SUPPORTS_ASYNC_WRITABLE && !write_buf.is_empty();
        let can_pull_outbound =
            !T::SUPPORTS_ASYNC_WRITABLE || write_buf.len() < state.bp.write_high_water;
        update_bp_timer::<T>(&mut state, can_pull_outbound);

        tokio::select! {
            io_ev = transport.next_io_event(want_write, read_buf, &broker.metrics) => {
                if !drive_io_ready(broker, &mut transport, hs, read_buf, write_buf, &mut state, io_ev).await {
                    break;
                }
            }

            maybe_delivery = hs.session.rx.recv(), if can_pull_outbound => {
                let Some(first) = maybe_delivery else { break; };
                match encode_and_try_flush_outbound(broker, &mut transport, hs, write_buf, &mut state, first) {
                    OutboundSyncStep::Done => {}
                    OutboundSyncStep::Close => break,
                    OutboundSyncStep::NeedsAsyncFlush(cnt) => {
                        if !Box::pin(flush_outbound_async(broker, &mut transport, hs, write_buf, &mut state, cnt)).await {
                            break;
                        }
                    }
                }
            }

            _ = poll_bp_sleep(&mut state.bp_sleep), if state.bp_sleep.is_some() => {
                state.bp_sleep = None;
                if check_stalled_backpressure(broker, &mut transport, hs, write_buf, &mut state) {
                    break;
                }
            }

            Some(sig) = hs.control_rx.recv() => {
                return Box::pin(handle_control_signal(
                    broker,
                    &mut transport,
                    hs.version,
                    write_buf,
                    sig,
                ))
                .await;
            }

            _ = tick_interval.tick(), if hs.keep_alive_timeout.is_some() || hs.session.has_inflight() => {
                if !Box::pin(handle_tick(broker, &mut transport, hs, write_buf, &mut state, retry_interval)).await {
                    break;
                }
            }
        }
    }

    close_exit(&state)
}

#[inline]
fn close_exit(state: &LoopState) -> LoopExit {
    LoopExit::Close {
        normal_disconnect: state.normal_disconnect,
        reason: state.disconnect_reason,
    }
}

#[cold]
async fn flush_initial_and_prefetched<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
) -> bool {
    let flushed = match transport.try_flush_sync(write_buf, &broker.metrics) {
        Some(res) => res.is_ok(),
        None => transport
            .flush_blocking(write_buf, &broker.metrics)
            .await
            .is_ok(),
    };
    if !flushed {
        return false;
    }
    if read_buf.is_empty() {
        return true;
    }
    match drain_read_buf_sync(broker, transport, hs, read_buf, write_buf, state) {
        DrainStep::Ok => true,
        DrainStep::Close => false,
        DrainStep::AsyncFlush => flush_after_read(broker, transport, write_buf).await,
        DrainStep::Cold(ctrl) => {
            drain_cold_read_loop(broker, transport, hs, read_buf, write_buf, state, *ctrl).await
        }
    }
}

#[inline]
async fn drive_io_ready<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
    io_ev: IoReady,
) -> bool {
    match io_ev {
        IoReady::Writable => handle_writable_ready(broker, transport, write_buf, state),
        IoReady::Read(ReadOutcome::Data {
            bytes,
            hit_batch_limit,
            eof,
        }) => {
            if bytes > 0 {
                state.last_recv = Instant::now();
                match drain_read_buf_sync(broker, transport, hs, read_buf, write_buf, state) {
                    DrainStep::Ok => {}
                    DrainStep::Close => return false,
                    DrainStep::AsyncFlush => {
                        if !Box::pin(flush_after_read(broker, transport, write_buf)).await {
                            return false;
                        }
                    }
                    DrainStep::Cold(ctrl) => {
                        if !Box::pin(drain_cold_read_loop(
                            broker, transport, hs, read_buf, write_buf, state, *ctrl,
                        ))
                        .await
                        {
                            return false;
                        }
                    }
                }
            }
            if eof {
                return false;
            }
            if hit_batch_limit {
                tokio::task::yield_now().await;
            }
            true
        }
        IoReady::Read(ReadOutcome::KeepAliveActivity) => {
            state.last_recv = Instant::now();
            true
        }
        IoReady::Read(ReadOutcome::Closed) => false,
    }
}

#[cold]
async fn flush_outbound_async<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
    cnt: u64,
) -> bool {
    match transport
        .flush_outbound(
            write_buf,
            &hs.session,
            &broker.metrics,
            state.bp.fs_max_mailbox,
        )
        .await
    {
        FlushOutcome::Ok => true,
        FlushOutcome::IoErr => false,
        FlushOutcome::ForceShutdown => {
            transport.force_shutdown(broker, hs, write_buf, cnt, true);
            state.normal_disconnect = false;
            state.disconnect_reason = "force_shutdown";
            false
        }
    }
}

#[inline]
fn update_bp_timer<T: ConnTransport>(state: &mut LoopState, can_pull_outbound: bool) {
    if T::SUPPORTS_ASYNC_WRITABLE && state.bp.fs_enabled {
        if !can_pull_outbound {
            if state.bp_sleep.is_none() {
                state.bp_sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(50))));
            }
        } else if state.bp_sleep.is_some() {
            state.bp_sleep = None;
        }
    }
}

#[inline]
fn handle_writable_ready<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
) -> bool {
    if let Some(flush_res) = transport.try_flush_sync(write_buf, &broker.metrics) {
        if flush_res.is_err() {
            return false;
        }
    }
    if write_buf.is_empty() {
        state.write_buf_msgs = 0;
    }
    true
}

async fn poll_bp_sleep(bp_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>) {
    if let Some(s) = bp_sleep.as_mut() {
        s.as_mut().await;
    }
}

#[cold]
fn check_stalled_backpressure<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
) -> bool {
    let backlog = hs.session.mailbox_len() + hs.session.mqueue_len();
    if (state.bp.fs_max_mailbox > 0 && backlog >= state.bp.fs_max_mailbox)
        || (state.bp.fs_max_heap > 0 && write_buf.len() >= state.bp.fs_max_heap)
    {
        transport.force_shutdown(broker, hs, write_buf, state.write_buf_msgs, true);
        state.normal_disconnect = false;
        state.disconnect_reason = "force_shutdown";
        return true;
    }
    false
}

/// Fast-path synchronous read buffer drain: zero `.await` and zero heap allocations on TCP
/// `Continue` frames; only cold async control paths or async-only transports return non-`Ok`.
#[inline]
fn drain_read_buf_sync<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
) -> DrainStep {
    match process_read_buffer(
        broker,
        hs,
        read_buf,
        write_buf,
        &mut state.inbound_topic_aliases,
        &mut state.normal_disconnect,
        &mut state.disconnect_reason,
    ) {
        LoopControl::Continue => {
            if write_buf.is_empty() {
                return DrainStep::Ok;
            }
            match transport.try_flush_sync(write_buf, &broker.metrics) {
                Some(Ok(())) => DrainStep::Ok,
                Some(Err(_)) => DrainStep::Close,
                None => DrainStep::AsyncFlush,
            }
        }
        other => DrainStep::Cold(Box::new(other)),
    }
}

#[cold]
async fn drain_cold_read_loop<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
    mut ctrl: LoopControl,
) -> bool {
    loop {
        match ctrl {
            LoopControl::Continue => {
                return flush_after_read(broker, transport, write_buf).await;
            }
            LoopControl::Close => {
                let _ = transport.flush_blocking(write_buf, &broker.metrics).await;
                return false;
            }
            LoopControl::Auth(auth_pkt) => {
                let ok = handle_auth_step_to_buf(broker, hs, auth_pkt, write_buf).await;
                if !finish_cold_step(
                    broker,
                    transport,
                    write_buf,
                    ok,
                    "auth_failed",
                    &mut state.disconnect_reason,
                )
                .await
                {
                    return false;
                }
            }
            LoopControl::PublishAsync(pub_pkt) => {
                let ok = handle_publish_async_to_buf(
                    broker,
                    hs,
                    pub_pkt,
                    &mut state.inbound_topic_aliases,
                    write_buf,
                )
                .await;
                if !finish_cold_step(
                    broker,
                    transport,
                    write_buf,
                    ok,
                    "protocol_error",
                    &mut state.disconnect_reason,
                )
                .await
                {
                    return false;
                }
            }
            LoopControl::SubscribeAsync(sub_pkt) => {
                let ok = handle_subscribe_async_to_buf(broker, hs, sub_pkt, write_buf).await;
                if !finish_cold_step(
                    broker,
                    transport,
                    write_buf,
                    ok,
                    "protocol_error",
                    &mut state.disconnect_reason,
                )
                .await
                {
                    return false;
                }
            }
        }
        if read_buf.is_empty() {
            return true;
        }
        ctrl = process_read_buffer(
            broker,
            hs,
            read_buf,
            write_buf,
            &mut state.inbound_topic_aliases,
            &mut state.normal_disconnect,
            &mut state.disconnect_reason,
        );
    }
}

async fn finish_cold_step<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    write_buf: &mut BytesMut,
    ok: bool,
    fail_reason: &'static str,
    disconnect_reason: &mut &'static str,
) -> bool {
    if !ok {
        let _ = transport.flush_blocking(write_buf, &broker.metrics).await;
        *disconnect_reason = fail_reason;
        return false;
    }
    flush_after_read(broker, transport, write_buf).await
}

pub(super) async fn flush_after_read<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    write_buf: &mut BytesMut,
) -> bool {
    if write_buf.is_empty() {
        return true;
    }
    if let Some(res) = transport.try_flush_sync(write_buf, &broker.metrics) {
        res.is_ok()
    } else {
        transport
            .flush_blocking(write_buf, &broker.metrics)
            .await
            .is_ok()
    }
}

#[inline]
fn encode_and_try_flush_outbound<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
    first: crate::router::Delivery,
) -> OutboundSyncStep {
    if state.bp.fs_max_mailbox > 0
        && hs.session.mailbox_len() + hs.session.mqueue_len() + 1 >= state.bp.fs_max_mailbox
    {
        transport.force_shutdown(broker, hs, write_buf, state.write_buf_msgs + 1, false);
        state.normal_disconnect = false;
        state.disconnect_reason = "force_shutdown";
        return OutboundSyncStep::Close;
    }

    observe_outbound_delivery(broker, &hs.sec_ctx, hs.session.namespace(), &first);
    hs.session.deliver_to_buf(
        first,
        hs.version,
        hs.client_max_packet_size,
        write_buf,
        &broker.metrics,
    );
    let mut batch_cnt = 1u64;
    state.write_buf_msgs += 1;

    while (batch_cnt as usize) < MAX_OUTBOUND_BATCH && write_buf.len() < state.bp.write_high_water {
        match hs.session.rx.try_recv() {
            Ok(d) => {
                observe_outbound_delivery(broker, &hs.sec_ctx, hs.session.namespace(), &d);
                hs.session.deliver_to_buf(
                    d,
                    hs.version,
                    hs.client_max_packet_size,
                    write_buf,
                    &broker.metrics,
                );
                batch_cnt += 1;
                state.write_buf_msgs += 1;
            }
            Err(_) => break,
        }
    }

    if let Some(flush_res) = transport.try_flush_sync(write_buf, &broker.metrics) {
        if flush_res.is_err() {
            return OutboundSyncStep::Close;
        }
        if write_buf.is_empty() {
            state.write_buf_msgs = 0;
        } else if state.bp.fs_max_heap > 0 && write_buf.len() >= state.bp.fs_max_heap {
            transport.force_shutdown(broker, hs, write_buf, state.write_buf_msgs, true);
            state.normal_disconnect = false;
            state.disconnect_reason = "force_shutdown";
            return OutboundSyncStep::Close;
        }
        return OutboundSyncStep::Done;
    }

    if state.bp.fs_max_heap > 0 && write_buf.len() >= state.bp.fs_max_heap {
        transport.force_shutdown(broker, hs, write_buf, batch_cnt, true);
        state.normal_disconnect = false;
        state.disconnect_reason = "force_shutdown";
        return OutboundSyncStep::Close;
    }
    state.write_buf_msgs = 0;
    OutboundSyncStep::NeedsAsyncFlush(batch_cnt)
}
