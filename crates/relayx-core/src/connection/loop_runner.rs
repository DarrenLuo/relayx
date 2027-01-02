//! Unified transport-agnostic MQTT connection event loop shared by TCP, TLS/mTLS, and WS/WSS.
//!
//! Plain TCP uses synchronous non-blocking `try_read_buf` / `try_write` fast paths with zero
//! per-packet heap allocation, while TLS and WebSocket plug in via the [`ConnTransport`] trait.
//! Cold-path control handlers are boxed and [`HandshakeSession`] is borrowed by reference so the
//! per-connection TCP coroutine stays `<= 2,048 B`.

use super::backpressure::{
    with_write_timeout, BackpressureLimits, FlushOutcome, DISCONNECT_FLUSH_TIMEOUT,
};
use super::control::{control_exit, encode_and_flush_disconnect, handle_control_signal, LoopExit};
use super::dispatch::{
    handle_auth_step_to_buf, handle_publish_async_to_buf, handle_subscribe_async_to_buf,
    observe_outbound_delivery, process_read_buffer, pump_replays, pump_replays_async, LoopControl,
    PendingReplay,
};
use super::handshake::HandshakeSession;
use super::MAX_OUTBOUND_BATCH;
use crate::broker::Broker;
use crate::cm::ControlSignal;
use crate::metrics::BrokerMetrics;
use crate::session::Session;
use ahash::AHashMap;
use bytes::BytesMut;
use relayx_proto::MqttStr;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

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
    KeepAliveTimeout,
    Close,
}

pub(super) struct LoopState {
    pub(super) inbound_topic_aliases: AHashMap<u16, MqttStr>,
    pub(super) last_recv: Instant,
    pub(super) normal_disconnect: bool,
    pub(super) disconnect_reason: &'static str,
    pub(super) write_buf_msgs: u64,
    pub(super) bp: BackpressureLimits,
    write_timeout_secs: u64,
    bp_deadline: Option<Instant>,
    write_stalled_since: Option<Instant>,
    pub(super) pending_replays: VecDeque<PendingReplay>,
}

/// Drive the unified MQTT steady-state connection loop after a successful handshake.
pub(super) async fn run_connection_loop<T: ConnTransport>(
    broker: &Broker,
    mut transport: T,
    hs: &mut HandshakeSession,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
) -> LoopExit {
    let (mut state, retry_interval) = LoopState::from_broker(broker);
    if let Err(exit) = Box::pin(flush_initial_and_prefetched(
        broker,
        &mut transport,
        hs,
        read_buf,
        write_buf,
        &mut state,
    ))
    .await
    {
        return exit;
    }

    let sleep = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(sleep);
    let mut armed_deadline = None;

    loop {
        let want_write = T::SUPPORTS_ASYNC_WRITABLE && !write_buf.is_empty();
        let can_pull = write_buf.len() < state.bp.write_high_water;
        let drain = hs.session.has_drainable_work();
        let replay = state
            .pending_replays
            .front()
            .is_some_and(|p| p.can_send(&hs.session));
        state.arm_deadline(
            sleep.as_mut(),
            &mut armed_deadline,
            hs,
            retry_interval,
            can_pull,
        );

        let step = tokio::select! {
            event = transport.next_io_event(want_write, read_buf, &broker.metrics) => {
                if let Err(exit) = drive_io_ready(broker, &mut transport, hs, read_buf, write_buf, &mut state, event).await {
                    return exit;
                }
                continue;
            }
            Some(sig) = hs.control_rx.recv() => {
                return Box::pin(handle_control_signal(broker, &mut transport, hs.version, write_buf, sig)).await;
            }
            _ = &mut sleep, if armed_deadline.is_some() => {
                armed_deadline = None;
                handle_deadline_sync(broker, &mut transport, hs, write_buf, &mut state, retry_interval)
            }
            _ = std::future::ready(()), if can_pull && (drain || replay) => {
                tokio::task::yield_now().await;
                hs.session.drain_mqueue(hs.version, hs.client_max_packet_size, write_buf, &broker.metrics);
                let count = if !replay {
                    0
                } else if broker.cluster.is_multi_raft_ds_active() {
                    Box::pin(pump_replays_async(broker, hs, &mut state.pending_replays, write_buf)).await
                } else {
                    pump_replays(broker, hs, &mut state.pending_replays, write_buf)
                };
                state.write_buf_msgs += count;
                try_flush_outbound(broker, &mut transport, hs, write_buf, &mut state, count)
            }
            delivery = hs.session.rx.recv(), if can_pull && !drain && state.pending_replays.is_empty() => {
                let Some(first) = delivery else { break };
                encode_and_try_flush_outbound(broker, &mut transport, hs, write_buf, &mut state, first)
            }
        };
        match step {
            OutboundSyncStep::Done => {}
            OutboundSyncStep::Close => break,
            OutboundSyncStep::KeepAliveTimeout => {
                if hs.version.is_v5() {
                    Box::pin(send_keepalive_timeout(
                        broker,
                        &mut transport,
                        hs,
                        write_buf,
                    ))
                    .await;
                }
                break;
            }
            OutboundSyncStep::NeedsAsyncFlush(cnt) => {
                if let Err(exit) = Box::pin(flush_outbound_async(
                    broker,
                    &mut transport,
                    hs,
                    write_buf,
                    &mut state,
                    cnt,
                ))
                .await
                {
                    return exit;
                }
            }
        }
    }
    close_exit(&state)
}

async fn send_keepalive_timeout<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &HandshakeSession,
    write_buf: &mut BytesMut,
) {
    encode_and_flush_disconnect(
        broker,
        transport,
        hs.version,
        relayx_proto::ReasonCode::KeepAliveTimeout,
        None,
        write_buf,
    )
    .await;
}

impl LoopState {
    fn from_broker(broker: &Broker) -> (Self, Duration) {
        let cfg = broker.config_snapshot();
        (
            Self::new(&cfg),
            Duration::from_secs(cfg.retry_interval_secs.max(1)),
        )
    }

    fn arm_deadline(
        &mut self,
        sleep: Pin<&mut tokio::time::Sleep>,
        armed: &mut Option<Instant>,
        hs: &HandshakeSession,
        retry_interval: Duration,
        can_pull: bool,
    ) {
        if let Some(next) = self.next_deadline(hs, retry_interval, can_pull) {
            if armed.is_none_or(|old| next < old) {
                sleep.reset(next.into());
                *armed = Some(next);
            }
        }
    }

    fn new(cfg: &crate::BrokerConfig) -> Self {
        Self {
            inbound_topic_aliases: AHashMap::new(),
            last_recv: Instant::now(),
            normal_disconnect: false,
            disconnect_reason: "closed",
            write_buf_msgs: 0,
            bp: BackpressureLimits::from_config(&cfg.force_shutdown),
            write_timeout_secs: cfg.write_timeout_secs,
            bp_deadline: None,
            write_stalled_since: None,
            pending_replays: VecDeque::new(),
        }
    }

    fn write_deadline(&self, timeout_secs: u64) -> Option<Instant> {
        if timeout_secs == 0 {
            return None;
        }
        self.write_stalled_since?
            .checked_add(Duration::from_secs(timeout_secs))
    }

    fn refresh_bp_deadline(&mut self, can_pull: bool) {
        if self.bp.fs_enabled && (!can_pull || !self.pending_replays.is_empty()) {
            self.bp_deadline
                .get_or_insert_with(|| Instant::now() + Duration::from_millis(50));
        } else {
            self.bp_deadline = None;
        }
    }

    fn next_deadline(
        &mut self,
        hs: &HandshakeSession,
        retry: Duration,
        can_pull: bool,
    ) -> Option<Instant> {
        self.refresh_bp_deadline(can_pull);
        let session = if can_pull {
            hs.session.next_timer_deadline(hs.version, retry)
        } else {
            None
        };
        [
            self.bp_deadline,
            self.write_deadline(self.write_timeout_secs),
            hs.keep_alive_timeout
                .and_then(|ka| self.last_recv.checked_add(ka)),
            session,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    #[inline]
    fn try_flush_sync<T: ConnTransport>(
        &mut self,
        transport: &mut T,
        buf: &mut BytesMut,
        metrics: &BrokerMetrics,
    ) -> Option<io::Result<()>> {
        let before = buf.len();
        let result = transport.try_flush_sync(buf, metrics)?;
        self.record_tcp_progress(before, buf.len());
        Some(result)
    }

    fn record_tcp_progress(&mut self, before: usize, remaining: usize) {
        if remaining == 0 {
            self.write_stalled_since = None;
            self.write_buf_msgs = 0;
        } else if self.write_stalled_since.is_none() || remaining < before {
            self.write_stalled_since = Some(Instant::now());
        }
    }
}

fn handle_deadline_sync<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
    retry_interval: Duration,
) -> OutboundSyncStep {
    let now = Instant::now();
    if state
        .write_deadline(state.write_timeout_secs)
        .is_some_and(|at| at <= now)
    {
        state.disconnect_reason = "write_timeout";
        return OutboundSyncStep::Close;
    }
    if hs
        .keep_alive_timeout
        .is_some_and(|ka| now.duration_since(state.last_recv) >= ka)
    {
        state.disconnect_reason = "keepalive_timeout";
        return OutboundSyncStep::KeepAliveTimeout;
    }
    if state.bp_deadline.is_some_and(|at| at <= now) {
        state.bp_deadline = None;
        if check_stalled_backpressure(broker, transport, hs, write_buf, state) {
            return OutboundSyncStep::Close;
        }
    }
    if write_buf.len() < state.bp.write_high_water
        && hs
            .session
            .next_timer_deadline(hs.version, retry_interval)
            .is_some_and(|at| at <= now)
    {
        hs.session.retry_expired(
            retry_interval,
            hs.version,
            hs.client_max_packet_size,
            write_buf,
            &broker.metrics,
        );
        return try_flush_outbound(broker, transport, hs, write_buf, state, 0);
    }
    OutboundSyncStep::Done
}

#[inline]
fn close_exit(state: &LoopState) -> LoopExit {
    LoopExit::Close {
        normal_disconnect: state.normal_disconnect,
        reason: state.disconnect_reason,
    }
}

async fn interruptible_write<F: Future>(
    timeout_secs: u64,
    control: &mut mpsc::Receiver<ControlSignal>,
    write: F,
) -> Result<F::Output, LoopExit> {
    tokio::select! {
        biased;
        Some(sig) = control.recv() => Err(control_exit(sig)),
        result = with_write_timeout(timeout_secs, write) =>
            result.map_err(|_| LoopExit::Close { normal_disconnect: false, reason: "write_timeout" }),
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
) -> Result<(), LoopExit> {
    flush_after_read(broker, transport, hs, write_buf, state).await?;
    if !read_buf.is_empty() {
        drain_reads(broker, transport, hs, read_buf, write_buf, state).await?;
    }
    Ok(())
}

#[inline]
async fn drive_io_ready<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
    event: IoReady,
) -> Result<(), LoopExit> {
    match event {
        IoReady::Writable => {
            if let Some(Err(_)) = state.try_flush_sync(transport, write_buf, &broker.metrics) {
                return Err(close_exit(state));
            }
        }
        IoReady::Read(ReadOutcome::Data {
            bytes,
            hit_batch_limit,
            eof,
        }) => {
            if bytes > 0 {
                state.last_recv = Instant::now();
                drain_reads(broker, transport, hs, read_buf, write_buf, state).await?;
            }
            if eof {
                return Err(close_exit(state));
            }
            if hit_batch_limit {
                tokio::task::yield_now().await;
            }
        }
        IoReady::Read(ReadOutcome::KeepAliveActivity) => state.last_recv = Instant::now(),
        IoReady::Read(ReadOutcome::Closed) => return Err(close_exit(state)),
    }
    Ok(())
}

#[cold]
async fn flush_outbound_async<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
    cnt: u64,
) -> Result<(), LoopExit> {
    let outcome = interruptible_write(
        state.write_timeout_secs,
        &mut hs.control_rx,
        transport.flush_outbound(
            write_buf,
            &hs.session,
            &broker.metrics,
            state.bp.fs_max_mailbox,
        ),
    )
    .await?;
    match outcome {
        FlushOutcome::Ok => Ok(()),
        FlushOutcome::IoErr => Err(close_exit(state)),
        FlushOutcome::ForceShutdown => {
            transport.force_shutdown(broker, hs, write_buf, cnt, true);
            state.normal_disconnect = false;
            state.disconnect_reason = "force_shutdown";
            Err(close_exit(state))
        }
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

#[inline]
async fn drain_reads<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
) -> Result<(), LoopExit> {
    loop {
        let ctrl = process_read_buffer(broker, hs, read_buf, write_buf, state);
        if matches!(ctrl, LoopControl::Continue) {
            return flush_after_read(broker, transport, hs, write_buf, state).await;
        }
        Box::pin(handle_cold_read(
            broker, transport, hs, write_buf, state, ctrl,
        ))
        .await?;
        if read_buf.is_empty() {
            return Ok(());
        }
    }
}

#[cold]
async fn handle_cold_read<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
    ctrl: LoopControl,
) -> Result<(), LoopExit> {
    let (ok, reason) = match ctrl {
        LoopControl::Continue => unreachable!(),
        LoopControl::Close => (false, state.disconnect_reason),
        LoopControl::Auth(pkt) => (
            handle_auth_step_to_buf(broker, hs, pkt, write_buf).await,
            "auth_failed",
        ),
        LoopControl::PublishAsync(pkt) => (
            handle_publish_async_to_buf(broker, hs, pkt, write_buf).await,
            "protocol_error",
        ),
        LoopControl::SubscribeAsync(pkt) => (
            handle_subscribe_async_to_buf(broker, hs, pkt, write_buf, &mut state.pending_replays)
                .await,
            "protocol_error",
        ),
    };
    if !ok {
        state.disconnect_reason = reason;
        let write = transport.flush_blocking(write_buf, &broker.metrics);
        let _ = interruptible_write(
            state.write_timeout_secs,
            &mut hs.control_rx,
            tokio::time::timeout(DISCONNECT_FLUSH_TIMEOUT, write),
        )
        .await?;
        return Err(close_exit(state));
    }
    flush_after_read(broker, transport, hs, write_buf, state).await
}

#[inline]
async fn flush_after_read<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
) -> Result<(), LoopExit> {
    if write_buf.is_empty() {
        return Ok(());
    }
    let result = match state.try_flush_sync(transport, write_buf, &broker.metrics) {
        Some(res) => res,
        None => {
            Box::pin(interruptible_write(
                state.write_timeout_secs,
                &mut hs.control_rx,
                transport.flush_blocking(write_buf, &broker.metrics),
            ))
            .await?
        }
    };
    result.map_err(|_| close_exit(state))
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

    try_flush_outbound(broker, transport, hs, write_buf, state, batch_cnt)
}

#[inline]
fn try_flush_outbound<T: ConnTransport>(
    broker: &Broker,
    transport: &mut T,
    hs: &mut HandshakeSession,
    write_buf: &mut BytesMut,
    state: &mut LoopState,
    batch_cnt: u64,
) -> OutboundSyncStep {
    if write_buf.is_empty() {
        return OutboundSyncStep::Done;
    }
    if let Some(flush_res) = state.try_flush_sync(transport, write_buf, &broker.metrics) {
        if flush_res.is_err() {
            return OutboundSyncStep::Close;
        }
        if state.bp.fs_max_heap > 0 && write_buf.len() >= state.bp.fs_max_heap {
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

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::SinkExt;
    use tokio::io::AsyncReadExt;
    use tokio::sync::oneshot;
    use tokio_tungstenite::{
        tungstenite::{protocol::Role, Message},
        WebSocketStream,
    };

    #[test]
    fn tcp_stall_deadline_moves_only_on_progress() {
        let broker = Broker::new(Default::default());
        let mut state = LoopState::new(&broker.config_snapshot());
        state.record_tcp_progress(100, 100);
        assert!(state.write_deadline(15).is_some());
        assert_eq!(state.write_deadline(0), None);
        let old = Instant::now() - Duration::from_secs(20);
        state.write_stalled_since = Some(old);
        state.record_tcp_progress(120, 120);
        assert_eq!(
            state.write_deadline(15),
            Some(old + Duration::from_secs(15))
        );
        state.record_tcp_progress(120, 90);
        assert!(state.write_deadline(15).unwrap() > Instant::now());
        state.record_tcp_progress(90, 0);
        assert_eq!(state.write_deadline(15), None);
    }

    #[tokio::test]
    async fn stalled_async_write_times_out() {
        let (_tx, mut rx) = mpsc::channel(1);
        let result = interruptible_write(1, &mut rx, std::future::pending::<()>()).await;
        assert!(matches!(
            result,
            Err(LoopExit::Close {
                reason: "write_timeout",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn interrupted_ws_frame_hands_off_without_writing_disconnect() {
        let (mut peer, stream) = tokio::io::duplex(1);
        let mut ws = WebSocketStream::from_raw_socket(stream, Role::Server, None).await;
        let (tx, mut rx) = mpsc::channel(1);
        let (reply, _result) = oneshot::channel();
        let write = interruptible_write(0, &mut rx, ws.send(Message::Binary(vec![1; 100].into())));
        let takeover = async {
            assert_eq!(peer.read_u8().await.unwrap(), 0x82);
            tx.send(ControlSignal::Takeover {
                clean_start: false,
                reply,
            })
            .await
            .unwrap();
        };
        let (exit, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(write, takeover)
        })
        .await
        .unwrap();
        assert!(matches!(exit, Err(LoopExit::Takeover { .. })));
    }

    #[test]
    fn pending_replay_keeps_backpressure_deadline_armed() {
        let mut cfg = crate::BrokerConfig::default();
        cfg.force_shutdown.enable = true;
        let broker = Broker::new(cfg);
        let mut state = LoopState::new(&broker.config_snapshot());

        state.refresh_bp_deadline(true);
        assert!(state.bp_deadline.is_none());

        state.pending_replays.push_back(PendingReplay::Retained {
            filter: MqttStr::from("sensors/#"),
            opts: relayx_proto::SubOptions::default(),
            messages: None,
        });
        state.refresh_bp_deadline(true);
        assert!(state.bp_deadline.is_some());

        state.pending_replays.clear();
        state.refresh_bp_deadline(true);
        assert!(state.bp_deadline.is_none());
    }
}
