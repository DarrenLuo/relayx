//! Pub/Sub throughput and microsecond E2E latency benchmark coordinator and publisher loop.

use crate::client::{
    check_read, disconnect, mqtt_connect, mqtt_subscribe, pace_next_send, parse_host_list,
    shutdown_timeout, write_counted,
};
use crate::pubsub_sub::{emit_report, spawn_subscribers};
use bytes::BytesMut;
use clap::ValueEnum;
use hdrhistogram::Histogram;
use parking_lot::Mutex;
use relayx_proto::{
    decode_packet, encode_packet, encode_publish_frame, DecodeOptions, Packet, ProtocolVersion,
    PubRelPacket, PublishFrame, QoS, ReasonCode,
};
use serde::Serialize;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

pub(crate) const MAGIC_TAG: u64 = 0x5245_4D51_5854_5321; // "REMQXTS!"

#[derive(Debug, Clone, Copy, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum TopologyMode {
    Pair,
    Fanout,
    Fanin,
    Wildcard,
    Shared,
}

pub(crate) struct PubsubBenchConfig {
    pub pub_hosts_raw: String,
    pub sub_hosts_raw: String,
    pub version: ProtocolVersion,
    pub mode: TopologyMode,
    pub publishers: usize,
    pub subscribers: usize,
    pub qos: QoS,
    pub payload_size: usize,
    pub warmup_secs: u64,
    pub duration_secs: u64,
    pub inflight_max: usize,
    pub batch_size: usize,
    pub rate_per_pub: u64,
    pub topic_prefix: String,
    pub json_out: bool,
}

pub(crate) struct SharedState {
    pub origin: Instant,
    pub measuring: AtomicBool,
    pub published: AtomicU64,
    pub acked: AtomicU64,
    pub rejected_acks: AtomicU64,
    pub failed_writes: AtomicU64,
    pub worker_errors: AtomicU64,
    pub received: AtomicU64,
    pub global_hist: Mutex<Histogram<u64>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunSignal {
    Wait,
    Go,
    Abort,
    Stop,
}

#[derive(Clone)]
pub(crate) struct Setup {
    ready: mpsc::Sender<Result<(), String>>,
    signal: watch::Receiver<RunSignal>,
}

impl Setup {
    pub(crate) async fn connect(
        mut self,
        host: &str,
        cid: &str,
        version: ProtocolVersion,
        subscription: Option<(&str, QoS)>,
    ) -> io::Result<(TcpStream, BytesMut, watch::Receiver<RunSignal>)> {
        let result: io::Result<_> = async {
            let (mut stream, mut buf) = mqtt_connect(host, version, cid, 120).await?;
            if let Some((filter, qos)) = subscription {
                mqtt_subscribe(&mut stream, &mut buf, version, filter, qos).await?;
            }
            Ok((stream, buf))
        }
        .await;
        let status = result
            .as_ref()
            .map(|_| ())
            .map_err(|e| format!("{cid} at {host}: {e}"));
        let _ = self.ready.send(status).await;
        // A worker lost during setup must close its channel, even while peers wait.
        drop(self.ready);
        let (stream, buf) = result?;
        if self.signal.changed().await.is_err() || *self.signal.borrow() != RunSignal::Go {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "setup aborted"));
        }
        Ok((stream, buf, self.signal))
    }
}

impl SharedState {
    fn new() -> io::Result<Self> {
        Ok(Self {
            origin: Instant::now(),
            measuring: AtomicBool::new(false),
            published: AtomicU64::new(0),
            acked: AtomicU64::new(0),
            rejected_acks: AtomicU64::new(0),
            failed_writes: AtomicU64::new(0),
            worker_errors: AtomicU64::new(0),
            received: AtomicU64::new(0),
            global_hist: Mutex::new(Histogram::<u64>::new(3).map_err(io::Error::other)?),
        })
    }

    fn record_worker(&self, result: Result<io::Result<()>, tokio::task::JoinError>) {
        if let Err(err) = result.map_err(io::Error::other).and_then(|r| r) {
            self.worker_errors.fetch_add(1, Ordering::Relaxed);
            eprintln!("pubsub worker failed: {err}");
        }
    }
}

async fn drain_workers(tasks: &mut JoinSet<io::Result<()>>, state: &SharedState) {
    while let Some(result) = tasks.join_next().await {
        state.record_worker(result);
    }
}

pub(crate) async fn run_pubsub_bench(
    cfg: PubsubBenchConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let sub_hosts = parse_host_list(&cfg.sub_hosts_raw);
    let pub_hosts = parse_host_list(&cfg.pub_hosts_raw);
    if sub_hosts.is_empty() || pub_hosts.is_empty() {
        return Err("at least one publisher and subscriber host is required".into());
    }
    if cfg.publishers == 0 || cfg.subscribers == 0 || cfg.duration_secs == 0 {
        return Err("publishers, subscribers and duration must be positive".into());
    }
    let state = Arc::new(SharedState::new()?);
    let count = cfg.publishers + cfg.subscribers;
    let (ready, mut results) = mpsc::channel(count);
    let (signal, receiver) = watch::channel(RunSignal::Wait);
    let setup = Setup {
        ready,
        signal: receiver,
    };
    let mut tasks = JoinSet::new();
    spawn_subscribers(&cfg, &sub_hosts, &state, &setup, &mut tasks);
    spawn_publishers(&cfg, &pub_hosts, &state, &setup, &mut tasks);
    drop(setup);

    let setup_timeout = Duration::from_secs(25 + (count as u64 / 200).min(275));
    let ready = timeout(setup_timeout, async {
        for _ in 0..count {
            results.recv().await.ok_or("worker exited during setup")??;
        }
        Ok::<(), String>(())
    })
    .await
    .unwrap_or_else(|_| Err("pubsub setup deadline expired".into()));
    if let Err(err) = ready {
        signal.send_replace(RunSignal::Abort);
        tasks.shutdown().await;
        return Err(err.into());
    }

    let mut start = None;
    tokio::select! {
        () = async {
            if cfg.warmup_secs > 0 {
                signal.send_replace(RunSignal::Go);
                tokio::time::sleep(Duration::from_secs(cfg.warmup_secs)).await;
            }
            start = Some(Instant::now());
            state.measuring.store(true, Ordering::Release);
            if cfg.warmup_secs == 0 {
                signal.send_replace(RunSignal::Go);
            }
            tokio::time::sleep(Duration::from_secs(cfg.duration_secs)).await;
        } => {}
        // Only end early when there are no workers left to measure.
        () = drain_workers(&mut tasks, &state) => {},
    }
    state.measuring.store(false, Ordering::Release);
    let elapsed = start.map_or(0.0, |t| t.elapsed().as_secs_f64());
    signal.send_replace(RunSignal::Stop);
    if timeout(shutdown_timeout(count), drain_workers(&mut tasks, &state))
        .await
        .is_err()
    {
        state
            .worker_errors
            .fetch_add(tasks.len() as u64, Ordering::Relaxed);
        tasks.shutdown().await;
    }
    emit_report(&cfg, &state, elapsed)?;
    if state.published.load(Ordering::Relaxed) == 0
        && state.worker_errors.load(Ordering::Relaxed) > 0
    {
        return Err("pubsub workers failed before publishing any measured messages".into());
    }
    Ok(())
}

struct PublisherSpec {
    host: String,
    cid: String,
    topic: String,
    version: ProtocolVersion,
    qos: QoS,
    payload_size: usize,
    inflight_max: usize,
    batch_size: usize,
    rate_per_pub: u64,
}

fn spawn_publishers(
    cfg: &PubsubBenchConfig,
    hosts: &[String],
    state: &Arc<SharedState>,
    setup: &Setup,
    tasks: &mut JoinSet<io::Result<()>>,
) {
    for i in 0..cfg.publishers {
        let spec = PublisherSpec {
            host: hosts[i % hosts.len()].clone(),
            cid: format!("bench-pub-{i}-{}", std::process::id()),
            topic: publisher_topic(cfg.mode, &cfg.topic_prefix, i, cfg.subscribers),
            version: cfg.version,
            qos: cfg.qos,
            payload_size: cfg.payload_size,
            inflight_max: cfg.inflight_max,
            batch_size: cfg.batch_size,
            rate_per_pub: cfg.rate_per_pub,
        };
        tasks.spawn(run_publisher_task(spec, setup.clone(), Arc::clone(state)));
    }
}

fn publisher_topic(mode: TopologyMode, prefix: &str, idx: usize, subscribers: usize) -> String {
    match mode {
        TopologyMode::Pair => format!("{prefix}/pair/{}", idx % subscribers.max(1)),
        TopologyMode::Fanout => format!("{prefix}/fanout"),
        TopologyMode::Fanin => format!("{prefix}/fanin/{idx}"),
        TopologyMode::Wildcard => format!(
            "{prefix}/w/dev{}/site1/room/r{}/temp",
            idx % subscribers.max(1),
            idx % 10
        ),
        TopologyMode::Shared => format!("{prefix}/shared/{idx}"),
    }
}

struct PubLoopCtx {
    stream: TcpStream,
    rbuf: BytesMut,
    wbuf: BytesMut,
    payload: Vec<u8>,
    interval_ns: u64,
    next_send_at: Instant,
    next_pid: u16,
    in_flight: usize,
}

async fn run_publisher_task(
    spec: PublisherSpec,
    setup: Setup,
    state: Arc<SharedState>,
) -> io::Result<()> {
    let (stream, mut rbuf, mut stop) = setup
        .connect(&spec.host, &spec.cid, spec.version, None)
        .await?;
    rbuf.reserve(16 * 1024);

    let mut payload = vec![0x61u8; spec.payload_size];
    payload[0..8].copy_from_slice(&MAGIC_TAG.to_le_bytes());
    let mut ctx = PubLoopCtx {
        stream,
        rbuf,
        wbuf: BytesMut::with_capacity(64 * 1024),
        payload,
        interval_ns: 1_000_000_000u64.checked_div(spec.rate_per_pub).unwrap_or(0),
        next_send_at: Instant::now(),
        next_pid: 1,
        in_flight: 0,
    };

    let mut shutdown = stop.clone();
    tokio::select! {
        biased;
        result = async {
            if spec.qos == QoS::AtMostOnce {
                run_qos0_loop(&spec, &mut ctx, &mut stop, &state).await
            } else {
                run_qos12_loop(&spec, &mut ctx, &mut stop, &state).await
            }
        } => result?,
        // A blocked write may have sent a partial packet. Close the socket without appending DISCONNECT.
        _ = shutdown.changed() => return Ok(()),
    }

    disconnect(&mut ctx.stream, spec.version, &mut ctx.wbuf).await;
    Ok(())
}

async fn run_qos0_loop(
    spec: &PublisherSpec,
    ctx: &mut PubLoopCtx,
    stop: &mut watch::Receiver<RunSignal>,
    state: &SharedState,
) -> io::Result<()> {
    while *stop.borrow() == RunSignal::Go {
        let count = if ctx.interval_ns > 0 {
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                () = pace_next_send(ctx.next_send_at) => {}
            }
            ctx.next_send_at += Duration::from_nanos(ctx.interval_ns);
            1
        } else {
            spec.batch_size
        };
        stamp_payload(&mut ctx.payload, state.origin);
        for _ in 0..count {
            encode_publish_frame(
                PublishFrame {
                    dup: false,
                    qos: QoS::AtMostOnce,
                    retain: false,
                    topic: &spec.topic,
                    packet_id: None,
                    payload: &ctx.payload,
                    properties: None,
                },
                spec.version,
                &mut ctx.wbuf,
            );
        }
        write_counted(&mut ctx.stream, &ctx.wbuf, &state.failed_writes).await?;
        ctx.wbuf.clear();
        if state.measuring.load(Ordering::Relaxed) {
            state.published.fetch_add(count as u64, Ordering::Relaxed);
        }
        if ctx.interval_ns == 0 {
            tokio::task::yield_now().await;
        }
    }
    Ok(())
}

async fn run_qos12_loop(
    spec: &PublisherSpec,
    ctx: &mut PubLoopCtx,
    stop: &mut watch::Receiver<RunSignal>,
    state: &SharedState,
) -> io::Result<()> {
    let opts = DecodeOptions {
        protocol_version: spec.version,
        max_packet_size: 1024 * 1024,
    };

    while *stop.borrow() == RunSignal::Go {
        let avail = spec.inflight_max.saturating_sub(ctx.in_flight);
        // A pending ACK must not block the next scheduled publish until the window is full.
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            read = ctx.stream.read_buf(&mut ctx.rbuf) => check_read(read?)?,
            () = pace_next_send(ctx.next_send_at), if avail > 0 => {
                let quota = if ctx.interval_ns == 0 { avail } else { 1 };
                send_qos12_batch(spec, ctx, quota, state).await?;
                ctx.next_send_at += Duration::from_nanos(ctx.interval_ns);
                continue;
            }
        }
        process_publisher_acks(
            &mut ctx.rbuf,
            &mut ctx.wbuf,
            opts,
            spec.version,
            &mut ctx.in_flight,
            state,
        )?;
        if !ctx.wbuf.is_empty() {
            write_counted(&mut ctx.stream, &ctx.wbuf, &state.failed_writes).await?;
            ctx.wbuf.clear();
        }
    }
    Ok(())
}

async fn send_qos12_batch(
    spec: &PublisherSpec,
    ctx: &mut PubLoopCtx,
    send_quota: usize,
    state: &SharedState,
) -> io::Result<()> {
    stamp_payload(&mut ctx.payload, state.origin);
    for _ in 0..send_quota {
        let pid = ctx.next_pid;
        ctx.next_pid = if pid == u16::MAX { 1 } else { pid + 1 };
        encode_publish_frame(
            PublishFrame {
                dup: false,
                qos: spec.qos,
                retain: false,
                topic: &spec.topic,
                packet_id: Some(pid),
                payload: &ctx.payload,
                properties: None,
            },
            spec.version,
            &mut ctx.wbuf,
        );
    }
    write_counted(&mut ctx.stream, &ctx.wbuf, &state.failed_writes).await?;
    ctx.wbuf.clear();
    ctx.in_flight += send_quota;
    if state.measuring.load(Ordering::Relaxed) {
        state
            .published
            .fetch_add(send_quota as u64, Ordering::Relaxed);
    }
    Ok(())
}

fn process_publisher_acks(
    rbuf: &mut BytesMut,
    wbuf: &mut BytesMut,
    opts: DecodeOptions,
    version: ProtocolVersion,
    in_flight: &mut usize,
    state: &SharedState,
) -> io::Result<()> {
    while let Some(pkt) = decode_packet(rbuf, opts)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
    {
        let reason = match pkt {
            Packet::PubAck(ack) => ack.reason_code,
            Packet::PubComp(comp) => comp.reason_code,
            Packet::PubRec(rec) if rec.reason_code.as_u8() >= 0x80 => rec.reason_code,
            Packet::PubRec(rec) => {
                encode_packet(
                    &Packet::PubRel(PubRelPacket {
                        packet_id: rec.packet_id,
                        reason_code: ReasonCode::Success,
                        properties: None,
                    }),
                    version,
                    wbuf,
                );
                continue;
            }
            Packet::Disconnect(_) => return Err(io::Error::other("broker disconnected publisher")),
            _ => continue,
        };
        *in_flight = in_flight.saturating_sub(1);
        if state.measuring.load(Ordering::Relaxed) {
            let counter = if reason.as_u8() >= 0x80 {
                &state.rejected_acks
            } else {
                &state.acked
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

fn stamp_payload(payload: &mut [u8], origin: Instant) {
    let ts = origin.elapsed().as_micros() as u64;
    payload[8..16].copy_from_slice(&ts.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    async fn next_packet(stream: &mut TcpStream, buf: &mut BytesMut) -> io::Result<Packet> {
        let opts = DecodeOptions {
            protocol_version: ProtocolVersion::V5,
            max_packet_size: 4096,
        };
        loop {
            if let Some(packet) = decode_packet(buf, opts).map_err(io::Error::other)? {
                return Ok(packet);
            }
            check_read(stream.read_buf(buf).await?)?;
        }
    }

    fn publisher(host: String, qos: QoS) -> PublisherSpec {
        PublisherSpec {
            host,
            cid: "paced".into(),
            topic: "bench/1".into(),
            version: ProtocolVersion::V5,
            qos,
            payload_size: 16,
            inflight_max: 3,
            batch_size: 1,
            rate_per_pub: 50,
        }
    }

    async fn reject_after_full_window(qos: QoS, ack: u8) -> io::Result<()> {
        let broker = TcpListener::bind("127.0.0.1:0").await?;
        let spec = publisher(broker.local_addr()?.to_string(), qos);
        let state = Arc::new(SharedState::new()?);
        state.measuring.store(true, Ordering::Release);
        let (ready, mut result) = mpsc::channel(1);
        let (go, signal) = watch::channel(RunSignal::Wait);
        let worker = tokio::spawn(run_publisher_task(
            spec,
            Setup { ready, signal },
            state.clone(),
        ));

        let (mut stream, _) = broker.accept().await?;
        let mut buf = BytesMut::new();
        assert!(matches!(
            next_packet(&mut stream, &mut buf).await?,
            Packet::Connect(_)
        ));
        stream.write_all(&[0x20, 3, 0, 0, 0]).await?;
        assert_eq!(result.recv().await, Some(Ok(())));
        go.send_replace(RunSignal::Go);
        // Withhold all ACKs until three paced messages arrive, then free exactly one slot.
        for id in 1..=3 {
            assert!(matches!(next_packet(&mut stream, &mut buf).await?,
                Packet::Publish(p) if p.packet_id == Some(id)));
        }
        stream.write_all(&[ack, 4, 0, 1, 0x87, 0]).await?;
        // Receiving PUBLISH next also rules out a PUBREL in response to negative PUBREC.
        assert!(matches!(next_packet(&mut stream, &mut buf).await?,
            Packet::Publish(p) if p.packet_id == Some(4)));
        go.send_replace(RunSignal::Stop);
        worker.await??;
        assert_eq!(state.published.load(Ordering::Relaxed), 4);
        assert_eq!(state.rejected_acks.load(Ordering::Relaxed), 1);
        assert_eq!(state.acked.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn paced_qos1_fills_window_and_counts_negative_puback() -> io::Result<()> {
        timeout(
            Duration::from_secs(2),
            reject_after_full_window(QoS::AtLeastOnce, 0x40),
        )
        .await?
    }

    #[tokio::test]
    async fn negative_pubrec_releases_slot_without_pubrel() -> io::Result<()> {
        timeout(
            Duration::from_secs(2),
            reject_after_full_window(QoS::ExactlyOnce, 0x50),
        )
        .await?
    }

    #[tokio::test]
    async fn soak_negative_puback_and_eof_between_ticks() -> Result<(), Box<dyn std::error::Error>>
    {
        use crate::soak_worker::{run_soak_publisher, SoakPubSpec, SoakSharedState};
        use tokio::sync::Semaphore;

        let broker = TcpListener::bind("127.0.0.1:0").await?;
        let spec = SoakPubSpec {
            host: broker.local_addr()?.to_string(),
            cid: "soak-pub".into(),
            version: ProtocolVersion::V5,
            topic_prefix: "soak".into(),
            pub_idx: 0,
            p2p_subs: 1,
            wild_subs: 0,
            qos1_pct: 100,
            wildcard_pct: 0,
            payload_size: 16,
            rate_per_pub: Some(1),
        };
        let state = Arc::new(SoakSharedState::new()?);
        state.measuring.store(true, Ordering::Release);
        let (_stop, rx) = watch::channel(false);
        let worker = tokio::spawn(run_soak_publisher(
            spec,
            Arc::new(Semaphore::new(1)),
            rx,
            state.clone(),
        ));
        timeout(Duration::from_secs(2), async {
            let (mut stream, _) = broker.accept().await?;
            let mut buf = BytesMut::new();
            assert!(matches!(
                next_packet(&mut stream, &mut buf).await?,
                Packet::Connect(_)
            ));
            stream.write_all(&[0x20, 3, 0, 0, 0]).await?;
            assert!(matches!(
                next_packet(&mut stream, &mut buf).await?,
                Packet::Publish(_)
            ));
            stream.write_all(&[0x40, 4, 0, 1, 0x87, 0]).await?;
            stream.shutdown().await?;
            assert_eq!(
                worker.await?.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            Ok::<_, io::Error>(())
        })
        .await??;
        assert_eq!(state.sent_msgs.load(Ordering::Relaxed), 1);
        assert_eq!(state.rejected_acks.load(Ordering::Relaxed), 1);
        assert_eq!(state.acked_msgs.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn failed_batch_is_not_counted_as_sent() -> io::Result<()> {
        let broker = TcpListener::bind("127.0.0.1:0").await?;
        let spec = publisher(broker.local_addr()?.to_string(), QoS::AtLeastOnce);
        let mut stream = TcpStream::connect(&spec.host).await?;
        let _connection = broker.accept().await?;
        stream.shutdown().await?;
        let state = SharedState::new()?;
        state.measuring.store(true, Ordering::Release);
        let mut ctx = PubLoopCtx {
            stream,
            rbuf: BytesMut::new(),
            wbuf: BytesMut::new(),
            payload: vec![0; 16],
            interval_ns: 0,
            next_send_at: Instant::now(),
            next_pid: 1,
            in_flight: 0,
        };
        assert!(send_qos12_batch(&spec, &mut ctx, 3, &state).await.is_err());
        assert_eq!(ctx.in_flight, 0);
        assert_eq!(state.published.load(Ordering::Relaxed), 0);
        assert_eq!(state.failed_writes.load(Ordering::Relaxed), 1);
        Ok(())
    }
}
