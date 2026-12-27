//! Pub/Sub throughput and microsecond E2E latency benchmark coordinator and publisher loop.

use crate::client::{encode_clean_disconnect, mqtt_connect, parse_host_list};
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Barrier};
use tokio::task::JoinHandle;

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
    pub received: AtomicU64,
    pub global_hist: Mutex<Histogram<u64>>,
}

pub(crate) async fn run_pubsub_bench(
    cfg: PubsubBenchConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let state = Arc::new(SharedState {
        origin: Instant::now(),
        measuring: AtomicBool::new(false),
        published: AtomicU64::new(0),
        acked: AtomicU64::new(0),
        received: AtomicU64::new(0),
        global_hist: Mutex::new(Histogram::<u64>::new(3)?),
    });
    let (stop_pub_tx, stop_pub_rx) = watch::channel(false);
    let (stop_sub_tx, stop_sub_rx) = watch::channel(false);

    let sub_barrier = Arc::new(Barrier::new(cfg.subscribers + 1));
    let sub_hosts = parse_host_list(&cfg.sub_hosts_raw);
    let sub_handles = spawn_subscribers(&cfg, &sub_hosts, &state, &sub_barrier, &stop_sub_rx);
    sub_barrier.wait().await;

    let pub_barrier = Arc::new(Barrier::new(cfg.publishers + 1));
    let pub_hosts = parse_host_list(&cfg.pub_hosts_raw);
    let pub_handles = spawn_publishers(&cfg, &pub_hosts, &state, &pub_barrier, &stop_pub_rx);
    pub_barrier.wait().await;

    if cfg.warmup_secs > 0 {
        tokio::time::sleep(Duration::from_secs(cfg.warmup_secs)).await;
    }

    let measure_start = Instant::now();
    state.measuring.store(true, Ordering::Release);
    tokio::time::sleep(Duration::from_secs(cfg.duration_secs)).await;
    let measure_elapsed = measure_start.elapsed().as_secs_f64();
    state.measuring.store(false, Ordering::Release);

    let _ = stop_pub_tx.send(true);
    join_workers("pub", pub_handles).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = stop_sub_tx.send(true);
    join_workers("sub", sub_handles).await;

    emit_report(&cfg, &state, measure_elapsed)
}

async fn join_workers(label: &str, handles: Vec<JoinHandle<io::Result<()>>>) {
    for (idx, h) in handles.into_iter().enumerate() {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("{label}[{idx}] error: {e}"),
            Err(e) => eprintln!("{label}[{idx}] panic: {e}"),
        }
    }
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
    barrier: &Arc<Barrier>,
    stop_rx: &watch::Receiver<bool>,
) -> Vec<JoinHandle<io::Result<()>>> {
    let mut handles = Vec::with_capacity(cfg.publishers);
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
        let state = Arc::clone(state);
        let barrier = Arc::clone(barrier);
        let stop = stop_rx.clone();
        handles.push(tokio::spawn(async move {
            run_publisher_task(spec, barrier, stop, state).await
        }));
    }
    handles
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
    barrier: Arc<Barrier>,
    mut stop: watch::Receiver<bool>,
    state: Arc<SharedState>,
) -> io::Result<()> {
    let (stream, mut rbuf) = mqtt_connect(&spec.host, spec.version, &spec.cid, 120).await?;
    rbuf.reserve(16 * 1024);
    barrier.wait().await;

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

    if spec.qos == QoS::AtMostOnce {
        run_qos0_loop(&spec, &mut ctx, &stop, &state).await?;
    } else {
        run_qos12_loop(&spec, &mut ctx, &mut stop, &state).await?;
    }

    encode_clean_disconnect(spec.version, &mut ctx.wbuf);
    let _ = ctx.stream.write_all(&ctx.wbuf).await;
    Ok(())
}

async fn run_qos0_loop(
    spec: &PublisherSpec,
    ctx: &mut PubLoopCtx,
    stop: &watch::Receiver<bool>,
    state: &SharedState,
) -> io::Result<()> {
    while !*stop.borrow() {
        let count = if ctx.interval_ns > 0 {
            if !pace_next_send(&mut ctx.next_send_at, ctx.interval_ns, stop).await {
                break;
            }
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
        ctx.stream.write_all(&ctx.wbuf).await?;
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
    stop: &mut watch::Receiver<bool>,
    state: &SharedState,
) -> io::Result<()> {
    let opts = DecodeOptions {
        protocol_version: spec.version,
        max_packet_size: 1024 * 1024,
    };

    while !*stop.borrow() {
        if ctx.interval_ns > 0
            && !pace_next_send(&mut ctx.next_send_at, ctx.interval_ns, stop).await
        {
            break;
        }
        let avail = spec.inflight_max.saturating_sub(ctx.in_flight);
        let send_quota = if ctx.interval_ns > 0 {
            1.min(avail)
        } else {
            avail
        };
        if send_quota > 0 {
            send_qos12_batch(spec, ctx, send_quota, state).await?;
        }
        if ctx.in_flight >= spec.inflight_max || ctx.interval_ns > 0 {
            if !read_or_stop(&mut ctx.stream, &mut ctx.rbuf, stop).await? {
                break;
            }
        } else {
            drain_nonblocking_reads(&ctx.stream, &mut ctx.rbuf)?;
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
            ctx.stream.write_all(&ctx.wbuf).await?;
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
        ctx.in_flight += 1;
    }
    if state.measuring.load(Ordering::Relaxed) {
        state
            .published
            .fetch_add(send_quota as u64, Ordering::Relaxed);
    }
    ctx.stream.write_all(&ctx.wbuf).await?;
    ctx.wbuf.clear();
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
        match pkt {
            Packet::PubAck(_) | Packet::PubComp(_) => {
                *in_flight = in_flight.saturating_sub(1);
                if state.measuring.load(Ordering::Relaxed) {
                    state.acked.fetch_add(1, Ordering::Relaxed);
                }
            }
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
            }
            _ => {}
        }
    }
    Ok(())
}

async fn pace_next_send(
    next_send_at: &mut Instant,
    interval_ns: u64,
    stop: &watch::Receiver<bool>,
) -> bool {
    let now = Instant::now();
    if *next_send_at > now {
        tokio::time::sleep(*next_send_at - now).await;
    }
    if *stop.borrow() {
        return false;
    }
    *next_send_at += Duration::from_nanos(interval_ns);
    true
}

pub(crate) async fn read_or_stop(
    stream: &mut TcpStream,
    rbuf: &mut BytesMut,
    stop: &mut watch::Receiver<bool>,
) -> io::Result<bool> {
    tokio::select! {
        biased;
        res = stream.read_buf(rbuf) => match res {
            Ok(0) => Ok(false),
            Ok(_) => Ok(true),
            Err(e) => Err(e),
        },
        _ = stop.changed() => Ok(!*stop.borrow()),
    }
}

fn drain_nonblocking_reads(stream: &TcpStream, rbuf: &mut BytesMut) -> io::Result<()> {
    loop {
        match stream.try_read_buf(rbuf) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

fn stamp_payload(payload: &mut [u8], origin: Instant) {
    let ts = origin.elapsed().as_micros() as u64;
    payload[8..16].copy_from_slice(&ts.to_le_bytes());
}
