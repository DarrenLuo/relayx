//! Concurrent MQTT 5.0 soak benchmark steady workers (P2P/wildcard subscribers and QoS 0/1 publishers).

use crate::client::{encode_clean_disconnect, mqtt_connect, mqtt_subscribe};
use crate::pubsub::MAGIC_TAG;
use bytes::BytesMut;
use hdrhistogram::Histogram;
use parking_lot::Mutex;
use relayx_proto::{
    decode_packet, encode_packet, encode_publish_frame, DecodeOptions, Packet, ProtocolVersion,
    PubAckPacket, PublishFrame, PublishPacket, QoS, ReasonCode,
};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Notify, Semaphore};

const WARMUP_MAGIC_TAG: u64 = 0x5741_524D_5550_534B; // "WARMUPSK"
pub(crate) const KEEP_ALIVE_SECS: u16 = 60;
pub(crate) const PING_INTERVAL: Duration = Duration::from_secs(25);
const MAX_INFLIGHT_QOS1: usize = 32;
pub(crate) const SUB_RBUF_CAP: usize = 2048;
const PUB_WBUF_CAP: usize = 4096;

/// Snapshot of HDR latency percentiles for an interval or the full soak run.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct LatencySnapshot {
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
}

struct HistPair {
    total: Histogram<u64>,
    interval: Histogram<u64>,
}

/// Shared atomic counters and low-overhead HDR histograms across all soak tasks.
pub(crate) struct SoakSharedState {
    pub origin: Instant,
    pub measuring: AtomicBool,
    pub connected_current: AtomicU64,
    pub connected_peak: AtomicU64,
    pub connect_failures: AtomicU64,
    pub sent_msgs: AtomicU64,
    pub acked_msgs: AtomicU64,
    pub recv_msgs: AtomicU64,
    pub churn_reconnects: AtomicU64,
    pub settled_clients: AtomicUsize,
    pub settled_notify: Notify,
    hists: Mutex<HistPair>,
}

impl SoakSharedState {
    /// Construct fresh soak counters and cumulative + interval HDR histograms.
    pub(crate) fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            origin: Instant::now(),
            measuring: AtomicBool::new(false),
            connected_current: AtomicU64::new(0),
            connected_peak: AtomicU64::new(0),
            connect_failures: AtomicU64::new(0),
            sent_msgs: AtomicU64::new(0),
            acked_msgs: AtomicU64::new(0),
            recv_msgs: AtomicU64::new(0),
            churn_reconnects: AtomicU64::new(0),
            settled_clients: AtomicUsize::new(0),
            settled_notify: Notify::new(),
            hists: Mutex::new(HistPair {
                total: Histogram::<u64>::new(3)?,
                interval: Histogram::<u64>::new(3)?,
            }),
        })
    }

    pub(crate) fn mark_settled(&self) {
        self.settled_clients.fetch_add(1, Ordering::Release);
        self.settled_notify.notify_waiters();
    }

    pub(crate) fn record_latencies(&self, samples: &[u64]) {
        if samples.is_empty() {
            return;
        }
        let mut guard = self.hists.lock();
        for &us in samples {
            let clamped = us.max(1);
            let _ = guard.total.record(clamped);
            let _ = guard.interval.record(clamped);
        }
    }

    /// Snapshot and reset the per-interval HDR histogram without disturbing cumulative totals.
    pub(crate) fn take_interval_latency(&self) -> LatencySnapshot {
        let mut guard = self.hists.lock();
        let snap = snapshot_hist(&guard.interval);
        guard.interval.reset();
        snap
    }

    /// Snapshot cumulative HDR latency percentiles across the full soak measurement window.
    pub(crate) fn total_latency(&self) -> LatencySnapshot {
        let guard = self.hists.lock();
        snapshot_hist(&guard.total)
    }
}

fn snapshot_hist(h: &Histogram<u64>) -> LatencySnapshot {
    if h.is_empty() {
        return LatencySnapshot::default();
    }
    LatencySnapshot {
        p50_us: h.value_at_quantile(0.50),
        p95_us: h.value_at_quantile(0.95),
        p99_us: h.value_at_quantile(0.99),
        max_us: h.max(),
    }
}

/// RAII guard tracking currently open client connections and peak concurrency.
pub(crate) struct ConnGuard<'a> {
    state: &'a SoakSharedState,
}

impl<'a> ConnGuard<'a> {
    pub(crate) fn enter(state: &'a SoakSharedState) -> Self {
        let cur = state.connected_current.fetch_add(1, Ordering::Relaxed) + 1;
        state.connected_peak.fetch_max(cur, Ordering::Relaxed);
        Self { state }
    }
}

impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.state.connected_current.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Configuration for a single steady P2P or wildcard subscriber client.
pub(crate) struct SoakSubSpec {
    pub host: String,
    pub cid: String,
    pub filter: String,
    pub version: ProtocolVersion,
    pub qos: QoS,
}

/// Configuration for a single steady QoS 0/1 publisher client.
pub(crate) struct SoakPubSpec {
    pub host: String,
    pub cid: String,
    pub version: ProtocolVersion,
    pub topic_prefix: String,
    pub pub_idx: usize,
    pub p2p_subs: usize,
    pub wild_subs: usize,
    pub qos1_pct: usize,
    pub wildcard_pct: usize,
    pub payload_size: usize,
    pub rate_per_pub: u64,
}

/// Build the subscription filter for wildcard group `group` (alternates `+` and `#`).
pub(crate) fn wildcard_sub_filter(prefix: &str, group: usize) -> String {
    if group.is_multiple_of(2) {
        format!("{prefix}/wild/g{group}/+/telemetry")
    } else {
        format!("{prefix}/wild/g{group}/#")
    }
}

/// Build the publish topic matching wildcard group `group`.
pub(crate) fn wildcard_pub_topic(prefix: &str, group: usize, pub_idx: usize) -> String {
    format!("{prefix}/wild/g{group}/dev{pub_idx}/telemetry")
}

/// Build the point-to-point exact topic for slot `slot`.
pub(crate) fn p2p_topic(prefix: &str, slot: usize) -> String {
    format!("{prefix}/p2p/{slot}")
}

/// Run a steady soak subscriber until `stop` transitions to `true`.
pub(crate) async fn run_soak_subscriber(
    spec: SoakSubSpec,
    ramp_sem: Arc<Semaphore>,
    mut stop: watch::Receiver<bool>,
    state: Arc<SoakSharedState>,
) -> io::Result<()> {
    let conn = connect_and_subscribe(&spec, &ramp_sem).await;
    let (mut stream, mut rbuf) = match conn {
        Ok(pair) => pair,
        Err(e) => {
            state.connect_failures.fetch_add(1, Ordering::Relaxed);
            state.mark_settled();
            return Err(e);
        }
    };
    let _guard = ConnGuard::enter(&state);
    state.mark_settled();

    let opts = DecodeOptions {
        protocol_version: spec.version,
        max_packet_size: 1024 * 1024,
    };
    let mut wbuf = BytesMut::with_capacity(512);
    let mut lat_batch = Vec::with_capacity(64);
    let mut ping_tick = tokio::time::interval(PING_INTERVAL);
    ping_tick.tick().await;

    loop {
        drain_sub_packets(
            &mut rbuf,
            &mut wbuf,
            opts,
            spec.version,
            &state,
            &mut lat_batch,
        )?;
        if !lat_batch.is_empty() {
            state.record_latencies(&lat_batch);
            lat_batch.clear();
        }
        if !wbuf.is_empty() {
            stream.write_all(&wbuf).await?;
            wbuf.clear();
        }
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = stop.changed() => {
                if *stop.borrow() {
                    break;
                }
            }
            res = stream.read_buf(&mut rbuf) => {
                if res? == 0 {
                    break;
                }
            }
            _ = ping_tick.tick() => {
                send_pingreq(&mut stream, spec.version, &mut wbuf).await?;
            }
        }
    }

    encode_clean_disconnect(spec.version, &mut wbuf);
    let _ = stream.write_all(&wbuf).await;
    Ok(())
}

async fn connect_and_subscribe(
    spec: &SoakSubSpec,
    ramp_sem: &Semaphore,
) -> io::Result<(TcpStream, BytesMut)> {
    let _permit = ramp_sem
        .acquire()
        .await
        .map_err(|_| io::Error::other("ramp semaphore closed"))?;
    let (mut stream, mut rbuf) =
        mqtt_connect(&spec.host, spec.version, &spec.cid, KEEP_ALIVE_SECS).await?;
    rbuf.reserve(SUB_RBUF_CAP);
    mqtt_subscribe(&mut stream, &mut rbuf, spec.version, &spec.filter, spec.qos).await?;
    Ok((stream, rbuf))
}

fn drain_sub_packets(
    rbuf: &mut BytesMut,
    wbuf: &mut BytesMut,
    opts: DecodeOptions,
    version: ProtocolVersion,
    state: &SoakSharedState,
    lat_batch: &mut Vec<u64>,
) -> io::Result<()> {
    while let Some(pkt) = decode_packet(rbuf, opts)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
    {
        if let Packet::Publish(p) = pkt {
            record_soak_inbound(&p, state, lat_batch);
            encode_qos1_puback(&p, version, wbuf);
        }
    }
    Ok(())
}

fn record_soak_inbound(p: &PublishPacket, state: &SoakSharedState, lat_batch: &mut Vec<u64>) {
    if p.payload.len() < 16 {
        return;
    }
    let Ok(magic_bytes) = p.payload[0..8].try_into() else {
        return;
    };
    if u64::from_le_bytes(magic_bytes) != MAGIC_TAG {
        return;
    }
    if !state.measuring.load(Ordering::Relaxed) {
        return;
    }
    state.recv_msgs.fetch_add(1, Ordering::Relaxed);
    if let Ok(ts_bytes) = p.payload[8..16].try_into() {
        let sent_us = u64::from_le_bytes(ts_bytes);
        let now_us = state.origin.elapsed().as_micros() as u64;
        lat_batch.push(now_us.saturating_sub(sent_us).max(1));
    }
}

/// Encode a `PUBACK` reply for an inbound QoS 1 publish packet.
pub(crate) fn encode_qos1_puback(p: &PublishPacket, version: ProtocolVersion, wbuf: &mut BytesMut) {
    if p.qos == QoS::AtLeastOnce {
        if let Some(packet_id) = p.packet_id {
            encode_packet(
                &Packet::PubAck(PubAckPacket {
                    packet_id,
                    reason_code: ReasonCode::Success,
                    properties: None,
                }),
                version,
                wbuf,
            );
        }
    }
}

/// Send an MQTT `PINGREQ` keep-alive frame on an open client stream.
pub(crate) async fn send_pingreq(
    stream: &mut TcpStream,
    version: ProtocolVersion,
    wbuf: &mut BytesMut,
) -> io::Result<()> {
    wbuf.clear();
    encode_packet(&Packet::PingReq, version, wbuf);
    stream.write_all(wbuf).await?;
    wbuf.clear();
    Ok(())
}

struct SoakPubRuntime {
    stream: TcpStream,
    rbuf: BytesMut,
    wbuf: BytesMut,
    payload: Vec<u8>,
    next_pid: u16,
    in_flight: usize,
    seq: u64,
    interval_ns: u64,
    next_send_at: Instant,
    opts: DecodeOptions,
}

/// Run a steady soak publisher alternating P2P/wildcard topics and QoS 0/1 frames.
pub(crate) async fn run_soak_publisher(
    spec: SoakPubSpec,
    ramp_sem: Arc<Semaphore>,
    mut stop: watch::Receiver<bool>,
    state: Arc<SoakSharedState>,
) -> io::Result<()> {
    let conn = connect_with_permit(&spec.host, spec.version, &spec.cid, &ramp_sem).await;
    let (stream, mut rbuf) = match conn {
        Ok(pair) => pair,
        Err(e) => {
            state.connect_failures.fetch_add(1, Ordering::Relaxed);
            state.mark_settled();
            return Err(e);
        }
    };
    let _guard = ConnGuard::enter(&state);
    state.mark_settled();
    rbuf.reserve(2048);

    let mut rt = SoakPubRuntime {
        stream,
        rbuf,
        wbuf: BytesMut::with_capacity(PUB_WBUF_CAP),
        payload: vec![0x73u8; spec.payload_size.max(16)],
        next_pid: 1,
        in_flight: 0,
        seq: spec.pub_idx as u64,
        interval_ns: 1_000_000_000u64.checked_div(spec.rate_per_pub).unwrap_or(0),
        next_send_at: Instant::now(),
        opts: DecodeOptions {
            protocol_version: spec.version,
            max_packet_size: 1024 * 1024,
        },
    };

    while !*stop.borrow() {
        if rt.interval_ns > 0
            && !pace_or_stop(&mut rt.next_send_at, rt.interval_ns, &mut stop).await
        {
            break;
        }
        if !ensure_inflight_headroom(&mut rt, &mut stop, &state).await? {
            break;
        }
        publish_one_soak_frame(&spec, &mut rt, &state).await?;
        drain_pub_acks_nonblocking(&mut rt, &state)?;
        if rt.interval_ns == 0 {
            tokio::task::yield_now().await;
        }
    }

    encode_clean_disconnect(spec.version, &mut rt.wbuf);
    let _ = rt.stream.write_all(&rt.wbuf).await;
    Ok(())
}

async fn connect_with_permit(
    host: &str,
    version: ProtocolVersion,
    cid: &str,
    ramp_sem: &Semaphore,
) -> io::Result<(TcpStream, BytesMut)> {
    let _permit = ramp_sem
        .acquire()
        .await
        .map_err(|_| io::Error::other("ramp semaphore closed"))?;
    mqtt_connect(host, version, cid, KEEP_ALIVE_SECS).await
}

async fn pace_or_stop(
    next_send_at: &mut Instant,
    interval_ns: u64,
    stop: &mut watch::Receiver<bool>,
) -> bool {
    let now = Instant::now();
    if *next_send_at > now {
        tokio::select! {
            biased;
            _ = stop.changed() => {
                if *stop.borrow() {
                    return false;
                }
            }
            () = tokio::time::sleep(*next_send_at - now) => {}
        }
    }
    if *stop.borrow() {
        return false;
    }
    *next_send_at = (*next_send_at + Duration::from_nanos(interval_ns)).max(Instant::now());
    true
}

async fn ensure_inflight_headroom(
    rt: &mut SoakPubRuntime,
    stop: &mut watch::Receiver<bool>,
    state: &SoakSharedState,
) -> io::Result<bool> {
    while rt.in_flight >= MAX_INFLIGHT_QOS1 {
        tokio::select! {
            biased;
            _ = stop.changed() => {
                if *stop.borrow() {
                    return Ok(false);
                }
            }
            res = rt.stream.read_buf(&mut rt.rbuf) => {
                if res? == 0 {
                    return Ok(false);
                }
                consume_pub_acks(rt, state)?;
            }
        }
    }
    Ok(true)
}

async fn publish_one_soak_frame(
    spec: &SoakPubSpec,
    rt: &mut SoakPubRuntime,
    state: &SoakSharedState,
) -> io::Result<()> {
    let measuring = state.measuring.load(Ordering::Relaxed);
    let tag = if measuring {
        MAGIC_TAG
    } else {
        WARMUP_MAGIC_TAG
    };
    let ts_us = state.origin.elapsed().as_micros() as u64;
    rt.payload[0..8].copy_from_slice(&tag.to_le_bytes());
    rt.payload[8..16].copy_from_slice(&ts_us.to_le_bytes());

    let topic = choose_publish_topic(spec, rt.seq);
    let use_qos1 = ((rt.seq as usize) % 100) < spec.qos1_pct;
    let (qos, packet_id) = if use_qos1 {
        let pid = rt.next_pid;
        rt.next_pid = if pid == u16::MAX { 1 } else { pid + 1 };
        rt.in_flight += 1;
        (QoS::AtLeastOnce, Some(pid))
    } else {
        (QoS::AtMostOnce, None)
    };
    rt.seq = rt.seq.wrapping_add(1);

    rt.wbuf.clear();
    encode_publish_frame(
        PublishFrame {
            dup: false,
            qos,
            retain: false,
            topic: &topic,
            packet_id,
            payload: &rt.payload,
            properties: None,
        },
        spec.version,
        &mut rt.wbuf,
    );
    rt.stream.write_all(&rt.wbuf).await?;
    rt.wbuf.clear();
    if measuring {
        state.sent_msgs.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

fn choose_publish_topic(spec: &SoakPubSpec, seq: u64) -> String {
    let idx = seq as usize;
    let want_wild = (idx % 100) < spec.wildcard_pct;
    if want_wild && spec.wild_subs > 0 {
        wildcard_pub_topic(&spec.topic_prefix, idx % spec.wild_subs, spec.pub_idx)
    } else if spec.p2p_subs > 0 {
        p2p_topic(&spec.topic_prefix, idx % spec.p2p_subs)
    } else if spec.wild_subs > 0 {
        wildcard_pub_topic(&spec.topic_prefix, idx % spec.wild_subs, spec.pub_idx)
    } else {
        p2p_topic(&spec.topic_prefix, 0)
    }
}

fn drain_pub_acks_nonblocking(rt: &mut SoakPubRuntime, state: &SoakSharedState) -> io::Result<()> {
    loop {
        match rt.stream.try_read_buf(&mut rt.rbuf) {
            Ok(0) => break,
            Ok(_) => consume_pub_acks(rt, state)?,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn consume_pub_acks(rt: &mut SoakPubRuntime, state: &SoakSharedState) -> io::Result<()> {
    while let Some(pkt) = decode_packet(&mut rt.rbuf, rt.opts)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
    {
        if matches!(pkt, Packet::PubAck(_) | Packet::PubComp(_)) {
            rt.in_flight = rt.in_flight.saturating_sub(1);
            if state.measuring.load(Ordering::Relaxed) {
                state.acked_msgs.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    Ok(())
}
