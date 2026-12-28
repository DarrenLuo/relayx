//! High-scale sustained load and memory-leak soak benchmark coordinator.
//!
//! Opens `N` concurrent MQTT 5.0 clients (batched ramp-up), sustains mixed wildcard (`+`/`#`)
//! and point-to-point QoS 0/1 traffic alongside periodic disconnect/reconnect churn waves,
//! samples broker RSS (`/api/v5/status` + OS process RSS) and HDR latency every interval,
//! and emits a machine-readable leak verdict JSON (plus optional CSV time series).

use crate::client::parse_host_list;
use crate::soak_churn::{run_soak_churner, SoakChurnSpec};
use crate::soak_sampler::{
    evaluate_leak, round3, sample_broker_rss, write_samples_csv, SoakIntervalSample,
};
use crate::soak_worker::{
    p2p_topic, run_soak_publisher, run_soak_subscriber, wildcard_sub_filter, SoakPubSpec,
    SoakSharedState, SoakSubSpec,
};
use relayx_proto::{ProtocolVersion, QoS};
use serde::Serialize;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;

const RAMP_TIMEOUT_BASE_SECS: u64 = 15;
const DRAIN_MAX_WAIT: Duration = Duration::from_millis(350);
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for a sustained high-scale MQTT 5.0 soak and memory-leak test.
#[derive(Debug, Clone)]
pub(crate) struct SoakBenchConfig {
    pub pub_hosts_raw: String,
    pub sub_hosts_raw: String,
    pub version: ProtocolVersion,
    pub target_conns: usize,
    pub duration_secs: u64,
    pub warmup_secs: u64,
    pub sample_interval_secs: u64,
    pub pub_rate: u64,
    pub churn_pct: usize,
    pub churn_interval_secs: u64,
    pub ramp_batch: usize,
    pub payload_size: usize,
    pub qos1_pct: usize,
    pub wildcard_pct: usize,
    pub topic_prefix: String,
    pub status_url: Option<String>,
    pub broker_pid: Option<u32>,
    pub csv_out: Option<PathBuf>,
    pub leak_threshold_pct: f64,
    pub json_out: bool,
}

/// Partition of total target connections across P2P subscribers, wildcard subscribers, publishers, and churners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SoakTopology {
    pub p2p_subs: usize,
    pub wild_subs: usize,
    pub publishers: usize,
    pub churners: usize,
}

impl SoakTopology {
    /// Compute a balanced role allocation summing to `target_conns.max(2)`.
    pub(crate) fn plan(target_conns: usize, churn_pct: usize, wildcard_pct: usize) -> Self {
        let total = target_conns.max(2);
        let clamped_churn = churn_pct.min(50);
        let churners = if clamped_churn == 0 || total < 3 {
            0
        } else {
            ((total * clamped_churn) / 100).clamp(1, total / 2)
        };
        let steady = total - churners;
        let publishers = if steady <= 4 {
            1
        } else {
            (steady / 4).clamp(1, 512)
        };
        let subscribers = steady - publishers;
        let clamped_wild = wildcard_pct.min(100);
        let wild_subs = if clamped_wild == 0 {
            0
        } else if clamped_wild == 100 {
            subscribers
        } else {
            ((subscribers * clamped_wild) / 100).clamp(1, subscribers.saturating_sub(1).max(1))
        };
        let p2p_subs = subscribers - wild_subs;
        Self {
            p2p_subs,
            wild_subs,
            publishers,
            churners,
        }
    }

    pub(crate) fn total(self) -> usize {
        self.p2p_subs + self.wild_subs + self.publishers + self.churners
    }
}

/// Machine-readable soak benchmark report and memory-leak verdict.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SoakVerdict {
    pub scenario: &'static str,
    pub host: String,
    pub proto: u8,
    pub target_conns: usize,
    pub connected_peak: u64,
    pub connect_failures: u64,
    pub duration_secs: f64,
    pub rss_source: String,
    pub rss_start_mb: f64,
    pub rss_end_mb: f64,
    pub rss_peak_mb: f64,
    pub rss_growth_pct: f64,
    pub rss_slope_mb_per_min: f64,
    pub sent_msgs: u64,
    pub acked_msgs: u64,
    pub rejected_acks: u64,
    pub failed_writes: u64,
    pub worker_errors: u64,
    pub complete: bool,
    pub recv_msgs: u64,
    pub dropped_msgs: u64,
    pub broker_dropped_delta: u64,
    pub churn_reconnects: u64,
    pub pub_rate: f64,
    pub recv_rate: f64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub leak_detected: bool,
    pub leak_verdict: &'static str,
    pub valid_rss_samples: usize,
    pub leak_threshold_pct: f64,
    pub samples: Vec<SoakIntervalSample>,
}

struct SamplingTracker {
    prev_sent: u64,
    prev_recv: u64,
    prev_ts: Instant,
    initial_broker_dropped: Option<u64>,
    last_broker_dropped: Option<u64>,
    rss_source: &'static str,
}

impl SamplingTracker {
    fn new(now: Instant) -> Self {
        Self {
            prev_sent: 0,
            prev_recv: 0,
            prev_ts: now,
            initial_broker_dropped: None,
            last_broker_dropped: None,
            rss_source: "unavailable",
        }
    }

    fn broker_dropped_delta(&self) -> u64 {
        match (self.initial_broker_dropped, self.last_broker_dropped) {
            (Some(start), Some(end)) => end.saturating_sub(start),
            _ => 0,
        }
    }
}

/// Execute the sustained load and memory-leak soak benchmark and print the verdict.
pub(crate) async fn run_soak_bench(
    cfg: SoakBenchConfig,
) -> Result<SoakVerdict, Box<dyn std::error::Error>> {
    let pub_hosts = parse_host_list(&cfg.pub_hosts_raw);
    let sub_hosts = parse_host_list(&cfg.sub_hosts_raw);
    if pub_hosts.is_empty() || sub_hosts.is_empty() {
        return Err("at least one valid broker host is required".into());
    }

    let topo = SoakTopology::plan(cfg.target_conns, cfg.churn_pct, cfg.wildcard_pct);
    let state = Arc::new(SoakSharedState::new()?);
    let ramp_sem = Arc::new(Semaphore::new(cfg.ramp_batch.max(1)));
    let (stop_pub_tx, stop_pub_rx) = watch::channel(false);
    let (stop_sub_tx, stop_sub_rx) = watch::channel(false);
    let (churn_tx, churn_rx) = watch::channel(0u64);

    let sub_handles =
        spawn_soak_subscribers(&cfg, topo, &sub_hosts, &ramp_sem, &stop_sub_rx, &state);
    wait_for_settled(&state, topo.p2p_subs + topo.wild_subs, cfg.ramp_batch).await;

    let churn_handles = spawn_soak_churners(
        &cfg,
        topo,
        &sub_hosts,
        &ramp_sem,
        &churn_rx,
        &stop_sub_rx,
        &state,
    );
    let pub_handles =
        spawn_soak_publishers(&cfg, topo, &pub_hosts, &ramp_sem, &stop_pub_rx, &state);
    wait_for_settled(&state, topo.total(), cfg.ramp_batch).await;

    if state.connected_peak.load(Ordering::Relaxed) == 0 {
        let _ = stop_pub_tx.send(true);
        let _ = stop_sub_tx.send(true);
        join_bounded(pub_handles, &state).await;
        join_bounded(churn_handles, &state).await;
        join_bounded(sub_handles, &state).await;
        return Err("no soak clients could connect to target broker".into());
    }

    if cfg.warmup_secs > 0 {
        tokio::time::sleep(Duration::from_secs(cfg.warmup_secs)).await;
    }

    let is_loopback = is_loopback_host(&pub_hosts[0]);
    let measure_start = Instant::now();
    state.measuring.store(true, Ordering::Release);

    let mut tracker = SamplingTracker::new(measure_start);
    let mut samples = Vec::new();
    let baseline = collect_interval_sample(&cfg, &state, &mut tracker, 0, is_loopback).await;
    print_live_sample(&cfg, &baseline);
    samples.push(baseline);

    run_soak_loop(
        &cfg,
        &state,
        &churn_tx,
        &mut tracker,
        &mut samples,
        measure_start,
        is_loopback,
    )
    .await;

    let _ = stop_pub_tx.send(true);
    join_bounded(pub_handles, &state).await;
    drain_inflight_deliveries(&state).await;

    let elapsed_secs = measure_start.elapsed().as_secs_f64();
    state.measuring.store(false, Ordering::Release);

    let final_elapsed = measure_start.elapsed().as_secs().max(1);
    let final_sample =
        collect_interval_sample(&cfg, &state, &mut tracker, final_elapsed, is_loopback).await;
    print_live_sample(&cfg, &final_sample);
    samples.push(final_sample);

    let _ = stop_sub_tx.send(true);
    join_bounded(churn_handles, &state).await;
    join_bounded(sub_handles, &state).await;

    let verdict = build_verdict(&cfg, &state, &tracker, samples, elapsed_secs);
    if let Some(ref csv_path) = cfg.csv_out {
        write_samples_csv(csv_path, &verdict.samples)?;
    }
    emit_verdict(&verdict, cfg.json_out)?;
    Ok(verdict)
}

async fn run_soak_loop(
    cfg: &SoakBenchConfig,
    state: &SoakSharedState,
    churn_tx: &watch::Sender<u64>,
    tracker: &mut SamplingTracker,
    samples: &mut Vec<SoakIntervalSample>,
    measure_start: Instant,
    is_loopback: bool,
) {
    let duration = Duration::from_secs(cfg.duration_secs.max(1));
    let deadline = tokio::time::Instant::now() + duration;
    let sample_step = Duration::from_secs(cfg.sample_interval_secs.max(1));
    let mut sample_tick =
        tokio::time::interval_at(tokio::time::Instant::now() + sample_step, sample_step);
    let churn_enabled = cfg.churn_pct > 0 && cfg.churn_interval_secs > 0;
    let churn_step = Duration::from_secs(cfg.churn_interval_secs.max(1));
    let mut churn_tick =
        tokio::time::interval_at(tokio::time::Instant::now() + churn_step, churn_step);
    let mut wave: u64 = 0;

    loop {
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => break,
            _ = sample_tick.tick() => {
                let elapsed = measure_start.elapsed().as_secs();
                let snap = collect_interval_sample(cfg, state, tracker, elapsed, is_loopback).await;
                print_live_sample(cfg, &snap);
                samples.push(snap);
            }
            _ = churn_tick.tick(), if churn_enabled => {
                wave = wave.wrapping_add(1);
                let _ = churn_tx.send(wave);
            }
        }
    }
}

async fn collect_interval_sample(
    cfg: &SoakBenchConfig,
    state: &SoakSharedState,
    tracker: &mut SamplingTracker,
    elapsed_secs: u64,
    is_loopback: bool,
) -> SoakIntervalSample {
    let broker = sample_broker_rss(cfg.status_url.as_deref(), cfg.broker_pid, is_loopback).await;
    if broker.rss_mb.is_some() {
        tracker.rss_source = broker.rss_source;
    }
    if let Some(dropped) = broker.broker_dropped {
        if tracker.initial_broker_dropped.is_none() {
            tracker.initial_broker_dropped = Some(dropped);
        }
        tracker.last_broker_dropped = Some(dropped);
    }

    let now = Instant::now();
    let dt = now.duration_since(tracker.prev_ts).as_secs_f64().max(1e-6);
    let sent = state.sent_msgs.load(Ordering::Relaxed);
    let recv = state.recv_msgs.load(Ordering::Relaxed);
    let d_sent = sent.saturating_sub(tracker.prev_sent);
    let d_recv = recv.saturating_sub(tracker.prev_recv);
    tracker.prev_sent = sent;
    tracker.prev_recv = recv;
    tracker.prev_ts = now;

    let lat = state.take_interval_latency();
    SoakIntervalSample {
        elapsed_secs,
        rss_mb: broker.rss_mb.unwrap_or(0.0),
        rss_source: broker.rss_source.to_string(),
        broker_ready: broker.broker_ready,
        connected_clients: state.connected_current.load(Ordering::Relaxed),
        sent_msgs: sent,
        recv_msgs: recv,
        dropped_msgs: sent.saturating_sub(recv),
        churn_reconnects: state.churn_reconnects.load(Ordering::Relaxed),
        interval_pub_rate: round3(d_sent as f64 / dt),
        interval_recv_rate: round3(d_recv as f64 / dt),
        p50_us: lat.p50_us,
        p95_us: lat.p95_us,
        p99_us: lat.p99_us,
        max_us: lat.max_us,
    }
}

fn build_verdict(
    cfg: &SoakBenchConfig,
    state: &SoakSharedState,
    tracker: &SamplingTracker,
    samples: Vec<SoakIntervalSample>,
    elapsed_secs: f64,
) -> SoakVerdict {
    let leak = evaluate_leak(&samples, cfg.leak_threshold_pct);
    let sent = state.sent_msgs.load(Ordering::Relaxed);
    let acked = state.acked_msgs.load(Ordering::Relaxed);
    let recv = state.recv_msgs.load(Ordering::Relaxed);
    let broker_dropped_delta = tracker.broker_dropped_delta();
    let dropped_msgs = sent.saturating_sub(recv).max(broker_dropped_delta);
    let lat = state.total_latency();
    let denom = elapsed_secs.max(1e-6);

    SoakVerdict {
        scenario: "soak",
        host: cfg.pub_hosts_raw.clone(),
        proto: cfg.version as u8,
        target_conns: cfg.target_conns.max(2),
        connected_peak: state.connected_peak.load(Ordering::Relaxed),
        connect_failures: state.connect_failures.load(Ordering::Relaxed),
        duration_secs: round3(elapsed_secs),
        rss_source: tracker.rss_source.to_string(),
        rss_start_mb: leak.rss_start_mb,
        rss_end_mb: leak.rss_end_mb,
        rss_peak_mb: leak.rss_peak_mb,
        rss_growth_pct: leak.rss_growth_pct,
        rss_slope_mb_per_min: leak.rss_slope_mb_per_min,
        sent_msgs: sent,
        acked_msgs: acked,
        rejected_acks: state.rejected_acks.load(Ordering::Relaxed),
        failed_writes: state.failed_writes.load(Ordering::Relaxed),
        worker_errors: state.worker_errors.load(Ordering::Relaxed),
        complete: state.worker_errors.load(Ordering::Relaxed) == 0,
        recv_msgs: recv,
        dropped_msgs,
        broker_dropped_delta,
        churn_reconnects: state.churn_reconnects.load(Ordering::Relaxed),
        pub_rate: round3(sent as f64 / denom),
        recv_rate: round3(recv as f64 / denom),
        p50_us: lat.p50_us,
        p95_us: lat.p95_us,
        p99_us: lat.p99_us,
        max_us: lat.max_us,
        leak_detected: leak.leak_detected,
        leak_verdict: leak.leak_verdict,
        valid_rss_samples: leak.valid_rss_samples,
        leak_threshold_pct: cfg.leak_threshold_pct,
        samples,
    }
}

fn spawn_soak_subscribers(
    cfg: &SoakBenchConfig,
    topo: SoakTopology,
    hosts: &[String],
    ramp_sem: &Arc<Semaphore>,
    stop_rx: &watch::Receiver<bool>,
    state: &Arc<SoakSharedState>,
) -> Vec<JoinHandle<io::Result<()>>> {
    let total_subs = topo.p2p_subs + topo.wild_subs;
    let pid = std::process::id();
    let mut handles = Vec::with_capacity(total_subs);

    for i in 0..total_subs {
        let filter = if i < topo.p2p_subs {
            p2p_topic(&cfg.topic_prefix, i)
        } else {
            wildcard_sub_filter(&cfg.topic_prefix, i - topo.p2p_subs)
        };
        let qos = if (i % 100) < cfg.qos1_pct {
            QoS::AtLeastOnce
        } else {
            QoS::AtMostOnce
        };
        let spec = SoakSubSpec {
            host: hosts[i % hosts.len()].clone(),
            cid: format!("soak-sub-{i}-{pid}"),
            filter,
            version: cfg.version,
            qos,
        };
        handles.push(tokio::spawn(run_soak_subscriber(
            spec,
            Arc::clone(ramp_sem),
            stop_rx.clone(),
            Arc::clone(state),
        )));
    }
    handles
}

/// None keeps the MQTT session idle. Some(0) is the explicit unlimited mode.
pub(crate) fn publisher_rate(total: u64, publishers: usize, index: usize) -> Option<u64> {
    if total == 0 {
        return Some(0);
    }
    let n = publishers as u64;
    let rate = total / n + u64::from((index as u64) < total % n);
    (rate > 0).then_some(rate)
}

fn spawn_soak_publishers(
    cfg: &SoakBenchConfig,
    topo: SoakTopology,
    hosts: &[String],
    ramp_sem: &Arc<Semaphore>,
    stop_rx: &watch::Receiver<bool>,
    state: &Arc<SoakSharedState>,
) -> Vec<JoinHandle<io::Result<()>>> {
    let pid = std::process::id();
    let mut handles = Vec::with_capacity(topo.publishers);

    for i in 0..topo.publishers {
        let spec = SoakPubSpec {
            host: hosts[i % hosts.len()].clone(),
            cid: format!("soak-pub-{i}-{pid}"),
            version: cfg.version,
            topic_prefix: cfg.topic_prefix.clone(),
            pub_idx: i,
            p2p_subs: topo.p2p_subs,
            wild_subs: topo.wild_subs,
            qos1_pct: cfg.qos1_pct.min(100),
            wildcard_pct: cfg.wildcard_pct.min(100),
            payload_size: cfg.payload_size.max(16),
            rate_per_pub: publisher_rate(cfg.pub_rate, topo.publishers, i),
        };
        handles.push(tokio::spawn(run_soak_publisher(
            spec,
            Arc::clone(ramp_sem),
            stop_rx.clone(),
            Arc::clone(state),
        )));
    }
    handles
}

fn spawn_soak_churners(
    cfg: &SoakBenchConfig,
    topo: SoakTopology,
    hosts: &[String],
    ramp_sem: &Arc<Semaphore>,
    churn_rx: &watch::Receiver<u64>,
    stop_rx: &watch::Receiver<bool>,
    state: &Arc<SoakSharedState>,
) -> Vec<JoinHandle<io::Result<()>>> {
    let pid = std::process::id();
    let mut handles = Vec::with_capacity(topo.churners);
    for i in 0..topo.churners {
        let spec = SoakChurnSpec {
            host: hosts[i % hosts.len()].clone(),
            idx: i,
            pid_tag: pid,
            topic_prefix: cfg.topic_prefix.clone(),
            version: cfg.version,
        };
        handles.push(tokio::spawn(run_soak_churner(
            spec,
            Arc::clone(ramp_sem),
            churn_rx.clone(),
            stop_rx.clone(),
            Arc::clone(state),
        )));
    }
    handles
}

async fn wait_for_settled(state: &SoakSharedState, target: usize, ramp_batch: usize) {
    let extra = (target / ramp_batch.max(1)) as u64;
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(RAMP_TIMEOUT_BASE_SECS + extra);
    while state.settled_clients.load(Ordering::Acquire) < target {
        let notified = state.settled_notify.notified();
        if state.settled_clients.load(Ordering::Acquire) >= target {
            break;
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            break;
        }
    }
}

async fn drain_inflight_deliveries(state: &SoakSharedState) {
    let deadline = Instant::now() + DRAIN_MAX_WAIT;
    while Instant::now() < deadline {
        let sent = state.sent_msgs.load(Ordering::Relaxed);
        let recv = state.recv_msgs.load(Ordering::Relaxed);
        if recv >= sent {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn join_bounded(handles: Vec<JoinHandle<io::Result<()>>>, state: &SoakSharedState) {
    let deadline = tokio::time::Instant::now() + SHUTDOWN_JOIN_TIMEOUT;
    for mut h in handles {
        let err = match tokio::time::timeout_at(deadline, &mut h).await {
            Ok(Ok(Ok(()))) => continue,
            Ok(Ok(Err(e))) => e,
            Ok(Err(e)) => io::Error::other(e),
            Err(_) => {
                h.abort();
                let _ = h.await;
                io::Error::new(io::ErrorKind::TimedOut, "soak worker shutdown timeout")
            }
        };
        if state.worker_errors.fetch_add(1, Ordering::Relaxed) == 0 {
            eprintln!("soak worker failed: {err}");
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower.starts_with("127.") || lower.starts_with("localhost") || lower.starts_with("[::1]")
}

fn print_live_sample(cfg: &SoakBenchConfig, s: &SoakIntervalSample) {
    if cfg.json_out {
        return;
    }
    println!(
        "[soak t={}s] conns={} rss={:.2}MB({}) pub={:.0}/s recv={:.0}/s sent={} recv={} dropped={} churn={} p50={}us p95={}us p99={}us max={}us",
        s.elapsed_secs,
        s.connected_clients,
        s.rss_mb,
        s.rss_source,
        s.interval_pub_rate,
        s.interval_recv_rate,
        s.sent_msgs,
        s.recv_msgs,
        s.dropped_msgs,
        s.churn_reconnects,
        s.p50_us,
        s.p95_us,
        s.p99_us,
        s.max_us
    );
}

fn emit_verdict(verdict: &SoakVerdict, json_out: bool) -> Result<(), Box<dyn std::error::Error>> {
    if json_out {
        println!("{}", serde_json::to_string(verdict)?);
    } else {
        println!(
            "[soak:verdict] host={} v{} peak_conns={}/{} dur={:.1}s rss={:.2}->{:.2}MB (peak={:.2}MB growth={:+.2}% slope={:+.3}MB/min src={}) | sent={} recv={} dropped={} churn={} | p50={}us p95={}us p99={}us max={}us | leak_verdict={} valid_rss_samples={} rejected_acks={} worker_errors={}",
            verdict.host,
            verdict.proto,
            verdict.connected_peak,
            verdict.target_conns,
            verdict.duration_secs,
            verdict.rss_start_mb,
            verdict.rss_end_mb,
            verdict.rss_peak_mb,
            verdict.rss_growth_pct,
            verdict.rss_slope_mb_per_min,
            verdict.rss_source,
            verdict.sent_msgs,
            verdict.recv_msgs,
            verdict.dropped_msgs,
            verdict.churn_reconnects,
            verdict.p50_us,
            verdict.p95_us,
            verdict.p99_us,
            verdict.max_us,
            verdict.leak_verdict,
            verdict.valid_rss_samples,
            verdict.rejected_acks,
            verdict.worker_errors
        );
    }
    Ok(())
}
