//! Connection rate (CPS) and concurrent idle connection benchmark scenario.

use crate::client::{disconnect, mqtt_connect, parse_host_list};
use bytes::BytesMut;
use hdrhistogram::Histogram;
use relayx_proto::ProtocolVersion;
use serde::Serialize;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

pub(crate) struct ConnBenchConfig {
    pub host: String,
    pub version: ProtocolVersion,
    pub clients: usize,
    pub concurrency: usize,
    pub hold_secs: u64,
    pub prefix: String,
    pub json_out: bool,
}

#[derive(Serialize)]
struct ConnReport {
    scenario: &'static str,
    host: String,
    proto: u8,
    clients_target: usize,
    clients_connected: u64,
    clients_failed: u64,
    clients_disconnected: u64,
    worker_errors: u64,
    elapsed_secs: f64,
    cps: f64,
    connect_p50_us: u64,
    connect_p95_us: u64,
    connect_p99_us: u64,
    connect_max_us: u64,
}

pub(crate) async fn run_conn_bench(cfg: ConnBenchConfig) -> Result<(), Box<dyn std::error::Error>> {
    let hosts = parse_host_list(&cfg.host);
    if hosts.is_empty() {
        return Err("at least one broker host is required".into());
    }
    let sem = Arc::new(Semaphore::new(cfg.concurrency.max(1)));
    let mut h = Histogram::<u64>::new(3)?;
    let mut pending = JoinSet::new();
    let mut held = JoinSet::new();
    let (stop, _) = watch::channel(false);
    let start = Instant::now();
    for i in 0..cfg.clients {
        let sem = Arc::clone(&sem);
        let host = hosts[i % hosts.len()].clone();
        let cid = format!("{}-{i}", cfg.prefix);
        let version = cfg.version;
        pending.spawn(async move {
            let _permit = sem.acquire().await.map_err(io::Error::other)?;
            let t0 = Instant::now();
            let (stream, _) = mqtt_connect(&host, version, &cid, 120).await?;
            Ok::<_, io::Error>((stream, t0.elapsed().as_micros() as u64))
        });
    }

    let mut conn_ok = 0;
    let mut worker_errors = 0;
    while let Some(result) = pending.join_next().await {
        match result {
            Ok(Ok((stream, us))) => {
                conn_ok += 1;
                h.record(us.max(1))?;
                // Keep early connections alive even during a slow ramp-up.
                held.spawn(hold_connection(stream, cfg.version, stop.subscribe()));
            }
            Ok(Err(_)) => {} // Counted in clients_failed.
            Err(_) => worker_errors += 1,
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    if conn_ok > 0 && cfg.hold_secs > 0 {
        tokio::time::sleep(Duration::from_secs(cfg.hold_secs)).await;
    }
    stop.send_replace(true);
    let mut clients_disconnected = 0;
    while let Some(result) = held.join_next().await {
        if !matches!(result, Ok(Ok(()))) {
            clients_disconnected += 1;
            worker_errors += 1;
        }
    }

    let report = ConnReport {
        scenario: "conn",
        host: cfg.host,
        proto: cfg.version as u8,
        clients_target: cfg.clients,
        clients_connected: conn_ok,
        clients_failed: cfg.clients as u64 - conn_ok,
        clients_disconnected,
        worker_errors,
        elapsed_secs: elapsed,
        cps: (conn_ok as f64) / elapsed.max(1e-6),
        connect_p50_us: h.value_at_quantile(0.50),
        connect_p95_us: h.value_at_quantile(0.95),
        connect_p99_us: h.value_at_quantile(0.99),
        connect_max_us: h.max(),
    };

    if cfg.json_out {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!(
            "[conn] host={} proto=v{} connected={}/{} failed={} disconnected={} worker_errors={} time={:.2}s CPS={:.0}/s p50={}us p95={}us p99={}us max={}us",
            report.host,
            report.proto,
            report.clients_connected,
            report.clients_target,
            report.clients_failed,
            report.clients_disconnected,
            report.worker_errors,
            report.elapsed_secs,
            report.cps,
            report.connect_p50_us,
            report.connect_p95_us,
            report.connect_p99_us,
            report.connect_max_us
        );
    }
    if conn_ok == 0 {
        return Err("no clients connected to target broker".into());
    }
    Ok(())
}

async fn hold_connection(
    mut stream: TcpStream,
    version: ProtocolVersion,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut buf = BytesMut::new();
    let mut incoming = [0u8; 256];
    let mut ping = tokio::time::interval(Duration::from_secs(60));
    ping.tick().await;
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            _ = ping.tick() => {
                buf.clear();
                relayx_proto::encode_packet(&relayx_proto::Packet::PingReq, version, &mut buf);
                tokio::time::timeout(Duration::from_secs(5), stream.write_all(&buf)).await??;
            }
            read = stream.read(&mut incoming) => crate::client::check_read(read?)?,
        }
    }
    disconnect(&mut stream, version, &mut buf).await;
    Ok(())
}
