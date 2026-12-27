//! Connection rate (CPS) and concurrent idle connection benchmark scenario.

use crate::client::{encode_clean_disconnect, mqtt_connect, parse_host_list};
use bytes::BytesMut;
use hdrhistogram::Histogram;
use parking_lot::Mutex;
use relayx_proto::ProtocolVersion;
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;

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
    elapsed_secs: f64,
    cps: f64,
    connect_p50_us: u64,
    connect_p95_us: u64,
    connect_p99_us: u64,
    connect_max_us: u64,
}

pub(crate) async fn run_conn_bench(cfg: ConnBenchConfig) -> Result<(), Box<dyn std::error::Error>> {
    let sem = Arc::new(Semaphore::new(cfg.concurrency.max(1)));
    let connected = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let hist = Arc::new(Mutex::new(Histogram::<u64>::new(3)?));
    let streams = Arc::new(Mutex::new(Vec::with_capacity(cfg.clients)));
    let hosts = parse_host_list(&cfg.host);

    let start = Instant::now();
    let mut handles = Vec::with_capacity(cfg.clients);
    for i in 0..cfg.clients {
        let sem = Arc::clone(&sem);
        let host = hosts[i % hosts.len()].clone();
        let cid = format!("{}-{i}", cfg.prefix);
        let connected = Arc::clone(&connected);
        let failed = Arc::clone(&failed);
        let hist = Arc::clone(&hist);
        let streams = Arc::clone(&streams);
        let version = cfg.version;

        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire().await else {
                return;
            };
            let t0 = Instant::now();
            match mqtt_connect(&host, version, &cid, 120).await {
                Ok((stream, _)) => {
                    let us = t0.elapsed().as_micros() as u64;
                    connected.fetch_add(1, Ordering::Relaxed);
                    let _ = hist.lock().record(us.max(1));
                    streams.lock().push(stream);
                }
                Err(_) => {
                    failed.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    let elapsed = start.elapsed().as_secs_f64();
    if cfg.hold_secs > 0 {
        tokio::time::sleep(Duration::from_secs(cfg.hold_secs)).await;
    }

    let mut held = std::mem::take(&mut *streams.lock());
    let mut disc_buf = BytesMut::with_capacity(4);
    encode_clean_disconnect(cfg.version, &mut disc_buf);
    let disc_bytes = disc_buf.freeze();
    for s in &mut held {
        let _ = s.write_all(&disc_bytes).await;
    }
    drop(held);

    let conn_ok = connected.load(Ordering::Relaxed);
    let h = hist.lock();
    let report = ConnReport {
        scenario: "conn",
        host: cfg.host,
        proto: cfg.version as u8,
        clients_target: cfg.clients,
        clients_connected: conn_ok,
        clients_failed: failed.load(Ordering::Relaxed),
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
            "[conn] host={} proto=v{} connected={}/{} failed={} time={:.2}s CPS={:.0}/s p50={}us p95={}us p99={}us max={}us",
            report.host,
            report.proto,
            report.clients_connected,
            report.clients_target,
            report.clients_failed,
            report.elapsed_secs,
            report.cps,
            report.connect_p50_us,
            report.connect_p95_us,
            report.connect_p99_us,
            report.connect_max_us
        );
    }
    Ok(())
}
