//! Subscriber worker tasks and result reporting for the Pub/Sub benchmark scenario.

use crate::client::{check_read, write_counted};
use crate::pubsub::{PubsubBenchConfig, Setup, SharedState, TopologyMode, MAGIC_TAG};
use bytes::BytesMut;
use hdrhistogram::Histogram;
use relayx_proto::{
    decode_packet, encode_packet, DecodeOptions, Packet, ProtocolVersion, PubAckPacket,
    PubCompPacket, PubRecPacket, PublishPacket, QoS, ReasonCode,
};
use serde::Serialize;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::task::JoinSet;

#[derive(Serialize)]
struct PubsubReport {
    scenario: &'static str,
    mode: TopologyMode,
    host: String,
    sub_host: String,
    proto: u8,
    publishers: usize,
    subscribers: usize,
    qos: u8,
    payload_size: usize,
    rate_per_pub: u64,
    duration_secs: f64,
    published: u64,
    acked: u64,
    rejected_acks: u64,
    failed_writes: u64,
    worker_errors: u64,
    received: u64,
    pub_rate: f64,
    recv_rate: f64,
    latency_samples: u64,
    lat_min_us: u64,
    lat_p50_us: u64,
    lat_p90_us: u64,
    lat_p95_us: u64,
    lat_p99_us: u64,
    lat_p999_us: u64,
    lat_max_us: u64,
}

struct SubscriberSpec {
    host: String,
    cid: String,
    filter: String,
    version: ProtocolVersion,
    qos: QoS,
    rate_per_pub: u64,
}

pub(crate) fn spawn_subscribers(
    cfg: &PubsubBenchConfig,
    hosts: &[String],
    state: &Arc<SharedState>,
    setup: &Setup,
    tasks: &mut JoinSet<io::Result<()>>,
) {
    for i in 0..cfg.subscribers {
        let spec = SubscriberSpec {
            host: hosts[i % hosts.len()].clone(),
            filter: subscriber_filter(cfg.mode, &cfg.topic_prefix, i),
            cid: format!("bench-sub-{i}-{}", std::process::id()),
            version: cfg.version,
            qos: cfg.qos,
            rate_per_pub: cfg.rate_per_pub,
        };
        tasks.spawn(run_subscriber_task(spec, setup.clone(), Arc::clone(state)));
    }
}

fn subscriber_filter(mode: TopologyMode, prefix: &str, idx: usize) -> String {
    match mode {
        TopologyMode::Pair => format!("{prefix}/pair/{idx}"),
        TopologyMode::Fanout => format!("{prefix}/fanout"),
        TopologyMode::Fanin => format!("{prefix}/fanin/#"),
        TopologyMode::Wildcard => format!("{prefix}/w/dev{idx}/+/room/+/temp"),
        TopologyMode::Shared => format!("$share/bench_grp/{prefix}/shared/#"),
    }
}

struct SubLoopCtx {
    rbuf: BytesMut,
    wbuf: BytesMut,
    opts: DecodeOptions,
    local_hist: Histogram<u64>,
    sample_counter: u64,
}

async fn run_subscriber_task(
    spec: SubscriberSpec,
    setup: Setup,
    state: Arc<SharedState>,
) -> io::Result<()> {
    let (mut stream, mut rbuf, mut stop) = setup
        .connect(
            &spec.host,
            &spec.cid,
            spec.version,
            Some((&spec.filter, spec.qos)),
        )
        .await?;
    rbuf.reserve(64 * 1024);
    let mut ctx = SubLoopCtx {
        rbuf,
        wbuf: BytesMut::with_capacity(4096),
        opts: DecodeOptions {
            protocol_version: spec.version,
            max_packet_size: 1024 * 1024,
        },
        local_hist: Histogram::<u64>::new(3).map_err(io::Error::other)?,
        sample_counter: 0,
    };

    loop {
        let had_ack = process_subscriber_buffer(&spec, &state, &mut ctx)?;
        if had_ack && !ctx.wbuf.is_empty() {
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                result = write_counted(&mut stream, &ctx.wbuf, &state.failed_writes) => result?,
            }
            ctx.wbuf.clear();
        }
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            read = stream.read_buf(&mut ctx.rbuf) => check_read(read?)?,
        }
    }

    let _ = state.global_hist.lock().add(&ctx.local_hist);
    Ok(())
}

fn process_subscriber_buffer(
    spec: &SubscriberSpec,
    state: &SharedState,
    ctx: &mut SubLoopCtx,
) -> io::Result<bool> {
    let mut had_ack = false;
    while let Some(pkt) = decode_packet(&mut ctx.rbuf, ctx.opts)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
    {
        match pkt {
            Packet::Publish(p) => {
                record_inbound_publish(
                    &p,
                    spec.rate_per_pub,
                    state,
                    &mut ctx.local_hist,
                    &mut ctx.sample_counter,
                );
                if encode_inbound_ack(&p, spec.version, &mut ctx.wbuf) {
                    had_ack = true;
                }
            }
            Packet::PubRel(rel) => {
                encode_packet(
                    &Packet::PubComp(PubCompPacket {
                        packet_id: rel.packet_id,
                        reason_code: ReasonCode::Success,
                        properties: None,
                    }),
                    spec.version,
                    &mut ctx.wbuf,
                );
                had_ack = true;
            }
            Packet::Disconnect(_) => {
                return Err(io::Error::other("broker disconnected subscriber"))
            }
            _ => {}
        }
    }
    Ok(had_ack)
}

fn record_inbound_publish(
    p: &PublishPacket,
    rate_per_pub: u64,
    state: &SharedState,
    local_hist: &mut Histogram<u64>,
    sample_counter: &mut u64,
) {
    if !state.measuring.load(Ordering::Relaxed) {
        return;
    }
    state.received.fetch_add(1, Ordering::Relaxed);
    *sample_counter += 1;
    if (*sample_counter & 0x0F == 0 || rate_per_pub > 0) && p.payload.len() >= 16 {
        if let (Ok(magic_bytes), Ok(sent_bytes)) =
            (p.payload[0..8].try_into(), p.payload[8..16].try_into())
        {
            if u64::from_le_bytes(magic_bytes) == MAGIC_TAG {
                let sent_us = u64::from_le_bytes(sent_bytes);
                let now_us = state.origin.elapsed().as_micros() as u64;
                let _ = local_hist.record(now_us.saturating_sub(sent_us).max(1));
            }
        }
    }
}

fn encode_inbound_ack(p: &PublishPacket, version: ProtocolVersion, wbuf: &mut BytesMut) -> bool {
    let Some(pid) = p.packet_id else {
        return false;
    };
    match p.qos {
        QoS::AtMostOnce => false,
        QoS::AtLeastOnce => {
            encode_packet(
                &Packet::PubAck(PubAckPacket {
                    packet_id: pid,
                    reason_code: ReasonCode::Success,
                    properties: None,
                }),
                version,
                wbuf,
            );
            true
        }
        QoS::ExactlyOnce => {
            encode_packet(
                &Packet::PubRec(PubRecPacket {
                    packet_id: pid,
                    reason_code: ReasonCode::Success,
                    properties: None,
                }),
                version,
                wbuf,
            );
            true
        }
    }
}

pub(crate) fn emit_report(
    cfg: &PubsubBenchConfig,
    state: &SharedState,
    elapsed: f64,
) -> Result<(), Box<dyn std::error::Error>> {
    let pub_cnt = state.published.load(Ordering::Relaxed);
    let recv_cnt = state.received.load(Ordering::Relaxed);
    let h = state.global_hist.lock();
    let report = PubsubReport {
        scenario: "pubsub",
        mode: cfg.mode,
        host: cfg.pub_hosts_raw.clone(),
        sub_host: cfg.sub_hosts_raw.clone(),
        proto: cfg.version as u8,
        publishers: cfg.publishers,
        subscribers: cfg.subscribers,
        qos: cfg.qos.as_u8(),
        payload_size: cfg.payload_size,
        rate_per_pub: cfg.rate_per_pub,
        duration_secs: elapsed,
        published: pub_cnt,
        acked: state.acked.load(Ordering::Relaxed),
        rejected_acks: state.rejected_acks.load(Ordering::Relaxed),
        failed_writes: state.failed_writes.load(Ordering::Relaxed),
        worker_errors: state.worker_errors.load(Ordering::Relaxed),
        received: recv_cnt,
        pub_rate: (pub_cnt as f64) / elapsed.max(1e-6),
        recv_rate: (recv_cnt as f64) / elapsed.max(1e-6),
        latency_samples: h.len(),
        lat_min_us: if h.is_empty() { 0 } else { h.min() },
        lat_p50_us: h.value_at_quantile(0.50),
        lat_p90_us: h.value_at_quantile(0.90),
        lat_p95_us: h.value_at_quantile(0.95),
        lat_p99_us: h.value_at_quantile(0.99),
        lat_p999_us: h.value_at_quantile(0.999),
        lat_max_us: h.max(),
    };
    if cfg.json_out {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!(
            "[pubsub:{:?}] host={} v{} qos={} pub={} sub={} size={}B | pub={:.0}/s recv={:.0}/s (total pub={} recv={} acked={} rejected_acks={} failed_writes={} worker_errors={}) | E2E lat: p50={}us p95={}us p99={}us p99.9={}us max={}us",
            report.mode,
            report.host,
            report.proto,
            report.qos,
            report.publishers,
            report.subscribers,
            report.payload_size,
            report.pub_rate,
            report.recv_rate,
            report.published,
            report.received,
            report.acked,
            report.rejected_acks,
            report.failed_writes,
            report.worker_errors,
            report.lat_p50_us,
            report.lat_p95_us,
            report.lat_p99_us,
            report.lat_p999_us,
            report.lat_max_us
        );
    }
    Ok(())
}
