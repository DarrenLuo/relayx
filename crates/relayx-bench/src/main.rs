//! High-performance async MQTT 3.1.1 / 5.0 benchmark tool for comparing EMQX vs `relayx`.
//!
//! Scenarios:
//! - `conn`: Connection rate (CPS), connect latency percentiles, and concurrent idle hold.
//! - `pubsub`: Throughput (pub/s, recv/s) & microsecond E2E latency (P50/P95/P99/P99.9)
//!   across `pair` (1:1), `fanout` (P:S), `fanin` (N:1 `#`), `wildcard` (`+`), and `shared` (`$share/`).
//! - `soak` (or `--scenario soak`): High-scale sustained MQTT 5.0 load, wildcard + P2P QoS 0/1,
//!   periodic disconnect/reconnect churn, broker RSS sampling, HDR latency, and leak verdict JSON.

mod client;
mod conn;
mod pubsub;
mod pubsub_sub;
mod soak;
mod soak_churn;
mod soak_http;
mod soak_sampler;
#[cfg(test)]
mod soak_test_mock;
#[cfg(test)]
mod soak_tests;
mod soak_worker;

use clap::{Args, Parser, Subcommand};
use conn::{run_conn_bench, ConnBenchConfig};
use pubsub::{run_pubsub_bench, PubsubBenchConfig, TopologyMode};
use relayx_proto::{ProtocolVersion, QoS};
use soak::{run_soak_bench, SoakBenchConfig};
use std::num::NonZeroUsize;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "relayx-bench",
    about = "High-performance MQTT 3.1.1 / 5.0 benchmark tool"
)]
pub(crate) struct Cli {
    /// Target broker address(es) for publishers/connections (comma-separated for cluster round-robin)
    #[arg(short = 'H', long, global = true, default_value = "127.0.0.1:1883")]
    host: String,

    /// Optional separate target address(es) for subscribers (for cross-node cluster benchmarks)
    #[arg(long, global = true)]
    sub_host: Option<String>,

    /// MQTT protocol version (4 = 3.1.1, 5 = 5.0; defaults to 4 for conn/pubsub, 5 for soak)
    #[arg(short = 'V', long, alias = "protocol", global = true, value_parser = clap::value_parser!(u8).range(4..=5))]
    proto: Option<u8>,

    /// Emit JSON summary only (for automated benchmark scripts)
    #[arg(long, global = true, default_value_t = false)]
    json: bool,

    /// Optional scenario selector (supports `--scenario soak` without subcommand)
    #[arg(long)]
    scenario: Option<String>,

    #[command(flatten)]
    soak: SoakCliArgs,

    #[command(subcommand)]
    cmd: Option<Command>,
}

/// CLI options for the sustained high-scale MQTT 5.0 soak & memory-leak scenario.
#[derive(Debug, Clone, Args)]
pub(crate) struct SoakCliArgs {
    /// Sustained soak measurement duration in seconds
    #[arg(
        long = "soak-secs",
        alias = "soak-duration",
        global = true,
        default_value_t = 60
    )]
    soak_secs: u64,

    /// Total concurrent MQTT 5.0 clients (2,000 - 50,000+ supported with batched ramp-up)
    #[arg(long = "soak-conns", global = true, default_value_t = 2000)]
    soak_conns: usize,

    /// Aggregate target publish rate in messages/sec across publishers (0 = unlimited)
    #[arg(long = "soak-pub-rate", global = true, default_value_t = 2000)]
    soak_pub_rate: u64,

    /// Warmup duration in seconds before taking baseline RSS and latency measurements
    #[arg(long = "soak-warmup-secs", global = true, default_value_t = 5)]
    soak_warmup_secs: u64,

    /// Interval in seconds between broker RSS & HDR latency snapshots
    #[arg(
        long = "soak-sample-secs",
        alias = "sample-interval-secs",
        global = true,
        default_value_t = 5
    )]
    soak_sample_secs: u64,

    /// Percentage of clients dedicated to periodic disconnect/reconnect churn waves (0-50)
    #[arg(
        long = "soak-churn-pct",
        alias = "churn-pct",
        global = true,
        default_value_t = 10
    )]
    soak_churn_pct: usize,

    /// Interval in seconds between disconnect/reconnect churn waves
    #[arg(
        long = "soak-churn-secs",
        alias = "churn-interval-secs",
        global = true,
        default_value_t = 10
    )]
    soak_churn_secs: u64,

    /// Maximum concurrent handshakes in flight during connection ramp-up and churn waves
    #[arg(
        long = "soak-ramp-batch",
        alias = "ramp-batch",
        global = true,
        default_value_t = 250
    )]
    soak_ramp_batch: usize,

    /// Publish payload size in bytes (minimum 16 bytes for timestamp header)
    #[arg(long = "soak-payload-size", global = true, default_value_t = 64)]
    soak_payload_size: usize,

    /// Percentage of publishes & subscriptions using QoS 1 (remainder uses QoS 0)
    #[arg(long = "soak-qos1-pct", global = true, default_value_t = 50)]
    soak_qos1_pct: usize,

    /// Percentage of steady subscribers & traffic routed via `+`/`#` wildcards (remainder P2P)
    #[arg(long = "soak-wildcard-pct", global = true, default_value_t = 50)]
    soak_wildcard_pct: usize,

    /// Topic namespace prefix for soak topics
    #[arg(long = "soak-topic-prefix", global = true, default_value = "soak")]
    soak_topic_prefix: String,

    /// Optional broker HTTP status endpoint URL (e.g. `http://127.0.0.1:18083/api/v5/status`)
    #[arg(long = "status-url", global = true)]
    status_url: Option<String>,

    /// Optional broker OS process ID for direct `/proc/<pid>/status` or Windows RSS sampling
    #[arg(long = "broker-pid", global = true)]
    broker_pid: Option<u32>,

    /// Optional CSV output path for per-interval RSS & HDR latency time-series rows
    #[arg(long = "csv-out", global = true)]
    csv_out: Option<PathBuf>,

    /// RSS growth percentage threshold above which `leak_detected` triggers `true`
    #[arg(long = "leak-threshold-pct", global = true, default_value_t = 15.0)]
    leak_threshold_pct: f64,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Connection rate (CPS) & concurrent idle connection benchmark
    Conn {
        /// Total number of clients to connect
        #[arg(short = 'c', long, default_value_t = 2000)]
        clients: usize,
        /// Maximum concurrent handshakes in flight
        #[arg(long, default_value_t = 200)]
        concurrency: usize,
        /// Seconds to hold all connections open after connecting (for RSS sampling)
        #[arg(long, default_value_t = 5)]
        hold_secs: u64,
        /// Client ID prefix
        #[arg(long, default_value = "bench-conn")]
        prefix: String,
    },
    /// Pub/Sub throughput and end-to-end latency benchmark
    Pubsub {
        /// Routing topology mode
        #[arg(short, long, value_enum, default_value_t = TopologyMode::Pair)]
        mode: TopologyMode,
        /// Number of publisher clients
        #[arg(short = 'p', long, default_value = "50")]
        publishers: NonZeroUsize,
        /// Number of subscriber clients
        #[arg(short = 's', long, default_value = "50")]
        subscribers: NonZeroUsize,
        /// MQTT QoS (0, 1, or 2)
        #[arg(short = 'q', long, default_value_t = 0)]
        qos: u8,
        /// Payload size in bytes (minimum 16 bytes for timestamp header)
        #[arg(short = 'S', long, default_value_t = 64)]
        payload_size: usize,
        /// Warmup duration in seconds before measuring
        #[arg(long, default_value_t = 2)]
        warmup_secs: u64,
        /// Measurement duration in seconds
        #[arg(short = 'd', long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
        duration_secs: u64,
        /// Max in-flight unacked messages per publisher (QoS 1/2)
        #[arg(long, default_value_t = 32)]
        inflight: usize,
        /// Batch size for QoS 0 publishing before yielding
        #[arg(long, default_value_t = 32)]
        batch: usize,
        /// Optional per-publisher target rate (msg/s). 0 = unlimited peak throughput.
        #[arg(short = 'r', long, default_value_t = 0)]
        rate_per_pub: u64,
        /// Topic prefix
        #[arg(long, default_value = "bench")]
        topic_prefix: String,
    },
    /// Sustained high-scale MQTT 5.0 load, churn, RSS sampling, and memory-leak soak benchmark
    Soak,
}

pub(crate) fn build_soak_config(cli: &Cli) -> SoakBenchConfig {
    let version = resolve_proto(cli.proto, 5);
    let sub_host = cli.sub_host.clone().unwrap_or_else(|| cli.host.clone());
    SoakBenchConfig {
        pub_hosts_raw: cli.host.clone(),
        sub_hosts_raw: sub_host,
        version,
        target_conns: cli.soak.soak_conns.max(2),
        duration_secs: cli.soak.soak_secs.max(1),
        warmup_secs: cli.soak.soak_warmup_secs,
        sample_interval_secs: cli.soak.soak_sample_secs.max(1),
        pub_rate: cli.soak.soak_pub_rate,
        churn_pct: cli.soak.soak_churn_pct.min(50),
        churn_interval_secs: cli.soak.soak_churn_secs,
        ramp_batch: cli.soak.soak_ramp_batch.max(1),
        payload_size: cli.soak.soak_payload_size.max(16),
        qos1_pct: cli.soak.soak_qos1_pct.min(100),
        wildcard_pct: cli.soak.soak_wildcard_pct.min(100),
        topic_prefix: cli.soak.soak_topic_prefix.clone(),
        status_url: cli.soak.status_url.clone(),
        broker_pid: cli.soak.broker_pid,
        csv_out: cli.soak.csv_out.clone(),
        leak_threshold_pct: cli.soak.leak_threshold_pct,
        json_out: cli.json,
    }
}

fn resolve_proto(proto: Option<u8>, default_ver: u8) -> ProtocolVersion {
    if proto.unwrap_or(default_ver) == 5 {
        ProtocolVersion::V5
    } else {
        ProtocolVersion::V311
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match (&cli.cmd, cli.scenario.as_deref()) {
        (Some(Command::Soak), _) | (None, Some("soak")) => {
            let cfg = build_soak_config(&cli);
            let verdict = run_soak_bench(cfg).await?;
            if verdict.leak_detected {
                return Err("soak detected a memory leak".into());
            }
        }
        (
            Some(Command::Conn {
                clients,
                concurrency,
                hold_secs,
                prefix,
            }),
            _,
        ) => {
            run_conn_bench(ConnBenchConfig {
                host: cli.host,
                version: resolve_proto(cli.proto, 4),
                clients: *clients,
                concurrency: *concurrency,
                hold_secs: *hold_secs,
                prefix: prefix.clone(),
                json_out: cli.json,
            })
            .await?;
        }
        (
            Some(Command::Pubsub {
                mode,
                publishers,
                subscribers,
                qos,
                payload_size,
                warmup_secs,
                duration_secs,
                inflight,
                batch,
                rate_per_pub,
                topic_prefix,
            }),
            _,
        ) => {
            let qos_enum = QoS::from_u8(*qos).ok_or("QoS must be 0, 1, or 2")?;
            let sub_host = cli.sub_host.unwrap_or_else(|| cli.host.clone());
            run_pubsub_bench(PubsubBenchConfig {
                pub_hosts_raw: cli.host,
                sub_hosts_raw: sub_host,
                version: resolve_proto(cli.proto, 4),
                mode: *mode,
                publishers: publishers.get(),
                subscribers: subscribers.get(),
                qos: qos_enum,
                payload_size: (*payload_size).max(16),
                warmup_secs: *warmup_secs,
                duration_secs: *duration_secs,
                inflight_max: (*inflight).max(1),
                batch_size: (*batch).max(1),
                rate_per_pub: *rate_per_pub,
                topic_prefix: topic_prefix.clone(),
                json_out: cli.json,
            })
            .await?;
        }
        (None, Some(other)) => {
            return Err(format!("unknown --scenario '{other}' (expected 'soak')").into());
        }
        (None, None) => {
            return Err(
                "missing subcommand (`conn`, `pubsub`, or `soak`) or `--scenario soak`".into(),
            );
        }
    }

    Ok(())
}
