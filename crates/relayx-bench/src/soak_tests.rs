//! Unit and loopback integration tests for the high-scale MQTT 5.0 soak benchmark.

use crate::soak::{run_soak_bench, SoakBenchConfig, SoakTopology};
use crate::soak_http::{
    decode_chunked_body, extract_status_probe, fetch_status_json, parse_http_url,
};
use crate::soak_sampler::{
    evaluate_leak, format_samples_csv, parse_proc_status_vm_rss_mb, parse_ps_rss_kb_mb,
    parse_tasklist_csv_rss_mb, sample_os_rss_mb, OsRssTarget, SoakIntervalSample,
};
use crate::soak_test_mock::{spawn_mock_mqtt5_broker, spawn_mock_status_server};
use crate::{build_soak_config, Cli, Command};
use clap::Parser;
use relayx_proto::ProtocolVersion;
use serde_json::json;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sample_row(elapsed_secs: u64, rss_mb: f64) -> SoakIntervalSample {
    SoakIntervalSample {
        elapsed_secs,
        rss_mb,
        rss_source: "http_status".to_string(),
        broker_ready: Some(true),
        connected_clients: 100,
        sent_msgs: elapsed_secs * 100,
        recv_msgs: elapsed_secs * 100,
        dropped_msgs: 0,
        churn_reconnects: elapsed_secs,
        interval_pub_rate: 100.0,
        interval_recv_rate: 100.0,
        p50_us: 120,
        p95_us: 300,
        p99_us: 550,
        max_us: 900,
    }
}

#[test]
fn test_cli_parses_soak_subcommand_and_scenario_flag() {
    let sub = Cli::try_parse_from([
        "relayx-bench",
        "soak",
        "--soak-secs",
        "30",
        "--soak-conns",
        "2500",
        "--soak-pub-rate",
        "4000",
        "--status-url",
        "http://127.0.0.1:18083/api/v5/status",
        "--broker-pid",
        "4242",
        "--json",
    ]);
    assert!(sub.is_ok(), "subcommand parse failed: {:?}", sub.err());
    if let Ok(cli) = sub {
        assert!(matches!(cli.cmd, Some(Command::Soak)));
        let cfg = build_soak_config(&cli);
        assert_eq!(cfg.version, ProtocolVersion::V5);
        assert_eq!(cfg.duration_secs, 30);
        assert_eq!(cfg.target_conns, 2500);
        assert_eq!(cfg.pub_rate, 4000);
        assert_eq!(cfg.broker_pid, Some(4242));
        assert!(cfg.json_out);
    }

    let flag = Cli::try_parse_from([
        "relayx-bench",
        "-H",
        "127.0.0.1:1883",
        "--scenario",
        "soak",
        "--soak-secs",
        "45",
        "--soak-conns",
        "5000",
        "--soak-pub-rate",
        "8000",
        "--json",
    ]);
    assert!(flag.is_ok(), "scenario flag parse failed: {:?}", flag.err());
    if let Ok(cli) = flag {
        assert!(cli.cmd.is_none());
        assert_eq!(cli.scenario.as_deref(), Some("soak"));
        let cfg = build_soak_config(&cli);
        assert_eq!(cfg.version, ProtocolVersion::V5);
        assert_eq!(cfg.duration_secs, 45);
        assert_eq!(cfg.target_conns, 5000);
        assert_eq!(cfg.pub_rate, 8000);
    }

    assert!(Cli::try_parse_from(["relayx-bench", "conn", "-c", "100"]).is_ok());
    assert!(Cli::try_parse_from([
        "relayx-bench",
        "pubsub",
        "-m",
        "wildcard",
        "-p",
        "4",
        "-s",
        "4"
    ])
    .is_ok());
}

#[test]
fn test_soak_topology_scales_from_small_to_50k_conns() {
    for &n in &[2usize, 12, 2000, 50_000] {
        let topo = SoakTopology::plan(n, 10, 50);
        assert_eq!(topo.total(), n);
        assert!(topo.publishers >= 1);
        assert!(topo.p2p_subs + topo.wild_subs >= 1);
    }
    let large = SoakTopology::plan(50_000, 10, 50);
    assert_eq!(large.churners, 5000);
    assert_eq!(large.publishers, 512);
    assert!(large.p2p_subs > 20_000 && large.wild_subs > 20_000);
}

#[test]
fn test_os_rss_parsers_for_linux_windows_and_ps() {
    let proc_status = "Name:\trelayx\nVmSize:\t512000 kB\nVmRSS:\t  131072 kB\nThreads:\t8\n";
    assert_eq!(parse_proc_status_vm_rss_mb(proc_status), Some(128.0));

    let win_csv = "\"relayx.exe\",\"1234\",\"Console\",\"1\",\"65,536 K\"\r\n\"relayx.exe\",\"5678\",\"Console\",\"1\",\"32,768 K\"\r\n";
    assert_eq!(parse_tasklist_csv_rss_mb(win_csv), Some(96.0));
    assert_eq!(
        parse_tasklist_csv_rss_mb("INFO: No tasks are running which match the specified criteria."),
        None
    );

    assert_eq!(parse_ps_rss_kb_mb("  20480 \n"), Some(20.0));
}

#[test]
fn test_extract_status_json_variants_and_http_url_parser() {
    let direct = extract_status_probe(&json!({
        "ready": true,
        "rss_mb": 142.5,
        "messages_dropped": 3,
        "connections": 2000
    }));
    assert_eq!(direct.rss_mb, Some(142.5));
    assert_eq!(direct.broker_ready, Some(true));
    assert_eq!(direct.broker_dropped, Some(3));
    assert_eq!(direct.broker_connections, Some(2000));

    let nested = extract_status_probe(&json!({
        "status": "running",
        "memory": { "rss_bytes": 104_857_600_u64 }
    }));
    assert_eq!(nested.rss_mb, Some(100.0));
    assert_eq!(nested.broker_ready, Some(true));

    let relayx_default = extract_status_probe(&json!({
        "node": "relayx@127.0.0.1",
        "status": "running",
        "ready": true
    }));
    assert_eq!(relayx_default.rss_mb, None);
    assert_eq!(relayx_default.broker_ready, Some(true));

    let parsed = parse_http_url("http://127.0.0.1:18083/api/v5/status");
    assert!(parsed.is_ok());
    if let Ok(t) = parsed {
        assert_eq!(t.connect_addr, "127.0.0.1:18083");
        assert_eq!(t.path, "/api/v5/status");
    }
    assert!(parse_http_url("https://example.com/status").is_err());

    let chunked = b"7\r\n{\"a\":1}\r\n0\r\n\r\n";
    let decoded = decode_chunked_body(chunked);
    assert_eq!(decoded.as_deref(), Ok(b"{\"a\":1}".as_slice()));
}

#[test]
fn test_decode_chunked_body_rejects_overflow_and_malformed_chunks() {
    assert!(decode_chunked_body(b"ffffffffffffffff\r\nabcd\r\n0\r\n\r\n").is_err());
    assert!(decode_chunked_body(b"fffffffffffffffe\r\nabcd\r\n0\r\n\r\n").is_err());
    assert!(decode_chunked_body(b"ffffffff\r\nabcd\r\n0\r\n\r\n").is_err());
    assert!(decode_chunked_body(b"4\r\nabcdXX0\r\n\r\n").is_err());
}

#[test]
fn test_evaluate_leak_stable_growing_spike_and_empty() {
    let empty = evaluate_leak(&[], 15.0);
    assert!(!empty.leak_detected);
    assert_eq!(empty.leak_verdict, "inconclusive");
    assert_eq!(empty.valid_rss_samples, 0);
    let single = evaluate_leak(
        &[
            sample_row(0, 0.0),
            sample_row(1, f64::NAN),
            sample_row(2, 100.0),
        ],
        15.0,
    );
    assert!(!single.leak_detected);
    assert_eq!(single.leak_verdict, "inconclusive");
    assert_eq!(single.valid_rss_samples, 1);
    assert_eq!(empty.rss_growth_pct, 0.0);

    let stable = evaluate_leak(
        &[
            sample_row(0, 100.0),
            sample_row(5, 102.0),
            sample_row(10, 101.0),
            sample_row(15, 103.0),
        ],
        15.0,
    );
    assert!(!stable.leak_detected);
    assert_eq!(stable.leak_verdict, "pass");
    assert_eq!(stable.valid_rss_samples, 4);
    assert_eq!(stable.rss_start_mb, 100.0);
    assert_eq!(stable.rss_end_mb, 103.0);
    assert_eq!(stable.rss_growth_pct, 3.0);

    let leaking = evaluate_leak(
        &[
            sample_row(0, 100.0),
            sample_row(5, 112.0),
            sample_row(10, 125.0),
            sample_row(15, 140.0),
        ],
        15.0,
    );
    assert!(leaking.leak_detected);
    assert_eq!(leaking.leak_verdict, "leak_detected");
    assert_eq!(leaking.rss_growth_pct, 40.0);
    assert!(leaking.rss_slope_mb_per_min > 0.0);

    let recovered = evaluate_leak(
        &[
            sample_row(0, 100.0),
            sample_row(5, 145.0),
            sample_row(10, 102.0),
            sample_row(15, 101.0),
        ],
        15.0,
    );
    assert!(!recovered.leak_detected);
    assert_eq!(recovered.rss_peak_mb, 145.0);

    let csv = format_samples_csv(&[sample_row(0, 100.5), sample_row(5, 101.25)]);
    assert!(csv.starts_with("elapsed_secs,rss_mb,rss_source,"));
    assert_eq!(csv.lines().count(), 3);
}

#[tokio::test]
async fn test_live_os_self_pid_rss_sampling() {
    let mb = sample_os_rss_mb(OsRssTarget::Pid(std::process::id())).await;
    assert!(
        mb.is_some_and(|v| v > 0.5 && v.is_finite()),
        "expected positive self RSS in MiB, got {mb:?}"
    );
}

#[tokio::test]
async fn test_http_chunked_status_probe_loopback() {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("failed to bind mock status listener: {e}"),
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("local_addr failed: {e}"),
    };
    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = [0u8; 512];
            let _ = sock.read(&mut req_buf).await;
            let body = r#"{"ready":true,"rss_mb":88.25}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let url = format!("http://{addr}/api/v5/status");
    let json_val = fetch_status_json(&url, Duration::from_secs(2)).await;
    server.abort();
    assert!(
        json_val.is_ok(),
        "chunked fetch failed: {:?}",
        json_val.err()
    );
    if let Ok(val) = json_val {
        let probe = extract_status_probe(&val);
        assert_eq!(probe.rss_mb, Some(88.25));
        assert_eq!(probe.broker_ready, Some(true));
    }
}

#[tokio::test]
async fn test_soak_end_to_end_live_mqtt5_mock_broker_stable() {
    let (broker_addr, broker_stop) = spawn_mock_mqtt5_broker().await;
    let (status_url, status_stop) =
        spawn_mock_status_server(vec![120.0, 121.0, 122.0, 121.5]).await;
    let csv_path = std::env::temp_dir().join(format!(
        "relayx_bench_soak_stable_{}.csv",
        std::process::id()
    ));

    let cfg = SoakBenchConfig {
        pub_hosts_raw: broker_addr.to_string(),
        sub_hosts_raw: broker_addr.to_string(),
        version: ProtocolVersion::V5,
        target_conns: 12,
        duration_secs: 2,
        warmup_secs: 0,
        sample_interval_secs: 1,
        pub_rate: 160,
        churn_pct: 25,
        churn_interval_secs: 1,
        ramp_batch: 8,
        payload_size: 48,
        qos1_pct: 50,
        wildcard_pct: 50,
        topic_prefix: "soaktest".to_string(),
        status_url: Some(status_url),
        broker_pid: None,
        csv_out: Some(csv_path.clone()),
        leak_threshold_pct: 15.0,
        json_out: true,
    };

    let result = run_soak_bench(cfg).await;
    let _ = broker_stop.send(true);
    let _ = status_stop.send(true);

    let verdict = match result {
        Ok(v) => v,
        Err(e) => panic!("run_soak_bench failed: {e}"),
    };
    assert_eq!(verdict.scenario, "soak");
    assert_eq!(verdict.proto, 5);
    assert!(verdict.connected_peak >= 12);
    assert_eq!(verdict.connect_failures, 0);
    assert!(verdict.sent_msgs > 0);
    assert!(verdict.recv_msgs > 0);
    assert!(verdict.acked_msgs > 0);
    assert_eq!(verdict.dropped_msgs, 0);
    assert!(verdict.churn_reconnects > 0);
    assert!(verdict.p99_us > 0);
    assert_eq!(verdict.rss_source, "http_status");
    assert_eq!(verdict.rss_start_mb, 120.0);
    assert!(!verdict.leak_detected);
    assert!(verdict.samples.len() >= 2);

    let json_val = match serde_json::to_value(&verdict) {
        Ok(v) => v,
        Err(e) => panic!("verdict JSON serialization failed: {e}"),
    };
    for key in [
        "rss_start_mb",
        "rss_end_mb",
        "rss_growth_pct",
        "dropped_msgs",
        "p99_us",
        "leak_detected",
        "leak_verdict",
        "valid_rss_samples",
        "failed_writes",
        "rejected_acks",
        "worker_errors",
    ] {
        assert!(json_val.get(key).is_some(), "missing verdict key: {key}");
    }

    let csv_text = std::fs::read_to_string(&csv_path).unwrap_or_default();
    let _ = std::fs::remove_file(&csv_path);
    assert!(csv_text.lines().count() >= 3);
}

#[tokio::test]
async fn test_soak_end_to_end_detects_simulated_rss_leak() {
    let (broker_addr, broker_stop) = spawn_mock_mqtt5_broker().await;
    let (status_url, status_stop) =
        spawn_mock_status_server(vec![100.0, 120.0, 145.0, 175.0]).await;

    let cfg = SoakBenchConfig {
        pub_hosts_raw: broker_addr.to_string(),
        sub_hosts_raw: broker_addr.to_string(),
        version: ProtocolVersion::V5,
        target_conns: 8,
        duration_secs: 2,
        warmup_secs: 0,
        sample_interval_secs: 1,
        pub_rate: 80,
        churn_pct: 25,
        churn_interval_secs: 1,
        ramp_batch: 8,
        payload_size: 32,
        qos1_pct: 50,
        wildcard_pct: 50,
        topic_prefix: "leaktest".to_string(),
        status_url: Some(status_url),
        broker_pid: None,
        csv_out: None,
        leak_threshold_pct: 15.0,
        json_out: true,
    };

    let result = run_soak_bench(cfg).await;
    let _ = broker_stop.send(true);
    let _ = status_stop.send(true);

    let verdict = match result {
        Ok(v) => v,
        Err(e) => panic!("run_soak_bench leak test failed: {e}"),
    };
    assert!(verdict.leak_detected);
    assert!(verdict.rss_end_mb > verdict.rss_start_mb);
    assert!(verdict.rss_growth_pct > 15.0);
}

fn pubsub_config(host: &str) -> crate::pubsub::PubsubBenchConfig {
    crate::pubsub::PubsubBenchConfig {
        pub_hosts_raw: host.into(),
        sub_hosts_raw: host.into(),
        version: ProtocolVersion::V5,
        mode: crate::pubsub::TopologyMode::Pair,
        publishers: 1,
        subscribers: 1,
        qos: relayx_proto::QoS::AtLeastOnce,
        payload_size: 16,
        warmup_secs: 0,
        duration_secs: 10,
        inflight_max: 4,
        batch_size: 1,
        rate_per_pub: 20,
        topic_prefix: "test".into(),
        json_out: true,
    }
}

#[test]
fn rejects_invalid_pubsub_options() {
    for flag in [
        "--publishers",
        "--subscribers",
        "--duration-secs",
        "--protocol",
        "--proto",
    ] {
        assert!(
            Cli::try_parse_from(["bench", "pubsub", flag, "0"]).is_err(),
            "{flag}"
        );
    }
    assert!(Cli::try_parse_from(["bench", "pubsub", "--protocol", "5"]).is_ok());
}

#[tokio::test]
async fn rejects_empty_broker_lists() {
    use crate::conn::{run_conn_bench, ConnBenchConfig};
    let cfg = ConnBenchConfig {
        host: " , ".into(),
        version: ProtocolVersion::V5,
        clients: 1,
        concurrency: 1,
        hold_secs: 0,
        prefix: "test".into(),
        json_out: true,
    };
    assert!(run_conn_bench(cfg).await.is_err());
    for (publish, subscribe) in [(",", "localhost:1883"), ("localhost:1883", " , ")] {
        let mut cfg = pubsub_config(publish);
        cfg.sub_hosts_raw = subscribe.into();
        let err = crate::pubsub::run_pubsub_bench(cfg).await.unwrap_err();
        assert!(err.to_string().contains("host"));
    }
}

#[tokio::test]
async fn pubsub_setup_eof_aborts_other_workers() -> Result<(), Box<dyn std::error::Error>> {
    let (working, _stop) = spawn_mock_mqtt5_broker().await;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut cfg = pubsub_config(&working.to_string());
    cfg.publishers = 2;
    cfg.pub_hosts_raw = format!("{working},{}", listener.local_addr()?);
    let bad = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        socket.read_u8().await
    });
    let result =
        tokio::time::timeout(Duration::from_secs(2), crate::pubsub::run_pubsub_bench(cfg)).await?;
    assert!(result.is_err());
    bad.await??;
    Ok(())
}

#[tokio::test]
async fn empty_or_rejected_suback_is_permission_denied() -> std::io::Result<()> {
    use crate::client::mqtt_subscribe;
    for codes in [vec![], vec![0x80], vec![0x01, 0x87]] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let (mut broker, _) = listener.accept().await?;
        let mut ack = vec![0x90, 3 + codes.len() as u8, 0, 1, 0];
        ack.extend(codes);
        broker.write_all(&ack).await?;
        let result = mqtt_subscribe(
            &mut client,
            &mut bytes::BytesMut::new(),
            ProtocolVersion::V5,
            "test",
            relayx_proto::QoS::AtLeastOnce,
        )
        .await;
        assert_eq!(
            result.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
    Ok(())
}

#[test]
fn aggregate_soak_publisher_budget_is_exact() {
    use crate::soak::publisher_rate;
    for rate in [1, 449, 450, 451, 2000] {
        let active: Vec<_> = (0..450)
            .filter_map(|i| publisher_rate(rate, 450, i))
            .collect();
        assert_eq!(active.len(), rate.min(450) as usize);
        assert_eq!(active.iter().sum::<u64>(), rate);
        assert!(!active.contains(&0));
    }
    assert!((0..450).all(|i| publisher_rate(0, 450, i) == Some(0)));
}
