//! OS process RSS sampling, leak verdict evaluation, and CSV time-series export.

use crate::soak_http::{extract_status_probe, fetch_status_json};
use serde::Serialize;
use std::fmt::Write as _;
use std::io;
use std::path::Path;
use std::time::Duration;

const KIB_PER_MIB: f64 = 1024.0;

/// Target selector for OS-level process RSS inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OsRssTarget {
    /// Inspect an explicit broker process ID.
    Pid(u32),
    /// Auto-detect a local `relayx` broker process on loopback runs.
    AutoDetectRelayx,
}

/// Combined broker health and RSS sample for one soak interval.
#[derive(Debug, Clone, Default)]
pub(crate) struct BrokerSample {
    pub rss_mb: Option<f64>,
    pub rss_source: &'static str,
    pub broker_ready: Option<bool>,
    pub broker_dropped: Option<u64>,
    pub broker_connections: Option<u64>,
}

/// Periodic time-series snapshot recorded every sampling interval during a soak run.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SoakIntervalSample {
    pub elapsed_secs: u64,
    pub rss_mb: f64,
    pub rss_source: String,
    pub broker_ready: Option<bool>,
    pub connected_clients: u64,
    pub sent_msgs: u64,
    pub recv_msgs: u64,
    pub dropped_msgs: u64,
    pub churn_reconnects: u64,
    pub interval_pub_rate: f64,
    pub interval_recv_rate: f64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
}

/// Aggregated RSS growth and leak-detection verdict across all interval samples.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct LeakSummary {
    pub rss_start_mb: f64,
    pub rss_end_mb: f64,
    pub rss_peak_mb: f64,
    pub rss_growth_pct: f64,
    pub rss_slope_mb_per_min: f64,
    pub leak_detected: bool,
    pub leak_verdict: &'static str,
    pub valid_rss_samples: usize,
}

/// Parse Linux `/proc/<pid>/status` content and return `VmRSS` in MiB.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_status_vm_rss_mb(content: &str) -> Option<f64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: f64 = rest.split_whitespace().next()?.parse().ok()?;
            return (kb > 0.0).then_some(kb / KIB_PER_MIB);
        }
    }
    None
}

/// Parse Windows `tasklist /FO CSV /NH` output and return summed working-set memory in MiB.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn parse_tasklist_csv_rss_mb(csv: &str) -> Option<f64> {
    let mut total_kb: u64 = 0;
    for line in csv.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('"') {
            continue;
        }
        let fields = split_csv_quoted_fields(trimmed);
        if let Some(mem_field) = fields.get(4) {
            let digits: String = mem_field.chars().filter(char::is_ascii_digit).collect();
            if let Ok(kb) = digits.parse::<u64>() {
                total_kb = total_kb.saturating_add(kb);
            }
        }
    }
    (total_kb > 0).then_some(total_kb as f64 / KIB_PER_MIB)
}

#[cfg(any(target_os = "windows", test))]
fn split_csv_quoted_fields(line: &str) -> Vec<&str> {
    let mut fields = Vec::with_capacity(5);
    let bytes = line.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'"' {
            idx += 1;
            let start = idx;
            while idx < bytes.len() && bytes[idx] != b'"' {
                idx += 1;
            }
            fields.push(&line[start..idx]);
            if idx < bytes.len() {
                idx += 1;
            }
            if idx < bytes.len() && bytes[idx] == b',' {
                idx += 1;
            }
        } else {
            let start = idx;
            while idx < bytes.len() && bytes[idx] != b',' {
                idx += 1;
            }
            fields.push(&line[start..idx]);
            if idx < bytes.len() {
                idx += 1;
            }
        }
    }
    fields
}

/// Parse POSIX `ps -o rss=` output (KiB lines) into MiB.
#[cfg(any(not(any(target_os = "linux", target_os = "windows")), test))]
pub(crate) fn parse_ps_rss_kb_mb(out: &str) -> Option<f64> {
    let total_kb: u64 = out
        .split_whitespace()
        .filter_map(|tok| tok.parse::<u64>().ok())
        .sum();
    (total_kb > 0).then_some(total_kb as f64 / KIB_PER_MIB)
}

/// Sample OS process RSS in MiB using native OS procfs or CLI tools (zero external crates).
pub(crate) async fn sample_os_rss_mb(target: OsRssTarget) -> Option<f64> {
    sample_os_rss_platform(target).await
}

#[cfg(target_os = "linux")]
async fn sample_os_rss_platform(target: OsRssTarget) -> Option<f64> {
    match target {
        OsRssTarget::Pid(pid) => {
            let text = tokio::fs::read_to_string(format!("/proc/{pid}/status"))
                .await
                .ok()?;
            parse_proc_status_vm_rss_mb(&text)
        }
        OsRssTarget::AutoDetectRelayx => {
            let mut dir = tokio::fs::read_dir("/proc").await.ok()?;
            let mut total_mb = 0.0_f64;
            while let Ok(Some(entry)) = dir.next_entry().await {
                let name = entry.file_name();
                let Some(pid_str) = name.to_str() else {
                    continue;
                };
                if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let comm = tokio::fs::read_to_string(format!("/proc/{pid_str}/comm"))
                    .await
                    .unwrap_or_default();
                if comm.trim() == "relayx" {
                    if let Ok(status) =
                        tokio::fs::read_to_string(format!("/proc/{pid_str}/status")).await
                    {
                        if let Some(mb) = parse_proc_status_vm_rss_mb(&status) {
                            total_mb += mb;
                        }
                    }
                }
            }
            (total_mb > 0.0).then_some(total_mb)
        }
    }
}

#[cfg(target_os = "windows")]
async fn sample_os_rss_platform(target: OsRssTarget) -> Option<f64> {
    let filter = match target {
        OsRssTarget::Pid(pid) => format!("PID eq {pid}"),
        OsRssTarget::AutoDetectRelayx => "IMAGENAME eq relayx.exe".to_string(),
    };
    let mut cmd = tokio::process::Command::new("tasklist");
    cmd.args(["/FI", &filter, "/FO", "CSV", "/NH"])
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(2), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_tasklist_csv_rss_mb(&stdout)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
async fn sample_os_rss_platform(target: OsRssTarget) -> Option<f64> {
    let pid_arg = match target {
        OsRssTarget::Pid(pid) => pid.to_string(),
        OsRssTarget::AutoDetectRelayx => {
            let mut pg_cmd = tokio::process::Command::new("pgrep");
            pg_cmd.args(["-x", "relayx"]).kill_on_drop(true);
            let pg = tokio::time::timeout(Duration::from_secs(2), pg_cmd.output())
                .await
                .ok()?
                .ok()?;
            String::from_utf8_lossy(&pg.stdout)
                .lines()
                .next()?
                .trim()
                .to_string()
        }
    };
    let mut ps_cmd = tokio::process::Command::new("ps");
    ps_cmd
        .args(["-o", "rss=", "-p", &pid_arg])
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(2), ps_cmd.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_ps_rss_kb_mb(&String::from_utf8_lossy(&output.stdout))
}

/// Probe broker HTTP status and/or OS process RSS for a single soak interval.
pub(crate) async fn sample_broker_rss(
    status_url: Option<&str>,
    broker_pid: Option<u32>,
    is_loopback_host: bool,
) -> BrokerSample {
    let mut sample = BrokerSample {
        rss_source: "unavailable",
        ..BrokerSample::default()
    };

    if let Some(url) = status_url {
        if let Ok(json) = fetch_status_json(url, Duration::from_secs(2)).await {
            let probe = extract_status_probe(&json);
            sample.broker_ready = probe.broker_ready;
            sample.broker_dropped = probe.broker_dropped;
            sample.broker_connections = probe.broker_connections;
            if let Some(mb) = probe.rss_mb {
                sample.rss_mb = Some(round3(mb));
                sample.rss_source = "http_status";
                return sample;
            }
        }
    }

    if let Some(pid) = broker_pid {
        if let Some(mb) = sample_os_rss_mb(OsRssTarget::Pid(pid)).await {
            sample.rss_mb = Some(round3(mb));
            sample.rss_source = "os_pid";
            return sample;
        }
    }

    if is_loopback_host {
        if let Some(mb) = sample_os_rss_mb(OsRssTarget::AutoDetectRelayx).await {
            sample.rss_mb = Some(round3(mb));
            sample.rss_source = "os_auto";
            return sample;
        }
    }

    sample
}

/// Evaluate RSS growth percentage, linear regression slope, and leak verdict from samples.
pub(crate) fn evaluate_leak(samples: &[SoakIntervalSample], threshold_pct: f64) -> LeakSummary {
    let valid: Vec<(f64, f64)> = samples
        .iter()
        .filter(|s| s.rss_mb.is_finite() && s.rss_mb > 0.0)
        .map(|s| (s.elapsed_secs as f64, s.rss_mb))
        .collect();

    let first_mb = valid.first().map_or(0.0, |p| p.1);
    let last_mb = valid.last().map_or(first_mb, |p| p.1);
    let peak_mb = valid.iter().map(|p| p.1).fold(0.0_f64, f64::max);

    if valid.len() < 2 {
        return LeakSummary {
            rss_start_mb: round3(first_mb),
            rss_end_mb: round3(last_mb),
            rss_peak_mb: round3(peak_mb),
            rss_growth_pct: 0.0,
            rss_slope_mb_per_min: 0.0,
            leak_detected: false,
            leak_verdict: "inconclusive",
            valid_rss_samples: valid.len(),
        };
    }

    let growth_pct = ((last_mb - first_mb) / first_mb) * 100.0;
    let n = valid.len() as f64;
    let mean_x = valid.iter().map(|p| p.0).sum::<f64>() / n;
    let mean_y = valid.iter().map(|p| p.1).sum::<f64>() / n;
    let num: f64 = valid.iter().map(|(x, y)| (x - mean_x) * (y - mean_y)).sum();
    let den: f64 = valid.iter().map(|(x, _)| (x - mean_x).powi(2)).sum();
    let slope_per_min = if den > 1e-9 { (num / den) * 60.0 } else { 0.0 };
    let upward_trend = if den > 1e-9 {
        slope_per_min > 0.0
    } else {
        last_mb > first_mb
    };
    let leak_detected = growth_pct > threshold_pct && upward_trend;

    LeakSummary {
        rss_start_mb: round3(first_mb),
        rss_end_mb: round3(last_mb),
        rss_peak_mb: round3(peak_mb),
        rss_growth_pct: round3(growth_pct),
        rss_slope_mb_per_min: round3(slope_per_min),
        leak_detected,
        leak_verdict: if leak_detected {
            "leak_detected"
        } else {
            "pass"
        },
        valid_rss_samples: valid.len(),
    }
}

/// Format interval samples as a standard RFC 4180 CSV string.
pub(crate) fn format_samples_csv(samples: &[SoakIntervalSample]) -> String {
    let mut out = String::from(
        "elapsed_secs,rss_mb,rss_source,broker_ready,connected_clients,sent_msgs,recv_msgs,dropped_msgs,churn_reconnects,interval_pub_rate,interval_recv_rate,p50_us,p95_us,p99_us,max_us\n",
    );
    for s in samples {
        let ready = match s.broker_ready {
            Some(true) => "true",
            Some(false) => "false",
            None => "",
        };
        let _ = writeln!(
            out,
            "{},{:.3},{},{},{},{},{},{},{},{:.2},{:.2},{},{},{},{}",
            s.elapsed_secs,
            s.rss_mb,
            s.rss_source,
            ready,
            s.connected_clients,
            s.sent_msgs,
            s.recv_msgs,
            s.dropped_msgs,
            s.churn_reconnects,
            s.interval_pub_rate,
            s.interval_recv_rate,
            s.p50_us,
            s.p95_us,
            s.p99_us,
            s.max_us,
        );
    }
    out
}

/// Write soak interval samples to a CSV file on disk.
pub(crate) fn write_samples_csv(path: &Path, samples: &[SoakIntervalSample]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, format_samples_csv(samples))
}

/// Round an `f64` to 3 decimal places while preserving finite values.
pub(crate) fn round3(v: f64) -> f64 {
    if v.is_finite() {
        (v * 1000.0).round() / 1000.0
    } else {
        0.0
    }
}
