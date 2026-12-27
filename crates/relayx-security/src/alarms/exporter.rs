//! Enterprise SIEM Audit Log Exporter supporting RFC 5424 Syslog (UDP & TCP)
//! and batched JSON HTTP Webhooks through a bounded non-blocking queue.

pub use super::syslog::format_rfc5424;

use super::syslog::{
    normalize_opt_host_port, send_syslog_tcp, send_syslog_udp, DEFAULT_SYSLOG_APP_NAME,
};
use crate::pg_auth::ensure_rustls_ring_provider;
use parking_lot::Mutex;
use relayx_common::time::now_epoch_ms;
use relayx_common::url::validate_http_url;
use relayx_storage::StoredAuditEntry;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const DEFAULT_SYSLOG_FACILITY: u8 = 16; // local0
const DEFAULT_EXPORT_BATCH_SIZE: usize = 64;
const DEFAULT_EXPORT_FLUSH_MS: u64 = 1_000;
const DEFAULT_EXPORT_QUEUE_CAPACITY: usize = 4_096;

fn default_syslog_facility() -> u8 {
    DEFAULT_SYSLOG_FACILITY
}

fn default_syslog_app_name() -> String {
    DEFAULT_SYSLOG_APP_NAME.to_string()
}

fn default_batch_size() -> usize {
    DEFAULT_EXPORT_BATCH_SIZE
}

fn default_flush_interval_ms() -> u64 {
    DEFAULT_EXPORT_FLUSH_MS
}

/// Configuration payload for Enterprise SIEM audit export (`PUT /api/v5/audit/export`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditExportConfig {
    /// Master enable switch for asynchronous background SIEM export.
    pub enabled: bool,
    /// Optional RFC 5424 Syslog UDP destination (`host:port`, e.g., `"127.0.0.1:514"`).
    pub syslog_udp_addr: Option<String>,
    /// Optional RFC 5424 Syslog TCP destination (`host:port`, e.g., `"siem.internal:601"`).
    pub syslog_tcp_addr: Option<String>,
    /// RFC 5424 Syslog facility code (`0..=23`, default `16` = `local0`).
    #[serde(default = "default_syslog_facility")]
    pub syslog_facility: u8,
    /// RFC 5424 Syslog `APP-NAME` token (default `"relayx"`, printable ASCII `<= 48` chars).
    #[serde(default = "default_syslog_app_name")]
    pub syslog_app_name: String,
    /// Optional HTTP(S) SIEM webhook endpoint URL receiving batched JSON audit payloads.
    pub webhook_url: Option<String>,
    /// Optional `Authorization` header value for webhook requests (blank preserves stored secret).
    pub webhook_auth_header: Option<String>,
    /// Maximum number of audit records per outbound batch (`1..=1000`, default `64`).
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    /// Maximum batch flush delay in milliseconds (`50..=60000`, default `1000`).
    #[serde(default = "default_flush_interval_ms")]
    pub flush_interval_ms: u64,
}

impl Default for AuditExportConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            syslog_udp_addr: None,
            syslog_tcp_addr: None,
            syslog_facility: DEFAULT_SYSLOG_FACILITY,
            syslog_app_name: DEFAULT_SYSLOG_APP_NAME.to_string(),
            webhook_url: None,
            webhook_auth_header: None,
            batch_size: DEFAULT_EXPORT_BATCH_SIZE,
            flush_interval_ms: DEFAULT_EXPORT_FLUSH_MS,
        }
    }
}

impl fmt::Debug for AuditExportConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditExportConfig")
            .field("enabled", &self.enabled)
            .field("syslog_udp_addr", &self.syslog_udp_addr)
            .field("syslog_tcp_addr", &self.syslog_tcp_addr)
            .field("syslog_facility", &self.syslog_facility)
            .field("syslog_app_name", &self.syslog_app_name)
            .field("webhook_url", &self.webhook_url)
            .field(
                "has_webhook_auth_header",
                &self
                    .webhook_auth_header
                    .as_deref()
                    .is_some_and(|s| !s.is_empty()),
            )
            .field("batch_size", &self.batch_size)
            .field("flush_interval_ms", &self.flush_interval_ms)
            .finish()
    }
}

impl AuditExportConfig {
    /// Return `true` when at least one Syslog or Webhook target is configured.
    pub fn has_any_sink(&self) -> bool {
        self.syslog_udp_addr.is_some()
            || self.syslog_tcp_addr.is_some()
            || self.webhook_url.is_some()
    }
}

/// Secret-redacted SIEM audit export status and telemetry (`GET /api/v5/audit/export`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditExportStatusView {
    /// Whether asynchronous export is currently active.
    pub enabled: bool,
    /// Configured Syslog UDP `host:port`, if any.
    pub syslog_udp_addr: Option<String>,
    /// Configured Syslog TCP `host:port`, if any.
    pub syslog_tcp_addr: Option<String>,
    /// Configured RFC 5424 Syslog facility (`0..=23`).
    pub syslog_facility: u8,
    /// Configured RFC 5424 Syslog `APP-NAME`.
    pub syslog_app_name: String,
    /// Configured HTTP(S) webhook endpoint URL, if any.
    pub webhook_url: Option<String>,
    /// `true` when a webhook `Authorization` header secret is stored (never returned in plaintext).
    pub has_webhook_auth_header: bool,
    /// Active outbound batch size.
    pub batch_size: usize,
    /// Active batch flush interval in milliseconds.
    pub flush_interval_ms: u64,
    /// Total audit events delivered to Syslog UDP/TCP sinks.
    pub exported_syslog: u64,
    /// Total audit events delivered to the HTTP Webhook sink.
    pub exported_webhook: u64,
    /// Total transport or HTTP status errors encountered during export.
    pub export_errors: u64,
    /// Total audit events dropped because the bounded async export queue was full.
    pub dropped_queue_full: u64,
    /// Most recent sanitized transport or HTTP error message, if any.
    pub last_error: Option<String>,
}

/// Result returned by [`AuditExporter::test_export`] (`POST /api/v5/audit/export/test`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditExportTestResult {
    /// `true` when every configured destination accepted the synthetic test event.
    pub ok: bool,
    /// Compatibility alias mirroring `ok` for Dashboard views.
    pub passed: bool,
    /// Combined Syslog UDP/TCP delivery status (`None` if no Syslog sink is configured).
    pub syslog_ok: Option<bool>,
    /// Syslog UDP delivery status (`None` if `syslog_udp_addr` is unset).
    pub syslog_udp_ok: Option<bool>,
    /// Syslog TCP delivery status (`None` if `syslog_tcp_addr` is unset).
    pub syslog_tcp_ok: Option<bool>,
    /// Webhook HTTP delivery status (`None` if `webhook_url` is unset).
    pub webhook_ok: Option<bool>,
    /// Total end-to-end test delivery latency in milliseconds.
    pub latency_ms: u64,
    /// Human-readable summary message.
    pub message: Option<String>,
    /// Error diagnostics when any configured destination failed.
    pub error: Option<String>,
}

#[derive(Default)]
struct ExportMetrics {
    exported_syslog: AtomicU64,
    exported_webhook: AtomicU64,
    export_errors: AtomicU64,
    dropped_queue_full: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl ExportMetrics {
    fn record_error(&self, msg: String) {
        self.export_errors.fetch_add(1, Ordering::Relaxed);
        *self.last_error.lock() = Some(msg);
    }
}

/// Non-blocking Enterprise SIEM audit exporter backed by a bounded Tokio channel.
pub struct AuditExporter {
    config: AuditExportConfig,
    hostname: String,
    http: reqwest::Client,
    metrics: Arc<ExportMetrics>,
    tx: Option<mpsc::Sender<StoredAuditEntry>>,
}

impl AuditExporter {
    /// Create a disabled exporter consuming zero background tasks.
    pub fn disabled(hostname: String) -> Self {
        Self {
            config: AuditExportConfig::default(),
            hostname,
            http: build_http_client(),
            metrics: Arc::new(ExportMetrics::default()),
            tx: None,
        }
    }

    /// Validate `config`, preserve stored secrets when blank, and start the background
    /// flush task when `enabled` and a Tokio runtime is active.
    pub fn from_config(
        config: AuditExportConfig,
        previous: Option<&AuditExportConfig>,
        hostname: String,
    ) -> Result<Self, String> {
        let normalized = normalize_and_validate(config, previous)?;
        let http = build_http_client();
        let metrics = Arc::new(ExportMetrics::default());

        let tx = if normalized.enabled && normalized.has_any_sink() {
            let (sender, receiver) = mpsc::channel(DEFAULT_EXPORT_QUEUE_CAPACITY);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let worker_cfg = normalized.clone();
                let worker_host = hostname.clone();
                let worker_http = http.clone();
                let worker_metrics = Arc::clone(&metrics);
                handle.spawn(async move {
                    run_export_worker(
                        receiver,
                        worker_cfg,
                        worker_host,
                        worker_http,
                        worker_metrics,
                    )
                    .await;
                });
            }
            Some(sender)
        } else {
            None
        };

        Ok(Self {
            config: normalized,
            hostname,
            http,
            metrics,
            tx,
        })
    }

    /// Borrow the active validated [`AuditExportConfig`].
    pub fn config(&self) -> &AuditExportConfig {
        &self.config
    }

    /// Return `true` when background exporting is actively enabled and accepting records.
    pub fn is_active(&self) -> bool {
        self.tx.is_some()
    }

    /// Enqueue an audit entry without blocking; drops and increments `dropped_queue_full` when saturated.
    pub fn try_enqueue(&self, entry: StoredAuditEntry) {
        if let Some(tx) = &self.tx {
            if tx.try_send(entry).is_err() {
                self.metrics
                    .dropped_queue_full
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Return a secret-redacted [`AuditExportStatusView`] snapshot.
    pub fn status_view(&self) -> AuditExportStatusView {
        AuditExportStatusView {
            enabled: self.config.enabled,
            syslog_udp_addr: self.config.syslog_udp_addr.clone(),
            syslog_tcp_addr: self.config.syslog_tcp_addr.clone(),
            syslog_facility: self.config.syslog_facility,
            syslog_app_name: self.config.syslog_app_name.clone(),
            webhook_url: self.config.webhook_url.clone(),
            has_webhook_auth_header: self
                .config
                .webhook_auth_header
                .as_deref()
                .is_some_and(|s| !s.is_empty()),
            batch_size: self.config.batch_size,
            flush_interval_ms: self.config.flush_interval_ms,
            exported_syslog: self.metrics.exported_syslog.load(Ordering::Relaxed),
            exported_webhook: self.metrics.exported_webhook.load(Ordering::Relaxed),
            export_errors: self.metrics.export_errors.load(Ordering::Relaxed),
            dropped_queue_full: self.metrics.dropped_queue_full.load(Ordering::Relaxed),
            last_error: self.metrics.last_error.lock().clone(),
        }
    }

    /// Deliver a synthetic audit test record synchronously to every configured destination.
    pub async fn test_export(&self) -> AuditExportTestResult {
        let start = Instant::now();
        if !self.config.has_any_sink() {
            return AuditExportTestResult {
                ok: false,
                passed: false,
                syslog_ok: None,
                syslog_udp_ok: None,
                syslog_tcp_ok: None,
                webhook_ok: None,
                latency_ms: 0,
                message: None,
                error: Some("no syslog or webhook destination configured".to_string()),
            };
        }

        let probe = StoredAuditEntry {
            id: 0,
            timestamp_ms: now_epoch_ms(),
            actor: "system:audit_test".to_string(),
            action: "audit_export_test".to_string(),
            resource: "audit/export".to_string(),
            result: "success".to_string(),
            source_ip: Some("127.0.0.1".to_string()),
            details: serde_json::json!({ "probe": true }),
        };
        let line = format_rfc5424(
            &probe,
            self.config.syslog_facility,
            &self.hostname,
            &self.config.syslog_app_name,
        );

        let mut errors = Vec::new();
        let syslog_udp_ok = match self.config.syslog_udp_addr.as_deref() {
            Some(addr) => match send_syslog_udp(addr, &line).await {
                Ok(()) => Some(true),
                Err(e) => {
                    errors.push(format!("syslog_udp: {e}"));
                    Some(false)
                }
            },
            None => None,
        };
        let syslog_tcp_ok = match self.config.syslog_tcp_addr.as_deref() {
            Some(addr) => {
                let mut stream = None;
                match send_syslog_tcp(&mut stream, addr, &[line]).await {
                    Ok(()) => Some(true),
                    Err(e) => {
                        errors.push(format!("syslog_tcp: {e}"));
                        Some(false)
                    }
                }
            }
            None => None,
        };
        let webhook_ok = match self.config.webhook_url.as_deref() {
            Some(url) => match send_webhook_batch(
                &self.http,
                url,
                self.config.webhook_auth_header.as_deref(),
                &[probe],
            )
            .await
            {
                Ok(()) => Some(true),
                Err(e) => {
                    errors.push(format!("webhook: {e}"));
                    Some(false)
                }
            },
            None => None,
        };

        let syslog_ok = match (syslog_udp_ok, syslog_tcp_ok) {
            (None, None) => None,
            (a, b) => Some(a.unwrap_or(true) && b.unwrap_or(true)),
        };
        let ok = errors.is_empty();
        let latency_ms = start.elapsed().as_millis() as u64;
        AuditExportTestResult {
            ok,
            passed: ok,
            syslog_ok,
            syslog_udp_ok,
            syslog_tcp_ok,
            webhook_ok,
            latency_ms,
            message: ok.then(|| "test audit event delivered".to_string()),
            error: (!ok).then(|| errors.join("; ")),
        }
    }
}

async fn run_export_worker(
    mut rx: mpsc::Receiver<StoredAuditEntry>,
    cfg: AuditExportConfig,
    hostname: String,
    http: reqwest::Client,
    metrics: Arc<ExportMetrics>,
) {
    let flush_delay = Duration::from_millis(cfg.flush_interval_ms.max(50));
    let batch_cap = cfg.batch_size.max(1);
    let mut batch: Vec<StoredAuditEntry> = Vec::with_capacity(batch_cap);
    let mut tcp_conn: Option<TcpStream> = None;

    loop {
        if batch.is_empty() {
            match rx.recv().await {
                Some(entry) => batch.push(entry),
                None => break,
            }
        }
        let deadline = tokio::time::Instant::now() + flush_delay;
        while batch.len() < batch_cap {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(entry)) => batch.push(entry),
                Ok(None) => {
                    flush_batch(&cfg, &hostname, &http, &metrics, &mut tcp_conn, &batch).await;
                    return;
                }
                Err(_) => break,
            }
        }
        flush_batch(&cfg, &hostname, &http, &metrics, &mut tcp_conn, &batch).await;
        batch.clear();
    }
}

async fn flush_batch(
    cfg: &AuditExportConfig,
    hostname: &str,
    http: &reqwest::Client,
    metrics: &ExportMetrics,
    tcp_conn: &mut Option<TcpStream>,
    batch: &[StoredAuditEntry],
) {
    if batch.is_empty() {
        return;
    }
    let has_syslog = cfg.syslog_udp_addr.is_some() || cfg.syslog_tcp_addr.is_some();
    let syslog_lines: Vec<String> = if has_syslog {
        batch
            .iter()
            .map(|e| format_rfc5424(e, cfg.syslog_facility, hostname, &cfg.syslog_app_name))
            .collect()
    } else {
        Vec::new()
    };

    if let Some(addr) = cfg.syslog_udp_addr.as_deref() {
        for line in &syslog_lines {
            match send_syslog_udp(addr, line).await {
                Ok(()) => {
                    metrics.exported_syslog.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => metrics.record_error(format!("syslog_udp: {e}")),
            }
        }
    }

    if let Some(addr) = cfg.syslog_tcp_addr.as_deref() {
        match send_syslog_tcp(tcp_conn, addr, &syslog_lines).await {
            Ok(()) => {
                metrics
                    .exported_syslog
                    .fetch_add(syslog_lines.len() as u64, Ordering::Relaxed);
            }
            Err(e) => metrics.record_error(format!("syslog_tcp: {e}")),
        }
    }

    if let Some(url) = cfg.webhook_url.as_deref() {
        match send_webhook_batch(http, url, cfg.webhook_auth_header.as_deref(), batch).await {
            Ok(()) => {
                metrics
                    .exported_webhook
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
            }
            Err(e) => metrics.record_error(format!("webhook: {e}")),
        }
    }
}

async fn send_webhook_batch(
    http: &reqwest::Client,
    url: &str,
    auth_header: Option<&str>,
    batch: &[StoredAuditEntry],
) -> Result<(), String> {
    let body = serde_json::json!({
        "source": "relayx",
        "count": batch.len(),
        "entries": batch,
    });
    let mut req = http.post(url).json(&body);
    if let Some(auth) = auth_header.filter(|s| !s.is_empty()) {
        req = req.header("Authorization", auth);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("webhook request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("webhook HTTP {status}"));
    }
    Ok(())
}

fn build_http_client() -> reqwest::Client {
    ensure_rustls_ring_provider();
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .no_proxy()
        .build()
        .unwrap_or_default()
}

fn normalize_and_validate(
    mut cfg: AuditExportConfig,
    prev: Option<&AuditExportConfig>,
) -> Result<AuditExportConfig, String> {
    if cfg.syslog_facility > 23 {
        return Err("syslog_facility must be in 0..=23 (RFC 5424)".to_string());
    }
    if cfg.syslog_app_name.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err("syslog_app_name must not contain control characters".to_string());
    }
    let app = cfg.syslog_app_name.trim().to_string();
    cfg.syslog_app_name = if app.is_empty() {
        DEFAULT_SYSLOG_APP_NAME.to_string()
    } else {
        if app.len() > 48 || app.bytes().any(|b| !(0x21..=0x7E).contains(&b)) {
            return Err(
                "syslog_app_name must be 1..=48 printable ASCII non-whitespace characters"
                    .to_string(),
            );
        }
        app
    };

    cfg.syslog_udp_addr = normalize_opt_host_port(cfg.syslog_udp_addr, "syslog_udp_addr")?;
    cfg.syslog_tcp_addr = normalize_opt_host_port(cfg.syslog_tcp_addr, "syslog_tcp_addr")?;

    cfg.webhook_url = match cfg.webhook_url {
        Some(raw) => {
            if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
                return Err("webhook_url must not contain control characters".to_string());
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                validate_http_url(trimmed).map_err(|e| format!("invalid webhook_url: {e}"))?;
                Some(trimmed.to_string())
            }
        }
        None => None,
    };

    cfg.webhook_auth_header = match cfg.webhook_auth_header {
        Some(raw) => {
            if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
                return Err("webhook_auth_header must not contain control characters".to_string());
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                prev.and_then(|p| p.webhook_auth_header.clone())
            } else {
                Some(trimmed.to_string())
            }
        }
        None => prev.and_then(|p| p.webhook_auth_header.clone()),
    };

    cfg.batch_size = if cfg.batch_size == 0 {
        DEFAULT_EXPORT_BATCH_SIZE
    } else {
        cfg.batch_size.clamp(1, 1_000)
    };
    cfg.flush_interval_ms = if cfg.flush_interval_ms == 0 {
        DEFAULT_EXPORT_FLUSH_MS
    } else {
        cfg.flush_interval_ms.clamp(50, 60_000)
    };
    Ok(cfg)
}
