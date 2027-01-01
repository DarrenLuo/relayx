//! Official OpenTelemetry SDK provider builders, OTLP/HTTP trace & metrics exporters,
//! metric registration, and deadlock-free shutdown orchestration.

use crate::metrics::MetricsSnapshot;
use std::sync::Arc;
#[cfg(feature = "otel")]
use {
    super::OtelConfig,
    opentelemetry::metrics::MeterProvider as _,
    opentelemetry_otlp::{
        MetricExporter as OtlpMetricExporter, Protocol, SpanExporter as OtlpSpanExporter,
        WithExportConfig, WithHttpConfig,
    },
    opentelemetry_sdk::error::OTelSdkResult,
    opentelemetry_sdk::metrics::data::ResourceMetrics,
    opentelemetry_sdk::metrics::exporter::PushMetricExporter,
    opentelemetry_sdk::metrics::periodic_reader_with_async_runtime::PeriodicReader,
    opentelemetry_sdk::metrics::{SdkMeterProvider, Temporality},
    opentelemetry_sdk::runtime::Tokio,
    opentelemetry_sdk::trace::span_processor_with_async_runtime::BatchSpanProcessor,
    opentelemetry_sdk::trace::{
        BatchConfigBuilder, Sampler, SdkTracerProvider, SpanData, SpanExporter,
    },
    opentelemetry_sdk::Resource,
    std::sync::atomic::{AtomicU64, Ordering},
    std::time::Duration,
};

/// Callback supplying a fresh broker [`MetricsSnapshot`] for periodic OTLP `/v1/metrics` export.
pub type MetricsSnapshotFn = Arc<dyn Fn() -> MetricsSnapshot + Send + Sync>;

#[cfg(feature = "otel")]
#[derive(Default, Debug)]
pub(super) struct OtelCounters {
    pub(super) spans_created: AtomicU64,
    pub(super) spans_exported: AtomicU64,
    pub(super) spans_dropped: AtomicU64,
    pub(super) export_errors: AtomicU64,
    pub(super) metrics_exported: AtomicU64,
    pub(super) metrics_export_errors: AtomicU64,
}

#[cfg(feature = "otel")]
#[derive(Debug)]
struct CountingSpanExporter {
    inner: OtlpSpanExporter,
    counters: Arc<OtelCounters>,
}

#[cfg(feature = "otel")]
impl SpanExporter for CountingSpanExporter {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        let count = batch.len() as u64;
        match self.inner.export(batch).await {
            Ok(()) => {
                self.counters
                    .spans_exported
                    .fetch_add(count, Ordering::Relaxed);
                Ok(())
            }
            Err(err) => {
                self.counters.export_errors.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .spans_dropped
                    .fetch_add(count, Ordering::Relaxed);
                Err(err)
            }
        }
    }

    fn shutdown(&mut self) -> OTelSdkResult {
        self.inner.shutdown()
    }

    fn force_flush(&mut self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

#[cfg(feature = "otel")]
#[derive(Debug)]
struct CountingMetricExporter {
    inner: OtlpMetricExporter,
    counters: Arc<OtelCounters>,
}

#[cfg(feature = "otel")]
impl PushMetricExporter for CountingMetricExporter {
    async fn export(&self, metrics: &mut ResourceMetrics) -> OTelSdkResult {
        match self.inner.export(metrics).await {
            Ok(()) => {
                self.counters
                    .metrics_exported
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(err) => {
                self.counters
                    .metrics_export_errors
                    .fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
        }
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown(&self) -> OTelSdkResult {
        self.inner.shutdown()
    }

    fn temporality(&self) -> Temporality {
        self.inner.temporality()
    }
}

/// Resolve the OTLP/HTTP traces URL, appending `/v1/traces` when a bare base URL is supplied.
pub fn resolve_traces_url(endpoint: &str) -> String {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if trimmed.ends_with("/v1/traces") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1/traces")
    }
}

/// Resolve the OTLP/HTTP `/v1/metrics` URL from an explicit override or the traces base endpoint.
pub fn resolve_metrics_url(traces_endpoint: &str, metrics_override: Option<&str>) -> String {
    if let Some(explicit) = metrics_override.map(str::trim).filter(|s| !s.is_empty()) {
        let base = explicit.trim_end_matches('/');
        return if base.ends_with("/v1/metrics") {
            base.to_string()
        } else {
            format!("{base}/v1/metrics")
        };
    }
    let trimmed = traces_endpoint.trim().trim_end_matches('/');
    if let Some(prefix) = trimmed.strip_suffix("/v1/traces") {
        format!("{prefix}/v1/metrics")
    } else if trimmed.ends_with("/v1/metrics") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1/metrics")
    }
}

#[cfg(feature = "otel")]
fn build_http_client(timeout_secs: u64) -> Option<reqwest::Client> {
    let _ = (*relayx_common::tls::ring_provider())
        .clone()
        .install_default();
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .no_proxy()
        .build()
        .ok()
}

#[cfg(feature = "otel")]
fn build_sampler(ratio: f64) -> Sampler {
    if !ratio.is_finite() || ratio <= 0.0 {
        Sampler::AlwaysOff
    } else if ratio >= 1.0 {
        Sampler::AlwaysOn
    } else {
        Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(ratio)))
    }
}

#[cfg(feature = "otel")]
pub(super) fn build_tracer_provider(
    cfg: &OtelConfig,
    counters: Arc<OtelCounters>,
) -> Option<SdkTracerProvider> {
    let http_client = build_http_client(cfg.export_timeout_secs)?;
    let endpoint = resolve_traces_url(&cfg.endpoint);
    let exporter = OtlpSpanExporter::builder()
        .with_http()
        .with_http_client(http_client)
        .with_protocol(Protocol::HttpJson)
        .with_endpoint(endpoint)
        .with_headers(cfg.headers.clone())
        .with_timeout(Duration::from_secs(cfg.export_timeout_secs.max(1)))
        .build()
        .ok()?;

    let counting = CountingSpanExporter {
        inner: exporter,
        counters,
    };
    let batch_cfg = BatchConfigBuilder::default()
        .with_max_export_batch_size(cfg.batch_size.max(1))
        .with_scheduled_delay(Duration::from_millis(cfg.flush_interval_ms.max(10)))
        .with_max_queue_size(cfg.max_queue_size.max(1))
        .build();
    let processor = BatchSpanProcessor::builder(counting, Tokio)
        .with_batch_config(batch_cfg)
        .build();
    let resource = Resource::builder_empty()
        .with_service_name(cfg.service_name.clone())
        .build();

    Some(
        SdkTracerProvider::builder()
            .with_resource(resource)
            .with_sampler(build_sampler(cfg.sample_ratio))
            .with_span_processor(processor)
            .build(),
    )
}

#[cfg(feature = "otel")]
pub(super) fn build_meter_provider(
    cfg: &OtelConfig,
    provider: MetricsSnapshotFn,
    counters: Arc<OtelCounters>,
) -> Option<SdkMeterProvider> {
    let http_client = build_http_client(cfg.export_timeout_secs)?;
    let endpoint = resolve_metrics_url(&cfg.endpoint, cfg.metrics_endpoint.as_deref());
    let exporter = OtlpMetricExporter::builder()
        .with_http()
        .with_http_client(http_client)
        .with_protocol(Protocol::HttpJson)
        .with_endpoint(endpoint)
        .with_headers(cfg.headers.clone())
        .with_timeout(Duration::from_secs(cfg.export_timeout_secs.max(1)))
        .build()
        .ok()?;

    let counting = CountingMetricExporter {
        inner: exporter,
        counters,
    };
    let reader = PeriodicReader::builder(counting, Tokio)
        .with_interval(Duration::from_millis(cfg.metrics_interval_ms.max(25)))
        .build();
    let resource = Resource::builder_empty()
        .with_service_name(cfg.service_name.clone())
        .build();
    let meter_provider = SdkMeterProvider::builder()
        .with_resource(resource)
        .with_reader(reader)
        .build();
    register_broker_metrics(&meter_provider, provider);
    Some(meter_provider)
}

#[cfg(feature = "otel")]
type MetricExtractor = (&'static str, fn(&MetricsSnapshot) -> u64);

#[cfg(feature = "otel")]
fn register_broker_metrics(mp: &SdkMeterProvider, provider: MetricsSnapshotFn) {
    let meter = mp.meter("relayx");
    let gauges: [MetricExtractor; 4] = [
        ("mqtt.connections.active", |s| s.connections_active),
        ("mqtt.sessions.active", |s| s.sessions_active),
        ("mqtt.subscriptions.active", |s| s.subscriptions_active),
        ("mqtt.retained.count", |s| s.retained_count),
    ];
    for (name, extract) in gauges {
        let p = Arc::clone(&provider);
        let _ = meter
            .u64_observable_gauge(name)
            .with_callback(move |obs| obs.observe(extract(&(p)()), &[]))
            .build();
    }

    let counters: [MetricExtractor; 9] = [
        ("mqtt.connections.total", |s| s.connections_total),
        ("mqtt.messages.received", |s| s.messages_received),
        ("mqtt.messages.sent", |s| s.messages_sent),
        ("mqtt.messages.dropped", |s| s.messages_dropped),
        ("mqtt.messages.mqueue_dropped", |s| {
            s.messages_mqueue_dropped
        }),
        ("mqtt.packets.received", |s| s.packets_received),
        ("mqtt.packets.sent", |s| s.packets_sent),
        ("mqtt.bytes.received", |s| s.bytes_received),
        ("mqtt.bytes.sent", |s| s.bytes_sent),
    ];
    for (name, extract) in counters {
        let p = Arc::clone(&provider);
        let _ = meter
            .u64_observable_counter(name)
            .with_callback(move |obs| obs.observe(extract(&(p)()), &[]))
            .build();
    }
}

#[cfg(feature = "otel")]
/// Shut down active SDK providers without blocking a Tokio `current_thread` runtime.
pub(super) fn shutdown_providers(
    tracer_provider: Option<SdkTracerProvider>,
    meter_provider: Option<SdkMeterProvider>,
) {
    if tracer_provider.is_none() && meter_provider.is_none() {
        return;
    }
    let run = move || {
        if let Some(tp) = tracer_provider {
            let _ = tp.shutdown();
        }
        if let Some(mp) = meter_provider {
            let _ = mp.shutdown();
        }
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(run);
    } else {
        run();
    }
}
