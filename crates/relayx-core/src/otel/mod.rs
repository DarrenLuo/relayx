//! OpenTelemetry OTLP/HTTP distributed tracing & periodic broker metrics export
//! backed by the official `opentelemetry`, `opentelemetry_sdk`, and `opentelemetry-otlp` crates.
//!
//! Designed around a single relaxed atomic load (`OtelTracer::is_enabled`) so disabled
//! deployments pay ~1ns and zero heap allocations on every hot path (`mqtt.connect`,
//! `mqtt.publish`, `mqtt.rule_eval`, and `mqtt.deliver`).

pub mod propagation;
pub mod sdk;

#[cfg(test)]
mod tests;

#[cfg(not(feature = "otel"))]
mod disabled;
#[cfg(not(feature = "otel"))]
pub use disabled::{ActivePublishTrace, OtelTracer};
#[cfg(feature = "otel")]
pub use propagation::extract_context_from_user_properties;
pub use propagation::{
    extract_from_user_properties, extract_tracestate, inject_trace_context, TraceParent,
};
pub use sdk::{resolve_metrics_url, resolve_traces_url, MetricsSnapshotFn};

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
#[cfg(feature = "otel")]
use {
    opentelemetry::trace::{
        Span, SpanContext, SpanKind, Status, TraceContextExt, Tracer as _, TracerProvider as _,
    },
    opentelemetry::{Context, KeyValue},
    opentelemetry_sdk::metrics::SdkMeterProvider,
    opentelemetry_sdk::trace::{SdkTracerProvider, Span as SdkSpan},
    parking_lot::{Mutex, RwLock},
    relayx_proto::MqttStr,
    sdk::{build_meter_provider, build_tracer_provider, shutdown_providers, OtelCounters},
    std::sync::atomic::{AtomicBool, Ordering},
    std::sync::Arc,
    std::time::{Duration, Instant, SystemTime},
};

/// Alias for [`OtelTracer`] for ergonomic management references.
pub type OtelManager = OtelTracer;
/// Alias for [`OtelStats`] for ergonomic status snapshots.
pub type OtelStatus = OtelStats;

/// Configuration for OpenTelemetry OTLP/HTTP trace and metrics export (`[otel]` in `relayx.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OtelConfig {
    /// Master enable switch for distributed tracing (default `false`; zero overhead when disabled).
    pub enabled: bool,
    /// OpenTelemetry `service.name` resource attribute.
    pub service_name: String,
    /// OTLP/HTTP traces collector endpoint (e.g. `http://127.0.0.1:4318/v1/traces`).
    pub endpoint: String,
    /// Optional custom HTTP headers (e.g. `Authorization` or API keys).
    pub headers: HashMap<String, String>,
    /// Trace sampling ratio in `0.0..=1.0` (default `1.0` = sample all).
    pub sample_ratio: f64,
    /// Maximum spans per OTLP/HTTP batch request.
    pub batch_size: usize,
    /// Periodic span batch flush interval in milliseconds.
    pub flush_interval_ms: u64,
    /// Bounded SDK batch queue capacity; excess spans drop gracefully without blocking MQTT.
    pub max_queue_size: usize,
    /// HTTP timeout in seconds when exporting a batch to the OTLP collector.
    pub export_timeout_secs: u64,
    /// Enable periodic OTLP/HTTP `/v1/metrics` broker metrics export (default `false`).
    pub metrics_enabled: bool,
    /// Optional explicit OTLP/HTTP metrics endpoint; defaults to `endpoint` with `/v1/metrics`.
    pub metrics_endpoint: Option<String>,
    /// Interval in milliseconds between OTLP `/v1/metrics` exports (default `15000`).
    pub metrics_interval_ms: u64,
}

impl Default for OtelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            service_name: "relayx".to_string(),
            endpoint: "http://127.0.0.1:4318/v1/traces".to_string(),
            headers: HashMap::new(),
            sample_ratio: 1.0,
            batch_size: 128,
            flush_interval_ms: 1000,
            max_queue_size: 4096,
            export_timeout_secs: 5,
            metrics_enabled: false,
            metrics_endpoint: None,
            metrics_interval_ms: 15_000,
        }
    }
}

/// Serializable runtime telemetry snapshot for `/api/v5/telemetry/otel` and CLI status queries.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OtelStats {
    /// Whether OpenTelemetry tracing is currently enabled.
    pub enabled: bool,
    /// Active OTLP/HTTP collector endpoint.
    pub endpoint: String,
    /// Active `service.name` resource attribute.
    pub service_name: String,
    /// Active sampling ratio (`0.0..=1.0`).
    pub sample_ratio: f64,
    /// Total spans created and accepted for export.
    pub spans_created: u64,
    /// Total spans successfully acknowledged (HTTP 2xx) by the OTLP collector.
    pub spans_exported: u64,
    /// Total spans dropped due to missing runtime, queue saturation, or collector failures.
    pub spans_dropped: u64,
    /// Total failed HTTP span batch export attempts.
    pub export_errors: u64,
    /// Whether periodic OTLP `/v1/metrics` export is enabled.
    pub metrics_enabled: bool,
    /// Total broker metric snapshots successfully exported to `/v1/metrics`.
    pub metrics_exported: u64,
    /// Total failed HTTP metric export attempts.
    pub metrics_export_errors: u64,
}

#[cfg(feature = "otel")]
/// Active sampled `mqtt.publish` OpenTelemetry span captured before routing so real duration and
/// outbound W3C `traceparent` + `tracestate` headers are recorded accurately.
#[derive(Debug)]
pub struct ActivePublishTrace {
    span: Mutex<Option<SdkSpan>>,
    span_context: SpanContext,
    tracestate: Option<String>,
    start_time: SystemTime,
    started_at: Instant,
}

#[cfg(feature = "otel")]
impl ActivePublishTrace {
    /// Return the W3C [`TraceParent`] representing this broker publish span (for child spans
    /// and outbound MQTT 5.0 `User-Property` propagation).
    pub fn as_traceparent(&self) -> TraceParent {
        TraceParent::from_span_context(&self.span_context).unwrap_or(TraceParent {
            trace_id: self.span_context.trace_id().to_bytes(),
            parent_id: self.span_context.span_id().to_bytes(),
            trace_flags: self.span_context.trace_flags().to_u8(),
        })
    }

    /// Return any preserved W3C `tracestate` value carried from the inbound message.
    pub fn tracestate(&self) -> Option<&str> {
        self.tracestate.as_deref()
    }
}

/// Final publish span attributes passed to [`OtelTracer::finish_publish_trace`].
pub struct PublishSpanSummary<'a> {
    /// Target MQTT topic name.
    pub topic: &'a str,
    /// Message QoS (`0`, `1`, `2`).
    pub qos: u8,
    /// Payload size in bytes.
    pub payload_len: usize,
    /// Originating MQTT client identifier, if any.
    pub client_id: Option<&'a str>,
    /// Number of subscribers delivered to.
    pub delivered: usize,
    /// Number of deliveries dropped.
    pub dropped: usize,
}

#[cfg(feature = "otel")]
/// Lock-free-guarded OpenTelemetry SDK tracer & metrics exporter owned by [`crate::Broker`].
pub struct OtelTracer {
    enabled: AtomicBool,
    config: RwLock<OtelConfig>,
    counters: Arc<OtelCounters>,
    tracer_provider: RwLock<Option<SdkTracerProvider>>,
    meter_provider: RwLock<Option<SdkMeterProvider>>,
    metrics_provider: RwLock<Option<MetricsSnapshotFn>>,
}

impl Default for OtelTracer {
    fn default() -> Self {
        Self::new(OtelConfig::default())
    }
}

#[cfg(feature = "otel")]
impl OtelTracer {
    /// Construct a new `OtelTracer` from configuration, initializing the official OpenTelemetry
    /// SDK tracer provider immediately if enabled and running inside a Tokio runtime.
    pub fn new(config: OtelConfig) -> Self {
        let enabled = config.enabled;
        let tracer = Self {
            enabled: AtomicBool::new(enabled),
            config: RwLock::new(config),
            counters: Arc::new(OtelCounters::default()),
            tracer_provider: RwLock::new(None),
            meter_provider: RwLock::new(None),
            metrics_provider: RwLock::new(None),
        };
        if enabled {
            tracer.ensure_tracer_provider_started();
        }
        tracer
    }

    /// Attach a broker metrics snapshot provider and start periodic `/v1/metrics` export if enabled.
    pub fn attach_metrics_provider(&self, provider: MetricsSnapshotFn) {
        *self.metrics_provider.write() = Some(provider);
        self.ensure_meter_provider_started();
    }

    /// Zero-overhead fast-path guard (~1ns relaxed atomic load when disabled).
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Return a clone of the current [`OtelConfig`].
    pub fn config(&self) -> OtelConfig {
        self.config.read().clone()
    }

    /// Hot-reconfigure OpenTelemetry settings at runtime (restarting SDK providers as needed).
    pub fn reconfigure(&self, config: OtelConfig) {
        self.shutdown();
        let enabled = config.enabled;
        *self.config.write() = config;
        self.enabled.store(enabled, Ordering::Release);
        if enabled {
            self.ensure_tracer_provider_started();
        }
        self.ensure_meter_provider_started();
    }

    /// Signal background OpenTelemetry SDK trace and metrics providers to flush and stop cleanly.
    pub fn shutdown(&self) {
        self.enabled.store(false, Ordering::Release);
        let tp = self.tracer_provider.write().take();
        let mp = self.meter_provider.write().take();
        shutdown_providers(tp, mp);
    }

    /// Snapshot current tracer configuration and export counters.
    pub fn stats(&self) -> OtelStats {
        let cfg = self.config.read();
        OtelStats {
            enabled: self.enabled.load(Ordering::Relaxed),
            endpoint: cfg.endpoint.clone(),
            service_name: cfg.service_name.clone(),
            sample_ratio: cfg.sample_ratio.clamp(0.0, 1.0),
            spans_created: self.counters.spans_created.load(Ordering::Relaxed),
            spans_exported: self.counters.spans_exported.load(Ordering::Relaxed),
            spans_dropped: self.counters.spans_dropped.load(Ordering::Relaxed),
            export_errors: self.counters.export_errors.load(Ordering::Relaxed),
            metrics_enabled: cfg.metrics_enabled,
            metrics_exported: self.counters.metrics_exported.load(Ordering::Relaxed),
            metrics_export_errors: self.counters.metrics_export_errors.load(Ordering::Relaxed),
        }
    }

    /// Record an `mqtt.connect` span when tracing is enabled and sampled.
    #[inline]
    pub fn record_connect(&self, client_id: &str, peer_ip: &str, proto_ver: u8, transport: &str) {
        self.record_connect_with_duration(client_id, peer_ip, proto_ver, transport, Duration::ZERO);
    }

    /// Record an `mqtt.connect` span with measured handshake duration.
    #[inline]
    pub fn record_connect_with_duration(
        &self,
        client_id: &str,
        peer_ip: &str,
        proto_ver: u8,
        transport: &str,
        duration: Duration,
    ) {
        if !self.is_enabled() {
            return;
        }
        self.record_connect_slow(client_id, peer_ip, proto_ver, transport, duration);
    }

    #[cold]
    fn record_connect_slow(
        &self,
        client_id: &str,
        peer_ip: &str,
        proto_ver: u8,
        transport: &str,
        duration: Duration,
    ) {
        let Some(tp) = self.acquire_tracer_provider() else {
            self.record_dropped_without_runtime();
            return;
        };
        let end = SystemTime::now();
        let start = end
            .checked_sub(duration.max(Duration::from_nanos(1)))
            .unwrap_or(end);
        let tracer = tp.tracer("relayx");
        let builder = tracer
            .span_builder("mqtt.connect")
            .with_kind(SpanKind::Server)
            .with_start_time(start)
            .with_attributes([
                KeyValue::new("mqtt.client_id", client_id.to_string()),
                KeyValue::new("network.peer.address", peer_ip.to_string()),
                KeyValue::new("mqtt.protocol_version", proto_ver as i64),
                KeyValue::new("mqtt.transport", transport.to_string()),
            ]);
        let mut span = tracer.build_with_context(builder, &Context::new());
        if span.span_context().is_sampled() {
            self.counters.spans_created.fetch_add(1, Ordering::Relaxed);
            span.set_status(Status::Ok);
            span.end_with_timestamp(end);
        }
    }

    /// Start an `mqtt.publish` trace span before routing so its child `traceparent` can be
    /// injected into outbound MQTT 5.0 `User-Property` headers and real duration measured.
    #[inline]
    pub fn begin_publish_trace(
        &self,
        user_properties: Option<&[(MqttStr, MqttStr)]>,
    ) -> Option<ActivePublishTrace> {
        if !self.is_enabled() {
            return None;
        }
        self.begin_publish_trace_slow(user_properties)
    }

    #[cold]
    fn begin_publish_trace_slow(
        &self,
        user_properties: Option<&[(MqttStr, MqttStr)]>,
    ) -> Option<ActivePublishTrace> {
        if !self.sampling_can_accept() {
            return None;
        }
        let Some(tp) = self.acquire_tracer_provider() else {
            self.record_dropped_without_runtime();
            return None;
        };
        let parent_cx = user_properties
            .map(extract_context_from_user_properties)
            .unwrap_or_default();
        let start_time = SystemTime::now();
        let started_at = Instant::now();
        let tracer = tp.tracer("relayx");
        let builder = tracer
            .span_builder("mqtt.publish")
            .with_kind(SpanKind::Server)
            .with_start_time(start_time);
        let span = tracer.build_with_context(builder, &parent_cx);
        let span_context = span.span_context().clone();
        if !span_context.is_sampled() {
            return None;
        }
        self.counters.spans_created.fetch_add(1, Ordering::Relaxed);
        Some(ActivePublishTrace {
            span: Mutex::new(Some(span)),
            span_context,
            tracestate: user_properties.and_then(extract_tracestate),
            start_time,
            started_at,
        })
    }

    /// Complete an [`ActivePublishTrace`] with real measured duration and export the span.
    #[cold]
    pub fn finish_publish_trace(
        &self,
        active: &ActivePublishTrace,
        summary: PublishSpanSummary<'_>,
    ) {
        let Some(mut span) = active.span.lock().take() else {
            return;
        };
        span.set_attribute(KeyValue::new("mqtt.topic", summary.topic.to_string()));
        span.set_attribute(KeyValue::new("mqtt.qos", summary.qos as i64));
        span.set_attribute(KeyValue::new(
            "mqtt.payload_size",
            summary.payload_len as i64,
        ));
        span.set_attribute(KeyValue::new("mqtt.delivered", summary.delivered as i64));
        if let Some(cid) = summary.client_id.filter(|c| !c.is_empty()) {
            span.set_attribute(KeyValue::new("mqtt.client_id", cid.to_string()));
        }
        if summary.dropped > 0 {
            span.set_attribute(KeyValue::new("mqtt.dropped", summary.dropped as i64));
        }
        span.set_status(Status::Ok);
        let end_time = active
            .start_time
            .checked_add(active.started_at.elapsed().max(Duration::from_nanos(1)))
            .unwrap_or_else(SystemTime::now);
        span.end_with_timestamp(end_time);
    }

    /// Record an `mqtt.publish` span directly (convenience helper for single-shot callers/tests).
    #[inline]
    pub fn record_publish(
        &self,
        summary: PublishSpanSummary<'_>,
        user_properties: Option<&[(MqttStr, MqttStr)]>,
    ) -> Option<TraceParent> {
        let active = self.begin_publish_trace(user_properties)?;
        self.finish_publish_trace(&active, summary);
        Some(active.as_traceparent())
    }

    /// Record an `mqtt.rule_eval` span linked to a parent publish trace with real elapsed duration.
    #[inline]
    pub fn record_rule_eval(
        &self,
        topic: &str,
        client_id: Option<&str>,
        parent: Option<&TraceParent>,
        duration: Duration,
    ) {
        if !self.is_enabled() {
            return;
        }
        self.record_rule_eval_slow(topic, client_id, parent, duration);
    }

    #[cold]
    fn record_rule_eval_slow(
        &self,
        topic: &str,
        client_id: Option<&str>,
        parent: Option<&TraceParent>,
        duration: Duration,
    ) {
        let Some(tp) = self.acquire_tracer_provider() else {
            self.record_dropped_without_runtime();
            return;
        };
        let parent_cx = parent
            .map(|p| Context::new().with_remote_span_context(p.to_span_context(None)))
            .unwrap_or_default();
        let end = SystemTime::now();
        let start = end
            .checked_sub(duration.max(Duration::from_nanos(1)))
            .unwrap_or(end);
        let mut attrs = vec![KeyValue::new("mqtt.topic", topic.to_string())];
        if let Some(cid) = client_id.filter(|c| !c.is_empty()) {
            attrs.push(KeyValue::new("mqtt.client_id", cid.to_string()));
        }
        let tracer = tp.tracer("relayx");
        let builder = tracer
            .span_builder("mqtt.rule_eval")
            .with_kind(SpanKind::Internal)
            .with_start_time(start)
            .with_attributes(attrs);
        let mut span = tracer.build_with_context(builder, &parent_cx);
        if span.span_context().is_sampled() {
            self.counters.spans_created.fetch_add(1, Ordering::Relaxed);
            span.set_status(Status::Ok);
            span.end_with_timestamp(end);
        }
    }

    /// Record an `mqtt.deliver` span when pushing an outbound message to a subscriber session.
    #[inline]
    pub fn record_deliver(
        &self,
        client_id: &str,
        topic: &str,
        qos: u8,
        user_properties: Option<&[(MqttStr, MqttStr)]>,
        elapsed: Duration,
    ) {
        if !self.is_enabled() {
            return;
        }
        self.record_deliver_slow(client_id, topic, qos, user_properties, elapsed);
    }

    #[cold]
    fn record_deliver_slow(
        &self,
        client_id: &str,
        topic: &str,
        qos: u8,
        user_properties: Option<&[(MqttStr, MqttStr)]>,
        elapsed: Duration,
    ) {
        let Some(tp) = self.acquire_tracer_provider() else {
            self.record_dropped_without_runtime();
            return;
        };
        let parent_cx = user_properties
            .map(extract_context_from_user_properties)
            .unwrap_or_default();
        let end = SystemTime::now();
        let start = end
            .checked_sub(elapsed.max(Duration::from_nanos(1)))
            .unwrap_or(end);
        let tracer = tp.tracer("relayx");
        let builder = tracer
            .span_builder("mqtt.deliver")
            .with_kind(SpanKind::Producer)
            .with_start_time(start)
            .with_attributes([
                KeyValue::new("mqtt.client_id", client_id.to_string()),
                KeyValue::new("mqtt.topic", topic.to_string()),
                KeyValue::new("mqtt.qos", qos as i64),
                KeyValue::new("mqtt.delivery_latency_ms", elapsed.as_millis() as i64),
            ]);
        let mut span = tracer.build_with_context(builder, &parent_cx);
        if span.span_context().is_sampled() {
            self.counters.spans_created.fetch_add(1, Ordering::Relaxed);
            span.set_status(Status::Ok);
            span.end_with_timestamp(end);
        }
    }

    fn sampling_can_accept(&self) -> bool {
        let ratio = self.config.read().sample_ratio;
        ratio.is_finite() && ratio > 0.0
    }

    fn record_dropped_without_runtime(&self) {
        if self.enabled.load(Ordering::Acquire) && self.sampling_can_accept() {
            self.counters.spans_created.fetch_add(1, Ordering::Relaxed);
            self.counters.spans_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn acquire_tracer_provider(&self) -> Option<SdkTracerProvider> {
        if !self.enabled.load(Ordering::Acquire) {
            return None;
        }
        if let Some(tp) = self.tracer_provider.read().as_ref() {
            return Some(tp.clone());
        }
        self.ensure_tracer_provider_started();
        self.tracer_provider.read().clone()
    }

    fn ensure_tracer_provider_started(&self) {
        if !self.enabled.load(Ordering::Acquire) || self.tracer_provider.read().is_some() {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let mut guard = self.tracer_provider.write();
        if !self.enabled.load(Ordering::Acquire) || guard.is_some() {
            return;
        }
        let cfg = self.config.read().clone();
        *guard = build_tracer_provider(&cfg, Arc::clone(&self.counters));
    }

    fn ensure_meter_provider_started(&self) {
        let cfg = self.config.read().clone();
        if !cfg.metrics_enabled {
            return;
        }
        let Some(provider) = self.metrics_provider.read().clone() else {
            return;
        };
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let mut guard = self.meter_provider.write();
        if guard.is_some() {
            return;
        }
        *guard = build_meter_provider(&cfg, provider, Arc::clone(&self.counters));
    }
}

#[cfg(feature = "otel")]
impl Drop for OtelTracer {
    fn drop(&mut self) {
        self.shutdown();
    }
}
