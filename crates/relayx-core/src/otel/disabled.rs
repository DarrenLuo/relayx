//! Keep configuration and the broker tracing API available without linking the SDK.

use super::{MetricsSnapshotFn, OtelConfig, OtelStats, PublishSpanSummary, TraceParent};
use parking_lot::RwLock;
use relayx_proto::MqttStr;
use std::time::Duration;

/// No publish trace can be started without the `otel` feature.
#[derive(Debug)]
pub struct ActivePublishTrace {
    _disabled: std::convert::Infallible,
}

impl ActivePublishTrace {
    #[inline]
    pub fn as_traceparent(&self) -> TraceParent {
        match self._disabled {}
    }

    #[inline]
    pub fn tracestate(&self) -> Option<&str> {
        match self._disabled {}
    }
}

/// Stores requested settings for the management API while export stays disabled.
pub struct OtelTracer {
    config: RwLock<OtelConfig>,
}

fn warn_if_enabled(cfg: &OtelConfig) {
    if cfg.enabled || cfg.metrics_enabled {
        tracing::warn!("OpenTelemetry export requires the `otel` feature of `relayx-core`");
    }
}

impl OtelTracer {
    pub fn new(config: OtelConfig) -> Self {
        warn_if_enabled(&config);
        Self {
            config: RwLock::new(config),
        }
    }

    pub fn reconfigure(&self, config: OtelConfig) {
        warn_if_enabled(&config);
        *self.config.write() = config;
    }

    pub fn config(&self) -> OtelConfig {
        self.config.read().clone()
    }

    pub fn stats(&self) -> OtelStats {
        let cfg = self.config.read();
        OtelStats {
            endpoint: cfg.endpoint.clone(),
            service_name: cfg.service_name.clone(),
            sample_ratio: cfg.sample_ratio.clamp(0.0, 1.0),
            ..OtelStats::default()
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        false
    }

    #[inline]
    pub fn attach_metrics_provider(&self, _: MetricsSnapshotFn) {}

    #[inline]
    pub fn shutdown(&self) {}

    #[inline]
    pub fn record_connect(&self, _: &str, _: &str, _: u8, _: &str) {}

    #[inline]
    pub fn record_connect_with_duration(&self, _: &str, _: &str, _: u8, _: &str, _: Duration) {}

    #[inline]
    pub fn begin_publish_trace(
        &self,
        _: Option<&[(MqttStr, MqttStr)]>,
    ) -> Option<ActivePublishTrace> {
        None
    }

    #[inline]
    pub fn finish_publish_trace(&self, _: &ActivePublishTrace, _: PublishSpanSummary<'_>) {}

    #[inline]
    pub fn record_publish(
        &self,
        _: PublishSpanSummary<'_>,
        _: Option<&[(MqttStr, MqttStr)]>,
    ) -> Option<TraceParent> {
        None
    }

    #[inline]
    pub fn record_rule_eval(&self, _: &str, _: Option<&str>, _: Option<&TraceParent>, _: Duration) {
    }

    #[inline]
    pub fn record_deliver(
        &self,
        _: &str,
        _: &str,
        _: u8,
        _: Option<&[(MqttStr, MqttStr)]>,
        _: Duration,
    ) {
    }
}
