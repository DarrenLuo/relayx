use super::propagation::{
    extract_from_user_properties, extract_tracestate, inject_trace_context, TraceParent,
};
use super::sdk::{resolve_metrics_url, resolve_traces_url};
use super::{OtelConfig, OtelTracer, PublishSpanSummary};
use crate::metrics::MetricsSnapshot;
use relayx_proto::MqttStr;
use std::sync::Arc;

#[test]
fn test_traceparent_parse_format_and_validation() {
    let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let tp = TraceParent::parse(valid).expect("valid W3C traceparent");
    assert_eq!(tp.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(tp.parent_id_hex(), "00f067aa0ba902b7");
    assert!(tp.is_sampled());
    assert_eq!(tp.format(), valid);

    let unsampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
    let tp2 = TraceParent::parse(unsampled).expect("unsampled lowercase traceparent");
    assert!(!tp2.is_sampled());
    assert_eq!(tp2.format(), unsampled);

    assert!(
        TraceParent::parse("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none()
    );
    assert!(
        TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01").is_none()
    );
    assert!(
        TraceParent::parse("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
    );
    assert!(
        TraceParent::parse("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01").is_none()
    );
    assert!(TraceParent::parse("invalid").is_none());
}

#[test]
fn test_extract_and_inject_trace_context_user_properties() {
    let mut props = vec![
        (MqttStr::from("foo"), MqttStr::from("bar")),
        (
            MqttStr::from("TraceParent"),
            MqttStr::from("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        ),
        (
            MqttStr::from("TraceState"),
            MqttStr::from("congo=t61rcWkgMzE"),
        ),
    ];
    let tp = extract_from_user_properties(&props).expect("extract case-insensitive");
    assert_eq!(tp.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(
        extract_tracestate(&props).as_deref(),
        Some("congo=t61rcWkgMzE")
    );

    let child = TraceParent::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-1111222233334444-01")
        .expect("child tp");
    inject_trace_context(&mut props, &child, Some("congo=t61rcWkgMzE"));
    assert_eq!(
        extract_from_user_properties(&props).map(|t| t.parent_id_hex()),
        Some("1111222233334444".to_string())
    );
    assert_eq!(
        extract_tracestate(&props).as_deref(),
        Some("congo=t61rcWkgMzE")
    );

    let mut fresh = Vec::new();
    inject_trace_context(&mut fresh, &child, Some("rojo=00f067aa0ba902b7"));
    assert_eq!(fresh.len(), 2);
    assert_eq!(
        extract_tracestate(&fresh).as_deref(),
        Some("rojo=00f067aa0ba902b7")
    );
}

#[test]
fn test_otlp_endpoint_url_resolution() {
    assert_eq!(
        resolve_traces_url("http://127.0.0.1:4318"),
        "http://127.0.0.1:4318/v1/traces"
    );
    assert_eq!(
        resolve_traces_url("http://127.0.0.1:4318/v1/traces"),
        "http://127.0.0.1:4318/v1/traces"
    );
    assert_eq!(
        resolve_metrics_url("http://127.0.0.1:4318/v1/traces", None),
        "http://127.0.0.1:4318/v1/metrics"
    );
    assert_eq!(
        resolve_metrics_url(
            "http://127.0.0.1:4318/v1/traces",
            Some("http://127.0.0.1:4319")
        ),
        "http://127.0.0.1:4319/v1/metrics"
    );
}

#[cfg(feature = "otel")]
#[test]
fn test_disabled_sampling_and_nonblocking_drop_without_runtime() {
    let summary = |delivered| PublishSpanSummary {
        topic: "a/b",
        qos: 1,
        payload_len: 4,
        client_id: Some("c1"),
        delivered,
        dropped: 0,
    };

    let disabled = OtelTracer::default();
    assert!(!disabled.is_enabled());
    assert!(disabled.record_publish(summary(1), None).is_none());
    assert_eq!(disabled.stats().spans_created, 0);

    let zero_sample = OtelTracer::new(OtelConfig {
        enabled: true,
        sample_ratio: 0.0,
        ..OtelConfig::default()
    });
    assert!(zero_sample.is_enabled());
    assert!(zero_sample.record_publish(summary(1), None).is_none());
    assert_eq!(zero_sample.stats().spans_created, 0);

    let no_rt = OtelTracer::new(OtelConfig {
        enabled: true,
        sample_ratio: 1.0,
        ..OtelConfig::default()
    });
    assert!(no_rt.record_publish(summary(1), None).is_none());
    let stats = no_rt.stats();
    assert_eq!(stats.spans_created, 1);
    assert_eq!(stats.spans_dropped, 1);
}

#[cfg(feature = "otel")]
#[tokio::test]
async fn test_shutdown_prevents_zombie_worker_respawn_and_drop_is_deadlock_free() {
    let tracer = OtelTracer::new(OtelConfig {
        enabled: true,
        metrics_enabled: true,
        endpoint: "http://127.0.0.1:9/v1/traces".to_string(),
        sample_ratio: 1.0,
        flush_interval_ms: 60_000,
        metrics_interval_ms: 60_000,
        export_timeout_secs: 1,
        ..OtelConfig::default()
    });
    tracer.attach_metrics_provider(Arc::new(MetricsSnapshot::default));
    assert!(tracer.is_enabled());
    assert!(tracer.tracer_provider.read().is_some());
    assert!(tracer.meter_provider.read().is_some());

    let summary = PublishSpanSummary {
        topic: "a/b",
        qos: 0,
        payload_len: 4,
        client_id: Some("c1"),
        delivered: 1,
        dropped: 0,
    };
    assert!(tracer.record_publish(summary, None).is_some());

    tracer.shutdown();
    assert!(!tracer.is_enabled());
    assert!(tracer.tracer_provider.read().is_none());
    assert!(tracer.meter_provider.read().is_none());

    // Subsequent calls while shut down must not respawn SDK providers.
    tracer.record_connect("c1", "127.0.0.1", 5, "tcp");
    assert!(tracer.tracer_provider.read().is_none());

    // Dropping an active OtelTracer on a single-threaded Tokio test runtime must not deadlock.
    let active_on_drop = OtelTracer::new(OtelConfig {
        enabled: true,
        metrics_enabled: true,
        endpoint: "http://127.0.0.1:9/v1/traces".to_string(),
        flush_interval_ms: 60_000,
        metrics_interval_ms: 60_000,
        export_timeout_secs: 1,
        ..OtelConfig::default()
    });
    active_on_drop.attach_metrics_provider(Arc::new(MetricsSnapshot::default));
    drop(active_on_drop);
}

#[cfg(not(feature = "otel"))]
#[test]
fn disabled_export_preserves_config_and_w3c_context() {
    let tracer = OtelTracer::new(OtelConfig {
        enabled: true,
        ..Default::default()
    });
    assert!(!tracer.is_enabled());
    assert!(tracer.config().enabled);
    tracer.reconfigure(OtelConfig {
        enabled: true,
        metrics_enabled: true,
        endpoint: "http://collector:4318".into(),
        service_name: "edge".into(),
        sample_ratio: 2.0,
        ..Default::default()
    });
    tracer.attach_metrics_provider(Arc::new(MetricsSnapshot::default));
    let cfg = tracer.config();
    assert!(cfg.enabled && cfg.metrics_enabled);
    assert_eq!(cfg.sample_ratio, 2.0);
    assert!(!tracer.is_enabled());
    tracer.record_connect("test", "127.0.0.1", 5, "tcp");
    assert!(tracer.begin_publish_trace(None).is_none());
    let summary = PublishSpanSummary {
        topic: "a/b",
        qos: 0,
        payload_len: 1,
        client_id: None,
        delivered: 1,
        dropped: 0,
    };
    assert!(tracer.record_publish(summary, None).is_none());
    let stats = tracer.stats();
    assert!(!stats.enabled && !stats.metrics_enabled);
    assert_eq!(stats.endpoint, "http://collector:4318");
    assert_eq!(stats.service_name, "edge");
    assert_eq!(stats.sample_ratio, 1.0);
    assert_eq!(stats.spans_created, 0);
    assert_eq!(stats.spans_dropped, 0);
    assert_eq!(stats.metrics_exported, 0);
    tracer.shutdown();

    let valid = "00-00000000000000000000000000000001-0000000000000002-03";
    assert_eq!(TraceParent::parse(valid).unwrap().format(), valid);
    for invalid in [
        valid.replacen("00-", "01-", 1),
        valid.replacen("00-", "0-", 1),
        valid.replace("-03", "-0"),
        valid.replace("-03", "-+1"),
        valid.replace("-03", "-gg"),
        valid.replace("02-", "02a-"),
        valid.replace("01-", "0z-"),
        format!("{valid}-00"),
    ] {
        assert!(TraceParent::parse(&invalid).is_none(), "{invalid}");
    }
}
