//! Phase 4 Enterprise Telemetry & Security Ops REST handlers:
//! - OpenTelemetry OTLP Control (`/api/v5/telemetry/otel` + `/api/v5/otel`)
//! - MQTT File Transfer Stats (`/api/v5/file_transfer`)
//! - X.509 CRL Hot Reload (`/api/v5/revocation/crl/reload`)
//! - Phase 4 Prometheus Enterprise Metrics helper.

use crate::api::api_error;
use crate::state::MgmtState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_core::otel::OtelConfig;
use relayx_core::Broker;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

/// Partial update request for `PUT /api/v5/telemetry/otel` (and `/api/v5/otel`).
///
/// Omitted fields preserve existing runtime settings (including secret `headers` such as
/// `Authorization` bearer tokens and batch tuning); pass `"headers": {}` to explicitly clear them.
#[derive(Debug, Default, Deserialize)]
pub struct UpdateOtelReq {
    /// Master enable switch.
    pub enabled: Option<bool>,
    /// OpenTelemetry `service.name` resource attribute.
    pub service_name: Option<String>,
    /// OTLP/HTTP collector endpoint (`http://` or `https://`).
    pub endpoint: Option<String>,
    /// Optional custom HTTP headers (preserved when omitted; cleared when set to `{}`).
    pub headers: Option<HashMap<String, String>>,
    /// Trace sampling ratio in `0.0..=1.0`.
    pub sample_ratio: Option<f64>,
    /// Maximum spans per OTLP/HTTP batch request.
    pub batch_size: Option<usize>,
    /// Periodic batch flush interval in milliseconds.
    pub flush_interval_ms: Option<u64>,
    /// Bounded span ring queue capacity.
    pub max_queue_size: Option<usize>,
    /// HTTP export request timeout in seconds.
    pub export_timeout_secs: Option<u64>,
    /// Enable periodic OTLP/HTTP JSON `/v1/metrics` broker metrics export.
    pub metrics_enabled: Option<bool>,
    /// Optional explicit OTLP/HTTP metrics endpoint (pass `""` to clear back to default).
    pub metrics_endpoint: Option<String>,
    /// Interval in milliseconds between OTLP `/v1/metrics` exports.
    pub metrics_interval_ms: Option<u64>,
}

impl UpdateOtelReq {
    fn apply_to(self, mut base: OtelConfig) -> OtelConfig {
        if let Some(v) = self.enabled {
            base.enabled = v;
        }
        if let Some(v) = self.service_name {
            base.service_name = v;
        }
        if let Some(v) = self.endpoint {
            base.endpoint = v;
        }
        if let Some(v) = self.headers {
            base.headers = v;
        }
        if let Some(v) = self.sample_ratio {
            base.sample_ratio = v;
        }
        if let Some(v) = self.batch_size {
            base.batch_size = v;
        }
        if let Some(v) = self.flush_interval_ms {
            base.flush_interval_ms = v;
        }
        if let Some(v) = self.max_queue_size {
            base.max_queue_size = v;
        }
        if let Some(v) = self.export_timeout_secs {
            base.export_timeout_secs = v;
        }
        if let Some(v) = self.metrics_enabled {
            base.metrics_enabled = v;
        }
        if let Some(v) = self.metrics_endpoint {
            base.metrics_endpoint = if v.trim().is_empty() { None } else { Some(v) };
        }
        if let Some(v) = self.metrics_interval_ms {
            base.metrics_interval_ms = v;
        }
        base
    }
}

/// `GET /api/v5/telemetry/otel` (and `/api/v5/otel`): OpenTelemetry OTLP runtime snapshot.
pub async fn get_otel_status(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    (StatusCode::OK, Json(json!(state.broker.otel_stats())))
}

/// `PUT /api/v5/telemetry/otel` (and `/api/v5/otel`): hot-reconfigure OpenTelemetry OTLP export.
///
/// Merges present fields onto the active [`OtelConfig`] so omitted auth `headers` and batch
/// tuning settings are never silently wiped.
pub async fn update_otel_config(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<UpdateOtelReq>,
) -> impl IntoResponse {
    let merged = req.apply_to(state.broker.otel.config());
    if let Err(msg) = validate_otel_config(&merged) {
        return api_error(StatusCode::BAD_REQUEST, "BAD_OTEL_CONFIG", msg);
    }
    let enabled = merged.enabled;
    let endpoint = merged.endpoint.clone();
    state.broker.reconfigure_otel(merged);
    state.record_audit(
        "otel.reconfigure",
        "otel",
        "ok",
        json!({ "enabled": enabled, "endpoint": endpoint }),
    );
    (StatusCode::OK, Json(json!(state.broker.otel_stats())))
}

fn validate_otel_config(cfg: &OtelConfig) -> Result<(), String> {
    if !cfg.sample_ratio.is_finite() || !(0.0..=1.0).contains(&cfg.sample_ratio) {
        return Err("sample_ratio must be finite and within 0.0..=1.0".to_string());
    }
    let ep = cfg.endpoint.trim();
    if cfg.enabled && ep.is_empty() {
        return Err("endpoint is required when OpenTelemetry is enabled".to_string());
    }
    if !ep.is_empty() {
        relayx_common::url::validate_http_url(ep).map_err(|e| format!("endpoint: {e}"))?;
    }
    let mep = cfg.metrics_endpoint.as_deref().map(str::trim).unwrap_or("");
    if !mep.is_empty() {
        relayx_common::url::validate_http_url(mep).map_err(|e| format!("metrics_endpoint: {e}"))?;
    }
    if cfg.metrics_enabled && ep.is_empty() && mep.is_empty() {
        return Err(
            "endpoint or metrics_endpoint is required when metrics_enabled is true".to_string(),
        );
    }
    Ok(())
}

/// `GET /api/v5/file_transfer`: snapshot MQTT `$file/` chunked transfer storage statistics.
pub async fn get_file_transfer_stats(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!(state.broker.file_transfer_stats())),
    )
}

/// `POST /api/v5/revocation/crl/reload`: hot-reload configured X.509 CRL from disk.
pub async fn reload_crl(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    let result = match crate::api::run_lifecycle(&state.broker, |broker| broker.reload_crl()).await
    {
        Ok(result) => result,
        Err(err) => return err,
    };
    match result {
        Ok(revoked_count) => {
            state.record_audit(
                "revocation.crl.reload",
                "crl",
                "ok",
                json!({ "revoked_count": revoked_count }),
            );
            (
                StatusCode::OK,
                Json(json!({
                    "status": "ok",
                    "revoked_count": revoked_count,
                })),
            )
        }
        Err(err) => api_error(
            StatusCode::BAD_REQUEST,
            "CRL_RELOAD_FAILED",
            err.to_string(),
        ),
    }
}

/// Format Phase 4 Enterprise Prometheus metrics appended to `GET /metrics`.
pub(crate) fn format_enterprise_prometheus_metrics(broker: &Broker, node: &str) -> String {
    let links = broker.all_cluster_link_metrics();
    let links_count = links.len();
    let links_connected = links.iter().filter(|(_, m)| m.connected).count();
    let links_dropped: u64 = links.iter().map(|(_, m)| m.dropped).sum();

    let ns_metrics = broker.security.namespaces.all_metrics();
    let ns_count = ns_metrics.len();
    let ns_rate_limited: u64 = ns_metrics.iter().map(|m| m.rate_limited).sum();

    let plugins_active = broker.plugins.active_plugin_count();
    let otel = broker.otel_stats();
    let ft = broker.file_transfer_stats();

    let mut out = String::with_capacity(1024);
    let _ = write!(
        out,
        "# HELP emqx_cluster_links_count Configured multi-cluster links\n\
         # TYPE emqx_cluster_links_count gauge\n\
         emqx_cluster_links_count{{node=\"{node}\"}} {links_count}\n\
         # HELP emqx_cluster_links_connected Currently connected multi-cluster links\n\
         # TYPE emqx_cluster_links_connected gauge\n\
         emqx_cluster_links_connected{{node=\"{node}\"}} {links_connected}\n\
         # HELP emqx_cluster_links_dropped_total Total messages dropped across multi-cluster links\n\
         # TYPE emqx_cluster_links_dropped_total counter\n\
         emqx_cluster_links_dropped_total{{node=\"{node}\"}} {links_dropped}\n\
         # HELP emqx_namespaces_count Configured multi-tenant namespaces\n\
         # TYPE emqx_namespaces_count gauge\n\
         emqx_namespaces_count{{node=\"{node}\"}} {ns_count}\n\
         # HELP emqx_namespaces_rate_limited_total Total publishes rate-limited across namespaces\n\
         # TYPE emqx_namespaces_rate_limited_total counter\n\
         emqx_namespaces_rate_limited_total{{node=\"{node}\"}} {ns_rate_limited}\n\
         # HELP emqx_plugins_active Currently running in-process plugins\n\
         # TYPE emqx_plugins_active gauge\n\
         emqx_plugins_active{{node=\"{node}\"}} {plugins_active}\n\
         # HELP emqx_otel_spans_exported_total Total OpenTelemetry spans exported via OTLP\n\
         # TYPE emqx_otel_spans_exported_total counter\n\
         emqx_otel_spans_exported_total{{node=\"{node}\"}} {otel_exp}\n\
         # HELP emqx_otel_spans_dropped_total Total OpenTelemetry spans dropped\n\
         # TYPE emqx_otel_spans_dropped_total counter\n\
         emqx_otel_spans_dropped_total{{node=\"{node}\"}} {otel_drop}\n\
         # HELP emqx_file_transfer_completed_total Total verified MQTT $file/ transfers completed\n\
         # TYPE emqx_file_transfer_completed_total counter\n\
         emqx_file_transfer_completed_total{{node=\"{node}\"}} {ft_done}\n",
        otel_exp = otel.spans_exported,
        otel_drop = otel.spans_dropped,
        ft_done = ft.completed_files,
    );
    out
}
