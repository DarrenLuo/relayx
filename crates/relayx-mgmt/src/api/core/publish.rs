//! HTTP Publish, Bulk Publish, Retained Messages, and Delayed Messages REST handlers.

use crate::api::{
    api_error, normalize_pagination, paginated_json, paginated_window_json, PaginationQuery,
};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use bytes::Bytes;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Request body for `POST /api/v5/publish` and items inside `POST /api/v5/publish/bulk`.
#[derive(Deserialize)]
pub struct PublishReq {
    /// Target MQTT topic name (must not contain wildcards `+`/`#`).
    pub topic: String,
    /// UTF-8 message payload string.
    pub payload: String,
    /// MQTT QoS level (`0`, `1`, or `2`).
    #[serde(default)]
    pub qos: u8,
    /// Whether the broker should store this message as retained.
    #[serde(default)]
    pub retain: bool,
}

/// Request body accepted by `POST /api/v5/publish/bulk` (raw array or `{ "messages": [...] }`).
#[derive(Deserialize)]
#[serde(untagged)]
pub enum BulkPublishPayload {
    /// Bare JSON array of publish requests.
    Array(Vec<PublishReq>),
    /// Wrapped object containing a `messages` array.
    Wrapped {
        /// Batch of messages to publish.
        messages: Vec<PublishReq>,
    },
}

/// Publish a single MQTT message via HTTP (`POST /api/v5/publish`).
pub async fn http_publish(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<PublishReq>,
) -> impl IntoResponse {
    let res = match state.broker.publish_http_with_result(
        &req.topic,
        req.payload.into(),
        req.qos,
        req.retain,
        "http_api",
    ) {
        Ok(res) => res,
        Err(err) => {
            let code = if req.qos > 2 { "BAD_QOS" } else { "BAD_TOPIC" };
            return api_error(StatusCode::BAD_REQUEST, code, err);
        }
    };
    (
        StatusCode::OK,
        Json(json!({
            "delivered_local": res.delivered,
            "dropped": res.dropped,
        })),
    )
}

/// Publish a batch of MQTT messages via HTTP (`POST /api/v5/publish/bulk`).
pub async fn http_publish_bulk(
    State(state): State<Arc<MgmtState>>,
    Json(body): Json<BulkPublishPayload>,
) -> impl IntoResponse {
    let items = match body {
        BulkPublishPayload::Array(v) => v,
        BulkPublishPayload::Wrapped { messages } => messages,
    };

    let mut results = Vec::with_capacity(items.len());
    let mut published = 0usize;
    let mut delivered_total = 0usize;
    let mut dropped_total = 0usize;

    for req in items {
        let res = match state.broker.publish_http_with_result(
            &req.topic,
            req.payload.into(),
            req.qos,
            req.retain,
            "http_api_bulk",
        ) {
            Ok(res) => res,
            Err(err) => {
                results.push(json!({ "topic": req.topic, "status": "error", "reason": err }));
                continue;
            }
        };
        published += 1;
        delivered_total += res.delivered;
        dropped_total += res.dropped;
        results.push(json!({
            "topic": req.topic,
            "status": "ok",
            "delivered_local": res.delivered,
            "dropped": res.dropped,
        }));
    }

    let failed = results.len() - published;
    (
        StatusCode::OK,
        Json(json!({
            "published": published,
            "failed": failed,
            "delivered_total": delivered_total,
            "dropped_total": dropped_total,
            "results": results,
        })),
    )
}

/// Query parameters for `GET /api/v5/retainer/messages`.
#[derive(Deserialize, Default)]
pub struct RetainerQuery {
    /// Optional MQTT topic filter.
    pub topic: Option<String>,
    /// 1-based page number.
    pub page: Option<usize>,
    /// Maximum items per page.
    pub limit: Option<usize>,
}

/// List stored retained messages (`GET /api/v5/retainer/messages`).
pub async fn list_retained_messages(
    State(state): State<Arc<MgmtState>>,
    Query(q): Query<RetainerQuery>,
) -> Json<Value> {
    let (page, limit, offset) = normalize_pagination(q.page, q.limit);
    let (msgs, total) = state
        .broker
        .retainer
        .list_retained_page(q.topic.as_deref(), offset, limit);
    Json(paginated_window_json(msgs, total, page, limit))
}

/// Fetch a single retained message by topic (`GET /api/v5/retainer/messages/{*topic}`).
pub async fn get_retained_message(
    State(state): State<Arc<MgmtState>>,
    Path(topic): Path<String>,
) -> impl IntoResponse {
    if let Some(m) = state.broker.retainer.get(&topic) {
        (StatusCode::OK, Json(json!(m)))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Retained message for '{}' not found", topic),
        )
    }
}

/// Delete a retained message by topic (`DELETE /api/v5/retainer/messages/{*topic}`).
pub async fn delete_retained_message(
    State(state): State<Arc<MgmtState>>,
    Path(topic): Path<String>,
) -> impl IntoResponse {
    if !state.broker.delete_retained(&topic) {
        return api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Retained message for '{}' not found", topic),
        );
    }
    state.record_audit("retainer.delete", &topic, "ok", json!({}));
    (StatusCode::NO_CONTENT, Json(json!({})))
}

/// Request body for `POST /api/v5/delayed/messages`.
#[derive(Deserialize)]
pub struct CreateDelayedReq {
    /// Target MQTT topic to publish to after `delay_interval` seconds.
    pub topic: String,
    /// Message payload string.
    pub payload: String,
    /// MQTT QoS level (`0`, `1`, or `2`).
    #[serde(default)]
    pub qos: u8,
    /// Whether the delayed message should be published with the retain flag.
    #[serde(default)]
    pub retain: bool,
    /// Delay interval in seconds (`1..=MAX_DELAY_INTERVAL_SECS`).
    pub delay_interval: u64,
}

/// List pending delayed publish messages (`GET /api/v5/delayed/messages`).
pub async fn list_delayed_messages(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let data: Vec<Value> = state
        .broker
        .delayed
        .list_delayed()
        .into_iter()
        .map(|m| {
            json!({
                "msgid": m.msgid,
                "id": m.msgid.to_string(),
                "topic": m.topic,
                "qos": m.qos,
                "retain": m.retain,
                "node": m.node,
                "from_clientid": m.from_clientid,
                "publish_at": m.publish_at,
                "delay_interval": m.delayed_interval,
                "delayed_interval": m.delayed_interval,
                "delayed_remaining": m.delayed_remaining,
                "payload": m.payload,
            })
        })
        .collect();
    Json(paginated_json(data, p.page, p.limit))
}

/// Schedule a delayed MQTT publish via `/api/v5/publish/delayed` or `/api/v5/delayed/messages`.
pub async fn create_delayed_message(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<CreateDelayedReq>,
) -> impl IntoResponse {
    let msgid = match state.broker.schedule_delayed(
        &req.topic,
        Bytes::copy_from_slice(req.payload.as_bytes()),
        req.qos,
        req.retain,
        req.delay_interval,
        "http_api",
    ) {
        Ok(id) => id,
        Err(err) if err.starts_with("invalid ") || err.starts_with("delay must be ") => {
            return api_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", err);
        }
        Err(err) => {
            tracing::warn!(%err, "Failed to schedule delayed message");
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "DELAYED_LIMIT",
                "Failed to schedule delayed message",
            );
        }
    };
    let body = json!({
        "msgid": msgid,
        "id": msgid.to_string(),
        "topic": req.topic,
        "qos": req.qos,
        "delay_interval": req.delay_interval,
        "payload": req.payload,
    });
    (StatusCode::CREATED, Json(body))
}

/// Cancel a pending delayed publish by numeric `msgid` or topic (`DELETE /api/v5/delayed/messages/{*topic}`).
pub async fn delete_delayed_message(
    State(state): State<Arc<MgmtState>>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let removed = key
        .parse::<u64>()
        .is_ok_and(|id| state.broker.delayed.delete_delayed(id))
        || state.broker.delayed.cancel_topic(&key) > 0;
    if removed {
        state.record_audit("delayed.delete", &key, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Delayed message '{}' not found", key),
        )
    }
}
