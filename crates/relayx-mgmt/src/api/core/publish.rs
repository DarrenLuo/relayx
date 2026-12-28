//! HTTP Publish, Bulk Publish, Retained Messages, and Delayed Messages REST handlers.

use crate::api::{api_error, paginated_json, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use bytes::Bytes;
use relayx_core::router::Message;
use relayx_proto::{is_valid_topic_name, topic_matches, MqttStr, QoS, MAX_DELAY_INTERVAL_SECS};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Instant;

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
    if !is_valid_topic_name(&req.topic) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_TOPIC",
            "invalid MQTT topic name (wildcards +/#, NUL, or empty topics are not allowed)",
        );
    }
    let qos = QoS::from_u8(req.qos).unwrap_or(QoS::AtMostOnce);
    let msg = Arc::new(Message {
        topic: MqttStr::from(req.topic),
        payload: Bytes::from(req.payload.into_bytes()),
        qos,
        retain: req.retain,
        sender_session_id: 0,
        properties: None,
        created_at: Instant::now(),
    });
    let res = state.broker.publish_from_client(msg, "http_api", None);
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
        if !is_valid_topic_name(&req.topic) {
            results.push(json!({
                "topic": req.topic,
                "status": "error",
                "reason": "invalid MQTT topic name",
            }));
            continue;
        }
        let Some(qos) = QoS::from_u8(req.qos) else {
            results.push(json!({
                "topic": req.topic,
                "status": "error",
                "reason": "invalid MQTT QoS (expected 0, 1, or 2)",
            }));
            continue;
        };
        let topic_str = req.topic.clone();
        let msg = Arc::new(Message {
            topic: MqttStr::from(req.topic),
            payload: Bytes::from(req.payload.into_bytes()),
            qos,
            retain: req.retain,
            sender_session_id: 0,
            properties: None,
            created_at: Instant::now(),
        });
        let res = state.broker.publish_from_client(msg, "http_api_bulk", None);
        published += 1;
        delivered_total += res.delivered;
        dropped_total += res.dropped;
        results.push(json!({
            "topic": topic_str,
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
    let mut msgs = state.broker.retainer.list_retained();
    if let Some(filter) = &q.topic {
        msgs.retain(|m| m.topic == *filter || topic_matches(&m.topic, filter));
    }
    Json(paginated_json(msgs, q.page, q.limit))
}

/// Fetch a single retained message by topic (`GET /api/v5/retainer/messages/{*topic}`).
pub async fn get_retained_message(
    State(state): State<Arc<MgmtState>>,
    Path(topic): Path<String>,
) -> impl IntoResponse {
    if let Some(m) = state
        .broker
        .retainer
        .list_retained()
        .into_iter()
        .find(|m| m.topic == topic)
    {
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

/// Schedule a delayed MQTT publish message (`POST /api/v5/delayed/messages`).
pub async fn create_delayed_message(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<CreateDelayedReq>,
) -> impl IntoResponse {
    if !is_valid_topic_name(&req.topic)
        || req.topic.starts_with("$delayed/")
        || req.delay_interval == 0
        || req.delay_interval > MAX_DELAY_INTERVAL_SECS
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            format!(
                "invalid delayed message: topic must be a valid non-$delayed MQTT topic and 1 <= delay_interval <= {}",
                MAX_DELAY_INTERVAL_SECS
            ),
        );
    }
    let delayed_topic = format!("$delayed/{}/{}", req.delay_interval, req.topic);
    let msg = Arc::new(Message {
        topic: MqttStr::from(delayed_topic),
        payload: Bytes::from(req.payload.into_bytes()),
        qos: QoS::from_u8(req.qos).unwrap_or(QoS::AtMostOnce),
        retain: req.retain,
        sender_session_id: 0,
        properties: None,
        created_at: Instant::now(),
    });
    let res = state.broker.publish_from_client(msg, "http_api", None);
    if res.delivered == 0 {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "DELAYED_LIMIT",
            "Failed to schedule delayed message",
        );
    }
    let latest = state
        .broker
        .delayed
        .list_delayed()
        .into_iter()
        .rev()
        .find(|m| m.topic == req.topic);
    let body = match latest {
        Some(m) => json!({
            "msgid": m.msgid,
            "id": m.msgid.to_string(),
            "topic": m.topic,
            "qos": m.qos,
            "delay_interval": m.delayed_interval,
            "payload": m.payload,
        }),
        None => json!({ "topic": req.topic, "delay_interval": req.delay_interval }),
    };
    (StatusCode::CREATED, Json(body))
}

/// Cancel a pending delayed publish by numeric `msgid` or topic (`DELETE /api/v5/delayed/messages/{*topic}`).
pub async fn delete_delayed_message(
    State(state): State<Arc<MgmtState>>,
    Path(key): Path<String>,
) -> impl IntoResponse {
    let mut removed = false;
    if let Ok(msgid) = key.parse::<u64>() {
        removed = state.broker.delayed.delete_delayed(msgid);
    }
    if !removed {
        let ids: Vec<u64> = state
            .broker
            .delayed
            .list_delayed()
            .into_iter()
            .filter(|m| m.topic == key)
            .map(|m| m.msgid)
            .collect();
        for id in ids {
            if state.broker.delayed.delete_delayed(id) {
                removed = true;
            }
        }
    }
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
