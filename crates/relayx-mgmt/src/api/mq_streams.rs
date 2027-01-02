//! Durable MQTT Queues (`$q/`, `/api/v5/queues`) and MQTT Streams (`$s/`, `/api/v5/streams`)
//! management, dead-letter inspection, historical replay, and consumer group offset endpoints.

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use relayx_cluster::{
    ClusterError, QueueConfig, QueueDispatchStrategy, QueueMessage, QueueView, ReplayCursor,
    StreamConfig, StreamRecord, StreamView,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Partial or full update body for `PUT /api/v5/queues/{name}`.
#[derive(Debug, Deserialize)]
pub struct UpdateQueueReq {
    /// Optional replacement MQTT topic filter.
    #[serde(default)]
    pub topic_filter: Option<String>,
    /// Optional replacement consumer dispatch strategy.
    #[serde(default)]
    pub dispatch_strategy: Option<QueueDispatchStrategy>,
    /// Optional replacement maximum buffered messages.
    #[serde(default)]
    pub max_len: Option<usize>,
    /// Optional replacement message TTL in seconds.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    /// Optional replacement retry threshold before dead-lettering.
    #[serde(default)]
    pub max_retries: Option<u32>,
    /// Optional replacement dead-letter topic (explicit `Some(None)` clears when provided as `null`).
    #[serde(default)]
    pub dlq_topic: Option<Option<String>>,
}

/// Query parameters for `GET /api/v5/queues/{name}/dlq`.
#[derive(Debug, Default, Deserialize)]
pub struct DlqQuery {
    /// Maximum DLQ records to return (default `100`, clamped to `1..=10_000`).
    pub limit: Option<usize>,
    /// Optional pagination page number.
    pub page: Option<usize>,
}

/// Partial or full update body for `PUT /api/v5/streams/{name}`.
#[derive(Debug, Deserialize)]
pub struct UpdateStreamReq {
    /// Optional replacement MQTT topic filter.
    #[serde(default)]
    pub topic_filter: Option<String>,
    /// Optional replacement retention window in seconds.
    #[serde(default)]
    pub retention_secs: Option<u64>,
    /// Optional replacement byte retention limit.
    #[serde(default)]
    pub max_bytes: Option<usize>,
    /// Optional replacement record count limit.
    #[serde(default)]
    pub max_records: Option<usize>,
}

/// Query parameters for `GET /api/v5/streams/{name}/replay`.
#[derive(Debug, Default, Deserialize)]
pub struct StreamReplayQuery {
    /// Named cursor mode (`"earliest"` or `"latest"`).
    pub cursor: Option<String>,
    /// Explicit starting offset (inclusive) taking precedence over `cursor`.
    pub offset: Option<u64>,
    /// Explicit starting timestamp in epoch ms taking precedence over `cursor`.
    pub timestamp_ms: Option<u64>,
    /// Maximum records to replay (default `100`, clamped to `1..=10_000`).
    pub limit: Option<usize>,
}

/// Request body for `PUT /api/v5/streams/{name}/groups/{group}/offset`.
#[derive(Debug, Deserialize)]
pub struct CommitGroupOffsetReq {
    /// Stream offset to persist for this consumer group.
    pub offset: u64,
}

fn encode_payload(bytes: &[u8]) -> (String, &'static str) {
    match std::str::from_utf8(bytes) {
        Ok(s) => (s.to_string(), "plain"),
        Err(_) => (STANDARD.encode(bytes), "base64"),
    }
}

fn queue_view_json(view: &QueueView) -> Value {
    json!({
        "name": view.config.name,
        "topic_filter": view.config.topic_filter,
        "dispatch_strategy": view.config.dispatch_strategy,
        "max_len": view.config.max_len,
        "ttl_secs": view.config.ttl_secs,
        "max_retries": view.config.max_retries,
        "dlq_topic": view.config.dlq_topic,
        "metrics": {
            "name": view.metrics.name,
            "shard_id": view.metrics.shard_id,
            "depth": view.metrics.pending,
            "pending": view.metrics.pending,
            "inflight": view.metrics.inflight,
            "enqueued": view.metrics.enqueued_total,
            "enqueued_total": view.metrics.enqueued_total,
            "delivered": view.metrics.delivered_total,
            "delivered_total": view.metrics.delivered_total,
            "acked": view.metrics.acked_total,
            "acked_total": view.metrics.acked_total,
            "nacked": view.metrics.nacked_total,
            "nacked_total": view.metrics.nacked_total,
            "redelivered_total": view.metrics.redelivered_total,
            "expired_total": view.metrics.expired_total,
            "dropped_total": view.metrics.dropped_total,
            "dlq_count": view.metrics.dlq_count,
            "active_consumers": view.metrics.active_consumers,
        }
    })
}

fn queue_msg_json(msg: &QueueMessage) -> Value {
    let (payload, encoding) = encode_payload(&msg.payload);
    json!({
        "msg_id": msg.msg_id,
        "queue": msg.queue,
        "topic": msg.topic,
        "payload": payload,
        "payload_encoding": encoding,
        "qos": msg.qos,
        "props": msg.props,
        "enqueued_at_ms": msg.enqueued_at_ms,
        "retries": msg.retries,
    })
}

fn stream_view_json(view: &StreamView) -> Value {
    json!({
        "name": view.config.name,
        "topic_filter": view.config.topic_filter,
        "retention_secs": view.config.retention_secs,
        "max_bytes": view.config.max_bytes,
        "max_records": view.config.max_records,
        "metrics": {
            "name": view.metrics.name,
            "shard_id": view.metrics.shard_id,
            "record_count": view.metrics.record_count,
            "retained_bytes": view.metrics.retained_bytes,
            "total_bytes": view.metrics.retained_bytes,
            "first_offset": view.metrics.first_offset,
            "last_offset": view.metrics.last_offset,
            "earliest_offset": view.metrics.first_offset,
            "latest_offset": view.metrics.last_offset,
            "appended": view.metrics.appended_total,
            "appended_total": view.metrics.appended_total,
            "replayed_total": view.metrics.replayed_total,
            "evicted_total": view.metrics.evicted_total,
            "consumer_groups": view.metrics.consumer_groups,
        }
    })
}

fn stream_record_json(rec: &StreamRecord) -> Value {
    let (payload, encoding) = encode_payload(&rec.payload);
    json!({
        "offset": rec.offset,
        "timestamp_ms": rec.timestamp_ms,
        "topic": rec.topic,
        "payload": payload,
        "payload_encoding": encoding,
        "qos": rec.qos,
    })
}

fn map_cluster_error(err: ClusterError) -> (StatusCode, Json<Value>) {
    match err {
        ClusterError::QueueAlreadyExists(_) | ClusterError::StreamAlreadyExists(_) => {
            api_error(StatusCode::CONFLICT, "ALREADY_EXISTS", err.to_string())
        }
        ClusterError::QueueNotFound(_) | ClusterError::StreamNotFound(_) => {
            api_error(StatusCode::NOT_FOUND, "NOT_FOUND", err.to_string())
        }
        ClusterError::InvalidConfig(_) => {
            api_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", err.to_string())
        }
        other => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "CLUSTER_ERROR",
            other.to_string(),
        ),
    }
}

fn parse_replay_cursor(q: &StreamReplayQuery) -> Result<ReplayCursor, (StatusCode, Json<Value>)> {
    if let Some(offset) = q.offset {
        return Ok(ReplayCursor::Offset(offset));
    }
    if let Some(ts) = q.timestamp_ms {
        return Ok(ReplayCursor::TimestampMs(ts));
    }
    match q.cursor.as_deref().map(str::trim) {
        None | Some("") | Some("earliest") => Ok(ReplayCursor::Earliest),
        Some("latest") => Ok(ReplayCursor::Latest),
        Some(other) => Err(api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            format!("Unsupported cursor '{other}'; expected 'earliest' or 'latest'"),
        )),
    }
}

// ----------------------------------------------------------------------------
// MQTT Queues ($q/)
// ----------------------------------------------------------------------------

/// List all durable MQTT queues with live metrics (`GET /api/v5/queues`).
pub async fn list_queues(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let items: Vec<Value> = state
        .broker
        .cluster
        .mq
        .list_queues()
        .iter()
        .map(queue_view_json)
        .collect();
    Json(paginated_json(items, p.page, p.limit))
}

/// Create a durable MQTT queue (`POST /api/v5/queues`).
pub async fn create_queue(
    State(state): State<Arc<MgmtState>>,
    Json(cfg): Json<QueueConfig>,
) -> impl IntoResponse {
    let name = cfg.name.clone();
    match state.broker.cluster.mq.create_queue(cfg) {
        Ok(created) => {
            state.record_audit(
                "queue.create",
                &name,
                "ok",
                json!({ "topic_filter": created.topic_filter }),
            );
            let body = state
                .broker
                .cluster
                .mq
                .get_queue(&name)
                .map(|v| queue_view_json(&v))
                .unwrap_or_else(|| json!(created));
            (StatusCode::CREATED, Json(body))
        }
        Err(err) => map_cluster_error(err),
    }
}

/// Retrieve a single MQTT queue and its metrics (`GET /api/v5/queues/{name}`).
pub async fn get_queue(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.cluster.mq.get_queue(&name) {
        Some(view) => (StatusCode::OK, Json(queue_view_json(&view))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Queue '{}' not found", name),
        ),
    }
}

/// Update an existing MQTT queue (`PUT /api/v5/queues/{name}`).
pub async fn update_queue(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<UpdateQueueReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let Some(existing) = state.broker.cluster.mq.get_queue(&name) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Queue '{}' not found", name),
        );
    };
    let next = QueueConfig {
        name: name.clone(),
        topic_filter: req.topic_filter.unwrap_or(existing.config.topic_filter),
        dispatch_strategy: req
            .dispatch_strategy
            .unwrap_or(existing.config.dispatch_strategy),
        max_len: req.max_len.unwrap_or(existing.config.max_len),
        ttl_secs: req.ttl_secs.unwrap_or(existing.config.ttl_secs),
        max_retries: req.max_retries.unwrap_or(existing.config.max_retries),
        dlq_topic: req.dlq_topic.unwrap_or(existing.config.dlq_topic),
    };
    match state.broker.cluster.mq.update_queue(&name, next) {
        Ok(updated) => {
            state.record_audit("queue.update", &name, "ok", json!({}));
            let body = state
                .broker
                .cluster
                .mq
                .get_queue(&name)
                .map(|v| queue_view_json(&v))
                .unwrap_or_else(|| json!(updated));
            (StatusCode::OK, Json(body))
        }
        Err(err) => map_cluster_error(err),
    }
}

/// Delete a durable MQTT queue (`DELETE /api/v5/queues/{name}`).
pub async fn delete_queue(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.delete_queue(&name).await {
        Ok(true) => {
            state.record_audit("queue.delete", &name, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Ok(false) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Queue '{}' not found", name),
        ),
        Err(err) => map_cluster_error(err),
    }
}

/// Inspect dead-lettered messages for a queue (`GET /api/v5/queues/{name}/dlq`).
pub async fn list_queue_dlq(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Query(q): Query<DlqQuery>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let limit = q.limit.unwrap_or(100).clamp(1, 10_000);
    match state.broker.cluster.mq.list_dlq_async(&name, limit).await {
        Ok(messages) => {
            let items: Vec<Value> = messages.iter().map(queue_msg_json).collect();
            (StatusCode::OK, Json(paginated_json(items, q.page, q.limit)))
        }
        Err(err) => map_cluster_error(err),
    }
}

// ----------------------------------------------------------------------------
// MQTT Streams ($s/)
// ----------------------------------------------------------------------------

/// List all append-only MQTT streams with live metrics (`GET /api/v5/streams`).
pub async fn list_streams(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let items: Vec<Value> = state
        .broker
        .cluster
        .streams
        .list_streams_async()
        .await
        .iter()
        .map(stream_view_json)
        .collect();
    Json(paginated_json(items, p.page, p.limit))
}

/// Create an append-only MQTT stream (`POST /api/v5/streams`).
pub async fn create_stream(
    State(state): State<Arc<MgmtState>>,
    Json(cfg): Json<StreamConfig>,
) -> impl IntoResponse {
    let name = cfg.name.clone();
    match state.broker.cluster.streams.create_stream(cfg) {
        Ok(created) => {
            state.record_audit(
                "stream.create",
                &name,
                "ok",
                json!({ "topic_filter": created.topic_filter }),
            );
            let body = state
                .broker
                .cluster
                .streams
                .get_stream_async(&name)
                .await
                .map(|v| stream_view_json(&v))
                .unwrap_or_else(|| json!(created));
            (StatusCode::CREATED, Json(body))
        }
        Err(err) => map_cluster_error(err),
    }
}

/// Retrieve a single MQTT stream and its metrics (`GET /api/v5/streams/{name}`).
pub async fn get_stream(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.cluster.streams.get_stream_async(&name).await {
        Some(view) => (StatusCode::OK, Json(stream_view_json(&view))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Stream '{}' not found", name),
        ),
    }
}

/// Update an existing MQTT stream (`PUT /api/v5/streams/{name}`).
pub async fn update_stream(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<UpdateStreamReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let Some(existing) = state.broker.cluster.streams.get_stream(&name) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Stream '{}' not found", name),
        );
    };
    let next = StreamConfig {
        name: name.clone(),
        topic_filter: req.topic_filter.unwrap_or(existing.config.topic_filter),
        retention_secs: req.retention_secs.unwrap_or(existing.config.retention_secs),
        max_bytes: req.max_bytes.unwrap_or(existing.config.max_bytes),
        max_records: req.max_records.unwrap_or(existing.config.max_records),
    };
    match state.broker.cluster.streams.update_stream(&name, next) {
        Ok(updated) => {
            state.record_audit("stream.update", &name, "ok", json!({}));
            let body = state
                .broker
                .cluster
                .streams
                .get_stream_async(&name)
                .await
                .map(|v| stream_view_json(&v))
                .unwrap_or_else(|| json!(updated));
            (StatusCode::OK, Json(body))
        }
        Err(err) => map_cluster_error(err),
    }
}

/// Delete an MQTT stream and its retained records (`DELETE /api/v5/streams/{name}`).
pub async fn delete_stream(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state
        .broker
        .cluster
        .streams
        .delete_stream_async(&name)
        .await
    {
        Ok(true) => {
            state.record_audit("stream.delete", &name, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Ok(false) => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Stream '{}' not found", name),
        ),
        Err(err) => map_cluster_error(err),
    }
}

/// Replay historical records from an MQTT stream (`GET /api/v5/streams/{name}/replay`).
pub async fn replay_stream(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Query(q): Query<StreamReplayQuery>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let cursor = match parse_replay_cursor(&q) {
        Ok(c) => c,
        Err(err) => return err,
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 10_000);
    match state
        .broker
        .cluster
        .streams
        .replay_async(&name, cursor, limit)
        .await
    {
        Ok(records) => {
            let items: Vec<Value> = records.iter().map(stream_record_json).collect();
            let count = items.len();
            (
                StatusCode::OK,
                Json(json!({
                    "stream": name,
                    "count": count,
                    "data": items,
                    "records": items,
                })),
            )
        }
        Err(err) => map_cluster_error(err),
    }
}

/// Fetch a consumer group's committed offset on a stream
/// (`GET /api/v5/streams/{name}/groups/{group}/offset`).
pub async fn get_stream_group_offset(
    State(state): State<Arc<MgmtState>>,
    Path((name, group)): Path<(String, String)>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let group = percent_decode(&group);
    match state
        .broker
        .cluster
        .streams
        .get_group_offset_async(&name, &group)
        .await
    {
        Ok(offset) => (
            StatusCode::OK,
            Json(json!({ "stream": name, "group": group, "offset": offset })),
        ),
        Err(err) => map_cluster_error(err),
    }
}

/// Commit a consumer group's offset on a stream
/// (`PUT /api/v5/streams/{name}/groups/{group}/offset`).
pub async fn commit_stream_group_offset(
    State(state): State<Arc<MgmtState>>,
    Path((name, group)): Path<(String, String)>,
    Json(req): Json<CommitGroupOffsetReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let group = percent_decode(&group);
    match state
        .broker
        .cluster
        .streams
        .commit_group_offset_async(&name, &group, req.offset)
        .await
    {
        Ok(committed) => {
            state.record_audit(
                "stream.group_offset.commit",
                format!("{name}:{group}"),
                "ok",
                json!({ "offset": committed }),
            );
            (
                StatusCode::OK,
                Json(json!({ "stream": name, "group": group, "offset": committed })),
            )
        }
        Err(err) => map_cluster_error(err),
    }
}
