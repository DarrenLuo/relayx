//! Connected MQTT clients, active subscriptions, and cluster routing table REST handlers.

use crate::api::{api_error, normalize_pagination, paginated_window_json, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Query filters for `GET /api/v5/clients`.
#[derive(Deserialize, Default)]
pub struct ClientQuery {
    /// Case-insensitive substring filter on `clientid`.
    pub like_clientid: Option<String>,
    /// Exact MQTT username filter.
    pub username: Option<String>,
    /// Exact cluster node ID filter.
    pub node: Option<String>,
    /// 1-based page number.
    pub page: Option<usize>,
    /// Maximum items per page.
    pub limit: Option<usize>,
}

/// List connected MQTT clients matching optional filters (`GET /api/v5/clients`).
pub async fn list_clients(
    State(state): State<Arc<MgmtState>>,
    Query(q): Query<ClientQuery>,
) -> Json<Value> {
    let (page, limit, offset) = normalize_pagination(q.page, q.limit);
    let (items, total) = state.broker.cm.list_clients_page(
        q.like_clientid.as_deref(),
        q.username.as_deref(),
        q.node.as_deref(),
        offset,
        limit,
    );
    Json(paginated_window_json(items, total, page, limit))
}

/// Inspect a single connected MQTT client session (`GET /api/v5/clients/{clientid}`).
pub async fn get_client(
    State(state): State<Arc<MgmtState>>,
    Path(clientid): Path<String>,
) -> impl IntoResponse {
    match state.broker.cm.get_client(&clientid) {
        Some(c) => (StatusCode::OK, Json(json!(c))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "CLIENTID_NOT_FOUND",
            "Client ID not found",
        ),
    }
}

/// Administratively disconnect (kick) an MQTT client (`DELETE /api/v5/clients/{clientid}`).
pub async fn kick_client(
    State(state): State<Arc<MgmtState>>,
    Path(clientid): Path<String>,
) -> impl IntoResponse {
    if state.broker.kick_client(&clientid).await {
        state.record_audit("client.kick", &clientid, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "CLIENTID_NOT_FOUND",
            "Client ID not found",
        )
    }
}

/// Query filters for `GET /api/v5/subscriptions`.
#[derive(Deserialize, Default)]
pub struct SubscriptionQuery {
    /// Optional topic filter match.
    pub topic: Option<String>,
    /// Optional exact `clientid` filter.
    pub clientid: Option<String>,
    /// Optional exact QoS filter (`0`, `1`, or `2`).
    pub qos: Option<u8>,
    /// 1-based page number.
    pub page: Option<usize>,
    /// Maximum items per page.
    pub limit: Option<usize>,
}

/// List active MQTT subscriptions matching optional filters (`GET /api/v5/subscriptions`).
pub async fn list_subscriptions(
    State(state): State<Arc<MgmtState>>,
    Query(q): Query<SubscriptionQuery>,
) -> Json<Value> {
    let (page, limit, offset) = normalize_pagination(q.page, q.limit);
    let (items, total) = state.broker.list_subscriptions_page(
        q.topic.as_deref(),
        q.clientid.as_deref(),
        q.qos,
        offset,
        limit,
    );
    Json(paginated_window_json(items, total, page, limit))
}

/// List subscriptions held by a specific MQTT client (`GET /api/v5/clients/{clientid}/subscriptions`).
pub async fn list_client_subscriptions(
    State(state): State<Arc<MgmtState>>,
    Path(clientid): Path<String>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let (page, limit, offset) = normalize_pagination(p.page, p.limit);
    let (items, total) =
        state
            .broker
            .list_subscriptions_page(None, Some(&clientid), None, offset, limit);
    Json(paginated_window_json(items, total, page, limit))
}

/// List cluster routing table entries (`GET /api/v5/routes`).
pub async fn list_routes(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let (page, limit, offset) = normalize_pagination(p.page, p.limit);
    let (routes, total) = state.broker.cluster.routes.list_routes_page(offset, limit);
    let routes = routes
        .into_iter()
        .map(|(topic, node)| json!({ "topic": topic, "node": node }))
        .collect();
    Json(paginated_window_json(routes, total, page, limit))
}
