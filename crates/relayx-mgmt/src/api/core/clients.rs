//! Connected MQTT clients, active subscriptions, and cluster routing table REST handlers.

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_proto::topic_matches;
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
    let mut clients = state.broker.cm.list_clients();
    if let Some(sub) = &q.like_clientid {
        let needle = sub.to_ascii_lowercase();
        clients.retain(|c| c.clientid.to_ascii_lowercase().contains(&needle));
    }
    if let Some(u) = &q.username {
        clients.retain(|c| c.username.as_deref() == Some(u.as_str()));
    }
    if let Some(n) = &q.node {
        clients.retain(|c| c.node == *n);
    }

    Json(paginated_json(clients, q.page, q.limit))
}

/// Inspect a single connected MQTT client session (`GET /api/v5/clients/{clientid}`).
pub async fn get_client(
    State(state): State<Arc<MgmtState>>,
    Path(clientid): Path<String>,
) -> impl IntoResponse {
    let clientid = percent_decode(&clientid);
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
    let clientid = percent_decode(&clientid);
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
    let mut subs = state.broker.list_subscriptions();

    if let Some(t) = &q.topic {
        subs.retain(|s| s.topic == *t || topic_matches(&s.topic, t));
    }
    if let Some(c) = &q.clientid {
        subs.retain(|s| s.clientid == *c);
    }
    if let Some(qos) = q.qos {
        subs.retain(|s| s.qos == qos);
    }

    Json(paginated_json(subs, q.page, q.limit))
}

/// List subscriptions held by a specific MQTT client (`GET /api/v5/clients/{clientid}/subscriptions`).
pub async fn list_client_subscriptions(
    State(state): State<Arc<MgmtState>>,
    Path(clientid): Path<String>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let clientid = percent_decode(&clientid);
    let subs = state.broker.list_client_subscriptions(&clientid);
    Json(paginated_json(subs, p.page, p.limit))
}

/// List cluster routing table entries (`GET /api/v5/routes`).
pub async fn list_routes(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let routes: Vec<Value> = state
        .broker
        .cluster
        .routes
        .list_routes()
        .into_iter()
        .map(|(topic, node)| json!({ "topic": topic, "node": node }))
        .collect();
    Json(paginated_json(routes, p.page, p.limit))
}
