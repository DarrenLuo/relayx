//! Phase 7C & Phase 8 extended Axum route sub-routers (kept separate from `routes.rs`
//! to preserve per-file readability and line-count budgets).

use crate::api;
use crate::state::MgmtState;
use axum::routing::{delete, get, post, put};
use axum::Router;
use std::sync::Arc;

pub(crate) fn phase7c_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route(
            "/api/v5/psk",
            get(api::phase7c::list_psks)
                .post(api::phase7c::upsert_psk)
                .delete(api::phase7c::delete_psk),
        )
        .route("/api/v5/psk/reload", post(api::phase7c::reload_psks))
        .route("/api/v5/psk/{id}", delete(api::phase7c::delete_psk_by_id))
        .route(
            "/api/v5/a2a/agents",
            get(api::phase7c::list_a2a_agents)
                .post(api::phase7c::register_a2a_agent)
                .delete(api::phase7c::delete_a2a_agent_query),
        )
        .route(
            "/api/v5/a2a/agents/{id}",
            get(api::phase7c::get_a2a_agent).delete(api::phase7c::delete_a2a_agent),
        )
        .route(
            "/api/v5/a2a/agents/{id}/heartbeat",
            post(api::phase7c::heartbeat_a2a_agent),
        )
        .route(
            "/api/v5/a2a/discover",
            get(api::phase7c::discover_a2a_agents),
        )
        .route(
            "/api/v5/extsub",
            get(api::phase7c::list_extsubs).post(api::phase7c::create_extsub),
        )
        .route(
            "/api/v5/extsub/{name}",
            get(api::phase7c::get_extsub)
                .put(api::phase7c::update_extsub)
                .delete(api::phase7c::delete_extsub),
        )
        .route(
            "/api/v5/extsub/{name}/start",
            post(api::phase7c::start_extsub),
        )
        .route(
            "/api/v5/extsub/{name}/stop",
            post(api::phase7c::stop_extsub),
        )
}

pub(crate) fn phase8_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route(
            "/api/v5/schema_validation",
            get(api::phase8::list_schema_validations).post(api::phase8::create_schema_validation),
        )
        .route(
            "/api/v5/schema_validation/reorder",
            post(api::phase8::reorder_schema_validations),
        )
        .route(
            "/api/v5/schema_validation/test",
            post(api::phase8::test_schema_validation),
        )
        .route(
            "/api/v5/schema_validation/{name}",
            get(api::phase8::get_schema_validation)
                .put(api::phase8::update_schema_validation)
                .delete(api::phase8::delete_schema_validation),
        )
        .route(
            "/api/v5/schema_validation/{name}/enable",
            put(api::phase8::set_schema_validation_enabled),
        )
        .route(
            "/api/v5/schema_validation/{name}/move",
            post(api::phase8::move_schema_validation),
        )
        .route(
            "/api/v5/schema_validation/{name}/metrics",
            get(api::phase8::get_schema_validation_metrics),
        )
        .route(
            "/api/v5/message_transformation",
            get(api::phase8::list_message_transforms).post(api::phase8::create_message_transform),
        )
        .route(
            "/api/v5/message_transformation/reorder",
            post(api::phase8::reorder_message_transforms),
        )
        .route(
            "/api/v5/message_transformation/test",
            post(api::phase8::test_message_transform),
        )
        .route(
            "/api/v5/message_transformation/{name}",
            get(api::phase8::get_message_transform)
                .put(api::phase8::update_message_transform)
                .delete(api::phase8::delete_message_transform),
        )
        .route(
            "/api/v5/message_transformation/{name}/enable",
            put(api::phase8::set_message_transform_enabled),
        )
        .route(
            "/api/v5/message_transformation/{name}/move",
            post(api::phase8::move_message_transform),
        )
        .route(
            "/api/v5/message_transformation/{name}/metrics",
            get(api::phase8::get_message_transform_metrics),
        )
        .route(
            "/api/v5/vault/kms",
            get(api::phase8::get_vault_kms).put(api::phase8::update_vault_kms),
        )
        .route("/api/v5/vault/kms/test", post(api::phase8::test_vault_kms))
}

pub(crate) fn phase9_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route(
            "/api/v5/connector_plugins",
            get(api::phase9::list_connector_plugins).post(api::phase9::register_connector_plugin),
        )
        .route(
            "/api/v5/connector_plugins/{id}",
            get(api::phase9::get_connector_plugin).delete(api::phase9::delete_connector_plugin),
        )
        .route(
            "/api/v5/connector_plugins/{id}/refresh",
            post(api::phase9::refresh_connector_plugin),
        )
        .route(
            "/api/v5/audit/export",
            get(api::phase9::get_audit_export).put(api::phase9::update_audit_export),
        )
        .route(
            "/api/v5/audit/export/test",
            post(api::phase9::test_audit_export),
        )
}
