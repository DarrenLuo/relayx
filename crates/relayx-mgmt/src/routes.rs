//! Axum route table wiring for all EMQX v5 Management API, Probes, Dashboard UI, and SSO endpoints.

use crate::api;
use crate::dashboard;
use crate::state::MgmtState;
use axum::routing::{delete, get, post, put};
use axum::Router;
use std::sync::Arc;

pub(crate) fn assemble_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .merge(ui_and_probe_routes())
        .merge(auth_routes())
        .merge(sso_routes())
        .merge(core_routes())
        .merge(messaging_routes())
        .merge(security_routes())
        .merge(platform_routes())
        .merge(extension_routes())
        .merge(enterprise_cluster_routes())
        .merge(enterprise_ops_routes())
        .merge(connector_resource_routes())
        .merge(mq_stream_routes())
        .merge(crate::routes_ext::phase7c_routes())
        .merge(crate::routes_ext::phase8_routes())
        .merge(crate::routes_ext::phase9_routes())
}

fn ui_and_probe_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route("/", get(dashboard::serve_dashboard))
        .route("/index.html", get(dashboard::serve_dashboard))
        .route("/dashboard", get(dashboard::serve_dashboard))
        .route("/assets/app.js", get(dashboard::serve_app_js))
        .route("/assets/app.css", get(dashboard::serve_app_css))
        .route("/healthz", get(api::core::healthz))
        .route("/readyz", get(api::core::readyz))
        .route("/status", get(api::core::get_status))
        .route("/stats", get(api::core::get_stats))
        .route("/metrics", get(api::core::get_prometheus))
}

fn auth_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route("/api/v5/login", post(api::security::login))
        .route("/api/v5/login/api_key", post(api::login_api_key))
        .route("/api/v5/session", get(api::session))
        .route("/api/v5/logout", post(api::security::logout))
        .route("/api/v5/users", get(api::security::list_dashboard_users))
        .route(
            "/api/v5/users/{username}/change_pwd",
            put(api::security::change_dashboard_password),
        )
        .route(
            "/api/v5/api_keys",
            get(api::security::list_api_keys).post(api::security::create_api_key),
        )
        .route(
            "/api/v5/api_keys/{name}",
            get(api::security::get_api_key)
                .put(api::security::update_api_key)
                .delete(api::security::delete_api_key),
        )
        // Legacy Phase 1 `/api/v5/api_key` aliases
        .route(
            "/api/v5/api_key",
            get(api::security::list_api_keys).post(api::security::create_api_key),
        )
        .route(
            "/api/v5/api_key/{name}",
            get(api::security::get_api_key)
                .put(api::security::update_api_key)
                .delete(api::security::delete_api_key),
        )
}

fn sso_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route(
            "/api/v5/sso",
            get(api::sso::get_sso_config).put(api::sso::update_sso_config),
        )
        .route("/api/v5/sso/oidc/login", get(api::sso::oidc_login))
        .route("/api/v5/sso/exchange", post(api::sso::exchange))
        .route(
            "/api/v5/sso/oidc/callback",
            get(api::sso::oidc_redirect).post(api::sso::oidc_callback),
        )
        .route(
            "/api/v5/sso/saml",
            get(api::sso::get_saml_config).put(api::sso::update_saml_config),
        )
        .route("/api/v5/sso/saml/metadata", get(api::sso::saml_metadata))
        .route("/api/v5/sso/saml/login", get(api::sso::saml_login))
        .route("/api/v5/sso/saml/acs", post(api::sso::saml_acs))
        .route(
            "/api/v5/sso/ldap",
            get(api::sso::get_ldap_sso_config).put(api::sso::update_ldap_sso_config),
        )
        .route("/api/v5/sso/ldap/login", post(api::sso::ldap_sso_login))
}

fn core_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route("/api/v5/status", get(api::core::get_status))
        .route("/api/v5/nodes", get(api::core::get_nodes))
        .route("/api/v5/metrics", get(api::core::get_metrics))
        .route(
            "/api/v5/metrics/history",
            get(api::core::get_metrics_history),
        )
        .route("/api/v5/stats", get(api::core::get_stats))
        .route(
            "/api/v5/monitor_current",
            get(api::core::get_monitor_current),
        )
        .route("/api/v5/prometheus/stats", get(api::core::get_prometheus))
        .route("/api/v5/cluster", get(api::core::get_cluster))
        .route("/api/v5/cluster/raft", get(api::core::get_cluster_raft))
        .route("/api/v5/cluster/join", post(api::core::cluster_join))
        .route("/api/v5/cluster/leave", post(api::core::cluster_leave))
        .route(
            "/api/v5/cluster/nodes/{node}",
            delete(api::core::cluster_remove_node),
        )
        .route(
            "/api/v5/listeners",
            get(api::core::list_listeners).post(api::core::create_listener),
        )
        .route(
            "/api/v5/listeners/tls/reload",
            post(api::core::reload_tls_certs),
        )
        .route(
            "/api/v5/listeners/{id}",
            get(api::core::get_listener)
                .put(api::core::update_listener)
                .delete(api::core::delete_listener),
        )
        .route(
            "/api/v5/listeners/{id}/start",
            post(api::core::start_listener),
        )
        .route(
            "/api/v5/listeners/{id}/stop",
            post(api::core::stop_listener),
        )
        .route(
            "/api/v5/listeners/{id}/restart",
            post(api::core::restart_listener),
        )
}

fn messaging_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route("/api/v5/clients", get(api::core::list_clients))
        .route(
            "/api/v5/clients/{clientid}",
            get(api::core::get_client).delete(api::core::kick_client),
        )
        .route(
            "/api/v5/clients/{clientid}/subscriptions",
            get(api::core::list_client_subscriptions),
        )
        .route("/api/v5/subscriptions", get(api::core::list_subscriptions))
        .route("/api/v5/routes", get(api::core::list_routes))
        .route("/api/v5/publish", post(api::core::http_publish))
        .route("/api/v5/publish/bulk", post(api::core::http_publish_bulk))
        .route(
            "/api/v5/publish/delayed",
            post(api::core::create_delayed_message),
        )
        .route(
            "/api/v5/retainer/messages",
            get(api::core::list_retained_messages),
        )
        .route(
            "/api/v5/retainer/messages/{*topic}",
            get(api::core::get_retained_message).delete(api::core::delete_retained_message),
        )
        .route(
            "/api/v5/delayed/messages",
            get(api::core::list_delayed_messages).post(api::core::create_delayed_message),
        )
        .route(
            "/api/v5/delayed/messages/{*topic}",
            delete(api::core::delete_delayed_message),
        )
}

fn security_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route(
            "/api/v5/authentication",
            get(api::security::list_authn_sources).post(api::security::create_authn_source),
        )
        .route(
            "/api/v5/authentication/users",
            get(api::security::list_users).post(api::security::create_user),
        )
        .route(
            "/api/v5/authentication/users/import_csv",
            post(api::security::import_users_csv),
        )
        .route(
            "/api/v5/authentication/users/{username}",
            delete(api::security::delete_user),
        )
        .route(
            "/api/v5/authentication/{id}",
            get(api::security::get_authn_source)
                .put(api::security::update_authn_source)
                .delete(api::security::delete_authn_source),
        )
        .route(
            "/api/v5/authentication/{id}/position",
            post(api::security::move_authn_source),
        )
        .route(
            "/api/v5/authorization/sources",
            get(api::security::list_authz_sources).post(api::security::create_authz_source),
        )
        .route(
            "/api/v5/authorization/sources/{id}",
            get(api::security::get_authz_source)
                .put(api::security::update_authz_source)
                .delete(api::security::delete_authz_source),
        )
        .route(
            "/api/v5/authorization/sources/{id}/position",
            post(api::security::move_authz_source),
        )
        .route(
            "/api/v5/authorization/rules",
            get(api::security::list_acl_rules)
                .post(api::security::create_acl_rule)
                .put(api::security::replace_acl_rules),
        )
        .route(
            "/api/v5/authorization/rules/{id}",
            delete(api::security::delete_acl_rule),
        )
        .route(
            "/api/v5/banned",
            get(api::security::list_banned).post(api::security::create_banned),
        )
        .route(
            "/api/v5/banned/{as_type}/{who}",
            delete(api::security::delete_banned),
        )
        .route("/api/v5/rule_test", post(api::security::test_rule_sql))
        .route(
            "/api/v5/rules",
            get(api::security::list_rules).post(api::security::create_rule),
        )
        .route(
            "/api/v5/rules/{id}",
            get(api::security::get_rule)
                .put(api::security::update_rule)
                .delete(api::security::delete_rule),
        )
}

fn platform_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route(
            "/api/v5/alarms",
            get(api::platform::list_alarms)
                .post(api::platform::activate_alarm)
                .delete(api::platform::clear_deactivated_alarms),
        )
        .route(
            "/api/v5/alarms/deactivate",
            post(api::platform::deactivate_alarm),
        )
        .route("/api/v5/audit", get(api::platform::list_audit))
        .route(
            "/api/v5/slow_subscriptions",
            get(api::platform::list_slow_subscriptions)
                .delete(api::platform::clear_slow_subscriptions),
        )
        .route(
            "/api/v5/slow_subscriptions/settings",
            get(api::platform::get_slow_sub_settings).put(api::platform::update_slow_sub_settings),
        )
        .route(
            "/api/v5/topic_metrics",
            get(api::platform::list_topic_metrics).post(api::platform::create_topic_metric),
        )
        .route(
            "/api/v5/topic_metrics/{*topic}",
            get(api::platform::get_topic_metric)
                .put(api::platform::reset_topic_metric)
                .delete(api::platform::delete_topic_metric),
        )
        .route(
            "/api/v5/auto_subscribe",
            get(api::platform::list_auto_subscribe)
                .post(api::platform::add_auto_subscribe)
                .put(api::platform::replace_auto_subscribe),
        )
        .route(
            "/api/v5/auto_subscribe/{*topic}",
            delete(api::platform::delete_auto_subscribe),
        )
        .route(
            "/api/v5/topic_rewrite",
            get(api::platform::list_topic_rewrite)
                .post(api::platform::add_topic_rewrite)
                .put(api::platform::replace_topic_rewrite),
        )
        .route(
            "/api/v5/topic_rewrite/{index}",
            delete(api::platform::delete_topic_rewrite),
        )
        .route(
            "/api/v5/trace",
            get(api::platform::list_traces).post(api::platform::create_trace),
        )
        .route("/api/v5/trace/{name}/stop", put(api::platform::stop_trace))
        .route(
            "/api/v5/trace/{name}/log",
            get(api::platform::get_trace_log),
        )
        .route("/api/v5/trace/{name}", delete(api::platform::delete_trace))
        .route("/api/v5/data/export", post(api::backup::export_backup))
        .route(
            "/api/v5/data/import",
            post(api::backup::import_backup)
                .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route(
            "/api/v5/configs",
            get(api::configs::get_configs).put(api::configs::update_configs),
        )
        .route(
            "/api/v5/configs/cluster/{key}",
            delete(api::configs::delete_cluster_config_key),
        )
}

fn extension_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route(
            "/api/v5/bridges",
            get(api::extensions::list_bridges).post(api::extensions::create_bridge),
        )
        .route(
            "/api/v5/bridges/{id}",
            get(api::extensions::get_bridge)
                .put(api::extensions::update_bridge)
                .delete(api::extensions::delete_bridge),
        )
        .route("/api/v5/gateways", get(api::extensions::list_gateways))
        .route(
            "/api/v5/gateways/{name}",
            get(api::extensions::get_gateway).put(api::extensions::update_gateway),
        )
        .route(
            "/api/v5/gateways/{name}/clients",
            get(api::extensions::list_gateway_clients),
        )
        .route(
            "/api/v5/gateways/{name}/enable",
            post(api::extensions::enable_gateway),
        )
        .route(
            "/api/v5/gateways/{name}/disable",
            post(api::extensions::disable_gateway),
        )
        .route(
            "/api/v5/schemas",
            get(api::extensions::list_schemas).post(api::extensions::create_schema),
        )
        .route(
            "/api/v5/schemas/validate",
            post(api::extensions::validate_schema),
        )
        .route(
            "/api/v5/schemas/{name}",
            get(api::extensions::get_schema).delete(api::extensions::delete_schema),
        )
        .route(
            "/api/v5/exhook",
            get(api::extensions::list_exhooks).post(api::extensions::create_exhook),
        )
        .route(
            "/api/v5/exhook/{name}",
            get(api::extensions::get_exhook)
                .put(api::extensions::update_exhook)
                .delete(api::extensions::delete_exhook),
        )
        .route(
            "/api/v5/exhook/{name}/hooks",
            get(api::extensions::list_exhook_hooks),
        )
        .route(
            "/api/v5/exhook/{name}/move",
            post(api::extensions::move_exhook),
        )
}

fn enterprise_cluster_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route(
            "/api/v5/cluster/links",
            get(api::enterprise_cluster::list_cluster_links)
                .post(api::enterprise_cluster::create_cluster_link),
        )
        .route(
            "/api/v5/cluster/links/{name}",
            get(api::enterprise_cluster::get_cluster_link)
                .put(api::enterprise_cluster::update_cluster_link)
                .delete(api::enterprise_cluster::delete_cluster_link),
        )
        .route(
            "/api/v5/cluster/links/{name}/metrics",
            get(api::enterprise_cluster::get_cluster_link_metrics),
        )
        .route(
            "/api/v5/load_rebalance/status",
            get(api::enterprise_cluster::get_rebalance_status),
        )
        .route(
            "/api/v5/load_rebalance/start",
            post(api::enterprise_cluster::start_rebalance),
        )
        .route(
            "/api/v5/load_rebalance/stop",
            post(api::enterprise_cluster::stop_rebalance),
        )
        .route(
            "/api/v5/rebalance",
            get(api::enterprise_cluster::get_rebalance_status),
        )
        .route(
            "/api/v5/rebalance/start",
            post(api::enterprise_cluster::start_rebalance),
        )
        .route(
            "/api/v5/rebalance/stop",
            post(api::enterprise_cluster::stop_rebalance),
        )
        .route(
            "/api/v5/cluster/raft/voters",
            post(api::enterprise_cluster::add_raft_voter),
        )
        .route(
            "/api/v5/cluster/raft/voters/{node_id}",
            delete(api::enterprise_cluster::remove_raft_voter),
        )
}

fn enterprise_ops_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route(
            "/api/v5/namespaces",
            get(api::enterprise_ops::list_namespaces).post(api::enterprise_ops::create_namespace),
        )
        .route(
            "/api/v5/namespaces/{name}",
            get(api::enterprise_ops::get_namespace)
                .put(api::enterprise_ops::update_namespace)
                .delete(api::enterprise_ops::delete_namespace),
        )
        .route(
            "/api/v5/namespaces/{name}/metrics",
            get(api::enterprise_ops::get_namespace_metrics),
        )
        .route(
            "/api/v5/plugins",
            get(api::enterprise_ops::list_plugins).post(api::enterprise_ops::install_plugin),
        )
        .route(
            "/api/v5/plugins/vm",
            post(api::enterprise_ops::install_vm_plugin),
        )
        .route(
            "/api/v5/plugins/{name}",
            get(api::enterprise_ops::get_plugin).delete(api::enterprise_ops::uninstall_plugin),
        )
        .route(
            "/api/v5/plugins/{name}/start",
            put(api::enterprise_ops::start_plugin),
        )
        .route(
            "/api/v5/plugins/{name}/stop",
            put(api::enterprise_ops::stop_plugin),
        )
        .route(
            "/api/v5/plugins/{name}/reload",
            put(api::enterprise_ops::reload_plugin),
        )
        .route(
            "/api/v5/telemetry/otel",
            get(api::enterprise_telemetry::get_otel_status)
                .put(api::enterprise_telemetry::update_otel_config),
        )
        .route(
            "/api/v5/otel",
            get(api::enterprise_telemetry::get_otel_status)
                .put(api::enterprise_telemetry::update_otel_config),
        )
        .route(
            "/api/v5/file_transfer",
            get(api::enterprise_telemetry::get_file_transfer_stats),
        )
        .route(
            "/api/v5/revocation/crl/reload",
            post(api::enterprise_telemetry::reload_crl),
        )
}

fn connector_resource_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route(
            "/api/v5/connectors",
            get(api::connectors::list_connectors).post(api::connectors::create_connector),
        )
        .route(
            "/api/v5/connectors/{name}",
            get(api::connectors::get_connector)
                .put(api::connectors::update_connector)
                .delete(api::connectors::delete_connector),
        )
        .route(
            "/api/v5/connectors/{name}/probe",
            post(api::connectors::probe_connector),
        )
        .route(
            "/api/v5/actions",
            get(api::connectors::list_actions).post(api::connectors::create_action),
        )
        .route(
            "/api/v5/actions/{name}",
            get(api::connectors::get_action)
                .put(api::connectors::update_action)
                .delete(api::connectors::delete_action),
        )
        .route(
            "/api/v5/sources",
            get(api::connectors::list_sources).post(api::connectors::create_source),
        )
        .route(
            "/api/v5/sources/{name}",
            get(api::connectors::get_source)
                .put(api::connectors::update_source)
                .delete(api::connectors::delete_source),
        )
}

fn mq_stream_routes() -> Router<Arc<MgmtState>> {
    Router::new()
        .route(
            "/api/v5/queues",
            get(api::mq_streams::list_queues).post(api::mq_streams::create_queue),
        )
        .route(
            "/api/v5/queues/{name}",
            get(api::mq_streams::get_queue)
                .put(api::mq_streams::update_queue)
                .delete(api::mq_streams::delete_queue),
        )
        .route(
            "/api/v5/queues/{name}/dlq",
            get(api::mq_streams::list_queue_dlq),
        )
        .route(
            "/api/v5/streams",
            get(api::mq_streams::list_streams).post(api::mq_streams::create_stream),
        )
        .route(
            "/api/v5/streams/{name}",
            get(api::mq_streams::get_stream)
                .put(api::mq_streams::update_stream)
                .delete(api::mq_streams::delete_stream),
        )
        .route(
            "/api/v5/streams/{name}/replay",
            get(api::mq_streams::replay_stream),
        )
        .route(
            "/api/v5/streams/{name}/groups/{group}/offset",
            get(api::mq_streams::get_stream_group_offset)
                .put(api::mq_streams::commit_stream_group_offset),
        )
}
