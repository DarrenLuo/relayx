//! Phase 4 Enterprise Governance REST handlers:
//! - Multi-Tenant Hard Namespaces (`/api/v5/namespaces`)
//! - Safe In-Process Sandboxed Plugins (`/api/v5/plugins`).

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_exhook::{
    PluginError, PluginManifest, SandboxScript, SandboxedScriptPlugin, WasmProgram,
};
use relayx_security::{NamespaceConfig, NamespaceMetricsView};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Multi-Tenant Namespaces (`/api/v5/namespaces`)
// ---------------------------------------------------------------------------

fn namespace_to_json(cfg: NamespaceConfig, metrics: Option<NamespaceMetricsView>) -> Value {
    let m = metrics.unwrap_or(NamespaceMetricsView {
        name: cfg.name.clone(),
        enabled: cfg.enabled,
        mountpoint_prefix: cfg.effective_mountpoint(),
        active_sessions: 0,
        max_sessions: cfg.max_sessions,
        messages_in: 0,
        messages_out: 0,
        quota_rejected: 0,
        rate_limited: 0,
    });
    json!({
        "name": cfg.name,
        "enabled": cfg.enabled,
        "mountpoint_prefix": m.mountpoint_prefix,
        "max_sessions": cfg.max_sessions,
        "max_messages_per_sec": cfg.max_messages_per_sec,
        "max_bytes_per_sec": cfg.max_bytes_per_sec,
        "allow_anonymous": cfg.allow_anonymous,
        "active_sessions": m.active_sessions,
        "messages_in": m.messages_in,
        "messages_out": m.messages_out,
        "quota_rejected": m.quota_rejected,
        "rate_limited": m.rate_limited,
    })
}

/// `GET /api/v5/namespaces`: list all multi-tenant namespaces with live quota & traffic metrics.
pub async fn list_namespaces(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let mgr = &state.broker.security.namespaces;
    let items: Vec<Value> = mgr
        .list()
        .into_iter()
        .map(|cfg| {
            let metrics = mgr.metrics(&cfg.name);
            namespace_to_json(cfg, metrics)
        })
        .collect();
    Json(paginated_json(items, p.page, p.limit))
}

/// `GET /api/v5/namespaces/{name}`: fetch a single namespace configuration & live metrics.
pub async fn get_namespace(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let mgr = &state.broker.security.namespaces;
    match mgr.get(&name) {
        Some(cfg) => (
            StatusCode::OK,
            Json(namespace_to_json(cfg, mgr.metrics(&name))),
        ),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Namespace '{}' not found", name),
        ),
    }
}

/// `POST /api/v5/namespaces`: create or update a multi-tenant namespace.
pub async fn create_namespace(
    State(state): State<Arc<MgmtState>>,
    Json(cfg): Json<NamespaceConfig>,
) -> impl IntoResponse {
    let name = cfg.name.clone();
    let mgr = &state.broker.security.namespaces;
    match mgr.upsert(cfg.clone()) {
        Ok(()) => {
            state.record_audit("namespace.upsert", &name, "ok", json!({}));
            (
                StatusCode::CREATED,
                Json(namespace_to_json(cfg, mgr.metrics(&name))),
            )
        }
        Err(err) => api_error(StatusCode::BAD_REQUEST, "BAD_NAMESPACE", err.to_string()),
    }
}

/// `PUT /api/v5/namespaces/{name}`: upsert a multi-tenant namespace by path name.
pub async fn update_namespace(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(mut cfg): Json<NamespaceConfig>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    cfg.name = name.clone();
    let mgr = &state.broker.security.namespaces;
    match mgr.upsert(cfg.clone()) {
        Ok(()) => {
            state.record_audit("namespace.update", &name, "ok", json!({}));
            (
                StatusCode::OK,
                Json(namespace_to_json(cfg, mgr.metrics(&name))),
            )
        }
        Err(err) => api_error(StatusCode::BAD_REQUEST, "BAD_NAMESPACE", err.to_string()),
    }
}

/// `DELETE /api/v5/namespaces/{name}`: remove a multi-tenant namespace.
pub async fn delete_namespace(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    if state.broker.security.namespaces.remove(&name) {
        state.record_audit("namespace.delete", &name, "ok", json!({}));
        (StatusCode::NO_CONTENT, Json(json!({})))
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Namespace '{}' not found", name),
        )
    }
}

/// `GET /api/v5/namespaces/{name}/metrics`: fetch live isolation counters for a single namespace.
pub async fn get_namespace_metrics(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.security.namespaces.metrics(&name) {
        Some(m) => (StatusCode::OK, Json(json!(m))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Namespace '{}' not found", name),
        ),
    }
}

// ---------------------------------------------------------------------------
// Safe In-Process Sandboxed Plugins (`/api/v5/plugins`)
// ---------------------------------------------------------------------------

/// Request body for `POST /api/v5/plugins` (install a fuel-metered sandboxed script plugin).
#[derive(Debug, Deserialize)]
pub struct InstallPluginReq {
    /// Plugin metadata manifest (`name`, `version`, `hooks`, `priority`, `max_fuel`).
    pub manifest: PluginManifest,
    /// Declarative sandboxed rule script evaluated on intercepted hooks.
    pub script: SandboxScript,
    /// When `true`, immediately start the plugin after installation.
    #[serde(default)]
    pub auto_start: bool,
}

/// Request body for `POST /api/v5/plugins/vm` (install a stateful fuel-metered WebAssembly plugin).
///
/// Supply either WebAssembly text/base64 `.wasm` `source` or a structured [`WasmProgram`] `program`.
#[derive(Debug, Deserialize)]
pub struct InstallVmPluginReq {
    /// Plugin metadata manifest (`name`, `version`, `hooks`, `priority`, `max_fuel`).
    pub manifest: PluginManifest,
    /// Optional WebAssembly Text (`.wat`) or base64-encoded `.wasm` binary source.
    #[serde(default)]
    pub source: Option<String>,
    /// Optional structured WebAssembly program payload (`WasmProgram`).
    #[serde(default)]
    pub program: Option<WasmProgram>,
    /// When `true`, immediately start the plugin after installation.
    #[serde(default)]
    pub auto_start: bool,
}

/// Request body for `PUT /api/v5/plugins/{name}/reload`.
///
/// Supply exactly one of `script` (sandboxed declarative rules), `source` (`.wat` or base64 `.wasm`),
/// or `program` (structured [`WasmProgram`]).
#[derive(Debug, Deserialize)]
pub struct ReloadPluginReq {
    /// Replacement plugin metadata manifest.
    pub manifest: PluginManifest,
    /// Optional replacement sandboxed script program.
    #[serde(default)]
    pub script: Option<SandboxScript>,
    /// Optional replacement WebAssembly Text (`.wat`) or base64-encoded `.wasm` source string.
    #[serde(default)]
    pub source: Option<String>,
    /// Optional replacement structured WebAssembly program payload.
    #[serde(default)]
    pub program: Option<WasmProgram>,
}

fn map_plugin_error(err: PluginError) -> (StatusCode, Json<Value>) {
    match err {
        PluginError::NotFound(_) => api_error(StatusCode::NOT_FOUND, "NOT_FOUND", err.to_string()),
        PluginError::AlreadyInstalled(_)
        | PluginError::AlreadyRunning(_)
        | PluginError::NotRunning(_) => {
            api_error(StatusCode::CONFLICT, "CONFLICT", err.to_string())
        }
        PluginError::InvalidManifest(_) => {
            api_error(StatusCode::BAD_REQUEST, "BAD_PLUGIN", err.to_string())
        }
        PluginError::LifecycleFailed(_) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "PLUGIN_LIFECYCLE_FAILED",
            err.to_string(),
        ),
    }
}

/// `GET /api/v5/plugins`: list all installed plugins and their live execution metrics.
pub async fn list_plugins(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    Json(paginated_json(state.broker.plugins.list(), p.page, p.limit))
}

/// `GET /api/v5/plugins/{name}`: fetch status & metrics for a single installed plugin.
pub async fn get_plugin(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.plugins.get(&name) {
        Some(v) => (StatusCode::OK, Json(json!(v))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Plugin '{}' not found", name),
        ),
    }
}

/// `POST /api/v5/plugins`: install (and optionally start) a fuel-metered sandboxed script plugin.
pub async fn install_plugin(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<InstallPluginReq>,
) -> impl IntoResponse {
    let name = req.manifest.name.clone();
    let installed = match state
        .broker
        .plugins
        .install_script(req.manifest, req.script)
    {
        Ok(v) => v,
        Err(err) => return map_plugin_error(err),
    };
    let final_view = if req.auto_start {
        match state.broker.plugins.start(&name) {
            Ok(v) => v,
            Err(err) => {
                let _ = state.broker.plugins.uninstall(&name);
                return map_plugin_error(err);
            }
        }
    } else {
        installed
    };
    state.record_audit(
        "plugin.install",
        &name,
        "ok",
        json!({ "auto_start": req.auto_start }),
    );
    (StatusCode::CREATED, Json(json!(final_view)))
}

/// `POST /api/v5/plugins/vm`: compile (or validate) and install a stateful WebAssembly plugin.
pub async fn install_vm_plugin(
    State(state): State<Arc<MgmtState>>,
    Json(req): Json<InstallVmPluginReq>,
) -> impl IntoResponse {
    let name = req.manifest.name.clone();
    let installed = match (req.source, req.program) {
        (Some(source), None) => state
            .broker
            .plugins
            .install_wasm_source(req.manifest, &source),
        (None, Some(program)) => state.broker.plugins.install_wasm(req.manifest, program),
        (Some(_), Some(_)) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_PLUGIN",
                "specify either 'source' or 'program', not both",
            );
        }
        (None, None) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_PLUGIN",
                "either 'source' (.wat / base64 .wasm) or 'program' (WasmProgram) is required",
            );
        }
    };
    let installed = match installed {
        Ok(v) => v,
        Err(err) => return map_plugin_error(err),
    };
    let final_view = if req.auto_start {
        match state.broker.plugins.start(&name) {
            Ok(v) => v,
            Err(err) => {
                let _ = state.broker.plugins.uninstall(&name);
                return map_plugin_error(err);
            }
        }
    } else {
        installed
    };
    state.record_audit(
        "plugin.install_vm",
        &name,
        "ok",
        json!({ "auto_start": req.auto_start }),
    );
    (StatusCode::CREATED, Json(json!(final_view)))
}

/// `PUT /api/v5/plugins/{name}/start`: attach plugin hooks and transition to `running`.
pub async fn start_plugin(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.plugins.start(&name) {
        Ok(v) => {
            state.record_audit("plugin.start", &name, "ok", json!({}));
            (StatusCode::OK, Json(json!(v)))
        }
        Err(err) => map_plugin_error(err),
    }
}

/// `PUT /api/v5/plugins/{name}/stop`: detach plugin hooks and transition to `stopped`.
pub async fn stop_plugin(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.plugins.stop(&name) {
        Ok(v) => {
            state.record_audit("plugin.stop", &name, "ok", json!({}));
            (StatusCode::OK, Json(json!(v)))
        }
        Err(err) => map_plugin_error(err),
    }
}

/// `PUT /api/v5/plugins/{name}/reload`: atomically hot-reload a sandboxed script or WebAssembly plugin.
pub async fn reload_plugin(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(mut req): Json<ReloadPluginReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    if req.manifest.name.trim().is_empty() {
        req.manifest.name = name.clone();
    } else if req.manifest.name != name {
        return api_error(
            StatusCode::BAD_REQUEST,
            "BAD_PLUGIN",
            format!(
                "manifest name '{}' does not match path plugin '{}'",
                req.manifest.name, name
            ),
        );
    }
    let result = match (req.script, req.source, req.program) {
        (Some(script), None, None) => match SandboxedScriptPlugin::new(req.manifest, script) {
            Ok(p) => state.broker.plugins.reload(&name, Arc::new(p)),
            Err(err) => Err(err),
        },
        (None, Some(source), None) => state
            .broker
            .plugins
            .reload_wasm_source(req.manifest, &source),
        (None, None, Some(program)) => state.broker.plugins.reload_wasm(req.manifest, program),
        _ => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_PLUGIN",
                "specify exactly one of 'script', 'source', or 'program'",
            );
        }
    };
    match result {
        Ok(v) => {
            state.record_audit("plugin.reload", &name, "ok", json!({}));
            (StatusCode::OK, Json(json!(v)))
        }
        Err(err) => map_plugin_error(err),
    }
}

/// `DELETE /api/v5/plugins/{name}`: stop and uninstall a plugin.
pub async fn uninstall_plugin(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.plugins.uninstall(&name) {
        Ok(()) => {
            state.record_audit("plugin.uninstall", &name, "ok", json!({}));
            (StatusCode::NO_CONTENT, Json(json!({})))
        }
        Err(err) => map_plugin_error(err),
    }
}
