//! EMQX v5 Compatible HTTP Management REST API (`/api/v5/*`), Kubernetes Health/Readiness Probes
//! (`/healthz`, `/readyz`), Embedded Web Dashboard (`GET /`), Scoped JWT / OIDC / SAML 2.0 / LDAP
//! SSO & API Key Auth Middleware, Backup/Restore (`/api/v5/data/export|import`), and Prometheus `/metrics`.

pub mod api;
pub mod auth;
pub mod dashboard;
pub mod rbac;
mod routes;
mod routes_ext;
pub mod sso;
pub mod state;

pub use auth::{ApiKeyRole, MgmtAuthConfig};
pub use rbac::{AccessLevel, RbacError, RbacPolicy, RbacRole, RbacRule, ResourceDomain};
pub use sso::{
    LdapIdentity, LdapLoginReq, LdapSsoConfig, LdapSsoConfigView, LdapSsoError, LdapSsoManager,
    OidcCallbackReq, OidcError, OidcIdentity, OidcLoginStart, OidcSsoConfig, OidcSsoConfigView,
    OidcSsoManager, SamlAcsReq, SamlError, SamlIdentity, SamlLoginStart, SamlSsoConfig,
    SamlSsoConfigView, SamlSsoManager,
};
pub use state::{MetricsHistoryPoint, MgmtState, MonitorRates, MAX_METRICS_HISTORY_POINTS};

use axum::middleware;
use axum::Router;
use relayx_core::Broker;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Sorted capabilities compiled into the broker and management API.
pub fn compiled_features() -> Vec<&'static str> {
    let mut features = relayx_core::compiled_features();
    features.extend_from_slice(relayx_storage::compiled_features());
    features.extend_from_slice(relayx_cluster::compiled_features());
    #[cfg(feature = "sso")]
    features.push("sso");
    features.sort_unstable();
    features.dedup();
    features
}

/// Build profile determined by the effective Cargo feature set.
pub fn compiled_profile() -> &'static str {
    match compiled_features().as_slice() {
        [] => "lean-edge",
        ["bridges", "grpc", "ocpp", "otel", "quic", "schemas", "security-backends", "sso", "wasm"] => {
            "full"
        }
        _ => "custom",
    }
}

/// Build the full EMQX v5 Management API + Embedded Dashboard router using default (non-breaking) auth config.
pub fn build_router(broker: Arc<Broker>) -> Router {
    let state = MgmtState::new(broker, MgmtAuthConfig::default());
    build_router_with_state(state)
}

/// Build the full EMQX v5 Management API + Embedded Dashboard router with explicit `MgmtState`.
pub fn build_router_with_state(state: Arc<MgmtState>) -> Router {
    routes::assemble_routes()
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::auth_middleware,
        ))
        .with_state(state)
}

/// Serve the EMQX v5 Management API, Probes, Embedded Dashboard UI, and Prometheus `/metrics`.
pub async fn serve_mgmt(
    broker: Arc<Broker>,
    addr: &str,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<SocketAddr> {
    serve_mgmt_with_config(
        broker,
        MgmtAuthConfig::from_env_checked()?,
        addr,
        shutdown_rx,
    )
    .await
}

/// Serve the Management API with explicit `MgmtAuthConfig` (e.g. enforcing JWT / scoped API Key auth).
pub async fn serve_mgmt_with_config(
    broker: Arc<Broker>,
    auth_cfg: MgmtAuthConfig,
    addr: &str,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<SocketAddr> {
    let state = MgmtState::new(broker, auth_cfg);
    serve_mgmt_with_state(state, addr, shutdown_rx).await
}

/// Serve the Management API with a caller-owned `Arc<MgmtState>` (useful for testing `/readyz` draining).
pub async fn serve_mgmt_with_state(
    state: Arc<MgmtState>,
    addr: &str,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    if !local_addr.ip().is_loopback() && !state.auth.is_enforced() {
        if std::env::var("RELAYX_ALLOW_INSECURE_MGMT").as_deref() != Ok("1") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("Refusing unauthenticated management access on {local_addr}. Bind to loopback, set RELAYX_DASHBOARD_AUTH=1, or explicitly set RELAYX_ALLOW_INSECURE_MGMT=1 for development."),
            ));
        }
        tracing::warn!(%local_addr, "Unauthenticated management access enabled for development");
    }
    let state_shutdown = Arc::clone(&state);
    let state_hist = Arc::clone(&state);
    let mut hist_shutdown_rx = shutdown_rx.clone();
    let app = build_router_with_state(state);
    tracing::info!(
        "EMQX v5 Management API, Probes, Web Dashboard & Prometheus listening on http://{}",
        local_addr
    );

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip the immediate first tick because `MgmtState::new` already seeded the boot sample.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if *hist_shutdown_rx.borrow() {
                        break;
                    }
                    state_hist.record_history_sample();
                }
                changed = hist_shutdown_rx.changed() => {
                    if changed.is_err() || *hist_shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
            state_shutdown.set_draining(true);
        })
        .await;
    });

    Ok(local_addr)
}
