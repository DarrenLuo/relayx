//! Axum authentication & RBAC enforcement middleware for `/api/v5/*`.

use crate::rbac::RbacRole;
use crate::state::MgmtState;
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::sync::Arc;

fn is_public_path(path: &str) -> bool {
    path == "/"
        || path == "/index.html"
        || path == "/dashboard"
        || path.starts_with("/assets/")
        || path == "/healthz"
        || path == "/readyz"
        || path == "/status"
        || path == "/stats"
        || path == "/metrics"
        || path == "/api/v5/login"
        || path == "/api/v5/login/api_key"
        || path == "/api/v5/logout"
        || path == "/api/v5/sso/exchange"
        || path == "/api/v5/sso/oidc/login"
        || path == "/api/v5/sso/oidc/callback"
        || path == "/api/v5/sso/saml/metadata"
        || path == "/api/v5/sso/saml/login"
        || path == "/api/v5/sso/saml/acs"
        || path == "/api/v5/sso/ldap/login"
        || path == "/api/v5/status"
        || path == "/api/v5/prometheus/stats"
        || !path.starts_with("/api/v5")
}

fn forbidden_response(role: &RbacRole, method: &Method, path: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "code": "FORBIDDEN",
            "message": format!(
                "Role '{}' is not permitted to perform {} {}",
                role.as_str(),
                method,
                path
            )
        })),
    )
        .into_response()
}

fn unauthorized_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "code": "UNAUTHORIZED",
            "message": "Valid Bearer JWT or Basic API Key credentials required"
        })),
    )
        .into_response()
}

/// Axum middleware enforcing JWT / OIDC SSO / scoped API Key auth & fine-grained RBAC on `/api/v5/*`.
pub async fn auth_middleware(
    State(state): State<Arc<MgmtState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if is_public_path(path) {
        return next.run(req).await;
    }

    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    if !state.auth.is_enforced() {
        // Non-breaking default: unauthenticated callers pass, but if a caller explicitly presents
        // a valid credential, enforce its fine-grained RBAC scope.
        if let Some(hdr) = auth_header {
            if let Some(principal) = state.auth.authenticate_header(&hdr) {
                if !state.rbac.allows_request(
                    &principal.rbac_role,
                    &principal.permissions,
                    req.method(),
                    path,
                ) {
                    return forbidden_response(&principal.rbac_role, req.method(), path);
                }
            }
        }
        return next.run(req).await;
    }

    let Some(principal) = auth_header
        .as_deref()
        .and_then(|h| state.auth.authenticate_header(h))
    else {
        return unauthorized_response();
    };

    if !state.rbac.allows_request(
        &principal.rbac_role,
        &principal.permissions,
        req.method(),
        path,
    ) {
        return forbidden_response(&principal.rbac_role, req.method(), path);
    }

    next.run(req).await
}
