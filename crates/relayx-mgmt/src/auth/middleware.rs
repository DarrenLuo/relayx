//! Axum authentication & RBAC enforcement middleware for `/api/v5/*`.

use super::{cookie, AuthPrincipal, MgmtAuthManager};
use crate::rbac::RbacRole;
use crate::state::{AuditContext, MgmtState, CURRENT_AUDIT_CTX};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::extract::State;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::net::SocketAddr;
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
        || path == "/api/v5/session"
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

impl MgmtAuthManager {
    pub(crate) fn authenticate_request(&self, headers: &HeaderMap) -> Option<AuthPrincipal> {
        if let Some(header) = headers.get(header::AUTHORIZATION) {
            return self.authenticate_header(header.to_str().ok()?);
        }
        self.verify_jwt(cookie::token(headers)?)
    }
}

/// Axum middleware enforcing JWT / OIDC SSO / scoped API Key auth & fine-grained RBAC on `/api/v5/*`.
pub async fn auth_middleware(
    State(state): State<Arc<MgmtState>>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let public = is_public_path(path);
    let headers = req.headers();
    // Logout consumes both credentials. Other routes prefer explicit Authorization.
    if matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) && (path == "/api/v5/logout" || (!public && !headers.contains_key(header::AUTHORIZATION)))
        && cookie::token(headers).is_some()
        && !cookie::same_origin(headers)
    {
        return crate::api::api_error(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "Cross-origin session request denied",
        )
        .into_response();
    }
    let principal = state.auth.authenticate_request(headers);
    if !public {
        match &principal {
            Some(p)
                if !state
                    .rbac
                    .allows_request(&p.rbac_role, &p.permissions, req.method(), path) =>
            {
                return forbidden_response(&p.rbac_role, req.method(), path)
            }
            None if state.auth.is_enforced() => return unauthorized_response(),
            _ => {}
        }
    }
    let actor = match principal {
        Some(principal) => {
            req.extensions_mut().insert(principal.clone());
            principal.identity
        }
        None => "anonymous".to_owned(),
    };
    let source_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|addr| addr.0.ip().to_string());
    CURRENT_AUDIT_CTX
        .scope(AuditContext { actor, source_ip }, next.run(req))
        .await
}
