//! Enterprise OIDC, SAML 2.0, and Direct LDAP SSO configuration & login REST API handlers
//! (`/api/v5/sso/*`).

use crate::api::{api_error, session_response};
use crate::rbac::RbacRole;
use crate::sso::{
    LdapLoginReq, LdapSsoConfig, LdapSsoError, OidcCallbackReq, OidcError, OidcIdentity,
    OidcSsoConfig, SamlAcsReq, SamlError, SamlSsoConfig, SsoExchange,
};
use crate::state::MgmtState;
use axum::body::Bytes;
use axum::extract::{rejection::QueryRejection, FromRequest, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Form, Json};
use relayx_common::url::{percent_decode, percent_encode_segment};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

// ----------------------------------------------------------------------------
// OIDC SSO
// ----------------------------------------------------------------------------

/// `GET /api/v5/sso`: return redacted OIDC SSO configuration & pending login state count.
pub async fn get_sso_config(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    (StatusCode::OK, Json(json!(state.sso.config_view())))
}

/// `PUT /api/v5/sso`: update Enterprise OIDC SSO configuration.
pub async fn update_sso_config(
    State(state): State<Arc<MgmtState>>,
    Json(cfg): Json<OidcSsoConfig>,
) -> impl IntoResponse {
    let enabled = cfg.enabled;
    match state.sso.update_config(cfg) {
        Ok(view) => {
            state.record_audit("sso.update", "oidc", "ok", json!({ "enabled": enabled }));
            (StatusCode::OK, Json(json!(view)))
        }
        Err(err) => api_error(StatusCode::BAD_REQUEST, "BAD_SSO_CONFIG", err.to_string()),
    }
}

/// `GET /api/v5/sso/oidc/login`: initiate OIDC authorization flow (returns authorize URL + CSRF state).
pub async fn oidc_login(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    match state.sso.start_login() {
        Ok(started) => (StatusCode::OK, Json(json!(started))),
        Err(OidcError::Disabled) => api_error(
            StatusCode::BAD_REQUEST,
            "SSO_DISABLED",
            "OIDC SSO is not enabled",
        ),
        Err(err) => api_error(StatusCode::BAD_REQUEST, "SSO_CONFIG_ERROR", err.to_string()),
    }
}

#[derive(Deserialize)]
pub(crate) struct ExchangeRequest {
    code: String,
}

/// Redeem a browser handoff once, without requiring a prior dashboard session.
pub(crate) async fn exchange(
    State(state): State<Arc<MgmtState>>,
    headers: HeaderMap,
    Json(request): Json<ExchangeRequest>,
) -> Response {
    let Some((session, role)) = SsoExchange::consume(&state.auth, &request.code) else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "INVALID_SSO_CODE",
            "Invalid or expired sign-in code",
        )
        .into_response();
    };
    let Some(token) = state.auth.mint_sso_token(&session.username, role) else {
        return token_failure();
    };
    session_response(
        &headers,
        &token,
        json!({
            "username": session.username,
            "role": session.role,
            "provider": session.provider,
            "subject": session.subject,
            "version": env!("CARGO_PKG_VERSION"),
        }),
    )
}

fn login_error(message: &str) -> Response {
    let location = format!("/#login?sso_error={}", percent_encode_segment(message));
    Redirect::to(&location).into_response()
}

fn sso_login_response(
    state: &MgmtState,
    browser: bool,
    username: String,
    role: RbacRole,
    provider: &'static str,
    subject: String,
) -> Response {
    let role_name = role.as_str();
    let subject_field = if provider == "saml" {
        "name_id"
    } else {
        "subject"
    };
    let details = json!({ (subject_field): subject, "role": role_name });
    let response = if browser {
        let code =
            match SsoExchange::issue(&state.auth, username.clone(), role_name, provider, subject) {
                Ok(code) => code,
                Err(err) => {
                    tracing::error!(%err, "Failed to seal SSO exchange code");
                    return login_error("Unable to complete sign-in. Please try again.");
                }
            };
        let location = format!("/#sso-callback?code={code}&provider={provider}");
        (
            [(header::CACHE_CONTROL, "no-store")],
            Redirect::to(&location),
        )
            .into_response()
    } else {
        let Some(token) = state.auth.mint_sso_token(&username, role) else {
            return token_failure();
        };
        Json(json!({
            "token": token,
            "username": username,
            (subject_field): subject,
            "role": role_name,
            "provider": provider,
            "version": env!("CARGO_PKG_VERSION"),
        }))
        .into_response()
    };
    state.record_audit_as(
        &username,
        format!("sso.{provider}.login"),
        &username,
        "ok",
        details,
    );
    response
}

fn is_form_post(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|ct| ct.split(';').next())
        .is_some_and(|ct| {
            ct.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

// Wildcards alone indicate API clients. Honor an explicit JSON preference on form posts.
fn accepts_html(headers: &HeaderMap, prefer_json: bool) -> bool {
    let (mut html, mut json) = (0.0_f32, 0.0_f32);
    for header in headers.get_all(header::ACCEPT) {
        for item in header.to_str().unwrap_or_default().split(',') {
            let mut parts = item.split(';');
            let media = parts.next().unwrap_or_default().trim();
            let q = parts
                .find_map(|p| p.trim().strip_prefix("q="))
                .map_or(1.0, |q| q.parse::<f32>().unwrap_or_default());
            if media.eq_ignore_ascii_case("text/html") {
                html = html.max(q);
            } else if media.eq_ignore_ascii_case("application/json") {
                json = json.max(q);
            }
        }
    }
    html > 0.0 && (!prefer_json || html >= json)
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct OidcBrowserCallback {
    state: String,
    code: String,
    id_token: String,
    error: Option<String>,
}

fn record_oidc_denial(state: &MgmtState, reason: &str) {
    tracing::warn!(reason, "OIDC callback denied");
    state.record_audit(
        "sso.oidc.callback",
        "oidc",
        "denied",
        json!({ "error": reason }),
    );
}

// Only keep the provider's short error code, never error_description, codes or tokens.
fn provider_error(req: &OidcBrowserCallback) -> Option<OidcError> {
    let code = req.error.as_deref().filter(|e| !e.is_empty())?;
    let code: String = code
        .chars()
        .take(80)
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect();
    Some(OidcError::ExchangeFailed(format!("IdP error: {code}")))
}

/// The GET binding accepts authorization codes only, never ID tokens in the URL.
pub(crate) async fn oidc_redirect(
    State(state): State<Arc<MgmtState>>,
    query: Result<Query<OidcBrowserCallback>, QueryRejection>,
) -> Response {
    let verified = match query {
        Ok(Query(req)) => {
            if let Some(err) = provider_error(&req) {
                Err(err)
            } else if req.code.is_empty() || req.state.is_empty() || !req.id_token.is_empty() {
                Err(OidcError::ExchangeFailed(
                    "missing or invalid OIDC code or state".into(),
                ))
            } else {
                state.sso.verify_code(&req.state, &req.code).await
            }
        }
        Err(_) => Err(OidcError::ExchangeFailed("malformed OIDC query".into())),
    };
    finish_oidc(&state, true, verified)
}

/// Retain Axum's JSON extraction and rejection behavior for API clients.
pub(crate) async fn oidc_callback(
    State(state): State<Arc<MgmtState>>,
    request: Request,
) -> Response {
    if !is_form_post(request.headers()) {
        let Json(req) = match Json::<OidcCallbackReq>::from_request(request, &()).await {
            Ok(req) => req,
            Err(err) => {
                record_oidc_denial(&state, "invalid OIDC JSON request");
                return err.into_response();
            }
        };
        return finish_oidc(&state, false, state.sso.verify_callback(&req).await);
    }

    let browser = accepts_html(request.headers(), true);
    let req = Form::<OidcBrowserCallback>::from_request(request, &()).await;
    let verified = match req {
        Ok(Form(req)) => {
            if let Some(err) = provider_error(&req) {
                Err(err)
            } else if !req.id_token.is_empty() {
                state
                    .sso
                    .verify_callback(&OidcCallbackReq {
                        state: req.state,
                        id_token: req.id_token,
                    })
                    .await
            } else if !req.code.is_empty() {
                state.sso.verify_code(&req.state, &req.code).await
            } else {
                Err(OidcError::ExchangeFailed(
                    "missing OIDC code or id_token".into(),
                ))
            }
        }
        Err(_) => Err(OidcError::ExchangeFailed("malformed OIDC form".into())),
    };
    finish_oidc(&state, browser, verified)
}

fn finish_oidc(
    state: &MgmtState,
    browser: bool,
    verified: Result<OidcIdentity, OidcError>,
) -> Response {
    let identity = match verified {
        Ok(id) => id,
        Err(err) => {
            let message = err.to_string();
            match &err {
                OidcError::ExchangeFailed(reason) => record_oidc_denial(state, reason),
                _ => record_oidc_denial(state, &message),
            }
            if browser {
                return login_error("OIDC sign-in failed. Please try again.");
            }
            if err == OidcError::Disabled {
                return api_error(StatusCode::BAD_REQUEST, "SSO_DISABLED", message).into_response();
            }
            return api_error(StatusCode::UNAUTHORIZED, "SSO_AUTH_FAILED", message).into_response();
        }
    };

    sso_login_response(
        state,
        browser,
        identity.username,
        identity.role,
        "oidc",
        identity.subject,
    )
}

fn token_failure() -> Response {
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "TOKEN_SIGN_FAILED",
        "Failed to mint dashboard session JWT",
    )
    .into_response()
}

// ----------------------------------------------------------------------------
// SAML 2.0 SSO
// ----------------------------------------------------------------------------

/// `GET /api/v5/sso/saml`: return redacted SAML 2.0 SP SSO configuration.
pub async fn get_saml_config(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    (StatusCode::OK, Json(json!(state.saml.config_view())))
}

/// `PUT /api/v5/sso/saml`: validate and update Enterprise SAML 2.0 SSO configuration.
pub async fn update_saml_config(
    State(state): State<Arc<MgmtState>>,
    Json(cfg): Json<SamlSsoConfig>,
) -> impl IntoResponse {
    let enabled = cfg.enabled;
    match state.saml.update_config(cfg) {
        Ok(view) => {
            state.record_audit("sso.update", "saml", "ok", json!({ "enabled": enabled }));
            (StatusCode::OK, Json(json!(view)))
        }
        Err(err) => api_error(StatusCode::BAD_REQUEST, "BAD_SAML_CONFIG", err.to_string()),
    }
}

/// `GET /api/v5/sso/saml/metadata`: serve SAML 2.0 Service Provider metadata XML.
pub async fn saml_metadata(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    match state.saml.sp_metadata_xml() {
        Ok(xml) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "application/samlmetadata+xml; charset=utf-8",
            )],
            xml,
        )
            .into_response(),
        Err(err) => api_error(
            StatusCode::BAD_REQUEST,
            "SAML_CONFIG_ERROR",
            err.to_string(),
        )
        .into_response(),
    }
}

/// `GET /api/v5/sso/saml/login`: initiate SAML 2.0 HTTP-Redirect AuthnRequest login flow.
pub async fn saml_login(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    match state.saml.start_login() {
        Ok(started) => (StatusCode::OK, Json(json!(started))),
        Err(SamlError::Disabled) => api_error(
            StatusCode::BAD_REQUEST,
            "SAML_DISABLED",
            "SAML 2.0 SSO is not enabled",
        ),
        Err(err) => api_error(
            StatusCode::BAD_REQUEST,
            "SAML_CONFIG_ERROR",
            err.to_string(),
        ),
    }
}

/// `POST /api/v5/sso/saml/acs`: Assertion Consumer Service verifying SAMLResponse (JSON or HTTP-POST form)
/// and minting an RBAC-scoped Dashboard HS256 JWT.
pub(crate) async fn saml_acs(
    State(state): State<Arc<MgmtState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let browser = is_form_post(&headers) && accepts_html(&headers, true);
    let req = match parse_saml_acs_body(&headers, &body) {
        Ok(r) => r,
        Err(_) if browser => return login_error("Invalid SAML sign-in response."),
        Err(msg) => {
            return api_error(StatusCode::BAD_REQUEST, "BAD_SAML_REQUEST", msg).into_response()
        }
    };

    let identity = match state
        .saml
        .verify_acs_response(&req.saml_response, &req.relay_state)
    {
        Ok(id) => id,
        Err(SamlError::Disabled) if !browser => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "SAML_DISABLED",
                "SAML 2.0 SSO is not enabled",
            )
            .into_response();
        }
        Err(err) => {
            state.record_audit(
                "sso.saml.acs",
                "saml",
                "denied",
                json!({ "error": err.to_string() }),
            );
            if browser {
                return login_error("SAML sign-in failed. Please try again.");
            }
            return api_error(
                StatusCode::UNAUTHORIZED,
                "SAML_AUTH_FAILED",
                err.to_string(),
            )
            .into_response();
        }
    };

    sso_login_response(
        &state,
        browser,
        identity.username,
        identity.role,
        "saml",
        identity.name_id,
    )
}

fn parse_saml_acs_body(headers: &HeaderMap, body: &Bytes) -> Result<SamlAcsReq, String> {
    if is_form_post(headers) {
        let text = std::str::from_utf8(body).map_err(|_| "form body must be UTF-8".to_string())?;
        let mut saml_response = None;
        let mut relay_state = None;
        for pair in text.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let decoded_v =
                percent_decode(&v.replace('+', " ")).unwrap_or_else(|_| v.replace('+', " "));
            match k {
                "SAMLResponse" | "saml_response" => saml_response = Some(decoded_v),
                "RelayState" | "relay_state" => relay_state = Some(decoded_v),
                _ => {}
            }
        }
        Ok(SamlAcsReq {
            saml_response: saml_response
                .ok_or_else(|| "missing SAMLResponse form field".to_string())?,
            relay_state: relay_state.ok_or_else(|| "missing RelayState form field".to_string())?,
        })
    } else {
        serde_json::from_slice::<SamlAcsReq>(body)
            .map_err(|e| format!("invalid SAML ACS JSON payload: {e}"))
    }
}

// ----------------------------------------------------------------------------
// Direct LDAP v3 SSO
// ----------------------------------------------------------------------------

/// `GET /api/v5/sso/ldap`: return redacted Direct LDAP SSO configuration.
pub async fn get_ldap_sso_config(State(state): State<Arc<MgmtState>>) -> impl IntoResponse {
    (StatusCode::OK, Json(json!(state.ldap_sso.config_view())))
}

/// `PUT /api/v5/sso/ldap`: validate and update Direct LDAP Dashboard SSO configuration.
pub async fn update_ldap_sso_config(
    State(state): State<Arc<MgmtState>>,
    Json(cfg): Json<LdapSsoConfig>,
) -> impl IntoResponse {
    let enabled = cfg.enabled;
    match state.ldap_sso.update_config(cfg) {
        Ok(view) => {
            state.record_audit("sso.update", "ldap", "ok", json!({ "enabled": enabled }));
            (StatusCode::OK, Json(json!(view)))
        }
        Err(err) => api_error(
            StatusCode::BAD_REQUEST,
            "BAD_LDAP_SSO_CONFIG",
            err.to_string(),
        ),
    }
}

/// `POST /api/v5/sso/ldap/login`: authenticate Dashboard credentials via LDAP v3 search + bind
/// and mint an RBAC-scoped Dashboard HS256 JWT.
pub async fn ldap_sso_login(
    State(state): State<Arc<MgmtState>>,
    headers: HeaderMap,
    Json(req): Json<LdapLoginReq>,
) -> Response {
    if req.username.len() > 256 {
        let username = crate::api::bounded_str(&req.username, 256);
        state.record_audit_as(username, "sso.ldap.login", username, "denied", json!({}));
        return api_error(
            StatusCode::UNAUTHORIZED,
            "INVALID_CREDENTIALS",
            "Invalid LDAP username or password",
        )
        .into_response();
    }
    let identity = match state
        .ldap_sso
        .authenticate(&req.username, &req.password)
        .await
    {
        Ok(id) => id,
        Err(LdapSsoError::Disabled) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "LDAP_SSO_DISABLED",
                "LDAP SSO is not enabled",
            )
            .into_response();
        }
        Err(LdapSsoError::InvalidCredentials) => {
            state.record_audit_as(
                &req.username,
                "sso.ldap.login",
                &req.username,
                "denied",
                json!({}),
            );
            return api_error(
                StatusCode::UNAUTHORIZED,
                "INVALID_CREDENTIALS",
                "Invalid LDAP username or password",
            )
            .into_response();
        }
        Err(LdapSsoError::Timeout) => {
            return api_error(
                StatusCode::GATEWAY_TIMEOUT,
                "LDAP_TIMEOUT",
                "LDAP authentication server timed out",
            )
            .into_response();
        }
        Err(err) => {
            state.record_audit_as(
                &req.username,
                "sso.ldap.login",
                &req.username,
                "error",
                json!({ "error": err.to_string() }),
            );
            return api_error(StatusCode::BAD_GATEWAY, "LDAP_ERROR", err.to_string())
                .into_response();
        }
    };

    let Some(token) = state
        .auth
        .mint_sso_token(&identity.username, identity.role.clone())
    else {
        return token_failure();
    };

    let role_name = identity.role.as_str();
    state.record_audit_as(
        &identity.username,
        "sso.ldap.login",
        &identity.username,
        "ok",
        json!({ "dn": identity.dn, "role": role_name }),
    );
    session_response(
        &headers,
        &token,
        json!({
            "token": token,
            "username": identity.username,
            "dn": identity.dn,
            "groups": identity.groups,
            "role": role_name,
            "provider": "ldap",
            "version": env!("CARGO_PKG_VERSION"),
        }),
    )
}
