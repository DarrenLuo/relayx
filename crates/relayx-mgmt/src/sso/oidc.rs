//! OIDC SSO configuration, CSRF state store, and HS256/RS256 ID Token verification.

use super::token::{extract_identity, validate_oidc_claims, verify_id_token};
use crate::auth::MgmtAuthManager;
use crate::rbac::RbacRole;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use dashmap::DashMap;
use parking_lot::RwLock;
use relayx_common::time::now_epoch_secs;
use relayx_common::token::{open_ephemeral_token, seal_ephemeral_token};
use relayx_common::url::{percent_encode_segment, validate_optional_http_url as validate_url};
use relayx_security::jwks::{JwksCache, JwksConfig, RsaPublicKey};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;

const DEFAULT_STATE_TTL_SECS: u64 = 300;
const DEFAULT_MAX_PENDING_STATES: usize = 4096;
const STATE_DOMAIN: &str = "relayx:sso:oidc_state:v1";
const STATE_AAD: &[u8] = b"sso:oidc_state";

/// Typed errors emitted by the OIDC SSO flow.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum OidcError {
    /// OIDC SSO is disabled in configuration.
    #[error("OIDC SSO is not enabled")]
    Disabled,
    /// Configuration lacks required OIDC settings (issuer, client_id, or verification key).
    #[error("OIDC SSO misconfigured: {0}")]
    Misconfigured(String),
    /// CSRF `state` token missing, unknown, already consumed, or expired.
    #[error("invalid or expired OIDC state parameter")]
    InvalidState,
    /// ID Token structure, algorithm, signature, or claim verification failed.
    #[error("invalid OIDC id_token: {0}")]
    InvalidToken(String),
    /// The provider could not supply an ID token. Do not echo provider payloads or URLs.
    #[error("OIDC authorization code exchange failed")]
    ExchangeFailed(String),
}

/// Configuration for Enterprise OIDC Single Sign-On (`/api/v5/sso`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OidcSsoConfig {
    /// Whether OIDC SSO login is enabled.
    pub enabled: bool,
    /// Expected OIDC token issuer (`iss` claim), e.g. `https://idp.example.com`.
    pub issuer: String,
    /// OAuth2 / OIDC client identifier (`client_id` & default expected `aud`).
    pub client_id: String,
    /// Optional explicit authorization endpoint (defaults to `{issuer}/authorize`).
    pub authorization_endpoint: Option<String>,
    /// Explicit endpoint used to redeem browser authorization codes.
    #[serde(default)]
    pub token_endpoint: Option<String>,
    /// Optional OAuth client credential, never returned in the configuration view.
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Remote JWKS endpoint for RS256 ID Token signature verification.
    pub jwks_endpoint: Option<String>,
    /// Optional HS256 shared secret for symmetric OIDC / test IdP verification.
    pub hs256_secret: Option<String>,
    /// Redirect URI registered with the OIDC Identity Provider.
    pub redirect_uri: String,
    /// Space-delimited OAuth2 scopes requested on login (default `"openid profile email"`).
    pub scopes: String,
    /// Claim key inside the ID Token containing role name(s) (default `"role"`).
    pub role_claim: String,
    /// Fallback RBAC role when `role_claim` is absent or unrecognized (default `"viewer"`).
    pub default_role: String,
    /// Additional accepted `aud` claim values alongside `client_id`.
    pub allowed_audiences: Vec<String>,
    /// CSRF `state` token validity window in seconds (default 300s).
    pub state_ttl_secs: u64,
    /// Maximum concurrent pending login states before oldest/expired entries are evicted.
    pub max_pending_states: usize,
}

impl std::fmt::Debug for OidcSsoConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcSsoConfig")
            .field("enabled", &self.enabled)
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .field("has_hs256_secret", &self.hs256_secret.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for OidcSsoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: String::new(),
            client_id: String::new(),
            authorization_endpoint: None,
            token_endpoint: None,
            client_secret: None,
            jwks_endpoint: None,
            hs256_secret: None,
            redirect_uri: "http://127.0.0.1:18083/api/v5/sso/oidc/callback".to_string(),
            scopes: "openid profile email".to_string(),
            role_claim: "role".to_string(),
            default_role: "viewer".to_string(),
            allowed_audiences: Vec::new(),
            state_ttl_secs: DEFAULT_STATE_TTL_SECS,
            max_pending_states: DEFAULT_MAX_PENDING_STATES,
        }
    }
}

/// Redacted OIDC SSO configuration view safe to return from `GET /api/v5/sso`.
#[derive(Debug, Clone, Serialize)]
pub struct OidcSsoConfigView {
    /// Whether OIDC SSO login is enabled.
    pub enabled: bool,
    /// Expected OIDC token issuer (`iss` claim).
    pub issuer: String,
    /// OAuth2 / OIDC client identifier.
    pub client_id: String,
    /// Optional explicit authorization endpoint.
    pub authorization_endpoint: Option<String>,
    /// Explicit token endpoint used by browser callbacks.
    pub token_endpoint: Option<String>,
    /// Whether an OAuth client secret is configured.
    pub has_client_secret: bool,
    /// Remote JWKS endpoint for RS256 verification.
    pub jwks_endpoint: Option<String>,
    /// Whether an HS256 shared secret is configured (value never exposed).
    pub has_hs256_secret: bool,
    /// Redirect URI registered with the OIDC Identity Provider.
    pub redirect_uri: String,
    /// Space-delimited OAuth2 scopes requested on login.
    pub scopes: String,
    /// Claim key inside the ID Token containing role name(s).
    pub role_claim: String,
    /// Fallback RBAC role when `role_claim` is absent or unrecognized.
    pub default_role: String,
    /// Additional accepted `aud` claim values alongside `client_id`.
    pub allowed_audiences: Vec<String>,
    /// CSRF `state` token validity window in seconds.
    pub state_ttl_secs: u64,
    /// Maximum concurrent pending login states retained in memory.
    pub max_pending_states: usize,
    /// Current number of active pending CSRF login states.
    pub pending_states: usize,
}

/// Response returned by `GET /api/v5/sso/oidc/login`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcLoginStart {
    /// Identity Provider authorization URL containing `state` and `nonce`.
    pub authorize_url: String,
    /// Single-use CSRF `state` token to pass back in the callback.
    pub state: String,
    /// Cryptographic `nonce` expected in the verified ID Token.
    pub nonce: String,
    /// Lifetime of `state` in seconds.
    pub expires_in_secs: u64,
}

/// Request body accepted by `POST /api/v5/sso/oidc/callback`.
#[derive(Debug, Clone, Deserialize)]
pub struct OidcCallbackReq {
    /// Single-use CSRF `state` returned from `start_login`.
    pub state: String,
    /// Compact JWT ID Token issued by the Identity Provider.
    pub id_token: String,
}

/// Verified user identity and mapped RBAC role extracted from an OIDC ID Token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcIdentity {
    /// Immutable OIDC `sub` claim.
    pub subject: String,
    /// Display username (`preferred_username`, `email`, or fallback to `sub`).
    pub username: String,
    /// Resolved RBAC role for Dashboard API authorization.
    pub role: RbacRole,
}

#[derive(Debug, Clone)]
struct PendingOidcState {
    nonce: String,
    expires_at_secs: u64,
}

#[derive(Serialize, Deserialize)]
struct SealedOidcState {
    id: String,
    n: String,
    exp: u64,
}

enum OidcResponse<'a> {
    Token(&'a str),
    Code(&'a str),
}

/// OIDC manager with sealed CSRF state or a bounded standalone state store.
pub struct OidcSsoManager {
    config: RwLock<OidcSsoConfig>,
    client: Result<reqwest::Client, reqwest::Error>,
    jwks: RwLock<Arc<JwksCache>>,
    pending_states: DashMap<String, PendingOidcState>,
    auth: Option<Arc<MgmtAuthManager>>,
}

impl OidcSsoManager {
    /// Create a new [`OidcSsoManager`] initialized with `cfg`.
    pub fn new(cfg: OidcSsoConfig) -> Self {
        let jwks = build_jwks_cache(&cfg);
        Self {
            config: RwLock::new(cfg),
            // Never forward a code or client secret to a redirect target.
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(10))
                .build(),
            jwks: RwLock::new(jwks),
            pending_states: DashMap::new(),
            auth: None,
        }
    }

    pub(crate) fn with_auth(cfg: OidcSsoConfig, auth: Arc<MgmtAuthManager>) -> Self {
        Self {
            auth: Some(auth),
            ..Self::new(cfg)
        }
    }

    /// Return a redacted configuration snapshot safe for API responses.
    pub fn config_view(&self) -> OidcSsoConfigView {
        let cfg = self.config.read().clone();
        OidcSsoConfigView {
            enabled: cfg.enabled,
            issuer: cfg.issuer,
            client_id: cfg.client_id,
            authorization_endpoint: cfg.authorization_endpoint,
            token_endpoint: cfg.token_endpoint,
            has_client_secret: cfg.client_secret.as_deref().is_some_and(|s| !s.is_empty()),
            jwks_endpoint: cfg.jwks_endpoint,
            has_hs256_secret: cfg.hs256_secret.as_deref().is_some_and(|s| !s.is_empty()),
            redirect_uri: cfg.redirect_uri,
            scopes: cfg.scopes,
            role_claim: cfg.role_claim,
            default_role: cfg.default_role,
            allowed_audiences: cfg.allowed_audiences,
            state_ttl_secs: cfg.state_ttl_secs,
            max_pending_states: cfg.max_pending_states,
            pending_states: self.pending_states.len(),
        }
    }

    /// Replace the OIDC SSO configuration atomically and rebuild the JWKS cache if endpoint changed.
    ///
    /// Omitted or null secrets are preserved. An explicit empty string clears a secret.
    pub fn update_config(&self, mut next: OidcSsoConfig) -> Result<OidcSsoConfigView, OidcError> {
        // Validate default_role and HTTP(S) URL schemes early so misconfigurations fail on PUT /api/v5/sso.
        let _ = RbacRole::parse(&next.default_role)
            .map_err(|e| OidcError::Misconfigured(e.to_string()))?;
        validate_optional_http_url("issuer", &next.issuer)?;
        validate_optional_http_url("redirect_uri", &next.redirect_uri)?;
        if let Some(ep) = next.authorization_endpoint.as_deref() {
            validate_optional_http_url("authorization_endpoint", ep)?;
        }
        if let Some(ep) = next.token_endpoint.as_deref() {
            validate_optional_http_url("token_endpoint", ep)?;
        }
        if let Some(ep) = next.jwks_endpoint.as_deref() {
            validate_optional_http_url("jwks_endpoint", ep)?;
        }
        next.state_ttl_secs = next.state_ttl_secs.clamp(30, 3600);
        next.max_pending_states = next.max_pending_states.clamp(16, 65_536);

        let jwks_cfg = {
            let mut cur = self.config.write();
            match next.client_secret.as_deref() {
                None if cur.client_id == next.client_id
                    && same_http_origin(
                        cur.token_endpoint.as_deref(),
                        next.token_endpoint.as_deref(),
                    ) =>
                {
                    next.client_secret = cur.client_secret.clone()
                }
                Some("") => next.client_secret = None,
                _ => {}
            }
            match next.hs256_secret.as_deref() {
                None if cur.client_id == next.client_id
                    && same_http_origin(Some(&cur.issuer), Some(&next.issuer)) =>
                {
                    next.hs256_secret = cur.hs256_secret.clone()
                }
                Some("") => next.hs256_secret = None,
                _ => {}
            }
            let rebuild = cur.jwks_endpoint != next.jwks_endpoint;
            let cfg_opt = if rebuild { Some(next.clone()) } else { None };
            *cur = next;
            cfg_opt
        };
        if let Some(cfg_for_jwks) = jwks_cfg {
            *self.jwks.write() = build_jwks_cache(&cfg_for_jwks);
        }
        Ok(self.config_view())
    }

    /// Register a static RSA public key directly into the OIDC JWKS cache (useful for pinned keys & tests).
    pub fn add_static_rsa_key(&self, key: RsaPublicKey) {
        let jwks = Arc::clone(&self.jwks.read());
        jwks.add_static_key(key);
    }

    /// Initiate an OIDC authorization flow: mints a bounded TTL CSRF `state` + `nonce`
    /// and returns the Identity Provider authorize URL.
    pub fn start_login(&self) -> Result<OidcLoginStart, OidcError> {
        let cfg = self.config.read().clone();
        if !cfg.enabled {
            return Err(OidcError::Disabled);
        }
        if cfg.issuer.trim().is_empty() {
            return Err(OidcError::Misconfigured("issuer is required".into()));
        }
        if cfg.client_id.trim().is_empty() {
            return Err(OidcError::Misconfigured("client_id is required".into()));
        }
        let auth_base = resolve_authorize_endpoint(&cfg)?;
        let now = now_epoch_secs();
        let nonce = generate_nonce_token("nc")?;
        let ttl = cfg.state_ttl_secs.clamp(30, 3600);
        let exp = now + ttl;
        let state = if let Some(auth) = &self.auth {
            let mut id = [0; 16];
            getrandom::getrandom(&mut id)
                .map_err(|err| OidcError::Misconfigured(err.to_string()))?;
            let payload = SealedOidcState {
                id: hex::encode(id),
                n: nonce.clone(),
                exp,
            };
            let key = auth.derive_ephemeral_key(STATE_DOMAIN);
            let plaintext = serde_json::to_vec(&payload).expect("OIDC state serializes");
            seal_ephemeral_token(&key, STATE_AAD, &plaintext)
                .map_err(|err| OidcError::Misconfigured(err.into()))?
        } else {
            self.evict_expired_or_excess_states(now, cfg.max_pending_states.max(16));
            let state = generate_nonce_token("st")?;
            self.pending_states.insert(
                state.clone(),
                PendingOidcState {
                    nonce: nonce.clone(),
                    expires_at_secs: exp,
                },
            );
            state
        };

        let sep = if auth_base.contains('?') { '&' } else { '?' };
        let authorize_url = format!(
            "{auth_base}{sep}response_type=code&client_id={cid}&redirect_uri={redir}&scope={scope}&state={state}&nonce={nonce}",
            cid = percent_encode_segment(&cfg.client_id),
            redir = percent_encode_segment(&cfg.redirect_uri),
            scope = percent_encode_segment(&cfg.scopes),
            state = percent_encode_segment(&state),
            nonce = percent_encode_segment(&nonce),
        );

        Ok(OidcLoginStart {
            authorize_url,
            state,
            nonce,
            expires_in_secs: ttl,
        })
    }

    /// Complete an OIDC callback: consumes `state` (single-use), validates ID Token signature
    /// (HS256 or RS256 via `JwksCache`), checks `iss`/`aud`/`exp`/`nbf`/`nonce`, and extracts
    /// the mapped [`OidcIdentity`].
    pub async fn verify_callback(&self, req: &OidcCallbackReq) -> Result<OidcIdentity, OidcError> {
        self.verify_response(&req.state, OidcResponse::Token(&req.id_token))
            .await
    }

    pub(crate) async fn verify_code(
        &self,
        state: &str,
        code: &str,
    ) -> Result<OidcIdentity, OidcError> {
        self.verify_response(state, OidcResponse::Code(code)).await
    }

    async fn verify_response(
        &self,
        state: &str,
        response: OidcResponse<'_>,
    ) -> Result<OidcIdentity, OidcError> {
        let (cfg, jwks) = {
            let cfg = self.config.read().clone();
            let jwks = Arc::clone(&self.jwks.read());
            (cfg, jwks)
        };
        if !cfg.enabled {
            return Err(OidcError::Disabled);
        }

        // Consume the state before contacting the IdP, including concurrent callbacks.
        let nonce = self.consume_state(state).ok_or(OidcError::InvalidState)?;
        let redeemed;
        let token = match response {
            OidcResponse::Token(token) => token,
            OidcResponse::Code(code) => {
                let client = self.client.as_ref().map_err(|err| {
                    OidcError::ExchangeFailed(format!("cannot initialize token HTTP client: {err}"))
                })?;
                redeemed = redeem_code(client, &cfg, code).await?;
                redeemed.as_str()
            }
        };
        let now = now_epoch_secs();
        let claims = verify_id_token(token, &cfg, &jwks, now).await?;
        validate_oidc_claims(&claims, &cfg, &nonce, now)?;
        extract_identity(&claims, &cfg)
    }

    fn consume_state(&self, state: &str) -> Option<String> {
        if let Some(auth) = &self.auth {
            let key = auth.derive_ephemeral_key(STATE_DOMAIN);
            let plaintext = open_ephemeral_token(&key, STATE_AAD, state)?;
            let payload: SealedOidcState = serde_json::from_slice(&plaintext).ok()?;
            return auth
                .consume_ephemeral_jti(&format!("sso_oidc:{}", payload.id), payload.exp)
                .then_some(payload.n);
        }
        let (_, pending) = self.pending_states.remove(state)?;
        (now_epoch_secs() < pending.expires_at_secs).then_some(pending.nonce)
    }

    fn evict_expired_or_excess_states(&self, now: u64, cap: usize) {
        if self.pending_states.len() >= cap {
            self.pending_states
                .retain(|_, entry| entry.expires_at_secs > now);
        }
        while self.pending_states.len() >= cap {
            let Some(victim) = self.pending_states.iter().next().map(|e| e.key().clone()) else {
                break;
            };
            self.pending_states.remove(&victim);
        }
    }
}

fn generate_nonce_token(prefix: &str) -> Result<String, OidcError> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|err| OidcError::Misconfigured(err.to_string()))?;
    Ok(format!("{}_{}", prefix, URL_SAFE_NO_PAD.encode(bytes)))
}

async fn redeem_code(
    client: &reqwest::Client,
    cfg: &OidcSsoConfig,
    code: &str,
) -> Result<String, OidcError> {
    use OidcError::ExchangeFailed;

    #[derive(Deserialize)]
    struct TokenResponse {
        id_token: String,
    }

    let endpoint = cfg
        .token_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .ok_or_else(|| ExchangeFailed("missing token_endpoint".into()))?;
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", cfg.redirect_uri.as_str()),
        ("client_id", cfg.client_id.as_str()),
    ];
    if let Some(secret) = cfg.client_secret.as_deref().filter(|s| !s.is_empty()) {
        form.push(("client_secret", secret));
    }
    let response = client
        .post(endpoint)
        .form(&form)
        .send()
        .await
        .map_err(|err| {
            let cause = if err.is_timeout() {
                "timeout"
            } else if err.is_connect() {
                "connection failed"
            } else {
                "request failed"
            };
            ExchangeFailed(format!("token_endpoint {cause}: {}", err.without_url()))
        })?;
    if !response.status().is_success() {
        return Err(ExchangeFailed(format!(
            "token_endpoint HTTP {}",
            response.status()
        )));
    }
    let bytes = relayx_common::http::read_bounded_body(response, 256 * 1024)
        .await
        .map_err(|err| ExchangeFailed(format!("token_endpoint response: {err}")))?;
    let token: TokenResponse = serde_json::from_slice(&bytes).map_err(|err| {
        // Serde data errors may quote the provider's response. Only log the field and location.
        if err.is_data() {
            ExchangeFailed(format!(
                "missing or invalid id_token at line {} column {}",
                err.line(),
                err.column()
            ))
        } else {
            ExchangeFailed(format!("invalid token_endpoint JSON: {err}"))
        }
    })?;
    Ok(token.id_token)
}

fn build_jwks_cache(cfg: &OidcSsoConfig) -> Arc<JwksCache> {
    Arc::new(JwksCache::new(JwksConfig {
        jwks_endpoint: cfg.jwks_endpoint.clone(),
        ..JwksConfig::default()
    }))
}

fn same_http_origin(current: Option<&str>, next: Option<&str>) -> bool {
    let origin = |s: &str| reqwest::Url::parse(s).ok().map(|url| url.origin());
    match (current, next) {
        (None, None) => true,
        (Some(a), Some(b)) => origin(a).is_some_and(|o| Some(o) == origin(b)),
        _ => false,
    }
}

fn validate_optional_http_url(field: &str, raw: &str) -> Result<(), OidcError> {
    validate_url(Some(raw.trim())).map_err(|e| OidcError::Misconfigured(format!("{field}: {e}")))
}

fn resolve_authorize_endpoint(cfg: &OidcSsoConfig) -> Result<String, OidcError> {
    if let Some(ep) = cfg.authorization_endpoint.as_deref() {
        let trimmed = ep.trim();
        if !trimmed.is_empty() {
            validate_optional_http_url("authorization_endpoint", trimmed)?;
            return Ok(trimmed.to_string());
        }
    }
    let iss = cfg.issuer.trim().trim_end_matches('/');
    if iss.is_empty() {
        return Err(OidcError::Misconfigured(
            "issuer or authorization_endpoint is required".into(),
        ));
    }
    validate_optional_http_url("issuer", iss)?;
    Ok(format!("{}/authorize", iss))
}
