//! Standard OAuth 2.0 `client_credentials` token provider powered by [`reqwest`].
//!
//! Provides single-flight token acquisition, in-memory caching, proactive refresh margin before
//! `expires_in`, optional scopes/audience/extra form parameters, and bounded HTTP response reads.

use super::redact_url;
use crate::auth_tls::install_rustls_ring_provider;
use crate::types::{now_ms, read_http_error_body, BridgeError};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};

const MAX_TOKEN_RESPONSE_BYTES: usize = 256 * 1024;
const DEFAULT_EXPIRES_IN_SECS: u64 = 3_600;

fn default_refresh_margin_secs() -> u64 {
    60
}

fn default_oauth2_timeout_ms() -> u64 {
    10_000
}

/// Configuration for [`OAuth2TokenProvider`] (`grant_type=client_credentials`).
#[derive(Clone, Serialize, Deserialize)]
pub struct OAuth2Config {
    /// OAuth 2.0 token endpoint URL (must start with `http://` or `https://`).
    pub token_url: String,
    /// OAuth 2.0 client identifier.
    pub client_id: String,
    /// OAuth 2.0 client secret.
    pub client_secret: String,
    /// Optional space-delimited scope list sent as `scope`.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Optional target `audience` form parameter (Auth0 / Okta / Entra / Keycloak).
    #[serde(default)]
    pub audience: Option<String>,
    /// Proactive refresh margin in seconds before `expires_in` (defaults to `60`).
    #[serde(default = "default_refresh_margin_secs")]
    pub refresh_margin_secs: u64,
    /// HTTP request timeout in milliseconds (defaults to `10000`).
    #[serde(default = "default_oauth2_timeout_ms")]
    pub timeout_ms: u64,
    /// Send `client_id:client_secret` via HTTP Basic auth header instead of form body fields.
    #[serde(default)]
    pub use_basic_auth: bool,
    /// Optional additional `application/x-www-form-urlencoded` parameters.
    #[serde(default)]
    pub extra_params: Vec<(String, String)>,
}

impl fmt::Debug for OAuth2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let view = OAuth2View::from(self);
        f.debug_struct("OAuth2Config")
            .field("token_url", &view.token_url)
            .field("client_id", &view.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("scopes", &view.scopes)
            .field("audience", &view.audience)
            .field("refresh_margin_secs", &self.refresh_margin_secs)
            .field("timeout_ms", &self.timeout_ms)
            .field("use_basic_auth", &self.use_basic_auth)
            .field("extra_params", &"[REDACTED]")
            .finish()
    }
}

impl OAuth2Config {
    /// Validate required fields and endpoint URL scheme.
    pub fn validate(&self) -> Result<(), BridgeError> {
        relayx_common::url::validate_http_url(&self.token_url)
            .map_err(|e| BridgeError::Config(format!("invalid OAuth2 token_url: {e}")))?;
        if self.client_id.trim().is_empty() {
            return Err(BridgeError::Config(
                "OAuth2 client_id cannot be empty".into(),
            ));
        }
        if self.client_secret.is_empty() {
            return Err(BridgeError::Config(
                "OAuth2 client_secret cannot be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Secret-redacted public summary of an [`OAuth2Config`] safe to expose in API views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2View {
    /// OAuth 2.0 token endpoint URL.
    pub token_url: String,
    /// OAuth 2.0 client identifier.
    pub client_id: String,
    /// Configured scopes.
    pub scopes: Vec<String>,
    /// Optional target audience.
    pub audience: Option<String>,
    /// Proactive refresh margin in seconds.
    pub refresh_margin_secs: u64,
    /// Whether HTTP Basic auth is used for client credentials.
    pub use_basic_auth: bool,
}

impl From<&OAuth2Config> for OAuth2View {
    fn from(cfg: &OAuth2Config) -> Self {
        Self {
            token_url: redact_url(&cfg.token_url),
            client_id: redact_url(&cfg.client_id),
            scopes: cfg.scopes.iter().map(|scope| redact_url(scope)).collect(),
            audience: cfg.audience.as_deref().map(redact_url),
            refresh_margin_secs: cfg.refresh_margin_secs,
            use_basic_auth: cfg.use_basic_auth,
        }
    }
}

/// Cached OAuth 2.0 access token returned by [`OAuth2TokenProvider`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2Token {
    /// Raw bearer access token string.
    pub access_token: String,
    /// Token type reported by the authorization server (typically `"Bearer"`).
    pub token_type: String,
    /// Token lifetime in seconds reported by the server.
    pub expires_in_secs: u64,
    /// Wall-clock acquisition timestamp in Unix epoch milliseconds.
    pub fetched_at_ms: u64,
    /// Wall-clock expiration timestamp in Unix epoch milliseconds.
    pub expires_at_ms: u64,
}

impl fmt::Debug for OAuth2Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2Token")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("fetched_at_ms", &self.fetched_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct RawTokenResponse {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

struct CachedToken {
    token: OAuth2Token,
    refresh_at: Instant,
}

/// Concurrent OAuth 2.0 `client_credentials` token provider with caching and single-flight refresh.
pub struct OAuth2TokenProvider {
    config: OAuth2Config,
    http: reqwest::Client,
    cache: RwLock<Option<CachedToken>>,
    refresh_lock: Mutex<()>,
    fetch_count: AtomicU64,
}

impl OAuth2TokenProvider {
    /// Validate `config` and construct an [`OAuth2TokenProvider`].
    pub fn new(config: OAuth2Config) -> Result<Self, BridgeError> {
        config.validate()?;
        install_rustls_ring_provider();
        let timeout = Duration::from_millis(config.timeout_ms.max(200));
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|e| BridgeError::Config(format!("failed to build OAuth2 HTTP client: {e}")))?;
        Ok(Self {
            config,
            http,
            cache: RwLock::new(None),
            refresh_lock: Mutex::new(()),
            fetch_count: AtomicU64::new(0),
        })
    }

    /// Borrow the underlying [`OAuth2Config`].
    pub fn config(&self) -> &OAuth2Config {
        &self.config
    }

    /// Return total number of upstream token endpoint fetches executed so far.
    pub fn fetch_count(&self) -> u64 {
        self.fetch_count.load(Ordering::Acquire)
    }

    /// Evict any cached token so the next request forces an upstream refresh.
    pub async fn invalidate(&self) {
        *self.cache.write().await = None;
    }

    /// Return a valid [`OAuth2Token`], fetching or proactively refreshing when needed.
    pub async fn get_token(&self) -> Result<OAuth2Token, BridgeError> {
        if let Some(tok) = self.read_fresh_cached().await {
            return Ok(tok);
        }

        // Single-flight refresh lock so concurrent callers share one upstream token fetch.
        let _guard = self.refresh_lock.lock().await;
        if let Some(tok) = self.read_fresh_cached().await {
            return Ok(tok);
        }

        let (token, refresh_at) = self.fetch_fresh_token().await?;
        *self.cache.write().await = Some(CachedToken {
            token: token.clone(),
            refresh_at,
        });
        Ok(token)
    }

    /// Convenience helper returning only the raw access token string.
    pub async fn get_access_token(&self) -> Result<String, BridgeError> {
        Ok(self.get_token().await?.access_token)
    }

    /// Convenience helper returning an HTTP `Authorization` header value (`"Bearer <token>"`).
    pub async fn get_authorization_header(&self) -> Result<String, BridgeError> {
        let tok = self.get_token().await?;
        let scheme = if tok.token_type.trim().is_empty() {
            "Bearer"
        } else {
            tok.token_type.trim()
        };
        Ok(format!("{scheme} {}", tok.access_token))
    }

    async fn read_fresh_cached(&self) -> Option<OAuth2Token> {
        let guard = self.cache.read().await;
        let cached = guard.as_ref()?;
        (Instant::now() < cached.refresh_at).then(|| cached.token.clone())
    }

    async fn fetch_fresh_token(&self) -> Result<(OAuth2Token, Instant), BridgeError> {
        let mut form: Vec<(&str, String)> = vec![("grant_type", "client_credentials".into())];
        if !self.config.use_basic_auth {
            form.push(("client_id", self.config.client_id.clone()));
            form.push(("client_secret", self.config.client_secret.clone()));
        }
        if !self.config.scopes.is_empty() {
            let joined = self
                .config
                .scopes
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            if !joined.is_empty() {
                form.push(("scope", joined));
            }
        }
        if let Some(aud) = self
            .config
            .audience
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            form.push(("audience", aud.to_string()));
        }
        for (k, v) in &self.config.extra_params {
            if !k.trim().is_empty() {
                form.push((k.as_str(), v.clone()));
            }
        }

        let mut req = self
            .http
            .post(&self.config.token_url)
            .header("Accept", "application/json")
            .form(&form);
        if self.config.use_basic_auth {
            req = req.basic_auth(&self.config.client_id, Some(&self.config.client_secret));
        }

        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                BridgeError::Timeout
            } else {
                BridgeError::Connection(format!("OAuth2 token request failed: {}", e.without_url()))
            }
        })?;

        let status = resp.status();
        if !status.is_success() {
            let body = read_http_error_body(resp).await;
            return Err(BridgeError::Http {
                status: status.as_u16(),
                body,
            });
        }

        let raw_bytes = relayx_common::http::read_bounded_body(resp, MAX_TOKEN_RESPONSE_BYTES)
            .await
            .map_err(|e| BridgeError::Protocol(format!("OAuth2 response read failed: {e}")))?;
        let parsed: RawTokenResponse = serde_json::from_slice(&raw_bytes).map_err(|e| {
            BridgeError::Serialization(format!("invalid OAuth2 token response JSON: {e}"))
        })?;
        if parsed.access_token.trim().is_empty() {
            return Err(BridgeError::Protocol(
                "OAuth2 token response contained empty access_token".into(),
            ));
        }

        let expires_in_secs = parsed.expires_in.unwrap_or(DEFAULT_EXPIRES_IN_SECS);
        let effective_cache_secs = expires_in_secs.saturating_sub(self.config.refresh_margin_secs);
        let now_instant = Instant::now();
        let refresh_at = now_instant + Duration::from_secs(effective_cache_secs);
        let fetched_at_ms = now_ms();
        let expires_at_ms = fetched_at_ms.saturating_add(expires_in_secs.saturating_mul(1_000));

        self.fetch_count.fetch_add(1, Ordering::Release);
        let token = OAuth2Token {
            access_token: parsed.access_token,
            token_type: parsed
                .token_type
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| "Bearer".into()),
            expires_in_secs,
            fetched_at_ms,
            expires_at_ms,
        };
        Ok((token, refresh_at))
    }
}
