//! Audited JWT RS256 (RSA PKCS#1 v1.5 + SHA-256) & JWKS Auto-Rotation Engine.
//!
//! Features:
//! - Audited `ring` + `jsonwebtoken` RS256 verification (`rsa.rs`, enforcing `>= 2048`-bit moduli).
//! - Strict RFC 8017 RSASSA-PKCS1-v1_5 + SHA-256 verification and RFC 7519 integer `exp`/`nbf` checks.
//! - Remote **JWKS (`jwks_endpoint`)** loader with `kid` lookup, TTL refresh cache, and negative-cache throttling.
//! - Unified [`JwtAuthenticator`] facade supporting both HMAC (`HS256`/`HS384`/`HS512`) and `RS256` + JWKS.

mod rsa;
#[cfg(test)]
pub(crate) mod tests;

pub use rsa::{verify_rs256_signature, RsaPublicKey};

use crate::auth_ext::{extract_jwt_acl_claims, verify_jwt, JwtAlgorithm, JwtVerifyResult};
use parking_lot::RwLock;
use relayx_common::http::{read_bounded_body, BoundedBodyError};
use relayx_common::jwt::{
    decode_jwt_header, validate_jwt_times, verify_rs256_jwt as verify_common_rs256_jwt,
};
use relayx_common::time::now_epoch_secs;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const MAX_NEGATIVE_CACHE_ENTRIES: usize = 4096;

// ============================================================================
// 3. Remote JWKS Auto-Rotation Cache + Negative-Cache Throttling
// ============================================================================

fn default_max_stale_secs() -> u64 {
    3600
}

/// Configuration for remote JWKS loading, caching, and unknown-`kid` DoS throttling.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct JwksConfig {
    /// Remote JWKS endpoint URL (e.g. `https://auth.example.com/.well-known/jwks.json`).
    pub jwks_endpoint: Option<String>,
    /// Periodic TTL refresh interval for cached JWKS keys (seconds).
    pub refresh_interval_secs: u64,
    /// Maximum age in seconds of cached keys usable after refresh failure.
    #[serde(default = "default_max_stale_secs")]
    pub max_stale_secs: u64,
    /// Negative-cache TTL for unknown `kid` values to prevent DoS against the JWKS server.
    pub negative_cache_ttl_secs: u64,
    /// Minimum interval between forced HTTP refetches triggered by unknown `kid` misses (seconds).
    pub min_refresh_gap_secs: u64,
    /// HTTP timeout for fetching JWKS JSON (milliseconds).
    pub request_timeout_ms: u64,
    /// Hard response size cap in bytes (prevents OOM from malicious/corrupt JWKS responses).
    pub max_jwks_bytes: usize,
}

impl Default for JwksConfig {
    fn default() -> Self {
        Self {
            jwks_endpoint: None,
            refresh_interval_secs: 300,
            max_stale_secs: default_max_stale_secs(),
            negative_cache_ttl_secs: 30,
            min_refresh_gap_secs: 5,
            request_timeout_ms: 3000,
            max_jwks_bytes: 1024 * 1024,
        }
    }
}

/// Point-in-time operational statistics for [`JwksCache`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JwksStats {
    /// Total cached RSA public keys.
    pub key_count: usize,
    /// Total HTTP JWKS fetch attempts.
    pub fetch_count: u64,
    /// Total failed JWKS fetches or parse errors.
    pub fetch_errors: u64,
    /// Total unknown-`kid` lookups short-circuited by negative caching.
    pub negative_cache_hits: u64,
    /// Seconds since the last successful key load.
    #[serde(default)]
    pub stale_age_secs: Option<u64>,
}

#[derive(Default)]
struct JwksState {
    keys_by_kid: HashMap<String, RsaPublicKey>,
    all_keys: Vec<RsaPublicKey>,
    last_refresh: Option<Instant>,
    last_fetch_attempt: Option<Instant>,
    negative_kids: HashMap<String, Instant>,
}

/// Caching remote JWKS loader with `kid` lookup, TTL auto-refresh, and negative-cache throttling.
pub struct JwksCache {
    config: JwksConfig,
    http_client: reqwest::Client,
    state: RwLock<JwksState>,
    /// Cumulative HTTP fetch attempts against `jwks_endpoint`.
    pub fetch_count: AtomicU64,
    /// Cumulative failed JWKS fetch or JSON parsing attempts.
    pub fetch_errors: AtomicU64,
    /// Cumulative unknown-`kid` misses absorbed by the negative cache.
    pub negative_cache_hits: AtomicU64,
}

impl JwksCache {
    /// Construct a new [`JwksCache`] from `config`.
    pub fn new(config: JwksConfig) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_millis(config.request_timeout_ms.max(200)))
            .no_proxy()
            .build()
            .unwrap_or_default();
        Self {
            config,
            http_client,
            state: RwLock::new(JwksState::default()),
            fetch_count: AtomicU64::new(0),
            fetch_errors: AtomicU64::new(0),
            negative_cache_hits: AtomicU64::new(0),
        }
    }

    /// Borrow the active [`JwksConfig`].
    pub fn config(&self) -> &JwksConfig {
        &self.config
    }

    /// Manually load or replace cached RSA keys from a JWKS JSON document (`{"keys": [...]}`).
    pub fn load_jwks_json(&self, json: &str) -> Result<usize, String> {
        let val: serde_json::Value =
            serde_json::from_str(json).map_err(|e| format!("invalid JWKS JSON: {}", e))?;
        let Some(keys_arr) = val.get("keys").and_then(|v| v.as_array()) else {
            return Err("JWKS document missing 'keys' array".into());
        };

        let mut by_kid = HashMap::new();
        let mut all = Vec::new();
        for item in keys_arr {
            let kty = item.get("kty").and_then(|v| v.as_str()).unwrap_or("");
            if kty != "RSA" {
                continue;
            }
            if let Some(use_str) = item.get("use").and_then(|v| v.as_str()) {
                if use_str != "sig" {
                    continue;
                }
            }
            let Some(n_b64) = item.get("n").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(e_b64) = item.get("e").and_then(|v| v.as_str()) else {
                continue;
            };
            let kid = item
                .get("kid")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if let Ok(key) = RsaPublicKey::from_jwk_b64(kid.clone(), n_b64, e_b64) {
                if let Some(k) = kid {
                    by_kid.insert(k, key.clone());
                }
                all.push(key);
            }
        }

        let count = all.len();
        let now = Instant::now();
        let mut st = self.state.write();
        let inner = &mut *st;
        inner.keys_by_kid = by_kid;
        inner.all_keys = all;
        inner.last_refresh = Some(now);
        inner.last_fetch_attempt = Some(now);
        // Any newly loaded keys are cleared from negative cache
        inner
            .negative_kids
            .retain(|k, _| !inner.keys_by_kid.contains_key(k));
        Ok(count)
    }

    /// Add a static RSA public key directly into the cache (useful for offline/pinned keys).
    pub fn add_static_key(&self, key: RsaPublicKey) {
        let mut st = self.state.write();
        if let Some(kid) = &key.kid {
            st.keys_by_kid.insert(kid.clone(), key.clone());
            st.negative_kids.remove(kid);
        }
        st.all_keys.push(key);
        st.last_refresh = Some(Instant::now());
    }

    /// Fetch fresh keys from `jwks_endpoint` (no locks held across `.await`).
    pub async fn refresh(&self) -> Result<usize, String> {
        let Some(url) = self.config.jwks_endpoint.as_deref() else {
            return Err("jwks_endpoint not configured".into());
        };
        {
            self.state.write().last_fetch_attempt = Some(Instant::now());
        }
        self.fetch_count.fetch_add(1, Ordering::Relaxed);

        let resp = match self.http_client.get(url).send().await {
            Ok(r) => r,
            Err(e) => {
                self.fetch_errors.fetch_add(1, Ordering::Relaxed);
                return Err(format!("JWKS HTTP fetch failed: {}", e));
            }
        };
        if !resp.status().is_success() {
            self.fetch_errors.fetch_add(1, Ordering::Relaxed);
            return Err(format!("JWKS HTTP status {}", resp.status()));
        }
        let body = match read_bounded_body(resp, self.config.max_jwks_bytes).await {
            Ok(b) => b,
            Err(BoundedBodyError::TooLarge { .. }) => {
                self.fetch_errors.fetch_add(1, Ordering::Relaxed);
                return Err("JWKS response exceeds max_jwks_bytes".into());
            }
            Err(e) => {
                self.fetch_errors.fetch_add(1, Ordering::Relaxed);
                return Err(format!("JWKS body stream failed: {}", e));
            }
        };
        let text = std::str::from_utf8(&body).map_err(|_| "JWKS response is not valid UTF-8")?;
        match self.load_jwks_json(text) {
            Ok(n) => Ok(n),
            Err(e) => {
                self.fetch_errors.fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
        }
    }

    /// Resolve candidate RSA public keys for an optional `kid`, refreshing on TTL expiry
    /// or unknown-`kid` rotation while respecting negative-cache & min-refresh-gap throttling.
    pub async fn resolve_keys(&self, kid: Option<&str>) -> Vec<RsaPublicKey> {
        let now = Instant::now();
        let ttl = Duration::from_secs(self.config.refresh_interval_secs.max(1));
        let neg_ttl = Duration::from_secs(self.config.negative_cache_ttl_secs);
        let min_gap = Duration::from_secs(self.config.min_refresh_gap_secs);

        let remote = self.config.jwks_endpoint.is_some();
        let needs_refresh = {
            let st = self.state.read();
            let known = match kid {
                Some(k)
                    if st
                        .negative_kids
                        .get(k)
                        .is_some_and(|t| now.duration_since(*t) < neg_ttl) =>
                {
                    self.negative_cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Vec::new();
                }
                Some(k) => st.keys_by_kid.contains_key(k),
                None => !st.all_keys.is_empty(),
            };
            let stale = st.last_refresh.is_none_or(|t| now.duration_since(t) >= ttl);
            let gap_ok = st
                .last_fetch_attempt
                .is_none_or(|t| now.duration_since(t) >= min_gap);
            remote && (!known || stale) && gap_ok
        };

        let stale_limit = ttl.as_secs().saturating_add(self.config.max_stale_secs);
        let max_age = if needs_refresh {
            match self.refresh().await {
                Ok(_) => None,
                Err(error) => {
                    tracing::debug!(%error, "JWKS refresh failed, checking cached key age");
                    Some(stale_limit)
                }
            }
        } else {
            remote.then_some(stale_limit)
        };

        // Read only the current generation, even if another refresh completed during I/O.
        let st = self.state.read();
        if max_age.is_some_and(|age| {
            st.last_refresh
                .is_some_and(|t| t.elapsed() > Duration::from_secs(age))
        }) {
            return Vec::new();
        }
        let Some(k) = kid else {
            return st.all_keys.clone();
        };
        if let Some(found) = st.keys_by_kid.get(k) {
            return vec![found.clone()];
        }
        drop(st);
        self.record_miss(k, neg_ttl);
        Vec::new()
    }

    fn record_miss(&self, k: &str, neg_ttl: Duration) {
        let mut st = self.state.write();
        if st.keys_by_kid.contains_key(k) {
            return;
        }
        if st.negative_kids.len() >= MAX_NEGATIVE_CACHE_ENTRIES {
            let cutoff = Instant::now();
            st.negative_kids
                .retain(|_, ts| cutoff.duration_since(*ts) < neg_ttl);
            if st.negative_kids.len() >= MAX_NEGATIVE_CACHE_ENTRIES {
                st.negative_kids.clear();
            }
        }
        st.negative_kids.insert(k.to_string(), Instant::now());
    }

    /// Verify a compact RS256 JWT (`header.payload.sig`), checking `alg == "RS256"`,
    /// `kid` lookup/rotation, signature, `exp`, `nbf`, `clientid`, `username`, and EMQX `acl`.
    pub async fn verify_rs256_jwt(
        &self,
        token: &str,
        client_id: &str,
        username: Option<&str>,
    ) -> Option<JwtVerifyResult> {
        let header = decode_jwt_header(token).ok()?;
        if header.alg != "RS256" {
            return None;
        }
        let keys = self.resolve_keys(header.kid.as_deref()).await;
        if keys.is_empty() {
            return None;
        }

        let now = now_epoch_secs();
        let claims = keys
            .iter()
            .find_map(|key| verify_common_rs256_jwt(token, &key.n_b64, &key.e_b64, now).ok())?;
        validate_jwt_claims(&claims, client_id, username)
    }

    /// Return a snapshot of JWKS cache key count, fetches, errors, and negative-cache hits.
    pub fn stats(&self) -> JwksStats {
        let state = self.state.read();
        JwksStats {
            key_count: state.all_keys.len(),
            stale_age_secs: state.last_refresh.map(|t| t.elapsed().as_secs()),
            fetch_count: self.fetch_count.load(Ordering::Relaxed),
            fetch_errors: self.fetch_errors.load(Ordering::Relaxed),
            negative_cache_hits: self.negative_cache_hits.load(Ordering::Relaxed),
        }
    }
}

fn validate_jwt_claims(
    claims: &serde_json::Value,
    client_id: &str,
    username: Option<&str>,
) -> Option<JwtVerifyResult> {
    validate_jwt_times(claims, now_epoch_secs()).ok()?;
    if let Some(c) = claims.get("clientid").and_then(|v| v.as_str()) {
        if c != client_id {
            return None;
        }
    }
    if let Some(u) = claims.get("username").and_then(|v| v.as_str()) {
        if username != Some(u) {
            return None;
        }
    }

    let is_superuser = claims
        .get("is_superuser")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let acl_rules = extract_jwt_acl_claims(claims);
    let acl_nomatch = claims
        .get("acl_nomatch")
        .and_then(|v| v.as_str())
        .map(|s| s.eq_ignore_ascii_case("allow"));

    Some(JwtVerifyResult {
        algorithm: JwtAlgorithm::Rs256,
        is_superuser,
        claims: claims.clone(),
        acl_rules,
        acl_nomatch,
    })
}

/// Unified JWT Authenticator supporting HMAC (`HS256`/`HS384`/`HS512`) and RS256 + JWKS auto-rotation.
pub struct JwtAuthenticator {
    /// Optional shared secret for HMAC (`HS256`/`HS384`/`HS512`) verification.
    pub hmac_secret: Option<String>,
    /// Optional remote/pinned JWKS cache for `RS256` verification.
    pub jwks: Option<JwksCache>,
}

impl JwtAuthenticator {
    /// Construct a [`JwtAuthenticator`] with optional HMAC secret and/or JWKS configuration.
    pub fn new(hmac_secret: Option<String>, jwks_config: Option<JwksConfig>) -> Self {
        let jwks = jwks_config.map(JwksCache::new);
        Self { hmac_secret, jwks }
    }

    /// Return `true` when either HMAC or JWKS JWT authentication is configured.
    pub fn is_enabled(&self) -> bool {
        self.hmac_secret.is_some() || self.jwks.is_some()
    }

    /// Verify a compact JWT against HMAC (`HS256`/`384`/`512`) and/or `RS256` JWKS based on header `alg`.
    pub async fn verify(
        &self,
        token: &str,
        client_id: &str,
        username: Option<&str>,
    ) -> Option<JwtVerifyResult> {
        let header = decode_jwt_header(token).ok()?;
        match header.alg.as_str() {
            "HS256" | "HS384" | "HS512" => {
                let secret = self.hmac_secret.as_deref()?;
                verify_jwt(token, secret, client_id, username)
            }
            "RS256" => {
                let jwks = self.jwks.as_ref()?;
                jwks.verify_rs256_jwt(token, client_id, username).await
            }
            _ => None,
        }
    }
}
