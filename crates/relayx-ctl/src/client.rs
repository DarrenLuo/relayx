//! HTTP REST client wrapper for EMQX v5 `/api/v5/*` endpoints.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use reqwest::Method;
use serde_json::{json, Value};
use std::time::Duration;
use thiserror::Error;

/// Typed errors returned by [`CtlClient`] HTTP calls and CLI argument validation.
#[derive(Debug, Error)]
pub enum CtlError {
    /// Underlying HTTP transport or timeout failure.
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),
    /// Management API returned a non-2xx HTTP response.
    #[error("API error (HTTP {status}): {body}")]
    Api {
        /// HTTP response status code.
        status: u16,
        /// Raw response payload returned by the server.
        body: String,
    },
    /// Invalid CLI flag or JSON payload supplied by caller.
    #[error("invalid argument: {0}")]
    InvalidArg(String),
    /// The API returned a valid response reporting an unsuccessful operation.
    #[error("{message}")]
    CommandFailed {
        /// Brief diagnostic for stderr.
        message: &'static str,
        /// Complete API response for machine-readable output.
        json: Value,
        /// Human-readable response details.
        text: String,
    },
}

/// Authenticated HTTP client talking to EMQX v5 `/api/v5/*` endpoints.
#[derive(Debug, Clone)]
pub struct CtlClient {
    base_url: String,
    token: Option<String>,
    api_key: Option<(String, String)>,
    http: reqwest::Client,
}

impl CtlClient {
    /// Construct a new [`CtlClient`] targeting `base_url` with optional JWT or API Key credentials.
    pub fn new(
        base_url: impl Into<String>,
        token: Option<String>,
        api_key: Option<(String, String)>,
        timeout_secs: u64,
    ) -> Result<Self, CtlError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs.max(1)))
            .build()?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token,
            api_key,
            http,
        })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<reqwest::Response, CtlError> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.http.request(method, &url);

        if let Some(tok) = &self.token {
            req = req.header("authorization", format!("Bearer {}", tok));
        } else if let Some((k, s)) = &self.api_key {
            let basic = STANDARD.encode(format!("{}:{}", k, s));
            req = req.header("authorization", format!("Basic {}", basic));
        }

        if let Some(b) = body {
            req = req.json(&b);
        }

        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(CtlError::Api {
                status: status.as_u16(),
                body: resp.text().await?,
            });
        }
        Ok(resp)
    }

    /// Execute an HTTP request with optional JSON body and decode the JSON response.
    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, CtlError> {
        let resp = self.send(method, path, body).await?;
        let status = resp.status();
        let text = resp.text().await?;

        if text.trim().is_empty() {
            return Ok(json!({ "ok": true, "status": status.as_u16() }));
        }

        match serde_json::from_str::<Value>(&text) {
            Ok(v) => Ok(v),
            Err(_) => Ok(json!({ "raw": text })),
        }
    }

    /// Send an HTTP `GET` request to `path`.
    pub async fn get(&self, path: &str) -> Result<Value, CtlError> {
        self.request(Method::GET, path, None).await
    }

    /// Send an HTTP `POST` request with a JSON `body` to `path`.
    pub async fn post(&self, path: &str, body: Value) -> Result<Value, CtlError> {
        self.request(Method::POST, path, Some(body)).await
    }

    /// Send an authenticated JSON `POST` and require a non-empty, valid JSON response.
    pub async fn post_json_strict(&self, path: &str, body: Value) -> Result<Value, CtlError> {
        let resp = self.send(Method::POST, path, Some(body)).await?;
        serde_json::from_slice(&resp.bytes().await?)
            .map_err(|e| CtlError::InvalidArg(format!("expected JSON response from {path}: {e}")))
    }

    /// Send an HTTP `PUT` request with an optional JSON `body` to `path`.
    pub async fn put(&self, path: &str, body: Option<Value>) -> Result<Value, CtlError> {
        self.request(Method::PUT, path, body).await
    }

    /// Send an HTTP `DELETE` request to `path`.
    pub async fn delete(&self, path: &str) -> Result<Value, CtlError> {
        self.request(Method::DELETE, path, None).await
    }
}

/// Percent-encode a URL path segment (RFC 3986 unreserved characters kept literal).
pub fn encode_segment(input: &str) -> String {
    relayx_common::url::percent_encode_segment(input)
}
