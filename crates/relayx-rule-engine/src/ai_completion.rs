//! OpenAI-compatible AI Completion Provider (`emqx_ai_completion` parity).
//!
//! Renders `${field}` prompt templates from MQTT / SQL rule outputs, invokes an
//! OpenAI-compatible `/v1/chat/completions` HTTP endpoint with strict timeout and
//! bounded response body reading via [`relayx_common::http::read_bounded_body`],
//! and protects broker stability with a lock-safe circuit breaker (never locked across `.await`).

use crate::sql::{render_template, CompiledTemplate};
use crate::transform::TransformMessage;
use relayx_common::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig, CircuitState};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Typed errors returned by [`AiCompletionProvider`].
#[derive(Debug, Error)]
pub enum AiCompletionError {
    /// Invalid provider configuration.
    #[error("AI completion configuration error: {0}")]
    Config(String),
    /// Request rejected because the failure circuit breaker is open.
    #[error("AI completion circuit breaker is open")]
    CircuitOpen,
    /// Upstream returned a non-2xx HTTP status code.
    #[error("AI completion HTTP error {status}: {body}")]
    Http {
        /// HTTP status code.
        status: u16,
        /// Response body excerpt.
        body: String,
    },
    /// Upstream request timed out.
    #[error("AI completion timed out: {0}")]
    Timeout(String),
    /// Upstream response body exceeded `max_response_bytes`.
    #[error("AI completion response exceeded max bytes: {0}")]
    ResponseTooLarge(String),
    /// Underlying HTTP transport error.
    #[error("AI completion transport error: {0}")]
    Transport(String),
    /// Malformed JSON or missing expected fields in the upstream response.
    #[error("AI completion protocol error: {0}")]
    Protocol(String),
}

/// Configuration for an OpenAI-compatible [`AiCompletionProvider`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiCompletionConfig {
    /// Logical provider name referenced by rule actions or transforms.
    pub name: String,
    /// Chat completions HTTP endpoint (e.g. `https://api.openai.com/v1/chat/completions`).
    #[serde(default = "default_endpoint")]
    pub endpoint: String,
    /// Optional Bearer API key (`Authorization: Bearer <api_key>`).
    #[serde(default)]
    pub api_key: Option<String>,
    /// Model identifier (e.g. `gpt-4o-mini`, `llama3`, `qwen2.5`).
    pub model: String,
    /// Optional static system prompt prepended as `role = "system"`.
    #[serde(default)]
    pub system_prompt: Option<String>,
    /// User prompt template supporting `${topic}`, `${clientid}`, `${payload.*}` placeholders.
    pub user_prompt_template: String,
    /// Optional sampling temperature (`0.0..=2.0`).
    #[serde(default)]
    pub temperature: Option<f32>,
    /// Optional completion token cap.
    #[serde(default)]
    pub max_tokens: Option<u32>,
    /// HTTP timeout in milliseconds (default: 15 seconds).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Maximum HTTP response body size in bytes (default: 512 KiB).
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    /// Consecutive failures before opening the circuit breaker (default: 5).
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    /// Cooldown duration before half-open probe in milliseconds (default: 30 seconds).
    #[serde(default = "default_reset_timeout_ms")]
    pub reset_timeout_ms: u64,
    /// Optional custom HTTP headers.
    #[serde(default)]
    pub extra_headers: Vec<(String, String)>,
}

fn default_endpoint() -> String {
    "https://api.openai.com/v1/chat/completions".into()
}
fn default_timeout_ms() -> u64 {
    15_000
}
fn default_max_response_bytes() -> usize {
    512 * 1024
}
fn default_failure_threshold() -> u32 {
    5
}
fn default_reset_timeout_ms() -> u64 {
    30_000
}

/// Parsed chat completion result returned by [`AiCompletionProvider::complete`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiCompletionResult {
    /// Assistant message content returned by the model.
    pub content: String,
    /// Model identifier echoed by the provider.
    pub model: String,
    /// Optional prompt token usage reported by the provider.
    pub prompt_tokens: Option<u64>,
    /// Optional completion token usage reported by the provider.
    pub completion_tokens: Option<u64>,
    /// End-to-end request latency in milliseconds.
    pub latency_ms: u64,
}

/// Snapshot of runtime invocation metrics for an [`AiCompletionProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiCompletionMetricsView {
    /// Total completion requests attempted.
    pub requests: u64,
    /// Total completion requests that succeeded.
    pub succeeded: u64,
    /// Total completion requests that failed upstream.
    pub failed: u64,
    /// Total requests rejected while the circuit breaker was open.
    pub circuit_rejected: u64,
    /// Whether the circuit breaker is currently open or half-open probing.
    pub circuit_open: bool,
}

/// OpenAI-compatible HTTP chat-completion client with bounded responses and circuit breaking.
pub struct AiCompletionProvider {
    config: AiCompletionConfig,
    client: reqwest::Client,
    system_prompt: Option<CompiledTemplate>,
    user_prompt: CompiledTemplate,
    breaker: CircuitBreaker,
    requests: AtomicU64,
    succeeded: AtomicU64,
    failed: AtomicU64,
    circuit_rejected: AtomicU64,
}

impl AiCompletionProvider {
    /// Validate configuration and build an [`AiCompletionProvider`].
    pub fn new(config: AiCompletionConfig) -> Result<Self, AiCompletionError> {
        if config.name.trim().is_empty()
            || config.endpoint.trim().is_empty()
            || config.model.trim().is_empty()
        {
            return Err(AiCompletionError::Config(
                "AI completion name, endpoint, and model cannot be empty".into(),
            ));
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(config.timeout_ms.max(200)))
            .build()
            .map_err(|e| AiCompletionError::Config(e.to_string()))?;
        let breaker = CircuitBreaker::new(CircuitBreakerConfig {
            enabled: true,
            failure_threshold: config.failure_threshold.max(1),
            reset_timeout_ms: config.reset_timeout_ms.max(50),
            half_open_max_probes: 1,
        });
        Ok(Self {
            system_prompt: config
                .system_prompt
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(CompiledTemplate::new),
            user_prompt: CompiledTemplate::new(&config.user_prompt_template),
            config,
            client,
            breaker,
            requests: AtomicU64::new(0),
            succeeded: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            circuit_rejected: AtomicU64::new(0),
        })
    }

    /// Logical provider name.
    pub fn name(&self) -> &str {
        &self.config.name
    }

    /// Immutable reference to provider configuration.
    pub fn config(&self) -> &AiCompletionConfig {
        &self.config
    }

    /// Snapshot current atomic metrics and circuit-breaker state.
    pub fn metrics(&self) -> AiCompletionMetricsView {
        AiCompletionMetricsView {
            requests: self.requests.load(Ordering::Relaxed),
            succeeded: self.succeeded.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            circuit_rejected: self.circuit_rejected.load(Ordering::Relaxed),
            circuit_open: self.is_circuit_open(),
        }
    }

    /// Returns `true` when the failure circuit breaker is actively open (or probing half-open).
    pub fn is_circuit_open(&self) -> bool {
        let m = self.breaker.metrics();
        m.state == CircuitState::Open || m.half_open_in_flight > 0
    }

    /// Render the OpenAI-compatible chat-completions JSON request payload from `ctx`.
    pub fn build_request_body(&self, ctx: &Value) -> Value {
        let mut messages = Vec::with_capacity(2);
        if let Some(sys) = &self.system_prompt {
            messages.push(json!({
                "role": "system",
                "content": sys.render(ctx),
            }));
        }
        let user_prompt = self.user_prompt.render(ctx);
        messages.push(json!({
            "role": "user",
            "content": user_prompt,
        }));

        let mut body = Map::new();
        body.insert("model".into(), Value::String(self.config.model.clone()));
        body.insert("messages".into(), Value::Array(messages));
        if let Some(temp) = self.config.temperature {
            if let Some(n) = serde_json::Number::from_f64(temp as f64) {
                body.insert("temperature".into(), Value::Number(n));
            }
        }
        if let Some(max_tok) = self.config.max_tokens {
            body.insert("max_tokens".into(), Value::Number(max_tok.into()));
        }
        Value::Object(body)
    }

    /// Invoke the OpenAI-compatible chat completions API using template context `ctx`.
    pub async fn complete(&self, ctx: &Value) -> Result<AiCompletionResult, AiCompletionError> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let Some(probe) = self.breaker.try_acquire() else {
            self.circuit_rejected.fetch_add(1, Ordering::Relaxed);
            return Err(AiCompletionError::CircuitOpen);
        };

        let started = Instant::now();
        let req_body = self.build_request_body(ctx);
        match self.send_completion_request(&req_body, started).await {
            Ok(res) => {
                probe.record_success();
                self.succeeded.fetch_add(1, Ordering::Relaxed);
                Ok(res)
            }
            Err(err) => {
                probe.record_failure();
                self.failed.fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
        }
    }

    /// Transform a [`TransformMessage`] by invoking AI completion and replacing its payload.
    pub async fn complete_transform_message(
        &self,
        msg: &TransformMessage,
        output_topic: Option<&str>,
    ) -> Result<TransformMessage, AiCompletionError> {
        let payload_val = serde_json::from_slice::<Value>(&msg.payload)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&msg.payload).into_owned()));
        let ctx = json!({
            "topic": msg.topic,
            "clientid": msg.client_id,
            "username": msg.username,
            "qos": msg.qos,
            "retain": msg.retain,
            "payload": payload_val,
        });
        let result = self.complete(&ctx).await?;
        let mut out = msg.clone();
        if let Some(tpl) = output_topic {
            let rendered = render_template(tpl, &ctx);
            if !rendered.is_empty() {
                out.topic = rendered;
            }
        }
        out.payload = result.content.into_bytes();
        Ok(out)
    }

    async fn send_completion_request(
        &self,
        body: &Value,
        started: Instant,
    ) -> Result<AiCompletionResult, AiCompletionError> {
        let mut req = self.client.post(&self.config.endpoint).json(body);
        if let Some(key) = &self.config.api_key {
            if !key.trim().is_empty() {
                req = req.header("authorization", format!("Bearer {}", key.trim()));
            }
        }
        for (k, v) in &self.config.extra_headers {
            req = req.header(k.as_str(), v.as_str());
        }

        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                AiCompletionError::Timeout(e.to_string())
            } else {
                AiCompletionError::Transport(e.to_string())
            }
        })?;
        let status = resp.status();
        let max_bytes = self.config.max_response_bytes.max(1024);
        let raw = relayx_common::http::read_bounded_body(resp, max_bytes)
            .await
            .map_err(|e| match e {
                relayx_common::http::BoundedBodyError::TooLarge { .. } => {
                    AiCompletionError::ResponseTooLarge(e.to_string())
                }
                relayx_common::http::BoundedBodyError::Timeout(m) => AiCompletionError::Timeout(m),
                relayx_common::http::BoundedBodyError::Transport(m) => {
                    AiCompletionError::Transport(m)
                }
            })?;

        if !status.is_success() {
            return Err(AiCompletionError::Http {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&raw).into_owned(),
            });
        }

        parse_openai_chat_response(
            &raw,
            &self.config.model,
            started.elapsed().as_millis() as u64,
        )
    }
}

fn parse_openai_chat_response(
    raw: &[u8],
    fallback_model: &str,
    latency_ms: u64,
) -> Result<AiCompletionResult, AiCompletionError> {
    let json: Value = serde_json::from_slice(raw).map_err(|e| {
        AiCompletionError::Protocol(format!("invalid AI completion JSON response: {}", e))
    })?;
    let content = json
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
        .and_then(|first| {
            first
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(|v| v.as_str())
                .or_else(|| first.get("text").and_then(|v| v.as_str()))
        })
        .ok_or_else(|| {
            AiCompletionError::Protocol(
                "AI completion response missing choices[0].message.content".into(),
            )
        })?
        .to_string();
    let model = json
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or(fallback_model)
        .to_string();
    let prompt_tokens = json
        .get("usage")
        .and_then(|u| u.get("prompt_tokens"))
        .and_then(|v| v.as_u64());
    let completion_tokens = json
        .get("usage")
        .and_then(|u| u.get("completion_tokens"))
        .and_then(|v| v.as_u64());
    Ok(AiCompletionResult {
        content,
        model,
        prompt_tokens,
        completion_tokens,
        latency_ms,
    })
}
