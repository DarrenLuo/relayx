//! Rule action types, output commands, views, and action dispatch helpers for [`crate::RuleEngine`].

use crate::sql::{lookup_json_path, CompiledTemplate};
use crate::{CompiledRule, RuleEngine};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::{runtime::Handle, sync::OwnedSemaphorePermit};

/// Action executed for each row produced by a matching SQL rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum RuleAction {
    /// Republish the rule output to an MQTT topic (supports `${field}` templates).
    Republish {
        /// Destination MQTT topic template.
        topic: String,
        /// Target MQTT QoS (`0`, `1`, or `2`).
        #[serde(default)]
        qos: u8,
        /// Target MQTT retain flag.
        #[serde(default)]
        retain: bool,
        /// Optional payload template (defaults to JSON-encoded SELECT result).
        payload_template: Option<String>,
    },
    /// Send the rule output via asynchronous HTTP POST JSON webhook.
    Webhook {
        /// Destination URL template.
        url: String,
        /// Optional HTTP request headers `(name, value_template)`.
        #[serde(default)]
        headers: Vec<(String, String)>,
    },
    /// Forward the rule output to a named Data Bridge sink.
    Bridge {
        /// Target bridge name (also accepts `"bridge_id"`).
        #[serde(alias = "bridge_id")]
        name: String,
        /// Optional payload template overriding default JSON encoding.
        #[serde(default)]
        payload_template: Option<String>,
    },
    /// Invoke a registered OpenAI-compatible AI completion provider.
    #[serde(alias = "ai_completion")]
    AiCompletion {
        /// Registered [`crate::AiCompletionProvider`] name.
        provider: String,
        /// Optional MQTT topic template to republish the LLM response text.
        #[serde(default)]
        output_topic: Option<String>,
        /// Target QoS for the republished response (`0..=2`).
        #[serde(default)]
        qos: u8,
        /// Target retain flag for the republished response.
        #[serde(default)]
        retain: bool,
    },
    /// Emit a structured `tracing::info!` log record.
    Console,
}

/// Command delivered to the broker's republish callback by a [`RuleAction::Republish`] or AI action.
#[derive(Debug, Clone)]
pub struct RepublishCommand {
    /// Rendered target MQTT topic.
    pub topic: String,
    /// Rendered payload bytes.
    pub payload: Vec<u8>,
    /// Target MQTT QoS.
    pub qos: u8,
    /// Target MQTT retain flag.
    pub retain: bool,
}

/// Command delivered to the Data Bridge callback by a [`RuleAction::Bridge`] action.
#[derive(Debug, Clone)]
pub struct BridgeCommand {
    /// Target bridge identifier.
    pub bridge_name: String,
    /// Logical MQTT topic of the originating event.
    pub topic: String,
    /// Rendered payload bytes.
    pub payload: Vec<u8>,
    /// Originating message QoS.
    pub qos: u8,
    /// Originating message retain flag.
    pub retain: bool,
    /// Originating client ID.
    pub client_id: String,
    /// Optional originating username.
    pub username: Option<String>,
    /// Structured JSON output produced by the SQL query.
    pub output: Value,
}

/// Callback invoked by [`RuleEngine`] to republish MQTT messages into the broker.
pub type RepublishCallback = Arc<dyn Fn(RepublishCommand) + Send + Sync>;
/// Callback invoked by [`RuleEngine`] to forward rule outputs to Data Bridges.
pub type BridgeCallback = Arc<dyn Fn(BridgeCommand) + Send + Sync>;

/// Read-only view of a compiled SQL rule and its live execution counters.
#[derive(Debug, Clone, Serialize)]
pub struct RuleView {
    /// Unique rule identifier.
    pub id: String,
    /// Human-readable rule name.
    pub name: String,
    /// Raw EMQX SQL statement.
    pub sql: String,
    /// Configured action definitions in JSON form.
    pub actions: Vec<Value>,
    /// Whether the rule is currently enabled.
    pub enable: bool,
    /// Optional rule description.
    pub description: String,
    /// Live evaluation and action metrics.
    pub metrics: RuleMetricsView,
}

/// Live evaluation and action-dispatch counters for a single rule.
#[derive(Debug, Clone, Serialize)]
pub struct RuleMetricsView {
    /// Events whose topic matched the rule's `FROM` clause.
    pub matched: u64,
    /// Output rows produced after evaluating `WHERE` / `FOREACH`.
    pub passed: u64,
    /// Actions that completed successfully.
    pub actions_success: u64,
    /// Actions that failed to execute or dispatch.
    pub actions_failed: u64,
}

pub(crate) struct DispatchCtx<'a> {
    pub(crate) output: &'a Value,
    pub(crate) topic: &'a str,
    pub(crate) qos: u8,
    pub(crate) retain: bool,
    pub(crate) client_id: &'a str,
    pub(crate) username: Option<&'a str>,
}

pub(crate) enum CompiledAction {
    Republish {
        topic: CompiledTemplate,
        qos: u8,
        retain: bool,
        payload_template: Option<CompiledTemplate>,
    },
    Webhook {
        url: Box<WebhookUrl>,
        headers: Vec<(String, CompiledTemplate)>,
    },
    Bridge {
        name: String,
        payload_template: Option<CompiledTemplate>,
    },
    AiCompletion {
        provider: String,
        output_topic: Option<CompiledTemplate>,
        qos: u8,
        retain: bool,
    },
    Console,
}

impl CompiledAction {
    pub(crate) fn compile(action: RuleAction) -> Result<Self, String> {
        Ok(match action {
            RuleAction::Republish {
                topic,
                qos,
                retain,
                payload_template,
            } => Self::Republish {
                topic: CompiledTemplate::new(&topic),
                qos,
                retain,
                payload_template: payload_template.as_deref().map(CompiledTemplate::new),
            },
            RuleAction::Webhook { url, headers } => Self::Webhook {
                url: Box::new(WebhookUrl::compile(&url)?),
                headers: headers
                    .into_iter()
                    .map(|(k, v)| (k, CompiledTemplate::new(&v)))
                    .collect(),
            },
            RuleAction::Bridge {
                name,
                payload_template,
            } => Self::Bridge {
                name,
                payload_template: payload_template.as_deref().map(CompiledTemplate::new),
            },
            RuleAction::AiCompletion {
                provider,
                output_topic,
                qos,
                retain,
            } => Self::AiCompletion {
                provider,
                output_topic: output_topic.as_deref().map(CompiledTemplate::new),
                qos,
                retain,
            },
            RuleAction::Console => Self::Console,
        })
    }
}

pub(crate) struct WebhookUrl {
    template: CompiledTemplate,
    pinned_origin: String,
    username: String,
    password: Option<String>,
}

impl WebhookUrl {
    fn compile(raw: &str) -> Result<Self, String> {
        let Some((scheme, rest)) = raw.split_once("://") else {
            return Err("webhook URL must start with http:// or https://".into());
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap();
        if raw.chars().any(char::is_control)
            || !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
            || authority.is_empty()
            || authority.contains("${")
            || raw.contains('\\')
        {
            return Err("invalid webhook URL or dynamic authority".into());
        }
        let template = CompiledTemplate::new(raw);
        let probe = template.render_with(|_| Some("placeholder".into()));
        if probe.contains("${") {
            return Err("unterminated webhook URL placeholder".into());
        }
        let url = Url::parse(&probe).map_err(|e| format!("invalid webhook URL: {e}"))?;
        Ok(Self {
            template,
            pinned_origin: url.origin().ascii_serialization(),
            username: url.username().into(),
            password: url.password().map(str::to_owned),
        })
    }

    fn render(&self, output: &Value) -> Option<Url> {
        let rendered = self.template.render_with(|key| {
            let owned;
            let value = match lookup_json_path(output, key) {
                Some(Value::String(s)) => s.as_str(),
                Some(Value::Null) => "",
                Some(v) => {
                    owned = v.to_string();
                    &owned
                }
                None => {
                    owned = format!("${{{key}}}");
                    &owned
                }
            };
            Some(match value {
                "." => "%2E".into(),
                ".." => "%2E%2E".into(),
                _ => relayx_common::url::percent_encode_segment(value),
            })
        });
        let url = Url::parse(&protect_dot_segments(&rendered)).ok()?;
        (matches!(url.scheme(), "http" | "https")
            && url.origin().ascii_serialization() == self.pinned_origin
            && url.username() == self.username
            && url.password() == self.password.as_deref())
        .then_some(url)
    }
}

// WHATWG URL parsers normalize even percent-encoded dots. Escape the percent
// signs once more on standalone path segments before handing them to reqwest.
fn protect_dot_segments(rendered: &str) -> String {
    let end = rendered.find(['?', '#']).unwrap_or(rendered.len());
    let mut out = String::with_capacity(rendered.len());
    for (i, segment) in rendered[..end].split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        match segment.to_ascii_lowercase().as_str() {
            "." | "%2e" => out.push_str("%252E"),
            ".." | ".%2e" | "%2e." | "%2e%2e" => out.push_str("%252E%252E"),
            _ => out.push_str(segment),
        }
    }
    out.push_str(&rendered[end..]);
    out
}

impl RuleEngine {
    pub(crate) fn dispatch_actions(&self, rule: &Arc<CompiledRule>, ctx: &DispatchCtx<'_>) {
        for action in &rule.actions {
            match action {
                CompiledAction::Republish {
                    topic: target_tpl,
                    qos,
                    retain,
                    payload_template,
                } => self.dispatch_republish(
                    rule,
                    ctx.output,
                    target_tpl,
                    *qos,
                    *retain,
                    payload_template.as_ref(),
                ),
                CompiledAction::Webhook { url, headers } => {
                    self.dispatch_webhook(rule, ctx.output, url, headers);
                }
                CompiledAction::Bridge {
                    name,
                    payload_template,
                } => self.dispatch_bridge(rule, ctx, name, payload_template.as_ref()),
                CompiledAction::AiCompletion {
                    provider,
                    output_topic,
                    qos,
                    retain,
                } => self.dispatch_ai_completion(
                    rule,
                    ctx.output,
                    provider,
                    output_topic.as_ref(),
                    *qos,
                    *retain,
                ),
                CompiledAction::Console => {
                    tracing::info!(rule_id = %rule.meta.id, output = %ctx.output, "Rule triggered");
                    rule.actions_success.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn dispatch_republish(
        &self,
        rule: &Arc<CompiledRule>,
        output: &Value,
        target_tpl: &CompiledTemplate,
        out_qos: u8,
        out_retain: bool,
        payload_template: Option<&CompiledTemplate>,
    ) {
        let Some(cb) = self.republish_cb.read().clone() else {
            return;
        };
        let target_topic = target_tpl.render(output);
        let out_payload = match payload_template {
            Some(tpl) => tpl.render(output).into_bytes(),
            None => serde_json::to_vec(output).unwrap_or_default(),
        };
        cb(RepublishCommand {
            topic: target_topic,
            payload: out_payload,
            qos: out_qos,
            retain: out_retain,
        });
        rule.actions_success.fetch_add(1, Ordering::Relaxed);
    }

    fn async_slot(&self, rule: &CompiledRule) -> Option<(Handle, OwnedSemaphorePermit)> {
        if let Ok(handle) = Handle::try_current() {
            if let Ok(permit) = self.async_action_sem.clone().try_acquire_owned() {
                return Some((handle, permit));
            }
        }
        rule.actions_failed.fetch_add(1, Ordering::Relaxed);
        None
    }

    fn dispatch_webhook(
        &self,
        rule: &Arc<CompiledRule>,
        output: &Value,
        url: &WebhookUrl,
        headers: &[(String, CompiledTemplate)],
    ) {
        let Some((handle, permit)) = self.async_slot(rule) else {
            return;
        };
        let Some(url) = url.render(output) else {
            rule.actions_failed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let mut req = self.http_client.post(url).json(output);
        for (key, value) in headers {
            req = req.header(key, value.render(output));
        }
        let rule = Arc::clone(rule);
        handle.spawn(async move {
            let _permit = permit;
            if req.send().await.is_ok_and(|res| res.status().is_success()) {
                rule.actions_success.fetch_add(1, Ordering::Relaxed);
            } else {
                rule.actions_failed.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    fn dispatch_bridge(
        &self,
        rule: &Arc<CompiledRule>,
        ctx: &DispatchCtx<'_>,
        name: &str,
        payload_template: Option<&CompiledTemplate>,
    ) {
        let Some(cb) = self.bridge_cb.read().clone() else {
            rule.actions_failed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let out_payload = match payload_template {
            Some(tpl) => tpl.render(ctx.output).into_bytes(),
            None => serde_json::to_vec(ctx.output).unwrap_or_default(),
        };
        cb(BridgeCommand {
            bridge_name: name.to_string(),
            topic: ctx.topic.to_string(),
            payload: out_payload,
            qos: ctx.qos,
            retain: ctx.retain,
            client_id: ctx.client_id.to_string(),
            username: ctx.username.map(|u| u.to_string()),
            output: ctx.output.clone(),
        });
        rule.actions_success.fetch_add(1, Ordering::Relaxed);
    }

    fn dispatch_ai_completion(
        &self,
        rule: &Arc<CompiledRule>,
        output: &Value,
        provider: &str,
        output_topic: Option<&CompiledTemplate>,
        out_qos: u8,
        out_retain: bool,
    ) {
        let Some(ai_prov) = self.get_ai_provider(provider) else {
            rule.actions_failed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let callback = self.republish_cb.read().clone();
        if output_topic.is_some() && callback.is_none() {
            rule.actions_failed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some((handle, permit)) = self.async_slot(rule) else {
            return;
        };
        let republish = if let Some((tpl, cb)) = output_topic.zip(callback) {
            let topic = tpl.render(output);
            if topic.is_empty() {
                rule.actions_failed.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Some((cb, topic))
        } else {
            None
        };
        let ctx_val = output.clone();
        let rule_c = Arc::clone(rule);
        let qos_v = out_qos.min(2);
        handle.spawn(async move {
            let _permit = permit;
            match ai_prov.complete(&ctx_val).await {
                Ok(res) => {
                    if let Some((cb, topic)) = republish {
                        cb(RepublishCommand {
                            topic,
                            payload: res.content.into_bytes(),
                            qos: qos_v,
                            retain: out_retain,
                        });
                    }
                    rule_c.actions_success.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    rule_c.actions_failed.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }
}

pub(crate) fn rule_to_view(r: &CompiledRule) -> RuleView {
    RuleView {
        id: r.meta.id.clone(),
        name: r.meta.name.clone(),
        sql: r.meta.sql.clone(),
        actions: r.meta.actions.clone(),
        enable: r.meta.enable,
        description: r.meta.description.clone(),
        metrics: RuleMetricsView {
            matched: r.matched.load(Ordering::Relaxed),
            passed: r.passed.load(Ordering::Relaxed),
            actions_success: r.actions_success.load(Ordering::Relaxed),
            actions_failed: r.actions_failed.load(Ordering::Relaxed),
        },
    }
}
