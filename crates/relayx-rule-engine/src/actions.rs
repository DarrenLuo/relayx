//! Rule action types, output commands, views, and action dispatch helpers for [`crate::RuleEngine`].

use crate::sql::render_template;
use crate::{CompiledRule, RuleEngine};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::sync::Arc;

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

impl RuleEngine {
    pub(crate) fn dispatch_actions(&self, rule: &Arc<CompiledRule>, ctx: &DispatchCtx<'_>) {
        for action in &rule.actions {
            match action {
                RuleAction::Republish {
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
                    payload_template.as_deref(),
                ),
                RuleAction::Webhook { url, headers } => {
                    self.dispatch_webhook(rule, ctx.output, url, headers);
                }
                RuleAction::Bridge {
                    name,
                    payload_template,
                } => self.dispatch_bridge(rule, ctx, name, payload_template.as_deref()),
                RuleAction::AiCompletion {
                    provider,
                    output_topic,
                    qos,
                    retain,
                } => self.dispatch_ai_completion(
                    rule,
                    ctx.output,
                    provider,
                    output_topic.as_deref(),
                    *qos,
                    *retain,
                ),
                RuleAction::Console => {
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
        target_tpl: &str,
        out_qos: u8,
        out_retain: bool,
        payload_template: Option<&str>,
    ) {
        let Some(cb) = self.republish_cb.read().clone() else {
            return;
        };
        let target_topic = render_template(target_tpl, output);
        let out_payload = match payload_template {
            Some(tpl) => render_template(tpl, output).into_bytes(),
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

    fn dispatch_webhook(
        &self,
        rule: &Arc<CompiledRule>,
        output: &Value,
        url: &str,
        headers: &[(String, String)],
    ) {
        let client = self.http_client.clone();
        let rendered_url = render_template(url, output);
        let rendered_headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.clone(), render_template(v, output)))
            .collect();
        let body = output.clone();
        let rule_c = Arc::clone(rule);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut req = client.post(&rendered_url).json(&body);
                for (k, v) in rendered_headers {
                    req = req.header(k, v);
                }
                match req.send().await {
                    Ok(r) if r.status().is_success() => {
                        rule_c.actions_success.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        rule_c.actions_failed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        } else {
            rule.actions_failed.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn dispatch_bridge(
        &self,
        rule: &Arc<CompiledRule>,
        ctx: &DispatchCtx<'_>,
        name: &str,
        payload_template: Option<&str>,
    ) {
        let Some(cb) = self.bridge_cb.read().clone() else {
            rule.actions_failed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let out_payload = match payload_template {
            Some(tpl) => render_template(tpl, ctx.output).into_bytes(),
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
        output_topic: Option<&str>,
        out_qos: u8,
        out_retain: bool,
    ) {
        let Some(ai_prov) = self.get_ai_provider(provider) else {
            rule.actions_failed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let republish = if let Some(tpl) = output_topic {
            let topic = render_template(tpl, output);
            let Some(cb) = self
                .republish_cb
                .read()
                .clone()
                .filter(|_| !topic.is_empty())
            else {
                rule.actions_failed.fetch_add(1, Ordering::Relaxed);
                return;
            };
            Some((cb, topic))
        } else {
            None
        };
        let ctx_val = output.clone();
        let rule_c = Arc::clone(rule);
        let qos_v = out_qos.min(2);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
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
        } else {
            rule.actions_failed.fetch_add(1, Ordering::Relaxed);
        }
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
