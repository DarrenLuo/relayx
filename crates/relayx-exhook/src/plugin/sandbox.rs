//! Safe zero-`unsafe`, fuel-metered declarative/expression sandbox runtime for in-process plugins.
//!
//! Every rule inspection, condition check, string scan, and action step deducts fuel from a
//! per-invocation `FuelMeter` bounded by [`PluginManifest::max_fuel`]. Output payload mutations
//! are capped at [`MAX_OUTPUT_PAYLOAD_BYTES`], preventing infinite loops, CPU starvation, or OOM.

use super::script::{
    is_valid_publish_topic, MatchField, MatchOp, RuleCondition, SandboxScript, ScriptAction,
};
pub use super::script::{MAX_ACTIONS_PER_RULE, MAX_CONDITIONS_PER_RULE, MAX_RULES_PER_SCRIPT};
use super::{compute_avg_exec_us, EmqxPlugin, PluginError, PluginManifest, PluginMetricsView};
use crate::topic::topic_matches_filter;
use crate::types::{HookMessage, HookOutcome, HookPoint, HookRequest, HookValue};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Default per-invocation execution fuel budget for sandboxed plugins.
pub const DEFAULT_MAX_FUEL: u64 = 10_000;

/// Maximum output payload byte size produced by a sandboxed plugin action (1 MiB).
pub const MAX_OUTPUT_PAYLOAD_BYTES: usize = 1_048_576;

/// Error returned when a sandboxed evaluation exceeds its configured fuel budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuelExhausted {
    /// Total fuel units consumed up to termination.
    pub consumed: u64,
    /// Configured maximum fuel limit.
    pub limit: u64,
}

struct FuelMeter {
    consumed: u64,
    limit: u64,
}

impl FuelMeter {
    fn new(limit: u64) -> Self {
        Self { consumed: 0, limit }
    }

    #[inline]
    fn consume(&mut self, cost: u64) -> Result<(), FuelExhausted> {
        let next = self.consumed.saturating_add(cost.max(1));
        if next > self.limit {
            self.consumed = self.limit;
            return Err(FuelExhausted {
                consumed: self.consumed,
                limit: self.limit,
            });
        }
        self.consumed = next;
        Ok(())
    }
}

/// Detailed result from a single [`SandboxedScriptPlugin::evaluate`] execution.
#[derive(Debug, Clone)]
pub struct SandboxEvalReport {
    /// Resulting hook outcome to feed back into `ExHookManager`.
    pub outcome: HookOutcome,
    /// Total fuel units consumed during this invocation.
    pub fuel_consumed: u64,
    /// Number of rules that matched during evaluation.
    pub matched_rules: usize,
}

/// Zero-`unsafe`, fuel-metered in-process script plugin implementing [`EmqxPlugin`].
pub struct SandboxedScriptPlugin {
    manifest: PluginManifest,
    script: SandboxScript,
    effective_max_fuel: u64,
    executions: AtomicU64,
    errors: AtomicU64,
    fuel_exhausted: AtomicU64,
    total_fuel_consumed: AtomicU64,
    total_exec_ns: AtomicU64,
}

impl SandboxedScriptPlugin {
    /// Construct and statically validate a new [`SandboxedScriptPlugin`].
    pub fn new(manifest: PluginManifest, script: SandboxScript) -> Result<Self, PluginError> {
        script.validate(manifest.max_fuel)?;
        let effective_max_fuel = match script.max_fuel {
            Some(override_fuel) if override_fuel > 0 => override_fuel.min(manifest.max_fuel),
            _ => manifest.max_fuel,
        };
        Ok(Self {
            manifest,
            script,
            effective_max_fuel,
            executions: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            fuel_exhausted: AtomicU64::new(0),
            total_fuel_consumed: AtomicU64::new(0),
            total_exec_ns: AtomicU64::new(0),
        })
    }

    /// Return the configured effective fuel ceiling per hook invocation.
    #[inline]
    pub fn effective_max_fuel(&self) -> u64 {
        self.effective_max_fuel
    }
}

/// Accumulated hook mutations collected during sandbox or VM evaluation.
#[derive(Default)]
pub(crate) struct EvalEffects {
    msg_override: Option<HookMessage>,
    props_override: Option<HashMap<String, String>>,
    pub(crate) bool_decision: Option<bool>,
    pub(crate) dropped: bool,
    pub(crate) stopped: bool,
}

impl EvalEffects {
    pub(crate) fn current_msg<'a>(&'a self, req: &'a HookRequest) -> Option<&'a HookMessage> {
        self.msg_override.as_ref().or(req.message.as_ref())
    }

    fn message_mut(&mut self, req: &HookRequest) -> Option<&mut HookMessage> {
        let original = req.message.as_ref()?;
        Some(self.msg_override.get_or_insert_with(|| original.clone()))
    }

    pub(crate) fn rewrite_topic(&mut self, req: &HookRequest, topic: String) {
        if is_valid_publish_topic(&topic) {
            if let Some(msg) = self.message_mut(req) {
                msg.topic = topic;
            }
        }
    }

    pub(crate) fn prefix_topic(&mut self, req: &HookRequest, prefix: &str) {
        if let Some(msg) = self.current_msg(req) {
            if prefix.len().saturating_add(msg.topic.len()) <= u16::MAX as usize {
                self.rewrite_topic(req, format!("{}{}", prefix, msg.topic));
            }
        }
    }

    pub(crate) fn set_payload(&mut self, req: &HookRequest, payload: &[u8]) {
        if payload.len() > MAX_OUTPUT_PAYLOAD_BYTES {
            return;
        }
        if let Some(msg) = &mut self.msg_override {
            msg.payload.clear();
            msg.payload.extend_from_slice(payload);
        } else if let Some(msg) = &req.message {
            self.msg_override = Some(HookMessage {
                node: msg.node.clone(),
                id: msg.id.clone(),
                qos: msg.qos,
                from: msg.from.clone(),
                topic: msg.topic.clone(),
                payload: payload.to_vec(),
                retain: msg.retain,
                timestamp: msg.timestamp,
                headers: msg.headers.clone(),
            });
        }
    }

    pub(crate) fn add_user_property(&mut self, req: &HookRequest, key: String, value: String) {
        if let Some(msg) = self.message_mut(req) {
            msg.headers.insert(key, value);
        } else {
            self.props_override
                .get_or_insert_with(|| req.props.clone())
                .insert(key, value);
        }
    }

    pub(crate) fn field_bytes<'a>(
        &'a self,
        req: &'a HookRequest,
        field: &MatchField,
    ) -> Option<&'a [u8]> {
        let msg = self.current_msg(req);
        let value = match field {
            MatchField::Payload => return msg.map(|m| m.payload.as_slice()),
            MatchField::Topic => msg.map(|m| &m.topic).or(req.topic.as_ref()),
            MatchField::ClientId => req
                .clientinfo
                .as_ref()
                .map(|c| &c.clientid)
                .or_else(|| req.conninfo.as_ref().map(|c| &c.clientid))
                .or_else(|| msg.map(|m| &m.from)),
            MatchField::Username => req
                .clientinfo
                .as_ref()
                .map(|c| &c.username)
                .or_else(|| req.conninfo.as_ref().map(|c| &c.username)),
            MatchField::PeerHost => req
                .clientinfo
                .as_ref()
                .map(|c| &c.peerhost)
                .or_else(|| req.conninfo.as_ref().map(|c| &c.peerhost)),
            MatchField::Header(key) => msg
                .and_then(|m| m.headers.get(key))
                .or_else(|| self.props_override.as_ref().unwrap_or(&req.props).get(key)),
        };
        value.map(String::as_bytes)
    }

    pub(crate) fn into_outcome(self) -> HookOutcome {
        if self.dropped {
            return HookOutcome::StopAndReturn {
                value: HookValue::DropMessage,
            };
        }
        if let Some(allow) = self.bool_decision {
            return HookOutcome::StopAndReturn {
                value: HookValue::Bool(allow),
            };
        }
        if let Some(msg) = self.msg_override {
            return wrap_outcome(self.stopped, HookValue::Message(msg));
        }
        if let Some(props) = self.props_override {
            return wrap_outcome(self.stopped, HookValue::Props(props));
        }
        if self.stopped {
            HookOutcome::StopAndReturn {
                value: HookValue::Empty,
            }
        } else {
            HookOutcome::Ignore
        }
    }
}

fn wrap_outcome(stopped: bool, value: HookValue) -> HookOutcome {
    if stopped {
        HookOutcome::StopAndReturn { value }
    } else {
        HookOutcome::Continue { value }
    }
}

impl SandboxedScriptPlugin {
    /// Synchronously evaluate the sandboxed script against `req` under strict fuel metering.
    pub fn evaluate(
        &self,
        hook: HookPoint,
        req: &HookRequest,
    ) -> Result<SandboxEvalReport, FuelExhausted> {
        let mut meter = FuelMeter::new(self.effective_max_fuel);
        let mut effects = EvalEffects::default();
        let mut matched_rules = 0usize;

        for rule in &self.script.rules {
            meter.consume(1)?;
            if !rule.hooks.is_empty() && !rule.hooks.contains(&hook) {
                continue;
            }
            if !eval_conditions(&rule.conditions, req, &effects, &mut meter)? {
                continue;
            }
            matched_rules += 1;
            apply_rule_actions(&rule.actions, req, &mut effects, &mut meter)?;
            if rule.stop_on_match || effects.stopped || effects.dropped {
                effects.stopped = true;
                break;
            }
        }

        Ok(SandboxEvalReport {
            outcome: effects.into_outcome(),
            fuel_consumed: meter.consumed,
            matched_rules,
        })
    }
}

#[async_trait]
impl EmqxPlugin for SandboxedScriptPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    async fn on_hook(&self, hook: HookPoint, req: &HookRequest) -> HookOutcome {
        let started = Instant::now();
        let res = self.evaluate(hook, req);
        let elapsed_ns = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.executions.fetch_add(1, Ordering::Relaxed);
        self.total_exec_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
        match res {
            Ok(report) => {
                self.total_fuel_consumed
                    .fetch_add(report.fuel_consumed, Ordering::Relaxed);
                report.outcome
            }
            Err(exhausted) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
                self.fuel_exhausted.fetch_add(1, Ordering::Relaxed);
                self.total_fuel_consumed
                    .fetch_add(exhausted.consumed, Ordering::Relaxed);
                tracing::warn!(
                    plugin = %self.manifest.name,
                    hook = %hook,
                    consumed = exhausted.consumed,
                    limit = exhausted.limit,
                    "Sandboxed plugin exceeded fuel budget; returning Ignore"
                );
                HookOutcome::Ignore
            }
        }
    }

    fn metrics(&self) -> PluginMetricsView {
        let executions = self.executions.load(Ordering::Relaxed);
        let total_exec_ns = self.total_exec_ns.load(Ordering::Relaxed);
        PluginMetricsView {
            executions,
            errors: self.errors.load(Ordering::Relaxed),
            fuel_exhausted: self.fuel_exhausted.load(Ordering::Relaxed),
            total_fuel_consumed: self.total_fuel_consumed.load(Ordering::Relaxed),
            avg_exec_us: compute_avg_exec_us(total_exec_ns, executions),
            pooling_enabled: false,
        }
    }
}

fn eval_conditions(
    conditions: &[RuleCondition],
    req: &HookRequest,
    effects: &EvalEffects,
    meter: &mut FuelMeter,
) -> Result<bool, FuelExhausted> {
    for cond in conditions {
        meter.consume(1)?;
        if !eval_single_condition(cond, req, effects, meter)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn eval_single_condition(
    cond: &RuleCondition,
    req: &HookRequest,
    effects: &EvalEffects,
    meter: &mut FuelMeter,
) -> Result<bool, FuelExhausted> {
    match &cond.op {
        MatchOp::PayloadLenGt(threshold) => {
            let len = effects
                .current_msg(req)
                .map(|m| m.payload.len())
                .unwrap_or(0);
            return Ok(len > *threshold);
        }
        MatchOp::PayloadLenLt(threshold) => {
            let len = effects
                .current_msg(req)
                .map(|m| m.payload.len())
                .unwrap_or(0);
            return Ok(len < *threshold);
        }
        _ => {}
    }

    // Charge fuel proportional to raw byte length BEFORE allocating/converting UTF-8 payload
    let bytes = effects.field_bytes(req, &cond.field).unwrap_or_default();
    let scan_cost = (bytes.len() / 256) as u64;
    if scan_cost > 0 {
        meter.consume(scan_cost)?;
    }

    let extracted = String::from_utf8_lossy(bytes);
    let val = extracted.as_ref();

    let matched = match &cond.op {
        MatchOp::Equals(target) => val == target,
        MatchOp::NotEquals(target) => val != target,
        MatchOp::Prefix(p) => val.starts_with(p.as_str()),
        MatchOp::Suffix(s) => val.ends_with(s.as_str()),
        MatchOp::Contains(sub) => val.contains(sub.as_str()),
        MatchOp::TopicFilter(filter) => topic_matches_filter(val, filter),
        MatchOp::PayloadLenGt(_) | MatchOp::PayloadLenLt(_) => unreachable!(),
    };
    Ok(matched)
}

fn apply_rule_actions(
    actions: &[ScriptAction],
    req: &HookRequest,
    effects: &mut EvalEffects,
    meter: &mut FuelMeter,
) -> Result<(), FuelExhausted> {
    for action in actions {
        meter.consume(1)?;
        match action {
            ScriptAction::Allow => {
                effects.bool_decision = Some(true);
                effects.stopped = true;
                break;
            }
            ScriptAction::Deny => {
                effects.bool_decision = Some(false);
                effects.stopped = true;
                break;
            }
            ScriptAction::Drop => {
                effects.dropped = true;
                effects.stopped = true;
                break;
            }
            ScriptAction::RewriteTopic { topic } => effects.rewrite_topic(req, topic.clone()),
            ScriptAction::PrefixTopic { prefix } => effects.prefix_topic(req, prefix),
            ScriptAction::SetPayload { payload } => effects.set_payload(req, payload.as_bytes()),
            ScriptAction::AddUserProperty { key, value } => {
                effects.add_user_property(req, key.clone(), value.clone());
            }
            ScriptAction::Stop => {
                effects.stopped = true;
                break;
            }
        }
    }
    Ok(())
}
