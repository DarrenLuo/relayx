//! EMQX-compatible SQL Rule Engine, Message Transformation & Schema Validation
//! (`emqx_rule_engine` + `emqx_message_transformation` + `emqx_schema_registry` + `emqx_schema_validation`).
//!
//! Supports full EMQX SQL syntax including:
//! - `SELECT payload.temp AS temperature, topic, clientid, qos FROM "sensors/#" WHERE payload.temp > 30 AND qos >= 1`
//! - Single and nested `FOREACH payload.sensors AS s DO s.name, s.val INCASE s.val > 10 FROM "sensors/#" WHERE qos >= 1`
//! - `CASE WHEN ... THEN ... ELSE ... END`, nested JSON paths & array indexing, `LIKE`, `IN`, `IS NULL`,
//!   arithmetic (`+ - * / %`), 50+ EMQX built-in functions, and EMQX lifecycle event topics (`$events/*`).
//!
//! Actions supported:
//! - `republish`: republish transformed JSON payload to a target MQTT topic (with `${field}` templates)
//! - `webhook`: asynchronous HTTP POST JSON delivery with retry via `reqwest`
//! - `bridge`: dispatch output into a configured `relayx-bridges` Data Bridge sink
//! - `ai_completion`: invoke an OpenAI-compatible LLM provider and optionally republish its completion
//! - `console`: structured audit logging

mod actions;
pub mod ai_completion;
pub mod events;
pub mod schema;
pub mod sql;
pub mod transform;

pub use actions::{
    BridgeCallback, BridgeCommand, RepublishCallback, RepublishCommand, RuleAction,
    RuleMetricsView, RuleView,
};
pub use ai_completion::{
    AiCompletionConfig, AiCompletionError, AiCompletionMetricsView, AiCompletionProvider,
    AiCompletionResult,
};
pub use events::{EmqxEvent, RuleEvent};
pub use schema::{
    decode_avro_to_json, decode_protobuf_to_json, encode_confluent_wire_envelope,
    parse_avro_schema, parse_confluent_wire_envelope, parse_proto_schema,
    strip_confluent_proto_message_indexes, validate_avro_binary, validate_json_schema,
    validate_protobuf_binary, AvroFieldDesc, AvroSchemaMeta, CheckKind, ConfluentRegistryConfig,
    ConfluentRegistryError, ConfluentSchemaRecord, ConfluentSchemaRegistryClient, ParsedSchemaMeta,
    ProtoEnumDesc, ProtoFieldDesc, ProtoMessageDesc, ProtoSchemaMeta, SchemaDefinition,
    SchemaRegistry, SchemaType, SchemaValidationCheck, SchemaValidationEngine,
    SchemaValidationError, SchemaValidationManager, SchemaValidationRule, SchemaView,
    ValidationCheck, ValidationCheckDetail, ValidationDryRunResult, ValidationFailureAction,
    ValidationMetricsView, ValidationOutcome, ValidationRule, ValidationRuleView,
    ValidationStrategy, CONFLUENT_MAGIC_BYTE,
};
pub use sql::{
    eval_expr, evaluate_sql, is_event_topic, md5_hex, parse_emqx_sql, render_template,
    sql_like_match, BinaryOp, CompiledSql, EvalContext, Expr, SelectItem, SqlKind, UnaryOp,
    ALL_EVENT_TOPICS, EVENT_CLIENT_CONNECTED, EVENT_CLIENT_DISCONNECTED, EVENT_MESSAGE_ACKED,
    EVENT_MESSAGE_DELIVERED, EVENT_MESSAGE_DROPPED, EVENT_SESSION_SUBSCRIBED,
    EVENT_SESSION_UNSUBSCRIBED,
};
pub use transform::{
    MessageTransformEngine, MessageTransformManager, MessageTransformRule, TransformDryRunResult,
    TransformFailureAction, TransformMessage, TransformMetricsView, TransformOp,
    TransformOperation, TransformOutcome, TransformRuleView,
};

use actions::{rule_to_view, DispatchCtx};
use dashmap::DashMap;
use events::build_rule_event_context;
use relayx_storage::{StorageBackend, StoredRule, WalOp};
use serde_json::Value;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct CompiledRule {
    pub(crate) meta: StoredRule,
    pub(crate) sql: CompiledSql,
    pub(crate) actions: Vec<RuleAction>,
    pub(crate) matched: AtomicU64,
    pub(crate) passed: AtomicU64,
    pub(crate) actions_success: AtomicU64,
    pub(crate) actions_failed: AtomicU64,
}

/// Concurrent EMQX SQL Rule Engine with integrated transformations, schema validation, and AI completion.
pub struct RuleEngine {
    rules: DashMap<String, Arc<CompiledRule>>,
    enabled_count: AtomicUsize,
    event_rule_count: AtomicUsize,
    pub(crate) http_client: reqwest::Client,
    pub(crate) republish_cb: parking_lot::RwLock<Option<RepublishCallback>>,
    pub(crate) bridge_cb: parking_lot::RwLock<Option<BridgeCallback>>,
    storage: Option<Arc<dyn StorageBackend>>,
    /// Integrated Message Transformation pipeline (pre-routing topic-matched transforms).
    pub transforms: Arc<MessageTransformManager>,
    /// Integrated Schema Registry & Schema Validation engine.
    pub schemas: Arc<SchemaValidationManager>,
    ai_providers: DashMap<String, Arc<AiCompletionProvider>>,
}

impl RuleEngine {
    /// Create a new [`RuleEngine`], optionally restoring persisted rules from `storage`.
    pub fn new(storage: Option<Arc<dyn StorageBackend>>) -> Arc<Self> {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_default();

        let schemas = Arc::new(SchemaValidationManager::new());
        let transforms = Arc::new(MessageTransformManager::with_schemas(Arc::clone(&schemas)));

        let eng = Arc::new(Self {
            rules: DashMap::new(),
            enabled_count: AtomicUsize::new(0),
            event_rule_count: AtomicUsize::new(0),
            http_client,
            republish_cb: parking_lot::RwLock::new(None),
            bridge_cb: parking_lot::RwLock::new(None),
            storage,
            transforms,
            schemas,
            ai_providers: DashMap::new(),
        });

        if let Some(st) = &eng.storage {
            if let Ok(snap) = st.load_snapshot() {
                for (_, r) in snap.rules {
                    let _ = eng.upsert_rule_internal(r, false);
                }
            }
        }
        eng
    }

    /// Install the callback used to execute [`RuleAction::Republish`] commands.
    pub fn set_republish_callback(&self, cb: RepublishCallback) {
        *self.republish_cb.write() = Some(cb);
    }

    /// Install the callback used to execute [`RuleAction::Bridge`] commands.
    pub fn set_bridge_callback(&self, cb: BridgeCallback) {
        *self.bridge_cb.write() = Some(cb);
    }

    /// Register or replace an OpenAI-compatible [`AiCompletionProvider`] by `config.name`.
    pub fn register_ai_provider(
        &self,
        config: AiCompletionConfig,
    ) -> Result<Arc<AiCompletionProvider>, AiCompletionError> {
        let name = config.name.clone();
        let provider = Arc::new(AiCompletionProvider::new(config)?);
        self.ai_providers.insert(name, Arc::clone(&provider));
        Ok(provider)
    }

    /// Retrieve a registered [`AiCompletionProvider`] by name.
    pub fn get_ai_provider(&self, name: &str) -> Option<Arc<AiCompletionProvider>> {
        self.ai_providers.get(name).map(|e| Arc::clone(e.value()))
    }

    /// Remove a registered [`AiCompletionProvider`] by name.
    pub fn delete_ai_provider(&self, name: &str) -> bool {
        self.ai_providers.remove(name).is_some()
    }

    /// List all registered AI completion providers and their current metrics snapshots.
    pub fn list_ai_providers(&self) -> Vec<(String, AiCompletionMetricsView)> {
        let mut out: Vec<(String, AiCompletionMetricsView)> = self
            .ai_providers
            .iter()
            .map(|e| (e.key().clone(), e.value().metrics()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Ultra-fast atomic check so non-rule traffic pays ~1ns overhead.
    #[inline]
    pub fn has_enabled_rules(&self) -> bool {
        self.enabled_count.load(Ordering::Acquire) > 0
    }

    /// Ultra-fast atomic check for `$events/*` lifecycle rules.
    #[inline]
    pub fn has_event_rules(&self) -> bool {
        self.event_rule_count.load(Ordering::Acquire) > 0
    }

    /// Compile, register, and persist a SQL rule.
    pub fn create_or_update_rule(&self, rule: StoredRule) -> Result<RuleView, String> {
        self.upsert_rule_internal(rule, true)
    }

    fn upsert_rule_internal(&self, rule: StoredRule, persist: bool) -> Result<RuleView, String> {
        let compiled_sql = parse_emqx_sql(&rule.sql)?;
        let mut actions = Vec::with_capacity(rule.actions.len());
        for a in &rule.actions {
            let parsed: RuleAction = serde_json::from_value(a.clone())
                .map_err(|e| format!("invalid action definition: {}", e))?;
            actions.push(parsed);
        }

        let id = rule.id.clone();
        let compiled = Arc::new(CompiledRule {
            meta: rule.clone(),
            sql: compiled_sql,
            actions,
            matched: AtomicU64::new(0),
            passed: AtomicU64::new(0),
            actions_success: AtomicU64::new(0),
            actions_failed: AtomicU64::new(0),
        });

        let prev = self.rules.insert(id, Arc::clone(&compiled));
        update_rule_counters(
            &self.enabled_count,
            &self.event_rule_count,
            prev.as_deref(),
            &compiled,
        );

        if persist {
            if let Some(st) = &self.storage {
                let _ = st.append(&WalOp::PutRule(rule));
            }
        }
        Ok(rule_to_view(&compiled))
    }

    /// Delete a rule by ID, returning `true` if it existed.
    pub fn delete_rule(&self, id: &str) -> bool {
        if let Some((_, old)) = self.rules.remove(id) {
            if old.meta.enable {
                self.enabled_count.fetch_sub(1, Ordering::Release);
                if old.sql.has_event_topics() {
                    self.event_rule_count.fetch_sub(1, Ordering::Release);
                }
            }
            if let Some(st) = &self.storage {
                let _ = st.append(&WalOp::DelRule(id.to_string()));
            }
            true
        } else {
            false
        }
    }

    /// Retrieve a single rule view by ID.
    pub fn get_rule(&self, id: &str) -> Option<RuleView> {
        self.rules.get(id).map(|e| rule_to_view(e.value()))
    }

    /// List all registered rules with their live metrics.
    pub fn list_rules(&self) -> Vec<RuleView> {
        self.rules.iter().map(|e| rule_to_view(e.value())).collect()
    }

    /// Dry-run SQL evaluation for the Dashboard Rule Studio / testing API.
    pub fn test_sql(sql: &str, event: &RuleEvent) -> Result<Vec<Value>, String> {
        let compiled = parse_emqx_sql(sql)?;
        if !compiled.matches_topic(&event.topic) {
            return Ok(Vec::new());
        }
        let ctx = build_rule_event_context(event, now_ms());
        Ok(evaluate_sql(&compiled, &ctx))
    }

    /// Evaluate all enabled rules matching `event.topic` and dispatch matched actions.
    pub fn evaluate(&self, event: &RuleEvent) {
        if !self.has_enabled_rules() {
            return;
        }
        let ts_ms = now_ms();
        let mut lazy_ctx: Option<EvalContext> = None;

        for entry in self.rules.iter() {
            let rule = Arc::clone(entry.value());
            if !rule.meta.enable || !rule.sql.matches_topic(&event.topic) {
                continue;
            }
            rule.matched.fetch_add(1, Ordering::Relaxed);
            let ctx = lazy_ctx.get_or_insert_with(|| build_rule_event_context(event, ts_ms));
            let outputs = evaluate_sql(&rule.sql, ctx);
            if outputs.is_empty() {
                continue;
            }
            rule.passed
                .fetch_add(outputs.len() as u64, Ordering::Relaxed);
            for output in outputs {
                self.dispatch_actions(
                    &rule,
                    &DispatchCtx {
                        output: &output,
                        topic: &ctx.topic,
                        qos: event.qos,
                        retain: event.retain,
                        client_id: &event.client_id,
                        username: event.username.as_deref(),
                    },
                );
            }
        }
    }

    /// Evaluate all enabled rules against a strongly-typed [`EmqxEvent`] (including `$events/*`).
    pub fn evaluate_event(&self, event: &EmqxEvent) {
        if !self.has_enabled_rules() {
            return;
        }
        let match_topic = event.event_topic();
        if is_event_topic(match_topic) && !self.has_event_rules() {
            return;
        }
        let ts_ms = now_ms();
        let mut lazy_ctx: Option<EvalContext> = None;

        for entry in self.rules.iter() {
            let rule = Arc::clone(entry.value());
            if !rule.meta.enable || !rule.sql.matches_topic(match_topic) {
                continue;
            }
            rule.matched.fetch_add(1, Ordering::Relaxed);
            let ctx = lazy_ctx.get_or_insert_with(|| event.to_eval_context(ts_ms));
            let outputs = evaluate_sql(&rule.sql, ctx);
            if outputs.is_empty() {
                continue;
            }
            rule.passed
                .fetch_add(outputs.len() as u64, Ordering::Relaxed);
            self.dispatch_event_outputs(&rule, ctx, &outputs);
        }
    }

    fn dispatch_event_outputs(
        &self,
        rule: &Arc<CompiledRule>,
        ctx: &EvalContext,
        outputs: &[Value],
    ) {
        let client_id = ctx
            .fields
            .get("clientid")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let username = ctx.fields.get("username").and_then(|v| v.as_str());
        let qos = ctx.fields.get("qos").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
        let retain = ctx
            .fields
            .get("retain")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        for output in outputs {
            self.dispatch_actions(
                rule,
                &DispatchCtx {
                    output,
                    topic: &ctx.topic,
                    qos,
                    retain,
                    client_id,
                    username,
                },
            );
        }
    }
}

fn update_rule_counters(
    enabled_count: &AtomicUsize,
    event_rule_count: &AtomicUsize,
    prev: Option<&CompiledRule>,
    next: &CompiledRule,
) {
    let enabled = next.meta.enable;
    let is_ev_rule = next.sql.has_event_topics();
    match (prev.map(|p| p.meta.enable), enabled) {
        (Some(true), false) => {
            enabled_count.fetch_sub(1, Ordering::Release);
        }
        (Some(false), true) | (None, true) => {
            enabled_count.fetch_add(1, Ordering::Release);
        }
        _ => {}
    }
    let prev_ev = prev
        .map(|p| p.meta.enable && p.sql.has_event_topics())
        .unwrap_or(false);
    match (prev_ev, enabled && is_ev_rule) {
        (true, false) => {
            event_rule_count.fetch_sub(1, Ordering::Release);
        }
        (false, true) => {
            event_rule_count.fetch_add(1, Ordering::Release);
        }
        _ => {}
    }
}

fn now_ms() -> u64 {
    relayx_common::time::now_epoch_ms()
}

#[cfg(test)]
mod tests;
