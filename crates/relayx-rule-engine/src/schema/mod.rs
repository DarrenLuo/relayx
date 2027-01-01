//! EMQX-compatible Schema Registry & Schema Validation (`emqx_schema_registry` + `emqx_schema_validation`).
//!
//! The default `full` feature enables `schema-binary` for Avro and Protobuf.
//! Without it, binary schema operations report the missing feature. JSON schemas,
//! metadata types, and Confluent wire envelopes remain available.

#[cfg(feature = "schema-binary")]
mod avro;
#[cfg(not(feature = "schema-binary"))]
mod binary_disabled;
#[cfg(not(feature = "schema-binary"))]
pub use binary_disabled::*;
mod errors;
use errors::{child_path, ValidationErrorCollector};
pub mod confluent;
mod json_schema;
#[cfg(feature = "schema-binary")]
mod protobuf;
mod types;
pub mod validation;

#[cfg(feature = "schema-binary")]
pub use avro::{decode_avro_to_json, parse_avro_schema, validate_avro_binary};
pub use confluent::{
    encode_confluent_wire_envelope, parse_confluent_wire_envelope,
    strip_confluent_proto_message_indexes, ConfluentRegistryConfig, ConfluentRegistryError,
    ConfluentSchemaRecord, ConfluentSchemaRegistryClient, CONFLUENT_MAGIC_BYTE,
};
pub use json_schema::{regex_is_match, validate_json_schema};
#[cfg(feature = "schema-binary")]
pub use protobuf::{decode_protobuf_to_json, parse_proto_schema, validate_protobuf_binary};
pub use types::{
    AvroFieldDesc, AvroSchemaMeta, ParsedSchemaMeta, ProtoEnumDesc, ProtoFieldDesc,
    ProtoMessageDesc, ProtoSchemaMeta, SchemaDefinition, SchemaType, SchemaValidationError,
    SchemaView, ValidationCheck, ValidationFailureAction, ValidationMetricsView, ValidationOutcome,
    ValidationRule, ValidationRuleView, ValidationStrategy,
};
pub use validation::{
    CheckKind, SchemaRegistry, SchemaValidationCheck, SchemaValidationEngine, SchemaValidationRule,
    ValidationCheckDetail, ValidationDryRunResult,
};

use crate::sql::{eval_sql_predicate_ref, parse_emqx_sql, Expr, SqlCompiledCache};
use crate::topic_index::OrderedIndex;
#[cfg(feature = "schema-binary")]
use apache_avro::Schema as AvroSchema;
#[cfg(feature = "schema-binary")]
use avro::{compile_avro_schema, decode_avro_with_schema, validate_avro_json};
use dashmap::DashMap;
use json_schema::CompiledJsonSchema;
use parking_lot::{Mutex, RwLock};
#[cfg(feature = "schema-binary")]
use protobuf::validate_protobuf_json_object;
use serde_json::Value;
use std::cell::OnceCell;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

#[cfg(feature = "schema-binary")]
pub(super) const MAX_WIRE_DEPTH: usize = 32;
#[cfg(feature = "schema-binary")]
pub(super) const MAX_WIRE_BYTES: usize = 16 * 1024 * 1024;

impl SchemaValidationError {
    fn new(path: &str, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

enum CompiledSchema {
    Json {
        root: Arc<CompiledJsonSchema>,
        meta: ParsedSchemaMeta,
    },
    #[cfg(feature = "schema-binary")]
    Protobuf { meta: ProtoSchemaMeta },
    #[cfg(feature = "schema-binary")]
    Avro {
        parsed: Box<AvroSchema>,
        meta: AvroSchemaMeta,
    },
}

struct StoredSchemaEntry {
    def: SchemaDefinition,
    compiled: CompiledSchema,
}

pub(super) struct CompiledValidationRule {
    pub(super) rule: ValidationRule,
    pub(super) log_failure: bool,
    compiled_sql_checks: Vec<Option<(Expr, SqlCompiledCache)>>,
    compiled_inline_schemas: Vec<Option<Arc<CompiledJsonSchema>>>,
    pub(super) matched: AtomicU64,
    pub(super) succeeded: AtomicU64,
    pub(super) failed: AtomicU64,
}

type ValidationIndex = OrderedIndex<CompiledValidationRule>;

struct LazyValidationPayload<'a> {
    raw: &'a [u8],
    parsed: OnceCell<Result<Value, serde_json::Error>>,
    text: OnceCell<Value>,
}

impl<'a> LazyValidationPayload<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self {
            raw,
            parsed: OnceCell::new(),
            text: OnceCell::new(),
        }
    }

    fn json(&self) -> Result<&Value, &serde_json::Error> {
        self.parsed
            .get_or_init(|| serde_json::from_slice(self.raw))
            .as_ref()
    }

    #[cfg(feature = "schema-binary")]
    fn object(&self) -> Option<&Value> {
        if self.raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
            return self.json().ok();
        }
        None
    }

    fn sql_value(&self) -> &Value {
        self.json().unwrap_or_else(|_| {
            self.text
                .get_or_init(|| Value::String(String::from_utf8_lossy(self.raw).into_owned()))
        })
    }
}

/// Concurrent Schema Registry and topic-matched message validation engine.
pub struct SchemaValidationManager {
    schemas: DashMap<String, Arc<StoredSchemaEntry>>,
    index: RwLock<Arc<ValidationIndex>>,
    crud_lock: Mutex<()>,
    pub(super) rules: DashMap<String, Arc<CompiledValidationRule>>,
    pub(super) rule_order: parking_lot::RwLock<Vec<String>>,
    pub(super) enabled_count: AtomicUsize,
}

impl Default for SchemaValidationManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SchemaValidationManager {
    /// Construct an empty [`SchemaValidationManager`].
    pub fn new() -> Self {
        Self {
            schemas: DashMap::new(),
            index: RwLock::default(),
            crud_lock: Mutex::new(()),
            rules: DashMap::new(),
            rule_order: parking_lot::RwLock::new(Vec::new()),
            enabled_count: AtomicUsize::new(0),
        }
    }

    /// Ultra-fast atomic check indicating whether any validation rule is currently enabled.
    #[inline]
    pub fn has_enabled_validations(&self) -> bool {
        self.enabled_count.load(Ordering::Acquire) > 0
    }

    /// Create or replace a registered schema definition.
    pub fn upsert_schema(&self, mut def: SchemaDefinition) -> Result<SchemaView, String> {
        if def.name.trim().is_empty() {
            return Err("schema name cannot be empty".into());
        }
        let now_ms = relayx_common::time::now_epoch_ms();
        let compiled = compile_schema(&def)?;
        if let Some(prev) = self.schemas.get(&def.name) {
            def.created_at_ms = prev.def.created_at_ms;
        } else if def.created_at_ms == 0 {
            def.created_at_ms = now_ms;
        }
        def.updated_at_ms = now_ms;

        let entry = Arc::new(StoredSchemaEntry { def, compiled });
        let view = schema_to_view(&entry);
        self.schemas.insert(entry.def.name.clone(), entry);
        Ok(view)
    }

    /// Look up a registered schema by name.
    pub fn get_schema(&self, name: &str) -> Option<SchemaView> {
        self.schemas.get(name).map(|e| schema_to_view(e.value()))
    }

    /// Delete a registered schema by name, returning `true` if it existed.
    pub fn delete_schema(&self, name: &str) -> bool {
        self.schemas.remove(name).is_some()
    }

    /// List all registered schemas sorted alphabetically by name.
    pub fn list_schemas(&self) -> Vec<SchemaView> {
        let mut out: Vec<SchemaView> = self
            .schemas
            .iter()
            .map(|e| schema_to_view(e.value()))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Decode and validate raw payload bytes (JSON, binary Protobuf, or binary/JSON Avro) into JSON `Value`.
    pub fn decode_payload(
        &self,
        schema_name: &str,
        payload: &[u8],
        _message_type: Option<&str>,
    ) -> Result<Value, Vec<SchemaValidationError>> {
        let Some(entry) = self.schemas.get(schema_name).map(|e| Arc::clone(e.value())) else {
            return Err(vec![SchemaValidationError {
                path: String::new(),
                message: format!("schema '{}' not found in registry", schema_name),
            }]);
        };
        match &entry.compiled {
            CompiledSchema::Json { root, .. } => {
                let instance: Value = serde_json::from_slice(payload).map_err(|e| {
                    vec![SchemaValidationError {
                        path: String::new(),
                        message: format!("payload is not valid JSON: {}", e),
                    }]
                })?;
                root.validate(&instance)?;
                Ok(instance)
            }
            #[cfg(feature = "schema-binary")]
            CompiledSchema::Avro { parsed, .. } => {
                if payload.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
                    if let Ok(instance @ Value::Object(_)) =
                        serde_json::from_slice::<Value>(payload)
                    {
                        validate_avro_json(parsed, &instance)?;
                        return Ok(instance);
                    }
                }
                decode_avro_with_schema(parsed, payload)
            }
            #[cfg(feature = "schema-binary")]
            CompiledSchema::Protobuf { meta } => {
                if payload.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
                    if let Ok(instance @ Value::Object(_)) =
                        serde_json::from_slice::<Value>(payload)
                    {
                        validate_protobuf_json_object(meta, &instance, _message_type)?;
                        return Ok(instance);
                    }
                }
                decode_protobuf_to_json(meta, payload, _message_type)
            }
        }
    }

    /// Decode and validate raw payload bytes while enforcing that the registered schema matches `expected_type`.
    pub fn decode_payload_as_type(
        &self,
        schema_name: &str,
        expected_type: SchemaType,
        payload: &[u8],
        message_type: Option<&str>,
    ) -> Result<Value, Vec<SchemaValidationError>> {
        #[cfg(not(feature = "schema-binary"))]
        if matches!(expected_type, SchemaType::Protobuf | SchemaType::Avro) {
            return Err(vec![SchemaValidationError::new("", BINARY_DISABLED)]);
        }
        let Some(entry) = self.schemas.get(schema_name) else {
            return Err(vec![SchemaValidationError {
                path: String::new(),
                message: format!("schema '{}' not found in registry", schema_name),
            }]);
        };
        if entry.def.schema_type != expected_type {
            return Err(vec![SchemaValidationError {
                path: String::new(),
                message: format!(
                    "schema '{}' is of type {:?}, expected {:?}",
                    schema_name, entry.def.schema_type, expected_type
                ),
            }]);
        }
        drop(entry);
        self.decode_payload(schema_name, payload, message_type)
    }

    /// Validate raw payload bytes against a registered schema by name.
    pub fn validate_with_schema(
        &self,
        schema_name: &str,
        payload: &[u8],
        message_type: Option<&str>,
    ) -> Result<(), Vec<SchemaValidationError>> {
        self.decode_payload(schema_name, payload, message_type)
            .map(|_| ())
    }

    /// Create or replace a topic-matched validation rule.
    pub fn upsert_validation(&self, rule: ValidationRule) -> Result<ValidationRuleView, String> {
        let _write = self.crud_lock.lock();
        self.upsert_validation_with_log(rule, true)
    }

    /// Delete a validation rule by name, returning `true` if it existed.
    pub fn delete_validation(&self, name: &str) -> bool {
        let _write = self.crud_lock.lock();
        if self.rules.remove(name).is_none() {
            return false;
        }
        self.rule_order.write().retain(|n| n != name);
        self.publish_index();
        true
    }

    fn publish_index(&self) {
        let rules: Vec<_> = self
            .rule_order
            .read()
            .iter()
            .map(|name| self.rules.get(name).unwrap().value().clone())
            .filter(|r| r.rule.enable)
            .collect();
        let count = rules.len();
        *self.index.write() = Arc::new(ValidationIndex::build(rules, |r| &r.rule.topics));
        self.enabled_count.store(count, Ordering::Release);
    }

    /// Whether an enabled validation rule matches this MQTT topic.
    pub fn has_matching_validation(&self, topic: &str) -> bool {
        let index = self.index.read().clone();
        index.matches_any(topic)
    }

    /// Retrieve a validation rule view by name.
    pub fn get_validation(&self, name: &str) -> Option<ValidationRuleView> {
        self.rules.get(name).map(|e| rule_to_view(e.value()))
    }

    /// List all registered validation rules in deterministic evaluation order.
    pub fn list_validations(&self) -> Vec<ValidationRuleView> {
        let order = self.rule_order.read().clone();
        order
            .iter()
            .filter_map(|n| self.rules.get(n).map(|e| rule_to_view(e.value())))
            .collect()
    }

    /// Run all enabled topic-matching schema validation rules against an incoming publish message.
    pub fn validate_message(&self, topic: &str, payload: &[u8]) -> ValidationOutcome {
        if !self.has_enabled_validations() {
            return ValidationOutcome::Passed;
        }

        let index = self.index.read().clone();
        let mut ids = Vec::new();
        index.topics.collect_matches(topic, &mut ids);
        let payload = LazyValidationPayload::new(payload);
        for id in ids {
            let compiled = &index.rules[id];
            compiled.matched.fetch_add(1, Ordering::Relaxed);
            match self.evaluate_rule(compiled, topic, &payload) {
                Ok(()) => {
                    compiled.succeeded.fetch_add(1, Ordering::Relaxed);
                }
                Err(reason) => {
                    compiled.failed.fetch_add(1, Ordering::Relaxed);
                    if compiled.log_failure {
                        tracing::warn!(
                            rule = %compiled.rule.name,
                            topic = %topic,
                            "Schema validation failed"
                        );
                    }
                    match compiled.rule.failure_action {
                        ValidationFailureAction::Drop => {
                            return ValidationOutcome::Dropped {
                                rule: compiled.rule.name.clone(),
                                reason,
                            };
                        }
                        ValidationFailureAction::Disconnect => {
                            return ValidationOutcome::Disconnect {
                                rule: compiled.rule.name.clone(),
                                reason,
                            };
                        }
                        ValidationFailureAction::Ignore => {}
                    }
                }
            }
        }
        ValidationOutcome::Passed
    }

    fn evaluate_rule(
        &self,
        compiled: &CompiledValidationRule,
        topic: &str,
        payload: &LazyValidationPayload<'_>,
    ) -> Result<(), String> {
        let mut errors = String::new();
        for (idx, check) in compiled.rule.checks.iter().enumerate() {
            match self.evaluate_check(compiled, idx, check, topic, payload) {
                Ok(()) if compiled.rule.strategy == ValidationStrategy::AnyPass => return Ok(()),
                Err(e) if compiled.rule.strategy == ValidationStrategy::AllPass => return Err(e),
                Err(e) => append_reason(&mut errors, &e),
                Ok(()) => {}
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    fn evaluate_check(
        &self,
        compiled: &CompiledValidationRule,
        idx: usize,
        check: &ValidationCheck,
        topic: &str,
        payload: &LazyValidationPayload<'_>,
    ) -> Result<(), String> {
        match check {
            ValidationCheck::Schema {
                schema_name,
                message_type: _message_type,
            } => {
                let entry = self
                    .schemas
                    .get(schema_name)
                    .map(|e| Arc::clone(e.value()))
                    .ok_or_else(|| format!("schema '{schema_name}' not found in registry"))?;
                match &entry.compiled {
                    CompiledSchema::Json { root, .. } => root.validate(
                        payload
                            .json()
                            .map_err(|e| format!("payload is not valid JSON: {e}"))?,
                    ),
                    #[cfg(feature = "schema-binary")]
                    CompiledSchema::Avro { parsed, .. } => match payload.object() {
                        Some(instance) => validate_avro_json(parsed, instance),
                        None => decode_avro_with_schema(parsed, payload.raw).map(drop),
                    },
                    #[cfg(feature = "schema-binary")]
                    CompiledSchema::Protobuf { meta } => match payload.object() {
                        Some(instance) => {
                            validate_protobuf_json_object(meta, instance, _message_type.as_deref())
                        }
                        None => {
                            decode_protobuf_to_json(meta, payload.raw, _message_type.as_deref())
                                .map(drop)
                        }
                    },
                }
                .map_err(join_schema_errors)
            }
            ValidationCheck::InlineJsonSchema { .. } => {
                let val = payload
                    .json()
                    .map_err(|e| format!("invalid JSON payload: {e}"))?;
                compiled.compiled_inline_schemas[idx]
                    .as_ref()
                    .unwrap()
                    .validate(val)
                    .map_err(join_schema_errors)
            }
            ValidationCheck::Sql { expression } => {
                let (expr, cache) = compiled.compiled_sql_checks[idx].as_ref().unwrap();
                if eval_sql_predicate_ref(expr, Some(cache), topic, payload.sql_value()) {
                    Ok(())
                } else {
                    Err(format!("SQL check '{expression}' evaluated to false"))
                }
            }
        }
    }
}

impl CompiledValidationRule {
    fn compile(rule: ValidationRule, log_failure: bool) -> Result<Self, String> {
        let mut compiled_sql_checks = Vec::with_capacity(rule.checks.len());
        let mut compiled_inline_schemas = Vec::with_capacity(rule.checks.len());
        for check in &rule.checks {
            let (predicate, inline) = match check {
                ValidationCheck::Sql { expression } => {
                    let wrapped = format!("SELECT * FROM \"_\" WHERE {expression}");
                    let parsed = parse_emqx_sql(&wrapped)
                        .map_err(|e| format!("invalid SQL validation expression: {e}"))?;
                    let expr = parsed
                        .where_expr
                        .ok_or("missing SQL validation expression")?;
                    (Some((expr, parsed.cache)), None)
                }
                ValidationCheck::InlineJsonSchema { schema } => (
                    None,
                    Some(Arc::new(CompiledJsonSchema::new(schema.clone())?)),
                ),
                ValidationCheck::Schema { .. } => (None, None),
            };
            compiled_sql_checks.push(predicate);
            compiled_inline_schemas.push(inline);
        }
        Ok(Self {
            rule,
            log_failure,
            compiled_sql_checks,
            compiled_inline_schemas,
            matched: AtomicU64::new(0),
            succeeded: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        })
    }
}

fn append_reason(reason: &mut String, message: &str) {
    let mut left = errors::MAX_VALIDATION_ERROR_BYTES - reason.len();
    if left <= 2 {
        return;
    }
    if !reason.is_empty() {
        reason.push_str("; ");
        left -= 2;
    }
    reason.push_str(errors::bounded(message, left));
}

fn join_schema_errors(errs: Vec<SchemaValidationError>) -> String {
    let mut reason = String::new();
    for error in errs {
        append_reason(&mut reason, &error.to_string());
    }
    reason
}

fn compile_schema(def: &SchemaDefinition) -> Result<CompiledSchema, String> {
    match def.schema_type {
        #[cfg(not(feature = "schema-binary"))]
        SchemaType::Avro | SchemaType::Protobuf => Err(BINARY_DISABLED.into()),
        SchemaType::Json => {
            let root: Value = serde_json::from_str(&def.source)
                .map_err(|e| format!("invalid JSON schema document: {}", e))?;
            let title = root
                .get("title")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let root_type = root
                .get("type")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            Ok(CompiledSchema::Json {
                root: Arc::new(CompiledJsonSchema::new(root)?),
                meta: ParsedSchemaMeta::Json { title, root_type },
            })
        }
        #[cfg(feature = "schema-binary")]
        SchemaType::Protobuf => {
            let meta = parse_proto_schema(&def.source)?;
            Ok(CompiledSchema::Protobuf { meta })
        }
        #[cfg(feature = "schema-binary")]
        SchemaType::Avro => {
            let (parsed, meta) = compile_avro_schema(&def.source)?;
            Ok(CompiledSchema::Avro {
                parsed: Box::new(parsed),
                meta,
            })
        }
    }
}

fn schema_to_view(entry: &StoredSchemaEntry) -> SchemaView {
    let metadata = match &entry.compiled {
        CompiledSchema::Json { meta, .. } => meta.clone(),
        #[cfg(feature = "schema-binary")]
        CompiledSchema::Protobuf { meta } => ParsedSchemaMeta::Protobuf(meta.clone()),
        #[cfg(feature = "schema-binary")]
        CompiledSchema::Avro { meta, .. } => ParsedSchemaMeta::Avro(meta.clone()),
    };
    SchemaView {
        name: entry.def.name.clone(),
        schema_type: entry.def.schema_type,
        source: entry.def.source.clone(),
        description: entry.def.description.clone(),
        created_at_ms: entry.def.created_at_ms,
        updated_at_ms: entry.def.updated_at_ms,
        metadata,
    }
}

pub(super) fn rule_to_view(c: &CompiledValidationRule) -> ValidationRuleView {
    ValidationRuleView {
        name: c.rule.name.clone(),
        enable: c.rule.enable,
        description: c.rule.description.clone(),
        topics: c.rule.topics.clone(),
        checks: c.rule.checks.clone(),
        strategy: c.rule.strategy,
        failure_action: c.rule.failure_action,
        metrics: ValidationMetricsView {
            matched: c.matched.load(Ordering::Relaxed),
            succeeded: c.succeeded.load(Ordering::Relaxed),
            failed: c.failed.load(Ordering::Relaxed),
        },
    }
}

#[test]
fn registered_inline_and_sql_checks_share_lazy_payload() {
    use serde_json::json;
    let manager = SchemaValidationManager::new();
    manager
        .upsert_schema(
            serde_json::from_value(json!({
                "name":"document", "type":"json", "source":r#"{"required":["name"]}"#
            }))
            .unwrap(),
        )
        .unwrap();
    let rule: ValidationRule = serde_json::from_value(json!({
        "name":"multi", "topics":["source"], "checks":[
            {"type":"schema","schema_name":"document"},
            {"type":"inline_json_schema","schema":{"properties":{"name":{"pattern":"^x"}}}},
            {"type":"sql","expression":"regex_match(payload.name, '^x') AND topic = 'source'"}
        ]
    }))
    .unwrap();
    let compiled = CompiledValidationRule::compile(rule.clone(), false).unwrap();
    let payload = LazyValidationPayload::new(br#"{"name":"x"}"#);
    assert!(payload.parsed.get().is_none());
    for (idx, check) in rule.checks.iter().enumerate() {
        manager
            .evaluate_check(&compiled, idx, check, "source", &payload)
            .unwrap();
        assert!(std::ptr::eq(
            payload.parsed.get().unwrap().as_ref().unwrap(),
            payload.sql_value()
        ));
    }
    assert!(payload.text.get().is_none());
    assert!(
        manager
            .dry_run_validation(&rule, "source", payload.raw)
            .unwrap()
            .passed
    );
    manager.upsert_validation(rule).unwrap();
    assert_eq!(
        manager.validate_message("source", payload.raw),
        ValidationOutcome::Passed
    );
}
