//! EMQX-compatible Schema Registry & Schema Validation (`emqx_schema_registry` + `emqx_schema_validation`).

mod avro;
pub mod confluent;
mod json_schema;
mod protobuf;
mod types;
pub mod validation;

pub use avro::{decode_avro_to_json, parse_avro_schema, validate_avro_binary};
pub use confluent::{
    encode_confluent_wire_envelope, parse_confluent_wire_envelope,
    strip_confluent_proto_message_indexes, ConfluentRegistryConfig, ConfluentRegistryError,
    ConfluentSchemaRecord, ConfluentSchemaRegistryClient, CONFLUENT_MAGIC_BYTE,
};
pub use json_schema::{regex_is_match, validate_json_schema};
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

use crate::sql::{eval_expr, parse_emqx_sql, EvalContext};
use apache_avro::Schema as AvroSchema;
use avro::{compile_avro_schema, decode_avro_with_schema, validate_avro_json};
use dashmap::DashMap;
use protobuf::validate_protobuf_json_object;
use relayx_proto::topic_matches;
use serde_json::{Map, Value};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

pub(super) const MAX_WIRE_DEPTH: usize = 32;
pub(super) const MAX_WIRE_BYTES: usize = 16 * 1024 * 1024;

impl SchemaValidationError {
    fn new(path: &str, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

fn child_path(path: &str, key: &str) -> String {
    format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"))
}

enum CompiledSchema {
    Json {
        root: Value,
        meta: ParsedSchemaMeta,
    },
    Protobuf {
        meta: ProtoSchemaMeta,
    },
    Avro {
        root: Value,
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
    pub(super) compiled_sql_checks: Vec<Option<crate::sql::Expr>>,
    pub(super) matched: AtomicU64,
    pub(super) succeeded: AtomicU64,
    pub(super) failed: AtomicU64,
}

/// Concurrent Schema Registry and topic-matched message validation engine.
pub struct SchemaValidationManager {
    schemas: DashMap<String, Arc<StoredSchemaEntry>>,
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
        message_type: Option<&str>,
    ) -> Result<Value, Vec<SchemaValidationError>> {
        let Some(entry) = self.schemas.get(schema_name) else {
            return Err(vec![SchemaValidationError {
                path: String::new(),
                message: format!("schema '{}' not found in registry", schema_name),
            }]);
        };
        let entry = Arc::clone(entry.value());
        match &entry.compiled {
            CompiledSchema::Json { root, .. } => {
                let instance: Value = serde_json::from_slice(payload).map_err(|e| {
                    vec![SchemaValidationError {
                        path: String::new(),
                        message: format!("payload is not valid JSON: {}", e),
                    }]
                })?;
                validate_json_schema(root, &instance)?;
                Ok(instance)
            }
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
            CompiledSchema::Protobuf { meta } => {
                if payload.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
                    if let Ok(instance @ Value::Object(_)) =
                        serde_json::from_slice::<Value>(payload)
                    {
                        validate_protobuf_json_object(meta, &instance, message_type)?;
                        return Ok(instance);
                    }
                }
                decode_protobuf_to_json(meta, payload, message_type)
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
        if rule.name.trim().is_empty() {
            return Err("validation rule name cannot be empty".into());
        }
        if rule.topics.is_empty() {
            return Err("validation rule must specify at least one topic filter".into());
        }
        if rule.checks.is_empty() {
            return Err("validation rule must specify at least one check".into());
        }

        let compiled_sql_checks = compile_validation_checks(&rule.checks)?;
        let name = rule.name.clone();
        let enabled = rule.enable;
        let compiled = Arc::new(CompiledValidationRule {
            rule,
            log_failure: true,
            compiled_sql_checks,
            matched: AtomicU64::new(0),
            succeeded: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        });

        let prev = self.rules.insert(name.clone(), Arc::clone(&compiled));
        if prev.is_none() {
            self.rule_order.write().push(name);
        }
        update_enabled_count(
            &self.enabled_count,
            prev.as_ref().map(|p| p.rule.enable),
            enabled,
        );
        Ok(rule_to_view(&compiled))
    }

    /// Delete a validation rule by name, returning `true` if it existed.
    pub fn delete_validation(&self, name: &str) -> bool {
        if let Some((_, old)) = self.rules.remove(name) {
            if old.rule.enable {
                self.enabled_count.fetch_sub(1, Ordering::Release);
            }
            self.rule_order.write().retain(|n| n != name);
            true
        } else {
            false
        }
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

        let order = self.rule_order.read().clone();
        for name in order {
            let Some(entry) = self.rules.get(&name) else {
                continue;
            };
            let compiled = Arc::clone(entry.value());
            drop(entry);

            if !compiled.rule.enable
                || !compiled.rule.topics.iter().any(|f| topic_matches(topic, f))
            {
                continue;
            }

            compiled.matched.fetch_add(1, Ordering::Relaxed);
            match self.evaluate_rule(&compiled, topic, payload) {
                Ok(()) => {
                    compiled.succeeded.fetch_add(1, Ordering::Relaxed);
                }
                Err(reason) => {
                    compiled.failed.fetch_add(1, Ordering::Relaxed);
                    if compiled.log_failure {
                        tracing::warn!(
                            rule = %compiled.rule.name,
                            topic = %topic,
                            error = %reason,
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
        payload: &[u8],
    ) -> Result<(), String> {
        let mut errors = Vec::new();
        let mut any_passed = false;

        for (idx, check) in compiled.rule.checks.iter().enumerate() {
            let res = self.evaluate_check(compiled, idx, check, topic, payload);
            match res {
                Ok(()) => {
                    any_passed = true;
                    if compiled.rule.strategy == ValidationStrategy::AnyPass {
                        return Ok(());
                    }
                }
                Err(e) => {
                    errors.push(e);
                    if compiled.rule.strategy == ValidationStrategy::AllPass {
                        return Err(errors.join("; "));
                    }
                }
            }
        }

        match compiled.rule.strategy {
            ValidationStrategy::AllPass if errors.is_empty() => Ok(()),
            ValidationStrategy::AnyPass if any_passed => Ok(()),
            _ => Err(errors.join("; ")),
        }
    }

    pub(super) fn evaluate_check(
        &self,
        compiled: &CompiledValidationRule,
        idx: usize,
        check: &ValidationCheck,
        topic: &str,
        payload: &[u8],
    ) -> Result<(), String> {
        match check {
            ValidationCheck::Schema {
                schema_name,
                message_type,
            } => self
                .validate_with_schema(schema_name, payload, message_type.as_deref())
                .map_err(join_schema_errors),
            ValidationCheck::InlineJsonSchema { schema } => {
                let val: Value = serde_json::from_slice(payload)
                    .map_err(|e| format!("invalid JSON payload: {}", e))?;
                validate_json_schema(schema, &val).map_err(join_schema_errors)
            }
            ValidationCheck::Sql { expression } => {
                let payload_val = serde_json::from_slice::<Value>(payload).unwrap_or_else(|_| {
                    Value::String(String::from_utf8_lossy(payload).into_owned())
                });
                let mut fields = Map::new();
                fields.insert("topic".into(), Value::String(topic.to_string()));
                fields.insert("payload".into(), payload_val);
                let ctx = EvalContext::new(topic.to_string(), fields);
                let passed = compiled
                    .compiled_sql_checks
                    .get(idx)
                    .and_then(|e| e.as_ref())
                    .map(|expr| match eval_expr(expr, &ctx) {
                        Value::Bool(b) => b,
                        Value::Null => false,
                        Value::Number(n) => n.as_f64().unwrap_or(0.0) != 0.0,
                        _ => true,
                    })
                    .unwrap_or(false);
                if passed {
                    Ok(())
                } else {
                    Err(format!("SQL check '{}' evaluated to false", expression))
                }
            }
        }
    }
}

pub(super) fn compile_validation_checks(
    checks: &[ValidationCheck],
) -> Result<Vec<Option<crate::sql::Expr>>, String> {
    let mut out = Vec::with_capacity(checks.len());
    for check in checks {
        match check {
            ValidationCheck::Sql { expression } => {
                let wrapped = format!("SELECT * FROM \"_\" WHERE {}", expression);
                let parsed = parse_emqx_sql(&wrapped)
                    .map_err(|e| format!("invalid SQL validation expression: {}", e))?;
                out.push(parsed.where_expr);
            }
            ValidationCheck::InlineJsonSchema { schema } => {
                if !schema.is_object() && !schema.is_boolean() {
                    return Err("inline JSON schema must be an object or boolean".into());
                }
                out.push(None);
            }
            ValidationCheck::Schema { .. } => out.push(None),
        }
    }
    Ok(out)
}

pub(super) fn update_enabled_count(
    counter: &AtomicUsize,
    prev_enabled: Option<bool>,
    new_enabled: bool,
) {
    match (prev_enabled, new_enabled) {
        (Some(true), false) => {
            counter.fetch_sub(1, Ordering::Release);
        }
        (Some(false), true) | (None, true) => {
            counter.fetch_add(1, Ordering::Release);
        }
        _ => {}
    }
}

fn join_schema_errors(errs: Vec<SchemaValidationError>) -> String {
    errs.iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("; ")
}

fn compile_schema(def: &SchemaDefinition) -> Result<CompiledSchema, String> {
    match def.schema_type {
        SchemaType::Json => {
            let root: Value = serde_json::from_str(&def.source)
                .map_err(|e| format!("invalid JSON schema document: {}", e))?;
            if !root.is_object() && !root.is_boolean() {
                return Err("JSON schema root must be an object or boolean".into());
            }
            let title = root
                .get("title")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let root_type = root
                .get("type")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            Ok(CompiledSchema::Json {
                root,
                meta: ParsedSchemaMeta::Json { title, root_type },
            })
        }
        SchemaType::Protobuf => {
            let meta = parse_proto_schema(&def.source)?;
            Ok(CompiledSchema::Protobuf { meta })
        }
        SchemaType::Avro => {
            let (root, parsed, meta) = compile_avro_schema(&def.source)?;
            Ok(CompiledSchema::Avro {
                root,
                parsed: Box::new(parsed),
                meta,
            })
        }
    }
}

fn schema_to_view(entry: &StoredSchemaEntry) -> SchemaView {
    let metadata = match &entry.compiled {
        CompiledSchema::Json { meta, .. } => meta.clone(),
        CompiledSchema::Protobuf { meta } => ParsedSchemaMeta::Protobuf(meta.clone()),
        CompiledSchema::Avro {
            root: _root, meta, ..
        } => ParsedSchemaMeta::Avro(meta.clone()),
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
