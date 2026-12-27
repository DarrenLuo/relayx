//! EMQX-compatible Message Transformation pipeline (`emqx_message_transformation`).
//!
//! Runs topic-matched pre-routing transformations on incoming MQTT messages:
//! - JSON payload decoding, field set/remove/rename, template rendering, encoding
//! - Base64 encode/decode payload and Schema Registry decoding
//! - Topic rewriting, QoS / Retain / Content-Type / MQTT 5.0 User Property mutation
//! - Optional full EMQX SQL `SELECT` transformation
//! - Configurable failure action (`drop`, `disconnect`, `ignore`) and per-rule metrics
//! - Zero-overhead ~1ns atomic fast-path guard (`has_enabled_transforms()`)

mod ops;
pub mod pipeline;

pub use pipeline::{MessageTransformEngine, TransformDryRunResult, TransformOp};

use crate::schema::SchemaValidationManager;
use crate::sql::{parse_emqx_sql, CompiledSql};
use dashmap::DashMap;
use ops::apply_operations;
use relayx_proto::topic_matches;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

/// Message payload and metadata passed through the transformation pipeline before routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransformMessage {
    /// MQTT publish topic name.
    pub topic: String,
    /// Raw payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    pub qos: u8,
    /// MQTT retain flag.
    pub retain: bool,
    /// Publishing client identifier.
    pub client_id: String,
    /// Optional authenticated username.
    pub username: Option<String>,
    /// MQTT 5.0 User Property key-value pairs.
    #[serde(default)]
    pub user_properties: Vec<(String, String)>,
    /// Optional MQTT 5.0 Content-Type string.
    #[serde(default)]
    pub content_type: Option<String>,
}

/// Enforcement action applied when a matching transformation rule fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TransformFailureAction {
    /// Drop the message without routing.
    #[default]
    Drop,
    /// Drop the message and disconnect the publishing client.
    Disconnect,
    /// Leave the message unmodified by the failing rule and continue.
    Ignore,
}

/// Atomic transformation step executed sequentially within a [`MessageTransformRule`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TransformOperation {
    /// Parse `payload` as UTF-8 JSON into the working JSON document (fails if invalid JSON).
    DecodeJson,
    /// Decode binary Protobuf / Avro (or JSON) payload using a registered schema in [`SchemaValidationManager`].
    DecodeSchema {
        /// Registered schema name.
        #[serde(alias = "schema")]
        schema_name: String,
        /// Optional Protobuf message type name.
        #[serde(default)]
        message_type: Option<String>,
    },
    /// Decode a binary Protobuf payload using a registered `SchemaType::Protobuf` schema (`protox`/`prost-reflect`).
    DecodeProtobuf {
        /// Registered Protobuf schema name.
        #[serde(alias = "schema_name")]
        schema: String,
        /// Optional Protobuf message type name.
        #[serde(default)]
        message_type: Option<String>,
    },
    /// Decode an Apache Avro payload using a registered `SchemaType::Avro` schema (`apache-avro`).
    DecodeAvro {
        /// Registered Avro schema name.
        #[serde(alias = "schema_name")]
        schema: String,
    },
    /// Serialize the working JSON document back into `payload` bytes.
    EncodeJson,
    /// Set a nested JSON field path (e.g. `meta.device_id`); string values support `${field}` templates.
    #[serde(alias = "set_field")]
    SetJsonField {
        /// Dot-separated target field path.
        path: String,
        /// Replacement JSON value (strings may include `${field}` templates).
        value: Value,
    },
    /// Copy a nested JSON field path to a new destination path without removing the source field.
    #[serde(alias = "copy_json_field")]
    CopyField {
        /// Existing dot-separated source field path.
        from: String,
        /// Destination dot-separated field path.
        to: String,
    },
    /// Remove a nested JSON field path (e.g. `debug.secret`).
    #[serde(alias = "drop_field")]
    RemoveJsonField {
        /// Dot-separated field path to delete.
        path: String,
    },
    /// Move/rename a nested JSON field path.
    #[serde(alias = "rename_field")]
    RenameJsonField {
        /// Existing dot-separated source field path.
        from: String,
        /// Destination dot-separated field path.
        to: String,
    },
    /// Overwrite `payload` bytes using a `${field}` template string.
    SetPayload {
        /// Payload template string.
        template: String,
    },
    /// Base64-encode current payload bytes.
    Base64EncodePayload,
    /// Base64-decode current payload bytes (fails if invalid base64).
    Base64DecodePayload,
    /// Rewrite `topic` using a `${field}` template (e.g. `v2/${topic}` or `devices/${payload.id}`).
    #[serde(alias = "set_topic")]
    RewriteTopic {
        /// Topic template string.
        template: String,
    },
    /// Override message QoS (clamped to `0..=2`).
    SetQos {
        /// Target QoS value (`0`, `1`, or `2`).
        qos: u8,
    },
    /// Override retain flag.
    SetRetain {
        /// Target retain flag.
        retain: bool,
    },
    /// Override MQTT 5.0 Content-Type property (supports `${field}` template).
    SetContentType {
        /// Content-Type template string.
        content_type: String,
    },
    /// Set or add an MQTT 5.0 User Property (value supports `${field}` template).
    #[serde(alias = "set_user_prop")]
    SetUserProperty {
        /// User property key.
        key: String,
        /// User property value template.
        #[serde(alias = "value_template")]
        value: String,
    },
    /// Remove all MQTT 5.0 User Properties matching `key`.
    RemoveUserProperty {
        /// User property key to remove.
        key: String,
    },
    /// Evaluate an EMQX SQL `SELECT ... FROM ...` projection and write the resulting JSON into payload.
    SqlSelect {
        /// EMQX SQL statement string.
        sql: String,
    },
}

/// Topic-matched message transformation rule definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageTransformRule {
    /// Unique rule name.
    pub name: String,
    /// Whether this rule is active.
    #[serde(default = "default_true")]
    pub enable: bool,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: String,
    /// MQTT topic filters triggering this rule.
    pub topics: Vec<String>,
    /// Ordered sequence of operations to run on matching messages.
    pub operations: Vec<TransformOperation>,
    /// Enforcement action on operation failure.
    #[serde(default)]
    pub failure_action: TransformFailureAction,
    /// Whether failures should emit a `tracing::warn!` log entry.
    #[serde(default = "default_true")]
    pub log_failure: bool,
}

fn default_true() -> bool {
    true
}

/// Runtime execution metrics for a [`MessageTransformRule`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransformMetricsView {
    /// Total messages matching the rule's topic filters.
    pub matched: u64,
    /// Total messages transformed without error.
    pub succeeded: u64,
    /// Total transformation attempts that failed.
    pub failed: u64,
}

/// Read-only view of a registered [`MessageTransformRule`] with live metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransformRuleView {
    /// Unique rule name.
    pub name: String,
    /// Whether the rule is active.
    pub enable: bool,
    /// Human-readable description.
    pub description: String,
    /// Topic filters matched by this rule.
    pub topics: Vec<String>,
    /// Configured transformation operations.
    pub operations: Vec<TransformOperation>,
    /// Enforcement action on failure.
    pub failure_action: TransformFailureAction,
    /// Whether failures are logged.
    pub log_failure: bool,
    /// Runtime counters.
    pub metrics: TransformMetricsView,
}

/// Result of running a message through [`MessageTransformManager::transform`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TransformOutcome {
    /// No enabled transform rule matched this message.
    Unchanged,
    /// Message was successfully transformed by one or more matching rules.
    Transformed(TransformMessage),
    /// A matching rule failed and configured `failure_action = drop`.
    Dropped {
        /// Name of the failing rule.
        rule: String,
        /// Diagnostic failure reason.
        reason: String,
    },
    /// A matching rule failed and configured `failure_action = disconnect`.
    Disconnect {
        /// Name of the failing rule.
        rule: String,
        /// Diagnostic failure reason.
        reason: String,
    },
}

pub(super) struct CompiledTransformRule {
    pub(super) rule: MessageTransformRule,
    pub(super) compiled_sqls: Vec<Option<CompiledSql>>,
    pub(super) matched: AtomicU64,
    pub(super) succeeded: AtomicU64,
    pub(super) failed: AtomicU64,
}

/// Concurrent manager executing ordered pre-routing message transformation rules.
pub struct MessageTransformManager {
    pub(super) rules: DashMap<String, Arc<CompiledTransformRule>>,
    pub(super) order: parking_lot::RwLock<Vec<String>>,
    pub(super) enabled_count: AtomicUsize,
    pub(super) schemas: parking_lot::RwLock<Option<Arc<SchemaValidationManager>>>,
}

impl Default for MessageTransformManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MessageTransformManager {
    /// Construct an empty [`MessageTransformManager`] without schema registry binding.
    pub fn new() -> Self {
        Self {
            rules: DashMap::new(),
            order: parking_lot::RwLock::new(Vec::new()),
            enabled_count: AtomicUsize::new(0),
            schemas: parking_lot::RwLock::new(None),
        }
    }

    /// Construct a [`MessageTransformManager`] bound to `schemas` for [`TransformOperation::DecodeSchema`].
    pub fn with_schemas(schemas: Arc<SchemaValidationManager>) -> Self {
        Self {
            rules: DashMap::new(),
            order: parking_lot::RwLock::new(Vec::new()),
            enabled_count: AtomicUsize::new(0),
            schemas: parking_lot::RwLock::new(Some(schemas)),
        }
    }

    /// Attach or replace the [`SchemaValidationManager`] used for `DecodeSchema` operations.
    pub fn set_schemas(&self, schemas: Arc<SchemaValidationManager>) {
        *self.schemas.write() = Some(schemas);
    }

    /// Ultra-fast ~1ns atomic check so traffic with no transforms enabled pays near-zero cost.
    #[inline]
    pub fn has_enabled_transforms(&self) -> bool {
        self.enabled_count.load(Ordering::Acquire) > 0
    }

    /// Create or replace a transformation rule, pre-compiling any embedded SQL statements.
    pub fn upsert_rule(&self, rule: MessageTransformRule) -> Result<TransformRuleView, String> {
        if rule.name.trim().is_empty() {
            return Err("transform rule name cannot be empty".into());
        }
        if rule.topics.is_empty() {
            return Err("transform rule must specify at least one topic filter".into());
        }

        let compiled_sqls = compile_transform_sqls(&rule.operations)?;
        let name = rule.name.clone();
        let enabled = rule.enable;
        let compiled = Arc::new(CompiledTransformRule {
            rule,
            compiled_sqls,
            matched: AtomicU64::new(0),
            succeeded: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        });

        let prev = self.rules.insert(name.clone(), Arc::clone(&compiled));
        if prev.is_none() {
            self.order.write().push(name);
        }

        match (prev.as_ref().map(|p| p.rule.enable), enabled) {
            (Some(true), false) => {
                self.enabled_count.fetch_sub(1, Ordering::Release);
            }
            (Some(false), true) | (None, true) => {
                self.enabled_count.fetch_add(1, Ordering::Release);
            }
            _ => {}
        }

        Ok(to_view(&compiled))
    }

    /// Delete a transformation rule by name, returning `true` if it existed.
    pub fn delete_rule(&self, name: &str) -> bool {
        if let Some((_, old)) = self.rules.remove(name) {
            if old.rule.enable {
                self.enabled_count.fetch_sub(1, Ordering::Release);
            }
            self.order.write().retain(|n| n != name);
            true
        } else {
            false
        }
    }

    /// Retrieve a transformation rule view by name.
    pub fn get_rule(&self, name: &str) -> Option<TransformRuleView> {
        self.rules.get(name).map(|e| to_view(e.value()))
    }

    /// List all transformation rules in deterministic execution order.
    pub fn list_rules(&self) -> Vec<TransformRuleView> {
        let names = self.order.read().clone();
        names
            .iter()
            .filter_map(|n| self.rules.get(n).map(|e| to_view(e.value())))
            .collect()
    }

    /// Enable or disable an existing transformation rule by name, preserving metrics and order.
    pub fn set_enabled(&self, name: &str, enable: bool) -> Option<TransformRuleView> {
        let existing = self.rules.get(name).map(|e| Arc::clone(e.value()))?;
        let mut updated = existing.rule.clone();
        updated.enable = enable;
        self.replace_rule_preserving_metrics(&existing, updated)
            .ok()
    }

    /// Execute all enabled topic-matching transformations in order before broker routing.
    pub fn transform(&self, msg: TransformMessage) -> TransformOutcome {
        if !self.has_enabled_transforms() {
            return TransformOutcome::Unchanged;
        }

        let names = self.order.read().clone();
        let schemas = self.schemas.read().clone();
        let mut current = msg;
        let mut any_matched = false;

        for name in names {
            let Some(entry) = self.rules.get(&name) else {
                continue;
            };
            let compiled = Arc::clone(entry.value());
            drop(entry);

            if !compiled.rule.enable
                || !compiled
                    .rule
                    .topics
                    .iter()
                    .any(|f| topic_matches(&current.topic, f))
            {
                continue;
            }

            any_matched = true;
            compiled.matched.fetch_add(1, Ordering::Relaxed);

            match apply_operations(&compiled, &current, schemas.as_deref()) {
                Ok(next) => {
                    compiled.succeeded.fetch_add(1, Ordering::Relaxed);
                    current = next;
                }
                Err(reason) => {
                    compiled.failed.fetch_add(1, Ordering::Relaxed);
                    if compiled.rule.log_failure {
                        tracing::warn!(
                            rule = %compiled.rule.name,
                            topic = %current.topic,
                            error = %reason,
                            "Message transformation failed"
                        );
                    }
                    match compiled.rule.failure_action {
                        TransformFailureAction::Drop => {
                            return TransformOutcome::Dropped {
                                rule: compiled.rule.name.clone(),
                                reason,
                            };
                        }
                        TransformFailureAction::Disconnect => {
                            return TransformOutcome::Disconnect {
                                rule: compiled.rule.name.clone(),
                                reason,
                            };
                        }
                        TransformFailureAction::Ignore => {}
                    }
                }
            }
        }

        if any_matched {
            TransformOutcome::Transformed(current)
        } else {
            TransformOutcome::Unchanged
        }
    }

    /// Dry-run a rule definition without installing it or affecting metrics.
    pub fn dry_run(
        rule: &MessageTransformRule,
        msg: &TransformMessage,
    ) -> Result<TransformMessage, String> {
        Self::dry_run_with_schemas(rule, msg, None)
    }

    /// Dry-run a rule definition with access to a [`SchemaValidationManager`] for `DecodeSchema`.
    pub fn dry_run_with_schemas(
        rule: &MessageTransformRule,
        msg: &TransformMessage,
        schemas: Option<&SchemaValidationManager>,
    ) -> Result<TransformMessage, String> {
        let compiled_sqls = compile_transform_sqls(&rule.operations)?;
        let compiled = CompiledTransformRule {
            rule: rule.clone(),
            compiled_sqls,
            matched: AtomicU64::new(0),
            succeeded: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        };
        apply_operations(&compiled, msg, schemas)
    }
}

pub(super) fn compile_transform_sqls(
    ops: &[TransformOperation],
) -> Result<Vec<Option<CompiledSql>>, String> {
    let mut out = Vec::with_capacity(ops.len());
    for op in ops {
        match op {
            TransformOperation::SqlSelect { sql } => out.push(Some(parse_emqx_sql(sql)?)),
            TransformOperation::SetQos { qos } if *qos > 2 => {
                return Err(format!("invalid QoS {} in SetQos operation", qos));
            }
            _ => out.push(None),
        }
    }
    Ok(out)
}

pub(super) fn to_view(c: &CompiledTransformRule) -> TransformRuleView {
    TransformRuleView {
        name: c.rule.name.clone(),
        enable: c.rule.enable,
        description: c.rule.description.clone(),
        topics: c.rule.topics.clone(),
        operations: c.rule.operations.clone(),
        failure_action: c.rule.failure_action,
        log_failure: c.rule.log_failure,
        metrics: TransformMetricsView {
            matched: c.matched.load(Ordering::Relaxed),
            succeeded: c.succeeded.load(Ordering::Relaxed),
            failed: c.failed.load(Ordering::Relaxed),
        },
    }
}
