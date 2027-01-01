//! Schema registry and validation rule data-transfer types.

use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "schema-binary")]
use std::sync::Arc;

/// Supported schema definition languages in the Schema Registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SchemaType {
    /// Draft-07 / Draft-2020-12 JSON Schema.
    Json,
    /// Protocol Buffers `.proto` descriptor text.
    Protobuf,
    /// Apache Avro JSON schema document.
    Avro,
}

/// Input definition used to create or update a registered schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaDefinition {
    /// Unique schema identifier within the registry.
    pub name: String,
    /// Schema language (`json`, `protobuf`, or `avro`).
    #[serde(rename = "type")]
    pub schema_type: SchemaType,
    /// Raw schema source document.
    pub source: String,
    /// Optional human-readable schema description.
    #[serde(default)]
    pub description: String,
    /// Creation timestamp in Unix epoch milliseconds (auto-populated if `0`).
    #[serde(default)]
    pub created_at_ms: u64,
    /// Last modification timestamp in Unix epoch milliseconds.
    #[serde(default)]
    pub updated_at_ms: u64,
}

/// Descriptor for a single field inside a parsed Protobuf message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoFieldDesc {
    /// Field identifier name.
    pub name: String,
    /// Protobuf field type name (scalar, enum, nested message, or `map<K,V>`).
    pub field_type: String,
    /// Wire tag field number.
    pub number: u32,
    /// Whether the field is declared `repeated` (or a map).
    pub repeated: bool,
    /// Whether the field is explicitly declared `optional`.
    pub optional: bool,
}

/// Descriptor for a parsed Protobuf `message` block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoMessageDesc {
    /// Message type name.
    pub name: String,
    /// Declared fields belonging to this message.
    pub fields: Vec<ProtoFieldDesc>,
}

/// Descriptor for a parsed Protobuf `enum` block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoEnumDesc {
    /// Enum type name.
    pub name: String,
    /// `(symbol, numeric_value)` pairs declared inside the enum.
    pub values: Vec<(String, i32)>,
}

/// Parsed metadata extracted from a `.proto` schema document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtoSchemaMeta {
    /// Optional `package` declaration.
    pub package: Option<String>,
    /// Optional `syntax` declaration (e.g. `"proto3"`).
    pub syntax: Option<String>,
    /// Message descriptors in declaration order.
    pub messages: Vec<ProtoMessageDesc>,
    /// Enum descriptors parsed from the document.
    #[serde(default)]
    pub enums: Vec<ProtoEnumDesc>,
    #[cfg(feature = "schema-binary")]
    #[serde(skip)]
    pub(crate) pool: Option<Arc<prost_reflect::DescriptorPool>>,
}

/// Descriptor for a single field inside a parsed Avro record schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvroFieldDesc {
    /// Record field name.
    pub name: String,
    /// Raw Avro JSON type definition for this field.
    pub field_type: Value,
    /// Whether the field specifies an Avro `default` value.
    pub has_default: bool,
}

/// Parsed metadata extracted from an Avro record schema document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvroSchemaMeta {
    /// Record name.
    pub name: String,
    /// Optional Avro namespace.
    pub namespace: Option<String>,
    /// Ordered list of record fields.
    pub fields: Vec<AvroFieldDesc>,
}

/// Language-specific parsed metadata returned inside [`SchemaView`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ParsedSchemaMeta {
    /// Parsed JSON Schema summary metadata.
    Json {
        /// Optional root `"title"` field.
        title: Option<String>,
        /// Optional root `"type"` string.
        root_type: Option<String>,
    },
    /// Parsed Protobuf descriptor metadata.
    Protobuf(ProtoSchemaMeta),
    /// Parsed Avro record metadata.
    Avro(AvroSchemaMeta),
}

/// Read-only view of a schema stored in [`super::SchemaValidationManager`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaView {
    /// Unique schema identifier.
    pub name: String,
    /// Schema language.
    #[serde(rename = "type")]
    pub schema_type: SchemaType,
    /// Raw schema source document.
    pub source: String,
    /// Human-readable description.
    pub description: String,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: u64,
    /// Last modification timestamp in Unix epoch milliseconds.
    pub updated_at_ms: u64,
    /// Compiled metadata summary for the schema.
    pub metadata: ParsedSchemaMeta,
}

/// Single structural or wire validation error with JSON-pointer-style path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaValidationError {
    /// JSON-pointer path to the failing field (empty string for root).
    pub path: String,
    /// Human-readable diagnostic message.
    pub message: String,
}

impl std::fmt::Display for SchemaValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.path.is_empty() {
            write!(f, "/: {}", self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

/// Multi-check aggregation strategy for a [`ValidationRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ValidationStrategy {
    /// Every check in the rule must pass.
    #[default]
    AllPass,
    /// At least one check in the rule must pass.
    AnyPass,
}

/// Broker enforcement action taken when a [`ValidationRule`] fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ValidationFailureAction {
    /// Silently drop the failing message.
    #[default]
    Drop,
    /// Drop the message and disconnect the publishing client.
    Disconnect,
    /// Record metrics and allow the message to continue routing.
    Ignore,
}

/// Individual validation predicate within a [`ValidationRule`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ValidationCheck {
    /// Validate message payload against a registered schema in [`super::SchemaValidationManager`].
    Schema {
        /// Registered schema name.
        #[serde(alias = "schema", alias = "name")]
        schema_name: String,
        /// Optional Protobuf message name when validating a Protobuf payload.
        #[serde(default)]
        message_type: Option<String>,
    },
    /// Validate message payload against an inline JSON Schema document.
    InlineJsonSchema {
        /// Inline JSON Schema object or boolean.
        schema: Value,
    },
    /// Validate message using an EMQX SQL predicate expression (e.g. `payload.temp >= -40`).
    Sql {
        /// SQL boolean predicate expression evaluated as a `WHERE` clause.
        #[serde(alias = "sql")]
        expression: String,
    },
}

/// Topic-matched pre-routing message validation rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationRule {
    /// Unique rule name.
    pub name: String,
    /// Whether this validation rule is active.
    #[serde(default = "default_true")]
    pub enable: bool,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: String,
    /// MQTT topic filters triggering this rule.
    pub topics: Vec<String>,
    /// Ordered validation checks to evaluate.
    pub checks: Vec<ValidationCheck>,
    /// Strategy combining multiple checks (`all_pass` or `any_pass`).
    #[serde(default)]
    pub strategy: ValidationStrategy,
    /// Enforcement action applied when validation fails.
    #[serde(default)]
    pub failure_action: ValidationFailureAction,
}

fn default_true() -> bool {
    true
}

/// Runtime evaluation counters for a single [`ValidationRule`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationMetricsView {
    /// Total messages matching the rule's topic filters.
    pub matched: u64,
    /// Total messages passing validation.
    pub succeeded: u64,
    /// Total messages failing validation.
    pub failed: u64,
}

/// Read-only view of a registered [`ValidationRule`] with live metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationRuleView {
    /// Unique rule name.
    pub name: String,
    /// Whether this rule is active.
    pub enable: bool,
    /// Human-readable description.
    pub description: String,
    /// Topic filters matched by this rule.
    pub topics: Vec<String>,
    /// Configured validation checks.
    pub checks: Vec<ValidationCheck>,
    /// Multi-check strategy.
    pub strategy: ValidationStrategy,
    /// Action applied on validation failure.
    pub failure_action: ValidationFailureAction,
    /// Runtime counters.
    pub metrics: ValidationMetricsView,
}

/// Outcome produced by [`super::SchemaValidationManager::validate_message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ValidationOutcome {
    /// Message passed all applicable enabled rules (or none matched).
    Passed,
    /// A matching rule failed with `failure_action = drop`.
    Dropped {
        /// Name of the failing rule.
        rule: String,
        /// Human-readable failure reason.
        reason: String,
    },
    /// A matching rule failed with `failure_action = disconnect`.
    Disconnect {
        /// Name of the failing rule.
        rule: String,
        /// Human-readable failure reason.
        reason: String,
    },
}
