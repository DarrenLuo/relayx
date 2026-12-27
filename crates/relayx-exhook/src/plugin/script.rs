//! Declarative rule, predicate, and action AST types for [`super::SandboxedScriptPlugin`].

use super::PluginError;
use crate::types::HookPoint;
use serde::{Deserialize, Serialize};

/// Maximum number of rules permitted inside a single [`SandboxScript`].
pub const MAX_RULES_PER_SCRIPT: usize = 256;

/// Maximum number of conditions permitted inside a single [`SandboxRule`].
pub const MAX_CONDITIONS_PER_RULE: usize = 64;

/// Maximum number of actions permitted inside a single [`SandboxRule`].
pub const MAX_ACTIONS_PER_RULE: usize = 32;

/// Target field inspected by a [`RuleCondition`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchField {
    /// MQTT message topic or authorization topic.
    Topic,
    /// MQTT client identifier.
    ClientId,
    /// Authenticated username.
    Username,
    /// UTF-8 view of message payload bytes.
    Payload,
    /// Client peer IP / host string.
    PeerHost,
    /// Named message header or user property.
    Header(String),
}

/// Predicate operator evaluated against a [`MatchField`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "value", rename_all = "snake_case")]
pub enum MatchOp {
    /// Exact string equality.
    Equals(String),
    /// Exact string inequality.
    NotEquals(String),
    /// Prefix match.
    Prefix(String),
    /// Suffix match.
    Suffix(String),
    /// Substring containment check.
    Contains(String),
    /// MQTT `+`/`#` wildcard topic filter match.
    TopicFilter(String),
    /// Message payload byte length strictly greater than threshold.
    PayloadLenGt(usize),
    /// Message payload byte length strictly less than threshold.
    PayloadLenLt(usize),
}

/// Single condition predicate within a [`SandboxRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCondition {
    /// Field to extract from the hook request.
    pub field: MatchField,
    /// Predicate applied to the extracted value.
    pub op: MatchOp,
}

/// Safe mutation or control-flow action executed when a [`SandboxRule`] matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScriptAction {
    /// Approve an authentication or authorization hook (`HookValue::Bool(true)`).
    Allow,
    /// Reject an authentication or authorization hook (`HookValue::Bool(false)`).
    Deny,
    /// Drop the message on `message.publish` (`HookValue::DropMessage`).
    Drop,
    /// Replace the message topic with `topic`.
    RewriteTopic {
        /// Replacement MQTT publish topic.
        topic: String,
    },
    /// Prepend `prefix` to the current message topic.
    PrefixTopic {
        /// Prefix string prepended to the message topic.
        prefix: String,
    },
    /// Replace the message payload with UTF-8 string bytes of `payload`.
    SetPayload {
        /// Replacement UTF-8 payload content.
        payload: String,
    },
    /// Insert a user property into message headers (or request props for connect/connack).
    AddUserProperty {
        /// Header or user-property key.
        key: String,
        /// Header or user-property value.
        value: String,
    },
    /// Terminate rule evaluation and stop further hook chain propagation.
    Stop,
}

/// Declarative rule combining optional hook scoping, AND-ed conditions, and ordered actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRule {
    /// Human-readable rule identifier.
    pub name: String,
    /// Optional list of [`HookPoint`]s this rule applies to (empty = all manifest hooks).
    #[serde(default)]
    pub hooks: Vec<HookPoint>,
    /// Conditions that must all succeed for `actions` to execute.
    #[serde(default)]
    pub conditions: Vec<RuleCondition>,
    /// Ordered actions applied when all conditions match.
    pub actions: Vec<ScriptAction>,
    /// If `true`, stop evaluating subsequent rules and downstream hooks after matching.
    #[serde(default)]
    pub stop_on_match: bool,
}

/// Declarative script program executed by [`super::SandboxedScriptPlugin`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxScript {
    /// Ordered list of declarative rules evaluated top-to-bottom.
    pub rules: Vec<SandboxRule>,
    /// Optional per-script fuel override (clamped by `manifest.max_fuel`).
    pub max_fuel: Option<u64>,
}

impl SandboxScript {
    /// Statically validate rule/condition/action limits and MQTT publish topic hygiene.
    pub fn validate(&self, max_fuel: u64) -> Result<(), PluginError> {
        if max_fuel == 0 {
            return Err(PluginError::InvalidManifest(
                "max_fuel must be greater than 0".into(),
            ));
        }
        if self.rules.len() > MAX_RULES_PER_SCRIPT {
            return Err(PluginError::InvalidManifest(format!(
                "script rule count {} exceeds limit {}",
                self.rules.len(),
                MAX_RULES_PER_SCRIPT
            )));
        }
        for rule in &self.rules {
            if rule.conditions.len() > MAX_CONDITIONS_PER_RULE {
                return Err(PluginError::InvalidManifest(format!(
                    "rule '{}' exceeds {} conditions",
                    rule.name, MAX_CONDITIONS_PER_RULE
                )));
            }
            if rule.actions.len() > MAX_ACTIONS_PER_RULE {
                return Err(PluginError::InvalidManifest(format!(
                    "rule '{}' exceeds {} actions",
                    rule.name, MAX_ACTIONS_PER_RULE
                )));
            }
            for action in &rule.actions {
                match action {
                    ScriptAction::RewriteTopic { topic } if !is_valid_publish_topic(topic) => {
                        return Err(PluginError::InvalidManifest(format!(
                            "rule '{}' contains invalid rewrite_topic '{}'",
                            rule.name, topic
                        )));
                    }
                    ScriptAction::PrefixTopic { prefix } if !is_valid_topic_prefix(prefix) => {
                        return Err(PluginError::InvalidManifest(format!(
                            "rule '{}' contains invalid prefix_topic '{}'",
                            rule.name, prefix
                        )));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

/// Validate a concrete MQTT publish topic name (non-empty, `<= 65535` bytes, no `+`/`#`/`\0`).
pub(crate) fn is_valid_publish_topic(topic: &str) -> bool {
    !topic.is_empty()
        && topic.len() <= u16::MAX as usize
        && !topic.bytes().any(|b| b == b'+' || b == b'#' || b == b'\0')
}

/// Validate a topic prefix fragment (`<= 65535` bytes, no `+`/`#`/`\0`).
pub(crate) fn is_valid_topic_prefix(prefix: &str) -> bool {
    prefix.len() <= u16::MAX as usize
        && !prefix.bytes().any(|b| b == b'+' || b == b'#' || b == b'\0')
}
