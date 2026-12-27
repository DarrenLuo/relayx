//! Topic-Level Schema Validation Engine (`emqx_schema_validation`).
//!
//! Extends [`SchemaValidationManager`] (aliased as [`SchemaValidationEngine`] and
//! [`SchemaRegistry`]) with strict create/update CRUD, rule enable/disable toggles,
//! deterministic rule reordering (`reorder_validations` / `move_validation`), aggregate &
//! per-rule metrics, and side-effect-free `dry_run_validation` diagnostics.

use super::{
    compile_validation_checks, rule_to_view, update_enabled_count, CompiledValidationRule,
    SchemaValidationManager, ValidationCheck, ValidationFailureAction, ValidationMetricsView,
    ValidationOutcome, ValidationRule, ValidationRuleView, ValidationStrategy,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Type alias highlighting [`SchemaValidationManager`]'s Schema Registry role.
pub type SchemaRegistry = SchemaValidationManager;

/// Type alias highlighting [`SchemaValidationManager`]'s Topic-Level Validation Engine role.
pub type SchemaValidationEngine = SchemaValidationManager;

fn default_true() -> bool {
    true
}

/// Kind of validation check inside a [`SchemaValidationCheck`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum CheckKind {
    /// Validate payload against a registered Protobuf, Avro, or JSON Schema by name.
    Schema(String),
    /// Validate payload/topic against an EMQX SQL boolean predicate expression.
    Sql(String),
}

/// Single validation check wrapper for [`SchemaValidationRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaValidationCheck {
    /// Underlying check specification (`schema` or `sql`).
    pub kind: CheckKind,
}

impl From<SchemaValidationCheck> for ValidationCheck {
    fn from(chk: SchemaValidationCheck) -> Self {
        match chk.kind {
            CheckKind::Schema(schema_name) => ValidationCheck::Schema {
                schema_name,
                message_type: None,
            },
            CheckKind::Sql(expression) => ValidationCheck::Sql { expression },
        }
    }
}

/// EMQX v5 `emqx_schema_validation` rule specification including `log_failure`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaValidationRule {
    /// Unique rule name.
    pub name: String,
    /// Human-readable description.
    #[serde(default)]
    pub description: String,
    /// Whether this validation rule is active.
    #[serde(default = "default_true")]
    pub enable: bool,
    /// MQTT topic filters triggering this rule.
    pub topics: Vec<String>,
    /// Multi-check strategy (`all_pass` or `any_pass`).
    #[serde(default)]
    pub strategy: ValidationStrategy,
    /// Ordered checks evaluated on matching messages.
    pub checks: Vec<SchemaValidationCheck>,
    /// Action taken when validation fails (`drop`, `disconnect`, or `ignore`).
    #[serde(default)]
    pub failure_action: ValidationFailureAction,
    /// Whether validation failures emit a structured warning log.
    #[serde(default = "default_true")]
    pub log_failure: bool,
}

impl From<SchemaValidationRule> for ValidationRule {
    fn from(r: SchemaValidationRule) -> Self {
        ValidationRule {
            name: r.name,
            enable: r.enable,
            description: r.description,
            topics: r.topics,
            checks: r.checks.into_iter().map(ValidationCheck::from).collect(),
            strategy: r.strategy,
            failure_action: r.failure_action,
        }
    }
}

/// Per-check diagnostic returned inside [`ValidationDryRunResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationCheckDetail {
    /// Zero-based index of the check in the rule.
    pub index: usize,
    /// Short kind label (`"schema"`, `"inline_json_schema"`, or `"sql"`).
    pub check_type: String,
    /// Whether this individual check passed.
    pub passed: bool,
    /// Optional diagnostic error string when `passed == false`.
    pub error: Option<String>,
}

/// Detailed dry-run output returned by [`SchemaValidationManager::dry_run_validation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationDryRunResult {
    /// `true` when the rule passed according to its [`ValidationStrategy`].
    pub passed: bool,
    /// Effective enforcement [`ValidationOutcome`] that would occur on live traffic.
    pub outcome: ValidationOutcome,
    /// Failure action configured on the rule when `passed == false`.
    pub failure_action: Option<ValidationFailureAction>,
    /// Combined failure diagnostic when `passed == false`.
    pub reason: Option<String>,
    /// Individual per-check pass/fail diagnostics.
    pub checks: Vec<ValidationCheckDetail>,
}

impl SchemaValidationManager {
    /// Ultra-fast ~1ns atomic guard returning `true` when at least one validation rule is enabled.
    #[inline]
    pub fn is_active(&self) -> bool {
        self.has_enabled_validations()
    }

    /// Strictly create a new validation rule; fails if a rule with the same name already exists.
    pub fn create_validation(&self, rule: ValidationRule) -> Result<ValidationRuleView, String> {
        if self.rules.contains_key(&rule.name) {
            return Err(format!("validation rule '{}' already exists", rule.name));
        }
        self.upsert_validation(rule)
    }

    /// Strictly update an existing validation rule by `name`, preserving its evaluation order and metrics.
    pub fn update_validation(
        &self,
        name: &str,
        mut rule: ValidationRule,
    ) -> Result<ValidationRuleView, String> {
        let Some(existing) = self.rules.get(name).map(|e| Arc::clone(e.value())) else {
            return Err(format!("validation rule '{}' not found", name));
        };
        rule.name = name.to_string();
        self.replace_validation_preserving_metrics(&existing, rule, existing.log_failure)
    }

    /// Create a validation rule from a [`SchemaValidationRule`] (preserving its `log_failure` flag).
    pub fn create_schema_validation_rule(
        &self,
        rule: SchemaValidationRule,
    ) -> Result<ValidationRuleView, String> {
        if self.rules.contains_key(&rule.name) {
            return Err(format!("validation rule '{}' already exists", rule.name));
        }
        let log_failure = rule.log_failure;
        self.upsert_validation_with_log(ValidationRule::from(rule), log_failure)
    }

    /// Update an existing validation rule from a [`SchemaValidationRule`] (updating `log_failure`).
    pub fn update_schema_validation_rule(
        &self,
        name: &str,
        mut rule: SchemaValidationRule,
    ) -> Result<ValidationRuleView, String> {
        let Some(existing) = self.rules.get(name).map(|e| Arc::clone(e.value())) else {
            return Err(format!("validation rule '{}' not found", name));
        };
        let log_failure = rule.log_failure;
        rule.name = name.to_string();
        self.replace_validation_preserving_metrics(
            &existing,
            ValidationRule::from(rule),
            log_failure,
        )
    }

    /// Enable or disable an existing validation rule by name, preserving order and metrics.
    pub fn set_validation_enabled(&self, name: &str, enable: bool) -> Option<ValidationRuleView> {
        let existing = self.rules.get(name).map(|e| Arc::clone(e.value()))?;
        let mut updated = existing.rule.clone();
        updated.enable = enable;
        self.replace_validation_preserving_metrics(&existing, updated, existing.log_failure)
            .ok()
    }

    /// Replace the evaluation order of all registered validation rules.
    ///
    /// Every currently registered rule name must appear exactly once in `ordered_names`.
    pub fn reorder_validations(
        &self,
        ordered_names: &[String],
    ) -> Result<Vec<ValidationRuleView>, String> {
        let mut order = self.rule_order.write();
        validate_permutation(&order, ordered_names, "validation rule")?;
        *order = ordered_names.to_vec();
        drop(order);
        Ok(self.list_validations())
    }

    /// Move a single validation rule to `"front"`, `"rear"`, `"before:<other>"`, or `"after:<other>"`.
    pub fn move_validation(
        &self,
        name: &str,
        position: &str,
    ) -> Result<Vec<ValidationRuleView>, String> {
        let mut order = self.rule_order.write();
        apply_position_move(&mut order, name, position, "validation rule")?;
        drop(order);
        Ok(self.list_validations())
    }

    /// Aggregate validation counters across all registered validation rules.
    pub fn validation_metrics(&self) -> ValidationMetricsView {
        let mut matched = 0u64;
        let mut succeeded = 0u64;
        let mut failed = 0u64;
        for entry in self.rules.iter() {
            let c = entry.value();
            matched = matched.saturating_add(c.matched.load(Ordering::Relaxed));
            succeeded = succeeded.saturating_add(c.succeeded.load(Ordering::Relaxed));
            failed = failed.saturating_add(c.failed.load(Ordering::Relaxed));
        }
        ValidationMetricsView {
            matched,
            succeeded,
            failed,
        }
    }

    /// Return runtime counters for a single validation rule by name.
    pub fn validation_rule_metrics(&self, name: &str) -> Option<ValidationMetricsView> {
        self.rules.get(name).map(|e| {
            let c = e.value();
            ValidationMetricsView {
                matched: c.matched.load(Ordering::Relaxed),
                succeeded: c.succeeded.load(Ordering::Relaxed),
                failed: c.failed.load(Ordering::Relaxed),
            }
        })
    }

    /// Reset metrics for a single validation rule (`Some(name)`) or all rules (`None`).
    pub fn reset_validation_metrics(&self, name: Option<&str>) {
        if let Some(target) = name {
            if let Some(entry) = self.rules.get(target) {
                reset_rule_counters(entry.value());
            }
        } else {
            for entry in self.rules.iter() {
                reset_rule_counters(entry.value());
            }
        }
    }

    /// Alias for [`SchemaValidationManager::validate_message`] accepting a shared registry reference.
    pub fn validate(&self, topic: &str, payload: &[u8]) -> ValidationOutcome {
        self.validate_message(topic, payload)
    }

    /// Dry-run a [`ValidationRule`] against `(topic, payload)` without installing it or altering metrics.
    pub fn dry_run_validation(
        &self,
        rule: &ValidationRule,
        topic: &str,
        payload: &[u8],
    ) -> Result<ValidationDryRunResult, String> {
        if rule.checks.is_empty() {
            return Err("validation rule must specify at least one check".into());
        }
        let compiled_sql_checks = compile_validation_checks(&rule.checks)?;
        let temp = CompiledValidationRule {
            rule: rule.clone(),
            log_failure: false,
            compiled_sql_checks,
            matched: AtomicU64::new(0),
            succeeded: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        };

        let mut details = Vec::with_capacity(rule.checks.len());
        let mut errors = Vec::new();
        let mut any_passed = false;

        for (idx, check) in rule.checks.iter().enumerate() {
            let label = check_kind_label(check).to_string();
            match self.evaluate_check(&temp, idx, check, topic, payload) {
                Ok(()) => {
                    any_passed = true;
                    details.push(ValidationCheckDetail {
                        index: idx,
                        check_type: label,
                        passed: true,
                        error: None,
                    });
                }
                Err(err) => {
                    errors.push(err.clone());
                    details.push(ValidationCheckDetail {
                        index: idx,
                        check_type: label,
                        passed: false,
                        error: Some(err),
                    });
                }
            }
        }

        let passed = match rule.strategy {
            ValidationStrategy::AllPass => errors.is_empty(),
            ValidationStrategy::AnyPass => any_passed,
        };
        if passed {
            return Ok(ValidationDryRunResult {
                passed: true,
                outcome: ValidationOutcome::Passed,
                failure_action: None,
                reason: None,
                checks: details,
            });
        }

        let reason = errors.join("; ");
        let outcome = match rule.failure_action {
            ValidationFailureAction::Drop => ValidationOutcome::Dropped {
                rule: rule.name.clone(),
                reason: reason.clone(),
            },
            ValidationFailureAction::Disconnect => ValidationOutcome::Disconnect {
                rule: rule.name.clone(),
                reason: reason.clone(),
            },
            ValidationFailureAction::Ignore => ValidationOutcome::Passed,
        };
        Ok(ValidationDryRunResult {
            passed: false,
            outcome,
            failure_action: Some(rule.failure_action),
            reason: Some(reason),
            checks: details,
        })
    }

    /// Dry-run a [`SchemaValidationRule`] without mutating live rules or metrics.
    pub fn dry_run_schema_validation_rule(
        &self,
        rule: &SchemaValidationRule,
        topic: &str,
        payload: &[u8],
    ) -> Result<ValidationDryRunResult, String> {
        self.dry_run_validation(&ValidationRule::from(rule.clone()), topic, payload)
    }

    fn upsert_validation_with_log(
        &self,
        rule: ValidationRule,
        log_failure: bool,
    ) -> Result<ValidationRuleView, String> {
        validate_rule_fields(&rule)?;
        let compiled_sql_checks = compile_validation_checks(&rule.checks)?;
        let name = rule.name.clone();
        let enabled = rule.enable;
        let compiled = Arc::new(CompiledValidationRule {
            rule,
            log_failure,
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

    fn replace_validation_preserving_metrics(
        &self,
        existing: &CompiledValidationRule,
        rule: ValidationRule,
        log_failure: bool,
    ) -> Result<ValidationRuleView, String> {
        validate_rule_fields(&rule)?;
        let compiled_sql_checks = compile_validation_checks(&rule.checks)?;
        let name = rule.name.clone();
        let new_enabled = rule.enable;
        let compiled = Arc::new(CompiledValidationRule {
            rule,
            log_failure,
            compiled_sql_checks,
            matched: AtomicU64::new(existing.matched.load(Ordering::Relaxed)),
            succeeded: AtomicU64::new(existing.succeeded.load(Ordering::Relaxed)),
            failed: AtomicU64::new(existing.failed.load(Ordering::Relaxed)),
        });
        let prev = self.rules.insert(name, Arc::clone(&compiled));
        update_enabled_count(
            &self.enabled_count,
            prev.as_ref().map(|p| p.rule.enable),
            new_enabled,
        );
        Ok(rule_to_view(&compiled))
    }
}

fn validate_rule_fields(rule: &ValidationRule) -> Result<(), String> {
    if rule.name.trim().is_empty() {
        return Err("validation rule name cannot be empty".into());
    }
    if rule.topics.is_empty() {
        return Err("validation rule must specify at least one topic filter".into());
    }
    if rule.checks.is_empty() {
        return Err("validation rule must specify at least one check".into());
    }
    Ok(())
}

fn check_kind_label(check: &ValidationCheck) -> &'static str {
    match check {
        ValidationCheck::Schema { .. } => "schema",
        ValidationCheck::InlineJsonSchema { .. } => "inline_json_schema",
        ValidationCheck::Sql { .. } => "sql",
    }
}

fn reset_rule_counters(c: &CompiledValidationRule) {
    c.matched.store(0, Ordering::Relaxed);
    c.succeeded.store(0, Ordering::Relaxed);
    c.failed.store(0, Ordering::Relaxed);
}

pub(crate) fn validate_permutation(
    current: &[String],
    proposed: &[String],
    label: &str,
) -> Result<(), String> {
    if current.len() != proposed.len() {
        return Err(format!(
            "{label} reorder requires all {} existing names (got {})",
            current.len(),
            proposed.len()
        ));
    }
    let existing: HashSet<&str> = current.iter().map(String::as_str).collect();
    let mut seen = HashSet::with_capacity(proposed.len());
    for name in proposed {
        if !existing.contains(name.as_str()) {
            return Err(format!("unknown {label} '{}' in reorder list", name));
        }
        if !seen.insert(name.as_str()) {
            return Err(format!("duplicate {label} '{}' in reorder list", name));
        }
    }
    Ok(())
}

pub(crate) fn apply_position_move(
    order: &mut Vec<String>,
    name: &str,
    position: &str,
    label: &str,
) -> Result<(), String> {
    let Some(cur_idx) = order.iter().position(|n| n == name) else {
        return Err(format!("{label} '{}' not found", name));
    };
    let item = order.remove(cur_idx);
    let trimmed = position.trim();
    if trimmed.eq_ignore_ascii_case("front") {
        order.insert(0, item);
        return Ok(());
    }
    if trimmed.eq_ignore_ascii_case("rear") {
        order.push(item);
        return Ok(());
    }
    if let Some(target) = trimmed.strip_prefix("before:") {
        let Some(pos) = order.iter().position(|n| n == target) else {
            order.insert(cur_idx.min(order.len()), item);
            return Err(format!("target {label} '{}' not found", target));
        };
        order.insert(pos, item);
        return Ok(());
    }
    if let Some(target) = trimmed.strip_prefix("after:") {
        let Some(pos) = order.iter().position(|n| n == target) else {
            order.insert(cur_idx.min(order.len()), item);
            return Err(format!("target {label} '{}' not found", target));
        };
        order.insert(pos + 1, item);
        return Ok(());
    }
    order.insert(cur_idx.min(order.len()), item);
    Err(format!(
        "invalid position '{}': expected 'front', 'rear', 'before:<name>', or 'after:<name>'",
        position
    ))
}
