//! Message Transformation Pipeline Engine (`emqx_message_transformation`).
//!
//! Extends [`MessageTransformManager`] (aliased as [`MessageTransformEngine`]) with strict
//! create/update CRUD, deterministic rule reordering (`reorder_rules` / `move_rule`), aggregate
//! & per-rule metrics, schema-registry-aware execution (`apply_with_schemas`), and rich
//! side-effect-free dry-run diagnostics (`dry_run_pipeline`).

use super::ops::apply_operations;
use super::{
    compile_transform_sqls, to_view, CompiledTransformRule, MessageTransformManager,
    MessageTransformRule, TransformFailureAction, TransformMessage, TransformMetricsView,
    TransformOperation, TransformOutcome, TransformRuleView,
};
use crate::schema::validation::{apply_position_move, validate_permutation};
use crate::schema::SchemaValidationManager;
use relayx_proto::topic_matches;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Type alias highlighting [`TransformOperation`]'s pipeline step role.
pub type TransformOp = TransformOperation;

/// Type alias highlighting [`MessageTransformManager`]'s pipeline engine role.
pub type MessageTransformEngine = MessageTransformManager;

/// Detailed dry-run output returned by [`MessageTransformManager::dry_run_pipeline`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransformDryRunResult {
    /// `true` when every operation in the rule succeeded.
    pub ok: bool,
    /// Effective [`TransformOutcome`] that would occur on live traffic.
    pub outcome: TransformOutcome,
    /// Transformed message snapshot when `ok == true`.
    pub transformed: Option<TransformMessage>,
    /// UTF-8 lossy preview of the transformed payload when `ok == true`.
    pub payload_utf8: Option<String>,
    /// Human-readable error diagnostic when `ok == false`.
    pub error: Option<String>,
    /// Number of operations declared on the tested rule.
    pub applied_ops: usize,
}

impl MessageTransformManager {
    /// Ultra-fast ~1ns atomic guard returning `true` when at least one transform rule is enabled.
    #[inline]
    pub fn is_active(&self) -> bool {
        self.has_enabled_transforms()
    }

    /// Strictly create a new transformation rule; fails if a rule with the same name already exists.
    pub fn create_rule(&self, rule: MessageTransformRule) -> Result<TransformRuleView, String> {
        if self.rules.contains_key(&rule.name) {
            return Err(format!("transform rule '{}' already exists", rule.name));
        }
        self.upsert_rule(rule)
    }

    /// Strictly update an existing transformation rule by `name`, preserving its order and metrics.
    pub fn update_rule(
        &self,
        name: &str,
        mut rule: MessageTransformRule,
    ) -> Result<TransformRuleView, String> {
        let Some(existing) = self.rules.get(name).map(|e| Arc::clone(e.value())) else {
            return Err(format!("transform rule '{}' not found", name));
        };
        rule.name = name.to_string();
        self.replace_rule_preserving_metrics(&existing, rule)
    }

    /// Replace the evaluation order of all registered transformation rules.
    pub fn reorder_rules(
        &self,
        ordered_names: &[String],
    ) -> Result<Vec<TransformRuleView>, String> {
        let mut order = self.order.write();
        validate_permutation(&order, ordered_names, "transform rule")?;
        *order = ordered_names.to_vec();
        drop(order);
        Ok(self.list_rules())
    }

    /// Move a single transformation rule to `"front"`, `"rear"`, `"before:<other>"`, or `"after:<other>"`.
    pub fn move_rule(&self, name: &str, position: &str) -> Result<Vec<TransformRuleView>, String> {
        let mut order = self.order.write();
        apply_position_move(&mut order, name, position, "transform rule")?;
        drop(order);
        Ok(self.list_rules())
    }

    /// Aggregate execution counters across all registered transformation rules.
    pub fn aggregate_metrics(&self) -> TransformMetricsView {
        let mut matched = 0u64;
        let mut succeeded = 0u64;
        let mut failed = 0u64;
        for entry in self.rules.iter() {
            let c = entry.value();
            matched = matched.saturating_add(c.matched.load(Ordering::Relaxed));
            succeeded = succeeded.saturating_add(c.succeeded.load(Ordering::Relaxed));
            failed = failed.saturating_add(c.failed.load(Ordering::Relaxed));
        }
        TransformMetricsView {
            matched,
            succeeded,
            failed,
        }
    }

    /// Return runtime counters for a single transformation rule by name.
    pub fn rule_metrics(&self, name: &str) -> Option<TransformMetricsView> {
        self.rules.get(name).map(|e| {
            let c = e.value();
            TransformMetricsView {
                matched: c.matched.load(Ordering::Relaxed),
                succeeded: c.succeeded.load(Ordering::Relaxed),
                failed: c.failed.load(Ordering::Relaxed),
            }
        })
    }

    /// Reset metrics for a single transformation rule (`Some(name)`) or all rules (`None`).
    pub fn reset_metrics(&self, name: Option<&str>) {
        if let Some(target) = name {
            if let Some(entry) = self.rules.get(target) {
                reset_transform_counters(entry.value());
            }
        } else {
            for entry in self.rules.iter() {
                reset_transform_counters(entry.value());
            }
        }
    }

    /// Alias for [`MessageTransformManager::transform`].
    pub fn apply(&self, msg: TransformMessage) -> TransformOutcome {
        self.transform(msg)
    }

    /// Execute all enabled topic-matching rules using an explicit [`SchemaValidationManager`] registry.
    pub fn apply_with_schemas(
        &self,
        msg: TransformMessage,
        schemas: &SchemaValidationManager,
    ) -> TransformOutcome {
        if !self.has_enabled_transforms() {
            return TransformOutcome::Unchanged;
        }
        let names = self.order.read().clone();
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
            match apply_operations(&compiled, &current, Some(schemas)) {
                Ok(next) => {
                    compiled.succeeded.fetch_add(1, Ordering::Relaxed);
                    current = next;
                }
                Err(reason) => {
                    compiled.failed.fetch_add(1, Ordering::Relaxed);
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

    /// Dry-run `rule` against `msg` using this manager's attached schema registry (zero side effects).
    pub fn dry_run_pipeline(
        &self,
        rule: &MessageTransformRule,
        msg: &TransformMessage,
    ) -> TransformDryRunResult {
        let schemas = self.schemas.read().clone();
        Self::dry_run_pipeline_with_schemas(rule, msg, schemas.as_deref())
    }

    /// Dry-run `rule` against `msg` with an explicit optional schema registry (zero side effects).
    pub fn dry_run_pipeline_with_schemas(
        rule: &MessageTransformRule,
        msg: &TransformMessage,
        schemas: Option<&SchemaValidationManager>,
    ) -> TransformDryRunResult {
        let applied_ops = rule.operations.len();
        match Self::dry_run_with_schemas(rule, msg, schemas) {
            Ok(out) => {
                let preview = String::from_utf8_lossy(&out.payload).into_owned();
                TransformDryRunResult {
                    ok: true,
                    outcome: TransformOutcome::Transformed(out.clone()),
                    transformed: Some(out),
                    payload_utf8: Some(preview),
                    error: None,
                    applied_ops,
                }
            }
            Err(err) => {
                let outcome = match rule.failure_action {
                    TransformFailureAction::Drop => TransformOutcome::Dropped {
                        rule: rule.name.clone(),
                        reason: err.clone(),
                    },
                    TransformFailureAction::Disconnect => TransformOutcome::Disconnect {
                        rule: rule.name.clone(),
                        reason: err.clone(),
                    },
                    TransformFailureAction::Ignore => TransformOutcome::Unchanged,
                };
                TransformDryRunResult {
                    ok: false,
                    outcome,
                    transformed: None,
                    payload_utf8: None,
                    error: Some(err),
                    applied_ops,
                }
            }
        }
    }

    pub(super) fn replace_rule_preserving_metrics(
        &self,
        existing: &CompiledTransformRule,
        rule: MessageTransformRule,
    ) -> Result<TransformRuleView, String> {
        if rule.name.trim().is_empty() {
            return Err("transform rule name cannot be empty".into());
        }
        if rule.topics.is_empty() {
            return Err("transform rule must specify at least one topic filter".into());
        }
        let compiled_sqls = compile_transform_sqls(&rule.operations)?;
        let name = rule.name.clone();
        let new_enabled = rule.enable;
        let compiled = Arc::new(CompiledTransformRule {
            rule,
            compiled_sqls,
            matched: AtomicU64::new(existing.matched.load(Ordering::Relaxed)),
            succeeded: AtomicU64::new(existing.succeeded.load(Ordering::Relaxed)),
            failed: AtomicU64::new(existing.failed.load(Ordering::Relaxed)),
        });
        let prev = self.rules.insert(name, Arc::clone(&compiled));
        match (prev.as_ref().map(|p| p.rule.enable), new_enabled) {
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
}

fn reset_transform_counters(c: &CompiledTransformRule) {
    c.matched.store(0, Ordering::Relaxed);
    c.succeeded.store(0, Ordering::Relaxed);
    c.failed.store(0, Ordering::Relaxed);
}
