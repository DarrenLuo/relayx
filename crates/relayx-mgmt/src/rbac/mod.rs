//! Fine-grained Role-Based Access Control (RBAC) for the EMQX v5 Management API.
//!
//! Architecture & invariants:
//! - Maps every `/api/v5/*` request to a `(ResourceDomain, AccessLevel)` requirement.
//! - Built-in roles: [`RbacRole::Administrator`], [`RbacRole::Operator`],
//!   [`RbacRole::Viewer`], and [`RbacRole::Auditor`], plus [`RbacRole::Custom`]
//!   policies registered dynamically in [`RbacPolicy`].
//! - Fully backward-compatible with `"admin"` (`Administrator`) and `"read_only"` (`Viewer`).
//! - Lock-free reads via `DashMap`; never held across `.await`.

#[cfg(test)]
mod tests;

use axum::http::Method;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum number of named custom policies stored in [`RbacPolicy`].
pub const MAX_CUSTOM_POLICIES: usize = 1024;

/// Typed RBAC validation errors.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum RbacError {
    /// Unknown role identifier provided by caller.
    #[error("invalid RBAC role '{0}'; expected 'admin', 'operator', 'viewer', 'auditor', 'read_only', or 'custom:<name>'")]
    InvalidRole(String),
    /// Policy name was blank.
    #[error("custom RBAC policy name cannot be empty")]
    EmptyPolicyName,
    /// Custom policy store reached its configured capacity limit.
    #[error("custom RBAC policy limit ({0}) exceeded")]
    PolicyLimitExceeded(usize),
}

/// Logical management API resource domain used for access control decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceDomain {
    /// Connected MQTT clients, subscriptions, and routing table.
    Clients,
    /// HTTP publish, retained messages, and delayed publish queue.
    Messaging,
    /// SQL Rule Engine rules, dry-run evaluation, and Schema Registry.
    Rules,
    /// Data Bridges and external sink/source connectors.
    Bridges,
    /// AuthN users, AuthZ ACLs, banned list, API keys, dashboard users, SSO, and namespaces.
    Security,
    /// Cluster topology, Raft membership, links, rebalance, nodes, and listeners/TLS.
    Cluster,
    /// Multi-protocol IoT gateways (QUIC, MQTT-SN, CoAP, STOMP, JT/T 808, LwM2M, ExProto, GB/T 32960, OCPP, NATS).
    Gateways,
    /// ExHook extension servers and in-process sandboxed plugins.
    Plugins,
    /// Runtime hot configuration and cluster backup/restore.
    Configs,
    /// Alarms, audit logs, slow subscriptions, topic metrics, traces, OTel, and broker telemetry.
    System,
}

impl ResourceDomain {
    /// Classify an `/api/v5/...` request path into its owning [`ResourceDomain`].
    pub fn from_api_path(path: &str) -> Self {
        let (segment, second) = api_v5_first_two_segments(path);
        match (segment, second) {
            ("audit", Some("export")) => Self::Security,
            ("clients" | "subscriptions" | "routes", _) => Self::Clients,
            ("publish" | "retainer" | "delayed" | "queues" | "streams" | "a2a", _) => {
                Self::Messaging
            }
            (
                "rules" | "rule_test" | "schemas" | "schema_validation" | "message_transformation",
                _,
            ) => Self::Rules,
            (
                "bridges" | "connectors" | "actions" | "sources" | "extsub" | "connector_plugins",
                _,
            ) => Self::Bridges,
            (
                "authentication" | "authorization" | "banned" | "api_key" | "api_keys" | "users"
                | "sso" | "namespaces" | "revocation" | "psk" | "vault",
                _,
            ) => Self::Security,
            ("cluster" | "nodes" | "rebalance" | "load_rebalance" | "listeners", _) => {
                Self::Cluster
            }
            ("gateways", _) => Self::Gateways,
            ("exhook" | "plugins", _) => Self::Plugins,
            ("configs" | "data" | "telemetry" | "otel" | "auto_subscribe" | "topic_rewrite", _) => {
                Self::Configs
            }
            _ => Self::System,
        }
    }
}

/// Ordered permission tier within a [`ResourceDomain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessLevel {
    /// Read-only inspection (`GET`, `HEAD`, `OPTIONS`).
    Read,
    /// Day-2 operational mutation (publish, kick client, toggle rule/bridge/gateway/trace).
    Write,
    /// Privileged administrative mutation (security, SSO, configs, backup/restore, TLS/cluster membership).
    Admin,
}

impl AccessLevel {
    /// Determine the minimum [`AccessLevel`] required for an HTTP request.
    pub fn required_for_request(method: &Method, domain: ResourceDomain, path: &str) -> Self {
        if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return Self::Read;
        }
        match domain {
            ResourceDomain::Security | ResourceDomain::Configs => Self::Admin,
            ResourceDomain::System
                if !is_known_system_segment(api_v5_first_two_segments(path).0) =>
            {
                Self::Admin
            }
            ResourceDomain::Cluster if is_privileged_cluster_mutation(path) => Self::Admin,
            _ => Self::Write,
        }
    }
}

fn api_v5_first_two_segments(path: &str) -> (&str, Option<&str>) {
    let mut segs = path.split('/').filter(|s| !s.is_empty()).peekable();
    if segs.peek() == Some(&"api") {
        let _ = segs.next();
        if segs.peek() == Some(&"v5") {
            let _ = segs.next();
        }
    }
    let first = segs.next().unwrap_or("");
    let second = segs.next();
    (first, second)
}

fn is_known_system_segment(segment: &str) -> bool {
    matches!(
        segment,
        "alarms"
            | "audit"
            | "slow_subscriptions"
            | "topic_metrics"
            | "trace"
            | "metrics"
            | "stats"
            | "monitor_current"
            | "status"
            | "prometheus"
            | "file_transfer"
    )
}

fn is_privileged_cluster_mutation(path: &str) -> bool {
    matches!(
        api_v5_first_two_segments(path),
        (
            "cluster",
            Some("join" | "leave" | "nodes" | "raft" | "links" | "evict")
        ) | ("listeners", _)
    )
}

/// Resource-scoped permission rule attaching an [`AccessLevel`] to a [`ResourceDomain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacRule {
    /// Target resource domain.
    pub domain: ResourceDomain,
    /// Maximum access level granted on `domain`.
    pub level: AccessLevel,
}

/// Built-in and custom RBAC roles supported by Dashboard users, OIDC SSO, and scoped API keys.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RbacRole {
    /// Unrestricted administrative access across every domain.
    #[default]
    Administrator,
    /// Full operational read/write across messaging, clients, rules, bridges, gateways, plugins, and telemetry.
    Operator,
    /// Read-only access across operational and observability domains.
    Viewer,
    /// Security and compliance auditor: read-only access to audit, alarms, metrics, security, cluster, clients, and configs.
    Auditor,
    /// Named custom role evaluated via [`RbacPolicy`] registered policies and/or per-principal [`RbacRule`]s.
    Custom(String),
}

impl RbacRole {
    /// Canonical lowercase role name.
    pub fn as_str(&self) -> String {
        match self {
            Self::Administrator => "administrator".to_string(),
            Self::Operator => "operator".to_string(),
            Self::Viewer => "viewer".to_string(),
            Self::Auditor => "auditor".to_string(),
            Self::Custom(name) => format!("custom:{}", name),
        }
    }

    /// Parse a role string (case-insensitive), preserving backward compatibility with
    /// `"admin"` (`Administrator`) and `"read_only"` (`Viewer`).
    pub fn parse(raw: &str) -> Result<Self, RbacError> {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "admin" | "administrator" | "read_write" => Ok(Self::Administrator),
            "operator" | "ops" => Ok(Self::Operator),
            "viewer" | "read_only" | "readonly" => Ok(Self::Viewer),
            "auditor" | "audit" => Ok(Self::Auditor),
            _ => {
                if let Some(name) = trimmed
                    .strip_prefix("custom:")
                    .or_else(|| trimmed.strip_prefix("CUSTOM:"))
                {
                    let clean = name.trim();
                    if clean.is_empty() {
                        return Err(RbacError::InvalidRole(raw.to_string()));
                    }
                    return Ok(Self::Custom(clean.to_string()));
                }
                if lower == "custom" {
                    return Ok(Self::Custom("inline".to_string()));
                }
                Err(RbacError::InvalidRole(raw.to_string()))
            }
        }
    }

    /// Built-in [`AccessLevel`] granted by this role for `domain`, if any.
    pub fn builtin_level(&self, domain: ResourceDomain) -> Option<AccessLevel> {
        match self {
            Self::Administrator => Some(AccessLevel::Admin),
            Self::Operator => Some(operator_level(domain)),
            Self::Viewer => Some(AccessLevel::Read),
            Self::Auditor => auditor_level(domain),
            Self::Custom(_) => None,
        }
    }
}

fn operator_level(domain: ResourceDomain) -> AccessLevel {
    match domain {
        ResourceDomain::Security | ResourceDomain::Configs => AccessLevel::Read,
        ResourceDomain::Clients
        | ResourceDomain::Messaging
        | ResourceDomain::Rules
        | ResourceDomain::Bridges
        | ResourceDomain::Cluster
        | ResourceDomain::Gateways
        | ResourceDomain::Plugins
        | ResourceDomain::System => AccessLevel::Write,
    }
}

fn auditor_level(domain: ResourceDomain) -> Option<AccessLevel> {
    match domain {
        ResourceDomain::System
        | ResourceDomain::Security
        | ResourceDomain::Cluster
        | ResourceDomain::Clients
        | ResourceDomain::Configs
        | ResourceDomain::Rules
        | ResourceDomain::Bridges
        | ResourceDomain::Gateways
        | ResourceDomain::Plugins => Some(AccessLevel::Read),
        ResourceDomain::Messaging => None,
    }
}

/// Evaluates built-in and custom named RBAC policies for incoming Management API requests.
#[derive(Debug, Default)]
pub struct RbacPolicy {
    custom_policies: DashMap<String, Vec<RbacRule>>,
}

impl RbacPolicy {
    /// Create a new [`RbacPolicy`] registry with all built-in roles active.
    pub fn new() -> Self {
        Self {
            custom_policies: DashMap::new(),
        }
    }

    /// Register or replace a named custom policy referenced via `RbacRole::Custom(name)`.
    pub fn register_policy(
        &self,
        name: impl Into<String>,
        rules: Vec<RbacRule>,
    ) -> Result<(), RbacError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(RbacError::EmptyPolicyName);
        }
        if !self.custom_policies.contains_key(&name)
            && self.custom_policies.len() >= MAX_CUSTOM_POLICIES
        {
            return Err(RbacError::PolicyLimitExceeded(MAX_CUSTOM_POLICIES));
        }
        self.custom_policies.insert(name, rules);
        Ok(())
    }

    /// Remove a named custom policy. Returns `true` if it existed.
    pub fn remove_policy(&self, name: &str) -> bool {
        self.custom_policies.remove(name).is_some()
    }

    /// Fetch the rules associated with a named custom policy.
    pub fn get_policy(&self, name: &str) -> Option<Vec<RbacRule>> {
        self.custom_policies.get(name).map(|e| e.value().clone())
    }

    /// List all registered custom policies sorted by policy name.
    pub fn list_policies(&self) -> Vec<(String, Vec<RbacRule>)> {
        let mut out: Vec<(String, Vec<RbacRule>)> = self
            .custom_policies
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Evaluate whether a principal with `role` and optional per-key `inline_rules`
    /// is permitted to perform `required` access on `domain`.
    pub fn allows(
        &self,
        role: &RbacRole,
        inline_rules: &[RbacRule],
        domain: ResourceDomain,
        required: AccessLevel,
    ) -> bool {
        if role
            .builtin_level(domain)
            .is_some_and(|granted| granted >= required)
        {
            return true;
        }
        if inline_rules
            .iter()
            .any(|rule| rule.domain == domain && rule.level >= required)
        {
            return true;
        }
        if let RbacRole::Custom(policy_name) = role {
            if let Some(rules) = self.custom_policies.get(policy_name) {
                return rules
                    .iter()
                    .any(|rule| rule.domain == domain && rule.level >= required);
            }
        }
        false
    }

    /// Convenience helper evaluating an HTTP `(Method, path)` directly.
    pub fn allows_request(
        &self,
        role: &RbacRole,
        inline_rules: &[RbacRule],
        method: &Method,
        path: &str,
    ) -> bool {
        let domain = ResourceDomain::from_api_path(path);
        let required = AccessLevel::required_for_request(method, domain, path);
        self.allows(role, inline_rules, domain, required)
    }
}
