//! Routing Extensions mirroring EMQX Enterprise:
//! - **Auto-Subscribe** (`emqx_auto_subscribe`): automatically subscribes connecting clients
//!   to templated topics (`${clientid}`, `${username}`, `${peerhost}`, `${cert_cn}`).
//! - **Topic Rewrite** (`emqx_rewrite`): rewrites PUBLISH / SUBSCRIBE topics using MQTT topic
//!   filter match + compiled regex (`regex-automata`) with capture group substitution (`$1..$9`).
//! - **Multi-Tenant Mountpoint** (`emqx_mountpoint`): isolates tenants by transparently prepending
//!   a templated prefix on inbound PUBLISH/SUBSCRIBE and stripping it on outbound delivery.

use crate::AclAction;
use parking_lot::RwLock;
use regex_automata::meta::Regex;
use regex_automata::util::captures::Captures;
use relayx_proto::topic_matches;
use relayx_storage::{StorageBackend, StoredAutoSubscribeRule, StoredTopicRewriteRule, WalOp};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Expand standard EMQX client placeholders (`${clientid}`, `${username}`, `${peerhost}`, `${cert_cn}`).
pub fn expand_client_placeholders<'a>(
    template: &'a str,
    client_id: &str,
    username: Option<&str>,
    peer_ip: &str,
    cert_cn: Option<&str>,
) -> Cow<'a, str> {
    if !template.contains("${") {
        return Cow::Borrowed(template);
    }
    Cow::Owned(
        expand_values(template, client_id, username, peer_ip, cert_cn, |value| {
            Some(value)
        })
        .expect("unrestricted substitution"),
    )
}

/// Expand a configured subscription filter only when each referenced identity is
/// a single nonempty MQTT topic level. Literal administrator wildcards are preserved.
pub fn expand_auto_subscribe_placeholders(
    template: &str,
    client_id: &str,
    username: Option<&str>,
    peer_ip: Option<&str>,
    cert_cn: Option<&str>,
) -> Option<String> {
    expand_values(
        template,
        client_id,
        username,
        peer_ip.unwrap_or(""),
        cert_cn,
        |value| (!value.is_empty() && !value.contains(['+', '#', '/', '\0'])).then_some(value),
    )
}

// Walk the original template once. A substituted identity is never a template itself.
fn expand_values(
    mut rest: &str,
    client_id: &str,
    username: Option<&str>,
    peer_ip: &str,
    cert_cn: Option<&str>,
    check: impl Fn(&str) -> Option<&str>,
) -> Option<String> {
    let mut result = String::with_capacity(rest.len());
    while let Some((prefix, after)) = rest.split_once("${") {
        result.push_str(prefix);
        let (value, tail) = if let Some(tail) = after.strip_prefix("clientid}") {
            (client_id, tail)
        } else if let Some(tail) = after.strip_prefix("username}") {
            (username.unwrap_or(""), tail)
        } else if let Some(tail) = after.strip_prefix("peerhost}") {
            (peer_ip, tail)
        } else if let Some(tail) = after.strip_prefix("cert_cn}") {
            (cert_cn.unwrap_or(""), tail)
        } else {
            result.push_str("${");
            rest = after;
            continue;
        };
        result.push_str(check(value)?);
        rest = tail;
    }
    result.push_str(rest);
    Some(result)
}

// ============================================================================
// 1. Auto-Subscribe (`emqx_auto_subscribe`)
// ============================================================================

/// Concrete subscription produced by expanding an auto-subscribe rule for a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpandedAutoSub {
    /// Expanded MQTT topic filter.
    pub topic: String,
    /// Subscription QoS (`0`, `1`, or `2`).
    pub qos: u8,
    /// MQTT 5.0 Retain Handling option (`0`, `1`, or `2`).
    pub rh: u8,
    /// MQTT 5.0 Retain As Published flag.
    pub rap: bool,
    /// MQTT 5.0 No Local flag.
    pub nl: bool,
}

/// Manager for EMQX-style auto-subscribe rules (`emqx_auto_subscribe`).
pub struct AutoSubscribeManager {
    has_rules: AtomicBool,
    rules: RwLock<Vec<StoredAutoSubscribeRule>>,
    storage: Option<Arc<dyn StorageBackend>>,
}

impl AutoSubscribeManager {
    /// Construct an [`AutoSubscribeManager`] hydrated from persisted rules.
    pub fn new(
        initial_rules: Vec<StoredAutoSubscribeRule>,
        storage: Option<Arc<dyn StorageBackend>>,
    ) -> Self {
        let has = !initial_rules.is_empty();
        Self {
            has_rules: AtomicBool::new(has),
            rules: RwLock::new(initial_rules),
            storage,
        }
    }

    /// Lock-free ~1ns fast-path guard returning `true` when at least one rule exists.
    #[inline]
    pub fn has_rules(&self) -> bool {
        self.has_rules.load(Ordering::Acquire)
    }

    /// Upsert an auto-subscribe rule by topic template and persist to WAL storage.
    pub fn add_rule(&self, rule: StoredAutoSubscribeRule) {
        let mut rules = self.rules.write();
        rules.retain(|r| r.topic != rule.topic);
        rules.push(rule);
        self.has_rules.store(!rules.is_empty(), Ordering::Release);
        if let Some(st) = &self.storage {
            let _ = st.append(&WalOp::SetAutoSubscribes(rules.clone()));
        }
    }

    /// Remove an auto-subscribe rule by topic template, returning `true` if found.
    pub fn remove_rule(&self, topic: &str) -> bool {
        let mut rules = self.rules.write();
        let before = rules.len();
        rules.retain(|r| r.topic != topic);
        let removed = rules.len() != before;
        self.has_rules.store(!rules.is_empty(), Ordering::Release);
        if removed {
            if let Some(st) = &self.storage {
                let _ = st.append(&WalOp::SetAutoSubscribes(rules.clone()));
            }
        }
        removed
    }

    /// Atomically replace all auto-subscribe rules and persist to WAL storage.
    pub fn set_rules(&self, new_rules: Vec<StoredAutoSubscribeRule>) {
        let mut rules = self.rules.write();
        *rules = new_rules;
        self.has_rules.store(!rules.is_empty(), Ordering::Release);
        if let Some(st) = &self.storage {
            let _ = st.append(&WalOp::SetAutoSubscribes(rules.clone()));
        }
    }

    /// Return a cloned snapshot of all configured auto-subscribe rules.
    pub fn list_rules(&self) -> Vec<StoredAutoSubscribeRule> {
        self.rules.read().clone()
    }

    /// Expand all configured auto-subscribe rules for a connecting client.
    /// Zero allocation when no rules are configured.
    pub fn expand_for_client(
        &self,
        client_id: &str,
        username: Option<&str>,
        peer_ip: &str,
        cert_cn: Option<&str>,
    ) -> Vec<ExpandedAutoSub> {
        if !self.has_rules.load(Ordering::Acquire) {
            return Vec::new();
        }
        let rules = self.rules.read();
        let mut out = Vec::with_capacity(rules.len());
        for r in rules.iter() {
            let Some(topic) = expand_auto_subscribe_placeholders(
                &r.topic,
                client_id,
                username,
                Some(peer_ip),
                cert_cn,
            ) else {
                continue;
            };
            if !topic.is_empty() {
                out.push(ExpandedAutoSub {
                    topic,
                    qos: r.qos.min(2),
                    rh: r.rh.min(2),
                    rap: r.rap,
                    nl: r.nl,
                });
            }
        }
        out
    }
}

// ============================================================================
// 2. Topic Rewrite (`emqx_rewrite`)
// ============================================================================

struct CompiledRewriteRule {
    raw: StoredTopicRewriteRule,
    regex: Regex,
}

/// Regex topic rewrite engine mirroring EMQX's `emqx_rewrite`.
pub struct TopicRewriteEngine {
    has_rules: AtomicBool,
    rules: RwLock<Vec<CompiledRewriteRule>>,
    storage: Option<Arc<dyn StorageBackend>>,
}

impl TopicRewriteEngine {
    /// Construct a [`TopicRewriteEngine`] compiling all valid persisted regex rules.
    pub fn new(
        initial_rules: Vec<StoredTopicRewriteRule>,
        storage: Option<Arc<dyn StorageBackend>>,
    ) -> Self {
        let mut compiled = Vec::with_capacity(initial_rules.len());
        for raw in initial_rules {
            if let Ok(regex) = Regex::new(&raw.re) {
                compiled.push(CompiledRewriteRule { raw, regex });
            }
        }
        let has = !compiled.is_empty();
        Self {
            has_rules: AtomicBool::new(has),
            rules: RwLock::new(compiled),
            storage,
        }
    }

    /// Lock-free ~1ns fast-path guard returning `true` when at least one rewrite rule exists.
    #[inline]
    pub fn has_rules(&self) -> bool {
        self.has_rules.load(Ordering::Acquire)
    }

    /// Add (or replace by `(action, source_topic)`) a topic rewrite rule, validating its regex.
    pub fn add_rule(&self, rule: StoredTopicRewriteRule) -> Result<(), String> {
        let regex = Regex::new(&rule.re).map_err(|e| format!("invalid rewrite regex: {}", e))?;
        let mut rules = self.rules.write();
        rules.retain(|r| !(r.raw.action == rule.action && r.raw.source_topic == rule.source_topic));
        rules.push(CompiledRewriteRule { raw: rule, regex });
        self.has_rules.store(!rules.is_empty(), Ordering::Release);
        if let Some(st) = &self.storage {
            let snapshot: Vec<_> = rules.iter().map(|r| r.raw.clone()).collect();
            let _ = st.append(&WalOp::SetTopicRewrites(snapshot));
        }
        Ok(())
    }

    /// Remove a topic rewrite rule matching `(action, source_topic)`, returning `true` if removed.
    pub fn remove_rule(&self, action: &str, source_topic: &str) -> bool {
        let mut rules = self.rules.write();
        let before = rules.len();
        rules.retain(|r| !(r.raw.action == action && r.raw.source_topic == source_topic));
        let removed = rules.len() != before;
        self.has_rules.store(!rules.is_empty(), Ordering::Release);
        if removed {
            if let Some(st) = &self.storage {
                let snapshot: Vec<_> = rules.iter().map(|r| r.raw.clone()).collect();
                let _ = st.append(&WalOp::SetTopicRewrites(snapshot));
            }
        }
        removed
    }

    /// Atomically replace all topic rewrite rules after validating every regex pattern.
    pub fn set_rules(&self, new_rules: Vec<StoredTopicRewriteRule>) -> Result<(), String> {
        let mut compiled = Vec::with_capacity(new_rules.len());
        for raw in new_rules {
            let regex = Regex::new(&raw.re).map_err(|e| format!("invalid rewrite regex: {}", e))?;
            compiled.push(CompiledRewriteRule { raw, regex });
        }
        let mut rules = self.rules.write();
        *rules = compiled;
        self.has_rules.store(!rules.is_empty(), Ordering::Release);
        if let Some(st) = &self.storage {
            let snapshot: Vec<_> = rules.iter().map(|r| r.raw.clone()).collect();
            let _ = st.append(&WalOp::SetTopicRewrites(snapshot));
        }
        Ok(())
    }

    /// Return a cloned snapshot of all configured topic rewrite rules.
    pub fn list_rules(&self) -> Vec<StoredTopicRewriteRule> {
        self.rules.read().iter().map(|r| r.raw.clone()).collect()
    }

    /// Rewrite a PUBLISH or SUBSCRIBE topic if any rule matches.
    /// Fast-path returns `None` in ~1ns when no rewrite rules are configured.
    #[inline]
    pub fn rewrite(
        &self,
        action: AclAction,
        topic: &str,
        client_id: &str,
        username: Option<&str>,
    ) -> Option<String> {
        if !self.has_rules.load(Ordering::Acquire) {
            return None;
        }
        self.rewrite_slow(action, topic, client_id, username)
    }

    fn rewrite_slow(
        &self,
        action: AclAction,
        topic: &str,
        client_id: &str,
        username: Option<&str>,
    ) -> Option<String> {
        let rules = self.rules.read();
        for rule in rules.iter() {
            let act_ok = match rule.raw.action.as_str() {
                "all" => true,
                "publish" => action == AclAction::Publish,
                "subscribe" => action == AclAction::Subscribe,
                _ => false,
            };
            if !act_ok {
                continue;
            }
            if !topic_matches(topic, &rule.raw.source_topic) {
                continue;
            }
            let mut caps: Captures = rule.regex.create_captures();
            rule.regex.captures(topic, &mut caps);
            if !caps.is_match() {
                continue;
            }

            let mut dest =
                expand_client_placeholders(&rule.raw.dest_topic, client_id, username, "", None)
                    .into_owned();
            // Substitute capture groups $1..$9 (and $0 for whole match)
            for idx in (0..caps.group_len().min(10)).rev() {
                let placeholder = format!("${}", idx);
                if dest.contains(&placeholder) {
                    let val = caps
                        .get_group(idx)
                        .and_then(|span| topic.get(span.start..span.end))
                        .unwrap_or("");
                    dest = dest.replace(&placeholder, val);
                }
            }
            return Some(dest);
        }
        None
    }
}

// ============================================================================
// 3. Multi-Tenant Mountpoint (`emqx_mountpoint`)
// ============================================================================

/// Multi-tenant topic prefix isolator mirroring `emqx_mountpoint`.
#[derive(Debug, Clone, Default)]
pub struct MountpointEngine;

impl MountpointEngine {
    /// Resolve a mountpoint template (e.g. `"tenants/${username}/"` or `"devices/${clientid}/"`)
    /// into a concrete prefix string for a connected client.
    pub fn resolve_prefix(
        template: &str,
        client_id: &str,
        username: Option<&str>,
        peer_ip: &str,
        cert_cn: Option<&str>,
    ) -> String {
        if template.is_empty() {
            return String::new();
        }
        expand_client_placeholders(template, client_id, username, peer_ip, cert_cn).into_owned()
    }

    /// Prepend `prefix` to an inbound PUBLISH topic or SUBSCRIBE filter.
    /// Preserves `$share/{group}/` prefix on shared subscriptions and leaves `$SYS/` untouched.
    pub fn mount(prefix: &str, topic: &str) -> String {
        if prefix.is_empty() || topic.starts_with("$SYS/") {
            return topic.to_string();
        }
        if let Some(rest) = topic.strip_prefix("$share/") {
            if let Some((group, inner)) = rest.split_once('/') {
                return format!("$share/{}/{}{}", group, prefix, inner);
            }
        }
        if let Some(rest) = topic.strip_prefix("$exclusive/") {
            return format!("$exclusive/{}{}", prefix, rest);
        }
        format!("{}{}", prefix, topic)
    }

    /// Strip `prefix` from an outbound PUBLISH topic before sending to the client.
    pub fn unmount<'a>(prefix: &str, topic: &'a str) -> &'a str {
        if prefix.is_empty() {
            return topic;
        }
        topic.strip_prefix(prefix).unwrap_or(topic)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auto_subscribe_placeholders() {
        let mgr = AutoSubscribeManager::new(vec![], None);
        mgr.add_rule(StoredAutoSubscribeRule {
            topic: "tenants/${cert_cn}/devices/${clientid}/cmd/#".into(),
            qos: 1,
            rh: 0,
            rap: false,
            nl: false,
        });
        let subs = mgr.expand_for_client("dev9", Some("bob"), "10.0.0.5", Some("acme"));
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].topic, "tenants/acme/devices/dev9/cmd/#");
        assert_eq!(subs[0].qos, 1);
    }

    #[test]
    fn test_topic_rewrite_regex_captures() {
        let eng = TopicRewriteEngine::new(vec![], None);
        eng.add_rule(StoredTopicRewriteRule {
            action: "publish".into(),
            source_topic: "x/+/+".into(),
            re: r"^x/([^/]+)/([^/]+)$".into(),
            dest_topic: "y/${clientid}/$2/$1".into(),
        })
        .unwrap();

        let rewritten = eng.rewrite(AclAction::Publish, "x/temp/room1", "dev7", None);
        assert_eq!(rewritten.as_deref(), Some("y/dev7/room1/temp"));

        // Action mismatch should not rewrite
        assert_eq!(
            eng.rewrite(AclAction::Subscribe, "x/temp/room1", "dev7", None),
            None
        );
    }

    #[test]
    fn test_mountpoint_shared_and_unmount() {
        let prefix = MountpointEngine::resolve_prefix(
            "tenant/${username}/",
            "c1",
            Some("orgA"),
            "1.2.3.4",
            None,
        );
        assert_eq!(prefix, "tenant/orgA/");
        assert_eq!(
            MountpointEngine::mount(&prefix, "sensors/temp"),
            "tenant/orgA/sensors/temp"
        );
        assert_eq!(
            MountpointEngine::mount(&prefix, "$share/workers/sensors/+"),
            "$share/workers/tenant/orgA/sensors/+"
        );
        assert_eq!(
            MountpointEngine::mount(&prefix, "$SYS/brokers/n1/stats"),
            "$SYS/brokers/n1/stats"
        );
        assert_eq!(
            MountpointEngine::unmount(&prefix, "tenant/orgA/sensors/temp"),
            "sensors/temp"
        );
    }
}
