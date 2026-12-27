//! Synchronous and asynchronous MQTT topic authorization (`PUBLISH` / `SUBSCRIBE`)
//! combining LRU cache, JWT ACLs, static ACLs, PostgreSQL, MySQL, LDAP, and HTTP Webhook.

use super::{AclAction, ClientSecurityCtx, SecurityEngine};
use crate::{
    expand_client_placeholders, extract_plugin_id_and_config, AuthzSource, SourceDecision,
    AUTHZ_SRC_BUILTIN, AUTHZ_SRC_HTTP, AUTHZ_SRC_JWT, AUTHZ_SRC_LDAP, AUTHZ_SRC_MONGODB,
    AUTHZ_SRC_MYSQL, AUTHZ_SRC_POSTGRESQL,
};
use ipnet::IpNet;
use relayx_proto::topic_matches;
use std::net::IpAddr;
use std::sync::atomic::Ordering;

#[derive(Clone, Copy)]
struct LocalAclSources {
    has_static: bool,
    has_jwt: bool,
}

impl SecurityEngine {
    /// Evaluate AuthZ / ACL rules synchronously for PUBLISH or SUBSCRIBE.
    /// Zero-overhead atomic bypass (~1ns) when superuser or when no ACL/JWT rules exist.
    #[inline]
    pub fn authorize(&self, ctx: &ClientSecurityCtx, action: AclAction, topic: &str) -> bool {
        if ctx.is_superuser {
            return true;
        }
        let sources = LocalAclSources {
            has_static: self.has_acl_rules.load(Ordering::Acquire),
            has_jwt: self.has_jwt_acls.load(Ordering::Acquire),
        };
        if !sources.has_static && !sources.has_jwt {
            return self.config.acl_nomatch_allow;
        }
        if let Some(cached) = self.authz_cache.get(&ctx.client_id, action, topic) {
            if !cached {
                self.acl_denied_cnt.fetch_add(1, Ordering::Relaxed);
            }
            return cached;
        }

        let decision = self
            .evaluate_local_acl(ctx, action, topic, sources)
            .unwrap_or(self.config.acl_nomatch_allow);

        self.authz_cache
            .put(&ctx.client_id, action, topic, decision);
        if !decision {
            self.acl_denied_cnt.fetch_add(1, Ordering::Relaxed);
        }
        decision
    }

    /// Async authorization evaluating LRU Cache -> JWT ACL -> Static ACL -> PostgreSQL -> MySQL -> LDAP -> HTTP Webhook.
    /// Falls back to synchronous [`Self::authorize`] with zero async overhead when no async AuthZ backend is enabled.
    pub async fn authorize_async(
        &self,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
    ) -> bool {
        if ctx.is_superuser {
            return true;
        }
        if !self.has_async_authz() {
            return self.authorize(ctx, action, topic);
        }
        if let Some(cached) = self.authz_cache.get(&ctx.client_id, action, topic) {
            if !cached {
                self.acl_denied_cnt.fetch_add(1, Ordering::Relaxed);
            }
            return cached;
        }

        let sources = LocalAclSources {
            has_static: self.has_acl_rules.load(Ordering::Acquire),
            has_jwt: self.has_jwt_acls.load(Ordering::Acquire),
        };
        if let Some(local_dec) = self.evaluate_local_acl(ctx, action, topic, sources) {
            self.authz_cache
                .put(&ctx.client_id, action, topic, local_dec);
            if !local_dec {
                self.acl_denied_cnt.fetch_add(1, Ordering::Relaxed);
            }
            return local_dec;
        }

        let cert_cn = self
            .get_client_cert_identity(&ctx.client_id)
            .and_then(|c| c.common_name);
        let external_decision = self
            .evaluate_external_authz(ctx, cert_cn.as_deref(), action, topic)
            .await;

        let allowed = external_decision.unwrap_or(self.config.acl_nomatch_allow);
        self.authz_cache.put(&ctx.client_id, action, topic, allowed);
        if !allowed {
            self.acl_denied_cnt.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    async fn evaluate_external_authz(
        &self,
        ctx: &ClientSecurityCtx,
        cert_cn: Option<&str>,
        action: AclAction,
        topic: &str,
    ) -> Option<bool> {
        for src in self.authz_chain.ordered_enabled_sources() {
            let dec = match src.id.as_str() {
                AUTHZ_SRC_POSTGRESQL => match &self.pg_auth {
                    Some(pg) => {
                        pg.authorize(
                            &ctx.client_id,
                            ctx.username.as_deref(),
                            &ctx.peer_ip,
                            cert_cn,
                            action,
                            topic,
                        )
                        .await
                    }
                    None => continue,
                },
                AUTHZ_SRC_MYSQL => match &self.mysql_auth {
                    Some(mysql) => {
                        mysql
                            .authorize(
                                &ctx.client_id,
                                ctx.username.as_deref(),
                                &ctx.peer_ip,
                                cert_cn,
                                action,
                                topic,
                            )
                            .await
                    }
                    None => continue,
                },
                AUTHZ_SRC_MONGODB => match &self.mongo_auth {
                    Some(mongo) => mongo.authorize_with_cert(ctx, cert_cn, action, topic).await,
                    None => continue,
                },
                AUTHZ_SRC_LDAP => match &self.ldap_auth {
                    Some(ldap) => {
                        ldap.authorize(
                            &ctx.client_id,
                            ctx.username.as_deref(),
                            &ctx.peer_ip,
                            cert_cn,
                            action,
                            topic,
                        )
                        .await
                    }
                    None => continue,
                },
                AUTHZ_SRC_HTTP => {
                    if self.config.http_authz_url.is_none() {
                        continue;
                    }
                    self.query_http_authz(ctx, cert_cn, action, topic).await
                }
                _ if src.is_grpc_plugin() => {
                    if !self.has_plugin_auth_hook.load(Ordering::Acquire) {
                        continue;
                    }
                    self.query_grpc_plugin_authz(&src, ctx, action, topic).await
                }
                _ => continue,
            };
            if let Some(allowed) = dec {
                self.authz_chain.record_outcome(
                    &src.id,
                    if allowed {
                        SourceDecision::Allow
                    } else {
                        SourceDecision::Deny
                    },
                );
                return Some(allowed);
            }
            self.authz_chain
                .record_outcome(&src.id, SourceDecision::Nomatch);
        }
        None
    }

    async fn query_grpc_plugin_authz(
        &self,
        src: &AuthzSource,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
    ) -> Option<bool> {
        let hook = self.plugin_auth_hook()?;
        let (plugin_id, plugin_cfg) = extract_plugin_id_and_config(&src.id, &src.config)?;
        hook.authorize(plugin_id, plugin_cfg, ctx, action, topic)
            .await
    }

    async fn query_http_authz(
        &self,
        ctx: &ClientSecurityCtx,
        cert_cn: Option<&str>,
        action: AclAction,
        topic: &str,
    ) -> Option<bool> {
        let url = self.config.http_authz_url.as_deref()?;
        let body = serde_json::json!({
            "clientid": ctx.client_id,
            "username": ctx.username.as_deref().unwrap_or(""),
            "peerhost": ctx.peer_ip,
            "action": action.as_str(),
            "topic": topic,
            "cert_cn": cert_cn.unwrap_or_default(),
        });
        let resp = self.http_client.post(url).json(&body).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let Ok(val) = resp.json::<serde_json::Value>().await else {
            return Some(true);
        };
        match val.get("result").and_then(|v| v.as_str()) {
            Some("allow") => Some(true),
            Some("deny") => Some(false),
            Some("ignore") => None,
            _ => Some(true),
        }
    }

    fn evaluate_local_acl(
        &self,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
        sources: LocalAclSources,
    ) -> Option<bool> {
        let cert_cn = if self.has_client_certs.load(Ordering::Acquire) {
            self.client_certs
                .get(&ctx.client_id)
                .and_then(|c| c.common_name.clone())
        } else {
            None
        };

        if sources.has_jwt && self.authz_chain.is_source_enabled(AUTHZ_SRC_JWT) {
            match self.evaluate_jwt_acl(ctx, action, topic, cert_cn.as_deref()) {
                Some(dec) => {
                    self.authz_chain.record_outcome(
                        AUTHZ_SRC_JWT,
                        if dec {
                            SourceDecision::Allow
                        } else {
                            SourceDecision::Deny
                        },
                    );
                    return Some(dec);
                }
                None => self
                    .authz_chain
                    .record_outcome(AUTHZ_SRC_JWT, SourceDecision::Nomatch),
            }
        }
        if sources.has_static && self.authz_chain.is_source_enabled(AUTHZ_SRC_BUILTIN) {
            match self.evaluate_static_acl(ctx, action, topic, cert_cn.as_deref()) {
                Some(dec) => {
                    self.authz_chain.record_outcome(
                        AUTHZ_SRC_BUILTIN,
                        if dec {
                            SourceDecision::Allow
                        } else {
                            SourceDecision::Deny
                        },
                    );
                    return Some(dec);
                }
                None => self
                    .authz_chain
                    .record_outcome(AUTHZ_SRC_BUILTIN, SourceDecision::Nomatch),
            }
        }
        None
    }

    fn evaluate_jwt_acl(
        &self,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
        cert_cn: Option<&str>,
    ) -> Option<bool> {
        let policy = self.jwt_acls.get(&ctx.client_id)?;
        for rule in &policy.rules {
            if !action_matches(&rule.action, action) {
                continue;
            }
            if acl_topic_matches(
                &rule.topic,
                topic,
                &ctx.client_id,
                ctx.username.as_deref(),
                &ctx.peer_ip,
                cert_cn,
            ) {
                return Some(rule.permission.eq_ignore_ascii_case("allow"));
            }
        }
        policy.nomatch
    }

    fn evaluate_static_acl(
        &self,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
        cert_cn: Option<&str>,
    ) -> Option<bool> {
        let rules = self.acl_rules.read();
        for rule in rules.iter() {
            if !action_matches(&rule.action, action) {
                continue;
            }
            if rule
                .username
                .as_deref()
                .is_some_and(|u| ctx.username.as_deref() != Some(u))
            {
                continue;
            }
            if rule.clientid.as_deref().is_some_and(|c| ctx.client_id != c) {
                continue;
            }
            if rule
                .ipaddr
                .as_deref()
                .is_some_and(|ip| !ip_matches(&ctx.peer_ip, ip))
            {
                continue;
            }
            if acl_topic_matches(
                &rule.topic,
                topic,
                &ctx.client_id,
                ctx.username.as_deref(),
                &ctx.peer_ip,
                cert_cn,
            ) {
                return Some(rule.permission.eq_ignore_ascii_case("allow"));
            }
        }
        None
    }
}

/// Match an IP address against either an exact IP string or a CIDR subnet (`10.0.0.0/8`, `fe80::/10`).
pub fn ip_matches(peer_ip: &str, rule_ip: &str) -> bool {
    if rule_ip.contains('/') {
        let (Ok(addr), Ok(net)) = (peer_ip.parse::<IpAddr>(), rule_ip.parse::<IpNet>()) else {
            return false;
        };
        net.contains(&addr)
    } else if peer_ip == rule_ip {
        true
    } else {
        match (peer_ip.parse::<IpAddr>(), rule_ip.parse::<IpAddr>()) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }
}

pub(crate) fn action_matches(rule_action: &str, action: AclAction) -> bool {
    match rule_action {
        "all" => true,
        "publish" | "pub" => action == AclAction::Publish,
        "subscribe" | "sub" => action == AclAction::Subscribe,
        _ => false,
    }
}

/// Match an ACL topic pattern supporting:
/// - Placeholders: `${clientid}`, `${username}`, `${peerhost}`, `${cert_cn}`
/// - Exact literal matching via EMQX `eq <topic>` syntax (disables `+`/`#` wildcard interpretation)
/// - Standard MQTT wildcard matching otherwise
pub fn acl_topic_matches(
    rule_topic: &str,
    actual_topic: &str,
    client_id: &str,
    username: Option<&str>,
    peer_ip: &str,
    cert_cn: Option<&str>,
) -> bool {
    if let Some(exact_pat) = rule_topic.strip_prefix("eq ") {
        let expanded = expand_client_placeholders(exact_pat, client_id, username, peer_ip, cert_cn);
        actual_topic == expanded
    } else {
        let expanded =
            expand_client_placeholders(rule_topic, client_id, username, peer_ip, cert_cn);
        topic_matches(actual_topic, &expanded)
    }
}
