//! Synchronous and asynchronous MQTT topic authorization (`PUBLISH` / `SUBSCRIBE`)
//! combining LRU cache, JWT ACLs, static ACLs, PostgreSQL, MySQL, LDAP, and HTTP Webhook.

use super::{
    http_decision, AclAction, ClientJwtPolicy, ClientSecurityCtx, HttpDecision,
    PendingClientSecurityState, SecurityEngine,
};
use crate::{
    expand_client_placeholders, extract_plugin_id_and_config, AuthzSource, SourceDecision,
    AUTHZ_SRC_BUILTIN, AUTHZ_SRC_HTTP, AUTHZ_SRC_JWT,
};
#[cfg(feature = "external-db")]
use crate::{AUTHZ_SRC_LDAP, AUTHZ_SRC_MONGODB, AUTHZ_SRC_MYSQL, AUTHZ_SRC_POSTGRESQL};
use ipnet::IpNet;
use relayx_proto::topic_matches;
use std::net::IpAddr;
use std::sync::atomic::Ordering;

impl SecurityEngine {
    /// Whether the enabled chain includes a configured asynchronous provider.
    #[inline]
    pub fn has_async_authz(&self) -> bool {
        // Keep unavailable providers on the ordered, uncached failure path even
        // when they only seed an authentication source (e.g. Redis).
        #[cfg(not(feature = "external-db"))]
        if super::configured_external_db_provider(&self.config).is_some() {
            return true;
        }
        self.authz_chain.has_enabled_external()
            || (self.has_plugin_auth_hook.load(Ordering::Acquire)
                && self.authz_chain.has_enabled_grpc_plugin())
    }

    /// Evaluate the configured chain in order. Async callers with external sources
    /// should use authorize_async so their executor can continue serving other work.
    #[inline]
    pub fn authorize(&self, ctx: &ClientSecurityCtx, action: AclAction, topic: &str) -> bool {
        if ctx.is_superuser {
            return true;
        }
        let generation = self.authz_cache.generation();
        if !self.has_async_authz() {
            return self.authorize_local(ctx, action, topic, generation);
        }
        if let Some(cached) = self.authz_cache.get(&ctx.client_id, action, topic) {
            return self.record_acl_result(cached);
        }
        self.block_on_authz(ctx, action, topic, generation)
    }

    // The broker dispatches external sources asynchronously. Synchronous callers
    // still need a runtime for provider I/O, even from a single-thread executor.
    #[cold]
    fn block_on_authz(
        &self,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
        generation: u64,
    ) -> bool {
        let check = self.authorize_ordered(ctx, action, topic, generation);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                return tokio::task::block_in_place(|| handle.block_on(check));
            }
        }
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("build synchronous authorization runtime")
                        .block_on(check)
                })
                .join()
                .expect("authorization worker panicked")
        })
    }

    fn authorize_local(
        &self,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
        generation: u64,
    ) -> bool {
        if !self.has_acl_rules.load(Ordering::Acquire)
            && self.jwt_acl_count.load(Ordering::Acquire) == 0
        {
            return self.config.acl_nomatch_allow;
        }
        if let Some(cached) = self.authz_cache.get(&ctx.client_id, action, topic) {
            return self.record_acl_result(cached);
        }
        // Keep a tracked session installed until its local decision has been cached.
        let _session = self.session_generations.get(&ctx.client_id);
        let cert_cn = self.cert_cn(&ctx.client_id);
        let mut allowed = self.config.acl_nomatch_allow;
        for entry in self
            .authz_chain
            .snapshot()
            .iter()
            .filter(|e| e.source.enable)
        {
            let decision =
                self.local_decision(&entry.source.id, ctx, action, topic, cert_cn.as_deref());
            entry.metrics.record(source_decision(decision));
            if let Some(result) = decision {
                allowed = result;
                break;
            }
        }
        self.authz_cache
            .put_with_generation(&ctx.client_id, action, topic, allowed, generation);
        self.record_acl_result(allowed)
    }

    /// Evaluate local and remote providers in one ordered immutable snapshot.
    pub async fn authorize_async(
        &self,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
    ) -> bool {
        if ctx.is_superuser {
            return true;
        }
        let generation = self.authz_cache.generation();
        if !self.has_async_authz() {
            return self.authorize_local(ctx, action, topic, generation);
        }
        if let Some(cached) = self.authz_cache.get(&ctx.client_id, action, topic) {
            return self.record_acl_result(cached);
        }

        self.authorize_ordered(ctx, action, topic, generation).await
    }

    async fn authorize_ordered(
        &self,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
        generation: u64,
    ) -> bool {
        let session = self.session_generations.get(&ctx.client_id).map(|g| *g);
        let cert_cn = self.cert_cn(&ctx.client_id);
        let Ok(allowed) = self
            .evaluate_chain(ctx, action, topic, cert_cn.as_deref(), None)
            .await
        else {
            return self.record_acl_result(false);
        };
        let current = self.session_generations.get(&ctx.client_id);
        if current.as_deref().copied() == session {
            self.authz_cache.put_with_generation(
                &ctx.client_id,
                action,
                topic,
                allowed,
                generation,
            );
        }
        self.record_acl_result(allowed)
    }

    /// Authorize a CONNECT Will against a candidate, bypassing the installed client's cache.
    pub async fn authorize_staged(
        &self,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
        pending: &PendingClientSecurityState,
    ) -> bool {
        if ctx.is_superuser {
            return true;
        }
        let cert_cn = pending
            .cert_identity
            .as_ref()
            .and_then(|cert| cert.common_name.as_deref());
        let allowed = self
            .evaluate_chain(ctx, action, topic, cert_cn, Some(pending))
            .await;
        self.record_acl_result(allowed == Ok(true))
    }

    async fn evaluate_chain(
        &self,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
        cert_cn: Option<&str>,
        pending: Option<&PendingClientSecurityState>,
    ) -> Result<bool, ()> {
        for entry in self
            .authz_chain
            .snapshot()
            .iter()
            .filter(|e| e.source.enable)
        {
            let decision = self
                .evaluate_source(&entry.source, ctx, action, topic, cert_cn, pending)
                .await;
            let Ok(decision) = decision else {
                entry.metrics.record(SourceDecision::Failed);
                return Err(());
            };
            entry.metrics.record(source_decision(decision));
            if let Some(result) = decision {
                return Ok(result);
            }
        }
        #[cfg(not(feature = "external-db"))]
        if super::configured_external_db_provider(&self.config).is_some() {
            return Err(());
        }
        Ok(self.config.acl_nomatch_allow)
    }

    fn record_acl_result(&self, allowed: bool) -> bool {
        if !allowed {
            self.acl_denied_cnt.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    fn cert_cn(&self, client_id: &str) -> Option<String> {
        if self.cert_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.client_certs.get(client_id)?.common_name.clone()
    }

    fn local_decision(
        &self,
        id: &str,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
        cert_cn: Option<&str>,
    ) -> Option<bool> {
        match id {
            AUTHZ_SRC_JWT if self.jwt_acl_count.load(Ordering::Acquire) > 0 => {
                Self::evaluate_jwt_acl(
                    self.jwt_acls.get(&ctx.client_id)?.value(),
                    ctx,
                    action,
                    topic,
                    cert_cn,
                )
            }
            AUTHZ_SRC_BUILTIN if self.has_acl_rules.load(Ordering::Acquire) => {
                self.evaluate_static_acl(ctx, action, topic, cert_cn)
            }
            _ => None,
        }
    }

    async fn evaluate_source(
        &self,
        src: &AuthzSource,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
        cert_cn: Option<&str>,
        pending: Option<&PendingClientSecurityState>,
    ) -> Result<Option<bool>, ()> {
        if src.id == AUTHZ_SRC_JWT {
            if let Some(state) = pending {
                return Ok(state.jwt_policy.as_ref().and_then(|policy| {
                    Self::evaluate_jwt_acl(policy, ctx, action, topic, cert_cn)
                }));
            }
        }
        #[cfg(feature = "external-db")]
        let username = ctx.username.as_deref();
        let result = match src.id.as_str() {
            AUTHZ_SRC_JWT | AUTHZ_SRC_BUILTIN => {
                self.local_decision(&src.id, ctx, action, topic, cert_cn)
            }
            #[cfg(feature = "external-db")]
            AUTHZ_SRC_POSTGRESQL => match &self.pg_auth {
                Some(pg) => pg
                    .authorize_strict(
                        &ctx.client_id,
                        username,
                        &ctx.peer_ip,
                        cert_cn,
                        action,
                        topic,
                    )
                    .await
                    .map_err(|_| ())?,
                None => None,
            },
            #[cfg(feature = "external-db")]
            AUTHZ_SRC_MYSQL => match &self.mysql_auth {
                Some(mysql) => mysql
                    .authorize_strict(
                        &ctx.client_id,
                        username,
                        &ctx.peer_ip,
                        cert_cn,
                        action,
                        topic,
                    )
                    .await
                    .map_err(|_| ())?,
                None => None,
            },
            #[cfg(feature = "external-db")]
            AUTHZ_SRC_MONGODB => match &self.mongo_auth {
                Some(mongo) => mongo
                    .authorize_strict(ctx, cert_cn, action, topic)
                    .await
                    .map_err(|_| ())?,
                None => None,
            },
            #[cfg(feature = "external-db")]
            AUTHZ_SRC_LDAP => match &self.ldap_auth {
                Some(ldap) => ldap
                    .authorize_strict(
                        &ctx.client_id,
                        username,
                        &ctx.peer_ip,
                        cert_cn,
                        action,
                        topic,
                    )
                    .await
                    .map_err(|_| ())?,
                None => None,
            },
            #[cfg(not(feature = "external-db"))]
            id if super::external_db_provider_for_source(&self.config, id).is_some() => {
                return Err(())
            }
            AUTHZ_SRC_HTTP => return self.query_http_authz(ctx, cert_cn, action, topic).await,
            _ if src.is_grpc_plugin() => {
                return self.query_grpc_plugin_authz(src, ctx, action, topic).await
            }
            _ => None,
        };
        Ok(result)
    }

    async fn query_grpc_plugin_authz(
        &self,
        src: &AuthzSource,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
    ) -> Result<Option<bool>, ()> {
        let Some(hook) = self.plugin_auth_hook() else {
            return Ok(None);
        };
        let (plugin_id, config) = extract_plugin_id_and_config(&src.id, &src.config).ok_or(())?;
        hook.authorize_checked(&crate::AuthzRequest {
            plugin_id,
            config,
            ctx,
            action,
            topic,
        })
        .await
        .map_err(|_| ())
    }

    async fn query_http_authz(
        &self,
        ctx: &ClientSecurityCtx,
        cert_cn: Option<&str>,
        action: AclAction,
        topic: &str,
    ) -> Result<Option<bool>, ()> {
        let Some(url) = self.config.http_authz_url.as_deref() else {
            return Ok(None);
        };
        let body = serde_json::json!({
            "clientid": ctx.client_id,
            "username": ctx.username.as_deref().unwrap_or(""),
            "peerhost": ctx.peer_ip,
            "action": action.as_str(),
            "topic": topic,
            "cert_cn": cert_cn.unwrap_or_default(),
        });
        Ok(
            match http_decision(self.http_client.post(url).json(&body)).await? {
                HttpDecision::Allow { .. } => Some(true),
                HttpDecision::Deny => Some(false),
                HttpDecision::Ignore => None,
            },
        )
    }

    fn evaluate_jwt_acl(
        policy: &ClientJwtPolicy,
        ctx: &ClientSecurityCtx,
        action: AclAction,
        topic: &str,
        cert_cn: Option<&str>,
    ) -> Option<bool> {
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
        let rules = self.acl_rules.read().clone();
        let peer = std::cell::OnceCell::new();
        for rule in rules.iter() {
            if rule.action.is_some_and(|a| a != action)
                || rule
                    .raw
                    .username
                    .as_deref()
                    .is_some_and(|u| ctx.username.as_deref() != Some(u))
                || rule
                    .raw
                    .clientid
                    .as_deref()
                    .is_some_and(|c| ctx.client_id != c)
            {
                continue;
            }
            if let Some(net) = rule.net {
                let ip = peer.get_or_init(|| ctx.peer_ip.parse::<IpAddr>().ok());
                if !ip.is_some_and(|ip| net.contains(&ip)) {
                    continue;
                }
            }
            let pattern = if rule.exact {
                &rule.raw.topic[3..]
            } else {
                rule.raw.topic.as_str()
            };
            let expanded = if rule.templated {
                expand_client_placeholders(
                    pattern,
                    &ctx.client_id,
                    ctx.username.as_deref(),
                    &ctx.peer_ip,
                    cert_cn,
                )
            } else {
                std::borrow::Cow::Borrowed(pattern)
            };
            let matched = if rule.exact {
                topic == expanded
            } else {
                topic_matches(topic, &expanded)
            };
            if matched {
                return Some(rule.allow);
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
    rule_action.eq_ignore_ascii_case("all")
        || rule_action.eq_ignore_ascii_case("*")
        || rule_action.eq_ignore_ascii_case(action.as_str())
        || rule_action.eq_ignore_ascii_case(match action {
            AclAction::Publish => "pub",
            AclAction::Subscribe => "sub",
        })
}

fn source_decision(decision: Option<bool>) -> SourceDecision {
    match decision {
        Some(true) => SourceDecision::Allow,
        Some(false) => SourceDecision::Deny,
        None => SourceDecision::Nomatch,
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
