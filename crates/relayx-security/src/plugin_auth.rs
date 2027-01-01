//! Pluggable external AuthN / AuthZ hook trait for gRPC connector plugins.
//!
//! Decouples `relayx-security` from `relayx-bridges` (zero circular dependency):
//! `relayx-core` registers a bridge-backed implementation via
//! [`crate::SecurityEngine::set_plugin_auth_hook`], and any enabled `"grpc_plugin"`
//! source inside [`crate::AuthnChain`] or [`crate::AuthzChain`] delegates directly to it.

use crate::{AclAction, AuthRequest, ClientSecurityCtx, DbAuthOutcome};
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;

/// Heap-allocated `Send` future returned by [`ExternalPluginAuthHook`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Borrowed parameters for one plugin authorization decision.
pub struct AuthzRequest<'a> {
    /// Target connector plugin.
    pub plugin_id: &'a str,
    /// Parameters for this chain entry.
    pub config: &'a Value,
    /// Connected client identity.
    pub ctx: &'a ClientSecurityCtx,
    /// Requested MQTT operation.
    pub action: AclAction,
    /// Requested topic or subscription filter.
    pub topic: &'a str,
}

/// Async callback implemented by external plugin registries (e.g., gRPC connector plugins)
/// to participate in [`crate::SecurityEngine`] AuthN and AuthZ chain evaluation.
pub trait ExternalPluginAuthHook: Send + Sync {
    /// Authenticate an MQTT `CONNECT` request via external plugin `plugin_id`.
    fn authenticate<'a>(
        &'a self,
        plugin_id: &'a str,
        config: &'a Value,
        req: &'a AuthRequest<'a>,
    ) -> BoxFuture<'a, DbAuthOutcome>;

    /// Authorize an MQTT `PUBLISH` or `SUBSCRIBE` operation via external plugin `plugin_id`.
    ///
    /// Returns `Some(true)` to allow, `Some(false)` to deny, or `None` to ignore/fall through.
    fn authorize<'a>(
        &'a self,
        plugin_id: &'a str,
        config: &'a Value,
        ctx: &'a ClientSecurityCtx,
        action: AclAction,
        topic: &'a str,
    ) -> BoxFuture<'a, Option<bool>>;

    /// Report backend failures separately from explicit no-match decisions.
    fn authorize_checked<'a>(
        &'a self,
        req: &'a AuthzRequest<'_>,
    ) -> BoxFuture<'a, Result<Option<bool>, String>> {
        Box::pin(async move {
            Ok(self
                .authorize(req.plugin_id, req.config, req.ctx, req.action, req.topic)
                .await)
        })
    }
}

/// Extract `(plugin_id, plugin_config)` from an AuthN/AuthZ chain source's `id` and `config`.
///
/// Accepts either `{ "plugin_id": "<id>", "config": { ... } }` (matching `GrpcPluginSink`)
/// or flat `{ "plugin_id": "<id>", ... }`, falling back to a `grpc_plugin:<id>` source ID suffix.
pub fn extract_plugin_id_and_config<'a>(
    source_id: &'a str,
    source_config: &'a Value,
) -> Option<(&'a str, &'a Value)> {
    let from_cfg = source_config
        .get("plugin_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let from_id = source_id
        .strip_prefix("password_based:grpc_plugin:")
        .or_else(|| source_id.strip_prefix("grpc_plugin:"))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let plugin_id = from_cfg.or(from_id)?;
    let plugin_cfg = source_config
        .get("config")
        .filter(|v| !v.is_null())
        .unwrap_or(source_config);
    Some((plugin_id, plugin_cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AuthResult, AuthnSource, AuthzSource, SecurityConfig, SecurityEngine,
        AUTHN_SRC_GRPC_PLUGIN, AUTHZ_SRC_GRPC_PLUGIN,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct MockPluginAuth {
        authn_calls: AtomicUsize,
        authz_calls: AtomicUsize,
    }

    impl ExternalPluginAuthHook for MockPluginAuth {
        fn authenticate<'a>(
            &'a self,
            plugin_id: &'a str,
            config: &'a Value,
            req: &'a AuthRequest<'a>,
        ) -> BoxFuture<'a, DbAuthOutcome> {
            self.authn_calls.fetch_add(1, Ordering::Relaxed);
            let expected_tenant = config
                .get("tenant")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let plugin_id = plugin_id.to_string();
            let user = req.username.map(str::to_string);
            let pass = req
                .password
                .map(|b| String::from_utf8_lossy(b).into_owned());
            Box::pin(async move {
                if plugin_id != "oracle-iam" || expected_tenant != "corp" {
                    return DbAuthOutcome::Ignore;
                }
                match (user.as_deref(), pass.as_deref()) {
                    (Some("alice"), Some("s3cr3t")) => DbAuthOutcome::Allow {
                        is_superuser: false,
                    },
                    (Some("root"), Some("admin")) => DbAuthOutcome::Allow { is_superuser: true },
                    (Some("alice"), _) => DbAuthOutcome::Deny,
                    _ => DbAuthOutcome::Ignore,
                }
            })
        }

        fn authorize_checked<'a>(
            &'a self,
            req: &'a AuthzRequest<'_>,
        ) -> BoxFuture<'a, Result<Option<bool>, String>> {
            Box::pin(async move {
                if req.topic == "outage" {
                    return Err("unavailable".into());
                }
                Ok(self
                    .authorize(req.plugin_id, req.config, req.ctx, req.action, req.topic)
                    .await)
            })
        }

        fn authorize<'a>(
            &'a self,
            plugin_id: &'a str,
            config: &'a Value,
            ctx: &'a ClientSecurityCtx,
            action: AclAction,
            topic: &'a str,
        ) -> BoxFuture<'a, Option<bool>> {
            self.authz_calls.fetch_add(1, Ordering::Relaxed);
            let prefix = config
                .get("allowed_prefix")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let plugin_id = plugin_id.to_string();
            let user = ctx.username.clone();
            let topic = topic.to_string();
            Box::pin(async move {
                if plugin_id != "oracle-iam" {
                    return None;
                }
                if user.as_deref() == Some("alice")
                    && action == AclAction::Publish
                    && topic.starts_with(&prefix)
                {
                    return Some(true);
                }
                if topic.starts_with("restricted/") {
                    return Some(false);
                }
                None
            })
        }
    }

    #[tokio::test]
    async fn test_grpc_plugin_authn_and_authz_chain_delegation() {
        let cfg = SecurityConfig {
            allow_anonymous: false,
            acl_nomatch_allow: false,
            ..Default::default()
        };
        let sec = SecurityEngine::new(cfg, None);
        let hook = Arc::new(MockPluginAuth {
            authn_calls: AtomicUsize::new(0),
            authz_calls: AtomicUsize::new(0),
        });
        sec.set_plugin_auth_hook(hook.clone());

        // Fast-path: no grpc_plugin source registered yet -> has_async_authz() stays false
        assert!(!sec.has_async_authz());
        assert!(!sec.authn_chain.has_enabled_grpc_plugin());

        sec.authn_chain
            .add_source(AuthnSource {
                id: AUTHN_SRC_GRPC_PLUGIN.to_string(),
                mechanism: "password_based".to_string(),
                backend: AUTHN_SRC_GRPC_PLUGIN.to_string(),
                enable: true,
                config: serde_json::json!({
                    "plugin_id": "oracle-iam",
                    "config": { "tenant": "corp" }
                }),
            })
            .unwrap();
        sec.authz_chain
            .add_source(AuthzSource {
                id: AUTHZ_SRC_GRPC_PLUGIN.to_string(),
                kind: AUTHZ_SRC_GRPC_PLUGIN.to_string(),
                enable: true,
                config: serde_json::json!({
                    "plugin_id": "oracle-iam",
                    "config": { "allowed_prefix": "erp/" }
                }),
            })
            .unwrap();

        assert!(sec.has_async_authz());
        assert!(sec.authn_chain.has_enabled_grpc_plugin());

        let ok_req = AuthRequest {
            client_id: "c-erp-1",
            username: Some("alice"),
            password: Some(b"s3cr3t"),
            peer_ip: "10.0.1.5",
        };
        assert_eq!(
            sec.authenticate(&ok_req).await,
            AuthResult::Allow {
                is_superuser: false
            }
        );

        let bad_req = AuthRequest {
            password: Some(b"wrong"),
            ..ok_req
        };
        assert_eq!(sec.authenticate(&bad_req).await, AuthResult::Deny);

        let authn_m = sec.authn_chain.metrics(AUTHN_SRC_GRPC_PLUGIN).unwrap();
        assert_eq!(authn_m.allow, 1);
        assert_eq!(authn_m.deny, 1);

        let ctx = ClientSecurityCtx {
            client_id: "c-erp-1".into(),
            username: Some("alice".into()),
            peer_ip: "10.0.1.5".into(),
            is_superuser: false,
        };
        assert!(
            sec.authorize_async(&ctx, AclAction::Publish, "erp/orders")
                .await
        );
        assert!(
            !sec.authorize_async(&ctx, AclAction::Publish, "restricted/hr")
                .await
        );
        assert!(
            !sec.authorize_async(&ctx, AclAction::Subscribe, "other/x")
                .await
        );

        let authz_m = sec.authz_chain.metrics(AUTHZ_SRC_GRPC_PLUGIN).unwrap();
        assert_eq!(authz_m.allow, 1);
        assert_eq!(authz_m.deny, 1);
        assert_eq!(authz_m.nomatch, 1);
        assert_eq!(hook.authn_calls.load(Ordering::Relaxed), 2);
        assert_eq!(hook.authz_calls.load(Ordering::Relaxed), 3);

        sec.authz_cache.set_enabled(true);
        for _ in 0..2 {
            assert!(
                !sec.authorize_async(&ctx, AclAction::Publish, "outage")
                    .await
            );
        }
        assert_eq!(
            sec.authz_chain
                .metrics(AUTHZ_SRC_GRPC_PLUGIN)
                .unwrap()
                .failed,
            2
        );

        // Disabling the source restores zero-overhead fast-path immediately
        sec.authz_chain
            .set_enabled(AUTHZ_SRC_GRPC_PLUGIN, false)
            .unwrap();
        assert!(!sec.has_async_authz());
    }
}
