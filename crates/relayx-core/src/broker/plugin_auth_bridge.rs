//! Adapter bridging [`relayx_bridges::ConnectorPluginRegistry`] into
//! [`relayx_security::ExternalPluginAuthHook`] without creating a crate cycle.

use relayx_bridges::{
    ConnectorPluginRegistry, PluginAuthDecision, PluginAuthRequest, PluginAuthzRequest,
};
use relayx_security::{
    AclAction, AuthRequest, AuthzRequest, BoxFuture, ClientSecurityCtx, DbAuthOutcome,
    ExternalPluginAuthHook, SecurityEngine,
};
use serde_json::Value;
use std::sync::{Arc, Weak};

/// [`ExternalPluginAuthHook`] implementation delegating `"grpc_plugin"` AuthN/AuthZ chain
/// providers to live HTTP/2 plugins registered in [`ConnectorPluginRegistry`].
pub(super) struct GrpcPluginAuthBridge {
    registry: Arc<ConnectorPluginRegistry>,
    security: Weak<SecurityEngine>,
}

impl GrpcPluginAuthBridge {
    /// Construct a new bridge bound to `registry` and a weak handle to `security` (for optional
    /// mTLS peer certificate Common Name lookup without reference cycles).
    pub(super) fn new(
        registry: Arc<ConnectorPluginRegistry>,
        security: Weak<SecurityEngine>,
    ) -> Self {
        Self { registry, security }
    }

    fn lookup_cert_cn(&self, client_id: &str) -> Option<String> {
        self.security
            .upgrade()
            .and_then(|sec| sec.get_client_cert_identity(client_id))
            .and_then(|id| id.common_name)
    }
}

impl ExternalPluginAuthHook for GrpcPluginAuthBridge {
    fn authenticate<'a>(
        &'a self,
        plugin_id: &'a str,
        config: &'a Value,
        req: &'a AuthRequest<'a>,
    ) -> BoxFuture<'a, DbAuthOutcome> {
        let plugin_req = PluginAuthRequest {
            client_id: req.client_id.to_string(),
            username: req.username.map(str::to_string),
            password: req
                .password
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned()),
            peer_host: req.peer_ip.to_string(),
            cert_cn: self.lookup_cert_cn(req.client_id),
        };
        Box::pin(async move {
            match self
                .registry
                .authenticate(plugin_id, config, &plugin_req)
                .await
            {
                Ok(res) => match res.decision {
                    PluginAuthDecision::Allow => DbAuthOutcome::Allow {
                        is_superuser: res.is_superuser,
                    },
                    PluginAuthDecision::Deny => DbAuthOutcome::Deny,
                    PluginAuthDecision::Ignore => DbAuthOutcome::Ignore,
                },
                Err(err) => {
                    tracing::warn!(
                        plugin_id,
                        client_id = %plugin_req.client_id,
                        "gRPC plugin Authenticate RPC failed: {}",
                        err
                    );
                    DbAuthOutcome::Ignore
                }
            }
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
        Box::pin(async move {
            self.authorize_checked(&AuthzRequest {
                plugin_id,
                config,
                ctx,
                action,
                topic,
            })
            .await
            .unwrap_or(Some(false))
        })
    }

    fn authorize_checked<'a>(
        &'a self,
        req: &'a AuthzRequest<'_>,
    ) -> BoxFuture<'a, Result<Option<bool>, String>> {
        let ctx = req.ctx;
        let plugin_req = PluginAuthzRequest {
            client_id: ctx.client_id.clone(),
            username: ctx.username.clone(),
            peer_host: ctx.peer_ip.clone(),
            cert_cn: self.lookup_cert_cn(&ctx.client_id),
            action: req.action.as_str().to_string(),
            topic: req.topic.to_string(),
        };
        Box::pin(async move {
            let response = self
                .registry
                .authorize(req.plugin_id, req.config, &plugin_req)
                .await
                .map_err(|err| err.to_string())?;
            Ok(match response.decision {
                PluginAuthDecision::Allow => Some(true),
                PluginAuthDecision::Deny => Some(false),
                PluginAuthDecision::Ignore => None,
            })
        })
    }
}

#[tokio::test]
async fn failed_plugin_authorization_is_not_a_no_match() {
    let bridge = GrpcPluginAuthBridge::new(Arc::new(ConnectorPluginRegistry::new()), Weak::new());
    let ctx = ClientSecurityCtx {
        client_id: "device".into(),
        username: None,
        peer_ip: "127.0.0.1".into(),
        is_superuser: false,
    };
    let req = AuthzRequest {
        plugin_id: "missing",
        config: &Value::Null,
        ctx: &ctx,
        action: AclAction::Publish,
        topic: "jobs",
    };
    assert!(bridge.authorize_checked(&req).await.is_err());
    assert_eq!(
        bridge
            .authorize(req.plugin_id, req.config, &ctx, req.action, req.topic)
            .await,
        Some(false)
    );
}
