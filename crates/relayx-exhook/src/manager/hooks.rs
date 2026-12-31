//! Priority-ordered hook chain execution engine and typed broker convenience wrappers.

use super::breaker::map_circuit_state;
use super::{ChainItem, ExHookError, ExHookManager, RemoteTarget, ResolvedTarget, SLOT_BIT};
use crate::topic::topic_matches_filter;
use crate::types::{
    CircuitState, FailedAction, HookAuthzAction, HookClientInfo, HookConnInfo, HookExecutionResult,
    HookMessage, HookOutcome, HookPoint, HookRequest, HookTopicFilter, HookValue,
};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

impl ExHookManager {
    fn snapshot_chain(&self, hook: HookPoint, req: &mut HookRequest) -> Option<Arc<[ChainItem]>> {
        loop {
            let mask = self.active_mask.load(Ordering::Acquire);
            if mask & hook.bit() == 0 {
                return None;
            }
            let index = usize::from(mask & SLOT_BIT != 0);
            // A failed try_read or a changed slot means a publication overtook us.
            let Some(slot) = self.snapshots[index].try_read() else {
                continue;
            };
            if self.active_mask.load(Ordering::Acquire) != mask {
                continue;
            }
            let snapshot = slot.as_ref().unwrap();
            if req.meta.node.is_empty() {
                req.meta.node.clone_from(&snapshot.node);
            }
            return Some(Arc::clone(&snapshot.chains[hook.index()]));
        }
    }

    async fn execute_remote_target(
        &self,
        target: &RemoteTarget,
        hook: HookPoint,
        req: &mut Arc<HookRequest>,
        dropped: &mut bool,
    ) -> bool {
        let RemoteTarget {
            server,
            generation,
            breaker,
            index,
        } = target;
        let cfg = &generation.config;
        let spec = &generation.hooks[*index];
        let hook_metrics = &spec.metrics;
        let Some(probe_guard) = breaker.try_acquire() else {
            server.metrics.record_circuit_rejected();
            hook_metrics.record_circuit_rejected();
            server.record_status(generation, "circuit_open".into());
            return apply_failed_action(cfg.failed_action, hook, req, dropped);
        };

        let effective_timeout_ms = spec.request_timeout_ms.unwrap_or(cfg.request_timeout_ms);
        let t0 = Instant::now();
        match self
            .invoke_remote_hook(&generation.transport, cfg, effective_timeout_ms, hook, req)
            .await
        {
            Ok(outcome) => {
                let us = t0.elapsed().as_micros() as u64;
                probe_guard.record_success();
                server.metrics.record_success(us);
                hook_metrics.record_success(us);
                if !server.connected.load(Ordering::Acquire) {
                    server.record_status(generation, "connected".into());
                }
                apply_outcome(outcome, req, dropped)
            }
            Err(e) => {
                let us = t0.elapsed().as_micros() as u64;
                let is_timeout = matches!(e, ExHookError::Timeout(_));
                let err_str = e.to_string();
                probe_guard.record_failure();
                let new_circuit = map_circuit_state(breaker.state());
                server.metrics.record_failure(us, is_timeout, &err_str);
                hook_metrics.record_failure(us, is_timeout, &err_str);
                let status = if new_circuit == CircuitState::Open {
                    "circuit_open".to_string()
                } else {
                    format!("error: {}", err_str)
                };
                server.record_status(generation, status);
                tracing::warn!(
                    server = %cfg.name,
                    hook = %hook,
                    error = %err_str,
                    circuit = ?new_circuit,
                    failed_action = ?cfg.failed_action,
                    "External ExHook RPC failed"
                );
                apply_failed_action(cfg.failed_action, hook, req, dropped)
            }
        }
    }

    /// Execute all enabled local & remote hooks registered for `hook` in descending priority order.
    pub async fn run_hook(&self, hook: HookPoint, mut req: HookRequest) -> HookExecutionResult {
        let Some(chain) = self.snapshot_chain(hook, &mut req) else {
            return HookExecutionResult {
                stopped: false,
                dropped: false,
                bool_result: req.result,
                message: req.message,
                props: req.props,
                executed_count: 0,
            };
        };

        if req.meta.version.is_empty() {
            req.meta.version = env!("CARGO_PKG_VERSION").to_string();
        }
        if req.meta.sysdescr.is_empty() {
            req.meta.sysdescr = "relayx".to_string();
        }
        req.hook = hook.as_str().to_string();

        let mut req = Arc::new(req);
        let mut stopped = false;
        let mut dropped = false;
        let mut executed_count = 0usize;

        for item in chain.iter() {
            match &item.target {
                ResolvedTarget::Local(local) => {
                    if !topics_match_request(hook, &local.topics, &req) {
                        continue;
                    }
                    let t0 = Instant::now();
                    let outcome = local.callback.on_hook_shared(hook, &req).await;
                    let us = t0.elapsed().as_micros() as u64;
                    local.metrics.record_success(us);
                    executed_count += 1;

                    if apply_outcome(outcome, &mut req, &mut dropped) {
                        stopped = true;
                        break;
                    }
                }
                ResolvedTarget::Remote(target) => {
                    let spec = &target.generation.hooks[target.index];
                    if !topics_match_request(hook, &spec.topics, &req) {
                        continue;
                    }
                    executed_count += 1;
                    if self
                        .execute_remote_target(target, hook, &mut req, &mut dropped)
                        .await
                    {
                        stopped = true;
                        break;
                    }
                }
            }
        }

        let req = Arc::try_unwrap(req).unwrap_or_else(|shared| (*shared).clone());
        HookExecutionResult {
            stopped,
            dropped,
            bool_result: req.result,
            message: req.message,
            props: req.props,
            executed_count,
        }
    }

    // -----------------------------------------------------------------------
    // Typed Broker Convenience Wrappers (all zero-overhead guarded)
    // -----------------------------------------------------------------------

    /// Dispatch `client.connect` hooks and return possibly modified connection properties.
    pub async fn on_client_connect(
        &self,
        conninfo: HookConnInfo,
        props: HashMap<String, String>,
    ) -> HashMap<String, String> {
        if !self.has_hook(HookPoint::ClientConnect) {
            return props;
        }
        let mut req = HookRequest::for_hook(HookPoint::ClientConnect);
        req.conninfo = Some(conninfo);
        req.props = props;
        self.run_hook(HookPoint::ClientConnect, req).await.props
    }

    /// Dispatch `client.connack` hooks and return possibly modified CONNACK properties.
    pub async fn on_client_connack(
        &self,
        conninfo: HookConnInfo,
        result_code: impl Into<String>,
        props: HashMap<String, String>,
    ) -> HashMap<String, String> {
        if !self.has_hook(HookPoint::ClientConnack) {
            return props;
        }
        let mut req = HookRequest::for_hook(HookPoint::ClientConnack);
        req.conninfo = Some(conninfo);
        req.result_code = Some(result_code.into());
        req.props = props;
        self.run_hook(HookPoint::ClientConnack, req).await.props
    }

    /// Dispatch `client.connected` notification hooks.
    pub async fn on_client_connected(&self, clientinfo: HookClientInfo) {
        if !self.has_hook(HookPoint::ClientConnected) {
            return;
        }
        let mut req = HookRequest::for_hook(HookPoint::ClientConnected);
        req.clientinfo = Some(clientinfo);
        let _ = self.run_hook(HookPoint::ClientConnected, req).await;
    }

    /// Dispatch `client.disconnected` notification hooks with disconnect `reason`.
    pub async fn on_client_disconnected(
        &self,
        clientinfo: HookClientInfo,
        reason: impl Into<String>,
    ) {
        if !self.has_hook(HookPoint::ClientDisconnected) {
            return;
        }
        let mut req = HookRequest::for_hook(HookPoint::ClientDisconnected);
        req.clientinfo = Some(clientinfo);
        req.reason = Some(reason.into());
        let _ = self.run_hook(HookPoint::ClientDisconnected, req).await;
    }

    /// Returns `Some(true)` to allow, `Some(false)` to deny, or `None` if ignored / no hooks registered.
    pub async fn on_client_authenticate(&self, clientinfo: HookClientInfo) -> Option<bool> {
        if !self.has_hook(HookPoint::ClientAuthenticate) {
            return None;
        }
        let mut req = HookRequest::for_hook(HookPoint::ClientAuthenticate);
        req.clientinfo = Some(clientinfo);
        self.run_hook(HookPoint::ClientAuthenticate, req)
            .await
            .bool_result
    }

    /// Returns `Some(true)` to allow, `Some(false)` to deny, or `None` if ignored / no hooks registered.
    pub async fn on_client_authorize(
        &self,
        clientinfo: HookClientInfo,
        action: HookAuthzAction,
        topic: impl Into<String>,
    ) -> Option<bool> {
        if !self.has_hook(HookPoint::ClientAuthorize) {
            return None;
        }
        let mut req = HookRequest::for_hook(HookPoint::ClientAuthorize);
        req.clientinfo = Some(clientinfo);
        req.action = Some(action);
        req.topic = Some(topic.into());
        self.run_hook(HookPoint::ClientAuthorize, req)
            .await
            .bool_result
    }

    /// Dispatch `session.created` notification hooks.
    pub async fn on_session_created(&self, clientinfo: HookClientInfo) {
        if !self.has_hook(HookPoint::SessionCreated) {
            return;
        }
        let mut req = HookRequest::for_hook(HookPoint::SessionCreated);
        req.clientinfo = Some(clientinfo);
        let _ = self.run_hook(HookPoint::SessionCreated, req).await;
    }

    /// Dispatch `session.subscribed` notification hooks.
    pub async fn on_session_subscribed(
        &self,
        clientinfo: HookClientInfo,
        topic_filters: Vec<HookTopicFilter>,
    ) {
        if !self.has_hook(HookPoint::SessionSubscribed) {
            return;
        }
        let mut req = HookRequest::for_hook(HookPoint::SessionSubscribed);
        req.clientinfo = Some(clientinfo);
        req.topic_filters = topic_filters;
        let _ = self.run_hook(HookPoint::SessionSubscribed, req).await;
    }

    /// Dispatch `session.unsubscribed` notification hooks.
    pub async fn on_session_unsubscribed(
        &self,
        clientinfo: HookClientInfo,
        topic_filters: Vec<HookTopicFilter>,
    ) {
        if !self.has_hook(HookPoint::SessionUnsubscribed) {
            return;
        }
        let mut req = HookRequest::for_hook(HookPoint::SessionUnsubscribed);
        req.clientinfo = Some(clientinfo);
        req.topic_filters = topic_filters;
        let _ = self.run_hook(HookPoint::SessionUnsubscribed, req).await;
    }

    /// Dispatch `session.terminated` notification hooks.
    pub async fn on_session_terminated(
        &self,
        clientinfo: HookClientInfo,
        reason: impl Into<String>,
    ) {
        if !self.has_hook(HookPoint::SessionTerminated) {
            return;
        }
        let mut req = HookRequest::for_hook(HookPoint::SessionTerminated);
        req.clientinfo = Some(clientinfo);
        req.reason = Some(reason.into());
        let _ = self.run_hook(HookPoint::SessionTerminated, req).await;
    }

    /// Execute `message.publish` hooks. Returns `None` if a hook instructed to drop the message,
    /// or `Some(possibly_modified_message)`.
    pub async fn on_message_publish(&self, message: HookMessage) -> Option<HookMessage> {
        if !self.has_hook(HookPoint::MessagePublish) {
            return Some(message);
        }
        let mut req = HookRequest::for_hook(HookPoint::MessagePublish);
        req.message = Some(message);
        let res = self.run_hook(HookPoint::MessagePublish, req).await;
        if res.dropped {
            None
        } else {
            res.message
        }
    }

    /// Dispatch `message.delivered` notification hooks.
    pub async fn on_message_delivered(&self, clientinfo: HookClientInfo, message: HookMessage) {
        if !self.has_hook(HookPoint::MessageDelivered) {
            return;
        }
        let mut req = HookRequest::for_hook(HookPoint::MessageDelivered);
        req.clientinfo = Some(clientinfo);
        req.message = Some(message);
        let _ = self.run_hook(HookPoint::MessageDelivered, req).await;
    }

    /// Dispatch `message.acked` notification hooks.
    pub async fn on_message_acked(&self, clientinfo: HookClientInfo, message: HookMessage) {
        if !self.has_hook(HookPoint::MessageAcked) {
            return;
        }
        let mut req = HookRequest::for_hook(HookPoint::MessageAcked);
        req.clientinfo = Some(clientinfo);
        req.message = Some(message);
        let _ = self.run_hook(HookPoint::MessageAcked, req).await;
    }

    /// Dispatch `message.dropped` notification hooks with drop `reason`.
    pub async fn on_message_dropped(&self, message: HookMessage, reason: impl Into<String>) {
        if !self.has_hook(HookPoint::MessageDropped) {
            return;
        }
        let mut req = HookRequest::for_hook(HookPoint::MessageDropped);
        req.message = Some(message);
        req.reason = Some(reason.into());
        let _ = self.run_hook(HookPoint::MessageDropped, req).await;
    }
}

fn apply_failed_action(
    action: FailedAction,
    hook: HookPoint,
    req: &mut Arc<HookRequest>,
    dropped: &mut bool,
) -> bool {
    if action == FailedAction::Deny {
        match hook {
            HookPoint::ClientAuthenticate | HookPoint::ClientAuthorize => {
                Arc::make_mut(req).result = Some(false);
                return true;
            }
            HookPoint::MessagePublish => {
                *dropped = true;
                return true;
            }
            _ => {}
        }
    }
    false
}

fn topics_match_request(hook: HookPoint, filters: &[String], req: &HookRequest) -> bool {
    if filters.is_empty() || !hook.supports_topic_filter() {
        return true;
    }
    let Some(topic) = req.match_topic() else {
        return true;
    };
    filters.iter().any(|f| topic_matches_filter(topic, f))
}

fn apply_outcome(outcome: HookOutcome, req: &mut Arc<HookRequest>, dropped: &mut bool) -> bool {
    match outcome {
        HookOutcome::Ignore => false,
        HookOutcome::Continue { value } => {
            apply_value(value, req, dropped);
            *dropped
        }
        HookOutcome::StopAndReturn { value } => {
            apply_value(value, req, dropped);
            true
        }
    }
}

fn apply_value(value: HookValue, req: &mut Arc<HookRequest>, dropped: &mut bool) {
    match value {
        HookValue::Empty => {}
        HookValue::Bool(b) => Arc::make_mut(req).result = Some(b),
        HookValue::Message(m) => Arc::make_mut(req).message = Some(m),
        HookValue::Props(p) => Arc::make_mut(req).props.extend(p),
        HookValue::DropMessage => *dropped = true,
    }
}
