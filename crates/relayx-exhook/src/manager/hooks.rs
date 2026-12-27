//! Priority-ordered hook chain execution engine and typed broker convenience wrappers.

use super::breaker::{map_circuit_state, AtomicMetrics};
use super::{ChainItem, ExHookError, ExHookManager, RemoteServerEntry, ResolvedTarget};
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
    /// Snapshot matching local and remote hooks in descending priority order (never holds locks across `.await`).
    fn snapshot_chain(&self, hook: HookPoint) -> Vec<ChainItem> {
        let mut chain: Vec<ChainItem> = Vec::new();
        {
            let locals = self.local_hooks.read();
            for h in locals.iter() {
                if h.hook == hook && h.enable.load(Ordering::Acquire) {
                    chain.push(ChainItem {
                        priority: h.priority.load(Ordering::Acquire),
                        seq: h.seq,
                        target: ResolvedTarget::Local(Arc::clone(h)),
                    });
                }
            }
        }
        for srv in self.servers.iter() {
            if !srv.enable.load(Ordering::Acquire) {
                continue;
            }
            let matching_specs: Vec<(Vec<String>, Option<u64>, Arc<AtomicMetrics>)> = {
                let hooks = srv.hooks.read();
                hooks
                    .iter()
                    .filter(|h| h.hook == hook)
                    .map(|h| {
                        (
                            h.topics.clone(),
                            h.request_timeout_ms,
                            Arc::clone(&h.metrics),
                        )
                    })
                    .collect()
            };
            let prio = srv.priority.load(Ordering::Acquire);
            let seq = srv.seq;
            for (topics, hook_timeout_ms, hook_metrics) in matching_specs {
                chain.push(ChainItem {
                    priority: prio,
                    seq,
                    target: ResolvedTarget::Remote {
                        server: Arc::clone(srv.value()),
                        hook_metrics,
                        hook_timeout_ms,
                        topics,
                    },
                });
            }
        }
        chain.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.seq.cmp(&b.seq)));
        chain
    }

    async fn execute_remote_target(
        &self,
        server: &RemoteServerEntry,
        hook_metrics: &AtomicMetrics,
        hook_timeout_ms: Option<u64>,
        hook: HookPoint,
        req: &mut HookRequest,
        dropped: &mut bool,
    ) -> bool {
        let cfg = server.config.read().clone();
        let transport = server.transport.read().clone();

        let breaker = server.breaker.current();
        let Some(probe_guard) = breaker.try_acquire() else {
            server.metrics.record_circuit_rejected();
            hook_metrics.record_circuit_rejected();
            *server.status.write() = "circuit_open".to_string();
            return apply_failed_action(cfg.failed_action, hook, req, dropped);
        };

        let effective_timeout_ms = hook_timeout_ms.unwrap_or(cfg.request_timeout_ms).max(1);
        let t0 = Instant::now();
        match self
            .invoke_remote_hook(&transport, &cfg, effective_timeout_ms, hook, req)
            .await
        {
            Ok(outcome) => {
                let us = t0.elapsed().as_micros() as u64;
                probe_guard.record_success();
                server.metrics.record_success(us);
                hook_metrics.record_success(us);
                *server.status.write() = "connected".to_string();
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
                *server.status.write() = if new_circuit == CircuitState::Open {
                    "circuit_open".to_string()
                } else {
                    format!("error: {}", err_str)
                };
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
        if !self.has_hook(hook) {
            return HookExecutionResult {
                stopped: false,
                dropped: false,
                bool_result: req.result,
                message: req.message,
                props: req.props,
                executed_count: 0,
            };
        }

        if req.meta.node.is_empty() {
            req.meta.node = self.node_name.read().clone();
        }
        if req.meta.version.is_empty() {
            req.meta.version = env!("CARGO_PKG_VERSION").to_string();
        }
        if req.meta.sysdescr.is_empty() {
            req.meta.sysdescr = "relayx".to_string();
        }
        req.hook = hook.as_str().to_string();

        let chain = self.snapshot_chain(hook);
        let mut stopped = false;
        let mut dropped = false;
        let mut executed_count = 0usize;

        for item in chain {
            match item.target {
                ResolvedTarget::Local(local) => {
                    if !topics_match_request(hook, &local.topics, &req) {
                        continue;
                    }
                    let t0 = Instant::now();
                    let outcome = local.callback.on_hook(hook, &req).await;
                    let us = t0.elapsed().as_micros() as u64;
                    local.metrics.record_success(us);
                    executed_count += 1;

                    if apply_outcome(outcome, &mut req, &mut dropped) {
                        stopped = true;
                        break;
                    }
                }
                ResolvedTarget::Remote {
                    server,
                    hook_metrics,
                    hook_timeout_ms,
                    topics,
                } => {
                    if !topics_match_request(hook, &topics, &req) {
                        continue;
                    }
                    executed_count += 1;
                    if self
                        .execute_remote_target(
                            &server,
                            &hook_metrics,
                            hook_timeout_ms,
                            hook,
                            &mut req,
                            &mut dropped,
                        )
                        .await
                    {
                        stopped = true;
                        break;
                    }
                }
            }
        }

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
    req: &mut HookRequest,
    dropped: &mut bool,
) -> bool {
    if action == FailedAction::Deny {
        match hook {
            HookPoint::ClientAuthenticate | HookPoint::ClientAuthorize => {
                req.result = Some(false);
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

fn apply_outcome(outcome: HookOutcome, req: &mut HookRequest, dropped: &mut bool) -> bool {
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

fn apply_value(value: HookValue, req: &mut HookRequest, dropped: &mut bool) {
    match value {
        HookValue::Empty => {}
        HookValue::Bool(b) => req.result = Some(b),
        HookValue::Message(m) => req.message = Some(m),
        HookValue::Props(p) => req.props.extend(p),
        HookValue::DropMessage => *dropped = true,
    }
}
