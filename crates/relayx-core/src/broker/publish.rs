//! Core MQTT publish pipeline: `$delayed/` & `$file/` interception, schema validation,
//! message transformation, retainer persistence, OTel W3C trace propagation, local/cluster
//! routing, SQL rules, data bridge egress, and live tracing.

use super::cluster_cb::msg_to_forwarded;
use super::pipelines::PipelineReject;
use super::Broker;
use crate::cm::now_epoch_ms;
use crate::delayed::DelayedPublishRequest;
use crate::file_transfer::{handle_file_transfer_publish, FileTransferOutcome};
use crate::otel::{inject_trace_context, ActivePublishTrace, PublishSpanSummary};
use crate::retainer::Retainer;
use crate::router::{DispatchResult, Message};
use crate::trace::TraceRecord;
use relayx_bridges::BridgeMessage;
use relayx_exhook::{HookMessage, HookPoint};
use relayx_proto::{
    is_valid_topic_name, parse_delayed_topic, MqttStr, QoS, ReasonCode, MAX_DELAY_INTERVAL_SECS,
};
use relayx_rule_engine::RuleEvent;
use relayx_storage::WalOp;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

/// Indicates whether a publish originated locally or was forwarded from a remote cluster node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishOrigin {
    /// Originated from a local client, gateway, bridge ingress, rule republish, or delayed timer.
    Local,
    /// Forwarded across the cluster mesh from a peer node (skips re-forwarding and rule re-eval).
    RemoteCluster,
}

/// Controls whether the SQL Rule Engine should evaluate a locally published message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleEvalPolicy {
    /// Evaluate matching SQL rules.
    Evaluate,
    /// Skip SQL rule evaluation (e.g. on rule-engine republish to prevent infinite recursion).
    Skip,
}

/// A recoverable negative acknowledgement or a mandatory connection close.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PublishError {
    /// Reject this PUBLISH with a negative acknowledgement when the protocol supports it.
    RejectAck(ReasonCode),
    /// Terminate the connection with the pipeline's rejection reason.
    Disconnect(ReasonCode),
}

fn http_message(
    topic: &str,
    payload: bytes::Bytes,
    qos: u8,
    retain: bool,
) -> Result<Message, String> {
    if !is_valid_topic_name(topic) {
        return Err("invalid MQTT topic name".into());
    }
    Ok(Message {
        topic: MqttStr::from(topic),
        payload,
        qos: QoS::from_u8(qos).ok_or("invalid MQTT QoS (expected 0, 1, or 2)")?,
        retain,
        sender_session_id: 0,
        properties: None,
        created_at: Instant::now(),
    })
}

impl Broker {
    /// Validate an HTTP publish and submit it through the client publish pipeline.
    pub fn publish_http(
        &self,
        topic: &str,
        payload: bytes::Bytes,
        qos: u8,
        retain: bool,
        source_client: &str,
    ) -> Result<(), String> {
        self.publish_http_with_result(topic, payload, qos, retain, source_client)
            .map(|_| ())
    }

    /// Publish for the single and bulk HTTP endpoints that report delivered and dropped totals.
    pub fn publish_http_with_result(
        &self,
        topic: &str,
        payload: bytes::Bytes,
        qos: u8,
        retain: bool,
        source_client: &str,
    ) -> Result<DispatchResult, String> {
        let msg = http_message(topic, payload, qos, retain)?;
        Ok(self.publish_from_client(Arc::new(msg), source_client, None))
    }

    /// Persist a delayed publish and return its assigned timer ID directly.
    pub fn schedule_delayed(
        &self,
        topic: &str,
        payload: bytes::Bytes,
        qos: u8,
        retain: bool,
        delay_secs: u64,
        source_client: &str,
    ) -> Result<u64, String> {
        if !(1..=MAX_DELAY_INTERVAL_SECS).contains(&delay_secs) {
            return Err(format!(
                "delay must be between 1 and {MAX_DELAY_INTERVAL_SECS} seconds"
            ));
        }
        if topic.starts_with("$delayed/")
            || topic.starts_with("$SYS/")
            || topic.starts_with("$file/")
        {
            return Err("invalid delayed message target".into());
        }
        let msg = http_message(topic, payload, qos, retain)?;
        self.enqueue_delayed(&msg, topic, delay_secs, source_client, None)
            .map_err(|err| err.to_string())
    }

    /// Publish an immutable `Arc<Message>` (backward-compatible helper).
    #[inline]
    pub fn publish(&self, msg: Arc<Message>) -> DispatchResult {
        self.publish_with_options(
            msg,
            None,
            None,
            PublishOrigin::Local,
            RuleEvalPolicy::Evaluate,
        )
    }

    /// Publish from an authenticated client connection (triggers retainer, local router,
    /// cluster forward, OTel tracing, bridges, and SQL rules).
    #[inline]
    pub fn publish_from_client(
        &self,
        msg: Arc<Message>,
        client_id: &str,
        username: Option<&str>,
    ) -> DispatchResult {
        self.publish_with_options(
            msg,
            Some(client_id),
            username,
            PublishOrigin::Local,
            RuleEvalPolicy::Evaluate,
        )
    }

    /// Publish with explicit acknowledgement or disconnect errors for MQTT clients.
    #[inline]
    pub(crate) fn publish_from_client_checked(
        &self,
        msg: Arc<Message>,
        client_id: &str,
        username: Option<&str>,
        is_superuser: bool,
    ) -> Result<DispatchResult, PublishError> {
        self.publish_with_options_checked(
            msg,
            Some(client_id),
            username,
            is_superuser,
            PublishOrigin::Local,
            RuleEvalPolicy::Evaluate,
        )
    }

    /// Core publish pipeline with topic checks before copying messages for optional hooks.
    ///
    /// If a matching validation or transformation rule returns `Disconnect`, asynchronously
    /// kicks the publishing client session via [`Broker::kick_client`] and drops the message.
    #[inline]
    pub fn publish_with_options(
        &self,
        msg: Arc<Message>,
        client_id: Option<&str>,
        username: Option<&str>,
        origin: PublishOrigin,
        rule_eval: RuleEvalPolicy,
    ) -> DispatchResult {
        match self.publish_with_options_checked(
            msg,
            client_id,
            username,
            client_id.is_none(),
            origin,
            rule_eval,
        ) {
            Ok(res) => res,
            Err(err) => {
                if matches!(err, PublishError::Disconnect(_)) {
                    self.spawn_kick_client(client_id);
                }
                DispatchResult {
                    delivered: 0,
                    dropped: 1,
                }
            }
        }
    }

    #[inline]
    fn publish_with_options_checked(
        &self,
        msg: Arc<Message>,
        client_id: Option<&str>,
        username: Option<&str>,
        allow_delayed_system: bool,
        origin: PublishOrigin,
        rule_eval: RuleEvalPolicy,
    ) -> Result<DispatchResult, PublishError> {
        let is_local = origin == PublishOrigin::Local;

        if is_local && msg.topic.as_bytes().first() == Some(&b'$') {
            if let Some(res) = self.try_intercept_special_topic(
                &msg,
                client_id,
                username,
                allow_delayed_system,
                rule_eval,
            ) {
                return res;
            }
        }

        let msg = match self.validate_and_transform_publish(msg, client_id, username, is_local) {
            Ok(m) => m,
            Err(PipelineReject::Drop) => {
                return Ok(DispatchResult {
                    delivered: 0,
                    dropped: 1,
                });
            }
            Err(PipelineReject::Disconnect(rc)) => return Err(PublishError::Disconnect(rc)),
        };

        // Fast-path guarded OpenTelemetry publish span (~0.5ns when disabled).
        let (msg, active_otel) = if is_local && self.otel.is_enabled() {
            self.begin_otel_publish_trace(msg)
        } else {
            (msg, None)
        };

        self.record_inbound_publish_metrics(&msg);
        if msg.retain {
            self.store_retained_publish(&msg, client_id, is_local);
        }

        let res = if !is_local {
            self.with_parked_spill(|notify| self.router.dispatch_local_regular_with(&msg, notify))
        } else if !self.cluster.config.enabled || !self.cluster.routes.has_remote_routes() {
            self.with_parked_spill(|notify| self.router.dispatch_with(&msg, notify))
        } else {
            self.dispatch_cluster_publish(&msg, client_id)
        };

        self.record_dispatch_outcomes(&msg, client_id, &res);

        if is_local {
            self.run_local_post_publish_hooks(
                &msg,
                client_id,
                username,
                rule_eval,
                &res,
                active_otel.as_ref(),
            );
        }
        Ok(res)
    }

    #[inline]
    pub(super) fn with_parked_spill(
        &self,
        dispatch: impl FnOnce(Option<&mut dyn FnMut(crate::router::SessionId)>) -> DispatchResult,
    ) -> DispatchResult {
        let Some(store) = &self.durable_sessions else {
            return dispatch(None);
        };
        if self.metrics.sessions_persistent.load(Ordering::Acquire) == 0 {
            return dispatch(None);
        }
        let result = dispatch(Some(&mut |id| self.cm.mark_parked_dirty_if_present(id)));
        self.cm.spill_dirty_parked_deliveries(store, &self.metrics);
        result
    }

    fn dispatch_cluster_publish(
        &self,
        msg: &Arc<Message>,
        client_id: Option<&str>,
    ) -> DispatchResult {
        let mut res =
            self.with_parked_spill(|notify| self.router.dispatch_local_regular_with(msg, notify));
        let local = self.router.matching_local_shared_groups(msg.topic.as_str());
        let fwd = msg_to_forwarded(msg, &self.cluster.config.node_id, client_id);
        self.cluster
            .forward_with_local_shared(&fwd, local, |group, filter| {
                let shared = self.with_parked_spill(|notify| {
                    self.router
                        .dispatch_local_shared_with(group, filter, msg, notify)
                });
                res.delivered += shared.delivered;
                res.dropped += shared.dropped;
            });
        res
    }

    #[cold]
    fn try_intercept_special_topic(
        &self,
        msg: &Message,
        client_id: Option<&str>,
        username: Option<&str>,
        allow_delayed_system: bool,
        rule_eval: RuleEvalPolicy,
    ) -> Option<Result<DispatchResult, PublishError>> {
        if let Some(res) =
            self.try_intercept_delayed(msg, client_id, username, allow_delayed_system, rule_eval)
        {
            return Some(res);
        }
        if self.file_transfer.is_enabled() && msg.topic.as_str().starts_with("$file/") {
            return self.try_intercept_file_transfer(msg, client_id).map(Ok);
        }
        if let Some(res) = self.try_intercept_mq_or_stream_publish(msg) {
            return Some(Ok(res));
        }
        if msg
            .topic
            .as_str()
            .starts_with(relayx_gateway::A2A_TOPIC_PREFIX)
        {
            self.observe_a2a_publish(msg, client_id);
        }
        None
    }

    #[cold]
    fn begin_otel_publish_trace(
        &self,
        msg: Arc<Message>,
    ) -> (Arc<Message>, Option<ActivePublishTrace>) {
        let user_props = msg
            .properties
            .as_deref()
            .map(|p| p.user_properties.as_slice());
        let Some(active) = self.otel.begin_publish_trace(user_props) else {
            return (msg, None);
        };
        // Propagate W3C `traceparent` + preserved `tracestate` into outbound MQTT 5.0 User-Properties.
        let mut props = msg.properties.as_deref().cloned().unwrap_or_default();
        inject_trace_context(
            &mut props.user_properties,
            &active.as_traceparent(),
            active.tracestate(),
        );
        let enriched = Arc::new(Message {
            topic: msg.topic.clone(),
            payload: msg.payload.clone(),
            qos: msg.qos,
            retain: msg.retain,
            sender_session_id: msg.sender_session_id,
            properties: Some(Box::new(props)),
            created_at: msg.created_at,
        });
        (enriched, Some(active))
    }

    #[inline]
    fn record_inbound_publish_metrics(&self, msg: &Message) {
        self.metrics
            .messages_received
            .fetch_add(1, Ordering::Relaxed);
        self.security
            .topic_metrics
            .record_in(msg.topic.as_str(), msg.qos.as_u8());
        match msg.qos {
            QoS::AtMostOnce => {
                self.metrics
                    .messages_qos0_received
                    .fetch_add(1, Ordering::Relaxed);
            }
            QoS::AtLeastOnce => {
                self.metrics
                    .messages_qos1_received
                    .fetch_add(1, Ordering::Relaxed);
            }
            QoS::ExactlyOnce => {
                self.metrics
                    .messages_qos2_received
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(super) fn store_retained_publish(
        &self,
        msg: &Arc<Message>,
        client_id: Option<&str>,
        is_local: bool,
    ) {
        let new_count = match self.retainer.try_store(Arc::clone(msg)) {
            Ok(count) => count,
            Err(err) => {
                self.metrics
                    .messages_dropped
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(topic = %msg.topic, %err, "Retained publish rejected");
                return;
            }
        };
        self.metrics
            .retained_count
            .store(new_count as u64, Ordering::Relaxed);
        if is_local {
            if let Err(error) = self.persist_retained(msg) {
                tracing::error!(topic = %msg.topic, %error, "Failed to persist retained publish");
            }
            self.replicate_retained(msg, client_id);
        }
    }

    pub(super) fn replicate_retained(&self, msg: &Message, client_id: Option<&str>) {
        if !self.cluster.config.enabled {
            return;
        }
        if msg.payload.is_empty() {
            self.cluster.replicate_retained_del(msg.topic.to_string());
        } else {
            self.cluster.replicate_retained_put(msg_to_forwarded(
                msg,
                &self.cluster.config.node_id,
                client_id,
            ));
        }
    }

    #[inline]
    fn record_dispatch_outcomes(
        &self,
        msg: &Message,
        client_id: Option<&str>,
        res: &DispatchResult,
    ) {
        if res.delivered > 0 {
            self.security.topic_metrics.record_out(
                msg.topic.as_str(),
                msg.qos.as_u8(),
                res.delivered as u64,
            );
        }
        if res.dropped > 0 {
            self.record_dropped_message(msg, client_id, res.dropped as u64);
        }
    }

    #[inline]
    fn run_local_post_publish_hooks(
        &self,
        msg: &Message,
        client_id: Option<&str>,
        username: Option<&str>,
        rule_eval: RuleEvalPolicy,
        res: &DispatchResult,
        active_otel: Option<&ActivePublishTrace>,
    ) {
        if self.cluster.cluster_links.has_links() {
            let fwd = msg_to_forwarded(msg, &self.cluster.config.node_id, client_id);
            self.cluster.cluster_links.forward_publish(&fwd);
        }
        if self.cluster.mq.has_matching_queue(msg.topic.as_str()) {
            self.ingest_publish_to_queues(msg);
        }
        if self.cluster.streams.has_matching_stream(msg.topic.as_str()) {
            self.ingest_publish_to_streams(msg);
        }
        if let Some(trace) = active_otel {
            self.otel.finish_publish_trace(
                trace,
                PublishSpanSummary {
                    topic: msg.topic.as_str(),
                    qos: msg.qos.as_u8(),
                    payload_len: msg.payload.len(),
                    client_id,
                    delivered: res.delivered,
                    dropped: res.dropped,
                },
            );
        }
        if rule_eval == RuleEvalPolicy::Evaluate && self.rules.has_matching_rule(msg.topic.as_str())
        {
            let rule_start = Instant::now();
            self.rules.evaluate(&RuleEvent {
                topic: msg.topic.as_str().to_string(),
                payload: msg.payload.to_vec(),
                qos: msg.qos.as_u8(),
                retain: msg.retain,
                client_id: client_id.unwrap_or("").to_string(),
                username: username.map(str::to_string),
            });
            if self.otel.is_enabled() {
                let parent = active_otel.map(ActivePublishTrace::as_traceparent);
                self.otel.record_rule_eval(
                    msg.topic.as_str(),
                    client_id,
                    parent.as_ref(),
                    rule_start.elapsed(),
                );
            }
        }
        if self.bridges.has_matching_bridge(msg.topic.as_str()) {
            let mut bmsg = BridgeMessage::new(msg.topic.as_str(), msg.payload.to_vec());
            bmsg.qos = msg.qos.as_u8();
            bmsg.retain = msg.retain;
            bmsg.client_id = client_id.unwrap_or("").to_string();
            bmsg.username = username.map(str::to_string);
            self.bridges.on_publish(&bmsg);
        }
        if self.trace.is_active() {
            let detail = format!("delivered={} dropped={}", res.delivered, res.dropped);
            self.trace.record(TraceRecord {
                clientid: client_id.unwrap_or(""),
                peer_ip: None,
                topic: Some(msg.topic.as_str()),
                event: "packet.publish",
                qos: Some(msg.qos.as_u8()),
                payload: Some(&msg.payload),
                detail: Some(&detail),
            });
        }
    }

    #[cold]
    fn try_intercept_delayed(
        &self,
        msg: &Message,
        client_id: Option<&str>,
        username: Option<&str>,
        allow_delayed_system: bool,
        rule_eval: RuleEvalPolicy,
    ) -> Option<Result<DispatchResult, PublishError>> {
        let (delay_secs, target_topic) = parse_delayed_topic(msg.topic.as_str())?;
        if !allow_delayed_system
            && (target_topic.starts_with("$SYS/") || target_topic.starts_with("$file/"))
        {
            return Some(Ok(DispatchResult {
                delivered: 0,
                dropped: 1,
            }));
        }
        if delay_secs == 0 {
            let unwrapped = Arc::new(Message {
                topic: MqttStr::from(target_topic),
                payload: msg.payload.clone(),
                qos: msg.qos,
                retain: msg.retain,
                sender_session_id: msg.sender_session_id,
                properties: msg.properties.clone(),
                created_at: msg.created_at,
            });
            return Some(self.publish_with_options_checked(
                unwrapped,
                client_id,
                username,
                allow_delayed_system,
                PublishOrigin::Local,
                rule_eval,
            ));
        }
        if let Err(err) = self.enqueue_delayed(
            msg,
            target_topic,
            delay_secs,
            client_id.unwrap_or_default(),
            username,
        ) {
            self.metrics
                .messages_dropped
                .fetch_add(1, Ordering::Relaxed);
            let rc = if err.kind() == std::io::ErrorKind::WouldBlock {
                ReasonCode::QuotaExceeded
            } else {
                tracing::warn!(%err, "Failed to schedule delayed publish");
                ReasonCode::ImplementationSpecificError
            };
            return Some(Err(PublishError::RejectAck(rc)));
        }
        Some(Ok(DispatchResult {
            delivered: 1,
            dropped: 0,
        }))
    }

    fn enqueue_delayed(
        &self,
        msg: &Message,
        target_topic: &str,
        delay_secs: u64,
        cid: &str,
        username: Option<&str>,
    ) -> std::io::Result<u64> {
        let weak = self.self_weak.get().expect("broker initialized");
        let msgid = self.delayed.schedule_checked(DelayedPublishRequest {
            broker_weak: weak.clone(),
            node: self.cluster.config.node_id.clone(),
            target_topic: target_topic.to_string(),
            payload: msg.payload.clone(),
            qos: msg.qos,
            retain: msg.retain,
            from_clientid: cid.to_owned(),
            username: username.map(str::to_owned),
            delay_secs,
            properties: msg.properties.clone(),
        })?;
        self.metrics
            .messages_received
            .fetch_add(1, Ordering::Relaxed);
        if self.trace.is_active() {
            let detail = format!("msgid={} delay_secs={}", msgid, delay_secs);
            self.trace.record(TraceRecord {
                clientid: cid,
                peer_ip: None,
                topic: Some(target_topic),
                event: "message.delayed",
                qos: Some(msg.qos.as_u8()),
                payload: Some(&msg.payload),
                detail: Some(&detail),
            });
        }
        Ok(msgid)
    }

    #[cold]
    fn try_intercept_file_transfer(
        &self,
        msg: &Message,
        client_id: Option<&str>,
    ) -> Option<DispatchResult> {
        let outcome = handle_file_transfer_publish(
            &self.file_transfer,
            msg.topic.as_str(),
            &msg.payload,
            client_id,
        )?;
        self.metrics
            .messages_received
            .fetch_add(1, Ordering::Relaxed);
        match outcome {
            Ok(FileTransferOutcome::Initialized) | Ok(FileTransferOutcome::ChunkWritten(_)) => {
                Some(DispatchResult {
                    delivered: 1,
                    dropped: 0,
                })
            }
            Ok(FileTransferOutcome::Completed(info)) => {
                tracing::info!(
                    file_id = %info.file_id,
                    size_bytes = info.size_bytes,
                    sha256 = %info.sha256_hex,
                    "Completed MQTT file transfer"
                );
                Some(DispatchResult {
                    delivered: 1,
                    dropped: 0,
                })
            }
            Err(err) => {
                tracing::warn!(
                    topic = %msg.topic,
                    client_id = client_id.unwrap_or(""),
                    "MQTT file transfer command failed: {}",
                    err
                );
                self.metrics
                    .messages_dropped
                    .fetch_add(1, Ordering::Relaxed);
                Some(DispatchResult {
                    delivered: 0,
                    dropped: 1,
                })
            }
        }
    }

    pub(super) fn record_dropped_message(
        &self,
        msg: &Message,
        client_id: Option<&str>,
        dropped: u64,
    ) {
        self.metrics
            .messages_dropped
            .fetch_add(dropped, Ordering::Relaxed);
        self.security
            .topic_metrics
            .record_dropped(msg.topic.as_str(), dropped);
        if self.exhook.has_hook(HookPoint::MessageDropped) {
            self.spawn_exhook_notification(|exhook| {
                let hm = HookMessage {
                    node: self.cluster.config.node_id.clone(),
                    qos: msg.qos.as_u8(),
                    from: client_id.unwrap_or("").to_string(),
                    topic: msg.topic.as_str().to_string(),
                    payload: msg.payload.to_vec(),
                    retain: msg.retain,
                    timestamp: now_epoch_ms(),
                    ..Default::default()
                };
                async move {
                    exhook.on_message_dropped(hm, "queue_full").await;
                }
            });
        }
    }

    /// Hook called when a delayed message fires or is cancelled (for durable storage cleanup).
    pub(crate) fn on_delayed_removed(&self, id: u64) {
        self.delayed.mark_delivered(id);
    }

    /// Delete a retained message by exact topic (updates metrics, WAL, and cluster replication).
    pub fn delete_retained(&self, topic: &str) -> bool {
        let existed = self.retainer.delete(topic);
        if existed {
            self.metrics
                .retained_count
                .store(self.retainer.len() as u64, Ordering::Relaxed);
            if let Some(st) = &self.storage {
                let _ = st.append(&WalOp::DelRetained(topic.to_string()));
            }
            if self.cluster.config.enabled {
                self.cluster.replicate_retained_del(topic.to_string());
            }
        }
        existed
    }

    pub(super) fn persist_retained(&self, msg: &Message) -> std::io::Result<()> {
        let Some(st) = &self.storage else {
            return Ok(());
        };
        let op = if msg.payload.is_empty() {
            WalOp::DelRetained(msg.topic.to_string())
        } else {
            WalOp::PutRetained(Retainer::to_stored(msg))
        };
        st.append(&op)
    }
}
