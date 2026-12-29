//! Pre-routing Schema Validation and Message Transformation pipeline hooks on [`Broker`].
//!
//! Keeps zero-overhead ~1ns atomic `is_active()` bypass guards on the hot publish path while
//! actively enforcing both `drop` and `disconnect` (`0x99 PayloadFormatInvalid` / `kick_client`)
//! failure actions without bloating [`super::publish`].

use super::Broker;
use crate::router::Message;
use crate::trace::TraceRecord;
use bytes::Bytes;
use relayx_proto::{is_valid_topic_name, MqttStr, QoS, ReasonCode};
use relayx_rule_engine::{TransformMessage, TransformOutcome, ValidationOutcome};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};

/// Rejection action produced by pre-routing schema validation or message transformation pipelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PipelineReject {
    /// Drop the message silently and keep the client connected.
    Drop,
    /// Drop the message and actively disconnect the publishing client with an MQTT 5.0 reason code.
    Disconnect(ReasonCode),
}

impl Broker {
    /// Execute optional topic-matched Schema Validation and Message Transformation pipelines.
    ///
    /// Both stages are guarded by ~1ns atomic `is_active()` checks so plain publishes pay zero
    /// allocation or lock overhead when no pipeline rules are enabled.
    #[inline]
    pub(super) fn validate_and_transform_publish(
        &self,
        msg: Arc<Message>,
        client_id: Option<&str>,
        username: Option<&str>,
        is_local: bool,
    ) -> Result<Arc<Message>, PipelineReject> {
        if is_local && self.rules.schemas.is_active() {
            match self
                .rules
                .schemas
                .validate_message(msg.topic.as_str(), &msg.payload)
            {
                ValidationOutcome::Passed => {}
                ValidationOutcome::Dropped { .. } => {
                    self.record_pipeline_drop(msg.topic.as_str());
                    return Err(PipelineReject::Drop);
                }
                ValidationOutcome::Disconnect { rule, reason } => {
                    self.record_pipeline_disconnect(
                        msg.topic.as_str(),
                        client_id,
                        "schema_validation",
                        &rule,
                        &reason,
                    );
                    return Err(PipelineReject::Disconnect(ReasonCode::PayloadFormatInvalid));
                }
            }
        }
        if is_local && self.rules.transforms.is_active() {
            return self.apply_message_transform(msg, client_id, username);
        }
        Ok(msg)
    }

    #[cold]
    fn apply_message_transform(
        &self,
        msg: Arc<Message>,
        client_id: Option<&str>,
        username: Option<&str>,
    ) -> Result<Arc<Message>, PipelineReject> {
        let tmsg = TransformMessage {
            topic: msg.topic.as_str().to_string(),
            payload: msg.payload.to_vec(),
            qos: msg.qos.as_u8(),
            retain: msg.retain,
            client_id: client_id.unwrap_or("").to_string(),
            username: username.map(str::to_string),
            user_properties: msg
                .properties
                .as_deref()
                .map(|p| {
                    p.user_properties
                        .iter()
                        .map(|(k, v)| (k.as_str().to_string(), v.as_str().to_string()))
                        .collect()
                })
                .unwrap_or_default(),
            content_type: msg
                .properties
                .as_deref()
                .and_then(|p| p.content_type.as_ref())
                .map(|s| s.as_str().to_string()),
        };
        match self.rules.transforms.transform(tmsg) {
            TransformOutcome::Unchanged => Ok(msg),
            TransformOutcome::Transformed(out) => {
                let mut props = msg.properties.as_deref().cloned().unwrap_or_default();
                props.content_type = out.content_type.map(MqttStr::from);
                props.user_properties = out
                    .user_properties
                    .into_iter()
                    .map(|(k, v)| (MqttStr::from(k), MqttStr::from(v)))
                    .collect();
                if !is_valid_topic_name(&out.topic) || props.validate_lengths().is_err() {
                    self.record_pipeline_drop(msg.topic.as_str());
                    return Err(PipelineReject::Drop);
                }
                let new_props = if props.is_empty() {
                    None
                } else {
                    Some(Box::new(props))
                };
                Ok(Arc::new(Message {
                    topic: MqttStr::from(out.topic),
                    payload: Bytes::from(out.payload),
                    qos: QoS::from_u8(out.qos).unwrap_or(msg.qos),
                    retain: out.retain,
                    sender_session_id: msg.sender_session_id,
                    properties: new_props,
                    created_at: msg.created_at,
                }))
            }
            TransformOutcome::Dropped { .. } => {
                self.record_pipeline_drop(msg.topic.as_str());
                Err(PipelineReject::Drop)
            }
            TransformOutcome::Disconnect { rule, reason } => {
                self.record_pipeline_disconnect(
                    msg.topic.as_str(),
                    client_id,
                    "message_transformation",
                    &rule,
                    &reason,
                );
                Err(PipelineReject::Disconnect(ReasonCode::PayloadFormatInvalid))
            }
        }
    }

    #[cold]
    fn record_pipeline_drop(&self, topic: &str) {
        self.metrics
            .messages_dropped
            .fetch_add(1, Ordering::Relaxed);
        self.security.topic_metrics.record_dropped(topic, 1);
    }

    #[cold]
    fn record_pipeline_disconnect(
        &self,
        topic: &str,
        client_id: Option<&str>,
        stage: &'static str,
        rule: &str,
        reason: &str,
    ) {
        self.record_pipeline_drop(topic);
        let cid = client_id.unwrap_or("");
        tracing::warn!(
            client_id = cid,
            topic,
            stage,
            rule,
            reason,
            "Disconnecting publishing client after pipeline failure"
        );
        if self.trace.is_active() {
            let detail = format!("stage={stage} rule={rule} reason={reason}");
            self.trace.record(TraceRecord {
                clientid: cid,
                peer_ip: None,
                topic: Some(topic),
                event: "pipeline.disconnect",
                qos: None,
                payload: None,
                detail: Some(&detail),
            });
        }
    }

    /// Asynchronously kick `client_id` when a non-connection-loop publish triggers `Disconnect`.
    #[cold]
    pub(super) fn spawn_kick_client(&self, client_id: Option<&str>) {
        let Some(cid) = client_id.filter(|s| !s.is_empty()) else {
            return;
        };
        let Some(broker) = self.self_weak.get().and_then(Weak::upgrade) else {
            return;
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let cid_owned = cid.to_string();
            handle.spawn(async move {
                let _ = broker.kick_client(&cid_owned).await;
            });
        }
    }
}
