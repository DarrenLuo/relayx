//! `GatewayBridge` implementation connecting multi-protocol gateways to `Broker`.

use super::{Broker, GatewaySessionState};
use crate::router::{Delivery, Message};
use ahash::RandomState;
use bytes::Bytes;
use dashmap::DashMap;
use relayx_gateway::{GatewayBridge, GatewayClientInfo, GatewayError, GatewayMessage};
use relayx_proto::{
    is_valid_topic_filter, is_valid_topic_name, parse_exclusive_filter, MqttStr, QoS, SubOptions,
};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;

impl GatewayBridge for Broker {
    fn publish(
        &self,
        topic: &str,
        payload: Bytes,
        qos: QoS,
        retain: bool,
        client_id: &str,
    ) -> Result<(), GatewayError> {
        if !is_valid_topic_name(topic) {
            return Err(GatewayError::InvalidTopic(topic.to_string()));
        }
        let sender_session_id = self
            .gateway_sessions
            .get(client_id)
            .map(|s| s.session_id)
            .unwrap_or(0);
        let msg = Arc::new(Message {
            topic: MqttStr::from(topic),
            payload,
            qos,
            retain,
            sender_session_id,
            properties: None,
            created_at: Instant::now(),
        });
        self.publish_from_client(msg, client_id, None);
        Ok(())
    }

    fn subscribe(
        &self,
        filter: &str,
        qos: QoS,
        client_id: &str,
        tx: mpsc::Sender<GatewayMessage>,
    ) -> Result<(), GatewayError> {
        if !is_valid_topic_filter(filter) {
            return Err(GatewayError::InvalidTopic(filter.to_string()));
        }
        let state = self
            .gateway_sessions
            .entry(client_id.to_string())
            .or_insert_with(|| {
                Arc::new(GatewaySessionState {
                    session_id: self.cm.gen_session_id(),
                    _info: None,
                    subs: DashMap::with_hasher(RandomState::new()),
                })
            })
            .clone();

        let (del_tx, mut del_rx) =
            mpsc::channel::<Delivery>(self.config.channel_capacity.clamp(64, 1024));
        let cid = MqttStr::from(client_id);
        let mfilter = MqttStr::from(filter);
        let opts = SubOptions {
            qos,
            ..Default::default()
        };
        self.subscribe_client(&cid, &mfilter, state.session_id, opts, del_tx)
            .map_err(|_| {
                GatewayError::Protocol("exclusive subscription already held".to_string())
            })?;

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let fwd = handle.spawn(async move {
                while let Some(del) = del_rx.recv().await {
                    let gmsg = GatewayMessage {
                        topic: del.msg.topic.as_str().to_string(),
                        payload: del.msg.payload.clone(),
                        qos: del.qos,
                        retain: del.retain,
                    };
                    if tx.send(gmsg).await.is_err() {
                        break;
                    }
                }
            });
            if let Some(old) = state.subs.insert(filter.to_string(), fwd) {
                old.abort();
            }
        }
        Ok(())
    }

    fn unsubscribe(&self, filter: &str, client_id: &str) -> Result<(), GatewayError> {
        if let Some(state) = self.gateway_sessions.get(client_id) {
            if let Some((_, handle)) = state.subs.remove(filter) {
                handle.abort();
            }
            let cid = MqttStr::from(client_id);
            self.unsubscribe_client(&cid, filter, state.session_id);
        }
        Ok(())
    }

    fn register_client(&self, info: GatewayClientInfo) -> Result<(), GatewayError> {
        let cid = info.client_id.clone();
        self.gateway_sessions.entry(cid).or_insert_with(|| {
            Arc::new(GatewaySessionState {
                session_id: self.cm.gen_session_id(),
                _info: Some(info),
                subs: DashMap::with_hasher(RandomState::new()),
            })
        });
        Ok(())
    }

    fn unregister_client(&self, client_id: &str) {
        if let Some((_, state)) = self.gateway_sessions.remove(client_id) {
            let cid = MqttStr::from(client_id);
            let filters: Vec<String> = state.subs.iter().map(|e| e.key().clone()).collect();
            for f in filters {
                if let Some((_, h)) = state.subs.remove(&f) {
                    h.abort();
                }
                self.unsubscribe_client(&cid, &f, state.session_id);
            }
            self.exclusive.release_all_for_client(client_id);
        }
    }

    fn match_retained(&self, filter: &str) -> Vec<GatewayMessage> {
        let eff = parse_exclusive_filter(filter).unwrap_or(filter);
        self.retainer
            .match_filter(eff)
            .into_iter()
            .map(|m| GatewayMessage {
                topic: m.topic.as_str().to_string(),
                payload: m.payload.clone(),
                qos: m.qos,
                retain: true,
            })
            .collect()
    }
}
