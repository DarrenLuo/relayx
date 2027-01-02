//! `GatewayBridge` implementation connecting multi-protocol gateways to `Broker`.

use super::{Broker, GatewaySessionState};
use crate::router::{Delivery, Message};
use ahash::RandomState;
use bytes::Bytes;
use dashmap::DashMap;
use relayx_gateway::{
    a2a_presence_topic, AgentCard, GatewayBridge, GatewayClientInfo, GatewayError, GatewayMessage,
    GatewayType,
};
use relayx_proto::{
    is_valid_topic_filter, is_valid_topic_name, parse_exclusive_filter, MqttStr, PublishProperties,
    QoS, SubOptions,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;

fn gateway_message(msg: &Message, qos: QoS, retain: bool) -> GatewayMessage {
    let props = msg.properties.as_deref();
    GatewayMessage {
        topic: msg.topic.as_str().to_owned(),
        payload: msg.payload.clone(),
        qos,
        retain,
        response_topic: props
            .and_then(|p| p.response_topic.as_ref())
            .map(ToString::to_string),
        user_properties: props
            .into_iter()
            .flat_map(|p| &p.user_properties)
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect(),
    }
}

impl Broker {
    /// Register a card and publish the same retained presence as an MQTT card update.
    pub fn register_a2a_agent(&self, card: AgentCard) -> Result<AgentCard, String> {
        let saved = self.a2a.register(card).map_err(|err| err.to_string())?;
        let body = json!({
            "status": "online", "agent_id": saved.agent_id, "namespace": saved.namespace,
            "ttl_secs": saved.ttl_secs, "last_heartbeat_ms": saved.last_heartbeat_ms,
        });
        GatewayBridge::publish(
            self,
            &a2a_presence_topic(&saved.namespace, &saved.agent_id),
            body.to_string().into(),
            QoS::AtMostOnce,
            true,
            "a2a-registry",
        )
        .map_err(|err| err.to_string())?;
        Ok(saved)
    }

    /// Remove a registered agent and retain its offline presence.
    pub fn unregister_a2a_agent(&self, namespace: &str, agent_id: &str) -> bool {
        let Some(card) = self.a2a.unregister(namespace, agent_id) else {
            return false;
        };
        GatewayBridge::publish(
            self,
            &a2a_presence_topic(&card.namespace, &card.agent_id),
            Bytes::from_static(br#"{"status":"offline"}"#),
            QoS::AtMostOnce,
            true,
            "a2a-registry",
        )
        .expect("registered agent has a valid presence topic");
        true
    }

    /// Start a gateway using node configuration for fields omitted by the caller.
    pub async fn start_gateway_from_config(
        &self,
        gw_type: GatewayType,
        raw_config: Value,
    ) -> Result<(), GatewayError> {
        let Value::Object(mut overrides) = raw_config else {
            return Err(GatewayError::Protocol(
                "gateway configuration must be an object".into(),
            ));
        };
        let mut defaults = json!(self.config_snapshot().gateways);
        if let Some(fields) = defaults
            .get_mut(gw_type.as_str())
            .and_then(Value::as_object_mut)
        {
            for (key, value) in std::mem::take(fields) {
                overrides.entry(key).or_insert(value);
            }
        }
        let config = Value::Object(overrides);
        fn decode<T: serde::de::DeserializeOwned>(config: Value) -> Result<T, GatewayError> {
            serde_json::from_value(config).map_err(|err| GatewayError::Protocol(err.to_string()))
        }

        let gw = &self.gateways;
        match gw_type {
            GatewayType::Quic => gw.start_quic(decode(config)?).await?.0,
            GatewayType::MqttSn => gw.start_mqttsn(decode(config)?).await?,
            GatewayType::Coap => gw.start_coap(decode(config)?).await?,
            GatewayType::Stomp => gw.start_stomp(decode(config)?).await?,
            GatewayType::Jt808 => gw.start_jt808(decode(config)?).await?,
            GatewayType::LwM2m => gw.start_lwm2m(decode(config)?).await?,
            GatewayType::ExProto => gw.start_exproto(decode(config)?).await?,
            GatewayType::Gbt32960 => gw.start_gbt32960(decode(config)?).await?,
            GatewayType::Ocpp => gw.start_ocpp(decode(config)?).await?,
            GatewayType::Nats => gw.start_nats(decode(config)?).await?,
            GatewayType::Psk => gw.start_psk(decode(config)?).await?,
        };
        Ok(())
    }

    /// Stop the listener and detach its registered clients and subscriptions.
    pub fn stop_gateway(&self, gw_type: GatewayType) -> Result<(), GatewayError> {
        let mut clients: BTreeSet<_> = self
            .gateways
            .list_clients(Some(gw_type.as_str()))
            .into_iter()
            .map(|info| info.client_id)
            .collect();
        self.gateways.stop(gw_type)?;
        clients.extend(
            self.gateway_sessions
                .iter()
                .filter(|s| {
                    s.info
                        .as_ref()
                        .and_then(|info| GatewayType::parse(&info.protocol))
                        == Some(gw_type)
                })
                .map(|s| s.key().clone()),
        );
        for client in clients {
            self.unregister_client(&client);
        }
        Ok(())
    }
}

impl GatewayBridge for Broker {
    fn publish(
        &self,
        topic: &str,
        payload: Bytes,
        qos: QoS,
        retain: bool,
        client_id: &str,
    ) -> Result<(), GatewayError> {
        self.publish_with_props(topic, payload, qos, retain, client_id, None, Vec::new())
    }

    fn publish_with_props(
        &self,
        topic: &str,
        payload: Bytes,
        qos: QoS,
        retain: bool,
        client_id: &str,
        response_topic: Option<String>,
        user_properties: Vec<(String, String)>,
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
            properties: (response_topic.is_some() || !user_properties.is_empty()).then(|| {
                Box::new(PublishProperties {
                    response_topic: response_topic.map(MqttStr::from),
                    user_properties: user_properties
                        .into_iter()
                        .map(|(k, v)| (MqttStr::from(k), MqttStr::from(v)))
                        .collect(),
                    ..Default::default()
                })
            }),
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
                    info: None,
                    subs: DashMap::with_hasher(RandomState::new()),
                })
            })
            .clone();

        let (del_tx, mut del_rx) =
            mpsc::channel::<Delivery>(self.config_snapshot().channel_capacity.clamp(64, 1024));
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
                    let gmsg = gateway_message(&del.msg, del.qos, del.retain);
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
                info: Some(info),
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
        }
    }

    fn match_retained(&self, filter: &str) -> Vec<GatewayMessage> {
        let eff = parse_exclusive_filter(filter).unwrap_or(filter);
        self.retainer
            .match_filter(eff)
            .into_iter()
            .map(|m| gateway_message(&m, m.qos, true))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mqtt5_properties_survive_gateway_publish_and_downlink() {
        let broker = Broker::new(Default::default());
        let (tx, mut rx) = mpsc::channel(1);
        GatewayBridge::subscribe(
            &*broker,
            "$share/workers/svc/+",
            QoS::AtMostOnce,
            "worker",
            tx,
        )
        .unwrap();
        let props = vec![("K".into(), "first".into()), ("K".into(), "second".into())];
        broker
            .publish_with_props(
                "svc/ping",
                Bytes::from_static(b"ping"),
                QoS::AtMostOnce,
                true,
                "requester",
                Some("_INBOX/1".into()),
                props.clone(),
            )
            .unwrap();
        let received = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.response_topic.as_deref(), Some("_INBOX/1"));
        assert_eq!(received.user_properties, props);
        let retained = GatewayBridge::match_retained(&*broker, "svc/ping");
        assert_eq!(retained[0].response_topic, received.response_topic);
        assert_eq!(retained[0].user_properties, props);
        broker.unregister_client("worker");
    }
}
