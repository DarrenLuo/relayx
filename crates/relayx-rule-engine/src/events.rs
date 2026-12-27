//! Rule Engine event envelopes (`RuleEvent`) and strongly-typed EMQX lifecycle events (`EmqxEvent`).

use crate::sql::{
    is_event_topic, EvalContext, EVENT_CLIENT_CONNECTED, EVENT_CLIENT_DISCONNECTED,
    EVENT_MESSAGE_ACKED, EVENT_MESSAGE_DELIVERED, EVENT_MESSAGE_DROPPED, EVENT_SESSION_SUBSCRIBED,
    EVENT_SESSION_UNSUBSCRIBED,
};
use serde_json::{Map, Value};

/// Lightweight MQTT publish or `$events/*` rule evaluation envelope.
#[derive(Debug, Clone)]
pub struct RuleEvent {
    /// Publish topic or EMQX `$events/*` lifecycle topic.
    pub topic: String,
    /// Raw message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT Quality of Service level (`0`, `1`, or `2`).
    pub qos: u8,
    /// MQTT retain flag.
    pub retain: bool,
    /// Originating MQTT client identifier.
    pub client_id: String,
    /// Optional authenticated MQTT username.
    pub username: Option<String>,
}

impl RuleEvent {
    /// Construct a `$events/client_connected` rule event envelope.
    pub fn client_connected(
        client_id: impl Into<String>,
        username: Option<String>,
        peername: impl Into<String>,
        proto_ver: u8,
        keepalive: u16,
        clean_start: bool,
    ) -> Self {
        let cid = client_id.into();
        let peer = peername.into();
        let peerhost = peer.split(':').next().unwrap_or(&peer).to_string();
        let now = relayx_common::time::now_epoch_ms();
        let body = serde_json::json!({
            "event": "client.connected",
            "clientid": cid,
            "username": username,
            "peername": peer,
            "peerhost": peerhost,
            "proto_ver": proto_ver,
            "keepalive": keepalive,
            "clean_start": clean_start,
            "connected_at": now,
            "timestamp": now,
        });
        Self {
            topic: EVENT_CLIENT_CONNECTED.to_string(),
            payload: serde_json::to_vec(&body).unwrap_or_default(),
            qos: 0,
            retain: false,
            client_id: cid,
            username,
        }
    }

    /// Construct a `$events/client_disconnected` rule event envelope.
    pub fn client_disconnected(
        client_id: impl Into<String>,
        username: Option<String>,
        peername: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        let cid = client_id.into();
        let peer = peername.into();
        let peerhost = peer.split(':').next().unwrap_or(&peer).to_string();
        let now = relayx_common::time::now_epoch_ms();
        let body = serde_json::json!({
            "event": "client.disconnected",
            "clientid": cid,
            "username": username,
            "peername": peer,
            "peerhost": peerhost,
            "reason": reason.into(),
            "disconnected_at": now,
            "timestamp": now,
        });
        Self {
            topic: EVENT_CLIENT_DISCONNECTED.to_string(),
            payload: serde_json::to_vec(&body).unwrap_or_default(),
            qos: 0,
            retain: false,
            client_id: cid,
            username,
        }
    }

    /// Construct a `$events/session_subscribed` rule event envelope.
    pub fn session_subscribed(
        client_id: impl Into<String>,
        username: Option<String>,
        topic_filter: impl Into<String>,
        qos: u8,
    ) -> Self {
        let cid = client_id.into();
        let tf = topic_filter.into();
        let now = relayx_common::time::now_epoch_ms();
        let body = serde_json::json!({
            "event": "session.subscribed",
            "clientid": cid,
            "username": username,
            "topic": tf,
            "qos": qos,
            "timestamp": now,
        });
        Self {
            topic: EVENT_SESSION_SUBSCRIBED.to_string(),
            payload: serde_json::to_vec(&body).unwrap_or_default(),
            qos,
            retain: false,
            client_id: cid,
            username,
        }
    }

    /// Construct a `$events/session_unsubscribed` rule event envelope.
    pub fn session_unsubscribed(
        client_id: impl Into<String>,
        username: Option<String>,
        topic_filter: impl Into<String>,
    ) -> Self {
        let cid = client_id.into();
        let tf = topic_filter.into();
        let now = relayx_common::time::now_epoch_ms();
        let body = serde_json::json!({
            "event": "session.unsubscribed",
            "clientid": cid,
            "username": username,
            "topic": tf,
            "timestamp": now,
        });
        Self {
            topic: EVENT_SESSION_UNSUBSCRIBED.to_string(),
            payload: serde_json::to_vec(&body).unwrap_or_default(),
            qos: 0,
            retain: false,
            client_id: cid,
            username,
        }
    }

    /// Construct a `$events/message_delivered` rule event envelope.
    pub fn message_delivered(
        client_id: impl Into<String>,
        username: Option<String>,
        from_client_id: impl Into<String>,
        msg_topic: impl Into<String>,
        payload: &[u8],
        qos: u8,
        retain: bool,
    ) -> Self {
        let cid = client_id.into();
        let now = relayx_common::time::now_epoch_ms();
        let payload_val = parse_payload_value(payload);
        let body = serde_json::json!({
            "event": "message.delivered",
            "clientid": cid,
            "username": username,
            "from_clientid": from_client_id.into(),
            "topic": msg_topic.into(),
            "qos": qos,
            "retain": retain,
            "payload": payload_val,
            "timestamp": now,
        });
        Self {
            topic: EVENT_MESSAGE_DELIVERED.to_string(),
            payload: serde_json::to_vec(&body).unwrap_or_default(),
            qos,
            retain,
            client_id: cid,
            username,
        }
    }

    /// Construct a `$events/message_acked` rule event envelope.
    pub fn message_acked(
        client_id: impl Into<String>,
        username: Option<String>,
        from_client_id: impl Into<String>,
        msg_topic: impl Into<String>,
        payload: &[u8],
        qos: u8,
        retain: bool,
    ) -> Self {
        let cid = client_id.into();
        let now = relayx_common::time::now_epoch_ms();
        let payload_val = parse_payload_value(payload);
        let body = serde_json::json!({
            "event": "message.acked",
            "clientid": cid,
            "username": username,
            "from_clientid": from_client_id.into(),
            "topic": msg_topic.into(),
            "qos": qos,
            "retain": retain,
            "payload": payload_val,
            "timestamp": now,
        });
        Self {
            topic: EVENT_MESSAGE_ACKED.to_string(),
            payload: serde_json::to_vec(&body).unwrap_or_default(),
            qos,
            retain,
            client_id: cid,
            username,
        }
    }

    /// Construct a `$events/message_dropped` rule event envelope.
    pub fn message_dropped(
        client_id: impl Into<String>,
        username: Option<String>,
        msg_topic: impl Into<String>,
        payload: &[u8],
        qos: u8,
        retain: bool,
        reason: impl Into<String>,
    ) -> Self {
        let cid = client_id.into();
        let now = relayx_common::time::now_epoch_ms();
        let payload_val = parse_payload_value(payload);
        let body = serde_json::json!({
            "event": "message.dropped",
            "clientid": cid,
            "username": username,
            "topic": msg_topic.into(),
            "qos": qos,
            "retain": retain,
            "reason": reason.into(),
            "payload": payload_val,
            "timestamp": now,
        });
        Self {
            topic: EVENT_MESSAGE_DROPPED.to_string(),
            payload: serde_json::to_vec(&body).unwrap_or_default(),
            qos,
            retain,
            client_id: cid,
            username,
        }
    }
}

/// Strongly-typed EMQX lifecycle & message events for `$events/*` SQL rules.
#[derive(Debug, Clone)]
pub enum EmqxEvent {
    /// Standard MQTT publish message event.
    MessagePublish(RuleEvent),
    /// Client connected lifecycle event (`$events/client_connected`).
    ClientConnected {
        /// Connected MQTT client ID.
        client_id: String,
        /// Optional authenticated username.
        username: Option<String>,
        /// Client peer address (`ip:port`).
        peername: String,
        /// Protocol name (e.g. `"MQTT"`).
        proto_name: String,
        /// Protocol version (`3`, `4`, or `5`).
        proto_ver: u8,
        /// Negotiated keepalive interval in seconds.
        keepalive: u16,
        /// Clean session / clean start flag.
        clean_start: bool,
        /// Cluster node identifier.
        node: String,
    },
    /// Client disconnected lifecycle event (`$events/client_disconnected`).
    ClientDisconnected {
        /// Disconnected MQTT client ID.
        client_id: String,
        /// Optional authenticated username.
        username: Option<String>,
        /// Client peer address (`ip:port`).
        peername: String,
        /// Disconnect reason string.
        reason: String,
        /// Cluster node identifier.
        node: String,
    },
    /// Session subscribed lifecycle event (`$events/session_subscribed`).
    SessionSubscribed {
        /// Subscribing client ID.
        client_id: String,
        /// Optional authenticated username.
        username: Option<String>,
        /// Subscribed topic filter.
        topic: String,
        /// Granted QoS level.
        qos: u8,
        /// Cluster node identifier.
        node: String,
    },
    /// Session unsubscribed lifecycle event (`$events/session_unsubscribed`).
    SessionUnsubscribed {
        /// Unsubscribing client ID.
        client_id: String,
        /// Optional authenticated username.
        username: Option<String>,
        /// Unsubscribed topic filter.
        topic: String,
        /// Cluster node identifier.
        node: String,
    },
    /// Message delivered lifecycle event (`$events/message_delivered`).
    MessageDelivered {
        /// Receiving subscriber client ID.
        client_id: String,
        /// Optional receiving client username.
        username: Option<String>,
        /// Publishing client ID.
        from_client_id: String,
        /// Optional publishing client username.
        from_username: Option<String>,
        /// Message topic name.
        topic: String,
        /// Raw message payload bytes.
        payload: Vec<u8>,
        /// Message QoS level.
        qos: u8,
        /// Message retain flag.
        retain: bool,
        /// Cluster node identifier.
        node: String,
    },
    /// Message acknowledged lifecycle event (`$events/message_acked`).
    MessageAcked {
        /// Acknowledging subscriber client ID.
        client_id: String,
        /// Optional acknowledging client username.
        username: Option<String>,
        /// Publishing client ID.
        from_client_id: String,
        /// Optional publishing client username.
        from_username: Option<String>,
        /// Message topic name.
        topic: String,
        /// Raw message payload bytes.
        payload: Vec<u8>,
        /// Message QoS level.
        qos: u8,
        /// Message retain flag.
        retain: bool,
        /// Cluster node identifier.
        node: String,
    },
    /// Message dropped lifecycle event (`$events/message_dropped`).
    MessageDropped {
        /// Originating client ID.
        client_id: String,
        /// Optional originating username.
        username: Option<String>,
        /// Message topic name.
        topic: String,
        /// Raw message payload bytes.
        payload: Vec<u8>,
        /// Message QoS level.
        qos: u8,
        /// Message retain flag.
        retain: bool,
        /// Drop reason string (e.g. `"no_subscribers"`).
        reason: String,
        /// Cluster node identifier.
        node: String,
    },
}

impl EmqxEvent {
    /// Return the MQTT topic or `$events/*` lifecycle topic matching this event.
    pub fn event_topic(&self) -> &str {
        match self {
            EmqxEvent::MessagePublish(ev) => &ev.topic,
            EmqxEvent::ClientConnected { .. } => EVENT_CLIENT_CONNECTED,
            EmqxEvent::ClientDisconnected { .. } => EVENT_CLIENT_DISCONNECTED,
            EmqxEvent::SessionSubscribed { .. } => EVENT_SESSION_SUBSCRIBED,
            EmqxEvent::SessionUnsubscribed { .. } => EVENT_SESSION_UNSUBSCRIBED,
            EmqxEvent::MessageDelivered { .. } => EVENT_MESSAGE_DELIVERED,
            EmqxEvent::MessageAcked { .. } => EVENT_MESSAGE_ACKED,
            EmqxEvent::MessageDropped { .. } => EVENT_MESSAGE_DROPPED,
        }
    }

    /// Build a SQL [`EvalContext`] populated with EMQX standard fields for this event.
    pub fn to_eval_context(&self, ts_ms: u64) -> EvalContext {
        match self {
            EmqxEvent::MessagePublish(ev) => build_rule_event_context(ev, ts_ms),
            EmqxEvent::ClientConnected { .. } | EmqxEvent::ClientDisconnected { .. } => {
                self.build_client_context(ts_ms)
            }
            EmqxEvent::SessionSubscribed { .. } | EmqxEvent::SessionUnsubscribed { .. } => {
                self.build_session_context(ts_ms)
            }
            EmqxEvent::MessageDelivered { .. }
            | EmqxEvent::MessageAcked { .. }
            | EmqxEvent::MessageDropped { .. } => self.build_message_context(ts_ms),
        }
    }

    fn build_client_context(&self, ts_ms: u64) -> EvalContext {
        match self {
            EmqxEvent::ClientConnected {
                client_id,
                username,
                peername,
                proto_name,
                proto_ver,
                keepalive,
                clean_start,
                node,
            } => {
                let mut f = base_event_fields("client.connected", client_id, username, node, ts_ms);
                insert_peer_fields(&mut f, peername);
                f.insert("proto_name".into(), Value::String(proto_name.clone()));
                f.insert("proto_ver".into(), Value::Number((*proto_ver).into()));
                f.insert("keepalive".into(), Value::Number((*keepalive).into()));
                f.insert("clean_start".into(), Value::Bool(*clean_start));
                f.insert("connected_at".into(), Value::Number(ts_ms.into()));
                EvalContext::new(EVENT_CLIENT_CONNECTED.into(), f)
            }
            EmqxEvent::ClientDisconnected {
                client_id,
                username,
                peername,
                reason,
                node,
            } => {
                let mut f =
                    base_event_fields("client.disconnected", client_id, username, node, ts_ms);
                insert_peer_fields(&mut f, peername);
                f.insert("reason".into(), Value::String(reason.clone()));
                f.insert("disconnected_at".into(), Value::Number(ts_ms.into()));
                EvalContext::new(EVENT_CLIENT_DISCONNECTED.into(), f)
            }
            _ => EvalContext::new(String::new(), Map::new()),
        }
    }

    fn build_session_context(&self, ts_ms: u64) -> EvalContext {
        match self {
            EmqxEvent::SessionSubscribed {
                client_id,
                username,
                topic,
                qos,
                node,
            } => {
                let mut f =
                    base_event_fields("session.subscribed", client_id, username, node, ts_ms);
                f.insert("topic".into(), Value::String(topic.clone()));
                f.insert("qos".into(), Value::Number((*qos).into()));
                EvalContext::new(topic.clone(), f)
            }
            EmqxEvent::SessionUnsubscribed {
                client_id,
                username,
                topic,
                node,
            } => {
                let mut f =
                    base_event_fields("session.unsubscribed", client_id, username, node, ts_ms);
                f.insert("topic".into(), Value::String(topic.clone()));
                EvalContext::new(topic.clone(), f)
            }
            _ => EvalContext::new(String::new(), Map::new()),
        }
    }

    fn build_message_context(&self, ts_ms: u64) -> EvalContext {
        match self {
            EmqxEvent::MessageDelivered {
                client_id,
                username,
                from_client_id,
                from_username,
                topic,
                payload,
                qos,
                retain,
                node,
            } => build_delivery_context(
                "message.delivered",
                DeliveryEventArgs {
                    client_id,
                    username,
                    from_client_id,
                    from_username,
                    topic,
                    payload,
                    qos: *qos,
                    retain: *retain,
                    node,
                    ts_ms,
                },
            ),
            EmqxEvent::MessageAcked {
                client_id,
                username,
                from_client_id,
                from_username,
                topic,
                payload,
                qos,
                retain,
                node,
            } => build_delivery_context(
                "message.acked",
                DeliveryEventArgs {
                    client_id,
                    username,
                    from_client_id,
                    from_username,
                    topic,
                    payload,
                    qos: *qos,
                    retain: *retain,
                    node,
                    ts_ms,
                },
            ),
            EmqxEvent::MessageDropped {
                client_id,
                username,
                topic,
                payload,
                qos,
                retain,
                reason,
                node,
            } => {
                let mut f = base_event_fields("message.dropped", client_id, username, node, ts_ms);
                f.insert("topic".into(), Value::String(topic.clone()));
                f.insert("qos".into(), Value::Number((*qos).into()));
                f.insert("retain".into(), Value::Bool(*retain));
                f.insert("reason".into(), Value::String(reason.clone()));
                f.insert("payload".into(), parse_payload_value(payload));
                EvalContext::new(topic.clone(), f)
            }
            _ => EvalContext::new(String::new(), Map::new()),
        }
    }
}

struct DeliveryEventArgs<'a> {
    client_id: &'a str,
    username: &'a Option<String>,
    from_client_id: &'a str,
    from_username: &'a Option<String>,
    topic: &'a str,
    payload: &'a [u8],
    qos: u8,
    retain: bool,
    node: &'a str,
    ts_ms: u64,
}

fn build_delivery_context(event_name: &str, a: DeliveryEventArgs<'_>) -> EvalContext {
    let mut f = base_event_fields(event_name, a.client_id, a.username, a.node, a.ts_ms);
    f.insert(
        "from_clientid".into(),
        Value::String(a.from_client_id.to_string()),
    );
    f.insert("from_username".into(), opt_str_value(a.from_username));
    f.insert("topic".into(), Value::String(a.topic.to_string()));
    f.insert("qos".into(), Value::Number(a.qos.into()));
    f.insert("retain".into(), Value::Bool(a.retain));
    f.insert("payload".into(), parse_payload_value(a.payload));
    EvalContext::new(a.topic.to_string(), f)
}

fn base_event_fields(
    event_name: &str,
    client_id: &str,
    username: &Option<String>,
    node: &str,
    ts_ms: u64,
) -> Map<String, Value> {
    let mut fields = Map::new();
    fields.insert("timestamp".into(), Value::Number(ts_ms.into()));
    fields.insert("event".into(), Value::String(event_name.into()));
    fields.insert("clientid".into(), Value::String(client_id.to_string()));
    fields.insert("username".into(), opt_str_value(username));
    fields.insert("node".into(), Value::String(node.to_string()));
    fields
}

fn insert_peer_fields(fields: &mut Map<String, Value>, peername: &str) {
    let peerhost = peername.split(':').next().unwrap_or(peername).to_string();
    fields.insert("peername".into(), Value::String(peername.to_string()));
    fields.insert("peerhost".into(), Value::String(peerhost));
}

fn opt_str_value(opt: &Option<String>) -> Value {
    opt.as_ref()
        .map(|s| Value::String(s.clone()))
        .unwrap_or(Value::Null)
}

pub(crate) fn parse_payload_value(bytes: &[u8]) -> Value {
    serde_json::from_slice::<Value>(bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(bytes).into_owned()))
}

pub(crate) fn build_rule_event_context(event: &RuleEvent, ts_ms: u64) -> EvalContext {
    let payload_val = parse_payload_value(&event.payload);
    let mut fields = Map::new();
    let mut logical_topic = event.topic.clone();

    fields.insert("topic".into(), Value::String(event.topic.clone()));
    fields.insert("clientid".into(), Value::String(event.client_id.clone()));
    fields.insert("username".into(), opt_str_value(&event.username));
    fields.insert("qos".into(), Value::Number(event.qos.into()));
    fields.insert("retain".into(), Value::Bool(event.retain));
    fields.insert("timestamp".into(), Value::Number(ts_ms.into()));
    fields.insert("payload".into(), payload_val.clone());

    if is_event_topic(&event.topic) {
        if let Value::Object(obj) = &payload_val {
            for (k, v) in obj {
                if k == "topic" {
                    if let Some(t) = v.as_str() {
                        logical_topic = t.to_string();
                    }
                }
                fields.insert(k.clone(), v.clone());
            }
        }
    }

    EvalContext::new(logical_topic, fields)
}
