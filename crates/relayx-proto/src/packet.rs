//! MQTT control packet payload structures covering MQTT 3.1, 3.1.1, and 5.0.

use crate::properties::{
    AckProperties, AuthProperties, ConnAckProperties, ConnectProperties, DisconnectProperties,
    PublishProperties, SubscribeProperties, UnsubscribeProperties, WillProperties,
};
use crate::types::{MqttStr, ProtocolVersion, QoS, ReasonCode, SubOptions};
use bytes::Bytes;

/// Will message attached to a `CONNECT` packet and published on abnormal disconnect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WillMessage {
    /// Target topic name for the Last Will message.
    pub topic: MqttStr,
    /// Binary payload of the Last Will message.
    pub payload: Bytes,
    /// Delivery QoS level for the Last Will message.
    pub qos: QoS,
    /// Whether the broker retains the Last Will message.
    pub retain: bool,
    /// Optional MQTT 5.0 Will properties (e.g. `will_delay_interval`).
    pub properties: Option<WillProperties>,
}

/// MQTT `CONNECT` control packet sent by a client to initiate a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectPacket {
    /// Negotiated MQTT protocol version (`V31`, `V311`, or `V5`).
    pub protocol_version: ProtocolVersion,
    /// Clean Session (V3.1.1) or Clean Start (V5.0) flag.
    pub clean_start: bool,
    /// Keep-alive interval in seconds (`0` disables keep-alive monitoring).
    pub keep_alive: u16,
    /// Client identifier (empty string triggers server assignment in V5.0).
    pub client_id: MqttStr,
    /// Optional UTF-8 authentication username.
    pub username: Option<MqttStr>,
    /// Optional binary authentication password.
    pub password: Option<Bytes>,
    /// Optional boxed Last Will and Testament message.
    pub will: Option<Box<WillMessage>>,
    /// Optional MQTT 5.0 `CONNECT` properties.
    pub properties: Option<Box<ConnectProperties>>,
}

/// MQTT `CONNACK` control packet sent by the broker in reply to `CONNECT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnAckPacket {
    /// Whether the broker resumed an existing persistent session.
    pub session_present: bool,
    /// Connection acceptance or refusal reason code.
    pub reason_code: ReasonCode,
    /// Optional MQTT 5.0 `CONNACK` properties.
    pub properties: Option<Box<ConnAckProperties>>,
}

/// MQTT `PUBLISH` control packet carrying an application message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishPacket {
    /// Duplicate delivery indicator (valid only for QoS 1 / QoS 2).
    pub dup: bool,
    /// Delivery Quality of Service level.
    pub qos: QoS,
    /// Retain flag requesting broker retention for future subscribers.
    pub retain: bool,
    /// UTF-8 MQTT topic name (may be empty in V5.0 when a Topic Alias is used).
    pub topic: MqttStr,
    /// Non-zero packet identifier present for QoS 1 and QoS 2 publishes.
    pub packet_id: Option<u16>,
    /// Zero-copy binary message payload.
    pub payload: Bytes,
    /// Optional MQTT 5.0 `PUBLISH` properties.
    pub properties: Option<Box<PublishProperties>>,
}

/// MQTT `PUBACK` control packet acknowledging a QoS 1 `PUBLISH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubAckPacket {
    /// Identifier of the acknowledged `PUBLISH` packet.
    pub packet_id: u16,
    /// MQTT 5.0 acknowledgment reason code (`Success` in V3.1.1).
    pub reason_code: ReasonCode,
    /// Optional MQTT 5.0 acknowledgment properties.
    pub properties: Option<Box<AckProperties>>,
}

/// MQTT `PUBREC` control packet (step 2 of QoS 2 delivery handshake).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubRecPacket {
    /// Identifier of the received QoS 2 `PUBLISH` packet.
    pub packet_id: u16,
    /// MQTT 5.0 reason code (`Success` in V3.1.1).
    pub reason_code: ReasonCode,
    /// Optional MQTT 5.0 acknowledgment properties.
    pub properties: Option<Box<AckProperties>>,
}

/// MQTT `PUBREL` control packet (step 3 of QoS 2 delivery handshake).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubRelPacket {
    /// Identifier of the released QoS 2 packet.
    pub packet_id: u16,
    /// MQTT 5.0 reason code (`Success` in V3.1.1).
    pub reason_code: ReasonCode,
    /// Optional MQTT 5.0 acknowledgment properties.
    pub properties: Option<Box<AckProperties>>,
}

/// MQTT `PUBCOMP` control packet (step 4 / completion of QoS 2 delivery handshake).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubCompPacket {
    /// Identifier of the completed QoS 2 packet.
    pub packet_id: u16,
    /// MQTT 5.0 reason code (`Success` in V3.1.1).
    pub reason_code: ReasonCode,
    /// Optional MQTT 5.0 acknowledgment properties.
    pub properties: Option<Box<AckProperties>>,
}

/// MQTT `SUBSCRIBE` control packet registering one or more topic filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscribePacket {
    /// Non-zero packet identifier echoed in `SUBACK`.
    pub packet_id: u16,
    /// Ordered list of `(topic_filter, subscription_options)` entries.
    pub filters: Vec<(MqttStr, SubOptions)>,
    /// Optional MQTT 5.0 `SUBSCRIBE` properties.
    pub properties: Option<Box<SubscribeProperties>>,
}

/// MQTT `SUBACK` control packet reporting per-filter subscription outcomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubAckPacket {
    /// Identifier of the acknowledged `SUBSCRIBE` packet.
    pub packet_id: u16,
    /// One reason/return code per requested topic filter.
    pub return_codes: Vec<ReasonCode>,
    /// Optional MQTT 5.0 acknowledgment properties.
    pub properties: Option<Box<AckProperties>>,
}

/// MQTT `UNSUBSCRIBE` control packet removing one or more topic filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsubscribePacket {
    /// Non-zero packet identifier echoed in `UNSUBACK`.
    pub packet_id: u16,
    /// Topic filters to unsubscribe.
    pub filters: Vec<MqttStr>,
    /// Optional MQTT 5.0 `UNSUBSCRIBE` properties.
    pub properties: Option<Box<UnsubscribeProperties>>,
}

/// MQTT `UNSUBACK` control packet acknowledging an `UNSUBSCRIBE` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsubAckPacket {
    /// Identifier of the acknowledged `UNSUBSCRIBE` packet.
    pub packet_id: u16,
    /// Per-filter MQTT 5.0 reason codes (empty in V3.1.1).
    pub reason_codes: Vec<ReasonCode>,
    /// Optional MQTT 5.0 acknowledgment properties.
    pub properties: Option<Box<AckProperties>>,
}

/// MQTT `DISCONNECT` control packet terminating a connection cleanly or with an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisconnectPacket {
    /// MQTT 5.0 disconnect reason code (`Success` in V3.1.1).
    pub reason_code: ReasonCode,
    /// Optional MQTT 5.0 `DISCONNECT` properties.
    pub properties: Option<Box<DisconnectProperties>>,
}

/// MQTT 5.0 `AUTH` control packet used for multi-step Enhanced Authentication and re-authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPacket {
    /// Authentication step reason code (`Success`, `ContinueAuthentication`, or `ReAuthenticate`).
    pub reason_code: ReasonCode,
    /// Optional MQTT 5.0 `AUTH` properties.
    pub properties: Option<Box<AuthProperties>>,
}

/// Unified MQTT Control Packet enum covering MQTT 3.1, 3.1.1, and 5.0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    /// Client connection initiation (`CONNECT`).
    Connect(ConnectPacket),
    /// Server connection acknowledgment (`CONNACK`).
    ConnAck(ConnAckPacket),
    /// Application message publication (`PUBLISH`).
    Publish(PublishPacket),
    /// QoS 1 publication acknowledgment (`PUBACK`).
    PubAck(PubAckPacket),
    /// QoS 2 publication received (`PUBREC`).
    PubRec(PubRecPacket),
    /// QoS 2 publication release (`PUBREL`).
    PubRel(PubRelPacket),
    /// QoS 2 publication complete (`PUBCOMP`).
    PubComp(PubCompPacket),
    /// Client subscription request (`SUBSCRIBE`).
    Subscribe(SubscribePacket),
    /// Server subscription acknowledgment (`SUBACK`).
    SubAck(SubAckPacket),
    /// Client unsubscription request (`UNSUBSCRIBE`).
    Unsubscribe(UnsubscribePacket),
    /// Server unsubscription acknowledgment (`UNSUBACK`).
    UnsubAck(UnsubAckPacket),
    /// Keep-alive ping request (`PINGREQ`).
    PingReq,
    /// Keep-alive ping response (`PINGRESP`).
    PingResp,
    /// Connection termination (`DISCONNECT`).
    Disconnect(DisconnectPacket),
    /// MQTT 5.0 enhanced authentication exchange (`AUTH`).
    Auth(AuthPacket),
}
