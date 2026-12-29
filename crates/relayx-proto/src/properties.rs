//! MQTT 5.0 property identifiers, typed property containers, and primitive wire encoders.

use crate::types::MqttStr;
use bytes::{BufMut, Bytes, BytesMut};

/// MQTT 5.0 Property Identifiers (Specification Section 2.2.2.2).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyId {
    /// Payload Format Indicator (`0x01`, Byte).
    PayloadFormatIndicator = 0x01,
    /// Message Expiry Interval (`0x02`, Four Byte Integer).
    MessageExpiryInterval = 0x02,
    /// Content Type (`0x03`, UTF-8 String).
    ContentType = 0x03,
    /// Response Topic (`0x08`, UTF-8 String).
    ResponseTopic = 0x08,
    /// Correlation Data (`0x09`, Binary Data).
    CorrelationData = 0x09,
    /// Subscription Identifier (`0x0B`, Variable Byte Integer).
    SubscriptionIdentifier = 0x0B,
    /// Session Expiry Interval (`0x11`, Four Byte Integer).
    SessionExpiryInterval = 0x11,
    /// Assigned Client Identifier (`0x12`, UTF-8 String).
    AssignedClientIdentifier = 0x12,
    /// Server Keep Alive (`0x13`, Two Byte Integer).
    ServerKeepAlive = 0x13,
    /// Authentication Method (`0x15`, UTF-8 String).
    AuthenticationMethod = 0x15,
    /// Authentication Data (`0x16`, Binary Data).
    AuthenticationData = 0x16,
    /// Request Problem Information (`0x17`, Byte).
    RequestProblemInformation = 0x17,
    /// Will Delay Interval (`0x18`, Four Byte Integer).
    WillDelayInterval = 0x18,
    /// Request Response Information (`0x19`, Byte).
    RequestResponseInformation = 0x19,
    /// Response Information (`0x1A`, UTF-8 String).
    ResponseInformation = 0x1A,
    /// Server Reference (`0x1C`, UTF-8 String).
    ServerReference = 0x1C,
    /// Reason String (`0x1F`, UTF-8 String).
    ReasonString = 0x1F,
    /// Receive Maximum (`0x21`, Two Byte Integer).
    ReceiveMaximum = 0x21,
    /// Topic Alias Maximum (`0x22`, Two Byte Integer).
    TopicAliasMaximum = 0x22,
    /// Topic Alias (`0x23`, Two Byte Integer).
    TopicAlias = 0x23,
    /// Maximum QoS (`0x24`, Byte).
    MaximumQoS = 0x24,
    /// Retain Available (`0x25`, Byte).
    RetainAvailable = 0x25,
    /// User Property (`0x26`, UTF-8 String Pair).
    UserProperty = 0x26,
    /// Maximum Packet Size (`0x27`, Four Byte Integer).
    MaximumPacketSize = 0x27,
    /// Wildcard Subscription Available (`0x28`, Byte).
    WildcardSubscriptionAvailable = 0x28,
    /// Subscription Identifier Available (`0x29`, Byte).
    SubscriptionIdentifierAvailable = 0x29,
    /// Shared Subscription Available (`0x2A`, Byte).
    SharedSubscriptionAvailable = 0x2A,
}

/// Ordered list of MQTT 5.0 UTF-8 `(key, value)` User Properties.
pub type UserProperties = Vec<(MqttStr, MqttStr)>;

/// MQTT 5.0 properties carried on a `CONNECT` packet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectProperties {
    /// Requested session expiry interval in seconds (`0` = expire on disconnect).
    pub session_expiry_interval: Option<u32>,
    /// Client's Receive Maximum (max concurrent inbound QoS 1/2 publishes).
    pub receive_maximum: Option<u16>,
    /// Maximum packet size the client is willing to accept.
    pub maximum_packet_size: Option<u32>,
    /// Highest Topic Alias integer the client accepts from the server.
    pub topic_alias_maximum: Option<u16>,
    /// Whether the client requests `Response Information` in `CONNACK`.
    pub request_response_information: Option<bool>,
    /// Whether the server may send Reason String / User Properties on failures.
    pub request_problem_information: Option<bool>,
    /// Arbitrary UTF-8 key-value User Properties.
    pub user_properties: UserProperties,
    /// Enhanced authentication mechanism name (e.g. `"SCRAM-SHA-256"`).
    pub authentication_method: Option<MqttStr>,
    /// Initial enhanced authentication binary payload.
    pub authentication_data: Option<Bytes>,
}

/// MQTT 5.0 properties carried on a `CONNECT` Last Will message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WillProperties {
    /// Delay in seconds before publishing the Will message after abnormal disconnect.
    pub will_delay_interval: Option<u32>,
    /// Payload format indicator (`0` = unspecified bytes, `1` = UTF-8).
    pub payload_format_indicator: Option<u8>,
    /// Lifetime of the published Will message in seconds.
    pub message_expiry_interval: Option<u32>,
    /// MIME or application content type of the Will payload.
    pub content_type: Option<MqttStr>,
    /// Request/response reply topic for the Will message.
    pub response_topic: Option<MqttStr>,
    /// Binary correlation data for request/response workflows.
    pub correlation_data: Option<Bytes>,
    /// Arbitrary UTF-8 key-value User Properties.
    pub user_properties: UserProperties,
}

/// MQTT 5.0 properties carried on a `CONNACK` packet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnAckProperties {
    /// Server-overridden session expiry interval in seconds.
    pub session_expiry_interval: Option<u32>,
    /// Server's Receive Maximum for concurrent inbound QoS 1/2 publishes.
    pub receive_maximum: Option<u16>,
    /// Highest QoS level supported by the server (`0` or `1`; omitted means `2`).
    pub maximum_qos: Option<u8>,
    /// Whether the server supports retained messages.
    pub retain_available: Option<bool>,
    /// Maximum packet size accepted by the server.
    pub maximum_packet_size: Option<u32>,
    /// Server-assigned client identifier when the client connected with an empty ID.
    pub assigned_client_identifier: Option<MqttStr>,
    /// Highest Topic Alias accepted by the server from the client.
    pub topic_alias_maximum: Option<u16>,
    /// Human-readable diagnostic string accompanying the reason code.
    pub reason_string: Option<MqttStr>,
    /// Arbitrary UTF-8 key-value User Properties.
    pub user_properties: UserProperties,
    /// Whether wildcard subscriptions (`+`, `#`) are supported.
    pub wildcard_subscription_available: Option<bool>,
    /// Whether Subscription Identifiers are supported.
    pub subscription_identifier_available: Option<bool>,
    /// Whether Shared Subscriptions (`$share/...`) are supported.
    pub shared_subscription_available: Option<bool>,
    /// Server-assigned Keep Alive override in seconds.
    pub server_keep_alive: Option<u16>,
    /// Response Information string used to construct response topics.
    pub response_information: Option<MqttStr>,
    /// Alternative server address when returning `UseAnotherServer` or `ServerMoved`.
    pub server_reference: Option<MqttStr>,
    /// Enhanced authentication mechanism name echoed by the server.
    pub authentication_method: Option<MqttStr>,
    /// Final server authentication verifier bytes (e.g. SCRAM `v=...`).
    pub authentication_data: Option<Bytes>,
}

/// MQTT 5.0 properties carried on a `PUBLISH` packet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublishProperties {
    /// Payload format indicator (`0` = bytes, `1` = UTF-8).
    pub payload_format_indicator: Option<u8>,
    /// Remaining message lifetime in seconds.
    pub message_expiry_interval: Option<u32>,
    /// Numeric alias substituting for a previously registered topic name.
    pub topic_alias: Option<u16>,
    /// Response topic for request/response messaging.
    pub response_topic: Option<MqttStr>,
    /// Binary correlation identifier for request/response messaging.
    pub correlation_data: Option<Bytes>,
    /// Arbitrary UTF-8 key-value User Properties (also carries W3C `traceparent`).
    pub user_properties: UserProperties,
    /// Matching subscription identifiers attached on broker-to-client delivery.
    pub subscription_identifiers: Vec<u32>,
    /// MIME or application content type descriptor.
    pub content_type: Option<MqttStr>,
}

impl PublishProperties {
    /// Check the two-byte length prefixes of all UTF-8 and binary fields.
    pub fn validate_lengths(&self) -> Result<(), crate::codec::CodecError> {
        if let Some(topic) = &self.response_topic {
            mqtt_len(topic.len())?;
        }
        if let Some(data) = &self.correlation_data {
            mqtt_len(data.len())?;
        }
        if let Some(content_type) = &self.content_type {
            mqtt_len(content_type.len())?;
        }
        validate_user_properties(&self.user_properties)
    }

    /// Return `true` when no `PUBLISH` property field is populated.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.payload_format_indicator.is_none()
            && self.message_expiry_interval.is_none()
            && self.topic_alias.is_none()
            && self.response_topic.is_none()
            && self.correlation_data.is_none()
            && self.user_properties.is_empty()
            && self.subscription_identifiers.is_empty()
            && self.content_type.is_none()
    }
}

/// MQTT 5.0 properties carried on a `SUBSCRIBE` packet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscribeProperties {
    /// Non-zero subscription identifier echoed on matching outbound deliveries.
    pub subscription_identifier: Option<u32>,
    /// Arbitrary UTF-8 key-value User Properties.
    pub user_properties: UserProperties,
}

/// MQTT 5.0 properties carried on an `UNSUBSCRIBE` packet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnsubscribeProperties {
    /// Arbitrary UTF-8 key-value User Properties.
    pub user_properties: UserProperties,
}

/// MQTT 5.0 properties carried on `PUBACK`, `PUBREC`, `PUBREL`, `PUBCOMP`, `SUBACK`, and `UNSUBACK`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AckProperties {
    /// Optional human-readable diagnostic string.
    pub reason_string: Option<MqttStr>,
    /// Arbitrary UTF-8 key-value User Properties.
    pub user_properties: UserProperties,
}

impl AckProperties {
    /// Return `true` when neither `reason_string` nor `user_properties` is set.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.reason_string.is_none() && self.user_properties.is_empty()
    }
}

/// MQTT 5.0 properties carried on a `DISCONNECT` packet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisconnectProperties {
    /// Updated session expiry interval in seconds.
    pub session_expiry_interval: Option<u32>,
    /// Optional human-readable diagnostic string.
    pub reason_string: Option<MqttStr>,
    /// Arbitrary UTF-8 key-value User Properties.
    pub user_properties: UserProperties,
    /// Alternative server address when disconnecting with redirection.
    pub server_reference: Option<MqttStr>,
}

impl DisconnectProperties {
    /// Return `true` when no `DISCONNECT` property field is populated.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.session_expiry_interval.is_none()
            && self.reason_string.is_none()
            && self.user_properties.is_empty()
            && self.server_reference.is_none()
    }
}

/// MQTT 5.0 properties carried on an `AUTH` packet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthProperties {
    /// Authentication mechanism name (must match `CONNECT` when continuing).
    pub authentication_method: Option<MqttStr>,
    /// Mechanism-specific challenge or response bytes.
    pub authentication_data: Option<Bytes>,
    /// Optional human-readable diagnostic string.
    pub reason_string: Option<MqttStr>,
    /// Arbitrary UTF-8 key-value User Properties.
    pub user_properties: UserProperties,
}

/// Encode an MQTT Variable Byte Integer (1..=4 bytes) into `dst`.
#[inline]
pub fn write_varint(mut value: usize, dst: &mut BytesMut) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value > 0 {
            byte |= 0x80;
        }
        dst.put_u8(byte);
        if value == 0 {
            break;
        }
    }
}

/// Return the encoded byte length (`1..=4`) of an MQTT Variable Byte Integer.
#[inline]
pub const fn varint_len(value: usize) -> usize {
    if value < 128 {
        1
    } else if value < 16_384 {
        2
    } else if value < 2_097_152 {
        3
    } else {
        4
    }
}

pub(crate) fn mqtt_len(len: usize) -> Result<u16, crate::codec::CodecError> {
    u16::try_from(len).map_err(|_| crate::codec::CodecError::PacketTooLarge(len))
}

pub(crate) fn validate_user_properties(
    props: &UserProperties,
) -> Result<(), crate::codec::CodecError> {
    for (key, value) in props {
        mqtt_len(key.len())?;
        mqtt_len(value.len())?;
    }
    Ok(())
}

/// Encode a 2-byte big-endian length-prefixed UTF-8 string into `dst`.
#[inline]
pub fn write_mqtt_str(s: &str, dst: &mut BytesMut) {
    write_mqtt_bytes(s.as_bytes(), dst);
}

/// Encode a 2-byte big-endian length-prefixed binary slice into `dst`.
#[inline]
pub fn write_mqtt_bytes(b: &[u8], dst: &mut BytesMut) {
    dst.put_u16(mqtt_len(b.len()).expect("MQTT binary field exceeds 65535 bytes"));
    dst.put_slice(b);
}
