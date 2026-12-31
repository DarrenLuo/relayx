//! Core MQTT primitive types: zero-copy [`MqttStr`], [`ProtocolVersion`], [`QoS`],
//! [`PacketType`], [`ReasonCode`], and [`SubOptions`].

use bytes::Bytes;
use std::borrow::Borrow;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;

/// Zero-copy UTF-8 validated string backed by `bytes::Bytes`.
///
/// Cloning is O(1) (atomic refcount bump), and `Borrow<str>` enables zero-allocation
/// lookups in hash maps keyed by `MqttStr`.
#[derive(Clone, Eq)]
pub struct MqttStr(Bytes);

impl MqttStr {
    /// Validate UTF-8 and wrap `bytes` without copying.
    #[inline]
    pub fn from_bytes(bytes: Bytes) -> Result<Self, std::str::Utf8Error> {
        std::str::from_utf8(&bytes)?;
        Ok(Self(bytes))
    }

    /// Wrap a `'static` string slice without allocation.
    #[inline]
    pub fn from_static(s: &'static str) -> Self {
        Self(Bytes::from_static(s.as_bytes()))
    }

    /// Construct an `MqttStr` without re-validating UTF-8.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that `bytes` contains valid UTF-8. Violating this
    /// invariant causes undefined behavior when [`Self::as_str`] is called.
    #[inline]
    pub unsafe fn from_utf8_unchecked(bytes: Bytes) -> Self {
        debug_assert!(std::str::from_utf8(&bytes).is_ok());
        Self(bytes)
    }

    /// Detach a long-lived key from a potentially much larger receive buffer.
    pub fn to_compact(&self) -> Self {
        Self(if self.is_empty() {
            Bytes::new()
        } else {
            Bytes::copy_from_slice(&self.0)
        })
    }

    /// Consume this string and detach it from its backing buffer.
    pub fn into_compact(self) -> Self {
        self.to_compact()
    }

    /// Borrow the underlying UTF-8 string slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        // SAFETY: all constructors either validate UTF-8 or require the caller of
        // `unsafe fn from_utf8_unchecked` to uphold the UTF-8 invariant.
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }

    /// Borrow the raw UTF-8 bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume `self` and return the underlying [`Bytes`] buffer.
    #[inline]
    pub fn into_bytes(self) -> Bytes {
        self.0
    }

    /// Return `true` if the string has length zero.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Return the byte length of the UTF-8 string.
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl Default for MqttStr {
    #[inline]
    fn default() -> Self {
        Self(Bytes::new())
    }
}

impl Deref for MqttStr {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for MqttStr {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for MqttStr {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Borrow<str> for MqttStr {
    #[inline]
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for MqttStr {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl PartialEq<str> for MqttStr {
    #[inline]
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for MqttStr {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl Hash for MqttStr {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl fmt::Debug for MqttStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for MqttStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.as_str(), f)
    }
}

impl From<String> for MqttStr {
    #[inline]
    fn from(s: String) -> Self {
        Self(Bytes::from(s.into_bytes()))
    }
}

impl From<&str> for MqttStr {
    #[inline]
    fn from(s: &str) -> Self {
        Self(Bytes::copy_from_slice(s.as_bytes()))
    }
}

/// MQTT protocol versions supported by EMQX (`emqx_mqtt.hrl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ProtocolVersion {
    /// MQTT 3.1 (`MQIsdp`, level 3).
    V31 = 3,
    /// MQTT 3.1.1 (`MQTT`, level 4).
    V311 = 4,
    /// MQTT 5.0 (`MQTT`, level 5).
    V5 = 5,
}

impl ProtocolVersion {
    /// Return `true` if this version is MQTT 5.0.
    #[inline]
    pub fn is_v5(self) -> bool {
        matches!(self, ProtocolVersion::V5)
    }

    /// Resolve a [`ProtocolVersion`] from the `CONNECT` protocol name and level byte.
    #[inline]
    pub fn from_name_and_level(name: &str, level: u8) -> Option<Self> {
        match (name, level) {
            ("MQIsdp", 3) => Some(ProtocolVersion::V31),
            ("MQTT", 4) => Some(ProtocolVersion::V311),
            ("MQTT", 5) => Some(ProtocolVersion::V5),
            _ => None,
        }
    }
}

/// MQTT Quality of Service level (`?QOS_0`, `?QOS_1`, `?QOS_2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum QoS {
    /// QoS 0: at most once delivery (fire and forget).
    #[default]
    AtMostOnce = 0,
    /// QoS 1: at least once delivery (`PUBACK` acknowledged).
    AtLeastOnce = 1,
    /// QoS 2: exactly once delivery (`PUBREC` / `PUBREL` / `PUBCOMP`).
    ExactlyOnce = 2,
}

impl QoS {
    /// Parse a wire QoS integer (`0`, `1`, or `2`).
    #[inline]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(QoS::AtMostOnce),
            1 => Some(QoS::AtLeastOnce),
            2 => Some(QoS::ExactlyOnce),
            _ => None,
        }
    }

    /// Return the numeric wire representation (`0`, `1`, or `2`).
    #[inline]
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Return the lower of `self` and `other` (used when downgrading publish QoS to subscription QoS).
    #[inline]
    pub fn min_qos(self, other: QoS) -> QoS {
        if self <= other {
            self
        } else {
            other
        }
    }
}

/// MQTT Control Packet Types (`emqx_mqtt.hrl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    /// `CONNECT` (1).
    Connect = 1,
    /// `CONNACK` (2).
    ConnAck = 2,
    /// `PUBLISH` (3).
    Publish = 3,
    /// `PUBACK` (4).
    PubAck = 4,
    /// `PUBREC` (5).
    PubRec = 5,
    /// `PUBREL` (6).
    PubRel = 6,
    /// `PUBCOMP` (7).
    PubComp = 7,
    /// `SUBSCRIBE` (8).
    Subscribe = 8,
    /// `SUBACK` (9).
    SubAck = 9,
    /// `UNSUBSCRIBE` (10).
    Unsubscribe = 10,
    /// `UNSUBACK` (11).
    UnsubAck = 11,
    /// `PINGREQ` (12).
    PingReq = 12,
    /// `PINGRESP` (13).
    PingResp = 13,
    /// `DISCONNECT` (14).
    Disconnect = 14,
    /// `AUTH` (15, MQTT 5.0 only).
    Auth = 15,
}

impl PacketType {
    /// Decode a 4-bit control packet type code (`1..=15`).
    #[inline]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Connect),
            2 => Some(Self::ConnAck),
            3 => Some(Self::Publish),
            4 => Some(Self::PubAck),
            5 => Some(Self::PubRec),
            6 => Some(Self::PubRel),
            7 => Some(Self::PubComp),
            8 => Some(Self::Subscribe),
            9 => Some(Self::SubAck),
            10 => Some(Self::Unsubscribe),
            11 => Some(Self::UnsubAck),
            12 => Some(Self::PingReq),
            13 => Some(Self::PingResp),
            14 => Some(Self::Disconnect),
            15 => Some(Self::Auth),
            _ => None,
        }
    }
}

/// MQTT 5.0 Reason Codes (also maps V3.1.1 return codes cleanly).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReasonCode {
    /// `0x00`: Success / Normal disconnection / Granted QoS 0.
    Success = 0x00,
    /// `0x01`: Granted QoS 1.
    GrantedQoS1 = 0x01,
    /// `0x02`: Granted QoS 2.
    GrantedQoS2 = 0x02,
    /// `0x04`: Disconnect with Will Message.
    DisconnectWithWillMessage = 0x04,
    /// `0x10`: No matching subscribers.
    NoMatchingSubscribers = 0x10,
    /// `0x11`: No subscription existed.
    NoSubscriptionExisted = 0x11,
    /// `0x18`: Continue authentication.
    ContinueAuthentication = 0x18,
    /// `0x19`: Re-authenticate.
    ReAuthenticate = 0x19,
    /// `0x80`: Unspecified error.
    UnspecifiedError = 0x80,
    /// `0x81`: Malformed Packet.
    MalformedPacket = 0x81,
    /// `0x82`: Protocol Error.
    ProtocolError = 0x82,
    /// `0x83`: Implementation specific error.
    ImplementationSpecificError = 0x83,
    /// `0x84`: Unsupported Protocol Version.
    UnsupportedProtocolVersion = 0x84,
    /// `0x85`: Client Identifier not valid.
    ClientIdentifierNotValid = 0x85,
    /// `0x86`: Bad User Name or Password.
    BadUserNameOrPassword = 0x86,
    /// `0x87`: Not authorized.
    NotAuthorized = 0x87,
    /// `0x88`: Server unavailable.
    ServerUnavailable = 0x88,
    /// `0x89`: Server busy.
    ServerBusy = 0x89,
    /// `0x8A`: Banned.
    Banned = 0x8A,
    /// `0x8B`: Server shutting down.
    ServerShuttingDown = 0x8B,
    /// `0x8C`: Bad authentication method.
    BadAuthenticationMethod = 0x8C,
    /// `0x8D`: Keep Alive timeout.
    KeepAliveTimeout = 0x8D,
    /// `0x8E`: Session taken over.
    SessionTakenOver = 0x8E,
    /// `0x8F`: Topic Filter invalid.
    TopicFilterInvalid = 0x8F,
    /// `0x90`: Topic Name invalid.
    TopicNameInvalid = 0x90,
    /// `0x91`: Packet Identifier in use.
    PacketIdentifierInUse = 0x91,
    /// `0x92`: Packet Identifier not found.
    PacketIdentifierNotFound = 0x92,
    /// `0x93`: Receive Maximum exceeded.
    ReceiveMaximumExceeded = 0x93,
    /// `0x94`: Topic Alias invalid.
    TopicAliasInvalid = 0x94,
    /// `0x95`: Packet too large.
    PacketTooLarge = 0x95,
    /// `0x96`: Message rate too high.
    MessageRateTooHigh = 0x96,
    /// `0x97`: Quota exceeded.
    QuotaExceeded = 0x97,
    /// `0x98`: Administrative action.
    AdministrativeAction = 0x98,
    /// `0x99`: Payload format invalid.
    PayloadFormatInvalid = 0x99,
    /// `0x9A`: Retain not supported.
    RetainNotSupported = 0x9A,
    /// `0x9B`: QoS not supported.
    QoSNotSupported = 0x9B,
    /// `0x9C`: Use another server.
    UseAnotherServer = 0x9C,
    /// `0x9D`: Server moved.
    ServerMoved = 0x9D,
    /// `0x9E`: Shared Subscriptions not supported.
    SharedSubscriptionsNotSupported = 0x9E,
    /// `0x9F`: Connection rate exceeded.
    ConnectionRateExceeded = 0x9F,
    /// `0xA0`: Maximum connect time.
    MaximumConnectTime = 0xA0,
    /// `0xA1`: Subscription Identifiers not supported.
    SubscriptionIdentifiersNotSupported = 0xA1,
    /// `0xA2`: Wildcard Subscriptions not supported.
    WildcardSubscriptionsNotSupported = 0xA2,
}

impl ReasonCode {
    /// Return the MQTT 5.0 wire byte representation of this reason code.
    #[inline]
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode an MQTT 5.0 wire byte into a [`ReasonCode`].
    #[inline]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::Success),
            0x01 => Some(Self::GrantedQoS1),
            0x02 => Some(Self::GrantedQoS2),
            0x04 => Some(Self::DisconnectWithWillMessage),
            0x10 => Some(Self::NoMatchingSubscribers),
            0x11 => Some(Self::NoSubscriptionExisted),
            0x18 => Some(Self::ContinueAuthentication),
            0x19 => Some(Self::ReAuthenticate),
            0x80 => Some(Self::UnspecifiedError),
            0x81 => Some(Self::MalformedPacket),
            0x82 => Some(Self::ProtocolError),
            0x83 => Some(Self::ImplementationSpecificError),
            0x84 => Some(Self::UnsupportedProtocolVersion),
            0x85 => Some(Self::ClientIdentifierNotValid),
            0x86 => Some(Self::BadUserNameOrPassword),
            0x87 => Some(Self::NotAuthorized),
            0x88 => Some(Self::ServerUnavailable),
            0x89 => Some(Self::ServerBusy),
            0x8A => Some(Self::Banned),
            0x8B => Some(Self::ServerShuttingDown),
            0x8C => Some(Self::BadAuthenticationMethod),
            0x8D => Some(Self::KeepAliveTimeout),
            0x8E => Some(Self::SessionTakenOver),
            0x8F => Some(Self::TopicFilterInvalid),
            0x90 => Some(Self::TopicNameInvalid),
            0x91 => Some(Self::PacketIdentifierInUse),
            0x92 => Some(Self::PacketIdentifierNotFound),
            0x93 => Some(Self::ReceiveMaximumExceeded),
            0x94 => Some(Self::TopicAliasInvalid),
            0x95 => Some(Self::PacketTooLarge),
            0x96 => Some(Self::MessageRateTooHigh),
            0x97 => Some(Self::QuotaExceeded),
            0x98 => Some(Self::AdministrativeAction),
            0x99 => Some(Self::PayloadFormatInvalid),
            0x9A => Some(Self::RetainNotSupported),
            0x9B => Some(Self::QoSNotSupported),
            0x9C => Some(Self::UseAnotherServer),
            0x9D => Some(Self::ServerMoved),
            0x9E => Some(Self::SharedSubscriptionsNotSupported),
            0x9F => Some(Self::ConnectionRateExceeded),
            0xA0 => Some(Self::MaximumConnectTime),
            0xA1 => Some(Self::SubscriptionIdentifiersNotSupported),
            0xA2 => Some(Self::WildcardSubscriptionsNotSupported),
            _ => None,
        }
    }

    /// Map a granted [`QoS`] level to its `SUBACK` [`ReasonCode`].
    #[inline]
    pub fn from_qos(qos: QoS) -> Self {
        match qos {
            QoS::AtMostOnce => Self::Success,
            QoS::AtLeastOnce => Self::GrantedQoS1,
            QoS::ExactlyOnce => Self::GrantedQoS2,
        }
    }

    /// Map MQTT 5.0 `CONNACK` reason codes to MQTT 3.1.1 connect return codes.
    #[inline]
    pub fn to_v3_connack_code(self) -> u8 {
        match self {
            Self::Success => 0x00,
            Self::UnsupportedProtocolVersion => 0x01,
            Self::ClientIdentifierNotValid => 0x02,
            Self::ServerUnavailable | Self::ServerBusy | Self::ServerShuttingDown => 0x03,
            Self::BadUserNameOrPassword => 0x04,
            Self::NotAuthorized | Self::Banned => 0x05,
            _ => 0x03,
        }
    }

    /// Map an MQTT 3.1.1 `CONNACK` return code byte to an MQTT 5.0 [`ReasonCode`].
    #[inline]
    pub fn from_v3_connack_code(v: u8) -> Self {
        match v {
            0x00 => Self::Success,
            0x01 => Self::UnsupportedProtocolVersion,
            0x02 => Self::ClientIdentifierNotValid,
            0x03 => Self::ServerUnavailable,
            0x04 => Self::BadUserNameOrPassword,
            0x05 => Self::NotAuthorized,
            _ => Self::UnspecifiedError,
        }
    }
}

/// MQTT 5.0 Subscription Options (`?DEFAULT_SUBOPTS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SubOptions {
    /// Maximum granted Quality of Service level.
    pub qos: QoS,
    /// Do not forward messages published by the same client (`No Local`).
    pub no_local: bool,
    /// Preserve the original `RETAIN` flag when forwarding (`Retain As Published`).
    pub retain_as_published: bool,
    /// `0` = send on subscribe, `1` = send only if new subscription, `2` = do not send retained.
    pub retain_handling: u8,
    /// Optional MQTT 5.0 Subscription Identifier attached to matching deliveries.
    pub sub_id: Option<u32>,
}

impl SubOptions {
    /// Decode the 1-byte subscription options bitfield for MQTT 3.1.1 or 5.0.
    #[inline]
    pub fn from_byte(byte: u8, is_v5: bool) -> Result<Self, u8> {
        let qos = QoS::from_u8(byte & 0x03).ok_or(byte)?;
        if is_v5 {
            if byte & 0xC0 != 0 {
                return Err(byte);
            }
            let retain_handling = (byte >> 4) & 0x03;
            if retain_handling > 2 {
                return Err(byte);
            }
            Ok(Self {
                qos,
                no_local: (byte & 0x04) != 0,
                retain_as_published: (byte & 0x08) != 0,
                retain_handling,
                sub_id: None,
            })
        } else {
            if byte & 0xFC != 0 {
                return Err(byte);
            }
            Ok(Self {
                qos,
                no_local: false,
                retain_as_published: false,
                retain_handling: 0,
                sub_id: None,
            })
        }
    }

    /// Encode this subscription options struct into its 1-byte wire representation.
    #[inline]
    pub fn to_byte(self, is_v5: bool) -> u8 {
        if is_v5 {
            self.qos.as_u8()
                | ((self.no_local as u8) << 2)
                | ((self.retain_as_published as u8) << 3)
                | ((self.retain_handling & 0x03) << 4)
        } else {
            self.qos.as_u8()
        }
    }
}

#[test]
fn compact_detaches_frame_slice() {
    let buf = Bytes::from(vec![b'x'; 65536]);
    let key = MqttStr::from_bytes(buf.slice(3..6)).unwrap();
    for copy in [key.to_compact(), key.clone().into_compact()] {
        assert_eq!(copy, key);
        assert_ne!(copy.as_bytes().as_ptr(), key.as_bytes().as_ptr());
    }
    assert!(MqttStr::default().into_compact().is_empty());
}
