//! MQTT-SN v1.2 wire protocol types, flags, and control packets.

use crate::bridge::GatewayError;
use bytes::Bytes;
use relayx_proto::QoS;

/// MQTT-SN v1.2 protocol identifier byte.
pub const MQTTSN_PROTOCOL_ID: u8 = 0x01;

/// MQTT-SN v1.2 Return Codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReturnCode {
    /// Request accepted (`0x00`).
    Accepted = 0x00,
    /// Rejected due to gateway congestion (`0x01`).
    RejectedCongestion = 0x01,
    /// Rejected because the topic ID is invalid or unregistered (`0x02`).
    RejectedInvalidTopicId = 0x02,
    /// Rejected because the requested operation or version is unsupported (`0x03`).
    RejectedNotSupported = 0x03,
}

impl ReturnCode {
    /// Decode a wire return code byte.
    pub fn from_u8(v: u8) -> Self {
        match v {
            0x00 => Self::Accepted,
            0x01 => Self::RejectedCongestion,
            0x02 => Self::RejectedInvalidTopicId,
            _ => Self::RejectedNotSupported,
        }
    }
}

/// MQTT-SN Topic ID type (bits 1..0 of Flags byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TopicIdType {
    /// Dynamically registered 16-bit normal topic ID (`0b00`).
    Normal = 0x00,
    /// Pre-defined static 16-bit topic ID (`0b01`).
    Predefined = 0x01,
    /// Two-character short topic name (`0b10`).
    Short = 0x02,
}

impl TopicIdType {
    /// Decode the 2-bit topic ID type field from a flags byte.
    pub fn from_u8(v: u8) -> Result<Self, GatewayError> {
        match v & 0x03 {
            0x00 => Ok(Self::Normal),
            0x01 => Ok(Self::Predefined),
            0x02 => Ok(Self::Short),
            other => Err(GatewayError::Protocol(format!(
                "reserved MQTT-SN topic id type {}",
                other
            ))),
        }
    }
}

/// MQTT-SN QoS level including QoS -1 (`0b11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MqttSnQoS {
    /// At most once delivery (`0b00`).
    QoS0,
    /// At least once delivery (`0b01`).
    QoS1,
    /// Exactly once delivery (`0b10`).
    QoS2,
    /// Fire-and-forget connectionless publish without prior `CONNECT` (`0b11`).
    QoSNeg1,
}

impl MqttSnQoS {
    /// Decode the 2-bit QoS field from an MQTT-SN flags byte.
    pub fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::QoS0,
            1 => Self::QoS1,
            2 => Self::QoS2,
            _ => Self::QoSNeg1,
        }
    }

    /// Encode this QoS level into its 2-bit wire representation.
    pub fn to_bits(self) -> u8 {
        match self {
            Self::QoS0 => 0,
            Self::QoS1 => 1,
            Self::QoS2 => 2,
            Self::QoSNeg1 => 3,
        }
    }

    /// Map MQTT-SN QoS into standard MQTT [`QoS`].
    pub fn to_mqtt_qos(self) -> QoS {
        match self {
            Self::QoS0 | Self::QoSNeg1 => QoS::AtMostOnce,
            Self::QoS1 => QoS::AtLeastOnce,
            Self::QoS2 => QoS::ExactlyOnce,
        }
    }

    /// Map standard MQTT [`QoS`] into MQTT-SN QoS.
    pub fn from_mqtt_qos(qos: QoS) -> Self {
        match qos {
            QoS::AtMostOnce => Self::QoS0,
            QoS::AtLeastOnce => Self::QoS1,
            QoS::ExactlyOnce => Self::QoS2,
        }
    }
}

/// Parsed MQTT-SN Flags byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MqttSnFlags {
    /// Duplicate delivery flag (`bit 7`).
    pub dup: bool,
    /// Quality of service (`bits 6..5`).
    pub qos: MqttSnQoS,
    /// Retain flag (`bit 4`).
    pub retain: bool,
    /// Will message prompt flag (`bit 3`).
    pub will: bool,
    /// Clean session flag (`bit 2`).
    pub clean_session: bool,
    /// Topic identifier encoding (`bits 1..0`).
    pub topic_id_type: TopicIdType,
}

impl Default for MqttSnFlags {
    fn default() -> Self {
        Self {
            dup: false,
            qos: MqttSnQoS::QoS0,
            retain: false,
            will: false,
            clean_session: false,
            topic_id_type: TopicIdType::Normal,
        }
    }
}

impl MqttSnFlags {
    /// Decode an MQTT-SN wire flags byte.
    pub fn decode(b: u8) -> Result<Self, GatewayError> {
        Ok(Self {
            dup: (b & 0x80) != 0,
            qos: MqttSnQoS::from_bits((b >> 5) & 0x03),
            retain: (b & 0x10) != 0,
            will: (b & 0x08) != 0,
            clean_session: (b & 0x04) != 0,
            topic_id_type: TopicIdType::from_u8(b & 0x03)?,
        })
    }

    /// Encode flags into a single MQTT-SN wire byte.
    pub fn encode(self) -> u8 {
        ((self.dup as u8) << 7)
            | ((self.qos.to_bits() & 0x03) << 5)
            | ((self.retain as u8) << 4)
            | ((self.will as u8) << 3)
            | ((self.clean_session as u8) << 2)
            | (self.topic_id_type as u8 & 0x03)
    }
}

/// Subscription target in `SUBSCRIBE` / `UNSUBSCRIBE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopicSelector {
    /// Full UTF-8 topic name or wildcard filter.
    Name(String),
    /// Pre-defined 16-bit topic ID.
    Predefined(u16),
    /// Two-byte short topic name.
    Short([u8; 2]),
}

/// MQTT-SN v1.2 Control Packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MqttSnPacket {
    /// Gateway advertisement broadcast (`0x00`).
    Advertise {
        /// Numeric gateway ID.
        gw_id: u8,
        /// Advertisement interval in seconds.
        duration: u16,
    },
    /// Client gateway discovery probe (`0x01`).
    SearchGw {
        /// Broadcast hop radius.
        radius: u8,
    },
    /// Gateway discovery response (`0x02`).
    GwInfo {
        /// Numeric gateway ID.
        gw_id: u8,
        /// Optional encoded gateway network address.
        gw_addr: Option<Bytes>,
    },
    /// Client session connect request (`0x04`).
    Connect {
        /// Connection flags (`will`, `clean_session`).
        flags: MqttSnFlags,
        /// Protocol identifier (must be [`MQTTSN_PROTOCOL_ID`]).
        protocol_id: u8,
        /// Keepalive duration in seconds.
        duration: u16,
        /// Unique UTF-8 client identifier.
        client_id: String,
    },
    /// Gateway connect acknowledgement (`0x05`).
    ConnAck {
        /// Connection outcome return code.
        return_code: ReturnCode,
    },
    /// Dynamic topic name to topic ID registration (`0x0A`).
    Register {
        /// Assigned topic ID (`0` when sent by client).
        topic_id: u16,
        /// Correlation message ID.
        msg_id: u16,
        /// UTF-8 topic name to register.
        topic_name: String,
    },
    /// Registration acknowledgement (`0x0B`).
    RegAck {
        /// Assigned 16-bit topic ID.
        topic_id: u16,
        /// Correlation message ID.
        msg_id: u16,
        /// Registration return code.
        return_code: ReturnCode,
    },
    /// Application message publication (`0x0C`).
    Publish {
        /// Publish flags (`dup`, `qos`, `retain`, `topic_id_type`).
        flags: MqttSnFlags,
        /// Registered, pre-defined, or short 2-byte topic ID.
        topic_id: u16,
        /// Packet message ID (`0` for QoS 0 / QoS -1).
        msg_id: u16,
        /// Binary application payload.
        data: Bytes,
    },
    /// QoS 1 publish acknowledgement (`0x0D`).
    PubAck {
        /// Published topic ID.
        topic_id: u16,
        /// Correlation message ID.
        msg_id: u16,
        /// Outcome return code.
        return_code: ReturnCode,
    },
    /// QoS 2 publish received (`0x0F`).
    PubRec {
        /// Correlation message ID.
        msg_id: u16,
    },
    /// QoS 2 publish release (`0x10`).
    PubRel {
        /// Correlation message ID.
        msg_id: u16,
    },
    /// QoS 2 publish complete (`0x0E`).
    PubComp {
        /// Correlation message ID.
        msg_id: u16,
    },
    /// Topic subscription request (`0x12`).
    Subscribe {
        /// Subscription flags (`qos`, `topic_id_type`).
        flags: MqttSnFlags,
        /// Correlation message ID.
        msg_id: u16,
        /// Target topic filter, pre-defined ID, or short topic.
        topic: TopicSelector,
    },
    /// Topic subscription acknowledgement (`0x13`).
    SubAck {
        /// Granted QoS flags.
        flags: MqttSnFlags,
        /// Assigned topic ID (`0` for wildcard filters).
        topic_id: u16,
        /// Correlation message ID.
        msg_id: u16,
        /// Outcome return code.
        return_code: ReturnCode,
    },
    /// Topic unsubscription request (`0x14`).
    Unsubscribe {
        /// Unsubscribe flags (`topic_id_type`).
        flags: MqttSnFlags,
        /// Correlation message ID.
        msg_id: u16,
        /// Target topic filter, pre-defined ID, or short topic.
        topic: TopicSelector,
    },
    /// Topic unsubscription acknowledgement (`0x15`).
    UnsubAck {
        /// Correlation message ID.
        msg_id: u16,
    },
    /// Keepalive ping or awake poll (`0x16`).
    PingReq {
        /// Optional client ID when waking from sleep mode.
        client_id: Option<String>,
    },
    /// Keepalive ping response (`0x17`).
    PingResp,
    /// Session disconnect or sleep entry (`0x18`).
    Disconnect {
        /// Optional sleep duration in seconds.
        duration: Option<u16>,
    },
}
