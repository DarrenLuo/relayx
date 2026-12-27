//! MQTT-SN v1.2 binary wire codec (1-byte and 3-byte extended length framing).

use super::types::{MqttSnFlags, MqttSnPacket, ReturnCode, TopicIdType, TopicSelector};
use crate::bridge::GatewayError;
use bytes::{BufMut, Bytes, BytesMut};

/// Decode a single MQTT-SN v1.2 datagram.
pub fn decode_packet(buf: &[u8]) -> Result<MqttSnPacket, GatewayError> {
    if buf.len() < 2 {
        return Err(GatewayError::Protocol("MQTT-SN packet too short".into()));
    }

    let (pkt_len, msg_type, body_start) = if buf[0] == 0x01 {
        if buf.len() < 4 {
            return Err(GatewayError::Protocol(
                "MQTT-SN extended length packet truncated".into(),
            ));
        }
        let len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
        if len < 4 {
            return Err(GatewayError::Protocol("MQTT-SN extended length < 4".into()));
        }
        (len, buf[3], 4usize)
    } else {
        let len = buf[0] as usize;
        if len < 2 {
            return Err(GatewayError::Protocol("MQTT-SN length < 2".into()));
        }
        (len, buf[1], 2usize)
    };

    if buf.len() < pkt_len {
        return Err(GatewayError::Protocol(format!(
            "MQTT-SN packet truncated: declared {} bytes, got {}",
            pkt_len,
            buf.len()
        )));
    }

    let body = &buf[body_start..pkt_len];
    match msg_type {
        0x00 | 0x01 | 0x02 | 0x04 | 0x05 => decode_discovery_or_connect(msg_type, body),
        0x0A..=0x10 => decode_register_or_publish(msg_type, body),
        0x12..=0x18 => decode_sub_or_control(msg_type, body),
        other => Err(GatewayError::Protocol(format!(
            "unsupported MQTT-SN message type 0x{:02X}",
            other
        ))),
    }
}

fn decode_discovery_or_connect(msg_type: u8, body: &[u8]) -> Result<MqttSnPacket, GatewayError> {
    match msg_type {
        0x00 => {
            if body.len() < 3 {
                return Err(GatewayError::Protocol("truncated ADVERTISE".into()));
            }
            Ok(MqttSnPacket::Advertise {
                gw_id: body[0],
                duration: u16::from_be_bytes([body[1], body[2]]),
            })
        }
        0x01 => {
            if body.is_empty() {
                return Err(GatewayError::Protocol("truncated SEARCHGW".into()));
            }
            Ok(MqttSnPacket::SearchGw { radius: body[0] })
        }
        0x02 => {
            if body.is_empty() {
                return Err(GatewayError::Protocol("truncated GWINFO".into()));
            }
            let gw_addr = (body.len() > 1).then(|| Bytes::copy_from_slice(&body[1..]));
            Ok(MqttSnPacket::GwInfo {
                gw_id: body[0],
                gw_addr,
            })
        }
        0x04 => {
            if body.len() < 5 {
                return Err(GatewayError::Protocol("truncated CONNECT".into()));
            }
            let flags = MqttSnFlags::decode(body[0])?;
            let client_id = std::str::from_utf8(&body[4..])
                .map_err(|_| GatewayError::Protocol("invalid UTF-8 in CONNECT client_id".into()))?
                .to_string();
            Ok(MqttSnPacket::Connect {
                flags,
                protocol_id: body[1],
                duration: u16::from_be_bytes([body[2], body[3]]),
                client_id,
            })
        }
        0x05 => {
            if body.is_empty() {
                return Err(GatewayError::Protocol("truncated CONNACK".into()));
            }
            Ok(MqttSnPacket::ConnAck {
                return_code: ReturnCode::from_u8(body[0]),
            })
        }
        _ => unreachable!(),
    }
}

fn decode_register_or_publish(msg_type: u8, body: &[u8]) -> Result<MqttSnPacket, GatewayError> {
    match msg_type {
        0x0A => {
            if body.len() < 5 {
                return Err(GatewayError::Protocol("truncated REGISTER".into()));
            }
            let topic_name = std::str::from_utf8(&body[4..])
                .map_err(|_| GatewayError::Protocol("invalid UTF-8 in REGISTER topic".into()))?
                .to_string();
            Ok(MqttSnPacket::Register {
                topic_id: u16::from_be_bytes([body[0], body[1]]),
                msg_id: u16::from_be_bytes([body[2], body[3]]),
                topic_name,
            })
        }
        0x0B => {
            if body.len() < 5 {
                return Err(GatewayError::Protocol("truncated REGACK".into()));
            }
            Ok(MqttSnPacket::RegAck {
                topic_id: u16::from_be_bytes([body[0], body[1]]),
                msg_id: u16::from_be_bytes([body[2], body[3]]),
                return_code: ReturnCode::from_u8(body[4]),
            })
        }
        0x0C => {
            if body.len() < 5 {
                return Err(GatewayError::Protocol("truncated PUBLISH".into()));
            }
            Ok(MqttSnPacket::Publish {
                flags: MqttSnFlags::decode(body[0])?,
                topic_id: u16::from_be_bytes([body[1], body[2]]),
                msg_id: u16::from_be_bytes([body[3], body[4]]),
                data: Bytes::copy_from_slice(&body[5..]),
            })
        }
        0x0D => {
            if body.len() < 5 {
                return Err(GatewayError::Protocol("truncated PUBACK".into()));
            }
            Ok(MqttSnPacket::PubAck {
                topic_id: u16::from_be_bytes([body[0], body[1]]),
                msg_id: u16::from_be_bytes([body[2], body[3]]),
                return_code: ReturnCode::from_u8(body[4]),
            })
        }
        0x0E => Ok(MqttSnPacket::PubComp {
            msg_id: decode_msg_id(body, "PUBCOMP")?,
        }),
        0x0F => Ok(MqttSnPacket::PubRec {
            msg_id: decode_msg_id(body, "PUBREC")?,
        }),
        0x10 => Ok(MqttSnPacket::PubRel {
            msg_id: decode_msg_id(body, "PUBREL")?,
        }),
        _ => unreachable!(),
    }
}

fn decode_sub_or_control(msg_type: u8, body: &[u8]) -> Result<MqttSnPacket, GatewayError> {
    match msg_type {
        0x12 => {
            if body.len() < 4 {
                return Err(GatewayError::Protocol("truncated SUBSCRIBE".into()));
            }
            let flags = MqttSnFlags::decode(body[0])?;
            Ok(MqttSnPacket::Subscribe {
                flags,
                msg_id: u16::from_be_bytes([body[1], body[2]]),
                topic: decode_topic_selector(flags.topic_id_type, &body[3..])?,
            })
        }
        0x13 => {
            if body.len() < 6 {
                return Err(GatewayError::Protocol("truncated SUBACK".into()));
            }
            Ok(MqttSnPacket::SubAck {
                flags: MqttSnFlags::decode(body[0])?,
                topic_id: u16::from_be_bytes([body[1], body[2]]),
                msg_id: u16::from_be_bytes([body[3], body[4]]),
                return_code: ReturnCode::from_u8(body[5]),
            })
        }
        0x14 => {
            if body.len() < 4 {
                return Err(GatewayError::Protocol("truncated UNSUBSCRIBE".into()));
            }
            let flags = MqttSnFlags::decode(body[0])?;
            Ok(MqttSnPacket::Unsubscribe {
                flags,
                msg_id: u16::from_be_bytes([body[1], body[2]]),
                topic: decode_topic_selector(flags.topic_id_type, &body[3..])?,
            })
        }
        0x15 => Ok(MqttSnPacket::UnsubAck {
            msg_id: decode_msg_id(body, "UNSUBACK")?,
        }),
        0x16 => {
            let client_id = if body.is_empty() {
                None
            } else {
                Some(
                    std::str::from_utf8(body)
                        .map_err(|_| {
                            GatewayError::Protocol("invalid UTF-8 in PINGREQ client_id".into())
                        })?
                        .to_string(),
                )
            };
            Ok(MqttSnPacket::PingReq { client_id })
        }
        0x17 => Ok(MqttSnPacket::PingResp),
        0x18 => {
            let duration = (body.len() >= 2).then(|| u16::from_be_bytes([body[0], body[1]]));
            Ok(MqttSnPacket::Disconnect { duration })
        }
        _ => unreachable!(),
    }
}

fn decode_msg_id(body: &[u8], label: &str) -> Result<u16, GatewayError> {
    if body.len() < 2 {
        return Err(GatewayError::Protocol(format!("truncated {}", label)));
    }
    Ok(u16::from_be_bytes([body[0], body[1]]))
}

fn decode_topic_selector(
    id_type: TopicIdType,
    bytes: &[u8],
) -> Result<TopicSelector, GatewayError> {
    match id_type {
        TopicIdType::Normal => {
            let s = std::str::from_utf8(bytes).map_err(|_| {
                GatewayError::Protocol("invalid UTF-8 in MQTT-SN topic name".into())
            })?;
            if s.is_empty() {
                return Err(GatewayError::Protocol("empty MQTT-SN topic name".into()));
            }
            Ok(TopicSelector::Name(s.to_string()))
        }
        TopicIdType::Predefined => {
            if bytes.len() < 2 {
                return Err(GatewayError::Protocol(
                    "truncated predefined topic id".into(),
                ));
            }
            Ok(TopicSelector::Predefined(u16::from_be_bytes([
                bytes[0], bytes[1],
            ])))
        }
        TopicIdType::Short => {
            if bytes.len() < 2 {
                return Err(GatewayError::Protocol("truncated short topic name".into()));
            }
            Ok(TopicSelector::Short([bytes[0], bytes[1]]))
        }
    }
}

fn encode_topic_selector(
    body: &mut BytesMut,
    mut flags: MqttSnFlags,
    msg_id: u16,
    topic: &TopicSelector,
) {
    match topic {
        TopicSelector::Name(name) => {
            flags.topic_id_type = TopicIdType::Normal;
            body.put_u8(flags.encode());
            body.put_u16(msg_id);
            body.put_slice(name.as_bytes());
        }
        TopicSelector::Predefined(id) => {
            flags.topic_id_type = TopicIdType::Predefined;
            body.put_u8(flags.encode());
            body.put_u16(msg_id);
            body.put_u16(*id);
        }
        TopicSelector::Short(s) => {
            flags.topic_id_type = TopicIdType::Short;
            body.put_u8(flags.encode());
            body.put_u16(msg_id);
            body.put_slice(s);
        }
    }
}

/// Encode an MQTT-SN v1.2 packet with automatic 1-byte or 3-byte extended length header.
pub fn encode_packet(pkt: &MqttSnPacket) -> Result<Bytes, GatewayError> {
    let mut body = BytesMut::new();
    let msg_type = encode_packet_body(pkt, &mut body);

    let short_len = 2 + body.len();
    if short_len <= 255 {
        let mut out = BytesMut::with_capacity(short_len);
        out.put_u8(short_len as u8);
        out.put_u8(msg_type);
        out.put_slice(&body);
        Ok(out.freeze())
    } else {
        let ext_len = 4 + body.len();
        if ext_len > u16::MAX as usize {
            return Err(GatewayError::Protocol(
                "MQTT-SN packet exceeds 65535 bytes".into(),
            ));
        }
        let mut out = BytesMut::with_capacity(ext_len);
        out.put_u8(0x01);
        out.put_u16(ext_len as u16);
        out.put_u8(msg_type);
        out.put_slice(&body);
        Ok(out.freeze())
    }
}

fn encode_packet_body(pkt: &MqttSnPacket, body: &mut BytesMut) -> u8 {
    match pkt {
        MqttSnPacket::Advertise { gw_id, duration } => {
            body.put_u8(*gw_id);
            body.put_u16(*duration);
            0x00
        }
        MqttSnPacket::SearchGw { radius } => {
            body.put_u8(*radius);
            0x01
        }
        MqttSnPacket::GwInfo { gw_id, gw_addr } => {
            body.put_u8(*gw_id);
            if let Some(addr) = gw_addr {
                body.put_slice(addr);
            }
            0x02
        }
        MqttSnPacket::Connect {
            flags,
            protocol_id,
            duration,
            client_id,
        } => {
            body.put_u8(flags.encode());
            body.put_u8(*protocol_id);
            body.put_u16(*duration);
            body.put_slice(client_id.as_bytes());
            0x04
        }
        MqttSnPacket::ConnAck { return_code } => {
            body.put_u8(*return_code as u8);
            0x05
        }
        MqttSnPacket::Register {
            topic_id,
            msg_id,
            topic_name,
        } => {
            body.put_u16(*topic_id);
            body.put_u16(*msg_id);
            body.put_slice(topic_name.as_bytes());
            0x0A
        }
        MqttSnPacket::RegAck {
            topic_id,
            msg_id,
            return_code,
        } => {
            body.put_u16(*topic_id);
            body.put_u16(*msg_id);
            body.put_u8(*return_code as u8);
            0x0B
        }
        MqttSnPacket::Publish {
            flags,
            topic_id,
            msg_id,
            data,
        } => {
            body.put_u8(flags.encode());
            body.put_u16(*topic_id);
            body.put_u16(*msg_id);
            body.put_slice(data);
            0x0C
        }
        MqttSnPacket::PubAck {
            topic_id,
            msg_id,
            return_code,
        } => {
            body.put_u16(*topic_id);
            body.put_u16(*msg_id);
            body.put_u8(*return_code as u8);
            0x0D
        }
        _ => encode_sub_or_ctrl_body(pkt, body),
    }
}

fn encode_sub_or_ctrl_body(pkt: &MqttSnPacket, body: &mut BytesMut) -> u8 {
    match pkt {
        MqttSnPacket::PubComp { msg_id } => {
            body.put_u16(*msg_id);
            0x0E
        }
        MqttSnPacket::PubRec { msg_id } => {
            body.put_u16(*msg_id);
            0x0F
        }
        MqttSnPacket::PubRel { msg_id } => {
            body.put_u16(*msg_id);
            0x10
        }
        MqttSnPacket::Subscribe {
            flags,
            msg_id,
            topic,
        } => {
            encode_topic_selector(body, *flags, *msg_id, topic);
            0x12
        }
        MqttSnPacket::SubAck {
            flags,
            topic_id,
            msg_id,
            return_code,
        } => {
            body.put_u8(flags.encode());
            body.put_u16(*topic_id);
            body.put_u16(*msg_id);
            body.put_u8(*return_code as u8);
            0x13
        }
        MqttSnPacket::Unsubscribe {
            flags,
            msg_id,
            topic,
        } => {
            encode_topic_selector(body, *flags, *msg_id, topic);
            0x14
        }
        MqttSnPacket::UnsubAck { msg_id } => {
            body.put_u16(*msg_id);
            0x15
        }
        MqttSnPacket::PingReq { client_id } => {
            if let Some(cid) = client_id {
                body.put_slice(cid.as_bytes());
            }
            0x16
        }
        MqttSnPacket::PingResp => 0x17,
        MqttSnPacket::Disconnect { duration } => {
            if let Some(d) = duration {
                body.put_u16(*d);
            }
            0x18
        }
        _ => unreachable!(),
    }
}
