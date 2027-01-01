//! Streaming zero-copy MQTT 3.1 / 3.1.1 / 5.0 control packet decoders.

use super::props::{
    decode_ack_properties, decode_auth_properties, decode_connack_properties,
    decode_connect_properties, decode_disconnect_properties, decode_publish_properties,
    decode_subscribe_properties, decode_unsubscribe_properties, decode_will_properties,
};
use super::{CodecError, DecodeOptions, SliceReader};
use crate::packet::{
    AuthPacket, ConnAckPacket, ConnectPacket, DisconnectPacket, Packet, PubAckPacket,
    PubCompPacket, PubRecPacket, PubRelPacket, PublishPacket, SubAckPacket, SubscribePacket,
    UnsubAckPacket, UnsubscribePacket, WillMessage,
};
use crate::properties::AckProperties;
use crate::types::{PacketType, ProtocolVersion, QoS, ReasonCode, SubOptions};
use bytes::{Buf, BytesMut};

/// Maximum number of topic filters in one SUBSCRIBE or UNSUBSCRIBE.
pub const MAX_FILTERS_PER_PACKET: usize = 1024;

/// Attempt to decode a single MQTT control packet from `src`.
///
/// Returns `Ok(None)` without consuming bytes when additional bytes are needed.
#[inline]
pub fn decode_packet(
    src: &mut BytesMut,
    opts: DecodeOptions,
) -> Result<Option<Packet>, CodecError> {
    let Some((packet_type, flags, header_len, remaining_len)) = peek_fixed_header(src, opts)?
    else {
        return Ok(None);
    };

    src.advance(header_len);
    let body = src.split_to(remaining_len).freeze();
    let mut r = SliceReader::new(body);
    let is_v5 = opts.protocol_version.is_v5();

    let packet = match packet_type {
        PacketType::Publish => decode_publish(flags, &mut r, is_v5)?,
        PacketType::PubAck => decode_puback(flags, &mut r, is_v5)?,
        PacketType::PubRec => decode_pubrec(flags, &mut r, is_v5)?,
        PacketType::PubRel => decode_pubrel(flags, &mut r, is_v5)?,
        PacketType::PubComp => decode_pubcomp(flags, &mut r, is_v5)?,
        PacketType::PingReq => decode_empty_packet(flags, &r, Packet::PingReq, "invalid PINGREQ")?,
        PacketType::PingResp => {
            decode_empty_packet(flags, &r, Packet::PingResp, "invalid PINGRESP")?
        }
        PacketType::Subscribe => decode_subscribe(flags, &mut r, is_v5)?,
        PacketType::SubAck => decode_suback(flags, &mut r, is_v5)?,
        PacketType::Unsubscribe => decode_unsubscribe(flags, &mut r, is_v5)?,
        PacketType::UnsubAck => decode_unsuback(flags, &mut r, is_v5)?,
        PacketType::Connect => decode_connect(flags, &mut r)?,
        PacketType::ConnAck => decode_connack(flags, &mut r, is_v5)?,
        PacketType::Disconnect => decode_disconnect(flags, &mut r, is_v5)?,
        PacketType::Auth => decode_auth(flags, &mut r, is_v5)?,
    };

    Ok(Some(packet))
}

#[inline]
fn peek_fixed_header(
    src: &mut BytesMut,
    opts: DecodeOptions,
) -> Result<Option<(PacketType, u8, usize, usize)>, CodecError> {
    if src.len() < 2 {
        return Ok(None);
    }
    let first_byte = src[0];
    let mut multiplier: usize = 1;
    let mut remaining_len: usize = 0;
    let mut varint_bytes: usize = 0;

    for i in 1..5 {
        if i >= src.len() {
            return Ok(None);
        }
        let byte = src[i];
        remaining_len += ((byte & 0x7F) as usize) * multiplier;
        varint_bytes = i;
        if (byte & 0x80) == 0 {
            break;
        }
        if i == 4 {
            return Err(CodecError::MalformedPacket(
                "remaining length exceeds 4 bytes",
            ));
        }
        multiplier <<= 7;
    }

    let header_len = 1 + varint_bytes;
    let total_len = header_len + remaining_len;
    if total_len > opts.max_packet_size {
        return Err(CodecError::PacketTooLarge(total_len));
    }
    if src.len() < total_len {
        src.reserve(total_len - src.len());
        return Ok(None);
    }
    let packet_type = PacketType::from_u8(first_byte >> 4)
        .ok_or(CodecError::MalformedPacket("invalid packet type"))?;
    Ok(Some((
        packet_type,
        first_byte & 0x0F,
        header_len,
        remaining_len,
    )))
}

#[inline]
fn decode_empty_packet(
    flags: u8,
    r: &SliceReader,
    pkt: Packet,
    err: &'static str,
) -> Result<Packet, CodecError> {
    if flags != 0 || r.remaining() != 0 {
        return Err(CodecError::MalformedPacket(err));
    }
    Ok(pkt)
}

#[inline]
fn decode_publish(flags: u8, r: &mut SliceReader, is_v5: bool) -> Result<Packet, CodecError> {
    let dup = (flags & 0x08) != 0;
    let qos = QoS::from_u8((flags >> 1) & 0x03)
        .ok_or(CodecError::MalformedPacket("invalid PUBLISH QoS 3"))?;
    if qos == QoS::AtMostOnce && dup {
        return Err(CodecError::ProtocolError("DUP must be 0 for QoS 0"));
    }
    let retain = (flags & 0x01) != 0;

    let topic = r.read_str()?;
    let packet_id = if qos != QoS::AtMostOnce {
        let id = r.read_u16()?;
        if id == 0 {
            return Err(CodecError::ProtocolError("packet identifier cannot be 0"));
        }
        Some(id)
    } else {
        None
    };

    let properties = if is_v5 {
        decode_publish_properties(r)?
    } else {
        None
    };

    Ok(Packet::Publish(PublishPacket {
        dup,
        qos,
        retain,
        topic,
        packet_id,
        payload: r.read_rest(),
        properties,
    }))
}

struct ConnectFlags {
    clean_start: bool,
    will_flag: bool,
    will_qos: QoS,
    will_retain: bool,
    username_flag: bool,
    password_flag: bool,
}

fn parse_connect_flags(raw: u8) -> Result<ConnectFlags, CodecError> {
    if (raw & 0x01) != 0 {
        return Err(CodecError::MalformedPacket(
            "CONNECT reserved flag must be 0",
        ));
    }
    let will_flag = (raw & 0x04) != 0;
    let will_qos =
        QoS::from_u8((raw >> 3) & 0x03).ok_or(CodecError::MalformedPacket("invalid will QoS"))?;
    let will_retain = (raw & 0x20) != 0;
    if !will_flag && (will_qos != QoS::AtMostOnce || will_retain) {
        return Err(CodecError::MalformedPacket(
            "will QoS/retain must be 0 when will flag is 0",
        ));
    }
    Ok(ConnectFlags {
        clean_start: (raw & 0x02) != 0,
        will_flag,
        will_qos,
        will_retain,
        username_flag: (raw & 0x80) != 0,
        password_flag: (raw & 0x40) != 0,
    })
}

fn decode_connect(flags: u8, r: &mut SliceReader) -> Result<Packet, CodecError> {
    if flags != 0 {
        return Err(CodecError::MalformedPacket(
            "CONNECT fixed header flags must be 0",
        ));
    }
    let proto_name = r.read_str()?;
    let proto_level = r.read_u8()?;
    let protocol_version = ProtocolVersion::from_name_and_level(&proto_name, proto_level)
        .ok_or(CodecError::UnsupportedProtocolVersion)?;

    let cf = parse_connect_flags(r.read_u8()?)?;
    if !protocol_version.is_v5() && !cf.username_flag && cf.password_flag {
        return Err(CodecError::MalformedPacket(
            "password requires username before MQTT 5",
        ));
    }
    let keep_alive = r.read_u16()?;
    let is_v5 = protocol_version.is_v5();
    let properties = if is_v5 {
        decode_connect_properties(r)?
    } else {
        None
    };

    let client_id = r.read_str()?;
    let will = if cf.will_flag {
        Some(decode_will_message(
            r,
            cf.will_qos,
            cf.will_retain,
            protocol_version,
        )?)
    } else {
        None
    };
    let username = if cf.username_flag {
        Some(r.read_str()?)
    } else {
        None
    };
    let password = if cf.password_flag {
        Some(r.read_bytes()?)
    } else {
        None
    };
    if r.remaining() != 0 {
        return Err(CodecError::MalformedPacket("trailing bytes in CONNECT"));
    }

    Ok(Packet::Connect(ConnectPacket {
        protocol_version,
        clean_start: cf.clean_start,
        keep_alive,
        client_id,
        username,
        password,
        will,
        properties,
    }))
}

fn decode_will_message(
    r: &mut SliceReader,
    qos: QoS,
    retain: bool,
    version: ProtocolVersion,
) -> Result<Box<WillMessage>, CodecError> {
    let properties = if version.is_v5() {
        decode_will_properties(r)?
    } else {
        None
    };
    Ok(Box::new(WillMessage {
        topic: r.read_str()?,
        payload: r.read_bytes()?,
        qos,
        retain,
        properties,
    }))
}

fn decode_connack(flags: u8, r: &mut SliceReader, is_v5: bool) -> Result<Packet, CodecError> {
    if flags != 0 {
        return Err(CodecError::MalformedPacket("CONNACK flags must be 0"));
    }
    let ack_flags = r.read_u8()?;
    if (ack_flags & 0xFE) != 0 {
        return Err(CodecError::MalformedPacket(
            "CONNACK reserved flags must be 0",
        ));
    }
    let session_present = (ack_flags & 0x01) != 0;
    let code_byte = r.read_u8()?;
    let reason_code = if is_v5 {
        ReasonCode::from_u8(code_byte)
            .ok_or(CodecError::MalformedPacket("invalid CONNACK reason code"))?
    } else {
        ReasonCode::from_v3_connack_code(code_byte)
    };
    let properties = if is_v5 && r.remaining() > 0 {
        decode_connack_properties(r)?
    } else {
        None
    };
    Ok(Packet::ConnAck(ConnAckPacket {
        session_present,
        reason_code,
        properties,
    }))
}

#[inline]
fn decode_ack_tail(
    r: &mut SliceReader,
    is_v5: bool,
) -> Result<(u16, ReasonCode, Option<Box<AckProperties>>), CodecError> {
    let packet_id = r.read_u16()?;
    if packet_id == 0 {
        return Err(CodecError::ProtocolError("packet identifier cannot be 0"));
    }
    if !is_v5 {
        if r.remaining() != 0 {
            return Err(CodecError::MalformedPacket("trailing bytes in V3 ACK"));
        }
        return Ok((packet_id, ReasonCode::Success, None));
    }
    if r.remaining() == 0 {
        return Ok((packet_id, ReasonCode::Success, None));
    }
    let reason_code = ReasonCode::from_u8(r.read_u8()?)
        .ok_or(CodecError::MalformedPacket("invalid ACK reason code"))?;
    let props = if r.remaining() > 0 {
        decode_ack_properties(r)?
    } else {
        None
    };
    Ok((packet_id, reason_code, props))
}

#[inline]
fn decode_puback(flags: u8, r: &mut SliceReader, is_v5: bool) -> Result<Packet, CodecError> {
    if flags != 0 {
        return Err(CodecError::MalformedPacket("PUBACK flags must be 0"));
    }
    let (packet_id, reason_code, properties) = decode_ack_tail(r, is_v5)?;
    Ok(Packet::PubAck(PubAckPacket {
        packet_id,
        reason_code,
        properties,
    }))
}

#[inline]
fn decode_pubrec(flags: u8, r: &mut SliceReader, is_v5: bool) -> Result<Packet, CodecError> {
    if flags != 0 {
        return Err(CodecError::MalformedPacket("PUBREC flags must be 0"));
    }
    let (packet_id, reason_code, properties) = decode_ack_tail(r, is_v5)?;
    Ok(Packet::PubRec(PubRecPacket {
        packet_id,
        reason_code,
        properties,
    }))
}

#[inline]
fn decode_pubrel(flags: u8, r: &mut SliceReader, is_v5: bool) -> Result<Packet, CodecError> {
    if flags != 0x02 {
        return Err(CodecError::MalformedPacket("PUBREL flags must be 0x02"));
    }
    let (packet_id, reason_code, properties) = decode_ack_tail(r, is_v5)?;
    Ok(Packet::PubRel(PubRelPacket {
        packet_id,
        reason_code,
        properties,
    }))
}

#[inline]
fn decode_pubcomp(flags: u8, r: &mut SliceReader, is_v5: bool) -> Result<Packet, CodecError> {
    if flags != 0 {
        return Err(CodecError::MalformedPacket("PUBCOMP flags must be 0"));
    }
    let (packet_id, reason_code, properties) = decode_ack_tail(r, is_v5)?;
    Ok(Packet::PubComp(PubCompPacket {
        packet_id,
        reason_code,
        properties,
    }))
}

fn decode_subscribe(flags: u8, r: &mut SliceReader, is_v5: bool) -> Result<Packet, CodecError> {
    if flags != 0x02 {
        return Err(CodecError::MalformedPacket("SUBSCRIBE flags must be 0x02"));
    }
    let packet_id = r.read_u16()?;
    if packet_id == 0 {
        return Err(CodecError::ProtocolError("SUBSCRIBE packet id cannot be 0"));
    }
    let properties = if is_v5 {
        decode_subscribe_properties(r)?
    } else {
        None
    };
    let sub_id = properties.as_ref().and_then(|p| p.subscription_identifier);

    let mut filters = Vec::new();
    while r.remaining() > 0 {
        if filters.len() == MAX_FILTERS_PER_PACKET {
            return Err(CodecError::ProtocolError("too many filters in packet"));
        }
        let filter = r.read_str()?;
        let mut opts = SubOptions::from_byte(r.read_u8()?, is_v5)
            .map_err(|_| CodecError::MalformedPacket("invalid SUBSCRIBE options byte"))?;
        opts.sub_id = sub_id;
        filters.push((filter, opts));
    }
    if filters.is_empty() {
        return Err(CodecError::ProtocolError(
            "SUBSCRIBE must contain at least one filter",
        ));
    }
    Ok(Packet::Subscribe(SubscribePacket {
        packet_id,
        filters,
        properties,
    }))
}

fn decode_suback(flags: u8, r: &mut SliceReader, is_v5: bool) -> Result<Packet, CodecError> {
    if flags != 0 {
        return Err(CodecError::MalformedPacket("SUBACK flags must be 0"));
    }
    let packet_id = r.read_u16()?;
    let properties = if is_v5 {
        decode_ack_properties(r)?
    } else {
        None
    };
    let mut return_codes = Vec::with_capacity(r.remaining());
    while r.remaining() > 0 {
        let rc = ReasonCode::from_u8(r.read_u8()?)
            .ok_or(CodecError::MalformedPacket("invalid SUBACK return code"))?;
        return_codes.push(rc);
    }
    Ok(Packet::SubAck(SubAckPacket {
        packet_id,
        return_codes,
        properties,
    }))
}

fn decode_unsubscribe(flags: u8, r: &mut SliceReader, is_v5: bool) -> Result<Packet, CodecError> {
    if flags != 0x02 {
        return Err(CodecError::MalformedPacket(
            "UNSUBSCRIBE flags must be 0x02",
        ));
    }
    let packet_id = r.read_u16()?;
    if packet_id == 0 {
        return Err(CodecError::ProtocolError(
            "UNSUBSCRIBE packet id cannot be 0",
        ));
    }
    let properties = if is_v5 {
        decode_unsubscribe_properties(r)?
    } else {
        None
    };
    let mut filters = Vec::new();
    while r.remaining() > 0 {
        if filters.len() == MAX_FILTERS_PER_PACKET {
            return Err(CodecError::ProtocolError("too many filters in packet"));
        }
        filters.push(r.read_str()?);
    }
    if filters.is_empty() {
        return Err(CodecError::ProtocolError(
            "UNSUBSCRIBE must contain at least one filter",
        ));
    }
    Ok(Packet::Unsubscribe(UnsubscribePacket {
        packet_id,
        filters,
        properties,
    }))
}

fn decode_unsuback(flags: u8, r: &mut SliceReader, is_v5: bool) -> Result<Packet, CodecError> {
    if flags != 0 {
        return Err(CodecError::MalformedPacket("UNSUBACK flags must be 0"));
    }
    let packet_id = r.read_u16()?;
    let properties = if is_v5 {
        decode_ack_properties(r)?
    } else {
        None
    };
    let mut reason_codes = Vec::new();
    if is_v5 {
        while r.remaining() > 0 {
            let rc = ReasonCode::from_u8(r.read_u8()?)
                .ok_or(CodecError::MalformedPacket("invalid UNSUBACK reason code"))?;
            reason_codes.push(rc);
        }
    }
    Ok(Packet::UnsubAck(UnsubAckPacket {
        packet_id,
        reason_codes,
        properties,
    }))
}

fn decode_disconnect(flags: u8, r: &mut SliceReader, is_v5: bool) -> Result<Packet, CodecError> {
    if flags != 0 {
        return Err(CodecError::MalformedPacket("DISCONNECT flags must be 0"));
    }
    if !is_v5 {
        if r.remaining() != 0 {
            return Err(CodecError::MalformedPacket(
                "V3 DISCONNECT must have 0 length",
            ));
        }
        return Ok(Packet::Disconnect(DisconnectPacket {
            reason_code: ReasonCode::Success,
            properties: None,
        }));
    }
    if r.remaining() == 0 {
        return Ok(Packet::Disconnect(DisconnectPacket {
            reason_code: ReasonCode::Success,
            properties: None,
        }));
    }
    let reason_code = ReasonCode::from_u8(r.read_u8()?).ok_or(CodecError::MalformedPacket(
        "invalid DISCONNECT reason code",
    ))?;
    let properties = if r.remaining() > 0 {
        decode_disconnect_properties(r)?
    } else {
        None
    };
    Ok(Packet::Disconnect(DisconnectPacket {
        reason_code,
        properties,
    }))
}

fn decode_auth(flags: u8, r: &mut SliceReader, is_v5: bool) -> Result<Packet, CodecError> {
    if !is_v5 || flags != 0 {
        return Err(CodecError::ProtocolError("invalid AUTH packet"));
    }
    if r.remaining() == 0 {
        return Ok(Packet::Auth(AuthPacket {
            reason_code: ReasonCode::Success,
            properties: None,
        }));
    }
    let reason_code = ReasonCode::from_u8(r.read_u8()?)
        .ok_or(CodecError::MalformedPacket("invalid AUTH reason code"))?;
    if !matches!(
        reason_code,
        ReasonCode::Success | ReasonCode::ContinueAuthentication | ReasonCode::ReAuthenticate
    ) {
        return Err(CodecError::ProtocolError("invalid AUTH reason code"));
    }
    let properties = if r.remaining() > 0 {
        decode_auth_properties(r)?
    } else {
        None
    };
    if r.remaining() != 0 {
        return Err(CodecError::MalformedPacket("trailing bytes in AUTH"));
    }
    Ok(Packet::Auth(AuthPacket {
        reason_code,
        properties,
    }))
}
