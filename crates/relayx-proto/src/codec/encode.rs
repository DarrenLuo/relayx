//! High-speed MQTT 3.1 / 3.1.1 / 5.0 control packet serializers.

use super::props::{
    ack_props_len, encode_auth_props, encode_connack_props, encode_connect_props,
    encode_disconnect_props, encode_will_props, publish_props_len, write_ack_props,
    write_publish_props,
};
use super::{CodecError, PublishFrame, PublishPropertyOverrides, MAX_PACKET_SIZE_LIMIT};
use crate::packet::{
    AuthPacket, ConnAckPacket, ConnectPacket, DisconnectPacket, Packet, PublishPacket,
    SubAckPacket, SubscribePacket, UnsubAckPacket, UnsubscribePacket,
};
use crate::properties::{
    mqtt_len, validate_user_properties, varint_len, write_mqtt_bytes, write_mqtt_str, write_varint,
    AckProperties, PropertyId,
};
use crate::types::{ProtocolVersion, QoS, ReasonCode};
use bytes::{BufMut, BytesMut};

/// Encode any MQTT control packet directly into `dst` with minimal allocations.
#[inline]
pub fn encode_packet(packet: &Packet, version: ProtocolVersion, dst: &mut BytesMut) {
    try_encode_packet(packet, version, dst).expect("invalid outbound MQTT packet");
}

/// Encode a packet, leaving the output untouched if a wire length or CONNECT flag is invalid.
pub fn try_encode_packet(
    packet: &Packet,
    version: ProtocolVersion,
    dst: &mut BytesMut,
) -> Result<(), CodecError> {
    let is_v5 = version.is_v5();
    match packet {
        Packet::Publish(p) => encode_publish(p, version, dst),
        Packet::PubAck(p) => encode_simple_ack(
            0x40,
            p.packet_id,
            p.reason_code,
            p.properties.as_deref(),
            is_v5,
            dst,
        ),
        Packet::PubRec(p) => encode_simple_ack(
            0x50,
            p.packet_id,
            p.reason_code,
            p.properties.as_deref(),
            is_v5,
            dst,
        ),
        Packet::PubRel(p) => encode_simple_ack(
            0x62,
            p.packet_id,
            p.reason_code,
            p.properties.as_deref(),
            is_v5,
            dst,
        ),
        Packet::PubComp(p) => encode_simple_ack(
            0x70,
            p.packet_id,
            p.reason_code,
            p.properties.as_deref(),
            is_v5,
            dst,
        ),
        Packet::PingReq => {
            dst.put_u8(0xC0);
            dst.put_u8(0x00);
            Ok(())
        }
        Packet::PingResp => {
            dst.put_u8(0xD0);
            dst.put_u8(0x00);
            Ok(())
        }
        Packet::Connect(p) => encode_connect(p, dst),
        Packet::ConnAck(p) => encode_connack(p, is_v5, dst),
        Packet::Subscribe(p) => encode_subscribe(p, is_v5, dst),
        Packet::SubAck(p) => encode_suback(p, is_v5, dst),
        Packet::Unsubscribe(p) => encode_unsubscribe(p, is_v5, dst),
        Packet::UnsubAck(p) => encode_unsuback(p, is_v5, dst),
        Packet::Disconnect(p) => encode_disconnect(p, is_v5, dst),
        Packet::Auth(p) => encode_auth(p, dst),
    }
}

/// Hot-path zero-intermediate-allocation `PUBLISH` encoder taking a typed [`PublishFrame`].
#[inline]
pub fn encode_publish_frame(frame: PublishFrame<'_>, version: ProtocolVersion, dst: &mut BytesMut) {
    try_encode_publish_frame(frame, version, dst).expect("invalid outbound PUBLISH");
}

fn check_remaining_len(len: usize) -> Result<(), CodecError> {
    if len > MAX_PACKET_SIZE_LIMIT {
        return Err(CodecError::PacketTooLarge(len));
    }
    Ok(())
}

/// Encode a borrowed PUBLISH after checking all wire lengths, without partially writing on error.
#[inline]
pub fn try_encode_publish_frame(
    frame: PublishFrame<'_>,
    version: ProtocolVersion,
    dst: &mut BytesMut,
) -> Result<(), CodecError> {
    let overrides = frame
        .properties
        .map_or_else(PublishPropertyOverrides::default, |p| {
            PublishPropertyOverrides {
                message_expiry_interval: p.message_expiry_interval,
                topic_alias: p.topic_alias,
                subscription_identifiers: &p.subscription_identifiers,
            }
        });
    try_encode_publish_frame_with_overrides(frame, overrides, version, usize::MAX, dst)
}

/// Encode with per-delivery properties, checking the negotiated packet limit before reserving.
#[inline]
pub fn try_encode_publish_frame_with_overrides(
    frame: PublishFrame<'_>,
    overrides: PublishPropertyOverrides<'_>,
    version: ProtocolVersion,
    max_packet_size: usize,
    dst: &mut BytesMut,
) -> Result<(), CodecError> {
    let is_v5 = version.is_v5();
    let topic_len = mqtt_len(frame.topic.len())?;
    let header_byte =
        0x30 | ((frame.dup as u8) << 3) | (frame.qos.as_u8() << 1) | (frame.retain as u8);

    let empty;
    let props = match frame.properties {
        Some(props) => props,
        None => {
            empty = crate::PublishProperties::default();
            &empty
        }
    };
    let prop_len = if is_v5 {
        props.validate_lengths()?;
        publish_props_len(props, overrides)
    } else {
        0
    };
    let prop_section_len = if is_v5 {
        varint_len(prop_len) + prop_len
    } else {
        0
    };

    let packet_id = if frame.qos == QoS::AtMostOnce {
        None
    } else {
        Some(
            frame
                .packet_id
                .filter(|&id| id != 0)
                .ok_or(CodecError::ProtocolError(
                    "QoS 1/2 PUBLISH requires a nonzero packet identifier",
                ))?,
        )
    };
    let pkt_id_len = if packet_id.is_some() { 2 } else { 0 };
    let remaining_len =
        2 + usize::from(topic_len) + pkt_id_len + prop_section_len + frame.payload.len();

    check_remaining_len(remaining_len)?;
    let total_len = 1 + varint_len(remaining_len) + remaining_len;
    if total_len > max_packet_size {
        return Err(CodecError::PacketTooLarge(total_len));
    }
    dst.reserve(total_len);
    dst.put_u8(header_byte);
    write_varint(remaining_len, dst);
    dst.put_u16(topic_len);
    dst.put_slice(frame.topic.as_bytes());
    if let Some(id) = packet_id {
        dst.put_u16(id);
    }
    if is_v5 {
        write_varint(prop_len, dst);
        if prop_len > 0 {
            write_publish_props(props, overrides, dst);
        }
    }
    dst.put_slice(frame.payload);
    Ok(())
}

#[inline]
fn encode_publish(
    p: &PublishPacket,
    version: ProtocolVersion,
    dst: &mut BytesMut,
) -> Result<(), CodecError> {
    try_encode_publish_frame(
        PublishFrame {
            dup: p.dup,
            qos: p.qos,
            retain: p.retain,
            topic: &p.topic,
            packet_id: p.packet_id,
            payload: &p.payload,
            properties: p.properties.as_deref(),
        },
        version,
        dst,
    )
}

fn checked_ack_props_len(props: &AckProperties) -> Result<usize, CodecError> {
    if let Some(reason) = &props.reason_string {
        mqtt_len(reason.len())?;
    }
    validate_user_properties(&props.user_properties)?;
    Ok(ack_props_len(props))
}

#[inline]
fn encode_simple_ack(
    fixed_hdr: u8,
    packet_id: u16,
    reason_code: ReasonCode,
    props: Option<&AckProperties>,
    is_v5: bool,
    dst: &mut BytesMut,
) -> Result<(), CodecError> {
    let non_empty_props = if is_v5 {
        props.filter(|p| !p.is_empty())
    } else {
        None
    };
    if !is_v5 || (reason_code == ReasonCode::Success && non_empty_props.is_none()) {
        dst.reserve(4);
        dst.put_u8(fixed_hdr);
        dst.put_u8(2);
        dst.put_u16(packet_id);
        return Ok(());
    }

    let Some(p) = non_empty_props else {
        dst.reserve(5);
        dst.put_u8(fixed_hdr);
        dst.put_u8(3);
        dst.put_u16(packet_id);
        dst.put_u8(reason_code.as_u8());
        return Ok(());
    };

    let prop_len = checked_ack_props_len(p)?;
    let remaining_len = 2 + 1 + varint_len(prop_len) + prop_len;
    check_remaining_len(remaining_len)?;
    dst.reserve(1 + varint_len(remaining_len) + remaining_len);
    dst.put_u8(fixed_hdr);
    write_varint(remaining_len, dst);
    dst.put_u16(packet_id);
    dst.put_u8(reason_code.as_u8());
    write_varint(prop_len, dst);
    write_ack_props(p, dst);
    Ok(())
}

fn encode_connect(p: &ConnectPacket, dst: &mut BytesMut) -> Result<(), CodecError> {
    let is_v5 = p.protocol_version.is_v5();
    if !is_v5 && p.username.is_none() && p.password.is_some() {
        return Err(CodecError::ProtocolError(
            "password requires username before MQTT 5",
        ));
    }
    mqtt_len(p.client_id.len())?;
    let mut body = BytesMut::with_capacity(64);
    let proto_name = match p.protocol_version {
        ProtocolVersion::V31 => "MQIsdp",
        ProtocolVersion::V311 | ProtocolVersion::V5 => "MQTT",
    };
    write_mqtt_str(proto_name, &mut body);
    body.put_u8(p.protocol_version as u8);

    let mut flags = if p.clean_start { 0x02 } else { 0 };
    if let Some(w) = &p.will {
        flags |= 0x04 | (w.qos.as_u8() << 3);
        if w.retain {
            flags |= 0x20;
        }
    }
    if p.password.is_some() {
        flags |= 0x40;
    }
    if p.username.is_some() {
        flags |= 0x80;
    }
    body.put_u8(flags);
    body.put_u16(p.keep_alive);

    if is_v5 {
        let pbuf = encode_connect_props(p.properties.as_deref())?;
        write_varint(pbuf.len(), &mut body);
        body.put_slice(&pbuf);
    }

    write_mqtt_str(&p.client_id, &mut body);
    if let Some(w) = &p.will {
        if is_v5 {
            let wbuf = encode_will_props(w.properties.as_ref())?;
            write_varint(wbuf.len(), &mut body);
            body.put_slice(&wbuf);
        }
        mqtt_len(w.topic.len())?;
        write_mqtt_str(&w.topic, &mut body);
        mqtt_len(w.payload.len())?;
        write_mqtt_bytes(&w.payload, &mut body);
    }
    if let Some(u) = &p.username {
        mqtt_len(u.len())?;
        write_mqtt_str(u, &mut body);
    }
    if let Some(pw) = &p.password {
        mqtt_len(pw.len())?;
        write_mqtt_bytes(pw, &mut body);
    }

    check_remaining_len(body.len())?;
    dst.put_u8(0x10);
    write_varint(body.len(), dst);
    dst.put_slice(&body);
    Ok(())
}

fn encode_connack(p: &ConnAckPacket, is_v5: bool, dst: &mut BytesMut) -> Result<(), CodecError> {
    if !is_v5 {
        dst.reserve(4);
        dst.put_u8(0x20);
        dst.put_u8(2);
        dst.put_u8(p.session_present as u8);
        dst.put_u8(p.reason_code.to_v3_connack_code());
        return Ok(());
    }

    let pbuf = encode_connack_props(p.properties.as_deref())?;
    let remaining_len = 2 + varint_len(pbuf.len()) + pbuf.len();
    check_remaining_len(remaining_len)?;
    dst.reserve(1 + varint_len(remaining_len) + remaining_len);
    dst.put_u8(0x20);
    write_varint(remaining_len, dst);
    dst.put_u8(p.session_present as u8);
    dst.put_u8(p.reason_code.as_u8());
    write_varint(pbuf.len(), dst);
    dst.put_slice(&pbuf);
    Ok(())
}

fn encode_subscribe(
    p: &SubscribePacket,
    is_v5: bool,
    dst: &mut BytesMut,
) -> Result<(), CodecError> {
    let mut body = BytesMut::with_capacity(32);
    body.put_u16(p.packet_id);
    if is_v5 {
        let mut pbuf = BytesMut::new();
        if let Some(props) = &p.properties {
            validate_user_properties(&props.user_properties)?;
            if let Some(sid) = props.subscription_identifier {
                pbuf.put_u8(PropertyId::SubscriptionIdentifier as u8);
                write_varint(sid as usize, &mut pbuf);
            }
            for (k, v) in &props.user_properties {
                pbuf.put_u8(PropertyId::UserProperty as u8);
                write_mqtt_str(k, &mut pbuf);
                write_mqtt_str(v, &mut pbuf);
            }
        }
        write_varint(pbuf.len(), &mut body);
        body.put_slice(&pbuf);
    }
    for (filter, opts) in &p.filters {
        mqtt_len(filter.len())?;
        write_mqtt_str(filter, &mut body);
        body.put_u8(opts.to_byte(is_v5));
    }
    check_remaining_len(body.len())?;
    dst.put_u8(0x82);
    write_varint(body.len(), dst);
    dst.put_slice(&body);
    Ok(())
}

fn encode_suback(p: &SubAckPacket, is_v5: bool, dst: &mut BytesMut) -> Result<(), CodecError> {
    let prop_len = if is_v5 {
        p.properties
            .as_deref()
            .map(checked_ack_props_len)
            .transpose()?
            .unwrap_or(0)
    } else {
        0
    };
    let prop_section = if is_v5 {
        varint_len(prop_len) + prop_len
    } else {
        0
    };
    let remaining_len = 2 + prop_section + p.return_codes.len();
    check_remaining_len(remaining_len)?;
    dst.reserve(1 + varint_len(remaining_len) + remaining_len);
    dst.put_u8(0x90);
    write_varint(remaining_len, dst);
    dst.put_u16(p.packet_id);
    if is_v5 {
        write_varint(prop_len, dst);
        if let Some(props) = p.properties.as_deref() {
            if prop_len > 0 {
                write_ack_props(props, dst);
            }
        }
    }
    for &rc in &p.return_codes {
        let byte = if is_v5 {
            rc.as_u8()
        } else {
            match rc {
                ReasonCode::Success => 0x00,
                ReasonCode::GrantedQoS1 => 0x01,
                ReasonCode::GrantedQoS2 => 0x02,
                _ => 0x80,
            }
        };
        dst.put_u8(byte);
    }
    Ok(())
}

fn encode_unsubscribe(
    p: &UnsubscribePacket,
    is_v5: bool,
    dst: &mut BytesMut,
) -> Result<(), CodecError> {
    let mut body = BytesMut::with_capacity(32);
    body.put_u16(p.packet_id);
    if is_v5 {
        let mut pbuf = BytesMut::new();
        if let Some(props) = &p.properties {
            validate_user_properties(&props.user_properties)?;
            for (k, v) in &props.user_properties {
                pbuf.put_u8(PropertyId::UserProperty as u8);
                write_mqtt_str(k, &mut pbuf);
                write_mqtt_str(v, &mut pbuf);
            }
        }
        write_varint(pbuf.len(), &mut body);
        body.put_slice(&pbuf);
    }
    for filter in &p.filters {
        mqtt_len(filter.len())?;
        write_mqtt_str(filter, &mut body);
    }
    check_remaining_len(body.len())?;
    dst.put_u8(0xA2);
    write_varint(body.len(), dst);
    dst.put_slice(&body);
    Ok(())
}

fn encode_unsuback(p: &UnsubAckPacket, is_v5: bool, dst: &mut BytesMut) -> Result<(), CodecError> {
    if !is_v5 {
        dst.reserve(4);
        dst.put_u8(0xB0);
        dst.put_u8(2);
        dst.put_u16(p.packet_id);
        return Ok(());
    }
    let prop_len = p
        .properties
        .as_deref()
        .map(checked_ack_props_len)
        .transpose()?
        .unwrap_or(0);
    let remaining_len = 2 + varint_len(prop_len) + prop_len + p.reason_codes.len();
    check_remaining_len(remaining_len)?;
    dst.reserve(1 + varint_len(remaining_len) + remaining_len);
    dst.put_u8(0xB0);
    write_varint(remaining_len, dst);
    dst.put_u16(p.packet_id);
    write_varint(prop_len, dst);
    if let Some(props) = p.properties.as_deref() {
        if prop_len > 0 {
            write_ack_props(props, dst);
        }
    }
    for &rc in &p.reason_codes {
        dst.put_u8(rc.as_u8());
    }
    Ok(())
}

fn encode_disconnect(
    p: &DisconnectPacket,
    is_v5: bool,
    dst: &mut BytesMut,
) -> Result<(), CodecError> {
    if !is_v5 {
        dst.reserve(2);
        dst.put_u8(0xE0);
        dst.put_u8(0);
        return Ok(());
    }
    let non_empty_props = p.properties.as_deref().filter(|pr| !pr.is_empty());
    if p.reason_code == ReasonCode::Success && non_empty_props.is_none() {
        dst.reserve(2);
        dst.put_u8(0xE0);
        dst.put_u8(0);
        return Ok(());
    }
    let Some(props) = non_empty_props else {
        dst.reserve(3);
        dst.put_u8(0xE0);
        dst.put_u8(1);
        dst.put_u8(p.reason_code.as_u8());
        return Ok(());
    };
    let pbuf = encode_disconnect_props(props)?;
    let remaining_len = 1 + varint_len(pbuf.len()) + pbuf.len();
    check_remaining_len(remaining_len)?;
    dst.reserve(1 + varint_len(remaining_len) + remaining_len);
    dst.put_u8(0xE0);
    write_varint(remaining_len, dst);
    dst.put_u8(p.reason_code.as_u8());
    write_varint(pbuf.len(), dst);
    dst.put_slice(&pbuf);
    Ok(())
}

fn encode_auth(p: &AuthPacket, dst: &mut BytesMut) -> Result<(), CodecError> {
    let pbuf = encode_auth_props(p.properties.as_deref())?;
    if p.reason_code == ReasonCode::Success && pbuf.is_empty() {
        dst.put_u8(0xF0);
        dst.put_u8(0);
        return Ok(());
    }
    let remaining_len = 1 + varint_len(pbuf.len()) + pbuf.len();
    check_remaining_len(remaining_len)?;
    dst.reserve(1 + varint_len(remaining_len) + remaining_len);
    dst.put_u8(0xF0);
    write_varint(remaining_len, dst);
    dst.put_u8(p.reason_code.as_u8());
    write_varint(pbuf.len(), dst);
    dst.put_slice(&pbuf);
    Ok(())
}
