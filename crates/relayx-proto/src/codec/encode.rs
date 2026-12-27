//! High-speed MQTT 3.1 / 3.1.1 / 5.0 control packet serializers.

use super::props::{
    ack_props_len, encode_auth_props, encode_connack_props, encode_connect_props,
    encode_disconnect_props, encode_will_props, publish_props_len, write_ack_props,
    write_publish_props,
};
use super::PublishFrame;
use crate::packet::{
    AuthPacket, ConnAckPacket, ConnectPacket, DisconnectPacket, Packet, PublishPacket,
    SubAckPacket, SubscribePacket, UnsubAckPacket, UnsubscribePacket,
};
use crate::properties::{
    varint_len, write_mqtt_bytes, write_mqtt_str, write_varint, AckProperties, PropertyId,
};
use crate::types::{ProtocolVersion, QoS, ReasonCode};
use bytes::{BufMut, BytesMut};

/// Encode any MQTT control packet directly into `dst` with minimal allocations.
#[inline]
pub fn encode_packet(packet: &Packet, version: ProtocolVersion, dst: &mut BytesMut) {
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
        }
        Packet::PingResp => {
            dst.put_u8(0xD0);
            dst.put_u8(0x00);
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
    let is_v5 = version.is_v5();
    let header_byte =
        0x30 | ((frame.dup as u8) << 3) | (frame.qos.as_u8() << 1) | (frame.retain as u8);

    let prop_len = if is_v5 {
        frame.properties.map(publish_props_len).unwrap_or(0)
    } else {
        0
    };
    let prop_section_len = if is_v5 {
        varint_len(prop_len) + prop_len
    } else {
        0
    };

    let topic_len = frame.topic.len();
    let pkt_id_len = if frame.qos != QoS::AtMostOnce { 2 } else { 0 };
    let remaining_len = 2 + topic_len + pkt_id_len + prop_section_len + frame.payload.len();

    dst.reserve(1 + varint_len(remaining_len) + remaining_len);
    dst.put_u8(header_byte);
    write_varint(remaining_len, dst);
    dst.put_u16(topic_len as u16);
    dst.put_slice(frame.topic.as_bytes());
    if frame.qos != QoS::AtMostOnce {
        dst.put_u16(frame.packet_id.unwrap_or(1));
    }
    if is_v5 {
        write_varint(prop_len, dst);
        if let Some(p) = frame.properties {
            if prop_len > 0 {
                write_publish_props(p, dst);
            }
        }
    }
    dst.put_slice(frame.payload);
}

#[inline]
fn encode_publish(p: &PublishPacket, version: ProtocolVersion, dst: &mut BytesMut) {
    encode_publish_frame(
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
    );
}

#[inline]
fn encode_simple_ack(
    fixed_hdr: u8,
    packet_id: u16,
    reason_code: ReasonCode,
    props: Option<&AckProperties>,
    is_v5: bool,
    dst: &mut BytesMut,
) {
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
        return;
    }

    let Some(p) = non_empty_props else {
        dst.reserve(5);
        dst.put_u8(fixed_hdr);
        dst.put_u8(3);
        dst.put_u16(packet_id);
        dst.put_u8(reason_code.as_u8());
        return;
    };

    let prop_len = ack_props_len(p);
    let remaining_len = 2 + 1 + varint_len(prop_len) + prop_len;
    dst.reserve(1 + varint_len(remaining_len) + remaining_len);
    dst.put_u8(fixed_hdr);
    write_varint(remaining_len, dst);
    dst.put_u16(packet_id);
    dst.put_u8(reason_code.as_u8());
    write_varint(prop_len, dst);
    write_ack_props(p, dst);
}

fn encode_connect(p: &ConnectPacket, dst: &mut BytesMut) {
    let is_v5 = p.protocol_version.is_v5();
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
        let pbuf = encode_connect_props(p.properties.as_deref());
        write_varint(pbuf.len(), &mut body);
        body.put_slice(&pbuf);
    }

    write_mqtt_str(&p.client_id, &mut body);
    if let Some(w) = &p.will {
        if is_v5 {
            let wbuf = encode_will_props(w.properties.as_ref());
            write_varint(wbuf.len(), &mut body);
            body.put_slice(&wbuf);
        }
        write_mqtt_str(&w.topic, &mut body);
        write_mqtt_bytes(&w.payload, &mut body);
    }
    if let Some(u) = &p.username {
        write_mqtt_str(u, &mut body);
    }
    if let Some(pw) = &p.password {
        write_mqtt_bytes(pw, &mut body);
    }

    dst.put_u8(0x10);
    write_varint(body.len(), dst);
    dst.put_slice(&body);
}

fn encode_connack(p: &ConnAckPacket, is_v5: bool, dst: &mut BytesMut) {
    if !is_v5 {
        dst.reserve(4);
        dst.put_u8(0x20);
        dst.put_u8(2);
        dst.put_u8(p.session_present as u8);
        dst.put_u8(p.reason_code.to_v3_connack_code());
        return;
    }

    let pbuf = encode_connack_props(p.properties.as_deref());
    let remaining_len = 2 + varint_len(pbuf.len()) + pbuf.len();
    dst.reserve(1 + varint_len(remaining_len) + remaining_len);
    dst.put_u8(0x20);
    write_varint(remaining_len, dst);
    dst.put_u8(p.session_present as u8);
    dst.put_u8(p.reason_code.as_u8());
    write_varint(pbuf.len(), dst);
    dst.put_slice(&pbuf);
}

fn encode_subscribe(p: &SubscribePacket, is_v5: bool, dst: &mut BytesMut) {
    let mut body = BytesMut::with_capacity(32);
    body.put_u16(p.packet_id);
    if is_v5 {
        let mut pbuf = BytesMut::new();
        if let Some(props) = &p.properties {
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
        write_mqtt_str(filter, &mut body);
        body.put_u8(opts.to_byte(is_v5));
    }
    dst.put_u8(0x82);
    write_varint(body.len(), dst);
    dst.put_slice(&body);
}

fn encode_suback(p: &SubAckPacket, is_v5: bool, dst: &mut BytesMut) {
    let prop_len = if is_v5 {
        p.properties.as_deref().map(ack_props_len).unwrap_or(0)
    } else {
        0
    };
    let prop_section = if is_v5 {
        varint_len(prop_len) + prop_len
    } else {
        0
    };
    let remaining_len = 2 + prop_section + p.return_codes.len();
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
}

fn encode_unsubscribe(p: &UnsubscribePacket, is_v5: bool, dst: &mut BytesMut) {
    let mut body = BytesMut::with_capacity(32);
    body.put_u16(p.packet_id);
    if is_v5 {
        let mut pbuf = BytesMut::new();
        if let Some(props) = &p.properties {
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
        write_mqtt_str(filter, &mut body);
    }
    dst.put_u8(0xA2);
    write_varint(body.len(), dst);
    dst.put_slice(&body);
}

fn encode_unsuback(p: &UnsubAckPacket, is_v5: bool, dst: &mut BytesMut) {
    if !is_v5 {
        dst.reserve(4);
        dst.put_u8(0xB0);
        dst.put_u8(2);
        dst.put_u16(p.packet_id);
        return;
    }
    let prop_len = p.properties.as_deref().map(ack_props_len).unwrap_or(0);
    let remaining_len = 2 + varint_len(prop_len) + prop_len + p.reason_codes.len();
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
}

fn encode_disconnect(p: &DisconnectPacket, is_v5: bool, dst: &mut BytesMut) {
    if !is_v5 {
        dst.reserve(2);
        dst.put_u8(0xE0);
        dst.put_u8(0);
        return;
    }
    let non_empty_props = p.properties.as_deref().filter(|pr| !pr.is_empty());
    if p.reason_code == ReasonCode::Success && non_empty_props.is_none() {
        dst.reserve(2);
        dst.put_u8(0xE0);
        dst.put_u8(0);
        return;
    }
    let Some(props) = non_empty_props else {
        dst.reserve(3);
        dst.put_u8(0xE0);
        dst.put_u8(1);
        dst.put_u8(p.reason_code.as_u8());
        return;
    };
    let pbuf = encode_disconnect_props(props);
    let remaining_len = 1 + varint_len(pbuf.len()) + pbuf.len();
    dst.reserve(1 + varint_len(remaining_len) + remaining_len);
    dst.put_u8(0xE0);
    write_varint(remaining_len, dst);
    dst.put_u8(p.reason_code.as_u8());
    write_varint(pbuf.len(), dst);
    dst.put_slice(&pbuf);
}

fn encode_auth(p: &AuthPacket, dst: &mut BytesMut) {
    let pbuf = encode_auth_props(p.properties.as_deref());
    if p.reason_code == ReasonCode::Success && pbuf.is_empty() {
        dst.put_u8(0xF0);
        dst.put_u8(0);
        return;
    }
    let remaining_len = 1 + varint_len(pbuf.len()) + pbuf.len();
    dst.reserve(1 + varint_len(remaining_len) + remaining_len);
    dst.put_u8(0xF0);
    write_varint(remaining_len, dst);
    dst.put_u8(p.reason_code.as_u8());
    write_varint(pbuf.len(), dst);
    dst.put_slice(&pbuf);
}
