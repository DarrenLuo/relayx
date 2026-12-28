//! MQTT 5.0 property decoders and encoders.

use super::{CodecError, SliceReader};
use crate::properties::{
    varint_len, write_mqtt_bytes, write_mqtt_str, write_varint, AckProperties, AuthProperties,
    ConnAckProperties, ConnectProperties, DisconnectProperties, PropertyId, PublishProperties,
    SubscribeProperties, UnsubscribeProperties, WillProperties,
};
use bytes::{BufMut, BytesMut};

pub(super) fn decode_connect_properties(
    r: &mut SliceReader,
) -> Result<Option<Box<ConnectProperties>>, CodecError> {
    let prop_len = r.read_varint()?;
    if prop_len == 0 {
        return Ok(None);
    }
    let mut pr = r.split_sub(prop_len)?;
    let mut props = Box::new(ConnectProperties::default());
    while pr.remaining() > 0 {
        match pr.read_u8()? {
            0x11 => props.session_expiry_interval = Some(pr.read_u32()?),
            0x21 => {
                let v = pr.read_u16()?;
                if v == 0 {
                    return Err(CodecError::ProtocolError("Receive Maximum cannot be 0"));
                }
                props.receive_maximum = Some(v);
            }
            0x27 => {
                let v = pr.read_u32()?;
                if v == 0 {
                    return Err(CodecError::ProtocolError("Maximum Packet Size cannot be 0"));
                }
                props.maximum_packet_size = Some(v);
            }
            0x22 => props.topic_alias_maximum = Some(pr.read_u16()?),
            0x19 => props.request_response_information = Some(pr.read_u8()? != 0),
            0x17 => props.request_problem_information = Some(pr.read_u8()? != 0),
            0x26 => props.user_properties.push((pr.read_str()?, pr.read_str()?)),
            0x15 => props.authentication_method = Some(pr.read_str()?),
            0x16 => props.authentication_data = Some(pr.read_bytes()?),
            _ => return Err(CodecError::MalformedPacket("invalid CONNECT property")),
        }
    }
    Ok(Some(props))
}

pub(super) fn decode_will_properties(
    r: &mut SliceReader,
) -> Result<Option<WillProperties>, CodecError> {
    let prop_len = r.read_varint()?;
    if prop_len == 0 {
        return Ok(None);
    }
    let mut pr = r.split_sub(prop_len)?;
    let mut props = WillProperties::default();
    while pr.remaining() > 0 {
        match pr.read_u8()? {
            0x18 => props.will_delay_interval = Some(pr.read_u32()?),
            0x01 => props.payload_format_indicator = Some(pr.read_u8()?),
            0x02 => props.message_expiry_interval = Some(pr.read_u32()?),
            0x03 => props.content_type = Some(pr.read_str()?),
            0x08 => props.response_topic = Some(pr.read_str()?),
            0x09 => props.correlation_data = Some(pr.read_bytes()?),
            0x26 => props.user_properties.push((pr.read_str()?, pr.read_str()?)),
            _ => return Err(CodecError::MalformedPacket("invalid WILL property")),
        }
    }
    Ok(Some(props))
}

pub(super) fn decode_connack_properties(
    r: &mut SliceReader,
) -> Result<Option<Box<ConnAckProperties>>, CodecError> {
    let prop_len = r.read_varint()?;
    if prop_len == 0 {
        return Ok(None);
    }
    let mut pr = r.split_sub(prop_len)?;
    let mut props = Box::new(ConnAckProperties::default());
    while pr.remaining() > 0 {
        match pr.read_u8()? {
            0x11 => props.session_expiry_interval = Some(pr.read_u32()?),
            0x21 => props.receive_maximum = Some(pr.read_u16()?),
            0x24 => {
                let v = pr.read_u8()?;
                // Older brokers explicitly send 2 instead of omitting this property.
                if v > 2 {
                    return Err(CodecError::ProtocolError(
                        "invalid maximum_qos (must be 0, 1 or 2)",
                    ));
                }
                props.maximum_qos = Some(v);
            }
            0x25 => props.retain_available = Some(pr.read_u8()? != 0),
            0x27 => props.maximum_packet_size = Some(pr.read_u32()?),
            0x12 => props.assigned_client_identifier = Some(pr.read_str()?),
            0x22 => props.topic_alias_maximum = Some(pr.read_u16()?),
            0x1F => props.reason_string = Some(pr.read_str()?),
            0x26 => props.user_properties.push((pr.read_str()?, pr.read_str()?)),
            0x28 => props.wildcard_subscription_available = Some(pr.read_u8()? != 0),
            0x29 => props.subscription_identifier_available = Some(pr.read_u8()? != 0),
            0x2A => props.shared_subscription_available = Some(pr.read_u8()? != 0),
            0x13 => props.server_keep_alive = Some(pr.read_u16()?),
            0x1A => props.response_information = Some(pr.read_str()?),
            0x1C => props.server_reference = Some(pr.read_str()?),
            0x15 => props.authentication_method = Some(pr.read_str()?),
            0x16 => props.authentication_data = Some(pr.read_bytes()?),
            _ => return Err(CodecError::MalformedPacket("invalid CONNACK property")),
        }
    }
    Ok(Some(props))
}

#[inline]
pub(super) fn decode_publish_properties(
    r: &mut SliceReader,
) -> Result<Option<Box<PublishProperties>>, CodecError> {
    let prop_len = r.read_varint()?;
    if prop_len == 0 {
        return Ok(None);
    }
    let mut pr = r.split_sub(prop_len)?;
    let mut props = Box::new(PublishProperties::default());
    while pr.remaining() > 0 {
        match pr.read_u8()? {
            0x01 => props.payload_format_indicator = Some(pr.read_u8()?),
            0x02 => props.message_expiry_interval = Some(pr.read_u32()?),
            0x23 => {
                let alias = pr.read_u16()?;
                if alias == 0 {
                    return Err(CodecError::ProtocolError("Topic Alias cannot be 0"));
                }
                props.topic_alias = Some(alias);
            }
            0x08 => props.response_topic = Some(pr.read_str()?),
            0x09 => props.correlation_data = Some(pr.read_bytes()?),
            0x26 => props.user_properties.push((pr.read_str()?, pr.read_str()?)),
            0x0B => {
                let sub_id = pr.read_varint()? as u32;
                if sub_id == 0 {
                    return Err(CodecError::ProtocolError(
                        "Subscription Identifier cannot be 0",
                    ));
                }
                props.subscription_identifiers.push(sub_id);
            }
            0x03 => props.content_type = Some(pr.read_str()?),
            _ => return Err(CodecError::MalformedPacket("invalid PUBLISH property")),
        }
    }
    Ok(Some(props))
}

pub(super) fn decode_subscribe_properties(
    r: &mut SliceReader,
) -> Result<Option<Box<SubscribeProperties>>, CodecError> {
    let prop_len = r.read_varint()?;
    if prop_len == 0 {
        return Ok(None);
    }
    let mut pr = r.split_sub(prop_len)?;
    let mut props = Box::new(SubscribeProperties::default());
    while pr.remaining() > 0 {
        match pr.read_u8()? {
            0x0B => {
                let sub_id = pr.read_varint()? as u32;
                if sub_id == 0 {
                    return Err(CodecError::ProtocolError(
                        "Subscription Identifier cannot be 0",
                    ));
                }
                props.subscription_identifier = Some(sub_id);
            }
            0x26 => props.user_properties.push((pr.read_str()?, pr.read_str()?)),
            _ => return Err(CodecError::MalformedPacket("invalid SUBSCRIBE property")),
        }
    }
    Ok(Some(props))
}

pub(super) fn decode_unsubscribe_properties(
    r: &mut SliceReader,
) -> Result<Option<Box<UnsubscribeProperties>>, CodecError> {
    let prop_len = r.read_varint()?;
    if prop_len == 0 {
        return Ok(None);
    }
    let mut pr = r.split_sub(prop_len)?;
    let mut props = Box::new(UnsubscribeProperties::default());
    while pr.remaining() > 0 {
        match pr.read_u8()? {
            0x26 => props.user_properties.push((pr.read_str()?, pr.read_str()?)),
            _ => return Err(CodecError::MalformedPacket("invalid UNSUBSCRIBE property")),
        }
    }
    Ok(Some(props))
}

pub(super) fn decode_ack_properties(
    r: &mut SliceReader,
) -> Result<Option<Box<AckProperties>>, CodecError> {
    let prop_len = r.read_varint()?;
    if prop_len == 0 {
        return Ok(None);
    }
    let mut pr = r.split_sub(prop_len)?;
    let mut props = Box::new(AckProperties::default());
    while pr.remaining() > 0 {
        match pr.read_u8()? {
            0x1F => props.reason_string = Some(pr.read_str()?),
            0x26 => props.user_properties.push((pr.read_str()?, pr.read_str()?)),
            _ => return Err(CodecError::MalformedPacket("invalid ACK property")),
        }
    }
    Ok(Some(props))
}

pub(super) fn decode_disconnect_properties(
    r: &mut SliceReader,
) -> Result<Option<Box<DisconnectProperties>>, CodecError> {
    let prop_len = r.read_varint()?;
    if prop_len == 0 {
        return Ok(None);
    }
    let mut pr = r.split_sub(prop_len)?;
    let mut props = Box::new(DisconnectProperties::default());
    while pr.remaining() > 0 {
        match pr.read_u8()? {
            0x11 => props.session_expiry_interval = Some(pr.read_u32()?),
            0x1F => props.reason_string = Some(pr.read_str()?),
            0x26 => props.user_properties.push((pr.read_str()?, pr.read_str()?)),
            0x1C => props.server_reference = Some(pr.read_str()?),
            _ => return Err(CodecError::MalformedPacket("invalid DISCONNECT property")),
        }
    }
    Ok(Some(props))
}

pub(super) fn decode_auth_properties(
    r: &mut SliceReader,
) -> Result<Option<Box<AuthProperties>>, CodecError> {
    let prop_len = r.read_varint()?;
    if prop_len == 0 {
        return Ok(None);
    }
    let mut pr = r.split_sub(prop_len)?;
    let mut props = Box::new(AuthProperties::default());
    while pr.remaining() > 0 {
        match pr.read_u8()? {
            0x15 => props.authentication_method = Some(pr.read_str()?),
            0x16 => props.authentication_data = Some(pr.read_bytes()?),
            0x1F => props.reason_string = Some(pr.read_str()?),
            0x26 => props.user_properties.push((pr.read_str()?, pr.read_str()?)),
            _ => return Err(CodecError::MalformedPacket("invalid AUTH property")),
        }
    }
    Ok(Some(props))
}

pub(super) fn publish_props_len(p: &PublishProperties) -> usize {
    let mut n = 0;
    if p.payload_format_indicator.is_some() {
        n += 2;
    }
    if p.message_expiry_interval.is_some() {
        n += 5;
    }
    if p.topic_alias.is_some() {
        n += 3;
    }
    if let Some(rt) = &p.response_topic {
        n += 3 + rt.len();
    }
    if let Some(cd) = &p.correlation_data {
        n += 3 + cd.len();
    }
    for (k, v) in &p.user_properties {
        n += 5 + k.len() + v.len();
    }
    for &sid in &p.subscription_identifiers {
        n += 1 + varint_len(sid as usize);
    }
    if let Some(ct) = &p.content_type {
        n += 3 + ct.len();
    }
    n
}

pub(super) fn write_publish_props(p: &PublishProperties, dst: &mut BytesMut) {
    put_opt_u8(
        dst,
        PropertyId::PayloadFormatIndicator,
        p.payload_format_indicator,
    );
    put_opt_u32(
        dst,
        PropertyId::MessageExpiryInterval,
        p.message_expiry_interval,
    );
    put_opt_u16(dst, PropertyId::TopicAlias, p.topic_alias);
    put_opt_str(dst, PropertyId::ResponseTopic, p.response_topic.as_deref());
    put_opt_bytes(
        dst,
        PropertyId::CorrelationData,
        p.correlation_data.as_deref(),
    );
    put_user_props(dst, &p.user_properties);
    for &sid in &p.subscription_identifiers {
        dst.put_u8(PropertyId::SubscriptionIdentifier as u8);
        write_varint(sid as usize, dst);
    }
    put_opt_str(dst, PropertyId::ContentType, p.content_type.as_deref());
}

pub(super) fn ack_props_len(p: &AckProperties) -> usize {
    let mut n = 0;
    if let Some(rs) = &p.reason_string {
        n += 3 + rs.len();
    }
    for (k, v) in &p.user_properties {
        n += 5 + k.len() + v.len();
    }
    n
}

pub(super) fn write_ack_props(p: &AckProperties, dst: &mut BytesMut) {
    put_opt_str(dst, PropertyId::ReasonString, p.reason_string.as_deref());
    put_user_props(dst, &p.user_properties);
}

pub(super) fn encode_connect_props(props: Option<&ConnectProperties>) -> BytesMut {
    let mut dst = BytesMut::new();
    let Some(p) = props else { return dst };
    put_opt_u32(
        &mut dst,
        PropertyId::SessionExpiryInterval,
        p.session_expiry_interval,
    );
    put_opt_u16(&mut dst, PropertyId::ReceiveMaximum, p.receive_maximum);
    put_opt_u32(
        &mut dst,
        PropertyId::MaximumPacketSize,
        p.maximum_packet_size,
    );
    put_opt_u16(
        &mut dst,
        PropertyId::TopicAliasMaximum,
        p.topic_alias_maximum,
    );
    put_opt_bool(
        &mut dst,
        PropertyId::RequestResponseInformation,
        p.request_response_information,
    );
    put_opt_bool(
        &mut dst,
        PropertyId::RequestProblemInformation,
        p.request_problem_information,
    );
    put_user_props(&mut dst, &p.user_properties);
    put_opt_str(
        &mut dst,
        PropertyId::AuthenticationMethod,
        p.authentication_method.as_deref(),
    );
    put_opt_bytes(
        &mut dst,
        PropertyId::AuthenticationData,
        p.authentication_data.as_deref(),
    );
    dst
}

pub(super) fn encode_will_props(props: Option<&WillProperties>) -> BytesMut {
    let mut dst = BytesMut::new();
    let Some(wp) = props else { return dst };
    put_opt_u32(
        &mut dst,
        PropertyId::WillDelayInterval,
        wp.will_delay_interval,
    );
    put_opt_u8(
        &mut dst,
        PropertyId::PayloadFormatIndicator,
        wp.payload_format_indicator,
    );
    put_opt_u32(
        &mut dst,
        PropertyId::MessageExpiryInterval,
        wp.message_expiry_interval,
    );
    put_opt_str(
        &mut dst,
        PropertyId::ContentType,
        wp.content_type.as_deref(),
    );
    put_opt_str(
        &mut dst,
        PropertyId::ResponseTopic,
        wp.response_topic.as_deref(),
    );
    put_opt_bytes(
        &mut dst,
        PropertyId::CorrelationData,
        wp.correlation_data.as_deref(),
    );
    put_user_props(&mut dst, &wp.user_properties);
    dst
}

pub(super) fn encode_connack_props(props: Option<&ConnAckProperties>) -> BytesMut {
    let mut dst = BytesMut::new();
    let Some(p) = props else { return dst };
    put_opt_u32(
        &mut dst,
        PropertyId::SessionExpiryInterval,
        p.session_expiry_interval,
    );
    put_opt_u16(&mut dst, PropertyId::ReceiveMaximum, p.receive_maximum);
    put_opt_u8(
        &mut dst,
        PropertyId::MaximumQoS,
        p.maximum_qos.filter(|&qos| qos <= 1),
    );
    put_opt_bool(&mut dst, PropertyId::RetainAvailable, p.retain_available);
    put_opt_u32(
        &mut dst,
        PropertyId::MaximumPacketSize,
        p.maximum_packet_size,
    );
    put_opt_str(
        &mut dst,
        PropertyId::AssignedClientIdentifier,
        p.assigned_client_identifier.as_deref(),
    );
    put_opt_u16(
        &mut dst,
        PropertyId::TopicAliasMaximum,
        p.topic_alias_maximum,
    );
    put_opt_str(
        &mut dst,
        PropertyId::ReasonString,
        p.reason_string.as_deref(),
    );
    put_user_props(&mut dst, &p.user_properties);
    put_opt_bool(
        &mut dst,
        PropertyId::WildcardSubscriptionAvailable,
        p.wildcard_subscription_available,
    );
    put_opt_bool(
        &mut dst,
        PropertyId::SubscriptionIdentifierAvailable,
        p.subscription_identifier_available,
    );
    put_opt_bool(
        &mut dst,
        PropertyId::SharedSubscriptionAvailable,
        p.shared_subscription_available,
    );
    put_opt_u16(&mut dst, PropertyId::ServerKeepAlive, p.server_keep_alive);
    put_opt_str(
        &mut dst,
        PropertyId::ResponseInformation,
        p.response_information.as_deref(),
    );
    put_opt_str(
        &mut dst,
        PropertyId::ServerReference,
        p.server_reference.as_deref(),
    );
    put_opt_str(
        &mut dst,
        PropertyId::AuthenticationMethod,
        p.authentication_method.as_deref(),
    );
    put_opt_bytes(
        &mut dst,
        PropertyId::AuthenticationData,
        p.authentication_data.as_deref(),
    );
    dst
}

pub(super) fn encode_disconnect_props(p: &DisconnectProperties) -> BytesMut {
    let mut dst = BytesMut::new();
    put_opt_u32(
        &mut dst,
        PropertyId::SessionExpiryInterval,
        p.session_expiry_interval,
    );
    put_opt_str(
        &mut dst,
        PropertyId::ReasonString,
        p.reason_string.as_deref(),
    );
    put_user_props(&mut dst, &p.user_properties);
    put_opt_str(
        &mut dst,
        PropertyId::ServerReference,
        p.server_reference.as_deref(),
    );
    dst
}

pub(super) fn encode_auth_props(props: Option<&AuthProperties>) -> BytesMut {
    let mut dst = BytesMut::new();
    let Some(p) = props else { return dst };
    put_opt_str(
        &mut dst,
        PropertyId::AuthenticationMethod,
        p.authentication_method.as_deref(),
    );
    put_opt_bytes(
        &mut dst,
        PropertyId::AuthenticationData,
        p.authentication_data.as_deref(),
    );
    put_opt_str(
        &mut dst,
        PropertyId::ReasonString,
        p.reason_string.as_deref(),
    );
    put_user_props(&mut dst, &p.user_properties);
    dst
}

fn put_opt_u8(dst: &mut BytesMut, id: PropertyId, v: Option<u8>) {
    if let Some(val) = v {
        dst.put_u8(id as u8);
        dst.put_u8(val);
    }
}

fn put_opt_bool(dst: &mut BytesMut, id: PropertyId, v: Option<bool>) {
    if let Some(val) = v {
        dst.put_u8(id as u8);
        dst.put_u8(val as u8);
    }
}

fn put_opt_u16(dst: &mut BytesMut, id: PropertyId, v: Option<u16>) {
    if let Some(val) = v {
        dst.put_u8(id as u8);
        dst.put_u16(val);
    }
}

fn put_opt_u32(dst: &mut BytesMut, id: PropertyId, v: Option<u32>) {
    if let Some(val) = v {
        dst.put_u8(id as u8);
        dst.put_u32(val);
    }
}

fn put_opt_str(dst: &mut BytesMut, id: PropertyId, v: Option<&str>) {
    if let Some(val) = v {
        dst.put_u8(id as u8);
        write_mqtt_str(val, dst);
    }
}

fn put_opt_bytes(dst: &mut BytesMut, id: PropertyId, v: Option<&[u8]>) {
    if let Some(val) = v {
        dst.put_u8(id as u8);
        write_mqtt_bytes(val, dst);
    }
}

fn put_user_props(dst: &mut BytesMut, props: &[(crate::types::MqttStr, crate::types::MqttStr)]) {
    for (k, v) in props {
        dst.put_u8(PropertyId::UserProperty as u8);
        write_mqtt_str(k, dst);
        write_mqtt_str(v, dst);
    }
}
