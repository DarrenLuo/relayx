use super::*;
use crate::packet::{AuthPacket, ConnectPacket, Packet, PublishPacket, WillMessage};
use crate::properties::{AuthProperties, ConnectProperties, PublishProperties, WillProperties};
use crate::types::{MqttStr, ProtocolVersion, QoS, ReasonCode};
use bytes::{Bytes, BytesMut};

#[test]
fn connack_maximum_qos_wire_values() -> Result<(), CodecError> {
    let opts = DecodeOptions {
        protocol_version: ProtocolVersion::V5,
        ..Default::default()
    };
    for qos in [0, 1, 2, 3, u8::MAX] {
        let packet = Packet::ConnAck(crate::packet::ConnAckPacket {
            session_present: false,
            reason_code: ReasonCode::Success,
            properties: Some(Box::new(crate::properties::ConnAckProperties {
                maximum_qos: Some(qos),
                ..Default::default()
            })),
        });
        let mut buf = BytesMut::new();
        encode_packet(&packet, ProtocolVersion::V5, &mut buf);
        let wire = [0x20, 5, 0, 0, 2, 0x24, qos];
        if qos <= 1 {
            assert_eq!(buf.as_ref(), wire);
        } else {
            assert_eq!(buf.as_ref(), [0x20, 3, 0, 0, 0]);
        }
        let mut received = BytesMut::from(wire.as_slice());
        if qos <= 2 {
            assert_eq!(decode_packet(&mut received, opts)?, Some(packet));
        } else {
            assert_eq!(
                decode_packet(&mut received, opts),
                Err(CodecError::ProtocolError(
                    "invalid maximum_qos (must be 0, 1 or 2)"
                ))
            );
        }
    }
    Ok(())
}

#[test]
fn test_roundtrip_v311_and_v5() {
    let mut buf = BytesMut::new();

    let conn = Packet::Connect(ConnectPacket {
        protocol_version: ProtocolVersion::V5,
        clean_start: true,
        keep_alive: 60,
        client_id: MqttStr::from("client-1"),
        username: Some(MqttStr::from("alice")),
        password: Some(Bytes::from_static(b"secret")),
        will: Some(Box::new(WillMessage {
            topic: MqttStr::from("status/client-1"),
            payload: Bytes::from_static(b"offline"),
            qos: QoS::AtLeastOnce,
            retain: true,
            properties: Some(WillProperties {
                will_delay_interval: Some(10),
                ..Default::default()
            }),
        })),
        properties: Some(Box::new(ConnectProperties {
            session_expiry_interval: Some(300),
            receive_maximum: Some(128),
            ..Default::default()
        })),
    });
    encode_packet(&conn, ProtocolVersion::V5, &mut buf);
    let opts = DecodeOptions {
        protocol_version: ProtocolVersion::V5,
        max_packet_size: 1024 * 1024,
    };
    assert_eq!(decode_packet(&mut buf, opts).unwrap().unwrap(), conn);

    let pub_pkt = Packet::Publish(PublishPacket {
        dup: false,
        qos: QoS::ExactlyOnce,
        retain: true,
        topic: MqttStr::from("sensors/1/temp"),
        packet_id: Some(42),
        payload: Bytes::from_static(b"23.5"),
        properties: Some(Box::new(PublishProperties {
            message_expiry_interval: Some(60),
            content_type: Some(MqttStr::from("text/plain")),
            user_properties: vec![(MqttStr::from("k"), MqttStr::from("v"))],
            subscription_identifiers: vec![7],
            ..Default::default()
        })),
    });
    encode_packet(&pub_pkt, ProtocolVersion::V5, &mut buf);
    assert_eq!(decode_packet(&mut buf, opts).unwrap().unwrap(), pub_pkt);

    // Direct zero-alloc PublishFrame encoding matches PublishPacket identically.
    let mut frame_buf = BytesMut::new();
    encode_publish_frame(
        PublishFrame {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: "a/b",
            packet_id: Some(9),
            payload: b"ok",
            properties: None,
        },
        ProtocolVersion::V311,
        &mut frame_buf,
    );
    let decoded = decode_packet(
        &mut frame_buf,
        DecodeOptions {
            protocol_version: ProtocolVersion::V311,
            max_packet_size: 1024,
        },
    )
    .unwrap()
    .unwrap();
    assert!(matches!(decoded, Packet::Publish(p) if p.topic == "a/b" && p.packet_id == Some(9)));
}

#[test]
fn test_auth_packet_v5_roundtrip_and_validation() {
    let mut buf = BytesMut::new();
    let opts_v5 = DecodeOptions {
        protocol_version: ProtocolVersion::V5,
        max_packet_size: 1024 * 1024,
    };

    for rc in [
        ReasonCode::Success,
        ReasonCode::ContinueAuthentication,
        ReasonCode::ReAuthenticate,
    ] {
        let auth = Packet::Auth(AuthPacket {
            reason_code: rc,
            properties: Some(Box::new(AuthProperties {
                authentication_method: Some(MqttStr::from("SCRAM-SHA-256")),
                authentication_data: Some(Bytes::from_static(b"challenge-data")),
                reason_string: Some(MqttStr::from("step")),
                user_properties: vec![(MqttStr::from("k"), MqttStr::from("v"))],
            })),
        });
        buf.clear();
        encode_packet(&auth, ProtocolVersion::V5, &mut buf);
        assert_eq!(decode_packet(&mut buf, opts_v5).unwrap().unwrap(), auth);
    }

    // Compact AUTH Success (0xF0 0x00)
    buf.clear();
    encode_packet(
        &Packet::Auth(AuthPacket {
            reason_code: ReasonCode::Success,
            properties: None,
        }),
        ProtocolVersion::V5,
        &mut buf,
    );
    assert_eq!(&buf[..], &[0xF0, 0x00]);
    assert_eq!(
        decode_packet(&mut buf, opts_v5).unwrap().unwrap(),
        Packet::Auth(AuthPacket {
            reason_code: ReasonCode::Success,
            properties: None,
        })
    );

    // Invalid AUTH reason code (0x80) must be rejected with ProtocolError
    let mut bad = BytesMut::from(&[0xF0u8, 0x02, 0x80, 0x00][..]);
    assert!(matches!(
        decode_packet(&mut bad, opts_v5),
        Err(CodecError::ProtocolError(_))
    ));

    // AUTH in MQTT 3.1.1 must be rejected
    let mut v3_auth = BytesMut::from(&[0xF0u8, 0x00][..]);
    assert!(matches!(
        decode_packet(
            &mut v3_auth,
            DecodeOptions {
                protocol_version: ProtocolVersion::V311,
                max_packet_size: 1024,
            }
        ),
        Err(CodecError::ProtocolError(_))
    ));
}

#[test]
fn connect_properties_are_singletons_except_user_properties() {
    let decode = |bytes: &[u8]| {
        let mut buf = vec![bytes.len() as u8];
        buf.extend_from_slice(bytes);
        props::decode_connect_properties(&mut SliceReader::new(buf.into()))
    };
    for prop in [
        &[0x11, 0, 0, 0, 1][..],
        &[0x21, 0, 1],
        &[0x27, 0, 0, 0, 1],
        &[0x22, 0, 0],
        &[0x19, 1],
        &[0x17, 0],
        &[0x15, 0, 1, b'a'],
        &[0x16, 0, 1, b'b'],
    ] {
        assert!(decode(prop).is_ok());
        assert!(matches!(
            decode(&prop.repeat(2)),
            Err(CodecError::ProtocolError(_))
        ));
    }
    for id in [0x19, 0x17] {
        for byte in [2, 255] {
            assert!(matches!(
                decode(&[id, byte]),
                Err(CodecError::ProtocolError(_))
            ));
        }
    }
    let props = decode(&[0x26, 0, 1, b'k', 0, 1, b'v'].repeat(2))
        .unwrap()
        .unwrap();
    assert_eq!(props.user_properties.len(), 2);
}

#[test]
fn password_only_connect_requires_mqtt5() {
    for (version, name) in [
        (ProtocolVersion::V31, "MQIsdp"),
        (ProtocolVersion::V311, "MQTT"),
        (ProtocolVersion::V5, "MQTT"),
    ] {
        let mut buf = BytesMut::from(&[0x10, 0, 0, name.len() as u8][..]);
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(&[version as u8, 0x42, 0, 60]);
        if version.is_v5() {
            buf.extend_from_slice(&[0]);
        }
        buf.extend_from_slice(&[0, 1, b'c', 0, 1, b'p']);
        buf[1] = (buf.len() - 2) as u8;
        let packet = Packet::Connect(ConnectPacket {
            protocol_version: version,
            clean_start: true,
            keep_alive: 60,
            client_id: "c".into(),
            username: None,
            password: Some(Bytes::from_static(b"p")),
            will: None,
            properties: None,
        });
        let mut dst = BytesMut::from(&b"head"[..]);
        let result = try_encode_packet(&packet, version, &mut dst);
        if version.is_v5() {
            result.unwrap();
            assert_eq!(&dst[4..], buf.as_ref());
        } else {
            assert!(matches!(result, Err(CodecError::ProtocolError(_))));
            assert_eq!(dst.as_ref(), b"head");
        }
        let decoded = decode_packet(&mut buf, DecodeOptions::default());
        if version.is_v5() {
            assert!(matches!(decoded, Ok(Some(Packet::Connect(_)))));
        } else {
            assert!(matches!(decoded, Err(CodecError::MalformedPacket(_))));
        }
    }
}

#[test]
fn publish_length_errors_preserve_prior_frames() {
    let oversized = MqttStr::from("a".repeat(65536));
    let mut dst = BytesMut::from(&b"head"[..]);
    let frame = PublishFrame {
        dup: false,
        qos: QoS::AtMostOnce,
        retain: false,
        topic: &oversized,
        packet_id: None,
        payload: b"p",
        properties: None,
    };
    assert!(try_encode_publish_frame(frame, ProtocolVersion::V311, &mut dst).is_err());
    for packet_id in [None, Some(0)] {
        let invalid = PublishFrame {
            topic: "t",
            qos: QoS::AtLeastOnce,
            packet_id,
            ..frame
        };
        assert!(matches!(
            try_encode_publish_frame(invalid, ProtocolVersion::V5, &mut dst),
            Err(CodecError::ProtocolError(_))
        ));
    }
    for props in [
        PublishProperties {
            response_topic: Some(oversized.clone()),
            ..Default::default()
        },
        PublishProperties {
            content_type: Some(oversized.clone()),
            ..Default::default()
        },
        PublishProperties {
            correlation_data: Some(vec![1; 65536].into()),
            ..Default::default()
        },
        PublishProperties {
            user_properties: vec![(oversized.clone(), "v".into())],
            ..Default::default()
        },
        PublishProperties {
            user_properties: vec![("k".into(), oversized.clone())],
            ..Default::default()
        },
        // Cheap shared strings make the aggregate exceed Remaining Length without allocating 256 MiB.
        PublishProperties {
            user_properties: vec![("k".into(), MqttStr::from("v".repeat(65535))); 4096],
            ..Default::default()
        },
    ] {
        let packet = Packet::Publish(PublishPacket {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: "t".into(),
            packet_id: None,
            payload: Bytes::new(),
            properties: Some(Box::new(props)),
        });
        assert!(matches!(
            try_encode_packet(&packet, ProtocolVersion::V5, &mut dst),
            Err(CodecError::PacketTooLarge(_))
        ));
        assert_eq!(dst.as_ref(), b"head");
    }
    try_encode_publish_frame(
        PublishFrame {
            topic: &oversized[..65535],
            ..frame
        },
        ProtocolVersion::V5,
        &mut dst,
    )
    .unwrap();
    assert_eq!(dst.len(), 4 + 1 + 3 + 2 + 65535 + 1 + 1);
}

#[test]
fn delivery_overrides_check_limit_before_reserving() {
    let props = PublishProperties {
        topic_alias: Some(42),
        subscription_identifiers: vec![4],
        ..Default::default()
    };
    let frame = PublishFrame {
        dup: false,
        qos: QoS::AtMostOnce,
        retain: false,
        topic: "t",
        packet_id: None,
        payload: &[42; 8192],
        properties: Some(&props),
    };
    let overrides = PublishPropertyOverrides {
        message_expiry_interval: Some(5),
        subscription_identifiers: &[3, 129],
        topic_alias: None,
    };
    let mut dst = BytesMut::from(&b"prefix"[..]);
    let capacity = dst.capacity();
    let mut expected = BytesMut::new();
    let effective = PublishProperties {
        message_expiry_interval: Some(5),
        subscription_identifiers: vec![3, 129],
        ..Default::default()
    };
    encode_publish_frame(
        PublishFrame {
            properties: Some(&effective),
            ..frame
        },
        ProtocolVersion::V5,
        &mut expected,
    );
    assert_eq!(
        try_encode_publish_frame_with_overrides(
            frame,
            overrides,
            ProtocolVersion::V5,
            expected.len() - 1,
            &mut dst
        ),
        Err(CodecError::PacketTooLarge(expected.len()))
    );
    assert_eq!(dst.capacity(), capacity);
    assert_eq!(&dst[..], b"prefix");
    try_encode_publish_frame_with_overrides(
        frame,
        overrides,
        ProtocolVersion::V5,
        expected.len(),
        &mut dst,
    )
    .unwrap();
    assert_eq!(&dst[6..], &expected[..]);
}

#[test]
fn subscription_packet_filter_limit() {
    for (header, filter) in [(0x82, &b"\0\x01a\0"[..]), (0xa2, &b"\0\x01a"[..])] {
        for count in [1024, 1025] {
            let len = 2 + filter.len() * count;
            let mut packet =
                BytesMut::from(&[header, (len as u8) | 0x80, (len >> 7) as u8, 0, 1][..]);
            packet.extend_from_slice(&filter.repeat(count));
            let result = decode_packet(
                &mut packet,
                DecodeOptions {
                    protocol_version: ProtocolVersion::V311,
                    ..Default::default()
                },
            );
            if count == 1025 {
                assert_eq!(
                    result,
                    Err(CodecError::ProtocolError("too many filters in packet"))
                );
            } else {
                match result.unwrap().unwrap() {
                    Packet::Subscribe(s) => assert_eq!(s.filters.len(), count),
                    Packet::Unsubscribe(s) => assert_eq!(s.filters.len(), count),
                    _ => panic!("expected subscription packet"),
                }
            }
        }
    }
}
