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
