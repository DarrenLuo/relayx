use super::*;

#[test]
fn test_v1_tcp4_roundtrip_and_trailing_bytes() {
    let src: SocketAddr = "203.0.113.42:54321".parse().unwrap();
    let dst: SocketAddr = "10.0.0.1:1883".parse().unwrap();
    let encoded = encode_v1(src, dst).unwrap();
    let mut combined = BytesMut::from(encoded.as_ref());
    combined.put_slice(b"\x10\x0eMQTT_TRAIL");

    match parse_proxy_header(&combined).unwrap() {
        ParseOutcome::Complete(hdr, consumed) => {
            assert_eq!(hdr, ProxyHeader::V1 { src, dst });
            assert_eq!(hdr.client_addr("127.0.0.1:9999".parse().unwrap()), src);
            assert_eq!(hdr.destination_addr(), Some(dst));
            assert_eq!(&combined[consumed..], b"\x10\x0eMQTT_TRAIL");
        }
        ParseOutcome::Incomplete => panic!("expected complete"),
    }
}

#[test]
fn test_v1_tcp6_and_unknown() {
    let raw_v6 = b"PROXY TCP6 2001:db8::1 2001:db8::2 41234 8883\r\n";
    let outcome = parse_proxy_header(raw_v6).unwrap();
    assert_eq!(
        outcome,
        ParseOutcome::Complete(
            ProxyHeader::V1 {
                src: "[2001:db8::1]:41234".parse().unwrap(),
                dst: "[2001:db8::2]:8883".parse().unwrap(),
            },
            raw_v6.len()
        )
    );

    let raw_unk = b"PROXY UNKNOWN anything here\r\nEXTRA";
    let fallback: SocketAddr = "192.168.1.5:1234".parse().unwrap();
    match parse_proxy_header(raw_unk).unwrap() {
        ParseOutcome::Complete(hdr, consumed) => {
            assert_eq!(hdr, ProxyHeader::V1Unknown);
            assert_eq!(hdr.client_addr(fallback), fallback);
            assert_eq!(&raw_unk[consumed..], b"EXTRA");
        }
        _ => panic!("expected complete"),
    }
}

#[test]
fn test_v1_incomplete_and_malformed() {
    assert_eq!(
        parse_proxy_header(b"PRO").unwrap(),
        ParseOutcome::Incomplete
    );
    assert_eq!(
        parse_proxy_header(b"PROXY TCP4 1.2.3.4 5.6.7.8 80 443").unwrap(),
        ParseOutcome::Incomplete
    );
    let mut long = b"PROXY TCP4 ".to_vec();
    long.resize(120, b'1');
    assert!(parse_proxy_header(&long).is_err());
    assert!(parse_proxy_header(b"PROXY TCP4 1.2.3.4 5.6.7.8 080 443\r\n").is_err());
    assert!(parse_proxy_header(b"\x10\x00\x00\x00").is_err());
}

#[test]
fn test_v2_ipv4_ipv6_local_and_tlvs() {
    let src4: SocketAddr = "198.51.100.7:50123".parse().unwrap();
    let dst4: SocketAddr = "10.0.1.5:1883".parse().unwrap();
    let tlvs = vec![
        ProxyTlv {
            tlv_type: 0x01,
            value: Bytes::from_static(b"mqtt"),
        },
        ProxyTlv {
            tlv_type: 0x02,
            value: Bytes::from_static(b"broker.example.com"),
        },
    ];
    let encoded = encode_v2(Some(src4), Some(dst4), ProxyTransport::Stream, &tlvs).unwrap();

    for split in 1..encoded.len() {
        assert_eq!(
            parse_proxy_header(&encoded[..split]).unwrap(),
            ParseOutcome::Incomplete
        );
    }

    let mut buf = BytesMut::from(encoded.as_ref());
    buf.put_slice(b"NEXT");
    match parse_proxy_header(&buf).unwrap() {
        ParseOutcome::Complete(hdr, consumed) => {
            assert_eq!(
                hdr,
                ProxyHeader::V2Proxied {
                    src: src4,
                    dst: dst4,
                    transport: ProxyTransport::Stream,
                    tlvs: tlvs.clone(),
                }
            );
            assert_eq!(&buf[consumed..], b"NEXT");
        }
        _ => panic!("expected complete"),
    }

    let src6: SocketAddr = "[2001:db8:abcd::9]:60000".parse().unwrap();
    let dst6: SocketAddr = "[::1]:8883".parse().unwrap();
    let enc6 = encode_v2(Some(src6), Some(dst6), ProxyTransport::Datagram, &[]).unwrap();
    match parse_proxy_header(&enc6).unwrap() {
        ParseOutcome::Complete(hdr, consumed) => {
            assert_eq!(consumed, enc6.len());
            assert_eq!(hdr.client_addr("127.0.0.1:1".parse().unwrap()), src6);
            assert_eq!(hdr.destination_addr(), Some(dst6));
        }
        _ => panic!("expected complete"),
    }

    let enc_local = encode_v2(None, None, ProxyTransport::Unspec, &[]).unwrap();
    let peer: SocketAddr = "127.0.0.1:4444".parse().unwrap();
    match parse_proxy_header(&enc_local).unwrap() {
        ParseOutcome::Complete(hdr, consumed) => {
            assert_eq!(consumed, enc_local.len());
            assert_eq!(hdr, ProxyHeader::V2Local { tlvs: vec![] });
            assert_eq!(hdr.client_addr(peer), peer);
        }
        _ => panic!("expected complete"),
    }
}

#[test]
fn test_v2_malformed_truncated_tlv() {
    let mut raw = Vec::from(&V2_SIGNATURE[..]);
    raw.push(0x21);
    raw.push(0x11);
    raw.extend_from_slice(&14u16.to_be_bytes());
    raw.extend_from_slice(&[127, 0, 0, 1, 127, 0, 0, 1, 0, 80, 7, 91, 0x01, 0x00]);
    assert!(parse_proxy_header(&raw).is_err());

    let mut bad_ver = Vec::from(&V2_SIGNATURE[..]);
    bad_ver.extend_from_slice(&[0x31, 0x11, 0x00, 0x00]);
    assert!(parse_proxy_header(&bad_ver).is_err());
}

#[tokio::test]
async fn test_async_read_proxy_header_preserves_payload() {
    let src: SocketAddr = "198.51.100.88:34567".parse().unwrap();
    let dst: SocketAddr = "10.0.0.2:1883".parse().unwrap();
    let mut wire = BytesMut::from(
        encode_v2(Some(src), Some(dst), ProxyTransport::Stream, &[])
            .unwrap()
            .as_ref(),
    );
    wire.put_slice(b"MQTT_CONNECT_BYTES");

    let mut cursor: &[u8] = &wire;
    let mut buf = BytesMut::new();
    let (hdr, real_addr) = read_proxy_header(&mut cursor, &mut buf, "127.0.0.1:1".parse().unwrap())
        .await
        .unwrap();

    assert_eq!(real_addr, src);
    assert_eq!(hdr.destination_addr(), Some(dst));
    let mut rest = buf.to_vec();
    rest.extend_from_slice(cursor);
    assert_eq!(rest, b"MQTT_CONNECT_BYTES");
}
