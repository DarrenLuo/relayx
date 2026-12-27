use super::*;
use tokio::net::UdpSocket;

#[test]
fn test_dns_srv_wire_codec_and_malformed_safety() {
    let q = build_dns_srv_query(0x4242, "_emqx._tcp.cluster.local").unwrap();
    assert_eq!(&q[0..2], &[0x42, 0x42]);
    assert_eq!(&q[q.len() - 4..], &[0x00, 33, 0x00, 1]);

    let mut resp = Vec::new();
    resp.extend_from_slice(&0x4242u16.to_be_bytes());
    resp.extend_from_slice(&0x8180u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&2u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&q[12..]);

    // Answer 1: prio=20, weight=5, port=5369, target=node2.local
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&33u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes());
    let rdata1: Vec<u8> = [
        &20u16.to_be_bytes()[..],
        &5u16.to_be_bytes()[..],
        &5369u16.to_be_bytes()[..],
        &[
            5, b'n', b'o', b'd', b'e', b'2', 5, b'l', b'o', b'c', b'a', b'l', 0,
        ][..],
    ]
    .concat();
    resp.extend_from_slice(&(rdata1.len() as u16).to_be_bytes());
    resp.extend_from_slice(&rdata1);

    // Answer 2: prio=10, weight=10, port=5370, target=node1.local
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&33u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes());
    let rdata2: Vec<u8> = [
        &10u16.to_be_bytes()[..],
        &10u16.to_be_bytes()[..],
        &5370u16.to_be_bytes()[..],
        &[
            5, b'n', b'o', b'd', b'e', b'1', 5, b'l', b'o', b'c', b'a', b'l', 0,
        ][..],
    ]
    .concat();
    resp.extend_from_slice(&(rdata2.len() as u16).to_be_bytes());
    resp.extend_from_slice(&rdata2);

    let parsed = parse_dns_srv_response(&resp, 0x4242).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].target, "node1.local");
    assert_eq!(parsed[0].port, 5370);
    assert_eq!(parsed[1].target, "node2.local");
    assert_eq!(parsed[1].port, 5369);

    assert!(parse_dns_srv_response(&[], 0x4242).is_err());
    assert!(parse_dns_srv_response(&resp[..15], 0x4242).is_err());
    let loop_pkt = [
        0x42, 0x42, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 33, 0, 1,
    ];
    assert!(parse_dns_srv_response(&loop_pkt, 0x4242).is_err());
}

#[tokio::test]
async fn test_dns_a_discovery_localhost() {
    let addrs = discover_peer_addrs(&DiscoveryStrategy::Dns {
        name: "localhost".to_string(),
        port: 5369,
        record_type: DnsRecordType::A,
        dns_server: None,
    })
    .await;
    assert!(!addrs.is_empty());
    assert!(addrs.iter().all(|a| a.ends_with(":5369")));
}

#[tokio::test]
async fn test_dns_srv_discovery_mock_udp_server() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        if let Ok((n, peer)) = server.recv_from(&mut buf).await {
            if n >= 12 {
                let mut resp = Vec::new();
                resp.extend_from_slice(&buf[0..2]);
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&buf[12..n]);
                resp.extend_from_slice(&[0xC0, 0x0C]);
                resp.extend_from_slice(&33u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&30u32.to_be_bytes());
                let rdata: Vec<u8> = [
                    &10u16.to_be_bytes()[..],
                    &10u16.to_be_bytes()[..],
                    &5399u16.to_be_bytes()[..],
                    &[9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0][..],
                ]
                .concat();
                resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                resp.extend_from_slice(&rdata);
                let _ = server.send_to(&resp, peer).await;
            }
        }
    });

    let addrs = discover_peer_addrs(&DiscoveryStrategy::Dns {
        name: "_emqx._tcp.local".to_string(),
        port: 5369,
        record_type: DnsRecordType::Srv,
        dns_server: Some(server_addr.to_string()),
    })
    .await;
    assert!(
        addrs.iter().any(|a| a.ends_with(":5399")),
        "expected resolved SRV port 5399, got {:?}",
        addrs
    );
}
