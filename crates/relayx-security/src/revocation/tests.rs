use super::ocsp::{serial_number_from_bytes, OID_SHA256};
use super::*;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use der::asn1::{BitString, Null, ObjectIdentifier, OctetString};
use der::{DateTime, Encode};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
use x509_cert::name::Name;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::time::Time;
use x509_cert::Version as CertVersion;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspGeneralizedTime, OcspResponse, ResponderId,
    ResponseData, RevokedInfo, SingleResponse, Version as OcspVersion,
};

fn build_mock_crl_der(revoked_serials: &[&[u8]]) -> Vec<u8> {
    let alg = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
        parameters: Some(Null.into()),
    };
    let this_update = Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(
        DateTime::new(2026, 1, 1, 0, 0, 0).unwrap(),
    ));
    let next_update = Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(
        DateTime::new(2027, 1, 1, 0, 0, 0).unwrap(),
    ));
    let revoked_date = Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(
        DateTime::new(2026, 1, 2, 0, 0, 0).unwrap(),
    ));

    let revoked: Vec<RevokedCert> = revoked_serials
        .iter()
        .map(|serial| RevokedCert {
            serial_number: serial_number_from_bytes(serial).expect("serial"),
            revocation_date: revoked_date,
            crl_entry_extensions: None,
        })
        .collect();

    let crl = CertificateList {
        tbs_cert_list: TbsCertList {
            version: CertVersion::V2,
            signature: alg.clone(),
            issuer: Name::default(),
            this_update,
            next_update: Some(next_update),
            revoked_certificates: Some(revoked),
            crl_extensions: None,
        },
        signature_algorithm: alg,
        signature: BitString::from_bytes(&[0xAA, 0xBB]).expect("sig bits"),
    };
    crl.to_der().expect("encode CRL DER")
}

fn build_mock_ocsp_response_der(
    issuer_name_hash: &[u8; 32],
    serial: &[u8],
    status: RevocationStatus,
) -> Vec<u8> {
    let produced_at = OcspGeneralizedTime::from(DateTime::new(2026, 1, 1, 0, 0, 0).unwrap());
    let revoked_at = OcspGeneralizedTime::from(DateTime::new(2026, 1, 2, 0, 0, 0).unwrap());
    let cert_status = match status {
        RevocationStatus::Good => CertStatus::good(),
        RevocationStatus::Revoked => CertStatus::revoked(RevokedInfo {
            revocation_time: revoked_at,
            revocation_reason: None,
        }),
        RevocationStatus::Unknown => CertStatus::unknown(),
    };
    let single = SingleResponse {
        cert_id: CertId {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: OID_SHA256,
                parameters: Some(Null.into()),
            },
            issuer_name_hash: OctetString::new(issuer_name_hash.as_slice()).expect("name hash"),
            issuer_key_hash: OctetString::new(&[0u8; 32][..]).expect("key hash"),
            serial_number: serial_number_from_bytes(serial).expect("serial"),
        },
        cert_status,
        this_update: produced_at,
        next_update: None,
        single_extensions: None,
    };
    let basic = BasicOcspResponse {
        tbs_response_data: ResponseData {
            version: OcspVersion::V1,
            responder_id: ResponderId::ByKey(OctetString::new(&[1u8, 2, 3, 4][..]).expect("key")),
            produced_at,
            responses: vec![single],
            response_extensions: None,
        },
        signature_algorithm: AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
            parameters: Some(Null.into()),
        },
        signature: BitString::from_bytes(&[0xAA, 0xBB]).expect("sig"),
        certs: None,
    };
    OcspResponse::successful(basic)
        .expect("build OCSP response")
        .to_der()
        .expect("encode OCSP DER")
}

#[test]
fn test_crl_pem_der_parsing_lookup_and_reload() {
    let revoked_cert =
        rcgen::generate_simple_self_signed(vec!["revoked.local".to_string()]).expect("cert1");
    let good_cert =
        rcgen::generate_simple_self_signed(vec!["good.local".to_string()]).expect("cert2");
    let revoked_der = revoked_cert.cert.der().as_ref();
    let good_der = good_cert.cert.der().as_ref();

    let revoked_serial = extract_cert_serial_der(revoked_der).expect("extract serial 1");
    let good_serial = extract_cert_serial_der(good_der).expect("extract serial 2");
    assert_ne!(revoked_serial, good_serial);

    let crl_der = build_mock_crl_der(&[&revoked_serial]);
    let crl_pem = format!(
        "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
        BASE64_STD.encode(&crl_der)
    );

    let tmp_dir = std::env::temp_dir().join(format!(
        "relayx_crl_test_{}",
        relayx_common::time::now_epoch_ms()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let crl_file = tmp_dir.join("ca.crl.pem");
    std::fs::write(&crl_file, &crl_pem).expect("write crl");

    let checker = RevocationChecker::new(RevocationConfig {
        enabled: true,
        crl_path: Some(crl_file.to_string_lossy().into_owned()),
        ..Default::default()
    });
    assert!(checker.is_enabled());
    assert_eq!(checker.crl.revoked_count(), 1);
    assert_eq!(
        checker.check_crl_der(revoked_der),
        RevocationStatus::Revoked
    );
    assert_eq!(checker.check_crl_der(good_der), RevocationStatus::Good);
    assert!(!checker.is_permitted(RevocationStatus::Revoked));
    assert!(checker.is_permitted(RevocationStatus::Good));

    let updated_crl = build_mock_crl_der(&[&revoked_serial, &good_serial]);
    std::fs::write(&crl_file, &updated_crl).expect("update crl");
    assert_eq!(checker.reload_crl().expect("reload"), 2);
    assert_eq!(checker.check_crl_der(good_der), RevocationStatus::Revoked);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_mock_http_ocsp_checker_cache_and_fail_closed() {
    use sha2::{Digest, Sha256};

    let cert_good =
        rcgen::generate_simple_self_signed(vec!["ocsp-good.local".to_string()]).expect("good");
    let cert_revoked =
        rcgen::generate_simple_self_signed(vec!["ocsp-revoked.local".to_string()]).expect("rev");
    let good_info = extract_cert_revocation_info_der(cert_good.cert.der().as_ref()).expect("info1");
    let rev_info =
        extract_cert_revocation_info_der(cert_revoked.cert.der().as_ref()).expect("info2");
    let good_issuer_hash: [u8; 32] = Sha256::digest(&good_info.issuer_der).into();
    let rev_issuer_hash: [u8; 32] = Sha256::digest(&rev_info.issuer_der).into();

    let good_resp =
        build_mock_ocsp_response_der(&good_issuer_hash, &good_info.serial, RevocationStatus::Good);
    let rev_resp = build_mock_ocsp_response_der(
        &rev_issuer_hash,
        &rev_info.serial,
        RevocationStatus::Revoked,
    );

    assert_eq!(
        parse_ocsp_response_der_for_issuer(&good_resp, Some(&[0xFF; 32]), &good_info.serial)
            .expect("parse"),
        RevocationStatus::Unknown
    );

    let hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ocsp");
    let addr = listener.local_addr().expect("addr");
    let hits_srv = Arc::clone(&hits);
    let rev_serial_srv = rev_info.serial.clone();
    let server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits_c = Arc::clone(&hits_srv);
            let good_b = good_resp.clone();
            let rev_b = rev_resp.clone();
            let rev_ser = rev_serial_srv.clone();
            tokio::spawn(async move {
                let req_bytes = read_http_request(&mut sock).await;
                hits_c.fetch_add(1, Ordering::Relaxed);
                let body_bytes = if req_bytes
                    .windows(rev_ser.len())
                    .any(|w| w == rev_ser.as_slice())
                {
                    rev_b
                } else {
                    good_b
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_bytes.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body_bytes).await;
            });
        }
    });

    let checker = RevocationChecker::new(RevocationConfig {
        enabled: true,
        ocsp: OcspConfig {
            enabled: true,
            responder_url: Some(format!("http://{addr}/ocsp")),
            cache_ttl_secs: 60,
            fail_closed: true,
            ..Default::default()
        },
        fail_closed: true,
        ..Default::default()
    });

    assert_eq!(
        checker
            .check_peer_cert_der(cert_good.cert.der().as_ref())
            .await,
        RevocationStatus::Good
    );
    assert_eq!(
        checker
            .check_peer_cert_der(cert_good.cert.der().as_ref())
            .await,
        RevocationStatus::Good
    );
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    assert_eq!(
        checker
            .check_peer_cert_der(cert_revoked.cert.der().as_ref())
            .await,
        RevocationStatus::Revoked
    );
    assert_eq!(hits.load(Ordering::Relaxed), 2);
    assert_eq!(checker.ocsp.cache_len(), 2);

    assert!(!checker.is_permitted(RevocationStatus::Unknown));
    let fail_open = RevocationChecker::new(RevocationConfig {
        enabled: true,
        fail_closed: false,
        ..Default::default()
    });
    assert!(fail_open.is_permitted(RevocationStatus::Unknown));

    server.abort();
}

#[tokio::test]
async fn test_ocsp_multi_ca_cache_isolation_and_aia_scheme_validation() {
    use sha2::{Digest, Sha256};

    let shared_serial = vec![0x01, 0x02, 0x03, 0x04];
    let ca_a_info = CertRevocationInfo {
        serial: shared_serial.clone(),
        issuer_der: b"CN=CA-A".to_vec(),
        ocsp_urls: vec![],
    };
    let ca_b_info = CertRevocationInfo {
        serial: shared_serial.clone(),
        issuer_der: b"CN=CA-B".to_vec(),
        ocsp_urls: vec![],
    };
    let hash_a: [u8; 32] = Sha256::digest(&ca_a_info.issuer_der).into();
    let hash_b: [u8; 32] = Sha256::digest(&ca_b_info.issuer_der).into();
    let resp_a = build_mock_ocsp_response_der(&hash_a, &shared_serial, RevocationStatus::Good);
    let resp_b = build_mock_ocsp_response_der(&hash_b, &shared_serial, RevocationStatus::Revoked);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let ra = resp_a.clone();
            let rb = resp_b.clone();
            tokio::spawn(async move {
                let req = read_http_request(&mut sock).await;
                let body = if req.windows(hash_b.len()).any(|w| w == hash_b.as_slice()) {
                    rb
                } else {
                    ra
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });

    let checker = OcspChecker::new(OcspConfig {
        enabled: true,
        responder_url: Some(format!("http://{addr}/ocsp")),
        cache_ttl_secs: 60,
        ..Default::default()
    });
    assert_eq!(checker.check_cert(&ca_a_info).await, RevocationStatus::Good);
    assert_eq!(
        checker.check_cert(&ca_b_info).await,
        RevocationStatus::Revoked
    );
    assert_eq!(checker.cache_len(), 2);

    let aia_checker = OcspChecker::new(OcspConfig {
        enabled: true,
        responder_url: None,
        ..Default::default()
    });
    let bad_aia = CertRevocationInfo {
        serial: vec![0x42],
        issuer_der: b"CN=Untrusted".to_vec(),
        ocsp_urls: vec!["file:///etc/passwd".to_string()],
    };
    assert_eq!(
        aia_checker.check_cert(&bad_aia).await,
        RevocationStatus::Unknown
    );

    server.abort();
}

async fn read_http_request(sock: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut tmp = [0u8; 1024];
    let mut content_len: Option<usize> = None;
    let mut header_end: Option<usize> = None;
    loop {
        let n = sock.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        data.extend_from_slice(&tmp[..n]);
        if header_end.is_none() {
            if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let hdr = String::from_utf8_lossy(&data[..pos]);
                for line in hdr.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse::<usize>().ok();
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            let need = end + content_len.unwrap_or(0);
            if data.len() >= need {
                break;
            }
        }
    }
    data
}
