use super::ocsp::{serial_number_from_bytes, OID_SHA256};
use super::*;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use der::asn1::{BitString, Null, ObjectIdentifier, OctetString};
use der::{DateTime, Decode, Encode};
use rcgen::{CertificateParams, CertifiedKey, DnType, ExtendedKeyUsagePurpose, KeyPair};
use relayx_common::time::now_epoch_ms;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
use x509_cert::name::Name;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::time::Time;
use x509_cert::Certificate;
use x509_cert::Version as CertVersion;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspGeneralizedTime, OcspResponse, ResponderId,
    ResponseData, RevokedInfo, SingleResponse, Version as OcspVersion,
};

fn issuer(cn: &str) -> CertifiedKey {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, cn);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key_pair = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    CertifiedKey { cert, key_pair }
}

fn leaf(ca: &CertifiedKey, dns: &str) -> rcgen::Certificate {
    CertificateParams::new(vec![dns.into()])
        .unwrap()
        .signed_by(&KeyPair::generate().unwrap(), &ca.cert, &ca.key_pair)
        .unwrap()
}

fn subject(signer: &CertifiedKey) -> Name {
    Certificate::from_der(signer.cert.der())
        .unwrap()
        .tbs_certificate
        .subject
}

fn sign(key: &KeyPair, tbs: &impl Encode) -> BitString {
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
    };
    let rng = SystemRandom::new();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key.serialize_der(), &rng)
            .unwrap();
    let sig = pair.sign(&rng, &tbs.to_der().unwrap()).unwrap();
    BitString::from_bytes(sig.as_ref()).unwrap()
}

fn ecdsa() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
        parameters: None,
    }
}

fn at(ms: u64) -> OcspGeneralizedTime {
    OcspGeneralizedTime::from(DateTime::from_unix_duration(Duration::from_secs(ms / 1000)).unwrap())
}

fn build_mock_crl_der(ca: &CertifiedKey, revoked_serials: &[&[u8]]) -> Vec<u8> {
    let alg = ecdsa();
    let this_update = Time::GeneralTime(at(now_epoch_ms() - 60_000).0);
    let next_update = Time::GeneralTime(at(now_epoch_ms() + 3_600_000).0);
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

    let mut crl = CertificateList {
        tbs_cert_list: TbsCertList {
            version: CertVersion::V2,
            signature: alg.clone(),
            issuer: subject(ca),
            this_update,
            next_update: Some(next_update),
            revoked_certificates: Some(revoked),
            crl_extensions: None,
        },
        signature_algorithm: alg,
        signature: BitString::from_bytes(&[0xAA, 0xBB]).expect("sig bits"),
    };
    crl.signature = sign(&ca.key_pair, &crl.tbs_cert_list);
    crl.to_der().expect("encode CRL DER")
}

fn response(ca: &CertifiedKey, serial: &[u8], status: RevocationStatus) -> BasicOcspResponse {
    let issuer_name_hash = Sha256::digest(subject(ca).to_der().unwrap());
    let produced_at = at(now_epoch_ms());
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
            issuer_name_hash: OctetString::new(&issuer_name_hash[..]).expect("name hash"),
            issuer_key_hash: OctetString::new(&Sha256::digest(ca.key_pair.public_key_raw())[..])
                .expect("key hash"),
            serial_number: serial_number_from_bytes(serial).expect("serial"),
        },
        cert_status,
        this_update: produced_at,
        next_update: None,
        single_extensions: None,
    };
    BasicOcspResponse {
        tbs_response_data: ResponseData {
            version: OcspVersion::V1,
            responder_id: ResponderId::ByName(subject(ca)),
            produced_at,
            responses: vec![single],
            response_extensions: None,
        },
        signature_algorithm: ecdsa(),
        signature: BitString::from_bytes(&[]).unwrap(),
        certs: None,
    }
}

fn signed(mut basic: BasicOcspResponse, key: &KeyPair) -> Vec<u8> {
    basic.signature = sign(key, &basic.tbs_response_data);
    OcspResponse::successful(basic)
        .expect("build OCSP response")
        .to_der()
        .expect("encode OCSP DER")
}

#[test]
fn test_crl_pem_der_parsing_lookup_and_reload() {
    let ca = issuer("CRL authority");
    let revoked_cert = leaf(&ca, "revoked.local");
    let good_cert = leaf(&ca, "good.local");
    let revoked_der = revoked_cert.der().as_ref();
    let good_der = good_cert.der().as_ref();

    let revoked_serial = extract_cert_serial_der(revoked_der).expect("extract serial 1");
    let good_serial = extract_cert_serial_der(good_der).expect("extract serial 2");
    assert_ne!(revoked_serial, good_serial);

    let crl_der = build_mock_crl_der(&ca, &[&revoked_serial]);
    let crl_pem = format!(
        "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
        BASE64_STD.encode(&crl_der)
    );

    let tmp_dir = std::env::temp_dir().join(format!(
        "relayx_crl_test_{}",
        relayx_common::time::now_epoch_ms()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let crl_file = tmp_dir.join("ca.crl.pem");
    std::fs::write(&crl_file, &crl_pem).expect("write crl");

    let checker = RevocationChecker::new(RevocationConfig {
        enabled: true,
        crl_issuer_cert_pem: Some(ca.cert.pem()),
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

    let updated_crl = build_mock_crl_der(&ca, &[&revoked_serial, &good_serial]);
    std::fs::write(&crl_file, &updated_crl).expect("update crl");
    assert_eq!(checker.reload_crl().expect("reload"), 2);
    assert_eq!(checker.check_crl_der(good_der), RevocationStatus::Revoked);

    std::fs::remove_dir_all(&tmp_dir).unwrap();
}

#[tokio::test]
async fn test_mock_http_ocsp_checker_cache_and_fail_closed() {
    let ca = issuer("OCSP authority");
    let cert_good = leaf(&ca, "ocsp-good.local");
    let cert_revoked = leaf(&ca, "ocsp-revoked.local");
    let good_info = extract_cert_revocation_info_der(cert_good.der()).unwrap();
    let rev_info = extract_cert_revocation_info_der(cert_revoked.der()).unwrap();
    let good_resp = signed(
        response(&ca, &good_info.serial, RevocationStatus::Good),
        &ca.key_pair,
    );
    let rev_resp = signed(
        response(&ca, &rev_info.serial, RevocationStatus::Revoked),
        &ca.key_pair,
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
            issuer_cert_pem: Some(ca.cert.pem()),
            responder_url: Some(format!("http://{addr}/ocsp")),
            cache_ttl_secs: 60,
            fail_closed: true,
            ..Default::default()
        },
        fail_closed: true,
        ..Default::default()
    });

    assert_eq!(
        checker.check_peer_cert_der(cert_good.der()).await,
        RevocationStatus::Good
    );
    assert_eq!(
        checker.check_peer_cert_der(cert_good.der()).await,
        RevocationStatus::Good
    );
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    assert_eq!(
        checker.check_peer_cert_der(cert_revoked.der()).await,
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
    let ca_a = issuer("CA-A");
    let ca_b = issuer("CA-B");
    let shared_serial = vec![0x01, 0x02, 0x03, 0x04];
    let ca_a_info = CertRevocationInfo {
        serial: shared_serial.clone(),
        issuer_der: subject(&ca_a).to_der().unwrap(),
        ocsp_urls: vec![],
    };
    let ca_b_info = CertRevocationInfo {
        serial: shared_serial.clone(),
        issuer_der: subject(&ca_b).to_der().unwrap(),
        ocsp_urls: vec![],
    };
    let hash_b: [u8; 32] = Sha256::digest(&ca_b_info.issuer_der).into();
    let resp_a = signed(
        response(&ca_a, &shared_serial, RevocationStatus::Good),
        &ca_a.key_pair,
    );
    let resp_b = signed(
        response(&ca_b, &shared_serial, RevocationStatus::Revoked),
        &ca_b.key_pair,
    );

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
        issuer_cert_pem: Some(format!("{}{}", ca_a.cert.pem(), ca_b.cert.pem())),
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
        issuer_cert_pem: Some(ca_a.cert.pem()),
        ..Default::default()
    });
    let bad_aia = CertRevocationInfo {
        serial: vec![0x42],
        issuer_der: ca_a_info.issuer_der.clone(),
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

#[test]
fn direct_responder_requires_signature_both_hashes_and_freshness() {
    let ca = issuer("Issuer");
    let now = now_epoch_ms();
    let mut basic = response(&ca, &[7], RevocationStatus::Good);
    let verify = |raw: Vec<u8>, ms| verify_ocsp_response_der(&raw, &ca.cert.pem(), &[7], ms);
    assert_eq!(
        verify(signed(basic.clone(), &ca.key_pair), now)
            .unwrap()
            .status,
        RevocationStatus::Good
    );
    assert!(verify(signed(basic.clone(), &KeyPair::generate().unwrap()), now).is_err());
    assert!(verify(signed(basic.clone(), &ca.key_pair), now + 86_401_000).is_err());
    assert!(verify(signed(basic.clone(), &ca.key_pair), now - 301_000).is_err());
    basic.tbs_response_data.responses[0].next_update = Some(at(now + 60_000));
    let raw = signed(basic.clone(), &ca.key_pair);
    assert_eq!(
        verify(raw.clone(), now).unwrap().next_update_ms,
        Some((now / 1000 + 60) * 1000)
    );
    assert!(verify(raw, now + 361_000).is_err());
    basic.tbs_response_data.responses[0].cert_id.issuer_key_hash =
        OctetString::new(vec![1; 32]).unwrap();
    assert!(verify(signed(basic, &ca.key_pair), now).is_err());
}

#[test]
fn ocsp_verifies_high_msb_serials_with_asn1_sign_byte() {
    let ca = issuer("Issuer");
    let now = now_epoch_ms();
    let short_high: &[u8] = &[0x80, 0x01, 0x02, 0x03];
    let long_high = [0x80u8; 20];

    let good_raw = signed(
        response(&ca, short_high, RevocationStatus::Good),
        &ca.key_pair,
    );
    assert_eq!(
        verify_ocsp_response_der(&good_raw, &ca.cert.pem(), short_high, now)
            .unwrap()
            .status,
        RevocationStatus::Good
    );

    let revoked_raw = signed(
        response(&ca, &long_high, RevocationStatus::Revoked),
        &ca.key_pair,
    );
    assert_eq!(
        verify_ocsp_response_der(&revoked_raw, &ca.cert.pem(), &long_high, now)
            .unwrap()
            .status,
        RevocationStatus::Revoked
    );
}

#[test]
fn delegated_responder_requires_issuer_signature_and_signing_eku() {
    let ca = issuer("Issuer");
    let other = issuer("Issuer");
    for (signer, eku, authorized) in [
        (&ca, true, true),
        (&ca, false, false),
        (&other, true, false),
    ] {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        if eku {
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::OcspSigning);
        }
        let delegate = params
            .signed_by(&key, &signer.cert, &signer.key_pair)
            .unwrap();
        let mut basic = response(&ca, &[9], RevocationStatus::Good);
        basic.certs = Some(vec![Certificate::from_der(delegate.der()).unwrap()]);
        let sha1 = |data: &[u8]| OctetString::new(sha1::Sha1::digest(data).to_vec()).unwrap();
        basic.tbs_response_data.responder_id = ResponderId::ByKey(sha1(key.public_key_raw()));
        let id = &mut basic.tbs_response_data.responses[0].cert_id;
        id.hash_algorithm.oid = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
        id.issuer_name_hash = sha1(&subject(&ca).to_der().unwrap());
        id.issuer_key_hash = sha1(ca.key_pair.public_key_raw());
        let result =
            verify_ocsp_response_der(&signed(basic, &key), &ca.cert.pem(), &[9], now_epoch_ms());
        assert_eq!(result.is_ok(), authorized, "{result:?}");
    }
}

#[test]
fn crl_enforces_issuer_signature_coverage_and_dates() {
    let a = issuer("a");
    let b = issuer("b");
    let info = |ca: &CertifiedKey| CertRevocationInfo {
        serial: vec![1],
        issuer_der: subject(ca).to_der().unwrap(),
        ocsp_urls: vec![],
    };
    let cache = CrlCache::new();
    assert_eq!(cache.check_cert(&info(&a)), RevocationStatus::Unknown);
    cache
        .set_issuer_pem(&format!("{}{}", a.cert.pem(), b.cert.pem()))
        .unwrap();
    let der = build_mock_crl_der(&a, &[&[1]]);
    cache.load_der(&der).unwrap();
    assert_eq!(cache.check_cert(&info(&b)), RevocationStatus::Unknown);
    let pem = |data: &[u8]| {
        format!(
            "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
            BASE64_STD.encode(data)
        )
    };
    cache
        .load_pem(&(pem(&der) + &pem(&build_mock_crl_der(&b, &[&[2]]))))
        .unwrap();
    assert_eq!(cache.check_cert(&info(&a)), RevocationStatus::Revoked);
    assert_eq!(cache.check_cert(&info(&b)), RevocationStatus::Good);
    assert!(cache
        .load_der(&build_mock_crl_der(&issuer("a"), &[]))
        .is_err());
    assert_eq!(cache.load_state(), CrlLoadState::LoadFailed);
    assert_eq!(cache.check_cert(&info(&b)), RevocationStatus::Unknown);
    let now = now_epoch_ms();
    for (start, end) in [
        (now - 10_000, None),
        (now - 10_000, Some(now - 5000)),
        (now + 30_000, Some(now + 60_000)),
    ] {
        let mut list = CertificateList::from_der(&der).unwrap();
        list.tbs_cert_list.this_update = Time::GeneralTime(at(start).0);
        list.tbs_cert_list.next_update = end.map(|t| Time::GeneralTime(at(t).0));
        list.signature = sign(&a.key_pair, &list.tbs_cert_list);
        cache.load_der(&list.to_der().unwrap()).unwrap();
        assert_eq!(cache.check_cert(&info(&a)), RevocationStatus::Unknown);
    }
}

#[tokio::test]
async fn oversized_or_broken_crl_cannot_authorize_a_peer() {
    let path = std::env::temp_dir().join(format!("relayx-oversize-{}.crl", std::process::id()));
    std::fs::File::create(&path)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    let checker = RevocationChecker::new(RevocationConfig {
        crl_path: Some(path.to_string_lossy().into_owned()),
        fail_closed: true,
        ..Default::default()
    });
    assert!(checker
        .reload_crl()
        .unwrap_err()
        .to_string()
        .contains("16 MiB"));
    std::fs::remove_file(path).unwrap();
    assert_eq!(checker.crl.load_state(), CrlLoadState::LoadFailed);
    let ca = issuer("test");
    let status = checker.check_peer_cert_der(ca.cert.der()).await;
    assert_eq!(status, RevocationStatus::Unknown);
    assert!(!checker.is_permitted(status));
    let bad = RevocationChecker::new(RevocationConfig {
        crl_pem: Some("invalid".into()),
        ..Default::default()
    });
    assert_eq!(bad.check_crl_der(ca.cert.der()), RevocationStatus::Unknown);
    let ocsp = OcspChecker::new(OcspConfig {
        enabled: true,
        ..Default::default()
    });
    assert_eq!(
        ocsp.check_cert(&extract_cert_revocation_info_der(ca.cert.der()).unwrap())
            .await,
        RevocationStatus::Unknown
    );
}
