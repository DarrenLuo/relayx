//! Shared verification of signed X.509 structures with the original DER payload.

use super::RevocationError;
use der::{
    asn1::{ObjectIdentifier as Oid, UintRef},
    Decode, Encode, Reader, Sequence, SliceReader,
};
use ring::{digest, signature};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use x509_cert::{
    spki::{AlgorithmIdentifierOwned as Algorithm, SubjectPublicKeyInfoOwned},
    Certificate,
};
use x509_parser::pem::Pem;

const RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");
const RSA_PSS: Oid = Oid::new_unwrap("1.2.840.113549.1.1.10");
const EC: Oid = Oid::new_unwrap("1.2.840.10045.2.1");
const ED25519: Oid = Oid::new_unwrap("1.3.101.112");
const P256: Oid = Oid::new_unwrap("1.2.840.10045.3.1.7");
const P384: Oid = Oid::new_unwrap("1.3.132.0.34");

pub(super) struct ParsedIssuerCert {
    pub subject_der: Vec<u8>,
    pub name_sha256: [u8; 32],
    pub name_sha1: Vec<u8>,
    pub key_sha256: [u8; 32],
    pub key_sha1: Vec<u8>,
    pub spki: SubjectPublicKeyInfoOwned,
}

impl ParsedIssuerCert {
    pub(super) fn from_cert(cert: &Certificate) -> Result<Self, RevocationError> {
        let tbs = &cert.tbs_certificate;
        let subject_der = tbs.subject.to_der()?;
        let spki = tbs.subject_public_key_info.clone();
        let bits = spki
            .subject_public_key
            .as_bytes()
            .ok_or(RevocationError::InvalidDer("unaligned public key"))?;
        // RFC 6960 ByKey always uses SHA-1 as an identifier, never as a signature digest.
        let sha1 = |data: &[u8]| {
            digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data)
                .as_ref()
                .to_vec()
        };
        Ok(Self {
            name_sha256: Sha256::digest(&subject_der).into(),
            name_sha1: sha1(&subject_der),
            key_sha256: Sha256::digest(bits).into(),
            key_sha1: sha1(bits),
            subject_der,
            spki,
        })
    }
}

pub(super) fn parse_issuers(
    pem: &str,
) -> Result<HashMap<Vec<u8>, ParsedIssuerCert>, RevocationError> {
    let mut issuers = HashMap::new();
    for block in Pem::iter_from_buffer(pem.as_bytes()) {
        let block = block.map_err(|_| RevocationError::InvalidPem)?;
        if block.label == "CERTIFICATE" {
            let parsed = ParsedIssuerCert::from_cert(&Certificate::from_der(&block.contents)?)?;
            issuers.insert(parsed.subject_der.clone(), parsed);
        }
    }
    if issuers.is_empty() {
        return Err(RevocationError::InvalidPem);
    }
    Ok(issuers)
}

// Callers decode the complete outer structure first. Never re-encode its signed fields.
pub(super) fn signed_payload(bytes: &[u8]) -> der::Result<&[u8]> {
    let mut reader = SliceReader::new(bytes)?;
    let header = der::Header::decode(&mut reader)?;
    header.tag.assert_eq(der::Tag::Sequence)?;
    reader.tlv_bytes()
}

#[derive(Sequence)]
struct PssParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    hash: Algorithm,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT")]
    mgf: Algorithm,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT")]
    salt_len: u32,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    trailer: Option<u32>,
}

type Verifier = &'static dyn signature::VerificationAlgorithm;

fn pss_verifier(algorithm: &Algorithm) -> Option<Verifier> {
    let params = algorithm
        .parameters
        .as_ref()?
        .decode_as::<PssParams>()
        .ok()?;
    let mgf_hash = params
        .mgf
        .parameters
        .as_ref()?
        .decode_as::<Algorithm>()
        .ok()?;
    if params.mgf.oid != Oid::new_unwrap("1.2.840.113549.1.1.8")
        || mgf_hash.oid != params.hash.oid
        || params.trailer.unwrap_or(1) != 1
    {
        return None;
    }
    match (params.hash.oid.to_string().as_str(), params.salt_len) {
        ("2.16.840.1.101.3.4.2.1", 32) => Some(&signature::RSA_PSS_2048_8192_SHA256),
        ("2.16.840.1.101.3.4.2.2", 48) => Some(&signature::RSA_PSS_2048_8192_SHA384),
        ("2.16.840.1.101.3.4.2.3", 64) => Some(&signature::RSA_PSS_2048_8192_SHA512),
        _ => None,
    }
}

fn verifier(spki: &SubjectPublicKeyInfoOwned, alg: &Algorithm) -> Option<Verifier> {
    let key = &spki.algorithm;
    if key.oid == RSA {
        let modulus = SliceReader::new(spki.subject_public_key.raw_bytes())
            .ok()?
            .sequence(|r| {
                let n = r.decode::<UintRef<'_>>()?;
                r.decode::<UintRef<'_>>()?;
                Ok(n.as_bytes())
            })
            .ok()?;
        if modulus.len() < 256 || (modulus.len() == 256 && modulus[0] < 128) {
            return None;
        }
        if alg.oid == RSA_PSS {
            return pss_verifier(alg);
        }
        return match alg.oid.to_string().as_str() {
            "1.2.840.113549.1.1.11" => Some(&signature::RSA_PKCS1_2048_8192_SHA256),
            "1.2.840.113549.1.1.12" => Some(&signature::RSA_PKCS1_2048_8192_SHA384),
            "1.2.840.113549.1.1.13" => Some(&signature::RSA_PKCS1_2048_8192_SHA512),
            _ => None,
        };
    }
    if alg.parameters.is_some() {
        return None;
    }
    if key.oid == ED25519 && alg.oid == ED25519 && key.parameters.is_none() {
        return Some(&signature::ED25519);
    }
    if key.oid != EC {
        return None;
    }
    let curve = key.parameters.as_ref()?.decode_as::<Oid>().ok()?;
    match (curve, alg.oid.to_string().as_str()) {
        (P256, "1.2.840.10045.4.3.2") => Some(&signature::ECDSA_P256_SHA256_ASN1),
        (P384, "1.2.840.10045.4.3.3") => Some(&signature::ECDSA_P384_SHA384_ASN1),
        _ => None,
    }
}

pub(super) fn verify_signature(
    signer: &ParsedIssuerCert,
    algorithm: &Algorithm,
    tbs: &[u8],
    signature: &[u8],
) -> Result<(), RevocationError> {
    let alg = verifier(&signer.spki, algorithm).ok_or(RevocationError::InvalidDer(
        "unsupported signature or signing key",
    ))?;
    signature::UnparsedPublicKey::new(alg, signer.spki.subject_public_key.raw_bytes())
        .verify(tbs, signature)
        .map_err(|_| RevocationError::InvalidDer("signature verification failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use der::asn1::Any;
    use ring::rand::SystemRandom;
    use ring::signature::{RsaEncoding, RsaKeyPair};

    #[test]
    fn non_rsa_certificate_signatures_bind_algorithm_and_curve() {
        for algorithm in [
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ED25519,
        ] {
            let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
            let cert = rcgen::CertificateParams::default()
                .self_signed(&key)
                .unwrap();
            let parsed = Certificate::from_der(cert.der()).unwrap();
            let signer = ParsedIssuerCert::from_cert(&parsed).unwrap();
            let payload = signed_payload(cert.der()).unwrap();
            let sig = parsed.signature.as_bytes().unwrap();
            verify_signature(&signer, &parsed.signature_algorithm, payload, sig).unwrap();
            assert!(
                verify_signature(&signer, &parsed.signature_algorithm, b"different", sig).is_err()
            );
        }
    }

    #[test]
    fn rsa_verifies_sha2_and_rejects_weak_or_inconsistent_algorithms() {
        let der = STANDARD
            .decode(crate::jwks::tests::TEST_RSA_K1_PKCS8_B64)
            .unwrap();
        let pair = RsaKeyPair::from_pkcs8(&der).unwrap();
        let key =
            rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der.into(), &rcgen::PKCS_RSA_SHA256)
                .unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let mut issuer =
            ParsedIssuerCert::from_cert(&Certificate::from_der(cert.der()).unwrap()).unwrap();
        let rng = SystemRandom::new();
        let mut sig = vec![0; pair.public().modulus_len()];
        let payload = b"signed response";
        for (suffix, encoding) in [
            (11, &signature::RSA_PKCS1_SHA256),
            (12, &signature::RSA_PKCS1_SHA384),
            (13, &signature::RSA_PKCS1_SHA512),
        ] {
            let alg = Algorithm {
                oid: Oid::new(&format!("1.2.840.113549.1.1.{suffix}")).unwrap(),
                parameters: Some(Any::null()),
            };
            pair.sign(encoding, &rng, payload, &mut sig).unwrap();
            verify_signature(&issuer, &alg, payload, &sig).unwrap();
        }
        for (suffix, len, encoding) in [
            (
                1,
                32,
                &signature::RSA_PSS_SHA256 as &'static dyn RsaEncoding,
            ),
            (2, 48, &signature::RSA_PSS_SHA384),
            (3, 64, &signature::RSA_PSS_SHA512),
        ] {
            let hash = Algorithm {
                oid: Oid::new(&format!("2.16.840.1.101.3.4.2.{suffix}")).unwrap(),
                parameters: Some(Any::null()),
            };
            let mgf = Algorithm {
                oid: Oid::new_unwrap("1.2.840.113549.1.1.8"),
                parameters: Some(Any::encode_from(&hash).unwrap()),
            };
            let mut params = PssParams {
                hash,
                mgf,
                salt_len: len,
                trailer: None,
            };
            let mut alg = Algorithm {
                oid: RSA_PSS,
                parameters: Some(Any::encode_from(&params).unwrap()),
            };
            pair.sign(encoding, &rng, payload, &mut sig).unwrap();
            verify_signature(&issuer, &alg, payload, &sig).unwrap();
            params.salt_len = 20;
            alg.parameters = Some(Any::encode_from(&params).unwrap());
            assert!(verifier(&issuer.spki, &alg).is_none());
        }
        for oid in ["1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5", "1.2.3.4"] {
            assert!(verifier(
                &issuer.spki,
                &Algorithm {
                    oid: Oid::new(oid).unwrap(),
                    parameters: None
                }
            )
            .is_none());
        }
        let short = UintRef::new(&[0xff; 128]).unwrap().to_der().unwrap();
        let mut contents = short;
        contents.extend(65537u32.to_der().unwrap());
        let short = Any::new(der::Tag::Sequence, contents)
            .unwrap()
            .to_der()
            .unwrap();
        issuer.spki.subject_public_key = der::asn1::BitString::from_bytes(&short).unwrap();
        assert!(verifier(
            &issuer.spki,
            &Algorithm {
                oid: Oid::new_unwrap("1.2.840.113549.1.1.11"),
                parameters: None
            }
        )
        .is_none());
    }
}
