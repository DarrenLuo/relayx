//! X.509 IdP certificate loader (`x509-parser`), Exclusive XML C14N canonicalizer (`quick-xml`),
//! and XMLDSig RSA-SHA256 / RSA-SHA512 / ECDSA-P256 verifier (`ring`) for SAML 2.0 SSO.

use super::saml::SamlError;
use super::saml_xml::{attr_value, local_name, xml_err, ParsedXmlSignature};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::{Reader, Writer};
use ring::signature::{
    UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA512,
};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use subtle::ConstantTimeEq;
use x509_parser::oid_registry::{OID_KEY_TYPE_EC_PUBLIC_KEY, OID_PKCS1_RSAENCRYPTION};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::parse_x509_certificate;

/// Extracted public key material from a PEM-encoded X.509 IdP certificate.
#[derive(Debug, Clone)]
pub(super) struct IdpPublicKey {
    pub subject: String,
    pub key_bytes: Vec<u8>,
    pub is_ec_p256: bool,
}

/// Parse an X.509 PEM certificate and extract its public key bytes & Subject summary.
pub(super) fn parse_idp_cert_pem(pem: &str) -> Result<IdpPublicKey, SamlError> {
    let (_, block) = parse_x509_pem(pem.trim().as_bytes())
        .map_err(|_| SamlError::Misconfigured("invalid PEM encoding for idp_cert_pem".into()))?;
    if block.label != "CERTIFICATE" {
        return Err(SamlError::Misconfigured(
            "idp_cert_pem must contain a CERTIFICATE block".into(),
        ));
    }
    let (_, cert) = parse_x509_certificate(&block.contents)
        .map_err(|_| SamlError::Misconfigured("malformed X.509 DER in idp_cert_pem".into()))?;
    let spki = cert.public_key();
    let alg_oid = &spki.algorithm.algorithm;
    let is_ec_p256 = if *alg_oid == OID_PKCS1_RSAENCRYPTION {
        false
    } else if *alg_oid == OID_KEY_TYPE_EC_PUBLIC_KEY {
        true
    } else {
        return Err(SamlError::Misconfigured(format!(
            "unsupported IdP certificate key algorithm OID '{alg_oid}'"
        )));
    };
    Ok(IdpPublicKey {
        subject: cert.subject().to_string(),
        key_bytes: spki.subject_public_key.data.to_vec(),
        is_ec_p256,
    })
}

/// Verify an enveloped XMLDSig `<ds:Signature>` (`DigestValue` + `SignatureValue`) against `idp_key`,
/// strictly binding `ds:Reference URI` to `expected_target_id` (the root `Response` or top-level `Assertion`).
pub(super) fn verify_xml_signature(
    xml: &str,
    sig: &ParsedXmlSignature,
    expected_target_id: &str,
    idp_key: &IdpPublicKey,
) -> Result<(), SamlError> {
    let expected_uri = format!("#{expected_target_id}");
    if expected_target_id.is_empty() || sig.reference_uri != expected_uri {
        return Err(SamlError::SignatureVerificationFailed(format!(
            "ds:Reference URI '{}' does not match signed target ID '{}'",
            sig.reference_uri, expected_uri
        )));
    }

    // 1. Locate the unique element with ID == expected_target_id (rejects duplicate IDs)
    let target_slice = extract_unique_element_by_id(xml, expected_target_id)?;
    let stripped_target = strip_enveloped_signature(target_slice)?;
    let inherited_ns = collect_ancestor_namespaces(xml, target_slice);
    let c14n_target = canonicalize_xml_fragment(&stripped_target, &inherited_ns)?;

    // 2. Verify SHA-256 / SHA-512 DigestValue in constant time
    verify_digest_value(
        &sig.digest_method,
        &sig.digest_value_b64,
        c14n_target.as_bytes(),
    )?;

    // 3. Extract the unique <ds:SignedInfo> (rejects duplicates) and verify signature with ring
    let signed_info_slice = extract_unique_element_by_local_name(xml, "SignedInfo")?;
    let si_ns = collect_ancestor_namespaces(xml, signed_info_slice);
    let c14n_signed_info = canonicalize_xml_fragment(signed_info_slice, &si_ns)?;
    let sig_bytes = decode_b64_compact(&sig.signature_value_b64).ok_or_else(|| {
        SamlError::SignatureVerificationFailed("invalid base64 in ds:SignatureValue".into())
    })?;

    verify_ring_signature(
        idp_key,
        &sig.signature_method,
        c14n_signed_info.as_bytes(),
        &sig_bytes,
    )
}

fn verify_digest_value(
    digest_method: &str,
    digest_value_b64: &str,
    canonical_bytes: &[u8],
) -> Result<(), SamlError> {
    let expected = decode_b64_compact(digest_value_b64).ok_or_else(|| {
        SamlError::SignatureVerificationFailed("invalid base64 in ds:DigestValue".into())
    })?;
    let computed: Vec<u8> = if digest_method.ends_with("#sha512") {
        Sha512::digest(canonical_bytes).to_vec()
    } else if digest_method.is_empty() || digest_method.ends_with("#sha256") {
        Sha256::digest(canonical_bytes).to_vec()
    } else {
        return Err(SamlError::SignatureVerificationFailed(format!(
            "unsupported ds:DigestMethod '{digest_method}'"
        )));
    };
    if computed.len() != expected.len()
        || !bool::from(computed.as_slice().ct_eq(expected.as_slice()))
    {
        return Err(SamlError::SignatureVerificationFailed(
            "XMLDSig digest mismatch on signed element".into(),
        ));
    }
    Ok(())
}

fn verify_ring_signature(
    idp_key: &IdpPublicKey,
    sig_method: &str,
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), SamlError> {
    if idp_key.is_ec_p256 {
        let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &idp_key.key_bytes);
        verifier.verify(message, sig_bytes).map_err(|_| {
            SamlError::SignatureVerificationFailed(
                "ECDSA-SHA256 signature verification failed".into(),
            )
        })
    } else if sig_method.ends_with("#rsa-sha512") {
        let verifier = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA512, &idp_key.key_bytes);
        verifier.verify(message, sig_bytes).map_err(|_| {
            SamlError::SignatureVerificationFailed(
                "RSA-SHA512 signature verification failed".into(),
            )
        })
    } else if sig_method.is_empty() || sig_method.ends_with("#rsa-sha256") {
        let verifier = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &idp_key.key_bytes);
        verifier.verify(message, sig_bytes).map_err(|_| {
            SamlError::SignatureVerificationFailed(
                "RSA-SHA256 signature verification failed".into(),
            )
        })
    } else {
        Err(SamlError::SignatureVerificationFailed(format!(
            "unsupported ds:SignatureMethod '{sig_method}'"
        )))
    }
}

/// Deterministic Exclusive XML Canonicalization helper for `<ds:SignedInfo>` and signed elements.
fn canonicalize_xml_fragment(
    xml: &str,
    inherited_ns: &BTreeMap<String, String>,
) -> Result<String, SamlError> {
    let mut reader = Reader::from_str(xml);
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let mut is_root = true;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let rebuilt = rebuild_canonical_start(&e, is_root, inherited_ns)?;
                is_root = false;
                writer.write_event(Event::Start(rebuilt)).map_err(xml_err)?;
            }
            Ok(Event::Empty(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let rebuilt = rebuild_canonical_start(&e, is_root, inherited_ns)?;
                is_root = false;
                writer.write_event(Event::Start(rebuilt)).map_err(xml_err)?;
                writer
                    .write_event(Event::End(BytesEnd::new(&name)))
                    .map_err(xml_err)?;
            }
            Ok(Event::End(e)) => {
                writer
                    .write_event(Event::End(e.into_owned()))
                    .map_err(xml_err)?;
            }
            Ok(Event::Text(e)) => {
                writer
                    .write_event(Event::Text(e.into_owned()))
                    .map_err(xml_err)?;
            }
            Ok(Event::Comment(_)) | Ok(Event::Decl(_)) | Ok(Event::PI(_)) => {}
            Ok(Event::Eof) => break,
            Ok(ev) => writer.write_event(ev.into_owned()).map_err(xml_err)?,
            Err(err) => {
                return Err(SamlError::SignatureVerificationFailed(format!(
                    "C14N XML error: {err}"
                )));
            }
        }
    }

    String::from_utf8(writer.into_inner().into_inner()).map_err(xml_err)
}

fn rebuild_canonical_start(
    e: &BytesStart<'_>,
    is_root: bool,
    inherited_ns: &BTreeMap<String, String>,
) -> Result<BytesStart<'static>, SamlError> {
    let elem_name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
    let mut ns_attrs: BTreeMap<String, String> = BTreeMap::new();
    let mut regular_attrs: BTreeMap<String, String> = BTreeMap::new();
    let mut used_prefixes: BTreeSet<String> = BTreeSet::new();

    if let Some((prefix, _)) = elem_name.split_once(':') {
        used_prefixes.insert(prefix.to_string());
    }

    for attr in e.attributes().flatten() {
        let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
        let val = attr
            .unescape_value()
            .map_err(|err| SamlError::SignatureVerificationFailed(format!("bad attr: {err}")))?
            .into_owned();
        if key == "xmlns" || key.starts_with("xmlns:") {
            ns_attrs.insert(key, val);
        } else {
            if let Some((prefix, _)) = key.split_once(':') {
                used_prefixes.insert(prefix.to_string());
            }
            regular_attrs.insert(key, val);
        }
    }

    if is_root {
        for prefix in used_prefixes {
            let xmlns_key = format!("xmlns:{prefix}");
            if let Some(uri) = inherited_ns.get(&xmlns_key) {
                ns_attrs.entry(xmlns_key).or_insert_with(|| uri.clone());
            }
        }
    }

    let mut rebuilt = BytesStart::new(elem_name);
    for (k, v) in ns_attrs {
        rebuilt.push_attribute((k.as_str(), v.as_str()));
    }
    for (k, v) in regular_attrs {
        rebuilt.push_attribute((k.as_str(), v.as_str()));
    }
    Ok(rebuilt)
}

fn collect_ancestor_namespaces(full_xml: &str, fragment_slice: &str) -> BTreeMap<String, String> {
    let base_ptr = full_xml.as_ptr() as usize;
    let frag_ptr = fragment_slice.as_ptr() as usize;
    if frag_ptr < base_ptr || frag_ptr > base_ptr + full_xml.len() {
        return BTreeMap::new();
    }
    let prefix_xml = &full_xml[..frag_ptr - base_ptr];
    let mut reader = Reader::from_str(prefix_xml);
    let mut ns_stack: Vec<BTreeMap<String, String>> = Vec::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let mut frame = BTreeMap::new();
                for attr in e.attributes().flatten() {
                    let key = String::from_utf8_lossy(attr.key.as_ref()).into_owned();
                    if key == "xmlns" || key.starts_with("xmlns:") {
                        if let Ok(val) = attr.unescape_value() {
                            frame.insert(key, val.into_owned());
                        }
                    }
                }
                ns_stack.push(frame);
            }
            Ok(Event::End(_)) => {
                let _ = ns_stack.pop();
            }
            Ok(Event::Eof) | Err(_) => break,
            Ok(_) => {}
        }
    }
    let mut merged = BTreeMap::new();
    for frame in ns_stack {
        merged.extend(frame);
    }
    merged
}

fn extract_unique_element_by_id<'a>(xml: &'a str, target_id: &str) -> Result<&'a str, SamlError> {
    let mut reader = Reader::from_str(xml);
    let mut depth: usize = 0;
    let mut match_start: Option<usize> = None;
    let mut match_depth: usize = 0;
    let mut found: Option<&'a str> = None;
    let mut id_hits: usize = 0;

    loop {
        let pos_before = reader.buffer_position() as usize;
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if attr_value(&e, "ID").as_deref() == Some(target_id) {
                    id_hits += 1;
                    if id_hits > 1 {
                        return Err(SamlError::SignatureVerificationFailed(format!(
                            "duplicate ID attribute '{target_id}' in SAML XML"
                        )));
                    }
                    match_start = Some(pos_before);
                    match_depth = depth;
                }
                depth += 1;
            }
            Ok(Event::Empty(e)) => {
                if attr_value(&e, "ID").as_deref() == Some(target_id) {
                    id_hits += 1;
                    if id_hits > 1 {
                        return Err(SamlError::SignatureVerificationFailed(format!(
                            "duplicate ID attribute '{target_id}' in SAML XML"
                        )));
                    }
                    let pos_after = reader.buffer_position() as usize;
                    found = xml.get(pos_before..pos_after);
                }
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
                if let Some(start) = match_start {
                    if depth == match_depth {
                        let pos_after = reader.buffer_position() as usize;
                        found = xml.get(start..pos_after);
                        match_start = None;
                    }
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(SamlError::SignatureVerificationFailed(format!(
                    "malformed XML while locating signed ID '{target_id}': {err}"
                )));
            }
        }
    }
    found.ok_or_else(|| {
        SamlError::SignatureVerificationFailed(format!(
            "signed element with ID '{target_id}' not found"
        ))
    })
}

fn extract_unique_element_by_local_name<'a>(
    xml: &'a str,
    target_local: &str,
) -> Result<&'a str, SamlError> {
    let mut reader = Reader::from_str(xml);
    let mut depth: usize = 0;
    let mut match_start: Option<usize> = None;
    let mut match_depth: usize = 0;
    let mut found: Option<&'a str> = None;
    let mut hits: usize = 0;

    loop {
        let pos_before = reader.buffer_position() as usize;
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if local_name(e.name().as_ref()) == target_local {
                    hits += 1;
                    if hits > 1 {
                        return Err(SamlError::SignatureVerificationFailed(format!(
                            "duplicate {target_local} element in SAML XML"
                        )));
                    }
                    match_start = Some(pos_before);
                    match_depth = depth;
                }
                depth += 1;
            }
            Ok(Event::Empty(e)) => {
                if local_name(e.name().as_ref()) == target_local {
                    hits += 1;
                    if hits > 1 {
                        return Err(SamlError::SignatureVerificationFailed(format!(
                            "duplicate {target_local} element in SAML XML"
                        )));
                    }
                    let pos_after = reader.buffer_position() as usize;
                    found = xml.get(pos_before..pos_after);
                }
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
                if let Some(start) = match_start {
                    if depth == match_depth {
                        let pos_after = reader.buffer_position() as usize;
                        found = xml.get(start..pos_after);
                        match_start = None;
                    }
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(SamlError::SignatureVerificationFailed(format!(
                    "malformed XML while locating {target_local}: {err}"
                )));
            }
        }
    }
    found.ok_or_else(|| {
        SamlError::SignatureVerificationFailed(format!("missing {target_local} element"))
    })
}

fn strip_enveloped_signature(xml: &str) -> Result<String, SamlError> {
    let sig_slice = match extract_unique_element_by_local_name(xml, "Signature") {
        Ok(s) => s,
        Err(SamlError::SignatureVerificationFailed(msg)) if msg.starts_with("missing ") => {
            return Ok(xml.to_string());
        }
        Err(err) => return Err(err),
    };
    let base = xml.as_ptr() as usize;
    let start = (sig_slice.as_ptr() as usize).saturating_sub(base);
    let end = start + sig_slice.len();
    if end > xml.len() {
        return Err(SamlError::SignatureVerificationFailed(
            "failed to strip enveloped ds:Signature".into(),
        ));
    }
    let mut out = String::with_capacity(xml.len() - sig_slice.len());
    out.push_str(&xml[..start]);
    out.push_str(&xml[end..]);
    Ok(out)
}

fn decode_b64_compact(raw: &str) -> Option<Vec<u8>> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    BASE64_STD.decode(&compact).ok()
}
