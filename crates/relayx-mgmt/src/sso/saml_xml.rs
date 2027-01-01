//! Pure-Rust SAML 2.0 XML builder/parser (`quick-xml`) and ISO-8601 UTC timestamp utilities.
//!
//! Security invariants (XML Signature Wrapping / XSW hardening):
//! - Requires root element local name `"Response"` and forbids `DOCTYPE`, XML comments, and
//!   processing instructions (mitigating XXE and CVE-2017-11427 comment-truncation bypasses).
//! - Rejects duplicate `ID` attributes anywhere in the document.
//! - Permits strictly ONE `<Assertion>` element as a direct child of root `<Response>`
//!   (`path == ["Response"]`); rejects multiple or nested assertions (e.g. inside `<Extensions>`).
//! - Permits at most ONE `<Signature>` strictly as a direct child of `<Response>` or the single
//!   top-level `<Assertion>`, with at most one `<SignedInfo>` and one `<Reference>`.
//! - Buffers element text across split `Text`/`CData` chunks until `Event::End` and extracts
//!   `NameID`, `SubjectConfirmationData`, `Conditions`, `Audience`, and `Attributes` exclusively
//!   from exact structural paths inside that single top-level `<Assertion>`.

use super::saml::SamlError;
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use std::collections::{BTreeMap, HashSet};
use std::io::Cursor;

const NS_SAML_META: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const NS_SAML_PROTO: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_SAML_ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const BINDING_HTTP_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const NAMEID_UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

/// Structural element directly carrying the single enveloped `<ds:Signature>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SignatureTarget {
    /// `<ds:Signature>` is a direct child of the root `<samlp:Response>`.
    Response,
    /// `<ds:Signature>` is a direct child of the single top-level `<saml:Assertion>`.
    Assertion,
}

/// Parsed SAML 2.0 `<Response>` / `<Assertion>` fields extracted by [`parse_saml_response`].
#[derive(Debug, Clone, Default)]
pub(super) struct ParsedSamlResponse {
    pub response_id: Option<String>,
    pub assertion_id: Option<String>,
    pub in_response_to: Option<String>,
    pub destination: Option<String>,
    pub status_code: Option<String>,
    pub issuer: Option<String>,
    pub response_issuer: Option<String>,
    pub name_id: Option<String>,
    pub subject_in_response_to: Option<String>,
    pub recipient: Option<String>,
    pub subject_not_on_or_after: Option<u64>,
    pub not_before: Option<u64>,
    pub not_on_or_after: Option<u64>,
    pub audiences: Vec<Vec<String>>,
    pub attributes: BTreeMap<String, Vec<String>>,
    pub signature: Option<ParsedXmlSignature>,
}

/// Extracted XMLDSig metadata from `<ds:Signature>`.
#[derive(Debug, Clone)]
pub(super) struct ParsedXmlSignature {
    pub target: SignatureTarget,
    pub signature_method: String,
    pub digest_method: String,
    pub reference_uri: String,
    pub digest_value_b64: String,
    pub signature_value_b64: String,
}

impl ParsedXmlSignature {
    fn new(target: SignatureTarget) -> Self {
        Self {
            target,
            signature_method: String::new(),
            digest_method: String::new(),
            reference_uri: String::new(),
            digest_value_b64: String::new(),
            signature_value_b64: String::new(),
        }
    }
}

#[derive(Default)]
struct ParseState {
    path: Vec<String>,
    text_stack: Vec<String>,
    seen_ids: HashSet<String>,
    seen_root: bool,
    seen_confirmation: bool,
    seen_conditions: bool,
    assertion_count: usize,
    sig_count: usize,
    signed_info_count: usize,
    reference_count: usize,
    cur_attr_name: Option<String>,
    in_sig: bool,
}

/// Render SAML 2.0 Service Provider metadata XML (`GET /api/v5/sso/saml/metadata`).
pub(super) fn build_sp_metadata_xml(
    entity_id: &str,
    acs_url: &str,
    want_assertions_signed: bool,
) -> Result<String, SamlError> {
    let mut w = Writer::new(Cursor::new(Vec::new()));
    w.write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))
        .map_err(xml_err)?;

    let mut ed = BytesStart::new("md:EntityDescriptor");
    ed.push_attribute(("xmlns:md", NS_SAML_META));
    ed.push_attribute(("entityID", entity_id));
    w.write_event(Event::Start(ed)).map_err(xml_err)?;

    let mut sp = BytesStart::new("md:SPSSODescriptor");
    sp.push_attribute(("AuthnRequestsSigned", "false"));
    sp.push_attribute((
        "WantAssertionsSigned",
        if want_assertions_signed {
            "true"
        } else {
            "false"
        },
    ));
    sp.push_attribute(("protocolSupportEnumeration", NS_SAML_PROTO));
    w.write_event(Event::Start(sp)).map_err(xml_err)?;

    w.write_event(Event::Start(BytesStart::new("md:NameIDFormat")))
        .map_err(xml_err)?;
    w.write_event(Event::Text(BytesText::new(NAMEID_UNSPECIFIED)))
        .map_err(xml_err)?;
    w.write_event(Event::End(BytesEnd::new("md:NameIDFormat")))
        .map_err(xml_err)?;

    let mut acs = BytesStart::new("md:AssertionConsumerService");
    acs.push_attribute(("Binding", BINDING_HTTP_POST));
    acs.push_attribute(("Location", acs_url));
    acs.push_attribute(("index", "0"));
    acs.push_attribute(("isDefault", "true"));
    w.write_event(Event::Empty(acs)).map_err(xml_err)?;

    w.write_event(Event::End(BytesEnd::new("md:SPSSODescriptor")))
        .map_err(xml_err)?;
    w.write_event(Event::End(BytesEnd::new("md:EntityDescriptor")))
        .map_err(xml_err)?;

    String::from_utf8(w.into_inner().into_inner()).map_err(xml_err)
}

/// Render a SAML 2.0 `<samlp:AuthnRequest>` XML document for HTTP-Redirect login.
pub(super) fn build_authn_request_xml(
    request_id: &str,
    issue_instant: &str,
    idp_sso_url: &str,
    entity_id: &str,
    acs_url: &str,
) -> Result<String, SamlError> {
    let mut w = Writer::new(Cursor::new(Vec::new()));
    let mut req = BytesStart::new("samlp:AuthnRequest");
    req.push_attribute(("xmlns:samlp", NS_SAML_PROTO));
    req.push_attribute(("xmlns:saml", NS_SAML_ASSERTION));
    req.push_attribute(("ID", request_id));
    req.push_attribute(("Version", "2.0"));
    req.push_attribute(("IssueInstant", issue_instant));
    req.push_attribute(("Destination", idp_sso_url));
    req.push_attribute(("ProtocolBinding", BINDING_HTTP_POST));
    req.push_attribute(("AssertionConsumerServiceURL", acs_url));
    w.write_event(Event::Start(req)).map_err(xml_err)?;

    w.write_event(Event::Start(BytesStart::new("saml:Issuer")))
        .map_err(xml_err)?;
    w.write_event(Event::Text(BytesText::new(entity_id)))
        .map_err(xml_err)?;
    w.write_event(Event::End(BytesEnd::new("saml:Issuer")))
        .map_err(xml_err)?;

    let mut nip = BytesStart::new("samlp:NameIDPolicy");
    nip.push_attribute(("Format", NAMEID_UNSPECIFIED));
    nip.push_attribute(("AllowCreate", "true"));
    w.write_event(Event::Empty(nip)).map_err(xml_err)?;

    w.write_event(Event::End(BytesEnd::new("samlp:AuthnRequest")))
        .map_err(xml_err)?;

    String::from_utf8(w.into_inner().into_inner()).map_err(xml_err)
}

/// Parse a SAML 2.0 XML `<Response>` document using streaming `quick-xml` with strict XSW & XXE guards.
pub(super) fn parse_saml_response(xml: &str) -> Result<ParsedSamlResponse, SamlError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut out = ParsedSamlResponse::default();
    let mut st = ParseState::default();

    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => {
                return Err(SamlError::InvalidResponse(
                    "XML DOCTYPE declarations are forbidden in SAML responses".into(),
                ));
            }
            Ok(Event::Comment(_)) => {
                return Err(SamlError::InvalidResponse(
                    "XML comments are forbidden in SAML responses".into(),
                ));
            }
            Ok(Event::PI(_)) => {
                return Err(SamlError::InvalidResponse(
                    "XML processing instructions are forbidden in SAML responses".into(),
                ));
            }
            Ok(Event::Start(e)) => {
                let local = local_name(e.name().as_ref());
                handle_element_open(&local, &e, &mut st, &mut out)?;
                st.path.push(local);
                st.text_stack.push(String::new());
            }
            Ok(Event::Empty(e)) => {
                let local = local_name(e.name().as_ref());
                handle_element_open(&local, &e, &mut st, &mut out)?;
                if local == "Signature" {
                    st.in_sig = false;
                }
            }
            Ok(Event::Text(e)) => {
                let text = e
                    .unescape()
                    .map_err(|err| SamlError::InvalidResponse(format!("bad XML text: {err}")))?;
                if let Some(buf) = st.text_stack.last_mut() {
                    buf.push_str(&text);
                }
            }
            Ok(Event::CData(e)) => {
                let text = std::str::from_utf8(e.as_ref())
                    .map_err(|err| SamlError::InvalidResponse(format!("bad XML CDATA: {err}")))?;
                if let Some(buf) = st.text_stack.last_mut() {
                    buf.push_str(text);
                }
            }
            Ok(Event::End(e)) => {
                let local = local_name(e.name().as_ref());
                handle_element_end(&local, &mut st, &mut out)?;
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(SamlError::InvalidResponse(format!(
                    "malformed SAML XML: {err}"
                )));
            }
        }
    }

    if !st.path.is_empty() {
        return Err(SamlError::InvalidResponse("incomplete SAML XML".into()));
    }
    if !st.seen_root {
        return Err(SamlError::InvalidResponse(
            "missing root samlp:Response element".into(),
        ));
    }
    if st.assertion_count != 1 {
        return Err(SamlError::InvalidResponse(format!(
            "SAML response must contain exactly one top-level Assertion (found {})",
            st.assertion_count
        )));
    }

    // An unsigned response cannot supply the issuer of a signed assertion.
    if out.issuer.is_none()
        && out
            .signature
            .as_ref()
            .is_some_and(|s| s.target == SignatureTarget::Response)
    {
        out.issuer.clone_from(&out.response_issuer);
    }
    Ok(out)
}

fn handle_element_end(
    local: &str,
    st: &mut ParseState,
    out: &mut ParsedSamlResponse,
) -> Result<(), SamlError> {
    let raw_text = st.text_stack.pop().unwrap_or_default();
    let trimmed = raw_text.trim();
    if !trimmed.is_empty() {
        handle_text(st, trimmed, out)?;
    }
    if local == "Attribute"
        && path_eq(
            &st.path,
            &["Response", "Assertion", "AttributeStatement", "Attribute"],
        )
    {
        st.cur_attr_name = None;
    } else if local == "Signature" && st.in_sig {
        st.in_sig = false;
    }
    let _ = st.path.pop();
    Ok(())
}

fn handle_element_open(
    local: &str,
    e: &BytesStart<'_>,
    st: &mut ParseState,
    out: &mut ParsedSamlResponse,
) -> Result<(), SamlError> {
    for attr in e.attributes() {
        attr.map_err(|err| SamlError::InvalidResponse(format!("bad XML attribute: {err}")))?
            .unescape_value()
            .map_err(|err| SamlError::InvalidResponse(format!("bad XML value: {err}")))?;
    }
    if let Some(id_val) = attr_value(e, "ID") {
        if !st.seen_ids.insert(id_val.clone()) {
            return Err(SamlError::SignatureVerificationFailed(format!(
                "duplicate ID attribute '{id_val}' detected in SAML XML"
            )));
        }
    }

    if st.path.is_empty() {
        if st.seen_root || local != "Response" {
            return Err(SamlError::InvalidResponse(format!(
                "expected single root Response element, got '{local}'"
            )));
        }
        st.seen_root = true;
        out.response_id = attr_value(e, "ID");
        out.in_response_to = attr_value(e, "InResponseTo");
        out.destination = attr_value(e, "Destination");
        return Ok(());
    }

    match local {
        "Assertion" => handle_assertion_open(e, st, out),
        "Signature" => handle_signature_open(st, out),
        "SignedInfo" => handle_signed_info_open(st),
        _ if st.in_sig => handle_sig_child_open(local, e, st, out),
        _ => handle_saml_content_open(local, e, st, out),
    }
}

fn handle_assertion_open(
    e: &BytesStart<'_>,
    st: &mut ParseState,
    out: &mut ParsedSamlResponse,
) -> Result<(), SamlError> {
    if !path_eq(&st.path, &["Response"]) {
        return Err(SamlError::InvalidResponse(
            "nested or misplaced Assertion element is forbidden".into(),
        ));
    }
    if st.assertion_count >= 1 {
        return Err(SamlError::InvalidResponse(
            "multiple Assertion elements are forbidden".into(),
        ));
    }
    st.assertion_count = 1;
    out.assertion_id = attr_value(e, "ID");
    Ok(())
}

fn handle_signature_open(
    st: &mut ParseState,
    out: &mut ParsedSamlResponse,
) -> Result<(), SamlError> {
    let target = if path_eq(&st.path, &["Response"]) {
        SignatureTarget::Response
    } else if path_eq(&st.path, &["Response", "Assertion"]) {
        SignatureTarget::Assertion
    } else {
        return Err(SamlError::SignatureVerificationFailed(
            "ds:Signature is only permitted directly under Response or top-level Assertion".into(),
        ));
    };
    if st.sig_count >= 1 {
        return Err(SamlError::SignatureVerificationFailed(
            "multiple ds:Signature elements are forbidden".into(),
        ));
    }
    st.sig_count = 1;
    st.in_sig = true;
    out.signature = Some(ParsedXmlSignature::new(target));
    Ok(())
}

fn handle_signed_info_open(st: &mut ParseState) -> Result<(), SamlError> {
    if st.path.last().map(String::as_str) != Some("Signature") {
        return Err(SamlError::SignatureVerificationFailed(
            "ds:SignedInfo must be a child of ds:Signature".into(),
        ));
    }
    if st.signed_info_count >= 1 {
        return Err(SamlError::SignatureVerificationFailed(
            "duplicate ds:SignedInfo element is forbidden".into(),
        ));
    }
    st.signed_info_count = 1;
    Ok(())
}

fn handle_sig_child_open(
    local: &str,
    e: &BytesStart<'_>,
    st: &mut ParseState,
    out: &mut ParsedSamlResponse,
) -> Result<(), SamlError> {
    let parent = st.path.last().map(String::as_str);
    let expected = match local {
        "SignatureMethod" | "Reference" => "SignedInfo",
        "DigestMethod" | "DigestValue" => "Reference",
        "SignatureValue" => "Signature",
        _ => return Ok(()),
    };
    if parent != Some(expected) {
        return Err(SamlError::SignatureVerificationFailed(format!(
            "ds:{local} must be a child of ds:{expected}"
        )));
    }
    match local {
        "SignatureMethod" => {
            if let (Some(sig), Some(alg)) = (out.signature.as_mut(), attr_value(e, "Algorithm")) {
                sig.signature_method = alg;
            }
        }
        "DigestMethod" => {
            if let (Some(sig), Some(alg)) = (out.signature.as_mut(), attr_value(e, "Algorithm")) {
                sig.digest_method = alg;
            }
        }
        "Reference" => {
            if st.reference_count >= 1 {
                return Err(SamlError::SignatureVerificationFailed(
                    "multiple ds:Reference elements in ds:SignedInfo are forbidden".into(),
                ));
            }
            st.reference_count = 1;
            if let (Some(sig), Some(uri)) = (out.signature.as_mut(), attr_value(e, "URI")) {
                sig.reference_uri = uri;
            }
        }
        _ => {}
    }
    Ok(())
}

fn handle_saml_content_open(
    local: &str,
    e: &BytesStart<'_>,
    st: &mut ParseState,
    out: &mut ParsedSamlResponse,
) -> Result<(), SamlError> {
    match local {
        "StatusCode" if path_eq(&st.path, &["Response", "Status"]) && out.status_code.is_none() => {
            out.status_code = attr_value(e, "Value");
        }
        "SubjectConfirmation" if path_eq(&st.path, &["Response", "Assertion", "Subject"]) => {
            if attr_value(e, "Method").as_deref() != Some("urn:oasis:names:tc:SAML:2.0:cm:bearer") {
                return Err(SamlError::InvalidResponse(
                    "SubjectConfirmation requires the bearer method".into(),
                ));
            }
        }
        "SubjectConfirmationData"
            if path_eq(
                &st.path,
                &["Response", "Assertion", "Subject", "SubjectConfirmation"],
            ) =>
        {
            if st.seen_confirmation {
                return Err(SamlError::InvalidResponse(
                    "ambiguous SubjectConfirmationData".into(),
                ));
            }
            st.seen_confirmation = true;
            out.subject_in_response_to = attr_value(e, "InResponseTo");
            out.recipient = attr_value(e, "Recipient");
            out.subject_not_on_or_after = attr_value(e, "NotOnOrAfter")
                .as_deref()
                .map(parse_iso8601_utc)
                .transpose()?;
        }
        "AudienceRestriction" if path_eq(&st.path, &["Response", "Assertion", "Conditions"]) => {
            out.audiences.push(Vec::new());
        }
        "Conditions" if path_eq(&st.path, &["Response", "Assertion"]) => {
            if st.seen_conditions {
                return Err(SamlError::InvalidResponse("duplicate Conditions".into()));
            }
            st.seen_conditions = true;
            if let Some(nb) = attr_value(e, "NotBefore") {
                out.not_before = Some(parse_iso8601_utc(&nb)?);
            }
            if let Some(noa) = attr_value(e, "NotOnOrAfter") {
                out.not_on_or_after = Some(parse_iso8601_utc(&noa)?);
            }
        }
        "Attribute" if path_eq(&st.path, &["Response", "Assertion", "AttributeStatement"]) => {
            st.cur_attr_name = attr_value(e, "Name").or_else(|| attr_value(e, "FriendlyName"));
        }
        _ => {}
    }
    Ok(())
}

fn handle_text(st: &ParseState, text: &str, out: &mut ParsedSamlResponse) -> Result<(), SamlError> {
    if text.is_empty() {
        return Ok(());
    }
    if st.in_sig {
        if let Some(sig) = out.signature.as_mut() {
            match st.path.last().map(String::as_str) {
                Some("DigestValue") => sig.digest_value_b64.push_str(text),
                Some("SignatureValue") => sig.signature_value_b64.push_str(text),
                _ => {}
            }
        }
        return Ok(());
    }

    if path_eq(&st.path, &["Response", "Issuer"]) {
        if out.response_issuer.replace(text.to_owned()).is_some() {
            return Err(SamlError::InvalidResponse(
                "duplicate Response Issuer".into(),
            ));
        }
    } else if path_eq(&st.path, &["Response", "Assertion", "Issuer"]) {
        if out.issuer.replace(text.to_owned()).is_some() {
            return Err(SamlError::InvalidResponse(
                "duplicate Assertion Issuer".into(),
            ));
        }
    } else if path_eq(&st.path, &["Response", "Assertion", "Subject", "NameID"]) {
        if out.name_id.is_some() {
            return Err(SamlError::InvalidResponse(
                "duplicate saml:NameID element in Assertion is forbidden".into(),
            ));
        }
        out.name_id = Some(text.to_string());
    } else if path_eq(
        &st.path,
        &[
            "Response",
            "Assertion",
            "Conditions",
            "AudienceRestriction",
            "Audience",
        ],
    ) {
        out.audiences
            .last_mut()
            .expect("AudienceRestriction opened")
            .push(text.to_string());
    } else if path_eq(
        &st.path,
        &[
            "Response",
            "Assertion",
            "AttributeStatement",
            "Attribute",
            "AttributeValue",
        ],
    ) {
        if let Some(name) = &st.cur_attr_name {
            out.attributes
                .entry(name.clone())
                .or_default()
                .push(text.to_string());
        }
    }
    Ok(())
}

fn path_eq(path: &[String], expected: &[&str]) -> bool {
    path.len() == expected.len() && path.iter().zip(expected).all(|(a, b)| a == b)
}

/// Format Unix epoch seconds into an ISO-8601 UTC string (`YYYY-MM-DDTHH:MM:SSZ`).
pub(super) fn format_iso8601_utc(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Parse an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff]Z`) into Unix epoch seconds.
pub(super) fn parse_iso8601_utc(input: &str) -> Result<u64, SamlError> {
    let s = input.trim();
    let core = s.strip_suffix('Z').ok_or_else(|| {
        SamlError::InvalidResponse(format!("SAML timestamp '{s}' must be UTC (ending in Z)"))
    })?;
    let main = if let Some((main, fraction)) = core.split_once('.') {
        if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad_ts(s));
        }
        main
    } else {
        core
    };
    let (date_part, time_part) = main.split_once('T').ok_or_else(|| bad_ts(s))?;
    let d: Vec<&str> = date_part.split('-').collect();
    let t: Vec<&str> = time_part.split(':').collect();
    if d.len() != 3 || t.len() != 3 || d[0].len() != 4 {
        return Err(bad_ts(s));
    }
    let year: i64 = d[0].parse().map_err(|_| bad_ts(s))?;
    let month: u32 = d[1].parse().map_err(|_| bad_ts(s))?;
    let day: u32 = d[2].parse().map_err(|_| bad_ts(s))?;
    let hour: u64 = t[0].parse().map_err(|_| bad_ts(s))?;
    let min: u64 = t[1].parse().map_err(|_| bad_ts(s))?;
    let sec: u64 = t[2].parse().map_err(|_| bad_ts(s))?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return Err(bad_ts(s));
    }
    let days = days_from_civil(year, month, day);
    if days < 0 || civil_from_days(days) != (year, month, day) {
        return Err(bad_ts(s));
    }
    Ok((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

fn bad_ts(s: &str) -> SamlError {
    SamlError::InvalidResponse(format!("invalid ISO-8601 SAML timestamp '{s}'"))
}

pub(super) fn xml_err(e: impl std::fmt::Display) -> SamlError {
    SamlError::Misconfigured(format!("XML encoding error: {e}"))
}

pub(super) fn local_name(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    s.rsplit_once(':')
        .map(|(_, local)| local.to_string())
        .unwrap_or_else(|| s.into_owned())
}

pub(super) fn attr_value(e: &BytesStart<'_>, target: &str) -> Option<String> {
    for attr in e.attributes().flatten() {
        let key = String::from_utf8_lossy(attr.key.as_ref());
        if key == target {
            if let Ok(val) = attr.unescape_value() {
                return Some(val.into_owned());
            }
        }
    }
    None
}
