//! X.509 client certificate Subject (`CN`, `O`, `OU`, `DN`) and
//! SubjectAltName (`dNSName`, `rfc822Name`, `URI`, `iPAddress`) extractor backed by `x509-parser`.

use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use x509_parser::extensions::GeneralName;
use x509_parser::oid_registry::{
    OID_X509_COMMON_NAME, OID_X509_ORGANIZATIONAL_UNIT, OID_X509_ORGANIZATION_NAME,
};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::parse_x509_certificate;

/// Parsed X.509 client certificate identity attributes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct X509CertIdentity {
    /// Subject Common Name (`CN`, OID `2.5.4.3`).
    pub common_name: Option<String>,
    /// Subject Organization (`O`, OID `2.5.4.10`).
    pub organization: Option<String>,
    /// Subject Organizational Unit (`OU`, OID `2.5.4.11`).
    pub organizational_unit: Option<String>,
    /// Formatted Subject Distinguished Name summary.
    pub subject_dn: String,
    /// SubjectAltName DNS entries (`dNSName`).
    pub dns_names: Vec<String>,
    /// SubjectAltName email entries (`rfc822Name`).
    pub emails: Vec<String>,
    /// SubjectAltName URI entries (`uniformResourceIdentifier`).
    pub uris: Vec<String>,
    /// SubjectAltName IPv4/IPv6 address strings (`iPAddress`).
    pub ip_addresses: Vec<String>,
}

/// Errors returned while decoding PEM or ASN.1 DER X.509 certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X509Error {
    /// PEM armor or base64 payload was missing or invalid.
    InvalidPem,
    /// DER input ended prematurely inside a TLV element.
    TruncatedDer,
    /// Encountered an unexpected ASN.1 DER tag byte.
    InvalidTag {
        /// Expected DER tag byte.
        expected: u8,
        /// Actual observed DER tag byte.
        actual: u8,
    },
    /// Encountered a malformed or overflowing DER length encoding.
    InvalidLength,
    /// Certificate structure violated expected X.509 layout.
    MalformedCertificate(&'static str),
}

impl std::fmt::Display for X509Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for X509Error {}

/// Extract Subject CN, O, OU, DN, and SubjectAltName entries from a PEM-encoded X.509 certificate.
pub fn extract_x509_identity_pem(pem: &str) -> Result<X509CertIdentity, X509Error> {
    let (_, block) = parse_x509_pem(pem.as_bytes()).map_err(|_| X509Error::InvalidPem)?;
    if block.label != "CERTIFICATE" {
        return Err(X509Error::InvalidPem);
    }
    extract_x509_identity_der(&block.contents)
}

/// Extract Subject CN, O, OU, DN, and SubjectAltName entries from raw DER-encoded X.509 certificate bytes.
pub fn extract_x509_identity_der(der: &[u8]) -> Result<X509CertIdentity, X509Error> {
    let (_, cert) = parse_x509_certificate(der)
        .map_err(|_| X509Error::MalformedCertificate("invalid X.509 DER certificate"))?;

    let mut identity = X509CertIdentity::default();
    let mut dn_parts = Vec::new();
    for attr in cert.subject().iter_attributes() {
        let text = attr
            .as_str()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|_| String::from_utf8_lossy(attr.as_slice()).into_owned());
        let oid = attr.attr_type();
        if *oid == OID_X509_COMMON_NAME {
            if identity.common_name.is_none() {
                identity.common_name = Some(text.clone());
            }
            dn_parts.push(format!("CN={text}"));
        } else if *oid == OID_X509_ORGANIZATION_NAME {
            if identity.organization.is_none() {
                identity.organization = Some(text.clone());
            }
            dn_parts.push(format!("O={text}"));
        } else if *oid == OID_X509_ORGANIZATIONAL_UNIT {
            if identity.organizational_unit.is_none() {
                identity.organizational_unit = Some(text.clone());
            }
            dn_parts.push(format!("OU={text}"));
        }
    }
    identity.subject_dn = dn_parts.join(", ");

    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::RFC822Name(s) => identity.emails.push((*s).to_string()),
                GeneralName::DNSName(s) => identity.dns_names.push((*s).to_string()),
                GeneralName::URI(s) => identity.uris.push((*s).to_string()),
                GeneralName::IPAddress(b) if b.len() == 4 => {
                    identity
                        .ip_addresses
                        .push(Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string());
                }
                GeneralName::IPAddress(b) if b.len() == 16 => {
                    if let Ok(arr) = <[u8; 16]>::try_from(*b) {
                        identity.ip_addresses.push(Ipv6Addr::from(arr).to_string());
                    }
                }
                _ => {}
            }
        }
    }

    Ok(identity)
}
