//! Shared HTTP(S) URL validation and RFC 3986 percent-encoding helpers.
//!
//! Eliminates duplicated URL scheme validation and path-segment escaping across
//! OIDC SSO, OpenTelemetry configuration, REST APIs, and CLI clients.

use thiserror::Error;

/// Errors returned by HTTP(S) URL validation and percent-decoding helpers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UrlValidationError {
    /// Input URL was empty or whitespace-only.
    #[error("URL must not be empty")]
    Empty,
    /// Input URL did not begin with `http://` or `https://`.
    #[error("URL must use http:// or https:// scheme")]
    InvalidScheme,
    /// Input URL contained ASCII control characters or whitespace.
    #[error("URL must not contain control characters or whitespace")]
    ControlOrWhitespace,
    /// Input URL had an empty authority/host component.
    #[error("URL must specify a non-empty host")]
    MissingHost,
    /// Input string contained an incomplete or non-hex `%XX` escape or invalid UTF-8.
    #[error("invalid percent-encoded sequence")]
    InvalidPercentEncoding,
}

/// Validate that `raw` is a syntactically safe `http://` or `https://` URL with a non-empty host.
///
/// Rejects `javascript:`, `file:`, empty hosts, whitespace, and control bytes (`<= 0x20`, `0x7F`).
pub fn validate_http_url(raw: &str) -> Result<&str, UrlValidationError> {
    if raw.is_empty() {
        return Err(UrlValidationError::Empty);
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(UrlValidationError::ControlOrWhitespace);
    }
    let after_scheme = strip_http_scheme(raw).ok_or(UrlValidationError::InvalidScheme)?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() || authority.starts_with(':') || authority.starts_with('@') {
        return Err(UrlValidationError::MissingHost);
    }
    Ok(raw)
}

/// Validate an optional HTTP(S) URL where `None` or `Some("")` is allowed.
pub fn validate_optional_http_url(raw: Option<&str>) -> Result<(), UrlValidationError> {
    match raw {
        None | Some("") => Ok(()),
        Some(url) => validate_http_url(url).map(|_| ()),
    }
}

fn strip_http_scheme(url: &str) -> Option<&str> {
    let prefix7 = url.get(..7)?;
    if prefix7.eq_ignore_ascii_case("http://") {
        return Some(&url[7..]);
    }
    let prefix8 = url.get(..8)?;
    if prefix8.eq_ignore_ascii_case("https://") {
        return Some(&url[8..]);
    }
    None
}

/// Percent-encode a single URI path or query segment per RFC 3986 unreserved characters.
///
/// Unreserved bytes (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) pass through unchanged;
/// all other bytes are encoded as uppercase `%XX`.
pub fn percent_encode_segment(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0F) as usize] as char);
        }
    }
    out
}

/// Decode an RFC 3986 percent-encoded UTF-8 string.
pub fn percent_decode(input: &str) -> Result<String, UrlValidationError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = bytes.get(i + 1).copied().and_then(hex_val);
            let lo = bytes.get(i + 2).copied().and_then(hex_val);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(UrlValidationError::InvalidPercentEncoding);
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| UrlValidationError::InvalidPercentEncoding)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_http_url_accepts_and_rejects() {
        assert!(validate_http_url("http://127.0.0.1:4318/v1/traces").is_ok());
        assert!(validate_http_url("HTTPS://idp.example.com/auth").is_ok());
        assert!(validate_optional_http_url(None).is_ok());
        assert!(validate_optional_http_url(Some("")).is_ok());

        assert_eq!(validate_http_url(""), Err(UrlValidationError::Empty));
        assert_eq!(
            validate_http_url("javascript:alert(1)"),
            Err(UrlValidationError::InvalidScheme)
        );
        assert_eq!(
            validate_http_url("http://host/a\r\nb"),
            Err(UrlValidationError::ControlOrWhitespace)
        );
        assert_eq!(
            validate_http_url("https:///path-only"),
            Err(UrlValidationError::MissingHost)
        );
    }

    #[test]
    fn test_percent_encode_decode_roundtrip() {
        let encoded = percent_encode_segment("tenant/a b+c#1");
        assert_eq!(encoded, "tenant%2Fa%20b%2Bc%231");
        assert_eq!(percent_decode(&encoded).expect("decode"), "tenant/a b+c#1");
        assert_eq!(
            percent_decode("%2"),
            Err(UrlValidationError::InvalidPercentEncoding)
        );
    }
}
