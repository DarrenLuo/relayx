//! Dashboard browser session cookies and origin checks.

use axum::http::{header, HeaderMap, Uri};

pub(crate) fn token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix("relayx_session="))
}

pub(crate) fn session(headers: &HeaderMap, token: Option<&str>) -> String {
    let value = token.unwrap_or("; Max-Age=0");
    let secure = if forwarded_https(headers) {
        "; Secure"
    } else {
        ""
    };
    format!("relayx_session={value}; HttpOnly; SameSite=Strict; Path=/api/v5{secure}")
}

fn first_forwarded_value<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    Some(headers.get(key)?.to_str().ok()?.split(',').next()?.trim())
}

fn forwarded_https(headers: &HeaderMap) -> bool {
    first_forwarded_value(headers, "x-forwarded-proto")
        .is_some_and(|proto| proto.eq_ignore_ascii_case("https"))
        || first_forwarded_value(headers, "forwarded").is_some_and(|hop| {
            hop.split(';')
                .filter_map(|part| part.split_once('='))
                .any(|(field, value)| {
                    field.trim().eq_ignore_ascii_case("proto")
                        && value.trim().trim_matches('"').eq_ignore_ascii_case("https")
                })
        })
}

pub(crate) fn same_origin(headers: &HeaderMap) -> bool {
    let Some(source) = headers
        .get(header::ORIGIN)
        .or_else(|| headers.get(header::REFERER))
    else {
        return true;
    };
    let Ok(uri) = Uri::try_from(source.as_bytes()) else {
        return false;
    };
    let Some(authority) = uri.authority() else {
        return false;
    };
    let host = first_forwarded_value(headers, "x-forwarded-host")
        .or_else(|| headers.get(header::HOST)?.to_str().ok());
    matches!(uri.scheme_str(), Some("http" | "https"))
        && host.is_some_and(|host| authority.as_str().eq_ignore_ascii_case(host))
}
