//! Credential redaction for configuration and management views.

use serde_json::Value;

/// Placeholder used by management views for credentials stored in plaintext.
pub const SECRET_MASK: &str = "******";

/// Credential names shared by connector and authentication chain configuration.
pub fn is_secret_field(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().replace('-', "_").as_str(),
        "password"
            | "passwd"
            | "secret"
            | "secret_key"
            | "secret_access_key"
            | "access_key_secret"
            | "api_key"
            | "x_api_key"
            | "api_secret"
            | "private_key"
            | "private_key_pem"
            | "client_key_pem"
            | "passphrase"
            | "token"
            | "access_token"
            | "refresh_token"
            | "auth_token"
            | "session_token"
            | "client_secret"
            | "bearer_token"
            | "bind_password"
            | "sasl_password"
            | "sas_key"
            | "authorization"
            | "proxy_authorization"
            | "cookie"
    )
}

/// Strip credentials and query strings before displaying endpoint URLs.
pub fn redact_url(value: &str) -> String {
    let Some((scheme, rest)) = value.split_once("://") else {
        return value.to_owned();
    };
    if !value.contains(['@', '?', '#']) {
        return value.to_owned();
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace())
        || !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
    {
        return SECRET_MASK.to_owned();
    }

    let base = &rest[..rest.find(['?', '#']).unwrap_or(rest.len())];
    let (authority, path) = base.split_at(base.find('/').unwrap_or(base.len()));
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if authority.contains('\\') || !valid_host_port(host_port) {
        return SECRET_MASK.to_owned();
    }
    format!("{scheme}://{host_port}{path}")
}

fn valid_host_port(host_port: &str) -> bool {
    let suffix = if let Some(literal) = host_port.strip_prefix('[') {
        let Some((ip, suffix)) = literal.split_once(']') else {
            return false;
        };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        suffix
    } else {
        let (host, suffix) = host_port.split_at(host_port.find(':').unwrap_or(host_port.len()));
        if host.is_empty() || host.contains(['[', ']', '%', '<', '>', '"', '^', '|']) {
            return false;
        }
        suffix
    };
    suffix.is_empty()
        || suffix.strip_prefix(':').is_some_and(|port| {
            !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok()
        })
}

/// Build a read-only view without changing stored credentials or sealed vault values.
pub fn redacted_config(config: &Value) -> Value {
    fn redact(value: &Value, sensitive: bool) -> Value {
        match value {
            Value::String(s)
                if s.starts_with("enc:v1:")
                    || s.starts_with("enc:vault:v1:")
                    || s.starts_with("enc:awskms:v1:") =>
            {
                value.clone()
            }
            Value::Object(fields) => Value::Object(
                fields
                    .iter()
                    .map(|(key, v)| (key.clone(), redact(v, sensitive || is_secret_field(key))))
                    .collect(),
            ),
            Value::Array(items) => match items.as_slice() {
                // Webhook headers are serialized as [name, value] pairs.
                [Value::String(key), v] if is_secret_field(key) => {
                    Value::Array(vec![Value::String(key.clone()), redact(v, true)])
                }
                _ => Value::Array(items.iter().map(|v| redact(v, sensitive)).collect()),
            },
            _ if sensitive => Value::String(SECRET_MASK.to_owned()),
            Value::String(s) => Value::String(redact_url(s)),
            _ => value.clone(),
        }
    }
    redact(config, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strips_userinfo_query_and_fragment_only() {
        for (input, expected) in [
            (
                "https://user:pass@example.com/api?token=1#frag",
                "https://example.com/api",
            ),
            ("https://user:p@ss@host", "https://host"),
            (
                "https://example.com/@user/profile",
                "https://example.com/@user/profile",
            ),
            ("postgres://u:p@db:5432/app", "postgres://db:5432/app"),
            (
                "mongodb://user:pw@host/db?authSource=admin",
                "mongodb://host/db",
            ),
            ("amqp://u:p@host/%2F", "amqp://host/%2F"),
            ("redis://host:6379/0#secret", "redis://host:6379/0"),
            ("http://user:pw@[::1]:8080/p?x=1", "http://[::1]:8080/p"),
            (
                "A1+b.c-d://[::1]?next=http://u:p@private",
                "A1+b.c-d://[::1]",
            ),
            ("plain@text", "plain@text"),
            ("https://example.com", "https://example.com"),
        ] {
            assert_eq!(redact_url(input), expected, "{input}");
        }
    }

    #[test]
    fn ambiguous_endpoints_are_masked() {
        for input in [
            "://u:p@host",
            "1https://u:p@host",
            "ab_c://u:p@host",
            "http://u:p@/path",
            "http://:80?x",
            "http://u:p@host:",
            "http://host:abc#x",
            "http://host:８０?x",
            "http://[::1]:x?token",
            "http://u:p@[::1",
            "http://u:p@::1]",
            "http://u:p@[::1]oops",
            "http://user:p ass@host",
            "http://u:p@host/\t",
            "http://u:p@host\x7f",
            "http://u:p\\@host",
            "http://host\\path?x",
            "https://admin:12345678/secret@db.internal/api",
            "https://admin:12345678?foo@db.internal",
            "https://admin:12345678#foo@db.internal",
            "https://user%3Apass%40example.com/api?q=1",
            "https://host<bad>/api?q=1",
            "https://u:p@host\u{00A0}/api",
            "https://u:p@host\u{0085}/api",
        ] {
            assert_eq!(redact_url(input), SECRET_MASK, "{input}");
        }
    }

    #[test]
    fn normalizes_credential_names() {
        assert!(is_secret_field("X-API-Key"));
        assert!(is_secret_field("SECRET_ACCESS_KEY"));
        assert!(is_secret_field("client_key_pem"));
        assert!(!is_secret_field("token_endpoint"));
    }

    #[test]
    fn masks_nested_secrets_and_header_pairs_but_preserves_sealed_values() {
        let config = json!({
            "headers":[["Authorization", "Bearer token"], ["Accept", "text/plain"]],
            "credentials":{"password":"pw", "api-key":"enc:v1:a", "token":"enc:vault:v1:b",
                           "client_secret":"enc:awskms:v1:c"},
            "url":"redis://u:p@host?token=1"
        });
        let mut expected = config.clone();
        expected["headers"][0][1] = json!(SECRET_MASK);
        expected["credentials"]["password"] = json!(SECRET_MASK);
        expected["url"] = json!("redis://host");
        assert_eq!(redacted_config(&config), expected);
    }
}
