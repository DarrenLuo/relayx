//! JSON Schema `format` attribute validators (`email`, `ipv4`, `ipv6`, `uuid`, `uri`, `date`, `date-time`).

pub(super) fn check_json_format(fmt: &str, s: &str) -> bool {
    match fmt {
        "email" => {
            let parts: Vec<&str> = s.split('@').collect();
            parts.len() == 2
                && !parts[0].is_empty()
                && parts[1].contains('.')
                && !parts[1].starts_with('.')
                && !parts[1].ends_with('.')
                && !s.chars().any(|c| c.is_whitespace())
        }
        "ipv4" => s.parse::<std::net::Ipv4Addr>().is_ok(),
        "ipv6" => s.parse::<std::net::Ipv6Addr>().is_ok(),
        "uuid" => {
            let b = s.as_bytes();
            b.len() == 36
                && b[8] == b'-'
                && b[13] == b'-'
                && b[18] == b'-'
                && b[23] == b'-'
                && b.iter()
                    .enumerate()
                    .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
        }
        "uri" => {
            if let Some((scheme, rest)) = s.split_once(':') {
                !scheme.is_empty()
                    && scheme
                        .chars()
                        .next()
                        .map(|c| c.is_ascii_alphabetic())
                        .unwrap_or(false)
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                    && !rest.is_empty()
            } else {
                false
            }
        }
        "date" => {
            let b = s.as_bytes();
            s.is_ascii()
                && b.len() == 10
                && b[4] == b'-'
                && b[7] == b'-'
                && s[0..4].parse::<u16>().is_ok()
                && matches!(s[5..7].parse::<u8>(), Ok(1..=12))
                && matches!(s[8..10].parse::<u8>(), Ok(1..=31))
        }
        "date-time" => {
            s.is_ascii()
                && s.len() >= 20
                && check_json_format("date", &s[0..10])
                && matches!(s.as_bytes()[10], b'T' | b't' | b' ')
                && s.as_bytes()[13] == b':'
                && s.as_bytes()[16] == b':'
        }
        _ => true,
    }
}
