//! MQTT topic validation, SWAR wildcard detection, `$share/` parsing, and matching.
//!
//! Mirrors EMQX's `emqx_topic.erl` semantics including `[MQTT-4.7.1-*]` and `[MQTT-4.7.2-1]`.

/// Maximum UTF-8 byte length of an MQTT topic name or filter (`65,535`).
pub const MAX_TOPIC_LEN: usize = 65_535;
/// Maximum number of MQTT topic levels, including empty levels.
pub const MAX_TOPIC_LEVELS: usize = 128;
/// EMQX maximum delayed publish interval in seconds (~49.7 days).
pub const MAX_DELAY_INTERVAL_SECS: u64 = 4_294_967;
const SHARE_PREFIX: &str = "$share/";
const EXCLUSIVE_PREFIX: &str = "$exclusive/";
const DELAYED_PREFIX: &str = "$delayed/";

/// Parsed subscription filter: either regular or shared (`$share/{group}/{filter}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedFilter<'a> {
    /// Standard non-shared MQTT topic filter.
    Regular(&'a str),
    /// MQTT 5.0 shared subscription (`$share/{group}/{filter}`).
    Shared {
        /// Shared subscription consumer group name.
        group: &'a str,
        /// Underlying topic filter matched by the group.
        filter: &'a str,
    },
}

/// Fast SWAR check: returns `true` if `topic` contains `+` (0x2B) or `#` (0x23).
/// Inspired by `emqx_topic:has_wildcard_byte/1`.
#[inline]
pub fn topic_has_wildcard(topic: &str) -> bool {
    let bytes = topic.as_bytes();
    const PLUS_MASK: u64 = 0x2B2B_2B2B_2B2B_2B2B;
    const BIT3_MASK: u64 = 0x0808_0808_0808_0808;
    const LOW7: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    const HIGH: u64 = 0x8080_8080_8080_8080;

    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let w = u64::from_ne_bytes(*chunk);
        // '+' = 0b0010_1011, '#' = 0b0010_0011 -> setting bit 3 maps both (and nothing else) to '+'
        let v = (w | BIT3_MASK) ^ PLUS_MASK;
        let has_zero = (((v & LOW7) + LOW7) | v) & HIGH != HIGH;
        if has_zero {
            return true;
        }
    }

    rem.iter().any(|&b| b == b'+' || b == b'#')
}

/// Validate an MQTT Topic Name (used in PUBLISH / Will).
/// Must be 1..=65535 bytes, contain no NUL, no `+`, and no `#`.
#[inline]
pub fn is_valid_topic_name(topic: &str) -> bool {
    if topic.is_empty() || topic.len() > MAX_TOPIC_LEN {
        return false;
    }
    let bytes = topic.as_bytes();
    if bytes.contains(&0) {
        return false;
    }
    topic.bytes().filter(|&b| b == b'/').count() < MAX_TOPIC_LEVELS && !topic_has_wildcard(topic)
}

/// Validate an MQTT Topic Filter (used in SUBSCRIBE / UNSUBSCRIBE).
/// Supports regular filters, MQTT 5.0 shared subscription filters (`$share/{group}/{filter}`),
/// and EMQX exclusive subscription filters (`$exclusive/{filter}`).
pub fn is_valid_topic_filter(filter: &str) -> bool {
    if filter.is_empty() || filter.len() > MAX_TOPIC_LEN {
        return false;
    }
    if filter.as_bytes().contains(&0) {
        return false;
    }
    if filter.starts_with(EXCLUSIVE_PREFIX) {
        return parse_exclusive_filter(filter).is_some();
    }
    match parse_shared_filter(filter) {
        Some(ParsedFilter::Shared {
            group,
            filter: inner,
        }) => {
            !group.is_empty()
                && !group.contains('/')
                && !topic_has_wildcard(group)
                && validate_raw_filter(inner)
        }
        Some(ParsedFilter::Regular(raw)) => validate_raw_filter(raw),
        None => false,
    }
}

/// Parse an EMQX exclusive subscription filter (`$exclusive/{TopicFilter}`).
/// Returns `Some(inner_filter)` if valid, or `None` if not an exclusive filter or malformed.
#[inline]
pub fn parse_exclusive_filter(filter: &str) -> Option<&str> {
    let inner = filter.strip_prefix(EXCLUSIVE_PREFIX)?;
    if inner.is_empty()
        || inner.starts_with(SHARE_PREFIX)
        || inner.starts_with(EXCLUSIVE_PREFIX)
        || inner.as_bytes().contains(&0)
        || !validate_raw_filter(inner)
    {
        return None;
    }
    Some(inner)
}

/// Parse an EMQX delayed publish topic (`$delayed/{DelayInterval}/{TopicName}`).
/// Returns `Some((delay_secs, target_topic))` if valid, or `None` if not delayed or malformed.
#[inline]
pub fn parse_delayed_topic(topic: &str) -> Option<(u64, &str)> {
    let rest = topic.strip_prefix(DELAYED_PREFIX)?;
    let slash = rest.find('/')?;
    let delay_str = &rest[..slash];
    let inner_topic = &rest[slash + 1..];
    if delay_str.is_empty() || inner_topic.is_empty() {
        return None;
    }
    let delay_secs: u64 = delay_str.parse().ok()?;
    if delay_secs > MAX_DELAY_INTERVAL_SECS
        || inner_topic.starts_with(DELAYED_PREFIX)
        || !is_valid_topic_name(inner_topic)
    {
        return None;
    }
    Some((delay_secs, inner_topic))
}

/// Parse a raw subscription filter into `Regular` or `Shared`.
/// Returns `None` if it begins with `$share/` but is malformed.
#[inline]
pub fn parse_shared_filter(filter: &str) -> Option<ParsedFilter<'_>> {
    if let Some(rest) = filter.strip_prefix(SHARE_PREFIX) {
        let slash = rest.find('/')?;
        let group = &rest[..slash];
        let inner = &rest[slash + 1..];
        if group.is_empty() || inner.is_empty() || topic_has_wildcard(group) {
            return None;
        }
        Some(ParsedFilter::Shared {
            group,
            filter: inner,
        })
    } else {
        Some(ParsedFilter::Regular(filter))
    }
}

fn validate_raw_filter(filter: &str) -> bool {
    if filter.is_empty() || filter.bytes().filter(|&b| b == b'/').count() >= MAX_TOPIC_LEVELS {
        return false;
    }
    let mut levels = filter.split('/').peekable();
    while let Some(level) = levels.next() {
        if level == "#" {
            // '#' MUST be the very last level.
            return levels.peek().is_none();
        }
        if level == "+" {
            continue;
        }
        if level.as_bytes().iter().any(|&b| b == b'+' || b == b'#') {
            return false;
        }
    }
    true
}

/// Match a valid MQTT topic `name` against a valid raw topic `filter` (non-shared).
/// Implements `[MQTT-4.7.1-2]`, `[MQTT-4.7.1-3]`, and `[MQTT-4.7.2-1]` (`$` topics).
pub fn topic_matches(name: &str, filter: &str) -> bool {
    // [MQTT-4.7.2-1]: Server MUST NOT match Topic Filters starting with '+' or '#'
    // with Topic Names beginning with '$'.
    if name.starts_with('$') && (filter.starts_with('+') || filter.starts_with('#')) {
        return false;
    }

    let mut name_levels = name.split('/');
    let mut filter_levels = filter.split('/');

    loop {
        match (filter_levels.next(), name_levels.next()) {
            (Some("#"), _) => return true,
            (Some("+"), Some(_)) => continue,
            (Some(f), Some(n)) if f == n => continue,
            (None, None) => return true,
            // "sport/tennis/#" matches "sport/tennis"
            (Some(_), None) => return false,
            (None, Some(_)) => return false,
            _ => return false,
        }
    }
}

/// Special check for trailing `/#` matching parent topic (e.g., filter `a/b/#` matches `a/b`).
/// Note: in `topic_matches`, when `name = "a/b"` and `filter = "a/b/#"`:
/// Iter 1: ("a", "a") ok
/// Iter 2: ("b", "b") ok
/// Iter 3: (Some("#"), None) -> matched by `(Some("#"), _) => return true`!
#[cfg(test)]
mod tests {
    #[test]
    fn depth_counts_empty_levels_and_wrapped_filters() {
        let max = "/".repeat(MAX_TOPIC_LEVELS - 1);
        assert!(is_valid_topic_name(&max));
        assert!(is_valid_topic_filter(&max));
        let deep = format!("{max}/");
        assert!(!is_valid_topic_name(&deep));
        assert!(!is_valid_topic_filter(&deep));
        assert!(!is_valid_topic_filter(&format!("$share/g/{deep}")));
        assert!(parse_exclusive_filter(&format!("$exclusive/{deep}")).is_none());
    }

    use super::*;

    #[test]
    fn test_wildcard_detection() {
        assert!(!topic_has_wildcard("a/b/c/d/e/f/g/h/i/j"));
        assert!(topic_has_wildcard("a/b/+/d"));
        assert!(topic_has_wildcard("a/b/c/d/e/f/g/h/#"));
        assert!(topic_has_wildcard("+"));
        assert!(topic_has_wildcard("#"));
    }

    #[test]
    fn test_validation() {
        assert!(is_valid_topic_name("sensors/room1/temp"));
        assert!(!is_valid_topic_name(""));
        assert!(!is_valid_topic_name("sensors/+/temp"));
        assert!(!is_valid_topic_name("sensors/#"));
        assert!(!is_valid_topic_name("sensors/\0/temp"));

        assert!(is_valid_topic_filter("#"));
        assert!(is_valid_topic_filter("+"));
        assert!(is_valid_topic_filter("a/+/b/#"));
        assert!(!is_valid_topic_filter("a/#/b"));
        assert!(!is_valid_topic_filter("a/b+/c"));
        assert!(!is_valid_topic_filter("a/b#"));

        assert!(is_valid_topic_filter("$share/workers/sensors/+/temp"));
        assert!(!is_valid_topic_filter("$share//sensors/temp"));
        assert!(!is_valid_topic_filter("$share/workers/"));
        assert!(!is_valid_topic_filter("$share/work+ers/a"));
    }

    #[test]
    fn test_matching() {
        assert!(topic_matches("a/b/c", "a/b/c"));
        assert!(topic_matches("a/b/c", "a/+/c"));
        assert!(topic_matches("a/b/c", "a/#"));
        assert!(topic_matches("a/b", "a/b/#"));
        assert!(topic_matches("/finance", "+/+"));
        assert!(topic_matches("/finance", "/+"));
        assert!(!topic_matches("/finance", "+"));
        assert!(!topic_matches("$SYS/broker/clients", "#"));
        assert!(!topic_matches("$SYS/broker/clients", "+/broker/clients"));
        assert!(topic_matches("$SYS/broker/clients", "$SYS/#"));
        assert!(topic_matches("$SYS/broker/clients", "$SYS/+/clients"));
    }

    #[test]
    fn test_delayed_and_exclusive_parsing() {
        assert_eq!(
            parse_delayed_topic("$delayed/15/sensors/room1/temp"),
            Some((15, "sensors/room1/temp"))
        );
        assert_eq!(parse_delayed_topic("$delayed/0/a/b"), Some((0, "a/b")));
        assert_eq!(parse_delayed_topic("sensors/room1/temp"), None);
        assert_eq!(parse_delayed_topic("$delayed/abc/a/b"), None);
        assert_eq!(parse_delayed_topic("$delayed/10/"), None);
        assert_eq!(parse_delayed_topic("$delayed/10/a/+/b"), None);
        assert_eq!(parse_delayed_topic("$delayed/10/$delayed/5/a"), None);
        assert_eq!(parse_delayed_topic("$delayed/99999999/a"), None);

        assert_eq!(parse_exclusive_filter("$exclusive/t/1"), Some("t/1"));
        assert_eq!(
            parse_exclusive_filter("$exclusive/a/+/b/#"),
            Some("a/+/b/#")
        );
        assert_eq!(parse_exclusive_filter("$exclusive/"), None);
        assert_eq!(parse_exclusive_filter("$exclusive/$share/g/a"), None);
        assert_eq!(parse_exclusive_filter("$exclusive/$exclusive/a"), None);
        assert_eq!(parse_exclusive_filter("t/1"), None);

        assert!(is_valid_topic_filter("$exclusive/sensors/+/temp"));
        assert!(!is_valid_topic_filter("$exclusive/"));
        assert!(!is_valid_topic_filter("$exclusive/a/#/b"));
    }
}
