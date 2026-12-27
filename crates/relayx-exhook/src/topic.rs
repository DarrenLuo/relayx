//! Lightweight MQTT wildcard topic matcher for ExHook topic filters (`+` and `#`).

/// Check whether `topic` matches an MQTT topic filter `filter` (supports `+` and `#`).
pub fn topic_matches_filter(topic: &str, filter: &str) -> bool {
    if filter == "#" {
        return !topic.starts_with('$');
    }
    if topic.starts_with('$') && (filter.starts_with('+') || filter.starts_with('#')) {
        return false;
    }

    let mut t_iter = topic.split('/');
    let mut f_iter = filter.split('/');

    loop {
        match (t_iter.next(), f_iter.next()) {
            (_, Some("#")) => return true,
            (Some(_), Some("+")) => continue,
            (Some(t), Some(f)) => {
                if t != f {
                    return false;
                }
            }
            (None, None) => return true,
            (None, Some(_)) | (Some(_), None) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_topic_matching() {
        assert!(topic_matches_filter("sensors/room1/temp", "sensors/+/temp"));
        assert!(topic_matches_filter("sensors/room1/temp", "sensors/#"));
        assert!(topic_matches_filter("sensors/room1/temp", "#"));
        assert!(!topic_matches_filter("$SYS/brokers/n1/uptime", "#"));
        assert!(!topic_matches_filter(
            "$SYS/brokers/n1/uptime",
            "+/brokers/+/uptime"
        ));
        assert!(topic_matches_filter(
            "$SYS/brokers/n1/uptime",
            "$SYS/brokers/+/uptime"
        ));
        assert!(!topic_matches_filter("a/b/c", "a/b"));
    }
}
