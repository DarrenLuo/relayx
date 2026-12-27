//! Unix epoch timestamp helpers.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current wall-clock timestamp in milliseconds since Unix epoch (saturates to 0 if clock precedes epoch).
#[inline]
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Current wall-clock timestamp in seconds since Unix epoch (saturates to 0 if clock precedes epoch).
#[inline]
pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_epoch_helpers_are_consistent() {
        let secs = now_epoch_secs();
        let ms = now_epoch_ms();
        assert!(secs > 1_700_000_000);
        assert!(ms >= secs * 1000);
    }
}
