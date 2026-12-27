//! Flapping Detection mirroring EMQX's `emqx_flapping`.
//!
//! Automatically detects clients that connect/disconnect rapidly exceeding `max_count`
//! disconnects within `window_time_secs`, emitting a ban event for `ban_time_secs`.

use dashmap::DashMap;
use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Configuration for [`FlappingDetector`] (`emqx_flapping`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FlappingConfig {
    /// Enable flapping detection (default `false` so benchmarks stay unthrottled unless configured).
    pub enabled: bool,
    /// Maximum disconnect events allowed within `window_time_secs` before auto-banning.
    pub max_count: u32,
    /// Sliding detection window in seconds (EMQX default: 60s).
    pub window_time_secs: u64,
    /// Duration to ban a flapping client in seconds (EMQX default: 300s).
    pub ban_time_secs: u64,
}

impl Default for FlappingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_count: 15,
            window_time_secs: 60,
            ban_time_secs: 300,
        }
    }
}

/// Auto-ban event emitted when a client exceeds the flapping disconnect threshold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlappingBanEvent {
    /// Flapping MQTT client identifier.
    pub client_id: String,
    /// Number of disconnects observed within the sliding window.
    pub disconnect_count: u32,
    /// Sliding detection window length in seconds.
    pub window_time_secs: u64,
    /// Auto-ban duration in seconds.
    pub ban_time_secs: u64,
    /// Unix epoch timestamp in milliseconds when the temporary ban expires.
    pub ban_until_ms: u64,
    /// Human-readable ban reason description.
    pub reason: String,
}

/// Sliding-window flapping disconnect detector mirroring EMQX's `emqx_flapping`.
pub struct FlappingDetector {
    enabled: AtomicBool,
    max_count: u32,
    window: Duration,
    ban_time_secs: u64,
    windows: DashMap<String, VecDeque<Instant>>,
    /// Cumulative number of flapping ban events triggered.
    pub flapping_detected_cnt: AtomicU64,
}

impl FlappingDetector {
    /// Construct a new [`FlappingDetector`] from `config`.
    pub fn new(config: FlappingConfig) -> Self {
        Self {
            enabled: AtomicBool::new(config.enabled),
            max_count: config.max_count.max(1),
            window: Duration::from_secs(config.window_time_secs.max(1)),
            ban_time_secs: config.ban_time_secs.max(1),
            windows: DashMap::new(),
            flapping_detected_cnt: AtomicU64::new(0),
        }
    }

    /// Return `true` when flapping detection is enabled.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Dynamically enable or disable flapping detection.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    /// Record a client disconnect event. Returns `Some(FlappingBanEvent)` when the client
    /// crosses `max_count` disconnects inside `window_time_secs`.
    pub fn record_disconnect(&self, client_id: &str) -> Option<FlappingBanEvent> {
        if !self.is_enabled() {
            return None;
        }
        let now = Instant::now();
        let cutoff = now.checked_sub(self.window);

        let triggered_count = {
            let mut entry = self.windows.entry(client_id.to_string()).or_default();
            let q = entry.value_mut();
            if let Some(cut) = cutoff {
                while let Some(&front) = q.front() {
                    if front < cut {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
            }
            q.push_back(now);
            if q.len() as u32 >= self.max_count {
                let count = q.len() as u32;
                q.clear();
                Some(count)
            } else {
                None
            }
        };

        if let Some(count) = triggered_count {
            self.windows.remove(client_id);
            self.flapping_detected_cnt.fetch_add(1, Ordering::Relaxed);
            let now_epoch_ms = now_epoch_ms();
            let ban_until_ms = now_epoch_ms.saturating_add(self.ban_time_secs * 1000);
            return Some(FlappingBanEvent {
                client_id: client_id.to_string(),
                disconnect_count: count,
                window_time_secs: self.window.as_secs(),
                ban_time_secs: self.ban_time_secs,
                ban_until_ms,
                reason: format!(
                    "flapping detected: {} disconnects in {}s",
                    count,
                    self.window.as_secs()
                ),
            });
        }
        None
    }

    /// Remove stale client entries whose disconnects have all expired past the window.
    pub fn prune_expired(&self) {
        let Some(cutoff) = Instant::now().checked_sub(self.window) else {
            return;
        };
        let mut empty_keys = Vec::new();
        for mut entry in self.windows.iter_mut() {
            let q = entry.value_mut();
            while let Some(&front) = q.front() {
                if front < cutoff {
                    q.pop_front();
                } else {
                    break;
                }
            }
            if q.is_empty() {
                empty_keys.push(entry.key().clone());
            }
        }
        for k in empty_keys {
            self.windows.remove(&k);
        }
    }

    /// Return the number of clients currently tracked in sliding disconnect windows.
    pub fn tracked_clients(&self) -> usize {
        self.windows.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flapping_triggers_ban_at_threshold() {
        let det = FlappingDetector::new(FlappingConfig {
            enabled: true,
            max_count: 3,
            window_time_secs: 30,
            ban_time_secs: 120,
        });

        assert!(det.record_disconnect("flappy-1").is_none());
        assert!(det.record_disconnect("flappy-1").is_none());
        let ev = det
            .record_disconnect("flappy-1")
            .expect("3rd disconnect should trigger flapping ban");
        assert_eq!(ev.client_id, "flappy-1");
        assert_eq!(ev.disconnect_count, 3);
        assert_eq!(ev.ban_time_secs, 120);
        assert_eq!(det.flapping_detected_cnt.load(Ordering::Relaxed), 1);
    }
}
