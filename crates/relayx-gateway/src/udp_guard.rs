//! Production UDP flood / DoS protection guard shared across UDP gateways
//! (`mqttsn`, `coap`, `lwm2m`, `exproto`).
//!
//! Provides:
//! - Per-source-IP token-bucket packet rate limiting (`packets_per_sec_per_ip` + `burst_per_ip`)
//! - Global `max_sessions` admission cap
//! - Bounded `max_tracked_ips` cap to prevent spoofed random-source-IP floods from OOMing the table
//! - Background idle-bucket reaper (`reap_idle_buckets`)
//! - Lock-free atomic observability counters (`UdpGuardSnapshot`)

use dashmap::{mapref::entry::Entry, DashMap};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Configuration for UDP DoS & flood protection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UdpGuardConfig {
    /// Enable per-IP token-bucket limiting and max session capping.
    pub enabled: bool,
    /// Sustained packets per second allowed per source IP (`0` = unlimited).
    pub packets_per_sec_per_ip: u32,
    /// Maximum burst tokens per source IP.
    pub burst_per_ip: u32,
    /// Maximum concurrent UDP sessions/observers/registrations (`0` = unlimited).
    pub max_sessions: usize,
    /// Hard cap on distinct source IPs tracked in the rate-limiter table.
    pub max_tracked_ips: usize,
    /// Idle TTL in seconds before an inactive IP bucket is reaped.
    pub idle_timeout_secs: u64,
}

impl Default for UdpGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            packets_per_sec_per_ip: 500,
            burst_per_ip: 1000,
            max_sessions: 100_000,
            max_tracked_ips: 65_536,
            idle_timeout_secs: 120,
        }
    }
}

/// Point-in-time metrics snapshot for `UdpPeerGuard`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UdpGuardSnapshot {
    /// Total UDP packets dropped by per-IP token-bucket rate limiting or table cap.
    pub packets_dropped_rate: u64,
    /// Total new UDP sessions rejected due to `max_sessions`.
    pub sessions_rejected_limit: u64,
    /// Current number of distinct source IPs tracked in the rate-limiter table.
    pub tracked_ips: usize,
    /// Cumulative idle source-IP buckets evicted.
    pub ips_evicted: u64,
}

struct IpBucket {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

/// Thread-safe, lock-free-across-await UDP flood & session-cap guard.
pub struct UdpPeerGuard {
    config: UdpGuardConfig,
    buckets: DashMap<IpAddr, IpBucket>,
    tracked_ips: AtomicUsize,
    started: Instant,
    next_sweep_ms: AtomicU64,
    packets_dropped_rate: AtomicU64,
    sessions_rejected_limit: AtomicU64,
    ips_evicted: AtomicU64,
}

impl UdpPeerGuard {
    /// Create a new [`UdpPeerGuard`] using the provided rate-limit and session-cap configuration.
    pub fn new(config: UdpGuardConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            buckets: DashMap::new(),
            tracked_ips: AtomicUsize::new(0),
            started: Instant::now(),
            next_sweep_ms: AtomicU64::new(0),
            packets_dropped_rate: AtomicU64::new(0),
            sessions_rejected_limit: AtomicU64::new(0),
            ips_evicted: AtomicU64::new(0),
        })
    }

    /// Borrow the active [`UdpGuardConfig`].
    pub fn config(&self) -> &UdpGuardConfig {
        &self.config
    }

    /// Check whether an inbound UDP packet from `ip` should be admitted under the token bucket.
    ///
    /// Returns `true` if allowed, `false` if rate-limited (dropped).
    pub fn check_packet(&self, ip: IpAddr) -> bool {
        if !self.config.enabled || self.config.packets_per_sec_per_ip == 0 {
            return true;
        }

        let now = Instant::now();
        let rate = self.config.packets_per_sec_per_ip as f64;
        let burst = (self.config.burst_per_ip.max(1)) as f64;

        let max_ips = self.config.max_tracked_ips;
        let mut bucket = if let Some(bucket) = self.buckets.get_mut(&ip) {
            bucket
        } else {
            if max_ips > 0
                && self.tracked_ips.load(Ordering::Relaxed) >= max_ips
                && !self.evict_stale_bounded(now)
            {
                self.packets_dropped_rate.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            match self.buckets.entry(ip) {
                Entry::Occupied(entry) => entry.into_ref(),
                Entry::Vacant(entry) => {
                    // Reserve a slot even if another shard is admitting a new peer.
                    let previous = self.tracked_ips.fetch_add(1, Ordering::Relaxed);
                    if max_ips > 0 && previous >= max_ips {
                        self.tracked_ips.fetch_sub(1, Ordering::Relaxed);
                        self.packets_dropped_rate.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                    entry.insert(IpBucket {
                        tokens: burst,
                        last_refill: now,
                        last_seen: now,
                    })
                }
            }
        };
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
        bucket.last_refill = now;
        bucket.last_seen = now;
        if bucket.tokens < 1.0 {
            self.packets_dropped_rate.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        bucket.tokens -= 1.0;
        true
    }

    /// Check whether a new UDP session/observer/registration may be admitted given
    /// the current active session count.
    #[inline]
    pub fn can_accept_session(&self, current_sessions: usize) -> bool {
        if !self.config.enabled || self.config.max_sessions == 0 {
            return true;
        }
        if current_sessions >= self.config.max_sessions {
            self.sessions_rejected_limit.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Reap all IP rate-limit buckets that have been idle longer than `idle_timeout_secs`.
    pub fn reap_idle_buckets(&self) -> usize {
        if !self.config.enabled {
            return 0;
        }
        let now = Instant::now();
        let ttl = Duration::from_secs(self.config.idle_timeout_secs.max(1));
        let mut count = 0;
        self.buckets.retain(|_, bucket| {
            let stale = now.duration_since(bucket.last_seen) > ttl;
            count += usize::from(stale);
            !stale
        });
        if count > 0 {
            self.tracked_ips.fetch_sub(count, Ordering::Relaxed);
            self.ips_evicted.fetch_add(count as u64, Ordering::Relaxed);
        }
        count
    }

    fn evict_stale_bounded(&self, now: Instant) -> bool {
        let ms = now.duration_since(self.started).as_millis() as u64;
        let next = self.next_sweep_ms.load(Ordering::Relaxed);
        if ms < next
            || self
                .next_sweep_ms
                .compare_exchange(next, ms + 1000, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return false;
        }
        let ttl = Duration::from_secs(self.config.idle_timeout_secs.max(1));
        let stale = self
            .buckets
            .iter()
            .take(64)
            .find(|entry| now.duration_since(entry.last_seen) > ttl)
            .map(|entry| *entry.key());
        let Some(ip) = stale else { return false };
        if self
            .buckets
            .remove_if(&ip, |_, b| now.duration_since(b.last_seen) > ttl)
            .is_none()
        {
            return false;
        }
        self.tracked_ips.fetch_sub(1, Ordering::Relaxed);
        self.ips_evicted.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Return a metrics snapshot of dropped packets, rejected sessions, and tracked IPs.
    pub fn snapshot(&self) -> UdpGuardSnapshot {
        UdpGuardSnapshot {
            packets_dropped_rate: self.packets_dropped_rate.load(Ordering::Relaxed),
            sessions_rejected_limit: self.sessions_rejected_limit.load(Ordering::Relaxed),
            tracked_ips: self.buckets.len(),
            ips_evicted: self.ips_evicted.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_udp_guard_flood_rate_limit_and_refill() {
        let guard = UdpPeerGuard::new(UdpGuardConfig {
            enabled: true,
            packets_per_sec_per_ip: 20,
            burst_per_ip: 5,
            max_sessions: 3,
            max_tracked_ips: 100,
            idle_timeout_secs: 1,
        });

        let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let benign = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

        // First 5 burst packets pass
        for _ in 0..5 {
            assert!(guard.check_packet(attacker));
        }
        // Subsequent flood packets are immediately dropped
        for _ in 0..10 {
            assert!(!guard.check_packet(attacker));
        }
        assert_eq!(guard.snapshot().packets_dropped_rate, 10);

        // Separate benign IP is completely unaffected
        assert!(guard.check_packet(benign));

        // After brief refill window (>= 60ms at 20 pkt/s -> >= 1 token), attacker gets a token back
        std::thread::sleep(Duration::from_millis(80));
        assert!(guard.check_packet(attacker));
    }

    #[test]
    fn test_udp_guard_max_sessions_and_spoofed_ip_table_cap() {
        let guard = UdpPeerGuard::new(UdpGuardConfig {
            enabled: true,
            packets_per_sec_per_ip: 100,
            burst_per_ip: 10,
            max_sessions: 2,
            max_tracked_ips: 4,
            idle_timeout_secs: 60,
        });

        // Session cap check
        assert!(guard.can_accept_session(0));
        assert!(guard.can_accept_session(1));
        assert!(!guard.can_accept_session(2));
        assert!(!guard.can_accept_session(5));
        assert_eq!(guard.snapshot().sessions_rejected_limit, 2);

        // Spoofed random IP table cap
        for i in 1u8..=4 {
            assert!(guard.check_packet(IpAddr::V4(Ipv4Addr::new(10, 0, 0, i))));
        }
        // 5th distinct IP rejected while table is full and non-stale
        assert!(!guard.check_packet(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert_eq!(guard.snapshot().tracked_ips, 4);
    }

    #[test]
    fn full_table_bounds_inspections_and_throttles_sweeps() {
        let guard = UdpPeerGuard::new(UdpGuardConfig {
            max_tracked_ips: 256,
            ..Default::default()
        });
        let ip = |n: u32| IpAddr::V4(Ipv4Addr::from(n));
        for n in 0..256 {
            assert!(guard.check_packet(ip(n)));
        }
        for n in 256..512 {
            assert!(!guard.check_packet(ip(n)));
        }
        let old = Instant::now() - Duration::from_secs(180);
        let keys: Vec<_> = guard.buckets.iter().map(|e| *e.key()).collect();
        guard.buckets.get_mut(&keys[64]).unwrap().last_seen = old;
        guard.next_sweep_ms.store(0, Ordering::Relaxed);
        assert!(!guard.check_packet(ip(512)));
        guard.buckets.get_mut(&keys[0]).unwrap().last_seen = old;
        assert!(!guard.check_packet(ip(513)));
        guard.next_sweep_ms.store(0, Ordering::Relaxed);
        assert!(guard.check_packet(ip(514)));
        assert_eq!(guard.snapshot().ips_evicted, 1);
        assert_eq!(guard.snapshot().tracked_ips, 256);
    }

    #[test]
    fn test_udp_guard_idle_bucket_reaper() {
        let guard = UdpPeerGuard::new(UdpGuardConfig {
            enabled: true,
            packets_per_sec_per_ip: 10,
            burst_per_ip: 5,
            max_sessions: 10,
            max_tracked_ips: 10,
            idle_timeout_secs: 1,
        });

        let ip = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        assert!(guard.check_packet(ip));
        assert_eq!(guard.snapshot().tracked_ips, 1);

        // Manually age last_seen to verify deterministic reaping
        if let Some(mut entry) = guard.buckets.get_mut(&ip) {
            entry.last_seen = Instant::now() - Duration::from_secs(5);
        }
        assert_eq!(guard.reap_idle_buckets(), 1);
        assert_eq!(guard.snapshot().tracked_ips, 0);
        assert_eq!(guard.snapshot().ips_evicted, 1);
    }
}
