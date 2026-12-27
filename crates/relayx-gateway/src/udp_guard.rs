//! Production UDP flood / DoS protection guard shared across UDP gateways
//! (`mqttsn`, `coap`, `lwm2m`, `exproto`).
//!
//! Provides:
//! - Per-source-IP token-bucket packet rate limiting (`packets_per_sec_per_ip` + `burst_per_ip`)
//! - Global `max_sessions` admission cap
//! - Bounded `max_tracked_ips` cap to prevent spoofed random-source-IP floods from OOMing the table
//! - Background idle-bucket reaper (`reap_idle_buckets`)
//! - Lock-free atomic observability counters (`UdpGuardSnapshot`)

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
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

        // Fast path: existing IP entry
        if let Some(mut bucket) = self.buckets.get_mut(&ip) {
            let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
            if elapsed > 0.0 {
                bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
                bucket.last_refill = now;
            }
            bucket.last_seen = now;
            if bucket.tokens >= 1.0 {
                bucket.tokens -= 1.0;
                return true;
            } else {
                self.packets_dropped_rate.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }

        // New source IP: enforce bounded table capacity against random spoofed-IP floods
        let max_ips = self.config.max_tracked_ips;
        if max_ips > 0 && self.buckets.len() >= max_ips {
            // Try bounded eviction of stale buckets before rejecting
            let evicted = self.evict_stale_bounded(now, 64);
            if evicted == 0 && self.buckets.len() >= max_ips {
                self.packets_dropped_rate.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }

        // Insert new bucket already deducting 1.0 token for the current packet
        self.buckets.insert(
            ip,
            IpBucket {
                tokens: (burst - 1.0).max(0.0),
                last_refill: now,
                last_seen: now,
            },
        );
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
        let stale: Vec<IpAddr> = self
            .buckets
            .iter()
            .filter(|e| now.duration_since(e.value().last_seen) > ttl)
            .map(|e| *e.key())
            .collect();
        let mut count = 0;
        for ip in stale {
            if self.buckets.remove(&ip).is_some() {
                count += 1;
            }
        }
        if count > 0 {
            self.ips_evicted.fetch_add(count as u64, Ordering::Relaxed);
        }
        count
    }

    fn evict_stale_bounded(&self, now: Instant, max_evict: usize) -> usize {
        let ttl = Duration::from_secs(self.config.idle_timeout_secs.max(1));
        let mut stale = Vec::with_capacity(max_evict.min(64));
        for entry in self.buckets.iter() {
            if now.duration_since(entry.value().last_seen) > ttl {
                stale.push(*entry.key());
                if stale.len() >= max_evict {
                    break;
                }
            }
        }
        let mut removed = 0;
        for ip in stale {
            if self.buckets.remove(&ip).is_some() {
                removed += 1;
            }
        }
        if removed > 0 {
            self.ips_evicted
                .fetch_add(removed as u64, Ordering::Relaxed);
        }
        removed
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
