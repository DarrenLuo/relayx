//! Per-client Bounded AuthZ LRU Cache mirroring EMQX's `emqx_authz_cache`.
//!
//! Features:
//! - Bounded per-client LRU eviction (`max_size_per_client`, default 64 entries)
//! - Bounded total cached client map (`max_clients`)
//! - TTL expiration (`ttl_secs`, default 60s)
//! - O(1) global cache invalidation via atomic `generation` bump when ACL rules change
//! - Zero-overhead atomic fast-path guard when disabled

use crate::AclAction;
use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Configuration for the per-client bounded AuthZ LRU cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthzCacheConfig {
    /// Enable AuthZ decision caching.
    pub enabled: bool,
    /// Maximum cached `(action, topic)` entries retained per client.
    pub max_size_per_client: usize,
    /// Cache entry time-to-live in seconds.
    pub ttl_secs: u64,
    /// Maximum number of distinct clients cached concurrently.
    pub max_clients: usize,
}

impl Default for AuthzCacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_size_per_client: 64,
            ttl_secs: 60,
            max_clients: 100_000,
        }
    }
}

/// Point-in-time operational statistics for [`AuthzCache`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthzCacheStats {
    /// Whether AuthZ caching is currently enabled.
    pub enabled: bool,
    /// Number of clients with active LRU caches.
    pub cached_clients: usize,
    /// Cumulative cache hits.
    pub hits: u64,
    /// Cumulative cache misses.
    pub misses: u64,
    /// Cumulative LRU entry or client evictions.
    pub evictions: u64,
    /// Current global invalidation generation counter.
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    action: u8,
    topic: String,
}

impl CacheKey {
    fn new(action: AclAction, topic: &str) -> Self {
        let a = match action {
            AclAction::Publish => 0,
            AclAction::Subscribe => 1,
        };
        Self {
            action: a,
            topic: topic.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    allowed: bool,
    inserted_at: Instant,
    generation: u64,
}

struct ClientLru {
    entries: HashMap<CacheKey, CacheEntry>,
    order: VecDeque<CacheKey>, // front = LRU, back = MRU
}

impl ClientLru {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, key: &CacheKey, gen: u64, ttl: Duration) -> Option<bool> {
        let (allowed, valid) = {
            let e = self.entries.get(key)?;
            let valid = e.generation == gen && e.inserted_at.elapsed() < ttl;
            (e.allowed, valid)
        };

        if !valid {
            self.entries.remove(key);
            if let Some(pos) = self.order.iter().position(|k| k == key) {
                self.order.remove(pos);
            }
            return None;
        }

        // Touch key -> move to MRU (back)
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            if let Some(k) = self.order.remove(pos) {
                self.order.push_back(k);
            }
        }
        Some(allowed)
    }

    fn put(&mut self, key: CacheKey, allowed: bool, gen: u64, max_size: usize) -> u64 {
        let mut evicted = 0u64;
        if max_size == 0 {
            return 0;
        }
        if self.entries.contains_key(&key) {
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
            }
        } else {
            while self.entries.len() >= max_size {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                    evicted += 1;
                } else {
                    break;
                }
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(
            key,
            CacheEntry {
                allowed,
                inserted_at: Instant::now(),
                generation: gen,
            },
        );
        evicted
    }
}

/// Per-client bounded LRU authorization cache.
pub struct AuthzCache {
    enabled: AtomicBool,
    has_entries: AtomicBool,
    max_size_per_client: usize,
    ttl: Duration,
    max_clients: usize,
    generation: AtomicU64,
    clients: DashMap<String, Mutex<ClientLru>>,
    /// Cumulative cache hit counter.
    pub hits: AtomicU64,
    /// Cumulative cache miss counter.
    pub misses: AtomicU64,
    /// Cumulative cache eviction counter.
    pub evictions: AtomicU64,
}

impl AuthzCache {
    /// Construct a new [`AuthzCache`] from `config`.
    pub fn new(config: AuthzCacheConfig) -> Self {
        Self {
            enabled: AtomicBool::new(config.enabled),
            has_entries: AtomicBool::new(false),
            max_size_per_client: config.max_size_per_client,
            ttl: Duration::from_secs(config.ttl_secs.max(1)),
            max_clients: config.max_clients.max(1),
            generation: AtomicU64::new(1),
            clients: DashMap::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    /// Return `true` when AuthZ decision caching is enabled.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Dynamically enable or disable AuthZ decision caching.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    /// Look up a cached authorization decision for `(client_id, action, topic)`.
    #[inline]
    pub fn get(&self, client_id: &str, action: AclAction, topic: &str) -> Option<bool> {
        if !self.is_enabled() {
            return None;
        }
        let gen = self.generation.load(Ordering::Acquire);
        let key = CacheKey::new(action, topic);
        if let Some(entry) = self.clients.get(client_id) {
            let mut lru = entry.value().lock();
            if let Some(allowed) = lru.get(&key, gen, self.ttl) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Some(allowed);
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Insert or refresh a cached authorization decision for `(client_id, action, topic)`.
    pub fn put(&self, client_id: &str, action: AclAction, topic: &str, allowed: bool) {
        if !self.is_enabled() || self.max_size_per_client == 0 {
            return;
        }
        let gen = self.generation.load(Ordering::Acquire);
        let key = CacheKey::new(action, topic);

        if let Some(entry) = self.clients.get(client_id) {
            let evicted = entry
                .value()
                .lock()
                .put(key, allowed, gen, self.max_size_per_client);
            if evicted > 0 {
                self.evictions.fetch_add(evicted, Ordering::Relaxed);
            }
            return;
        }

        // Prevent unbounded client cache growth
        if self.clients.len() >= self.max_clients {
            if let Some(victim) = self.clients.iter().next().map(|e| e.key().clone()) {
                self.clients.remove(&victim);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }

        let entry = self
            .clients
            .entry(client_id.to_string())
            .or_insert_with(|| Mutex::new(ClientLru::new()));
        let evicted = entry
            .value()
            .lock()
            .put(key, allowed, gen, self.max_size_per_client);
        self.has_entries.store(true, Ordering::Release);
        if evicted > 0 {
            self.evictions.fetch_add(evicted, Ordering::Relaxed);
        }
    }

    /// Invalidate cached ACL decisions for a single client (fast ~1ns atomic guard when empty).
    #[inline]
    pub fn invalidate_client(&self, client_id: &str) {
        if !self.has_entries.load(Ordering::Acquire) {
            return;
        }
        if self.clients.remove(client_id).is_some() && self.clients.is_empty() {
            self.has_entries.store(false, Ordering::Release);
        }
    }

    /// O(1) global invalidation across all clients when ACL rules are modified.
    pub fn invalidate_all(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Clear all in-memory cache entries.
    pub fn clear(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.clients.clear();
        self.has_entries.store(false, Ordering::Release);
    }

    /// Return a point-in-time snapshot of AuthZ cache hit/miss/eviction metrics.
    pub fn stats(&self) -> AuthzCacheStats {
        AuthzCacheStats {
            enabled: self.is_enabled(),
            cached_clients: self.clients.len(),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            generation: self.generation.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_authz_lru_eviction_and_generation_invalidation() {
        let cache = AuthzCache::new(AuthzCacheConfig {
            enabled: true,
            max_size_per_client: 2,
            ttl_secs: 60,
            max_clients: 100,
        });

        cache.put("c1", AclAction::Publish, "t/1", true);
        cache.put("c1", AclAction::Publish, "t/2", false);
        // Touch t/1 so t/2 becomes LRU
        assert_eq!(cache.get("c1", AclAction::Publish, "t/1"), Some(true));
        // Insert t/3 -> evicts t/2
        cache.put("c1", AclAction::Publish, "t/3", true);
        assert_eq!(cache.get("c1", AclAction::Publish, "t/2"), None);
        assert_eq!(cache.get("c1", AclAction::Publish, "t/1"), Some(true));
        assert_eq!(cache.get("c1", AclAction::Publish, "t/3"), Some(true));
        assert_eq!(cache.stats().evictions, 1);

        // O(1) global invalidation
        cache.invalidate_all();
        assert_eq!(cache.get("c1", AclAction::Publish, "t/1"), None);
    }
}
