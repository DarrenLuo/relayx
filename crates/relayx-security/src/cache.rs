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
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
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

struct CacheEntry {
    allowed: bool,
    inserted_at: Instant,
    generation: u64,
    last_used: u64,
}

#[derive(Default)]
struct ClientLru {
    publish: HashMap<String, CacheEntry>,
    subscribe: HashMap<String, CacheEntry>,
    clock: u64,
}

impl ClientLru {
    fn entries(&mut self, action: AclAction) -> &mut HashMap<String, CacheEntry> {
        match action {
            AclAction::Publish => &mut self.publish,
            AclAction::Subscribe => &mut self.subscribe,
        }
    }

    fn get(&mut self, action: AclAction, topic: &str, gen: u64, ttl: Duration) -> Option<bool> {
        self.clock += 1;
        let now = self.clock;
        let entries = self.entries(action);
        let entry = entries.get_mut(topic)?;
        if entry.generation != gen || entry.inserted_at.elapsed() >= ttl {
            entries.remove(topic);
            return None;
        }
        entry.last_used = now;
        Some(entry.allowed)
    }

    fn put(
        &mut self,
        action: AclAction,
        topic: &str,
        allowed: bool,
        gen: u64,
        max_size: usize,
    ) -> bool {
        self.clock += 1;
        let entry = CacheEntry {
            allowed,
            inserted_at: Instant::now(),
            generation: gen,
            last_used: self.clock,
        };
        if let Some(current) = self.entries(action).get_mut(topic) {
            *current = entry;
            return false;
        }

        // Only a full cache miss scans the bounded client cache. Hits update a timestamp.
        let full = self.publish.len() + self.subscribe.len() == max_size;
        if full {
            let (action, topic, _) = self
                .publish
                .iter()
                .map(|(k, e)| (AclAction::Publish, k, e.last_used))
                .chain(
                    self.subscribe
                        .iter()
                        .map(|(k, e)| (AclAction::Subscribe, k, e.last_used)),
                )
                .min_by_key(|(_, _, used)| *used)
                .expect("nonempty client cache");
            let victim = topic.clone();
            self.entries(action).remove(&victim);
        }
        self.entries(action).insert(topic.to_owned(), entry);
        full
    }
}

/// Per-client bounded LRU authorization cache.
pub struct AuthzCache {
    enabled: AtomicBool,
    client_count: AtomicUsize,
    max_size_per_client: usize,
    ttl: Duration,
    max_clients: usize,
    pub(crate) generation: Arc<AtomicU64>,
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
            client_count: AtomicUsize::new(0),
            max_size_per_client: config.max_size_per_client,
            ttl: Duration::from_secs(config.ttl_secs.max(1)),
            max_clients: config.max_clients.max(1),
            generation: Arc::new(AtomicU64::new(1)),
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
        if self.client_count.load(Ordering::Acquire) > 0 {
            if let Some(entry) = self.clients.get(client_id) {
                let mut lru = entry.lock();
                if let Some(allowed) = lru.get(action, topic, self.generation(), self.ttl) {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Some(allowed);
                }
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Current policy generation. Capture before evaluating providers.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Insert or refresh a cached authorization decision.
    pub fn put(&self, client_id: &str, action: AclAction, topic: &str, allowed: bool) {
        self.put_with_generation(client_id, action, topic, allowed, self.generation());
    }

    /// Cache a decision only for the policy generation that produced it.
    pub fn put_with_generation(
        &self,
        client_id: &str,
        action: AclAction,
        topic: &str,
        allowed: bool,
        expected_gen: u64,
    ) {
        if !self.is_enabled() || self.max_size_per_client == 0 || self.generation() != expected_gen
        {
            return;
        }
        let insert = |lru: &Mutex<ClientLru>| {
            let mut lru = lru.lock();
            // Never stamp an in-flight decision with a newer policy generation.
            if self.generation() == expected_gen
                && lru.put(
                    action,
                    topic,
                    allowed,
                    expected_gen,
                    self.max_size_per_client,
                )
            {
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        };
        if let Some(entry) = self.clients.get(client_id) {
            insert(&entry);
            return;
        }
        if self.client_count.load(Ordering::Acquire) >= self.max_clients {
            let victim = self.clients.iter().next().map(|e| e.key().clone());
            if let Some(victim) = victim {
                if self.clients.remove(&victim).is_some() {
                    self.client_count.fetch_sub(1, Ordering::AcqRel);
                    self.evictions.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let entry = self.clients.entry(client_id.to_owned()).or_insert_with(|| {
            self.client_count.fetch_add(1, Ordering::AcqRel);
            Mutex::default()
        });
        insert(&entry);
    }

    /// Invalidate cached ACL decisions for a single client.
    #[inline]
    pub fn invalidate_client(&self, client_id: &str) {
        if self.client_count.load(Ordering::Acquire) > 0 && self.clients.remove(client_id).is_some()
        {
            self.client_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// O(1) global invalidation across all clients when ACL rules are modified.
    pub fn invalidate_all(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Clear all in-memory cache entries.
    pub fn clear(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.clients.retain(|_, _| {
            self.client_count.fetch_sub(1, Ordering::AcqRel);
            false
        });
    }

    /// Return a point-in-time snapshot of AuthZ cache hit/miss/eviction metrics.
    pub fn stats(&self) -> AuthzCacheStats {
        AuthzCacheStats {
            enabled: self.is_enabled(),
            cached_clients: self.client_count.load(Ordering::Acquire),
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

    #[test]
    fn capacity_evicts_client_and_rejects_stale_decisions() {
        let cache = AuthzCache::new(AuthzCacheConfig {
            max_clients: 1,
            ..Default::default()
        });
        cache.put("a", AclAction::Publish, "t", true);
        cache.put("b", AclAction::Publish, "t", false);
        cache.put("b", AclAction::Subscribe, "t", true);
        assert_eq!(cache.stats().cached_clients, 1);
        assert_eq!(cache.stats().evictions, 1);
        assert_eq!(cache.get("a", AclAction::Publish, "t"), None);
        assert_eq!(cache.get("b", AclAction::Publish, "t"), Some(false));
        assert_eq!(cache.get("b", AclAction::Subscribe, "t"), Some(true));
        let stale = cache.generation();
        cache.invalidate_all();
        cache.put("b", AclAction::Publish, "t", false);
        cache.put_with_generation("b", AclAction::Publish, "t", true, stale);
        assert_eq!(cache.get("b", AclAction::Publish, "t"), Some(false));
        cache.clear();
        assert_eq!(cache.stats().cached_clients, 0);
    }

    #[test]
    fn concurrent_clear_and_invalidation_keep_exact_client_count() {
        let cache = AuthzCache::new(AuthzCacheConfig {
            max_clients: 4,
            ..Default::default()
        });
        std::thread::scope(|scope| {
            for n in 0..8 {
                let cache = &cache;
                scope.spawn(move || {
                    let client = n.to_string();
                    for step in 0..100 {
                        cache.put(&client, AclAction::Subscribe, "topic", true);
                        if step % 3 == 0 {
                            cache.invalidate_client(&client);
                        }
                    }
                });
            }
            for _ in 0..20 {
                cache.clear();
            }
        });
        assert_eq!(cache.stats().cached_clients, cache.clients.len());
        cache.clear();
        assert_eq!(cache.stats().cached_clients, 0);
    }
}
