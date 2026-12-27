//! Exclusive Subscription lock registry mirroring EMQX's `emqx_exclusive_subscription`.
//!
//! Enforces that at most one `client_id` holds an `$exclusive/{TopicFilter}` subscription
//! at a time. Re-subscribing by the same owner is idempotent; any other client attempting
//! to subscribe to the same exclusive filter is rejected (`0x8F TopicFilterInvalid`).

use ahash::RandomState;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Concurrent registry enforcing exclusive single-client ownership per `$exclusive/` filter.
pub struct ExclusiveRegistry {
    owners: DashMap<String, String, RandomState>,
    count: AtomicUsize,
}

impl Default for ExclusiveRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ExclusiveRegistry {
    /// Construct an empty exclusive subscription registry.
    pub fn new() -> Self {
        Self {
            owners: DashMap::with_hasher(RandomState::new()),
            count: AtomicUsize::new(0),
        }
    }

    /// Return the number of active exclusive subscription locks.
    #[inline]
    pub fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    /// Return `true` when no exclusive subscription locks are held.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Atomically acquire or confirm ownership of `inner_filter` for `client_id`.
    /// Returns `true` if acquired or already owned by `client_id`, `false` if held by another client.
    pub fn try_acquire(&self, inner_filter: &str, client_id: &str) -> bool {
        match self.owners.entry(inner_filter.to_string()) {
            Entry::Occupied(entry) => entry.get() == client_id,
            Entry::Vacant(vacant) => {
                vacant.insert(client_id.to_string());
                self.count.fetch_add(1, Ordering::Release);
                true
            }
        }
    }

    /// Release ownership of `inner_filter` if currently owned by `client_id`.
    pub fn release(&self, inner_filter: &str, client_id: &str) -> bool {
        if self.count.load(Ordering::Acquire) == 0 {
            return false;
        }
        if self
            .owners
            .remove_if(inner_filter, |_, owner| owner == client_id)
            .is_some()
        {
            self.count.fetch_sub(1, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Release all exclusive locks currently held by `client_id` (fast-path bypassed when empty).
    pub fn release_all_for_client(&self, client_id: &str) {
        if self.count.load(Ordering::Acquire) == 0 {
            return;
        }
        let owned: Vec<String> = self
            .owners
            .iter()
            .filter(|e| e.value() == client_id)
            .map(|e| e.key().clone())
            .collect();
        for key in owned {
            self.release(&key, client_id);
        }
    }

    /// Look up the client ID currently owning `inner_filter`, if any.
    pub fn owner_of(&self, inner_filter: &str) -> Option<String> {
        self.owners.get(inner_filter).map(|v| v.value().clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exclusive_acquire_conflict_and_release() {
        let reg = ExclusiveRegistry::new();
        assert!(reg.try_acquire("sensors/1", "client-a"));
        // Same owner re-subscribing succeeds
        assert!(reg.try_acquire("sensors/1", "client-a"));
        // Different client rejected
        assert!(!reg.try_acquire("sensors/1", "client-b"));
        assert_eq!(reg.owner_of("sensors/1").as_deref(), Some("client-a"));

        // Non-owner cannot release
        assert!(!reg.release("sensors/1", "client-b"));
        assert!(!reg.try_acquire("sensors/1", "client-b"));

        // Owner releases -> client-b can now acquire
        assert!(reg.release("sensors/1", "client-a"));
        assert!(reg.is_empty());
        assert!(reg.try_acquire("sensors/1", "client-b"));
        reg.release_all_for_client("client-b");
        assert!(reg.is_empty());
    }
}
