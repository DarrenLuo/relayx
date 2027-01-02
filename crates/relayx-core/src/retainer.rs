//! Retained message store mirroring `emqx_retainer`.

use crate::router::Message;
use ahash::RandomState;
use bytes::Bytes;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use relayx_proto::{topic_has_wildcard, topic_matches, MqttStr, PublishProperties, QoS};
use relayx_storage::{StorageBackend, StoredRetained, WalOp};
use serde::Serialize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Serializable view of a non-expired retained message for `/api/v5/retainer/messages`.
#[derive(Debug, Clone, Serialize)]
pub struct RetainedMessageView {
    /// Exact MQTT topic name.
    pub topic: String,
    /// Lossy UTF-8 payload representation.
    pub payload: String,
    /// Stored QoS level (`0`, `1`, `2`).
    pub qos: u8,
    /// Raw payload length in bytes.
    pub size: usize,
}

impl RetainedMessageView {
    fn from_message(msg: &Message) -> Self {
        Self {
            topic: msg.topic.to_string(),
            payload: String::from_utf8_lossy(&msg.payload).into_owned(),
            qos: msg.qos.as_u8(),
            size: msg.payload.len(),
        }
    }
}

struct RetainedEntry {
    msg: Arc<Message>,
    expires_at: Option<Instant>,
}

impl RetainedEntry {
    #[inline]
    fn is_expired(&self, now: Instant) -> bool {
        self.expires_at.is_some_and(|exp| now >= exp)
    }
}

/// Configured capacity exceeded by a retained publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RetainerLimitError {
    /// No free topic slots.
    #[error("retained message count limit exceeded")]
    Messages,
    /// Insufficient payload byte budget.
    #[error("retained payload byte limit exceeded")]
    Bytes,
}

impl From<RetainerLimitError> for std::io::Error {
    fn from(err: RetainerLimitError) -> Self {
        Self::other(err)
    }
}

/// Concurrent in-memory retained message store with expiry enforcement.
pub struct Retainer {
    messages: DashMap<MqttStr, RetainedEntry, RandomState>,
    count: AtomicUsize,
    max_messages: usize,
    max_bytes: usize,
    total_bytes: AtomicUsize,
    expiring_count: AtomicUsize,
    storage: Option<Arc<dyn StorageBackend>>,
}

// Different topic shards share the same budgets. Reserve only the positive delta.
fn reserve(counter: &AtomicUsize, delta: usize, max: usize) -> Option<usize> {
    let mut used = counter.load(Ordering::Relaxed);
    loop {
        let next = used.checked_add(delta)?;
        if max != 0 && next > max {
            return None;
        }
        match counter.compare_exchange_weak(used, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Some(next),
            Err(actual) => used = actual,
        }
    }
}

impl Default for Retainer {
    fn default() -> Self {
        Self::new()
    }
}

impl Retainer {
    /// Construct an empty retained message store.
    pub fn new() -> Self {
        Self::with_limits(100_000, 256 * 1024 * 1024)
    }

    /// Construct a store with independent topic and payload limits (zero is unlimited).
    pub fn with_limits(max_messages: usize, max_bytes: usize) -> Self {
        Self::with_storage(None, max_messages, max_bytes)
    }

    pub(crate) fn with_storage(
        storage: Option<Arc<dyn StorageBackend>>,
        max_messages: usize,
        max_bytes: usize,
    ) -> Self {
        Self {
            messages: DashMap::with_hasher(RandomState::new()),
            count: AtomicUsize::new(0),
            max_messages,
            max_bytes,
            total_bytes: AtomicUsize::new(0),
            expiring_count: AtomicUsize::new(0),
            storage,
        }
    }

    /// Restore a retained publish against its original wall-clock deadline.
    pub fn hydrate_stored(mut r: StoredRetained, now_ms: u64) -> Option<Arc<Message>> {
        let mut created_at = Instant::now();
        if let Some(exp) = r.message_expiry_interval {
            let ttl_ms = u64::from(exp).saturating_mul(1000);
            let deadline_ms = r.stored_at_ms.saturating_add(ttl_ms);
            let remaining_ms = deadline_ms.saturating_sub(now_ms).min(ttl_ms);
            if remaining_ms == 0 {
                return None;
            }
            let secs = remaining_ms.div_ceil(1000);
            // MQTT intervals use whole seconds. Keep the fractional age on the clock.
            created_at -= Duration::from_millis(secs * 1000 - remaining_ms);
            r.message_expiry_interval = Some(secs as u32);
        }
        let properties =
            (r.message_expiry_interval.is_some() || r.content_type.is_some()).then(|| {
                Box::new(PublishProperties {
                    message_expiry_interval: r.message_expiry_interval,
                    content_type: r.content_type.map(MqttStr::from),
                    ..Default::default()
                })
            });
        Some(Arc::new(Message {
            topic: MqttStr::from(r.topic),
            payload: Bytes::from(r.payload),
            qos: QoS::from_u8(r.qos).unwrap_or(QoS::AtMostOnce),
            retain: true,
            sender_session_id: 0,
            properties,
            created_at,
        }))
    }

    /// Return the current count of stored retained topics.
    #[inline]
    pub fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    /// Return `true` when no retained messages are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Store or delete (empty payload) a retained message.
    /// Returns the new retained message count.
    pub fn store(&self, msg: Arc<Message>) -> usize {
        self.try_store(msg).unwrap_or_else(|_| self.len())
    }

    /// Store a retained publish, reclaiming expired entries once on contention for space.
    pub fn try_store(&self, msg: Arc<Message>) -> Result<usize, RetainerLimitError> {
        self.store_with(msg, |_| Ok(()))
    }

    /// Reserve capacity and persist a retained mutation before making it visible.
    /// The callback runs under the topic shard lock and must not access the retainer.
    pub fn try_store_persisted(
        &self,
        msg: Arc<Message>,
        persist: impl FnOnce(&Message) -> std::io::Result<()>,
    ) -> std::io::Result<usize> {
        self.store_with(msg, persist)
    }

    fn store_with<E: From<RetainerLimitError>>(
        &self,
        msg: Arc<Message>,
        persist: impl FnOnce(&Message) -> Result<(), E>,
    ) -> Result<usize, E> {
        if msg.payload.is_empty() {
            let slot = self.messages.entry(msg.topic.to_compact());
            persist(&msg)?;
            if let Entry::Occupied(entry) = slot {
                let removed = entry.remove();
                self.release(&removed);
            }
            return Ok(self.len());
        }

        let slot = match self.reserve_entry(&msg) {
            Err(_) if self.expiring_count.load(Ordering::Relaxed) != 0 => {
                self.purge_expired();
                self.reserve_entry(&msg)?
            }
            result => result?,
        };
        let (old_len, was_expiring) = match &slot {
            Entry::Occupied(old) => (old.get().msg.payload.len(), old.get().expires_at.is_some()),
            Entry::Vacant(_) => (0, false),
        };
        let new_len = msg.payload.len();
        if let Err(err) = persist(&msg) {
            if matches!(slot, Entry::Vacant(_)) {
                self.count.fetch_sub(1, Ordering::Relaxed);
            }
            if new_len > old_len {
                self.total_bytes
                    .fetch_sub(new_len - old_len, Ordering::Relaxed);
            }
            return Err(err);
        }
        let expires_at = msg
            .properties
            .as_deref()
            .and_then(|p| p.message_expiry_interval)
            .map(|secs| msg.created_at + Duration::from_secs(u64::from(secs)));
        if old_len > new_len {
            self.total_bytes
                .fetch_sub(old_len - new_len, Ordering::Relaxed);
        }
        match (was_expiring, expires_at.is_some()) {
            (false, true) => {
                self.expiring_count.fetch_add(1, Ordering::Relaxed);
            }
            (true, false) => {
                self.expiring_count.fetch_sub(1, Ordering::Relaxed);
            }
            _ => {}
        }
        slot.insert(RetainedEntry { msg, expires_at });
        Ok(self.len())
    }

    fn reserve_entry(
        &self,
        msg: &Message,
    ) -> Result<Entry<'_, MqttStr, RetainedEntry>, RetainerLimitError> {
        let slot = self.messages.entry(msg.topic.to_compact());
        let old_len = match &slot {
            Entry::Occupied(old) => old.get().msg.payload.len(),
            Entry::Vacant(_) => {
                reserve(&self.count, 1, self.max_messages).ok_or(RetainerLimitError::Messages)?;
                0
            }
        };
        let growth = msg.payload.len().saturating_sub(old_len);
        if growth > 0 && reserve(&self.total_bytes, growth, self.max_bytes).is_none() {
            if matches!(slot, Entry::Vacant(_)) {
                self.count.fetch_sub(1, Ordering::Relaxed);
            }
            return Err(RetainerLimitError::Bytes);
        }
        Ok(slot)
    }

    fn release(&self, entry: &RetainedEntry) {
        self.total_bytes
            .fetch_sub(entry.msg.payload.len(), Ordering::Relaxed);
        if entry.expires_at.is_some() {
            self.expiring_count.fetch_sub(1, Ordering::Relaxed);
        }
        self.count.fetch_sub(1, Ordering::Relaxed);
    }

    fn remove_expired(&self, topic: &str, now: Instant) -> bool {
        let Some((key, entry)) = self.messages.remove_if(topic, |_, e| e.is_expired(now)) else {
            return false;
        };
        self.release(&entry);
        if let Some(storage) = &self.storage {
            // Hold the vacant slot until the delete is ordered before any replacement PUT.
            if let Entry::Vacant(_slot) = self.messages.entry(key) {
                if let Err(error) = storage.append(&WalOp::DelRetained(topic.to_owned())) {
                    tracing::error!(topic, %error, "Failed to persist retained expiry");
                }
            }
        }
        true
    }

    /// Reclaim expired entries, rechecking each candidate under its shard's write lock.
    pub fn purge_expired(&self) -> Vec<String> {
        if self.expiring_count.load(Ordering::Relaxed) == 0 {
            return Vec::new();
        }
        let now = Instant::now();
        let mut topics: Vec<_> = self
            .messages
            .iter()
            .filter(|e| e.is_expired(now))
            .map(|e| e.key().as_str().to_owned())
            .collect();
        topics.retain(|topic| self.remove_expired(topic, now));
        topics
    }

    /// Match retained messages against a raw (non-shared) topic filter.
    pub fn match_filter(&self, filter: &str) -> Vec<Arc<Message>> {
        if self.count.load(Ordering::Relaxed) == 0 {
            return Vec::new();
        }

        let now = Instant::now();
        if !topic_has_wildcard(filter) {
            return self.live_message(filter, now).into_iter().collect();
        }

        let mut matched = Vec::new();
        for entry in self.messages.iter() {
            if !entry.is_expired(now) && topic_matches(entry.key().as_str(), filter) {
                matched.push(entry.msg.clone());
            }
        }
        matched
    }

    fn live_message(&self, topic: &str, now: Instant) -> Option<Arc<Message>> {
        let entry = self.messages.get(topic)?;
        if !entry.is_expired(now) {
            return Some(Arc::clone(&entry.msg));
        }
        drop(entry);
        self.remove_expired(topic, now);
        None
    }

    /// Look up an exact retained topic in constant time, lazily removing expired messages.
    pub fn get(&self, topic: &str) -> Option<RetainedMessageView> {
        self.live_message(topic, Instant::now())
            .map(|msg| RetainedMessageView::from_message(&msg))
    }

    /// Return a topic-ordered page and total live matches, decoding only payloads in the page.
    pub fn list_retained_page(
        &self,
        filter: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> (Vec<RetainedMessageView>, usize) {
        if let Some(topic) = filter.filter(|topic| !topic_has_wildcard(topic)) {
            if offset != 0 || limit == 0 {
                return (
                    Vec::new(),
                    usize::from(self.live_message(topic, Instant::now()).is_some()),
                );
            }
            let row = self.get(topic);
            let total = usize::from(row.is_some());
            return (row.into_iter().collect(), total);
        }
        let now = Instant::now();
        let mut matches: Vec<_> = self
            .messages
            .iter()
            .filter(|e| !e.is_expired(now) && filter.is_none_or(|f| topic_matches(e.key(), f)))
            .map(|e| (e.key().clone(), Arc::clone(&e.msg)))
            .collect();
        let total = matches.len();
        matches.sort_unstable_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let page = matches
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(_, msg)| RetainedMessageView::from_message(&msg))
            .collect();
        (page, total)
    }

    /// List all non-expired retained messages (for `/api/v5/retainer/messages`).
    pub fn list_retained(&self) -> Vec<RetainedMessageView> {
        self.list_retained_page(None, 0, usize::MAX).0
    }

    pub(crate) fn to_stored(msg: &Message) -> StoredRetained {
        let props = msg.properties.as_deref();
        let mut stored_at_ms = crate::cm::now_epoch_ms();
        let message_expiry_interval = props.and_then(|p| p.message_expiry_interval).map(|ttl| {
            let age = msg.created_at.elapsed();
            // Round age up to milliseconds so repeated exports cannot add time.
            let fractional_ms = age.subsec_nanos().div_ceil(1_000_000);
            stored_at_ms = stored_at_ms.saturating_sub(u64::from(fractional_ms));
            u64::from(ttl).saturating_sub(age.as_secs()) as u32
        });
        StoredRetained {
            topic: msg.topic.as_str().to_owned(),
            payload: msg.payload.to_vec(),
            qos: msg.qos.as_u8(),
            content_type: props
                .and_then(|p| p.content_type.as_ref())
                .map(ToString::to_string),
            message_expiry_interval,
            stored_at_ms,
        }
    }

    /// Capture unexpired messages without converting binary payloads to text.
    pub fn export_raw_retained(&self) -> Vec<StoredRetained> {
        let now = Instant::now();
        self.messages
            .iter()
            .filter(|entry| !entry.is_expired(now))
            .map(|entry| Self::to_stored(&entry.msg))
            .collect()
    }

    /// Clear all retained entries, returning their topics for cluster deletion.
    pub fn clear(&self) -> Vec<String> {
        let mut topics = Vec::new();
        self.messages.retain(|topic, entry| {
            self.release(entry);
            topics.push(topic.as_str().to_owned());
            false
        });
        topics
    }

    /// Delete a retained message by exact topic. Returns `true` if one existed.
    pub fn delete(&self, topic: &str) -> bool {
        if let Some((_, entry)) = self.messages.remove(topic) {
            self.release(&entry);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn retained(topic: &str, expiry: Option<u32>) -> Arc<Message> {
        Arc::new(Message {
            topic: topic.into(),
            payload: Bytes::from_static(b"data"),
            qos: QoS::AtLeastOnce,
            retain: true,
            sender_session_id: 0,
            properties: Some(Box::new(PublishProperties {
                message_expiry_interval: expiry,
                ..Default::default()
            })),
            created_at: Instant::now(),
        })
    }

    #[test]
    fn persisted_failures_leave_payload_expiry_and_budgets_unchanged() {
        let store = Retainer::with_limits(2, 12);
        let original = retained("a", Some(60));
        store.try_store(original.clone()).unwrap();
        for (topic, bytes) in [("b", 4), ("a", 8), ("a", 2), ("a", 0)] {
            let mut msg = retained(topic, None);
            Arc::get_mut(&mut msg).unwrap().payload = Bytes::from(vec![0; bytes]);
            let err = store
                .try_store_persisted(msg, |_| Err(std::io::Error::other("WAL failed")))
                .unwrap_err();
            assert_eq!(err.to_string(), "WAL failed");
            assert_eq!(store.len(), 1);
            assert_eq!(store.total_bytes.load(Ordering::Relaxed), 4);
            assert_eq!(store.expiring_count.load(Ordering::Relaxed), 1);
            assert!(Arc::ptr_eq(&original, &store.match_filter("a")[0]));
            assert!(store.get("b").is_none());
        }
        let mut smaller = retained("a", None);
        Arc::get_mut(&mut smaller).unwrap().payload = Bytes::from_static(b"x");
        store.try_store_persisted(smaller, |_| Ok(())).unwrap();
        assert_eq!(store.total_bytes.load(Ordering::Relaxed), 1);
        assert_eq!(store.expiring_count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn persisted_store_reclaims_once_before_writing_and_never_writes_over_limit() {
        let store = Retainer::with_limits(1, 4);
        store.store(retained("stale", Some(0)));
        let mut writes = 0;
        store
            .try_store_persisted(retained("fresh", None), |_| {
                writes += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(writes, 1);
        assert!(store
            .try_store_persisted(retained("other", None), |_| panic!("over limit"))
            .is_err());
        let mut larger = retained("fresh", None);
        Arc::get_mut(&mut larger).unwrap().payload = Bytes::from_static(b"12345");
        assert!(store
            .try_store_persisted(larger, |_| panic!("over limit"))
            .is_err());
        let mut delete = retained("fresh", None);
        Arc::get_mut(&mut delete).unwrap().payload = Bytes::new();
        assert_eq!(store.try_store_persisted(delete, |_| Ok(())).unwrap(), 0);
    }

    #[test]
    fn retained_limits_replace_reclaim_and_delete() {
        let store = Retainer::with_limits(1, 5);
        let msg = retained("a", None);
        store.try_store(msg.clone()).unwrap();
        assert!(Arc::ptr_eq(&msg, &store.match_filter("a")[0]));
        assert_eq!(
            store.try_store(retained("b", None)),
            Err(RetainerLimitError::Messages)
        );
        let mut update = retained("a", None);
        Arc::get_mut(&mut update).unwrap().payload = Bytes::from_static(b"123456");
        assert_eq!(store.try_store(update), Err(RetainerLimitError::Bytes));
        assert_eq!(store.total_bytes.load(Ordering::Relaxed), 4);
        store.try_store(retained("a", Some(0))).unwrap();
        assert_eq!(store.try_store(retained("b", None)), Ok(1));
        let mut delete = retained("b", None);
        Arc::get_mut(&mut delete).unwrap().payload = Bytes::new();
        assert_eq!(store.try_store(delete), Ok(0));
        assert_eq!(store.total_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(store.expiring_count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn retained_pages_filter_sort_and_expire_exact_matches() {
        let store = Retainer::new();
        for name in ["b/2", "b/1", "a/1"] {
            store.store(retained(name, None));
        }
        store.store(retained("gone", Some(0)));
        assert!(store.get("gone").is_none());
        assert_eq!(store.len(), 3);
        assert_eq!(store.get("a/1").unwrap().size, 4);
        let (rows, total) = store.list_retained_page(Some("b/+"), 1, 1);
        assert_eq!(total, 2);
        assert_eq!(rows[0].topic, "b/2");
        assert_eq!(store.list_retained_page(None, 0, 1).0[0].topic, "a/1");
        assert_eq!(
            store.list_retained_page(Some("a/1"), 0, 1).0[0].topic,
            "a/1"
        );
        let (rows, total) = store.list_retained_page(Some("a/1"), 1, usize::MAX);
        assert!(rows.is_empty());
        assert_eq!(total, 1);
        assert_eq!(store.list_retained_page(Some("missing"), 0, 1).1, 0);
    }

    #[tokio::test]
    async fn sweeps_without_sys_publication_after_first_interval() {
        let broker = crate::broker::Broker::new(crate::config::BrokerConfig {
            sys_interval_secs: 0,
            retainer_expiry_sweep_interval_secs: 1,
            ..Default::default()
        });
        broker.retainer.store(retained("expired", Some(0)));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(broker.retainer.len(), 1);
        tokio::time::timeout(Duration::from_secs(3), async {
            while !broker.retainer.is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn flapping_windows_expire_on_sys_retainer_and_fallback_ticks() {
        let setup = |sys, sweep| {
            let mut cfg = crate::BrokerConfig {
                sys_interval_secs: sys,
                retainer_expiry_sweep_interval_secs: sweep,
                ..Default::default()
            };
            cfg.security.flapping.enabled = true;
            cfg.security.flapping.window_time_secs = 1;
            let broker = crate::Broker::new(cfg);
            broker.security.flapping.record_disconnect("stale");
            broker
        };
        let sys = setup(2, 60);
        let regular = setup(0, 2);
        let fallback = setup(0, 0);
        fallback.retainer.store(retained("expired", Some(0)));
        let (_tx, rx) = tokio::sync::watch::channel(false);
        sys.spawn_sys_publisher(rx);
        tokio::task::yield_now().await;
        // The security window uses std::time::Instant, independent of Tokio's paused timers.
        std::thread::sleep(Duration::from_millis(1050));
        tokio::time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
        assert_eq!(sys.security.flapping.tracked_clients(), 0);
        assert_eq!(regular.security.flapping.tracked_clients(), 0);
        assert_eq!(fallback.security.flapping.tracked_clients(), 1);
        tokio::time::advance(Duration::from_secs(28)).await;
        tokio::task::yield_now().await;
        assert_eq!(fallback.security.flapping.tracked_clients(), 0);
        assert_eq!(fallback.retainer.len(), 1);
    }

    #[test]
    fn hydration_preserves_subsecond_deadline_and_rejects_exact_expiry() {
        let mut record = Retainer::to_stored(&retained("jobs", Some(10)));
        record.stored_at_ms = 1_000;
        let before = Instant::now();
        let msg = Retainer::hydrate_stored(record.clone(), 4_750).unwrap();
        let after = Instant::now();
        assert_eq!(
            msg.properties.as_ref().unwrap().message_expiry_interval,
            Some(7)
        );
        let birth = msg.created_at + Duration::from_millis(750);
        assert!((before..=after).contains(&birth));
        assert!(Retainer::hydrate_stored(record, 11_000).is_none());
    }

    #[test]
    fn purge_rechecks_candidates_and_counts_only_removals() {
        let store = Retainer::new();
        store.store(retained("stale", Some(0)));
        store.store(retained("replaced", Some(0)));
        let scan = Instant::now();
        let replacement = retained("replaced", None);
        store.store(Arc::clone(&replacement));
        assert!(!store.remove_expired("replaced", scan));
        assert_eq!(store.purge_expired(), ["stale"]);
        assert!(store.purge_expired().is_empty());
        assert_eq!(store.len(), 1);
        assert!(Arc::ptr_eq(
            &store.match_filter("replaced")[0],
            &replacement
        ));
    }

    #[test]
    fn concurrent_purge_preserves_fresh_replacements() {
        let store = Retainer::new();
        let topics: Vec<_> = (0..256).map(|i| format!("jobs/{i}")).collect();
        for topic in &topics {
            store.store(retained(topic, Some(0)));
        }
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for topic in &topics {
                    store.store(retained(topic, None));
                }
            });
            store.purge_expired();
        });
        assert_eq!(store.len(), topics.len());
        assert_eq!(store.match_filter("jobs/#").len(), topics.len());
    }
}
