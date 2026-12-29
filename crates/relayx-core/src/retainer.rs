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

/// Concurrent in-memory retained message store with expiry enforcement.
pub struct Retainer {
    messages: DashMap<MqttStr, RetainedEntry, RandomState>,
    count: AtomicUsize,
    storage: Option<Arc<dyn StorageBackend>>,
}

impl Default for Retainer {
    fn default() -> Self {
        Self::new()
    }
}

impl Retainer {
    /// Construct an empty retained message store.
    pub fn new() -> Self {
        Self::with_storage(None)
    }

    pub(crate) fn with_storage(storage: Option<Arc<dyn StorageBackend>>) -> Self {
        Self {
            messages: DashMap::with_hasher(RandomState::new()),
            count: AtomicUsize::new(0),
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
        if msg.payload.is_empty() {
            if self.messages.remove(&msg.topic).is_some() {
                return self.count.fetch_sub(1, Ordering::Relaxed) - 1;
            }
            return self.count.load(Ordering::Relaxed);
        }

        let expires_at = msg
            .properties
            .as_deref()
            .and_then(|p| p.message_expiry_interval)
            .map(|secs| msg.created_at + Duration::from_secs(secs as u64));

        let entry = RetainedEntry {
            msg: msg.clone(),
            expires_at,
        };

        // Publish the count under the map entry lock, before a concurrent
        // delete or backup replacement can observe the new topic.
        match self.messages.entry(msg.topic.clone()) {
            Entry::Vacant(slot) => {
                let count = self.count.fetch_add(1, Ordering::Relaxed) + 1;
                slot.insert(entry);
                count
            }
            Entry::Occupied(mut slot) => {
                slot.insert(entry);
                self.len()
            }
        }
    }

    fn remove_expired(&self, topic: &str, now: Instant) -> bool {
        let Some((key, _)) = self.messages.remove_if(topic, |_, e| e.is_expired(now)) else {
            return false;
        };
        self.count.fetch_sub(1, Ordering::Relaxed);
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
            if let Some(entry) = self.messages.get(filter) {
                if !entry.is_expired(now) {
                    return vec![entry.msg.clone()];
                }
                drop(entry);
                self.remove_expired(filter, now);
            }
            return Vec::new();
        }

        let mut matched = Vec::new();
        for entry in self.messages.iter() {
            if !entry.is_expired(now) && topic_matches(entry.key().as_str(), filter) {
                matched.push(entry.msg.clone());
            }
        }
        matched
    }

    /// List all non-expired retained messages (for `/api/v5/retainer/messages`).
    pub fn list_retained(&self) -> Vec<RetainedMessageView> {
        let now = Instant::now();
        let mut out = Vec::new();
        for entry in self.messages.iter() {
            if !entry.is_expired(now) {
                let m = &entry.msg;
                out.push(RetainedMessageView {
                    topic: m.topic.as_str().to_string(),
                    payload: String::from_utf8_lossy(&m.payload).into_owned(),
                    qos: m.qos.as_u8(),
                    size: m.payload.len(),
                });
            }
        }
        out.sort_by(|a, b| a.topic.cmp(&b.topic));
        out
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
        self.messages.retain(|topic, _| {
            topics.push(topic.as_str().to_owned());
            false
        });
        self.count.fetch_sub(topics.len(), Ordering::Relaxed);
        topics
    }

    /// Delete a retained message by exact topic. Returns `true` if one existed.
    pub fn delete(&self, topic: &str) -> bool {
        if self.messages.remove(topic).is_some() {
            self.count.fetch_sub(1, Ordering::Relaxed);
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
