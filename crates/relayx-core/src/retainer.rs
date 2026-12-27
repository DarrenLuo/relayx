//! Retained message store mirroring `emqx_retainer`.

use crate::router::Message;
use ahash::RandomState;
use dashmap::DashMap;
use relayx_proto::{topic_has_wildcard, topic_matches, MqttStr};
use relayx_storage::StoredRetained;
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
}

impl Default for Retainer {
    fn default() -> Self {
        Self::new()
    }
}

impl Retainer {
    /// Construct an empty retained message store.
    pub fn new() -> Self {
        Self {
            messages: DashMap::with_hasher(RandomState::new()),
            count: AtomicUsize::new(0),
        }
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
            dashmap::mapref::entry::Entry::Vacant(slot) => {
                let count = self.count.fetch_add(1, Ordering::Relaxed) + 1;
                slot.insert(entry);
                count
            }
            dashmap::mapref::entry::Entry::Occupied(mut slot) => {
                slot.insert(entry);
                self.len()
            }
        }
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

    /// Capture unexpired messages without converting binary payloads to text.
    pub fn export_raw_retained(&self) -> Vec<StoredRetained> {
        let now = Instant::now();
        let stored_at_ms = crate::cm::now_epoch_ms();
        self.messages
            .iter()
            .filter(|entry| !entry.is_expired(now))
            .map(|entry| {
                let msg = &entry.msg;
                StoredRetained {
                    topic: msg.topic.as_str().to_owned(),
                    payload: msg.payload.to_vec(),
                    qos: msg.qos.as_u8(),
                    content_type: msg
                        .properties
                        .as_deref()
                        .and_then(|p| p.content_type.as_ref())
                        .map(|t| t.as_str().to_owned()),
                    message_expiry_interval: entry.expires_at.map(|deadline| {
                        let remaining = deadline.saturating_duration_since(now);
                        (remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0))
                            .min(u32::MAX as u64) as u32
                    }),
                    stored_at_ms,
                }
            })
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
