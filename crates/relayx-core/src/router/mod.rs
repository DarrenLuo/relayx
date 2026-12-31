//! High-performance hybrid MQTT Topic Router & Shared Subscription dispatcher.
//!
//! Mirrors EMQX's `emqx_router`, `emqx_broker`, and `emqx_shared_sub`:
//! - Exact (non-wildcard) subscriptions use a sharded `DashMap` with O(1) lookup and zero
//!   allocations on the publish hot path.
//! - Wildcard (`+`, `#`) subscriptions use an `RwLock`-guarded level Trie, completely bypassed
//!   via an atomic counter when no wildcard subscriptions exist.
//! - Shared subscriptions (`$share/{group}/{filter}`) dispatch round-robin per group with
//!   automatic failover if a subscriber channel is closed or congested.

mod trie;

use ahash::{AHashMap, RandomState};
use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::RwLock;
use relayx_proto::{
    parse_exclusive_filter, parse_shared_filter, topic_has_wildcard, MqttStr, ParsedFilter,
    PublishProperties, QoS, SubOptions,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;
use trie::{
    dispatch_trie_shared, insert_trie_regular, insert_trie_shared, remove_trie_regular,
    remove_trie_shared, TrieNode,
};

/// Unique monotonically increasing identifier for a broker session.
pub type SessionId = u64;

/// Immutable published message shared via `Arc` across all fan-out deliveries (zero-copy).
#[derive(Debug)]
pub struct Message {
    /// MQTT topic name.
    pub topic: MqttStr,
    /// Binary message payload.
    pub payload: Bytes,
    /// Published Quality of Service level.
    pub qos: QoS,
    /// Whether this publish requested broker retention.
    pub retain: bool,
    /// Originating local session identifier (`0` for broker/cluster/bridge publishes).
    pub sender_session_id: SessionId,
    /// Optional MQTT 5.0 PUBLISH properties.
    pub properties: Option<Box<PublishProperties>>,
    /// Monotonic creation timestamp used for Message Expiry Interval & latency metrics.
    pub created_at: Instant,
}

/// Unique subscription identifiers for one delivery. Zero or one needs no allocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DeliverySubIds {
    /// No matching identifier.
    #[default]
    None,
    /// Single matching identifier.
    One(u32),
    /// Identifiers from overlapping subscriptions, in match order.
    Many(Box<[u32]>),
}

impl DeliverySubIds {
    /// Construct from a single subscription's options.
    pub fn from_option(id: Option<u32>) -> Self {
        id.map_or(Self::None, Self::One)
    }

    /// Add an identifier once even if several matching filters share it.
    pub fn push(&mut self, id: u32) {
        match self {
            Self::None => *self = Self::One(id),
            Self::One(first) if *first != id => *self = Self::Many(Box::new([*first, id])),
            Self::Many(ids) if !ids.contains(&id) => {
                let mut values = std::mem::take(ids).into_vec();
                values.push(id);
                *ids = values.into_boxed_slice();
            }
            _ => {}
        }
    }

    /// First matching identifier for single-ID storage formats.
    pub fn first(&self) -> Option<u32> {
        self.iter().next()
    }

    /// Iterate over all matching identifiers.
    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.as_slice().iter().copied()
    }

    /// Borrow the identifiers without allocating.
    pub fn as_slice(&self) -> &[u32] {
        match self {
            Self::None => &[],
            Self::One(id) => std::slice::from_ref(id),
            Self::Many(ids) => ids,
        }
    }

    /// Whether there are no identifiers to emit.
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::None)
    }
}

/// Outbound delivery item pushed into a subscriber session's mpsc channel.
#[derive(Debug, Clone)]
pub struct Delivery {
    /// Only a broker-issued lease may settle a queue message.
    pub(crate) queue_lease: Option<Box<(String, u64)>>,
    /// Shared immutable message payload and metadata.
    pub msg: Arc<Message>,
    /// Effective negotiated QoS (`min(publish_qos, subscription_qos)`).
    pub qos: QoS,
    /// Effective outbound retain flag (per `retain_as_published` / retained replay).
    pub retain: bool,
    /// MQTT 5.0 subscription identifiers matched on delivery.
    pub sub_ids: DeliverySubIds,
}

#[derive(Clone)]
pub(super) struct SubEntry {
    pub(super) session_id: SessionId,
    pub(super) opts: SubOptions,
    pub(super) tx: mpsc::Sender<Delivery>,
}

/// O(1) insert, O(1) swap-remove, cache-contiguous Vec iteration for hot-path fan-out.
#[derive(Default)]
pub(super) struct SubscriberSet {
    pub(super) entries: Vec<SubEntry>,
    index: AHashMap<SessionId, usize>,
}

impl SubscriberSet {
    pub(super) fn insert(&mut self, entry: SubEntry) -> bool {
        if let Some(&idx) = self.index.get(&entry.session_id) {
            self.entries[idx] = entry;
            false
        } else {
            let idx = self.entries.len();
            self.index.insert(entry.session_id, idx);
            self.entries.push(entry);
            true
        }
    }

    pub(super) fn remove(&mut self, session_id: SessionId) -> bool {
        if let Some(idx) = self.index.remove(&session_id) {
            self.entries.swap_remove(idx);
            if idx < self.entries.len() {
                let moved_id = self.entries[idx].session_id;
                self.index.insert(moved_id, idx);
            }
            true
        } else {
            false
        }
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Shared subscription group (`$share/{group}/{filter}`) with round-robin dispatch.
pub(super) struct SharedGroup {
    // Wildcard matches must retain the original filter for targeted dispatch.
    filter: String,
    pub(super) subs: SubscriberSet,
    cursor: AtomicUsize,
}

impl SharedGroup {
    pub(super) fn new(filter: &str) -> Self {
        Self {
            filter: filter.to_owned(),
            subs: SubscriberSet::default(),
            cursor: AtomicUsize::new(0),
        }
    }

    /// Dispatch a single message round-robin to one live subscriber in the group.
    pub(super) fn dispatch_one(
        &self,
        msg: &Arc<Message>,
        on_delivery: &mut Option<&mut dyn FnMut(SessionId)>,
    ) -> (usize, usize) {
        let len = self.subs.entries.len();
        if len == 0 {
            return (0, 0);
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % len;
        let mut dropped = 0;
        for offset in 0..len {
            let entry = &self.subs.entries[(start + offset) % len];
            let delivery = Delivery {
                queue_lease: None,
                msg: Arc::clone(msg),
                qos: msg.qos.min_qos(entry.opts.qos),
                retain: entry.opts.retain_as_published && msg.retain,
                sub_ids: DeliverySubIds::from_option(entry.opts.sub_id),
            };
            match entry.tx.try_send(delivery) {
                Ok(()) => {
                    if let Some(notify) = on_delivery {
                        notify(entry.session_id);
                    }
                    return (1, dropped);
                }
                Err(_) => dropped += 1,
            }
        }
        (0, dropped)
    }
}

/// Fan-out counters returned by [`Router::dispatch`] and [`crate::Broker::publish`].
pub struct DispatchResult {
    /// Number of subscriber queues that accepted a delivery.
    pub delivered: usize,
    /// Number of deliveries dropped due to closed/full queues or validation/transform policy.
    pub dropped: usize,
}

/// Concurrent MQTT topic subscription table and message fan-out dispatcher.
pub struct Router {
    exact_subs: DashMap<MqttStr, SubscriberSet, RandomState>,
    exact_shared: DashMap<MqttStr, AHashMap<String, SharedGroup>, RandomState>,
    exact_shared_count: AtomicUsize,
    wildcard_trie: RwLock<TrieNode>,
    wildcard_regular_count: AtomicUsize,
    wildcard_shared_count: AtomicUsize,
    sys_sub_count: AtomicUsize,
}

impl Default for Router {
    fn default() -> Self {
        Self::new()
    }
}

impl Router {
    /// Construct an empty topic router.
    pub fn new() -> Self {
        Self {
            exact_subs: DashMap::with_hasher(RandomState::new()),
            exact_shared: DashMap::with_hasher(RandomState::new()),
            exact_shared_count: AtomicUsize::new(0),
            wildcard_trie: RwLock::new(TrieNode::default()),
            wildcard_regular_count: AtomicUsize::new(0),
            wildcard_shared_count: AtomicUsize::new(0),
            sys_sub_count: AtomicUsize::new(0),
        }
    }

    /// Zero-overhead check whether any local subscriber is listening to `$SYS/...` topics.
    #[inline]
    pub fn has_sys_subscribers(&self) -> bool {
        self.sys_sub_count.load(Ordering::Relaxed) > 0
    }

    /// Add or update a subscription. Returns `true` if this was a newly inserted subscription.
    pub fn subscribe(
        &self,
        raw_filter: &MqttStr,
        session_id: SessionId,
        opts: SubOptions,
        tx: mpsc::Sender<Delivery>,
    ) -> bool {
        let entry = SubEntry {
            session_id,
            opts,
            tx,
        };
        let effective_owned = parse_exclusive_filter(raw_filter.as_str()).map(MqttStr::from);
        let eff_filter: &MqttStr = effective_owned.as_ref().unwrap_or(raw_filter);

        let inserted = match parse_shared_filter(eff_filter.as_str()) {
            Some(ParsedFilter::Regular(filter)) => {
                if !topic_has_wildcard(filter) {
                    if let Some(mut set) = self.exact_subs.get_mut(filter) {
                        set.insert(entry)
                    } else {
                        self.exact_subs
                            .entry(eff_filter.to_compact())
                            .or_default()
                            .insert(entry)
                    }
                } else {
                    let mut trie = self.wildcard_trie.write();
                    let ok = insert_trie_regular(&mut trie, filter, entry);
                    if ok {
                        self.wildcard_regular_count.fetch_add(1, Ordering::Release);
                    }
                    ok
                }
            }
            Some(ParsedFilter::Shared { group, filter }) => {
                if !topic_has_wildcard(filter) {
                    let mut groups = self.exact_shared.entry(MqttStr::from(filter)).or_default();
                    let ok = groups
                        .entry(group.to_string())
                        .or_insert_with(|| SharedGroup::new(filter))
                        .subs
                        .insert(entry);
                    if ok {
                        self.exact_shared_count.fetch_add(1, Ordering::Release);
                    }
                    ok
                } else {
                    let mut trie = self.wildcard_trie.write();
                    let ok = insert_trie_shared(&mut trie, filter, group, entry);
                    if ok {
                        self.wildcard_shared_count.fetch_add(1, Ordering::Release);
                    }
                    ok
                }
            }
            None => false,
        };

        if inserted && is_sys_filter(eff_filter.as_str()) {
            self.sys_sub_count.fetch_add(1, Ordering::Release);
        }
        inserted
    }

    /// Remove a subscription. Returns `true` if a subscription existed and was removed.
    pub fn unsubscribe(&self, raw_filter: &str, session_id: SessionId) -> bool {
        let eff_filter = parse_exclusive_filter(raw_filter).unwrap_or(raw_filter);
        let removed = match parse_shared_filter(eff_filter) {
            Some(ParsedFilter::Regular(filter)) => self.unsubscribe_regular(filter, session_id),
            Some(ParsedFilter::Shared { group, filter }) => {
                self.unsubscribe_shared(filter, group, session_id)
            }
            None => false,
        };

        if removed && is_sys_filter(eff_filter) {
            self.sys_sub_count.fetch_sub(1, Ordering::Release);
        }
        removed
    }

    fn unsubscribe_regular(&self, filter: &str, session_id: SessionId) -> bool {
        if !topic_has_wildcard(filter) {
            let mut remove_key = false;
            let mut removed = false;
            if let Some(mut set) = self.exact_subs.get_mut(filter) {
                removed = set.remove(session_id);
                remove_key = set.is_empty();
            }
            if remove_key {
                self.exact_subs.remove_if(filter, |_, v| v.is_empty());
            }
            return removed;
        }
        let mut trie = self.wildcard_trie.write();
        let removed = remove_trie_regular(&mut trie, filter, session_id);
        if removed {
            self.wildcard_regular_count.fetch_sub(1, Ordering::Release);
        }
        removed
    }

    fn unsubscribe_shared(&self, filter: &str, group: &str, session_id: SessionId) -> bool {
        if !topic_has_wildcard(filter) {
            let mut remove_key = false;
            let mut removed = false;
            if let Some(mut groups) = self.exact_shared.get_mut(filter) {
                if let Some(grp) = groups.get_mut(group) {
                    removed = grp.subs.remove(session_id);
                    if grp.subs.is_empty() {
                        groups.remove(group);
                    }
                }
                remove_key = groups.is_empty();
            }
            if remove_key {
                self.exact_shared.remove_if(filter, |_, v| v.is_empty());
            }
            if removed {
                self.exact_shared_count.fetch_sub(1, Ordering::Release);
            }
            return removed;
        }
        let mut trie = self.wildcard_trie.write();
        let removed = remove_trie_shared(&mut trie, filter, group, session_id);
        if removed {
            self.wildcard_shared_count.fetch_sub(1, Ordering::Release);
        }
        removed
    }

    /// Dispatch a published message forwarded from a remote cluster node ONLY to local regular subscribers.
    #[inline]
    pub fn dispatch_local_regular(&self, msg: &Arc<Message>) -> DispatchResult {
        self.dispatch_local_regular_with(msg, None)
    }

    pub(crate) fn dispatch_local_regular_with(
        &self,
        msg: &Arc<Message>,
        notify: Option<&mut dyn FnMut(SessionId)>,
    ) -> DispatchResult {
        self.dispatch_matches(msg, false, notify)
    }

    /// Find each local (group, filter) once, without advancing its member cursor.
    pub fn matching_local_shared_groups(&self, topic: &str) -> Vec<(String, String)> {
        let mut matched = Vec::new();
        if self.exact_shared_count.load(Ordering::Acquire) != 0 {
            if let Some(groups) = self.exact_shared.get(topic) {
                matched.extend(groups.keys().map(|g| (g.clone(), topic.to_owned())));
            }
        }
        if self.wildcard_shared_count.load(Ordering::Acquire) != 0 {
            with_topic_levels(topic, |levels| {
                trie::visit_matches(
                    &self.wildcard_trie.read(),
                    levels,
                    0,
                    topic.starts_with('$'),
                    &mut |_, groups| {
                        matched.extend(
                            groups
                                .iter()
                                .map(|(g, set)| (g.clone(), set.filter.clone())),
                        );
                    },
                )
            });
        }
        matched
    }

    /// Dispatch a shared-subscription message forwarded from a remote node to ONE local member.
    pub fn dispatch_local_shared(
        &self,
        group: &str,
        filter: &str,
        msg: &Arc<Message>,
    ) -> DispatchResult {
        self.dispatch_local_shared_with(group, filter, msg, None)
    }

    pub(crate) fn dispatch_local_shared_with(
        &self,
        group: &str,
        filter: &str,
        msg: &Arc<Message>,
        mut notify: Option<&mut dyn FnMut(SessionId)>,
    ) -> DispatchResult {
        if !topic_has_wildcard(filter) {
            let (delivered, dropped) = self
                .exact_shared
                .get(filter)
                .and_then(|groups| {
                    groups
                        .get(group)
                        .map(|grp| grp.dispatch_one(msg, &mut notify))
                })
                .unwrap_or((0, 0));
            return DispatchResult { delivered, dropped };
        }
        let trie = self.wildcard_trie.read();
        let (delivered, dropped) = dispatch_trie_shared(&trie, group, filter, msg, &mut notify);
        DispatchResult { delivered, dropped }
    }

    /// Dispatch a published message to all matching regular and shared subscribers.
    #[inline]
    pub fn dispatch(&self, msg: &Arc<Message>) -> DispatchResult {
        self.dispatch_with(msg, None)
    }

    pub(crate) fn dispatch_with(
        &self,
        msg: &Arc<Message>,
        notify: Option<&mut dyn FnMut(SessionId)>,
    ) -> DispatchResult {
        self.dispatch_matches(msg, true, notify)
    }

    #[inline]
    fn dispatch_matches(
        &self,
        msg: &Arc<Message>,
        shared: bool,
        notify: Option<&mut dyn FnMut(SessionId)>,
    ) -> DispatchResult {
        let has_wildcards = self.wildcard_regular_count.load(Ordering::Acquire) != 0
            || (shared && self.wildcard_shared_count.load(Ordering::Acquire) != 0);
        let has_exact_shared = shared && self.exact_shared_count.load(Ordering::Acquire) != 0;
        if !has_wildcards && !has_exact_shared {
            return self.dispatch_exact_only(msg, notify);
        }
        self.dispatch_full(
            msg,
            DispatchFlags {
                has_wildcards,
                has_exact_shared,
                shared,
            },
            notify,
        )
    }

    #[inline]
    fn dispatch_exact_only(
        &self,
        msg: &Arc<Message>,
        mut notify: Option<&mut dyn FnMut(SessionId)>,
    ) -> DispatchResult {
        let mut delivered = 0;
        let mut dropped = 0;

        if let Some(set) = self.exact_subs.get(msg.topic.as_str()) {
            for entry in &set.entries {
                if entry.opts.no_local && entry.session_id == msg.sender_session_id {
                    continue;
                }
                let delivery = Delivery {
                    queue_lease: None,
                    msg: Arc::clone(msg),
                    qos: msg.qos.min_qos(entry.opts.qos),
                    retain: entry.opts.retain_as_published && msg.retain,
                    sub_ids: DeliverySubIds::from_option(entry.opts.sub_id),
                };
                match entry.tx.try_send(delivery) {
                    Ok(()) => {
                        delivered += 1;
                        if let Some(f) = &mut notify {
                            f(entry.session_id);
                        }
                    }
                    Err(_) => dropped += 1,
                }
            }
        }
        DispatchResult { delivered, dropped }
    }

    fn dispatch_full(
        &self,
        msg: &Arc<Message>,
        flags: DispatchFlags,
        mut notify: Option<&mut dyn FnMut(SessionId)>,
    ) -> DispatchResult {
        let mut delivered = 0;
        let mut dropped = 0;

        DEDUP_SCRATCH.with(|cell| {
            let mut dedup = cell.borrow_mut();

            if let Some(set) = self.exact_subs.get(msg.topic.as_str()) {
                for entry in &set.entries {
                    merge_regular_match(&mut dedup, entry, msg.sender_session_id);
                }
            }
            if flags.has_exact_shared {
                if let Some(groups) = self.exact_shared.get(msg.topic.as_str()) {
                    for group in groups.values() {
                        let (ok, drop_n) = group.dispatch_one(msg, &mut notify);
                        delivered += ok;
                        dropped += drop_n;
                    }
                }
            }
            if flags.has_wildcards {
                with_topic_levels(&msg.topic, |levels| {
                    trie::visit_matches(
                        &self.wildcard_trie.read(),
                        levels,
                        0,
                        msg.topic.starts_with('$'),
                        &mut |subs, groups| {
                            for entry in &subs.entries {
                                merge_regular_match(&mut dedup, entry, msg.sender_session_id);
                            }
                            if flags.shared {
                                for group in groups.values() {
                                    let (ok, drop_n) = group.dispatch_one(msg, &mut notify);
                                    delivered += ok;
                                    dropped += drop_n;
                                }
                            }
                        },
                    );
                });
            }

            let (d_ok, d_drop) = flush_dedup_deliveries(msg, dedup.drain(), notify);
            if dedup.capacity() > 1024 {
                dedup.shrink_to(64);
            }
            delivered += d_ok;
            dropped += d_drop;
        });

        DispatchResult { delivered, dropped }
    }
}

thread_local! {
    static DEDUP_SCRATCH: std::cell::RefCell<RegularMatches> =
        std::cell::RefCell::new(AHashMap::with_capacity(64));
}

fn with_topic_levels(topic: &str, f: impl FnOnce(&[&str])) {
    let mut levels = [""; 16];
    let mut parts = topic.split('/');
    for (index, level) in levels.iter_mut().enumerate() {
        let Some(part) = parts.next() else {
            return f(&levels[..index]);
        };
        *level = part;
    }
    if let Some(next) = parts.next() {
        let mut overflow = Vec::with_capacity(24);
        overflow.extend_from_slice(&levels);
        overflow.push(next);
        overflow.extend(parts);
        f(&overflow);
    } else {
        f(&levels);
    }
}

struct RegularMatch {
    qos: QoS,
    retain_as_published: bool,
    sub_ids: DeliverySubIds,
    tx: mpsc::Sender<Delivery>,
}

type RegularMatches = AHashMap<SessionId, RegularMatch>;

struct DispatchFlags {
    shared: bool,
    has_wildcards: bool,
    has_exact_shared: bool,
}

fn flush_dedup_deliveries<I>(
    msg: &Arc<Message>,
    items: I,
    mut notify: Option<&mut dyn FnMut(SessionId)>,
) -> (usize, usize)
where
    I: Iterator<Item = (SessionId, RegularMatch)>,
{
    let mut delivered = 0;
    let mut dropped = 0;
    for (session_id, matched) in items {
        let delivery = Delivery {
            queue_lease: None,
            msg: Arc::clone(msg),
            qos: msg.qos.min_qos(matched.qos),
            retain: matched.retain_as_published && msg.retain,
            sub_ids: matched.sub_ids,
        };
        match matched.tx.try_send(delivery) {
            Ok(()) => {
                delivered += 1;
                if let Some(f) = &mut notify {
                    f(session_id);
                }
            }
            Err(_) => dropped += 1,
        }
    }
    (delivered, dropped)
}

#[inline]
fn is_sys_filter(filter: &str) -> bool {
    let raw = match parse_shared_filter(filter) {
        Some(ParsedFilter::Shared { filter: f, .. }) => f,
        Some(ParsedFilter::Regular(f)) => f,
        None => filter,
    };
    raw.starts_with("$SYS")
}

#[inline]
fn merge_regular_match(dedup: &mut RegularMatches, entry: &SubEntry, sender_session_id: SessionId) {
    if entry.opts.no_local && entry.session_id == sender_session_id {
        return;
    }
    dedup
        .entry(entry.session_id)
        .and_modify(|existing| {
            if entry.opts.qos > existing.qos {
                existing.qos = entry.opts.qos;
            }
            existing.retain_as_published |= entry.opts.retain_as_published;
            if let Some(id) = entry.opts.sub_id {
                existing.sub_ids.push(id);
            }
        })
        .or_insert_with(|| RegularMatch {
            qos: entry.opts.qos,
            retain_as_published: entry.opts.retain_as_published,
            sub_ids: DeliverySubIds::from_option(entry.opts.sub_id),
            tx: entry.tx.clone(),
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_msg(topic: &str, payload: &'static [u8], qos: QoS) -> Arc<Message> {
        Arc::new(Message {
            topic: MqttStr::from(topic),
            payload: Bytes::from_static(payload),
            qos,
            retain: false,
            sender_session_id: 999,
            properties: None,
            created_at: Instant::now(),
        })
    }

    #[test]
    fn merged_regular_delivery_collects_distinct_matching_ids() {
        let router = Router::new();
        let (tx, mut rx) = mpsc::channel(8);
        for (filter, id) in [("a/b", 13), ("a/+", 17), ("a/#", 17), ("#", 29)] {
            router.subscribe(
                &filter.into(),
                1,
                SubOptions {
                    sub_id: Some(id),
                    ..Default::default()
                },
                tx.clone(),
            );
        }
        let msg = mk_msg("a/b", b"p", QoS::AtLeastOnce);
        for result in [router.dispatch(&msg), router.dispatch_local_regular(&msg)] {
            assert_eq!(result.delivered, 1);
            let mut ids: Vec<_> = rx.try_recv().unwrap().sub_ids.iter().collect();
            ids.sort_unstable();
            assert_eq!(ids, [13, 17, 29]);
        }
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn matching_shared_groups_preserves_filters_and_dollar_boundary() {
        let router = Router::new();
        let (tx, mut rx) = mpsc::channel(8);
        for filter in ["jobs", "jobs/#", "+", "$SYS/+", "#"] {
            let raw = MqttStr::from(format!("$share/g/{filter}"));
            for id in 1..=2 {
                router.subscribe(&raw, id, SubOptions::default(), tx.clone());
            }
        }
        let mut groups = router.matching_local_shared_groups("jobs");
        groups.sort();
        assert_eq!(
            groups,
            ["#", "+", "jobs", "jobs/#"].map(|f| ("g".into(), f.into()))
        );
        assert_eq!(
            router.matching_local_shared_groups("$SYS/t"),
            vec![("g".into(), "$SYS/+".into())]
        );
        assert!(rx.try_recv().is_err());
        let msg = mk_msg("jobs", b"1", QoS::AtMostOnce);
        for (group, filter) in groups {
            assert_eq!(
                router
                    .dispatch_local_shared(&group, &filter, &msg)
                    .delivered,
                1
            );
        }
    }

    #[test]
    fn deep_trie_dispatch_remove_and_drop_are_iterative() {
        let router = Router::new();
        let (tx, _rx) = mpsc::channel(8);
        let filter = format!("{}#", "a/+/".repeat(5000));
        let shared = format!("$share/group/{filter}");
        assert!(!relayx_proto::is_valid_topic_filter(&filter));
        assert!(!relayx_proto::is_valid_topic_name(&"a/b/".repeat(5000)));
        for raw in [&filter, &shared] {
            assert!(router.subscribe(
                &MqttStr::from(raw.as_str()),
                1,
                SubOptions::default(),
                tx.clone()
            ));
        }
        let msg = mk_msg(&"a/b/".repeat(5000), b"1", QoS::AtMostOnce);
        assert_eq!(router.dispatch(&msg).delivered, 2);
        assert!(router.unsubscribe(&filter, 1));
        assert_eq!(router.dispatch(&msg).delivered, 1);
        assert!(router.unsubscribe(&shared, 1));
        assert_eq!(router.dispatch(&msg).delivered, 0);
        router.subscribe(&MqttStr::from(filter), 1, SubOptions::default(), tx);
    }

    #[test]
    fn test_router_exact_wildcard_shared() {
        let router = Router::new();
        let (tx1, mut rx1) = mpsc::channel(16);
        let (tx2, mut rx2) = mpsc::channel(16);
        let (tx3, mut rx3) = mpsc::channel(16);

        let opts = SubOptions {
            qos: QoS::AtLeastOnce,
            ..Default::default()
        };
        router.subscribe(&MqttStr::from("sensors/+/temp"), 1, opts, tx1);
        router.subscribe(&MqttStr::from("$share/workers/sensors/#"), 2, opts, tx2);
        router.subscribe(&MqttStr::from("$share/workers/sensors/#"), 3, opts, tx3);

        let msg1 = mk_msg("sensors/room1/temp", b"21.0", QoS::AtLeastOnce);
        let msg2 = mk_msg("sensors/room2/temp", b"22.0", QoS::AtLeastOnce);

        assert_eq!(router.dispatch(&msg1).delivered, 2);
        assert_eq!(router.dispatch(&msg2).delivered, 2);

        assert!(rx1.try_recv().is_ok());
        assert!(rx1.try_recv().is_ok());
        assert!(rx2.try_recv().is_ok());
        assert!(rx2.try_recv().is_err());
        assert!(rx3.try_recv().is_ok());
        assert!(rx3.try_recv().is_err());

        let (tx4, mut rx4) = mpsc::channel(16);
        router.subscribe(&MqttStr::from("#"), 4, opts, tx4);
        let sys_msg = mk_msg("$SYS/uptime", b"100", QoS::AtMostOnce);
        assert_eq!(router.dispatch(&sys_msg).delivered, 0);
        assert!(rx4.try_recv().is_err());
    }
}
