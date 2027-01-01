//! Local read-only mirror of cluster-wide routes and shared subscription node membership.
//!
//! Optimized for zero-overhead single-node fast-path (`remote_count == 0` -> 1 atomic load)
//! and O(1) exact-topic lookup + `RwLock` wildcard Trie for multi-node routing.
//! Supports all EMQX shared subscription dispatch strategies:
//! `round_robin`, `round_robin_per_group`, `local`, `random`, `sticky`, `hash_clientid`, `hash_topic`.

#[cfg(test)]
mod tests;
mod trie;

use crate::protocol::{
    ClusterSnapshot, ForwardedMessage, RlogEntry, RouteOp, SharedDispatchStrategy,
};
use ahash::{AHashMap, AHashSet, RandomState};
use dashmap::DashMap;
use parking_lot::RwLock;
use relayx_proto::{parse_shared_filter, topic_has_wildcard, ParsedFilter};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use trie::{
    insert_remote_trie_regular, insert_remote_trie_shared, match_remote_trie,
    remove_remote_trie_regular, remove_remote_trie_shared, RemoteTrieNode,
};

const MAX_STICKY_CACHE_ENTRIES: usize = 65_536;

/// Result of matching a published topic against remote cluster subscribers.
#[derive(Default)]
pub struct RemoteRouteMatch {
    /// Remote nodes that have at least one regular matching subscription.
    pub target_nodes: Vec<String>,
    /// Matching shared groups with their candidate remote nodes: `(group, filter, nodes)`.
    pub shared_groups: Vec<(String, String, Vec<String>)>,
}

/// Concurrent local route mirror maintaining exact and wildcard remote subscription indexes.
pub struct ClusterRouteTable {
    self_node_id: String,
    local_counts: DashMap<String, usize, RandomState>,
    all_routes: RwLock<BTreeMap<String, BTreeSet<String>>>,
    total_route_entries: AtomicUsize,
    all_shared: DashMap<(String, String), AHashSet<String>, RandomState>,
    snapshot_gate: RwLock<()>,
    remote_exact: DashMap<String, Vec<String>, RandomState>,
    remote_exact_shared: DashMap<String, AHashMap<String, Vec<String>>, RandomState>,
    remote_trie: RwLock<RemoteTrieNode>,
    remote_route_count: AtomicUsize,
    remote_wildcard_count: AtomicUsize,
    remote_shared_exact_count: AtomicUsize,
    shared_rr_cursor: AtomicUsize,
    shared_group_cursors: DashMap<(String, String), AtomicUsize, RandomState>,
    shared_sticky: DashMap<(String, String, String), String, RandomState>,
    prng_state: AtomicU64,
}

impl ClusterRouteTable {
    /// Create an empty cluster route mirror scoped to `self_node_id`.
    pub fn new(self_node_id: String) -> Self {
        let seed = fnv1a_hash(self_node_id.as_bytes()) ^ 0x9e37_79b9_7f4a_7c15;
        Self {
            self_node_id,
            local_counts: DashMap::with_hasher(RandomState::new()),
            all_routes: RwLock::default(),
            total_route_entries: AtomicUsize::new(0),
            all_shared: DashMap::with_hasher(RandomState::new()),
            snapshot_gate: RwLock::new(()),
            remote_exact: DashMap::with_hasher(RandomState::new()),
            remote_exact_shared: DashMap::with_hasher(RandomState::new()),
            remote_trie: RwLock::new(RemoteTrieNode::default()),
            remote_route_count: AtomicUsize::new(0),
            remote_wildcard_count: AtomicUsize::new(0),
            remote_shared_exact_count: AtomicUsize::new(0),
            shared_rr_cursor: AtomicUsize::new(0),
            shared_group_cursors: DashMap::with_hasher(RandomState::new()),
            shared_sticky: DashMap::with_hasher(RandomState::new()),
            prng_state: AtomicU64::new(if seed == 0 {
                0x517c_c1b7_2722_0a95
            } else {
                seed
            }),
        }
    }

    /// ~1ns atomic fast-path check returning `true` only when at least one remote route exists.
    #[inline]
    pub fn has_remote_routes(&self) -> bool {
        self.remote_route_count.load(Ordering::Relaxed) > 0
    }

    /// Return the local node ID excluded from remote forwarding targets.
    #[inline]
    pub fn self_node_id(&self) -> &str {
        &self.self_node_id
    }

    /// Return `true` if the local node itself has at least one subscriber in `(group, filter)`.
    pub fn has_local_shared_member(&self, group: &str, filter: &str) -> bool {
        self.all_shared
            .get(&(group.to_string(), filter.to_string()))
            .is_some_and(|set| set.contains(&self.self_node_id))
    }

    /// Track a local subscription addition. Returns `Some(RouteOp)` ONLY on `0 -> 1` transition.
    pub fn on_local_subscribe(&self, raw_filter: &str) -> Option<RouteOp> {
        let mut entry = self.local_counts.entry(raw_filter.to_string()).or_insert(0);
        *entry += 1;
        if *entry != 1 {
            return None;
        }
        drop(entry);
        match parse_shared_filter(raw_filter)? {
            ParsedFilter::Regular(f) => {
                self.apply_entry(&RlogEntry::RouteAdd {
                    filter: f.to_string(),
                    node_id: self.self_node_id.clone(),
                });
                Some(RouteOp::AddRoute {
                    filter: f.to_string(),
                })
            }
            ParsedFilter::Shared { group, filter } => {
                self.apply_entry(&RlogEntry::SharedAdd {
                    group: group.to_string(),
                    filter: filter.to_string(),
                    node_id: self.self_node_id.clone(),
                });
                Some(RouteOp::AddShared {
                    group: group.to_string(),
                    filter: filter.to_string(),
                })
            }
        }
    }

    /// Track a local subscription removal. Returns `Some(RouteOp)` ONLY on `1 -> 0` transition.
    pub fn on_local_unsubscribe(&self, raw_filter: &str) -> Option<RouteOp> {
        let mut became_zero = false;
        if let Some(mut cnt) = self.local_counts.get_mut(raw_filter) {
            if *cnt > 0 {
                *cnt -= 1;
                became_zero = *cnt == 0;
            }
        }
        if !became_zero {
            return None;
        }
        self.local_counts.remove_if(raw_filter, |_, v| *v == 0);
        match parse_shared_filter(raw_filter)? {
            ParsedFilter::Regular(f) => {
                self.apply_entry(&RlogEntry::RouteDel {
                    filter: f.to_string(),
                    node_id: self.self_node_id.clone(),
                });
                Some(RouteOp::DelRoute {
                    filter: f.to_string(),
                })
            }
            ParsedFilter::Shared { group, filter } => {
                self.apply_entry(&RlogEntry::SharedDel {
                    group: group.to_string(),
                    filter: filter.to_string(),
                    node_id: self.self_node_id.clone(),
                });
                Some(RouteOp::DelShared {
                    group: group.to_string(),
                    filter: filter.to_string(),
                })
            }
        }
    }

    /// Collect all current local aggregated [`RouteOp`]s (used on reconnect/join to re-announce).
    pub fn local_route_ops(&self) -> Vec<RouteOp> {
        let mut ops = Vec::new();
        for entry in self.local_counts.iter() {
            if *entry.value() == 0 {
                continue;
            }
            if let Some(parsed) = parse_shared_filter(entry.key()) {
                match parsed {
                    ParsedFilter::Regular(f) => ops.push(RouteOp::AddRoute {
                        filter: f.to_string(),
                    }),
                    ParsedFilter::Shared { group, filter } => ops.push(RouteOp::AddShared {
                        group: group.to_string(),
                        filter: filter.to_string(),
                    }),
                }
            }
        }
        ops
    }

    /// Export full cluster snapshot (called on Core when a Replicant connects).
    pub fn export_snapshot(&self, seq: u64, retained: Vec<ForwardedMessage>) -> ClusterSnapshot {
        let routes = self
            .all_routes
            .read()
            .iter()
            .map(|(filter, nodes)| (filter.clone(), nodes.iter().cloned().collect()))
            .collect();
        let shared_routes = self
            .all_shared
            .iter()
            .map(|e| {
                let (g, f) = e.key();
                (g.clone(), f.clone(), e.value().iter().cloned().collect())
            })
            .collect();
        ClusterSnapshot {
            seq,
            routes,
            shared_routes,
            retained,
            ..Default::default()
        }
    }

    /// Replace the remote indexes while preserving live local subscriptions. Install
    /// additions first so the lock-free fast-path count cannot transiently hit zero.
    pub fn apply_snapshot(&self, snap: &ClusterSnapshot) {
        let _guard = self.snapshot_gate.write();
        let mut regular = AHashMap::new();
        let mut shared = AHashMap::new();
        for (filter, nodes) in &snap.routes {
            let members = regular.entry(filter).or_insert_with(AHashSet::new);
            for node_id in nodes.iter().filter(|n| *n != &self.self_node_id) {
                members.insert(node_id);
                self.apply_entry_inner(&RlogEntry::RouteAdd {
                    filter: filter.clone(),
                    node_id: node_id.clone(),
                });
            }
        }
        for (group, filter, nodes) in &snap.shared_routes {
            let members = shared.entry((group, filter)).or_insert_with(AHashSet::new);
            for node_id in nodes.iter().filter(|n| *n != &self.self_node_id) {
                members.insert(node_id);
                self.apply_entry_inner(&RlogEntry::SharedAdd {
                    group: group.clone(),
                    filter: filter.clone(),
                    node_id: node_id.clone(),
                });
            }
        }
        let mut deleted = Vec::new();
        for (filter, nodes) in self.all_routes.read().iter() {
            let members = regular.get(filter);
            for node_id in nodes {
                if node_id != &self.self_node_id && !members.is_some_and(|m| m.contains(node_id)) {
                    deleted.push(RlogEntry::RouteDel {
                        filter: filter.clone(),
                        node_id: node_id.clone(),
                    });
                }
            }
        }
        for entry in &self.all_shared {
            let (group, filter) = entry.key();
            let members = shared.get(&(group, filter));
            for node_id in entry.value() {
                if node_id != &self.self_node_id && !members.is_some_and(|m| m.contains(node_id)) {
                    deleted.push(RlogEntry::SharedDel {
                        group: group.clone(),
                        filter: filter.clone(),
                        node_id: node_id.clone(),
                    });
                }
            }
        }
        for entry in deleted {
            self.apply_entry_inner(&entry);
        }
    }

    /// Clear all remote routes while retaining local routes (used on `leave()`).
    pub fn clear_remote_routes(&self) {
        self.apply_snapshot(&ClusterSnapshot::default());
        self.shared_sticky.clear();
    }

    /// Apply a single replicated [`RlogEntry`] to the local route mirror.
    pub fn apply_entry(&self, entry: &RlogEntry) {
        let _guard = self.snapshot_gate.read();
        self.apply_entry_inner(entry);
    }

    fn apply_entry_inner(&self, entry: &RlogEntry) {
        match entry {
            RlogEntry::RouteAdd { filter, node_id } => {
                let mut routes = self.all_routes.write();
                if !routes
                    .entry(filter.clone())
                    .or_default()
                    .insert(node_id.clone())
                {
                    return;
                }
                self.total_route_entries.fetch_add(1, Ordering::Relaxed);
                drop(routes);
                if node_id != &self.self_node_id {
                    self.insert_remote_regular(filter, node_id);
                }
            }
            RlogEntry::RouteDel { filter, node_id } => self.apply_route_del(filter, node_id),
            RlogEntry::SharedAdd {
                group,
                filter,
                node_id,
            } => {
                let inserted = self
                    .all_shared
                    .entry((group.clone(), filter.clone()))
                    .or_default()
                    .insert(node_id.clone());
                if inserted && node_id != &self.self_node_id {
                    self.insert_remote_shared(group, filter, node_id);
                }
            }
            RlogEntry::SharedDel {
                group,
                filter,
                node_id,
            } => self.apply_shared_del(group, filter, node_id),
            RlogEntry::PurgeNode(dead_node) => self.purge_node(dead_node),
            _ => {}
        }
    }

    /// Number of regular (filter, node) pairs, including local routes.
    pub fn len(&self) -> usize {
        self.total_route_entries.load(Ordering::Relaxed)
    }

    /// Whether there are no regular routes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// List all cluster routes in filter and node ID order.
    pub fn list_routes(&self) -> Vec<(String, String)> {
        self.list_routes_page(0, usize::MAX).0
    }

    /// Return a page in the same order as [Self::list_routes] and the total route count.
    pub fn list_routes_page(&self, offset: usize, limit: usize) -> (Vec<(String, String)>, usize) {
        let routes = self.all_routes.read();
        let total = self.len();
        let page = routes
            .iter()
            .flat_map(|(filter, nodes)| nodes.iter().map(move |node| (filter, node)))
            .skip(offset)
            .take(limit)
            .map(|(filter, node)| (filter.clone(), node.clone()))
            .collect();
        (page, total)
    }

    /// Match a published topic against remote nodes (fast-path zero-alloc when no remote routes).
    #[inline]
    pub fn match_remote(&self, topic: &str) -> Option<RemoteRouteMatch> {
        if self.remote_route_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let _guard = self.snapshot_gate.read();
        let has_wild = self.remote_wildcard_count.load(Ordering::Acquire) > 0;
        let has_shared_exact = self.remote_shared_exact_count.load(Ordering::Acquire) > 0;

        if !has_wild && !has_shared_exact {
            let nodes = self.remote_exact.get(topic)?;
            if nodes.is_empty() {
                return None;
            }
            return Some(RemoteRouteMatch {
                target_nodes: nodes.clone(),
                shared_groups: Vec::new(),
            });
        }
        self.match_remote_full(topic)
    }

    /// Merge the local router's matches with the remote node sets before selection.
    pub(crate) fn match_with_local_shared(
        &self,
        topic: &str,
        local: Vec<(String, String)>,
    ) -> RemoteRouteMatch {
        let mut matched = self.match_remote(topic).unwrap_or_default();
        if local.is_empty() {
            return matched;
        }
        let mut groups: AHashMap<_, _> = matched
            .shared_groups
            .into_iter()
            .map(|(g, f, nodes)| ((g, f), nodes))
            .collect();
        for key in local {
            groups
                .entry(key)
                .or_default()
                .push(self.self_node_id.clone());
        }
        matched.shared_groups = groups
            .into_iter()
            .map(|((g, f), nodes)| (g, f, nodes))
            .collect();
        matched
    }

    /// Pick one remote node round-robin from a shared subscription candidate list.
    #[inline]
    pub fn pick_shared_node<'a>(&self, nodes: &'a [String]) -> Option<&'a str> {
        if nodes.is_empty() {
            return None;
        }
        let idx = self.shared_rr_cursor.fetch_add(1, Ordering::Relaxed) % nodes.len();
        Some(nodes[idx].as_str())
    }

    /// Pick a target node for shared-subscription forwarding according to `strategy`.
    ///
    /// For remote-only lists, returns `None` when `Local` prefers a local member
    /// (meaning local dispatch handles the message and no remote forward should occur), or when
    /// `nodes` is empty.
    pub fn pick_shared_node_with_strategy(
        &self,
        strategy: SharedDispatchStrategy,
        group: &str,
        filter: &str,
        topic: &str,
        sender_client_id: Option<&str>,
        nodes: &[String],
    ) -> Option<String> {
        if nodes.is_empty() {
            return None;
        }
        let mut sorted: Vec<&str> = nodes.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        sorted.dedup();

        match strategy {
            SharedDispatchStrategy::RoundRobin => Some(self.pick_rr(&sorted)),
            SharedDispatchStrategy::RoundRobinPerGroup => {
                let key = (group.to_string(), filter.to_string());
                let idx = self
                    .shared_group_cursors
                    .entry(key)
                    .or_insert_with(|| AtomicUsize::new(0))
                    .fetch_add(1, Ordering::Relaxed)
                    % sorted.len();
                Some(sorted[idx].to_string())
            }
            SharedDispatchStrategy::Local => {
                if sorted.binary_search(&self.self_node_id.as_str()).is_ok() {
                    return Some(self.self_node_id.clone());
                }
                if self.has_local_shared_member(group, filter) {
                    return None;
                }
                Some(self.pick_rr(&sorted))
            }
            SharedDispatchStrategy::Random => {
                let r = self.next_rand_u64() as usize;
                Some(sorted[r % sorted.len()].to_string())
            }
            SharedDispatchStrategy::Sticky => {
                self.pick_sticky(group, filter, sender_client_id, &sorted)
            }
            SharedDispatchStrategy::HashClientId => {
                let key = sender_client_id.unwrap_or(topic);
                let h = fnv1a_hash(key.as_bytes()) as usize;
                Some(sorted[h % sorted.len()].to_string())
            }
            SharedDispatchStrategy::HashTopic => {
                let h = fnv1a_hash(topic.as_bytes()) as usize;
                Some(sorted[h % sorted.len()].to_string())
            }
        }
    }

    fn match_remote_full(&self, topic: &str) -> Option<RemoteRouteMatch> {
        let has_wild = self.remote_wildcard_count.load(Ordering::Acquire) > 0;
        let has_shared_exact = self.remote_shared_exact_count.load(Ordering::Acquire) > 0;
        let mut node_set: AHashSet<String> = AHashSet::new();
        let mut shared_map: AHashMap<(String, String), AHashSet<String>> = AHashMap::new();

        if let Some(nodes) = self.remote_exact.get(topic) {
            node_set.extend(nodes.iter().cloned());
        }
        if has_shared_exact {
            if let Some(groups) = self.remote_exact_shared.get(topic) {
                for (grp, nodes) in groups.iter() {
                    let entry = shared_map
                        .entry((grp.clone(), topic.to_string()))
                        .or_default();
                    entry.extend(nodes.iter().cloned());
                }
            }
        }
        if has_wild {
            let trie = self.remote_trie.read();
            let starts_with_dollar = topic.starts_with('$');
            let levels: Vec<&str> = topic.split('/').collect();
            match_remote_trie(
                &trie,
                &levels,
                0,
                starts_with_dollar,
                &mut node_set,
                &mut shared_map,
            );
        }

        if node_set.is_empty() && shared_map.is_empty() {
            return None;
        }
        let shared_groups = shared_map
            .into_iter()
            .map(|((g, f), s)| {
                let mut v: Vec<String> = s.into_iter().collect();
                v.sort();
                (g, f, v)
            })
            .collect();
        Some(RemoteRouteMatch {
            target_nodes: node_set.into_iter().collect(),
            shared_groups,
        })
    }

    fn pick_rr(&self, sorted: &[&str]) -> String {
        let idx = self.shared_rr_cursor.fetch_add(1, Ordering::Relaxed) % sorted.len();
        sorted[idx].to_string()
    }

    fn pick_sticky(
        &self,
        group: &str,
        filter: &str,
        sender_client_id: Option<&str>,
        sorted: &[&str],
    ) -> Option<String> {
        let sender_key = sender_client_id.unwrap_or("").to_string();
        let sticky_key = (group.to_string(), filter.to_string(), sender_key);
        if let Some(existing) = self.shared_sticky.get(&sticky_key) {
            if sorted.binary_search(&existing.as_str()).is_ok() {
                return Some(existing.clone());
            }
        }
        let chosen = self.pick_rr(sorted);
        if self.shared_sticky.len() < MAX_STICKY_CACHE_ENTRIES {
            self.shared_sticky.insert(sticky_key, chosen.clone());
        }
        Some(chosen)
    }

    fn apply_route_del(&self, filter: &str, node_id: &str) {
        let mut routes = self.all_routes.write();
        let Some(nodes) = routes.get_mut(filter) else {
            return;
        };
        if !nodes.remove(node_id) {
            return;
        }
        self.total_route_entries.fetch_sub(1, Ordering::Relaxed);
        if nodes.is_empty() {
            routes.remove(filter);
        }
        drop(routes);
        if node_id != self.self_node_id {
            self.remove_remote_regular(filter, node_id);
        }
    }

    fn apply_shared_del(&self, group: &str, filter: &str, node_id: &str) {
        let key = (group.to_string(), filter.to_string());
        let mut remove_key = false;
        let mut removed = false;
        if let Some(mut set) = self.all_shared.get_mut(&key) {
            removed = set.remove(node_id);
            remove_key = set.is_empty();
        }
        if remove_key
            && self
                .all_shared
                .remove_if(&key, |_, v| v.is_empty())
                .is_some()
        {
            self.shared_group_cursors.remove(&key);
        }
        if removed && node_id != self.self_node_id {
            self.remove_remote_shared(group, filter, node_id);
        }
    }

    fn purge_node(&self, dead_node: &str) {
        let filters: Vec<String> = self
            .all_routes
            .read()
            .iter()
            .filter(|(_, nodes)| nodes.contains(dead_node))
            .map(|(filter, _)| filter.clone())
            .collect();
        for f in filters {
            self.apply_route_del(&f, dead_node);
        }
        let shared_keys: Vec<(String, String)> = self
            .all_shared
            .iter()
            .filter(|e| e.value().contains(dead_node))
            .map(|e| e.key().clone())
            .collect();
        for (g, f) in shared_keys {
            self.apply_shared_del(&g, &f, dead_node);
        }
        self.shared_sticky.retain(|_, v| v != dead_node);
    }

    fn next_rand_u64(&self) -> u64 {
        loop {
            let cur = self.prng_state.load(Ordering::Relaxed);
            let mut x = if cur == 0 { 0x517c_c1b7_2722_0a95 } else { cur };
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if self
                .prng_state
                .compare_exchange_weak(cur, x, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return x;
            }
        }
    }

    fn insert_remote_regular(&self, filter: &str, node_id: &str) {
        if !topic_has_wildcard(filter) {
            let mut vec = self.remote_exact.entry(filter.to_string()).or_default();
            if !vec.iter().any(|n| n == node_id) {
                vec.push(node_id.to_string());
                self.remote_route_count.fetch_add(1, Ordering::Release);
            }
            return;
        }
        let mut trie = self.remote_trie.write();
        if insert_remote_trie_regular(&mut trie, filter, node_id) {
            self.remote_wildcard_count.fetch_add(1, Ordering::Release);
            self.remote_route_count.fetch_add(1, Ordering::Release);
        }
    }

    fn remove_remote_regular(&self, filter: &str, node_id: &str) {
        if !topic_has_wildcard(filter) {
            let mut empty = false;
            let mut removed = false;
            if let Some(mut vec) = self.remote_exact.get_mut(filter) {
                if let Some(pos) = vec.iter().position(|n| n == node_id) {
                    vec.swap_remove(pos);
                    removed = true;
                }
                empty = vec.is_empty();
            }
            if empty {
                self.remote_exact.remove_if(filter, |_, v| v.is_empty());
            }
            if removed {
                self.remote_route_count.fetch_sub(1, Ordering::Release);
            }
            return;
        }
        let mut trie = self.remote_trie.write();
        let levels: Vec<&str> = filter.split('/').collect();
        if remove_remote_trie_regular(&mut trie, &levels, 0, node_id) {
            self.remote_wildcard_count.fetch_sub(1, Ordering::Release);
            self.remote_route_count.fetch_sub(1, Ordering::Release);
        }
    }

    fn insert_remote_shared(&self, group: &str, filter: &str, node_id: &str) {
        if !topic_has_wildcard(filter) {
            let mut groups = self
                .remote_exact_shared
                .entry(filter.to_string())
                .or_default();
            let vec = groups.entry(group.to_string()).or_default();
            if !vec.iter().any(|n| n == node_id) {
                vec.push(node_id.to_string());
                self.remote_shared_exact_count
                    .fetch_add(1, Ordering::Release);
                self.remote_route_count.fetch_add(1, Ordering::Release);
            }
            return;
        }
        let mut trie = self.remote_trie.write();
        if insert_remote_trie_shared(&mut trie, filter, group, node_id) {
            self.remote_wildcard_count.fetch_add(1, Ordering::Release);
            self.remote_route_count.fetch_add(1, Ordering::Release);
        }
    }

    fn remove_remote_shared(&self, group: &str, filter: &str, node_id: &str) {
        if !topic_has_wildcard(filter) {
            let mut empty = false;
            let mut removed = false;
            if let Some(mut groups) = self.remote_exact_shared.get_mut(filter) {
                if let Some(vec) = groups.get_mut(group) {
                    if let Some(pos) = vec.iter().position(|n| n == node_id) {
                        vec.swap_remove(pos);
                        removed = true;
                    }
                    if vec.is_empty() {
                        groups.remove(group);
                    }
                }
                empty = groups.is_empty();
            }
            if empty {
                self.remote_exact_shared
                    .remove_if(filter, |_, v| v.is_empty());
            }
            if removed {
                self.remote_shared_exact_count
                    .fetch_sub(1, Ordering::Release);
                self.remote_route_count.fetch_sub(1, Ordering::Release);
            }
            return;
        }
        let mut trie = self.remote_trie.write();
        let levels: Vec<&str> = filter.split('/').collect();
        if remove_remote_trie_shared(&mut trie, &levels, 0, group, node_id) {
            self.remote_wildcard_count.fetch_sub(1, Ordering::Release);
            self.remote_route_count.fetch_sub(1, Ordering::Release);
        }
    }
}

/// Deterministic 64-bit FNV-1a hash used for topic sharding and shared-sub hashing.
#[inline]
pub fn fnv1a_hash(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}
