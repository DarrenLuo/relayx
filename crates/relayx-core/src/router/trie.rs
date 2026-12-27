//! Wildcard (`+`, `#`) topic level Trie for regular and shared MQTT subscriptions.

use super::{
    merge_regular_match, Delivery, Message, SessionId, SharedGroup, SubEntry, SubscriberSet,
};
use ahash::AHashMap;
use relayx_proto::SubOptions;
use std::sync::Arc;
use tokio::sync::mpsc;

#[derive(Default)]
pub(super) struct TrieNode {
    children: AHashMap<String, TrieNode>,
    plus_child: Option<Box<TrieNode>>,
    /// Regular subscribers terminating at this node (e.g., `a/+/c` or `a/+`).
    terminal_subs: SubscriberSet,
    /// Regular `#` wildcard subscribers anchored at this node.
    hash_subs: SubscriberSet,
    /// Shared subscription groups terminating at this node.
    terminal_shared: AHashMap<String, SharedGroup>,
    /// Shared `#` wildcard subscription groups anchored at this node.
    hash_shared: AHashMap<String, SharedGroup>,
}

impl TrieNode {
    fn is_empty(&self) -> bool {
        self.children.is_empty()
            && self.plus_child.is_none()
            && self.terminal_subs.is_empty()
            && self.hash_subs.is_empty()
            && self.terminal_shared.is_empty()
            && self.hash_shared.is_empty()
    }
}

pub(super) struct TrieMatchCtx<'a> {
    pub(super) levels: &'a [&'a str],
    pub(super) starts_with_dollar: bool,
    pub(super) msg: &'a Arc<Message>,
    pub(super) dedup: &'a mut AHashMap<SessionId, (SubOptions, mpsc::Sender<Delivery>)>,
    pub(super) delivered: &'a mut usize,
    pub(super) dropped: &'a mut usize,
}

pub(super) fn insert_trie_regular(root: &mut TrieNode, filter: &str, entry: SubEntry) -> bool {
    let mut node = root;
    for level in filter.split('/') {
        if level == "#" {
            return node.hash_subs.insert(entry);
        } else if level == "+" {
            node = node
                .plus_child
                .get_or_insert_with(|| Box::new(TrieNode::default()));
        } else {
            node = node.children.entry(level.to_string()).or_default();
        }
    }
    node.terminal_subs.insert(entry)
}

pub(super) fn insert_trie_shared(
    root: &mut TrieNode,
    filter: &str,
    group: &str,
    entry: SubEntry,
) -> bool {
    let mut node = root;
    for level in filter.split('/') {
        if level == "#" {
            let grp = node
                .hash_shared
                .entry(group.to_string())
                .or_insert_with(|| SharedGroup::new(filter));
            return grp.subs.insert(entry);
        } else if level == "+" {
            node = node
                .plus_child
                .get_or_insert_with(|| Box::new(TrieNode::default()));
        } else {
            node = node.children.entry(level.to_string()).or_default();
        }
    }
    let grp = node
        .terminal_shared
        .entry(group.to_string())
        .or_insert_with(|| SharedGroup::new(filter));
    grp.subs.insert(entry)
}

pub(super) fn remove_trie_regular(
    root: &mut TrieNode,
    filter: &str,
    session_id: SessionId,
) -> bool {
    let levels: Vec<&str> = filter.split('/').collect();
    remove_trie_regular_rec(root, &levels, 0, session_id)
}

fn remove_trie_regular_rec(
    node: &mut TrieNode,
    levels: &[&str],
    idx: usize,
    session_id: SessionId,
) -> bool {
    if idx == levels.len() {
        return node.terminal_subs.remove(session_id);
    }
    let level = levels[idx];
    if level == "#" {
        node.hash_subs.remove(session_id)
    } else if level == "+" {
        let removed = node
            .plus_child
            .as_deref_mut()
            .is_some_and(|c| remove_trie_regular_rec(c, levels, idx + 1, session_id));
        if node.plus_child.as_deref().is_some_and(TrieNode::is_empty) {
            node.plus_child = None;
        }
        removed
    } else {
        let removed = node
            .children
            .get_mut(level)
            .is_some_and(|c| remove_trie_regular_rec(c, levels, idx + 1, session_id));
        if node.children.get(level).is_some_and(TrieNode::is_empty) {
            node.children.remove(level);
        }
        removed
    }
}

pub(super) fn remove_trie_shared(
    root: &mut TrieNode,
    filter: &str,
    group: &str,
    session_id: SessionId,
) -> bool {
    let levels: Vec<&str> = filter.split('/').collect();
    remove_trie_shared_rec(root, &levels, 0, group, session_id)
}

fn remove_trie_shared_rec(
    node: &mut TrieNode,
    levels: &[&str],
    idx: usize,
    group: &str,
    session_id: SessionId,
) -> bool {
    if idx == levels.len() {
        return remove_from_shared_map(&mut node.terminal_shared, group, session_id);
    }
    let level = levels[idx];
    if level == "#" {
        remove_from_shared_map(&mut node.hash_shared, group, session_id)
    } else if level == "+" {
        let removed = node
            .plus_child
            .as_deref_mut()
            .is_some_and(|c| remove_trie_shared_rec(c, levels, idx + 1, group, session_id));
        if node.plus_child.as_deref().is_some_and(TrieNode::is_empty) {
            node.plus_child = None;
        }
        removed
    } else {
        let removed = node
            .children
            .get_mut(level)
            .is_some_and(|c| remove_trie_shared_rec(c, levels, idx + 1, group, session_id));
        if node.children.get(level).is_some_and(TrieNode::is_empty) {
            node.children.remove(level);
        }
        removed
    }
}

fn remove_from_shared_map(
    map: &mut AHashMap<String, SharedGroup>,
    group: &str,
    session_id: SessionId,
) -> bool {
    let mut removed = false;
    if let Some(grp) = map.get_mut(group) {
        removed = grp.subs.remove(session_id);
        if grp.subs.is_empty() {
            map.remove(group);
        }
    }
    removed
}

pub(super) fn dispatch_trie_shared(
    root: &TrieNode,
    group: &str,
    filter: &str,
    msg: &Arc<Message>,
) -> (usize, usize) {
    let mut node = root;
    for level in filter.split('/') {
        if level == "#" {
            return node
                .hash_shared
                .get(group)
                .map(|grp| grp.dispatch_one(msg))
                .unwrap_or((0, 0));
        } else if level == "+" {
            let Some(child) = node.plus_child.as_deref() else {
                return (0, 0);
            };
            node = child;
        } else {
            let Some(child) = node.children.get(level) else {
                return (0, 0);
            };
            node = child;
        }
    }
    node.terminal_shared
        .get(group)
        .map(|grp| grp.dispatch_one(msg))
        .unwrap_or((0, 0))
}

pub(super) fn match_trie(node: &TrieNode, depth: usize, ctx: &mut TrieMatchCtx<'_>) {
    // [MQTT-4.7.2-1]: Do not match leading '#' or '+' against topics beginning with '$'.
    let allow_wildcard_here = !(depth == 0 && ctx.starts_with_dollar);

    if allow_wildcard_here {
        for entry in &node.hash_subs.entries {
            merge_regular_match(ctx.dedup, entry, ctx.msg.sender_session_id);
        }
        for group in node.hash_shared.values() {
            let (ok, drop_n) = group.dispatch_one(ctx.msg);
            *ctx.delivered += ok;
            *ctx.dropped += drop_n;
        }
    }

    if depth == ctx.levels.len() {
        for entry in &node.terminal_subs.entries {
            merge_regular_match(ctx.dedup, entry, ctx.msg.sender_session_id);
        }
        for group in node.terminal_shared.values() {
            let (ok, drop_n) = group.dispatch_one(ctx.msg);
            *ctx.delivered += ok;
            *ctx.dropped += drop_n;
        }
        return;
    }

    if let Some(child) = node.children.get(ctx.levels[depth]) {
        match_trie(child, depth + 1, ctx);
    }
    if allow_wildcard_here {
        if let Some(plus_child) = node.plus_child.as_deref() {
            match_trie(plus_child, depth + 1, ctx);
        }
    }
}

pub(super) fn match_trie_regular_only(
    node: &TrieNode,
    levels: &[&str],
    depth: usize,
    starts_with_dollar: bool,
    msg: &Arc<Message>,
    dedup: &mut AHashMap<SessionId, (SubOptions, mpsc::Sender<Delivery>)>,
) {
    visit_matches(node, levels, depth, starts_with_dollar, &mut |subs, _| {
        for entry in &subs.entries {
            merge_regular_match(dedup, entry, msg.sender_session_id);
        }
    });
}

pub(super) fn visit_matches(
    node: &TrieNode,
    levels: &[&str],
    depth: usize,
    starts_with_dollar: bool,
    visit: &mut impl FnMut(&SubscriberSet, &AHashMap<String, SharedGroup>),
) {
    let allow_wildcard_here = !(depth == 0 && starts_with_dollar);
    if allow_wildcard_here {
        visit(&node.hash_subs, &node.hash_shared);
    }
    if depth == levels.len() {
        visit(&node.terminal_subs, &node.terminal_shared);
        return;
    }
    if let Some(child) = node.children.get(levels[depth]) {
        visit_matches(child, levels, depth + 1, starts_with_dollar, visit);
    }
    if allow_wildcard_here {
        if let Some(plus_child) = node.plus_child.as_deref() {
            visit_matches(plus_child, levels, depth + 1, starts_with_dollar, visit);
        }
    }
}
