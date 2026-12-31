//! Wildcard (`+`, `#`) topic level Trie for regular and shared MQTT subscriptions.

use super::{
    merge_regular_match, Message, RegularMatches, SessionId, SharedGroup, SubEntry, SubscriberSet,
};
use ahash::AHashMap;
use std::sync::Arc;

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
    fn has_subscribers(&self) -> bool {
        !self.terminal_subs.is_empty()
            || !self.hash_subs.is_empty()
            || !self.terminal_shared.is_empty()
            || !self.hash_shared.is_empty()
    }

    fn child_mut(&mut self, level: &str) -> Option<&mut Self> {
        if level == "+" {
            self.plus_child.as_deref_mut()
        } else {
            self.children.get_mut(level)
        }
    }

    fn take_children(&mut self, stack: &mut Vec<Self>) {
        if let Some(plus) = self.plus_child.take() {
            stack.push(*plus);
        }
        stack.extend(self.children.drain().map(|(_, child)| child));
    }
}

impl Drop for TrieNode {
    fn drop(&mut self) {
        let mut stack = Vec::new();
        self.take_children(&mut stack);
        while let Some(mut node) = stack.pop() {
            node.take_children(&mut stack);
        }
    }
}

pub(super) struct TrieMatchCtx<'a> {
    pub(super) levels: &'a [&'a str],
    pub(super) starts_with_dollar: bool,
    pub(super) msg: &'a Arc<Message>,
    pub(super) dedup: &'a mut RegularMatches,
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
    remove_sub(root, filter, None, session_id)
}

pub(super) fn remove_trie_shared(
    root: &mut TrieNode,
    filter: &str,
    group: &str,
    session_id: SessionId,
) -> bool {
    remove_sub(root, filter, Some(group), session_id)
}

fn remove_sub(
    root: &mut TrieNode,
    filter: &str,
    group: Option<&str>,
    session_id: SessionId,
) -> bool {
    let mut node = &mut *root;
    let mut path = Vec::new();
    let mut prune_at = 0;
    let mut hash = false;
    for level in filter.split('/') {
        if level == "#" {
            hash = true;
            break;
        }
        // Only the suffix below the last branch or subscription can become empty.
        if node.has_subscribers()
            || node.children.len() + usize::from(node.plus_child.is_some()) > 1
        {
            prune_at = path.len();
        }
        let Some(child) = node.child_mut(level) else {
            return false;
        };
        path.push(level);
        node = child;
    }
    let removed = match (hash, group) {
        (true, None) => node.hash_subs.remove(session_id),
        (false, None) => node.terminal_subs.remove(session_id),
        (true, Some(g)) => remove_from_shared_map(&mut node.hash_shared, g, session_id),
        (false, Some(g)) => remove_from_shared_map(&mut node.terminal_shared, g, session_id),
    };
    if removed
        && !path.is_empty()
        && !node.has_subscribers()
        && node.children.is_empty()
        && node.plus_child.is_none()
    {
        let mut parent = root;
        for level in &path[..prune_at] {
            parent = parent.child_mut(level).unwrap();
        }
        match path[prune_at] {
            "+" => parent.plus_child = None,
            key => {
                parent.children.remove(key);
            }
        }
    }
    removed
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
    visit_matches(
        node,
        ctx.levels,
        depth,
        ctx.starts_with_dollar,
        &mut |subs, groups| {
            for entry in &subs.entries {
                merge_regular_match(ctx.dedup, entry, ctx.msg.sender_session_id);
            }
            for group in groups.values() {
                let (ok, drop_n) = group.dispatch_one(ctx.msg);
                *ctx.delivered += ok;
                *ctx.dropped += drop_n;
            }
        },
    );
}

pub(super) fn match_trie_regular_only(
    node: &TrieNode,
    levels: &[&str],
    depth: usize,
    starts_with_dollar: bool,
    msg: &Arc<Message>,
    dedup: &mut RegularMatches,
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
    // Follow the literal branch first and save only alternative '+' paths.
    let mut stack = Vec::new();
    let mut current = Some((node, depth));
    while let Some((node, depth)) = current {
        let wildcard = depth != 0 || !starts_with_dollar;
        if wildcard {
            visit(&node.hash_subs, &node.hash_shared);
        }
        current = if let Some(level) = levels.get(depth) {
            if wildcard {
                if let Some(plus) = node.plus_child.as_deref() {
                    stack.push((plus, depth + 1));
                }
            }
            node.children.get(*level).map(|child| (child, depth + 1))
        } else {
            visit(&node.terminal_subs, &node.terminal_shared);
            None
        }
        .or_else(|| stack.pop());
    }
}
