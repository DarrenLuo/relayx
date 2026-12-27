//! Wildcard remote-route Trie backing [`super::ClusterRouteTable`].

use ahash::{AHashMap, AHashSet};

#[derive(Default)]
pub(super) struct RemoteTrieNode {
    children: AHashMap<String, RemoteTrieNode>,
    plus_child: Option<Box<RemoteTrieNode>>,
    terminal_nodes: AHashSet<String>,
    hash_nodes: AHashSet<String>,
    terminal_shared: AHashMap<String, (String, AHashSet<String>)>,
    hash_shared: AHashMap<String, (String, AHashSet<String>)>,
}

impl RemoteTrieNode {
    fn is_empty(&self) -> bool {
        self.children.is_empty()
            && self.plus_child.is_none()
            && self.terminal_nodes.is_empty()
            && self.hash_nodes.is_empty()
            && self.terminal_shared.is_empty()
            && self.hash_shared.is_empty()
    }
}

pub(super) fn insert_remote_trie_regular(
    root: &mut RemoteTrieNode,
    filter: &str,
    node_id: &str,
) -> bool {
    let mut node = root;
    for level in filter.split('/') {
        if level == "#" {
            return node.hash_nodes.insert(node_id.to_string());
        } else if level == "+" {
            node = node
                .plus_child
                .get_or_insert_with(|| Box::new(RemoteTrieNode::default()));
        } else {
            node = node.children.entry(level.to_string()).or_default();
        }
    }
    node.terminal_nodes.insert(node_id.to_string())
}

pub(super) fn insert_remote_trie_shared(
    root: &mut RemoteTrieNode,
    filter: &str,
    group: &str,
    node_id: &str,
) -> bool {
    let mut node = root;
    for level in filter.split('/') {
        if level == "#" {
            let (_, set) = node
                .hash_shared
                .entry(group.to_string())
                .or_insert_with(|| (filter.to_string(), AHashSet::new()));
            return set.insert(node_id.to_string());
        } else if level == "+" {
            node = node
                .plus_child
                .get_or_insert_with(|| Box::new(RemoteTrieNode::default()));
        } else {
            node = node.children.entry(level.to_string()).or_default();
        }
    }
    let (_, set) = node
        .terminal_shared
        .entry(group.to_string())
        .or_insert_with(|| (filter.to_string(), AHashSet::new()));
    set.insert(node_id.to_string())
}

pub(super) fn remove_remote_trie_regular(
    node: &mut RemoteTrieNode,
    levels: &[&str],
    idx: usize,
    node_id: &str,
) -> bool {
    if idx == levels.len() {
        return node.terminal_nodes.remove(node_id);
    }
    let level = levels[idx];
    if level == "#" {
        node.hash_nodes.remove(node_id)
    } else if level == "+" {
        let removed = node
            .plus_child
            .as_deref_mut()
            .is_some_and(|c| remove_remote_trie_regular(c, levels, idx + 1, node_id));
        if node
            .plus_child
            .as_deref()
            .is_some_and(RemoteTrieNode::is_empty)
        {
            node.plus_child = None;
        }
        removed
    } else {
        let removed = node
            .children
            .get_mut(level)
            .is_some_and(|c| remove_remote_trie_regular(c, levels, idx + 1, node_id));
        if node
            .children
            .get(level)
            .is_some_and(RemoteTrieNode::is_empty)
        {
            node.children.remove(level);
        }
        removed
    }
}

pub(super) fn remove_remote_trie_shared(
    node: &mut RemoteTrieNode,
    levels: &[&str],
    idx: usize,
    group: &str,
    node_id: &str,
) -> bool {
    if idx == levels.len() {
        return remove_shared_from_map(&mut node.terminal_shared, group, node_id);
    }
    let level = levels[idx];
    if level == "#" {
        remove_shared_from_map(&mut node.hash_shared, group, node_id)
    } else if level == "+" {
        let removed = node
            .plus_child
            .as_deref_mut()
            .is_some_and(|c| remove_remote_trie_shared(c, levels, idx + 1, group, node_id));
        if node
            .plus_child
            .as_deref()
            .is_some_and(RemoteTrieNode::is_empty)
        {
            node.plus_child = None;
        }
        removed
    } else {
        let removed = node
            .children
            .get_mut(level)
            .is_some_and(|c| remove_remote_trie_shared(c, levels, idx + 1, group, node_id));
        if node
            .children
            .get(level)
            .is_some_and(RemoteTrieNode::is_empty)
        {
            node.children.remove(level);
        }
        removed
    }
}

fn remove_shared_from_map(
    map: &mut AHashMap<String, (String, AHashSet<String>)>,
    group: &str,
    node_id: &str,
) -> bool {
    let mut removed = false;
    if let Some((_, set)) = map.get_mut(group) {
        removed = set.remove(node_id);
        if set.is_empty() {
            map.remove(group);
        }
    }
    removed
}

pub(super) fn match_remote_trie(
    node: &RemoteTrieNode,
    levels: &[&str],
    depth: usize,
    starts_with_dollar: bool,
    out_nodes: &mut AHashSet<String>,
    out_shared: &mut AHashMap<(String, String), AHashSet<String>>,
) {
    let allow_wild = !(depth == 0 && starts_with_dollar);
    if allow_wild {
        collect_nodes(&node.hash_nodes, &node.hash_shared, out_nodes, out_shared);
    }

    if depth == levels.len() {
        collect_nodes(
            &node.terminal_nodes,
            &node.terminal_shared,
            out_nodes,
            out_shared,
        );
        return;
    }

    if let Some(child) = node.children.get(levels[depth]) {
        match_remote_trie(
            child,
            levels,
            depth + 1,
            starts_with_dollar,
            out_nodes,
            out_shared,
        );
    }
    if allow_wild {
        if let Some(plus) = node.plus_child.as_deref() {
            match_remote_trie(
                plus,
                levels,
                depth + 1,
                starts_with_dollar,
                out_nodes,
                out_shared,
            );
        }
    }
}

fn collect_nodes(
    nodes: &AHashSet<String>,
    shared: &AHashMap<String, (String, AHashSet<String>)>,
    out_nodes: &mut AHashSet<String>,
    out_shared: &mut AHashMap<(String, String), AHashSet<String>>,
) {
    for n in nodes {
        out_nodes.insert(n.clone());
    }
    for (grp, (filter, members)) in shared {
        let entry = out_shared.entry((grp.clone(), filter.clone())).or_default();
        for n in members {
            entry.insert(n.clone());
        }
    }
}
