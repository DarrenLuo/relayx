//! Immutable snapshots. The trie uses arena offsets so deeply nested MQTT
//! filters neither recurse during matching nor overflow the stack on drop.
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Default)]
struct Node {
    literal: HashMap<String, usize>,
    plus: Option<usize>,
    hash: Vec<usize>,
    terminal: Vec<usize>,
}

#[derive(Default)]
pub(crate) struct TopicIndex {
    exact: HashMap<String, Vec<usize>>,
    nodes: Vec<Node>,
}

impl TopicIndex {
    pub(crate) fn insert(&mut self, filter: &str, id: usize) {
        if !filter.contains(['+', '#']) {
            self.exact.entry(filter.into()).or_default().push(id);
            return;
        }
        if self.nodes.is_empty() {
            self.nodes.push(Node::default());
        }
        let mut node = 0;
        let mut levels = filter.split('/').peekable();
        while let Some(level) = levels.next() {
            if level == "#" {
                if levels.peek().is_none() {
                    self.nodes[node].hash.push(id);
                }
                return;
            }
            let next = self.nodes.len();
            let branch = &mut self.nodes[node];
            node = if level == "+" {
                *branch.plus.get_or_insert(next)
            } else {
                *branch.literal.entry(level.into()).or_insert(next)
            };
            if node == next {
                self.nodes.push(Node::default());
            }
        }
        self.nodes[node].terminal.push(id);
    }

    pub(crate) fn matches_any(&self, topic: &str) -> bool {
        self.visit(topic, |ids| !ids.is_empty())
    }

    pub(crate) fn collect_matches(&self, topic: &str, out: &mut Vec<usize>) {
        out.clear();
        self.visit(topic, |ids| {
            out.extend_from_slice(ids);
            false
        });
        out.sort_unstable();
        out.dedup();
    }

    fn visit(&self, topic: &str, mut visit: impl FnMut(&[usize]) -> bool) -> bool {
        if let Some(ids) = self.exact.get(topic) {
            if visit(ids) {
                return true;
            }
        }
        if self.nodes.is_empty() {
            return false;
        }
        let mut pending = Vec::new();
        let mut cursor = Some((0, topic.split('/')));
        while let Some((id, mut levels)) = cursor {
            let node = &self.nodes[id];
            let system_root = id == 0 && topic.starts_with('$');
            // A trailing /# also matches its parent, even with no more levels.
            if !system_root && visit(&node.hash) {
                return true;
            }
            if let Some(level) = levels.next() {
                let literal = node.literal.get(level).copied();
                let plus = if system_root { None } else { node.plus };
                if let (Some(_), Some(next)) = (literal, plus) {
                    pending.push((next, levels.clone()));
                }
                cursor = literal.or(plus).map(|next| (next, levels));
            } else {
                if visit(&node.terminal) {
                    return true;
                }
                cursor = None;
            }
            if cursor.is_none() {
                cursor = pending.pop();
            }
        }
        false
    }
}

pub(crate) struct OrderedIndex<T> {
    pub(crate) rules: Vec<Arc<T>>,
    pub(crate) topics: TopicIndex,
}

impl<T> Default for OrderedIndex<T> {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            topics: TopicIndex::default(),
        }
    }
}

impl<T> OrderedIndex<T> {
    pub(crate) fn build(rules: Vec<Arc<T>>, filters: impl Fn(&T) -> &[String]) -> Self {
        let mut topics = TopicIndex::default();
        for (id, rule) in rules.iter().enumerate() {
            for filter in filters(rule) {
                topics.insert(filter, id);
            }
        }
        Self { rules, topics }
    }

    pub(crate) fn matches_any(&self, topic: &str) -> bool {
        self.topics.matches_any(topic)
    }
}
