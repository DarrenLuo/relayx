//! Internal generic ordered chain store and atomic per-source metrics backing [`super::AuthnChain`]
//! and [`super::AuthzChain`].

use super::{
    AuthnSource, AuthzSource, ChainError, Position, SourceDecision, SourceMetricsSnapshot,
};
use parking_lot::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Default)]
struct AtomicSourceMetrics {
    matched: AtomicU64,
    allow: AtomicU64,
    deny: AtomicU64,
    nomatch: AtomicU64,
    failed: AtomicU64,
}

impl AtomicSourceMetrics {
    fn record(&self, decision: SourceDecision) {
        match decision {
            SourceDecision::Allow => {
                self.matched.fetch_add(1, Ordering::Relaxed);
                self.allow.fetch_add(1, Ordering::Relaxed);
            }
            SourceDecision::Deny => {
                self.matched.fetch_add(1, Ordering::Relaxed);
                self.deny.fetch_add(1, Ordering::Relaxed);
            }
            SourceDecision::Nomatch => {
                self.nomatch.fetch_add(1, Ordering::Relaxed);
            }
            SourceDecision::Failed => {
                self.failed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self) -> SourceMetricsSnapshot {
        SourceMetricsSnapshot {
            matched: self.matched.load(Ordering::Relaxed),
            allow: self.allow.load(Ordering::Relaxed),
            deny: self.deny.load(Ordering::Relaxed),
            nomatch: self.nomatch.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
        }
    }
}

pub(super) trait ChainItem: Clone {
    fn id(&self) -> &str;
    fn is_enabled(&self) -> bool;
    fn is_grpc_plugin(&self) -> bool;
    fn set_enabled(&mut self, enable: bool);
    fn set_config(&mut self, config: serde_json::Value);
    fn normalize_id(&mut self) -> Result<(), ChainError>;
}

impl ChainItem for AuthnSource {
    fn id(&self) -> &str {
        &self.id
    }
    fn is_enabled(&self) -> bool {
        self.enable
    }
    fn is_grpc_plugin(&self) -> bool {
        AuthnSource::is_grpc_plugin(self)
    }
    fn set_enabled(&mut self, enable: bool) {
        self.enable = enable;
    }
    fn set_config(&mut self, config: serde_json::Value) {
        self.config = config;
    }
    fn normalize_id(&mut self) -> Result<(), ChainError> {
        self.id = self.id.trim().to_string();
        if self.id.is_empty() {
            if !self.mechanism.is_empty() && !self.backend.is_empty() {
                self.id = format!("{}:{}", self.mechanism, self.backend);
            } else {
                return Err(ChainError::InvalidSource("source id is required".into()));
            }
        }
        Ok(())
    }
}

impl ChainItem for AuthzSource {
    fn id(&self) -> &str {
        &self.id
    }
    fn is_enabled(&self) -> bool {
        self.enable
    }
    fn is_grpc_plugin(&self) -> bool {
        AuthzSource::is_grpc_plugin(self)
    }
    fn set_enabled(&mut self, enable: bool) {
        self.enable = enable;
    }
    fn set_config(&mut self, config: serde_json::Value) {
        self.config = config;
    }
    fn normalize_id(&mut self) -> Result<(), ChainError> {
        self.id = self.id.trim().to_string();
        if self.id.is_empty() {
            if !self.kind.is_empty() {
                self.id = self.kind.clone();
            } else {
                return Err(ChainError::InvalidSource("source id is required".into()));
            }
        }
        Ok(())
    }
}

struct ChainEntry<S> {
    source: S,
    metrics: Arc<AtomicSourceMetrics>,
}

pub(super) struct OrderedChain<S> {
    entries: RwLock<Vec<ChainEntry<S>>>,
    has_enabled_grpc_plugin: AtomicBool,
}

impl<S: ChainItem> OrderedChain<S> {
    pub(super) fn new() -> Self {
        Self {
            entries: RwLock::new(Vec::new()),
            has_enabled_grpc_plugin: AtomicBool::new(false),
        }
    }

    pub(super) fn from_sources(sources: Vec<S>) -> Self {
        let has_grpc = sources.iter().any(|s| s.is_enabled() && s.is_grpc_plugin());
        let entries = sources
            .into_iter()
            .map(|source| ChainEntry {
                source,
                metrics: Arc::new(AtomicSourceMetrics::default()),
            })
            .collect();
        Self {
            entries: RwLock::new(entries),
            has_enabled_grpc_plugin: AtomicBool::new(has_grpc),
        }
    }

    fn refresh_flags(&self, guard: &[ChainEntry<S>]) {
        let has_grpc = guard
            .iter()
            .any(|e| e.source.is_enabled() && e.source.is_grpc_plugin());
        self.has_enabled_grpc_plugin
            .store(has_grpc, Ordering::Release);
    }

    #[inline]
    pub(super) fn has_enabled_grpc_plugin(&self) -> bool {
        self.has_enabled_grpc_plugin.load(Ordering::Acquire)
    }

    pub(super) fn len(&self) -> usize {
        self.entries.read().len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.entries.read().is_empty()
    }

    pub(super) fn list(&self) -> Vec<(S, usize, SourceMetricsSnapshot)> {
        self.entries
            .read()
            .iter()
            .enumerate()
            .map(|(pos, e)| (e.source.clone(), pos, e.metrics.snapshot()))
            .collect()
    }

    pub(super) fn get(&self, id: &str) -> Option<(S, usize, SourceMetricsSnapshot)> {
        self.entries
            .read()
            .iter()
            .enumerate()
            .find(|(_, e)| e.source.id() == id)
            .map(|(pos, e)| (e.source.clone(), pos, e.metrics.snapshot()))
    }

    pub(super) fn add(
        &self,
        mut source: S,
    ) -> Result<(S, usize, SourceMetricsSnapshot), ChainError> {
        source.normalize_id()?;
        let mut guard = self.entries.write();
        if guard.iter().any(|e| e.source.id() == source.id()) {
            return Err(ChainError::DuplicateSource(source.id().to_string()));
        }
        let metrics = Arc::new(AtomicSourceMetrics::default());
        let snap = metrics.snapshot();
        let pos = guard.len();
        let cloned = source.clone();
        guard.push(ChainEntry { source, metrics });
        self.refresh_flags(&guard);
        Ok((cloned, pos, snap))
    }

    pub(super) fn update(
        &self,
        id: &str,
        enable: Option<bool>,
        config: Option<serde_json::Value>,
    ) -> Result<(S, usize, SourceMetricsSnapshot), ChainError> {
        let mut guard = self.entries.write();
        let Some((pos, entry)) = guard
            .iter_mut()
            .enumerate()
            .find(|(_, e)| e.source.id() == id)
        else {
            return Err(ChainError::NotFound(id.to_string()));
        };
        if let Some(en) = enable {
            entry.source.set_enabled(en);
        }
        if let Some(cfg) = config {
            entry.source.set_config(cfg);
        }
        let result = (entry.source.clone(), pos, entry.metrics.snapshot());
        self.refresh_flags(&guard);
        Ok(result)
    }

    pub(super) fn remove(&self, id: &str) -> Result<(S, usize, SourceMetricsSnapshot), ChainError> {
        let mut guard = self.entries.write();
        let Some(pos) = guard.iter().position(|e| e.source.id() == id) else {
            return Err(ChainError::NotFound(id.to_string()));
        };
        let removed = guard.remove(pos);
        self.refresh_flags(&guard);
        Ok((removed.source, pos, removed.metrics.snapshot()))
    }

    pub(super) fn move_source(&self, id: &str, position: Position) -> Result<usize, ChainError> {
        let mut guard = self.entries.write();
        let Some(cur_idx) = guard.iter().position(|e| e.source.id() == id) else {
            return Err(ChainError::NotFound(id.to_string()));
        };
        match &position {
            Position::Before(other) | Position::After(other) if other == id => {
                return Err(ChainError::InvalidPosition(
                    "cannot move a source relative to itself".to_string(),
                ));
            }
            Position::Before(other) | Position::After(other)
                if !guard.iter().any(|e| e.source.id() == other.as_str()) =>
            {
                return Err(ChainError::NotFound(other.clone()));
            }
            _ => {}
        }
        let item = guard.remove(cur_idx);
        let new_idx = match position {
            Position::Front => 0,
            Position::Rear => guard.len(),
            Position::Before(other) => guard
                .iter()
                .position(|e| e.source.id() == other.as_str())
                .unwrap_or(guard.len()),
            Position::After(other) => guard
                .iter()
                .position(|e| e.source.id() == other.as_str())
                .map_or(guard.len(), |idx| idx + 1),
        };
        guard.insert(new_idx, item);
        Ok(new_idx)
    }

    pub(super) fn is_source_enabled(&self, id: &str) -> bool {
        self.entries
            .read()
            .iter()
            .find(|e| e.source.id() == id)
            .is_none_or(|e| e.source.is_enabled())
    }

    pub(super) fn metrics(&self, id: &str) -> Option<SourceMetricsSnapshot> {
        self.entries
            .read()
            .iter()
            .find(|e| e.source.id() == id)
            .map(|e| e.metrics.snapshot())
    }

    pub(super) fn record_outcome(&self, id: &str, decision: SourceDecision) {
        let metrics = self
            .entries
            .read()
            .iter()
            .find(|e| e.source.id() == id)
            .map(|e| Arc::clone(&e.metrics));
        if let Some(m) = metrics {
            m.record(decision);
        }
    }

    pub(super) fn ordered_enabled_ids(&self) -> Vec<String> {
        self.entries
            .read()
            .iter()
            .filter(|e| e.source.is_enabled())
            .map(|e| e.source.id().to_string())
            .collect()
    }

    pub(super) fn ordered_enabled_sources(&self) -> Vec<S> {
        self.entries
            .read()
            .iter()
            .filter(|e| e.source.is_enabled())
            .map(|e| e.source.clone())
            .collect()
    }
}
