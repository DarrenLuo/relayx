//! Internal generic ordered chain store and atomic per-source metrics backing [`super::AuthnChain`]
//! and [`super::AuthzChain`].

use super::{
    AuthnSource, AuthzSource, ChainError, Position, SourceDecision, SourceMetricsSnapshot,
};
use parking_lot::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Default)]
pub(crate) struct AtomicSourceMetrics {
    matched: AtomicU64,
    allow: AtomicU64,
    deny: AtomicU64,
    nomatch: AtomicU64,
    failed: AtomicU64,
}

impl AtomicSourceMetrics {
    pub(crate) fn record(&self, decision: SourceDecision) {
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

#[derive(Clone)]
pub(crate) struct ChainEntry<S> {
    pub(crate) source: S,
    pub(crate) metrics: Arc<AtomicSourceMetrics>,
}

pub(crate) type ChainSnapshot<S> = Arc<[Arc<ChainEntry<S>>]>;

pub(super) struct OrderedChain<S> {
    entries: RwLock<ChainSnapshot<S>>,
    has_enabled_grpc_plugin: AtomicBool,
    generation: Option<Arc<AtomicU64>>,
    external_ids: Vec<String>,
    has_enabled_external: AtomicBool,
}

impl<S: ChainItem> OrderedChain<S> {
    pub(super) fn new() -> Self {
        Self::from_sources(Vec::new())
    }

    pub(super) fn from_sources(sources: Vec<S>) -> Self {
        let has_grpc = sources.iter().any(|s| s.is_enabled() && s.is_grpc_plugin());
        let entries = sources
            .into_iter()
            .map(|source| {
                Arc::new(ChainEntry {
                    source,
                    metrics: Arc::new(AtomicSourceMetrics::default()),
                })
            })
            .collect();
        Self {
            entries: RwLock::new(entries),
            has_enabled_grpc_plugin: AtomicBool::new(has_grpc),
            generation: None,
            external_ids: Vec::new(),
            has_enabled_external: AtomicBool::new(false),
        }
    }

    // The engine seeds exactly the configured remote providers. Keep their IDs
    // across removal and re-addition, independently of their current enable flags.
    pub(super) fn bind_authz_cache(&mut self, generation: Arc<AtomicU64>) {
        self.generation = Some(generation);
        self.external_ids = self
            .ordered_enabled_ids()
            .into_iter()
            .filter(|id| !matches!(id.as_str(), super::AUTHZ_SRC_JWT | super::AUTHZ_SRC_BUILTIN))
            .collect();
        *self.has_enabled_external.get_mut() = !self.external_ids.is_empty();
    }

    pub(super) fn has_enabled_external(&self) -> bool {
        self.has_enabled_external.load(Ordering::Acquire)
    }

    pub(super) fn snapshot(&self) -> ChainSnapshot<S> {
        Arc::clone(&self.entries.read())
    }

    // Publish flags and invalidate cached decisions before releasing the writer lock.
    fn publish(&self, guard: &mut ChainSnapshot<S>, entries: Vec<Arc<ChainEntry<S>>>) {
        let has_grpc = entries
            .iter()
            .any(|e| e.source.is_enabled() && e.source.is_grpc_plugin());
        *guard = entries.into();
        self.has_enabled_grpc_plugin
            .store(has_grpc, Ordering::Release);
        if let Some(generation) = &self.generation {
            let enabled = guard.iter().any(|e| {
                e.source.is_enabled() && self.external_ids.iter().any(|id| id == e.source.id())
            });
            self.has_enabled_external.store(enabled, Ordering::Release);
            generation.fetch_add(1, Ordering::AcqRel);
        }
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
        let mut entries = guard.to_vec();
        entries.push(Arc::new(ChainEntry { source, metrics }));
        self.publish(&mut guard, entries);
        Ok((cloned, pos, snap))
    }

    pub(super) fn update(
        &self,
        id: &str,
        enable: Option<bool>,
        config: Option<serde_json::Value>,
    ) -> Result<(S, usize, SourceMetricsSnapshot), ChainError> {
        let mut guard = self.entries.write();
        let Some(pos) = guard.iter().position(|e| e.source.id() == id) else {
            return Err(ChainError::NotFound(id.to_string()));
        };
        let mut entries = guard.to_vec();
        let entry = Arc::make_mut(&mut entries[pos]);
        if let Some(en) = enable {
            entry.source.set_enabled(en);
        }
        if let Some(cfg) = config {
            entry.source.set_config(cfg);
        }
        let result = (entry.source.clone(), pos, entry.metrics.snapshot());
        self.publish(&mut guard, entries);
        Ok(result)
    }

    pub(super) fn remove(&self, id: &str) -> Result<(S, usize, SourceMetricsSnapshot), ChainError> {
        let mut guard = self.entries.write();
        let Some(pos) = guard.iter().position(|e| e.source.id() == id) else {
            return Err(ChainError::NotFound(id.to_string()));
        };
        let mut entries = guard.to_vec();
        let removed = entries.remove(pos);
        self.publish(&mut guard, entries);
        Ok((removed.source.clone(), pos, removed.metrics.snapshot()))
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
        let mut entries = guard.to_vec();
        let item = entries.remove(cur_idx);
        let target = |id: &str| {
            entries
                .iter()
                .position(|e| e.source.id() == id)
                .expect("validated target")
        };
        let new_idx = match position {
            Position::Front => 0,
            Position::Rear => entries.len(),
            Position::Before(other) => target(&other),
            Position::After(other) => target(&other) + 1,
        };
        entries.insert(new_idx, item);
        self.publish(&mut guard, entries);
        Ok(new_idx)
    }

    pub(super) fn is_source_enabled(&self, id: &str) -> bool {
        self.entries
            .read()
            .iter()
            .find(|e| e.source.id() == id)
            .is_some_and(|e| e.source.is_enabled())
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
