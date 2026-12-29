//! External Subscriptions Manager (mirrors EMQX `emqx_extsub`).
//!
//! Manages broker-side subscriptions pulling messages from external systems (`mqtt`, `kafka`,
//! `rabbitmq`, `nats`) and republishing them onto local MQTT topics under `local_topic_prefix`,
//! with full CRUD, start/stop lifecycle, route deduplication, bounded sliding-window message
//! deduplication, and atomic metrics.

#[cfg(test)]
mod tests;
pub mod types;

pub use types::{
    map_local_topic, ExtSubIngestResult, ExtSubManagerMetrics, ExtSubMetricsSnapshot,
    ExtSubSourceType, ExtSubSpec, ExtSubStatus, ExtSubView, DEFAULT_DEDUP_CAPACITY,
    DEFAULT_DEDUP_WINDOW_SECS, DEFAULT_MAX_EXTSUBS,
};

use self::types::validate_spec;
use crate::bridge::{now_epoch_ms, BridgeHandle, GatewayBridge, GatewayError};
use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::{Condvar, Mutex, RwLock};
use relayx_proto::QoS;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use tokio::sync::watch;

type PublishWaiter = Arc<(Mutex<Option<bool>>, Condvar)>;

struct DedupWindow {
    in_flight: HashMap<[u8; 32], PublishWaiter>,
    order: VecDeque<([u8; 32], u64)>,
    seen: HashMap<[u8; 32], u64>,
    capacity: usize,
    window_ms: u64,
}

impl DedupWindow {
    fn new(capacity: usize, window_ms: u64) -> Self {
        Self {
            in_flight: HashMap::new(),
            order: VecDeque::new(),
            seen: HashMap::new(),
            capacity: capacity.max(16),
            window_ms,
        }
    }

    fn reconfigure(&mut self, capacity: usize, window_ms: u64) {
        self.capacity = capacity.max(16);
        self.window_ms = window_ms;
        self.evict(now_epoch_ms());
    }

    fn evict(&mut self, now_ms: u64) {
        while let Some(&(key, exp_ms)) = self.order.front() {
            if exp_ms <= now_ms || self.seen.len() > self.capacity {
                self.order.pop_front();
                if self.seen.get(&key).copied() == Some(exp_ms) {
                    self.seen.remove(&key);
                }
            } else {
                break;
            }
        }
    }

    fn is_duplicate(&mut self, fingerprint: [u8; 32], now_ms: u64) -> bool {
        if self.window_ms == 0 {
            return false;
        }
        self.evict(now_ms);
        self.seen
            .get(&fingerprint)
            .is_some_and(|&exp_ms| exp_ms > now_ms)
    }

    fn record(&mut self, fingerprint: [u8; 32], now_ms: u64) {
        if self.window_ms == 0 {
            return;
        }
        let exp_ms = now_ms.saturating_add(self.window_ms);
        self.seen.insert(fingerprint, exp_ms);
        self.order.push_back((fingerprint, exp_ms));
        self.evict(now_ms);
    }
}

/// Dropping an uncommitted reservation (including on unwind) wakes waiters
/// to retry. The window lock is never held during bridge I/O or a wait.
struct DedupReservation<'a> {
    window: &'a Mutex<DedupWindow>,
    fingerprint: [u8; 32],
    committed_at: Option<u64>,
}

impl<'a> DedupReservation<'a> {
    fn acquire(window: &'a Mutex<DedupWindow>, fingerprint: [u8; 32], now_ms: u64) -> Option<Self> {
        loop {
            let mut dedup = window.lock();
            if dedup.is_duplicate(fingerprint, now_ms) {
                return None;
            }
            let Some(waiter) = dedup.in_flight.get(&fingerprint).cloned() else {
                dedup.in_flight.insert(fingerprint, Arc::default());
                return Some(Self {
                    window,
                    fingerprint,
                    committed_at: None,
                });
            };
            drop(dedup);

            let (result, ready) = &*waiter;
            let mut result = result.lock();
            ready.wait_while(&mut result, |done| done.is_none());
            if *result == Some(true) {
                return None;
            }
        }
    }
}

impl Drop for DedupReservation<'_> {
    fn drop(&mut self) {
        let mut window = self.window.lock();
        if let Some(now_ms) = self.committed_at {
            window.record(self.fingerprint, now_ms);
        }
        let waiter = window.in_flight.remove(&self.fingerprint).unwrap();
        drop(window);
        *waiter.0.lock() = Some(self.committed_at.is_some());
        waiter.1.notify_all();
    }
}

struct ExtSubEntry {
    spec: RwLock<ExtSubSpec>,
    status: RwLock<ExtSubStatus>,
    last_error: RwLock<Option<String>>,
    started_at_ms: AtomicU64,
    last_message_at_ms: AtomicU64,
    messages_forwarded: AtomicU64,
    messages_deduplicated: AtomicU64,
    errors: AtomicU64,
    bytes_forwarded: AtomicU64,
    dedup: Mutex<DedupWindow>,
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
}

impl ExtSubEntry {
    fn new(spec: ExtSubSpec) -> Self {
        let dedup = DedupWindow::new(spec.dedup_capacity(), spec.dedup_window_ms());
        Self {
            spec: RwLock::new(spec),
            status: RwLock::new(ExtSubStatus::Stopped),
            last_error: RwLock::new(None),
            started_at_ms: AtomicU64::new(0),
            last_message_at_ms: AtomicU64::new(0),
            messages_forwarded: AtomicU64::new(0),
            messages_deduplicated: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            bytes_forwarded: AtomicU64::new(0),
            dedup: Mutex::new(dedup),
            shutdown_tx: Mutex::new(None),
        }
    }

    fn view(&self) -> ExtSubView {
        let started = self.started_at_ms.load(Ordering::Relaxed);
        let last_msg = self.last_message_at_ms.load(Ordering::Relaxed);
        ExtSubView {
            spec: self.spec.read().clone(),
            status: *self.status.read(),
            last_error: self.last_error.read().clone(),
            metrics: ExtSubMetricsSnapshot {
                messages_forwarded: self.messages_forwarded.load(Ordering::Relaxed),
                messages_deduplicated: self.messages_deduplicated.load(Ordering::Relaxed),
                errors: self.errors.load(Ordering::Relaxed),
                bytes_forwarded: self.bytes_forwarded.load(Ordering::Relaxed),
                last_message_at_ms: (last_msg > 0).then_some(last_msg),
                started_at_ms: (started > 0).then_some(started),
            },
        }
    }
}

/// Manager for broker-side external subscriptions (`emqx_extsub`).
pub struct ExtSubManager {
    bridge: RwLock<Option<BridgeHandle>>,
    subs: DashMap<String, Arc<ExtSubEntry>>,
    max_subs: usize,
}

impl Default for ExtSubManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtSubManager {
    /// Create a standalone [`ExtSubManager`] with [`DEFAULT_MAX_EXTSUBS`] capacity.
    pub fn new() -> Self {
        Self::with_capacity_limit(DEFAULT_MAX_EXTSUBS)
    }

    /// Create an [`ExtSubManager`] capped at `max_subs` entries.
    pub fn with_capacity_limit(max_subs: usize) -> Self {
        Self {
            bridge: RwLock::new(None),
            subs: DashMap::new(),
            max_subs: max_subs.max(1),
        }
    }

    /// Create an [`ExtSubManager`] strongly bound to `bridge` (handy for tests).
    pub fn with_bridge(bridge: Arc<dyn GatewayBridge>) -> Self {
        let mgr = Self::new();
        mgr.set_bridge(bridge);
        mgr
    }

    /// Attach a strong [`GatewayBridge`] handle.
    pub fn set_bridge(&self, bridge: Arc<dyn GatewayBridge>) {
        *self.bridge.write() = Some(BridgeHandle::from_arc(bridge));
    }

    /// Attach a weak [`GatewayBridge`] handle (avoids circular `Arc` references with `Broker`).
    pub fn set_weak_bridge(&self, bridge: Weak<dyn GatewayBridge>) {
        *self.bridge.write() = Some(BridgeHandle::from_weak(bridge));
    }

    /// Create a new external subscription (starts automatically when `spec.enabled` is `true`).
    pub fn create(&self, spec: ExtSubSpec) -> Result<ExtSubView, GatewayError> {
        validate_spec(&spec)?;
        if self.subs.len() >= self.max_subs {
            return Err(GatewayError::Protocol(format!(
                "external subscriptions reached capacity limit ({})",
                self.max_subs
            )));
        }
        self.ensure_unique_route(&spec, None)?;

        let auto_start = spec.enabled;
        let name = spec.name.clone();
        let entry = Arc::new(ExtSubEntry::new(spec));
        match self.subs.entry(name.clone()) {
            dashmap::mapref::entry::Entry::Occupied(_) => {
                return Err(GatewayError::Protocol(format!(
                    "external subscription '{}' already exists",
                    name
                )));
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                vac.insert(Arc::clone(&entry));
            }
        }
        if auto_start {
            self.start(&name)
        } else {
            Ok(entry.view())
        }
    }

    /// Update an existing external subscription's configuration and reconcile its lifecycle state.
    pub fn update(&self, name: &str, mut spec: ExtSubSpec) -> Result<ExtSubView, GatewayError> {
        spec.name = name.to_string();
        validate_spec(&spec)?;
        let Some(entry) = self.subs.get(name).map(|e| Arc::clone(e.value())) else {
            return Err(GatewayError::NotRunning(format!(
                "external subscription '{}' not found",
                name
            )));
        };
        self.ensure_unique_route(&spec, Some(name))?;

        let want_running = spec.enabled;
        let dedup_cap = spec.dedup_capacity();
        let dedup_win = spec.dedup_window_ms();
        *entry.spec.write() = spec;
        entry.dedup.lock().reconfigure(dedup_cap, dedup_win);

        let cur = *entry.status.read();
        if want_running && cur != ExtSubStatus::Running {
            return self.start(name);
        }
        if !want_running && cur == ExtSubStatus::Running {
            return self.stop(name);
        }
        Ok(entry.view())
    }

    /// Delete an external subscription, stopping it cleanly first if running.
    pub fn delete(&self, name: &str) -> Result<ExtSubView, GatewayError> {
        let Some((_, entry)) = self.subs.remove(name) else {
            return Err(GatewayError::NotRunning(format!(
                "external subscription '{}' not found",
                name
            )));
        };
        stop_entry(&entry);
        Ok(entry.view())
    }

    /// Start a stopped or errored external subscription.
    pub fn start(&self, name: &str) -> Result<ExtSubView, GatewayError> {
        let Some(entry) = self.subs.get(name).map(|e| Arc::clone(e.value())) else {
            return Err(GatewayError::NotRunning(format!(
                "external subscription '{}' not found",
                name
            )));
        };
        let mut status = entry.status.write();
        if *status == ExtSubStatus::Running {
            return Err(GatewayError::AlreadyRunning(name.to_string()));
        }
        let (tx, _rx) = watch::channel(false);
        *entry.shutdown_tx.lock() = Some(tx);
        *status = ExtSubStatus::Running;
        *entry.last_error.write() = None;
        entry.started_at_ms.store(now_epoch_ms(), Ordering::Relaxed);
        entry.spec.write().enabled = true;
        drop(status);
        Ok(entry.view())
    }

    /// Stop a running external subscription.
    pub fn stop(&self, name: &str) -> Result<ExtSubView, GatewayError> {
        let Some(entry) = self.subs.get(name).map(|e| Arc::clone(e.value())) else {
            return Err(GatewayError::NotRunning(format!(
                "external subscription '{}' not found",
                name
            )));
        };
        if *entry.status.read() != ExtSubStatus::Running {
            return Err(GatewayError::NotRunning(name.to_string()));
        }
        stop_entry(&entry);
        entry.spec.write().enabled = false;
        Ok(entry.view())
    }

    /// Stop all running external subscriptions.
    pub fn stop_all(&self) {
        for item in self.subs.iter() {
            stop_entry(item.value());
        }
    }

    /// Mark an external subscription as `Error` with a diagnostic message.
    pub fn record_error(&self, name: &str, err_msg: impl Into<String>) {
        if let Some(entry) = self.subs.get(name) {
            entry.errors.fetch_add(1, Ordering::Relaxed);
            *entry.last_error.write() = Some(err_msg.into());
            *entry.status.write() = ExtSubStatus::Error;
        }
    }

    /// Fetch a single external subscription's runtime view.
    pub fn get(&self, name: &str) -> Option<ExtSubView> {
        self.subs.get(name).map(|e| e.value().view())
    }

    /// List all configured external subscriptions sorted deterministically by `name`.
    pub fn list(&self) -> Vec<ExtSubView> {
        let mut out: Vec<ExtSubView> = self.subs.iter().map(|e| e.value().view()).collect();
        out.sort_by(|a, b| a.spec.name.cmp(&b.spec.name));
        out
    }

    /// Ingest a message pulled from an external source, deduplicate, map topic, and forward to MQTT.
    pub fn ingest_message(
        &self,
        name: &str,
        remote_topic: &str,
        payload: Bytes,
        dedup_key: Option<&str>,
    ) -> Result<ExtSubIngestResult, GatewayError> {
        self.ingest_message_at(name, remote_topic, payload, dedup_key, now_epoch_ms())
    }

    /// Deterministic ingestion helper accepting an explicit `now_ms` timestamp.
    pub fn ingest_message_at(
        &self,
        name: &str,
        remote_topic: &str,
        payload: Bytes,
        dedup_key: Option<&str>,
        now_ms: u64,
    ) -> Result<ExtSubIngestResult, GatewayError> {
        let Some(entry) = self.subs.get(name).map(|e| Arc::clone(e.value())) else {
            return Err(GatewayError::NotRunning(format!(
                "external subscription '{}' not found",
                name
            )));
        };
        if *entry.status.read() != ExtSubStatus::Running {
            return Err(GatewayError::NotRunning(name.to_string()));
        }

        let spec = entry.spec.read().clone();
        let local_topic =
            map_local_topic(spec.source_type, &spec.local_topic_prefix, remote_topic)?;
        let reservation = if spec.dedup_window_ms() > 0 {
            let fp = compute_dedup_fingerprint(remote_topic, &payload, dedup_key);
            let Some(reservation) = DedupReservation::acquire(&entry.dedup, fp, now_ms) else {
                entry.messages_deduplicated.fetch_add(1, Ordering::Relaxed);
                return Ok(ExtSubIngestResult::Deduplicated);
            };
            Some(reservation)
        } else {
            None
        };

        let qos = match spec.qos {
            0 => QoS::AtMostOnce,
            1 => QoS::AtLeastOnce,
            _ => QoS::ExactlyOnce,
        };
        let payload_len = payload.len() as u64;

        let bridge = self.bridge.read().clone();
        if let Some(handle) = bridge {
            let br = handle.upgrade()?;
            let client_id = format!("extsub:{}", spec.name);
            if let Err(e) = br.publish(&local_topic, payload, qos, false, &client_id) {
                entry.errors.fetch_add(1, Ordering::Relaxed);
                *entry.last_error.write() = Some(e.to_string());
                return Err(e);
            }
        }

        if let Some(mut reservation) = reservation {
            reservation.committed_at = Some(now_ms);
        }
        entry.messages_forwarded.fetch_add(1, Ordering::Relaxed);
        entry
            .bytes_forwarded
            .fetch_add(payload_len, Ordering::Relaxed);
        entry.last_message_at_ms.store(now_ms, Ordering::Relaxed);
        Ok(ExtSubIngestResult::Forwarded { local_topic })
    }

    /// Compute aggregate metrics across all managed external subscriptions.
    pub fn metrics(&self) -> ExtSubManagerMetrics {
        let mut out = ExtSubManagerMetrics::default();
        for item in self.subs.iter() {
            let e = item.value();
            out.total += 1;
            match *e.status.read() {
                ExtSubStatus::Running => out.running += 1,
                ExtSubStatus::Stopped => out.stopped += 1,
                ExtSubStatus::Error => out.error += 1,
            }
            out.messages_forwarded += e.messages_forwarded.load(Ordering::Relaxed);
            out.messages_deduplicated += e.messages_deduplicated.load(Ordering::Relaxed);
            out.errors += e.errors.load(Ordering::Relaxed);
        }
        out
    }

    fn ensure_unique_route(
        &self,
        candidate: &ExtSubSpec,
        ignore_name: Option<&str>,
    ) -> Result<(), GatewayError> {
        let want_route = candidate.route_key();
        for item in self.subs.iter() {
            if ignore_name.is_some_and(|n| item.key() == n) {
                continue;
            }
            if item.value().spec.read().route_key() == want_route {
                return Err(GatewayError::Protocol(format!(
                    "duplicate external subscription route already registered by '{}'",
                    item.key()
                )));
            }
        }
        Ok(())
    }
}

fn stop_entry(entry: &ExtSubEntry) {
    if let Some(tx) = entry.shutdown_tx.lock().take() {
        let _ = tx.send(true);
    }
    *entry.status.write() = ExtSubStatus::Stopped;
    entry.started_at_ms.store(0, Ordering::Relaxed);
}

fn compute_dedup_fingerprint(
    remote_topic: &str,
    payload: &[u8],
    dedup_key: Option<&str>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    if let Some(key) = dedup_key {
        hasher.update(b"key:");
        hasher.update(key.as_bytes());
    } else {
        hasher.update(b"msg:");
        hasher.update((remote_topic.len() as u64).to_be_bytes());
        hasher.update(remote_topic.as_bytes());
        hasher.update(payload);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
