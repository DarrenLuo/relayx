//! Multi-Cluster `Cluster Link` manager (`emqx_cluster_link` parity).
//!
//! Connects independent `relayx` clusters over WAN TCP/TLS MQTT 5.0 sessions without
//! requiring a shared Raft consensus domain:
//! - ~1ns atomic [`ClusterLinkManager::has_links`] fast-path keeps single-cluster publish
//!   hot paths completely overhead-free when no links are configured.
//! - Topic filter and prefix matching selects only matching outbound links.
//! - Bidirectional `x-emqx-origin-cluster` / `x-emqx-cluster-hops` MQTT 5.0 User-Properties
//!   eliminate routing loops across 2-cluster and multi-cluster topologies.
//! - Persistent [`LinkSpillBuffer`] buffers outbound publishes in memory (and optional CRC32
//!   disk WAL) across remote outages and drains them in strict FIFO order upon reconnect.

pub mod buffer;
pub mod config;
mod runner;
#[cfg(test)]
mod tests;

pub use buffer::{LinkSpillBuffer, DEFAULT_MAX_BUFFER_BYTES, DEFAULT_MAX_BUFFER_MESSAGES};
pub use config::{
    is_inbound_loop, next_backoff_ms, stamp_cluster_hop, topic_matches_any,
    topic_matches_link_pattern, would_loop_to_target, ClusterLinkConfig, ClusterLinkMetrics,
    ClusterLinkMetricsView, ClusterLinkView, CLUSTER_HOPS_PROP, CLUSTER_HOP_COUNT_PROP,
    DEFAULT_MAX_CLUSTER_HOPS, DEFAULT_RECONNECT_MS, DEFAULT_SESSION_EXPIRY_INTERVAL,
    MAX_RECONNECT_BACKOFF_MS, ORIGIN_CLUSTER_PROP,
};

use crate::error::ClusterError;
use crate::protocol::ForwardedMessage;
use crate::tls::ClusterTlsContext;
use ahash::RandomState;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use runner::{run_link_loop, RunnerContext};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Callback invoked when a remote Cluster Link receives a non-loop MQTT message.
pub trait ClusterLinkCallback: Send + Sync {
    /// Deliver a message received from remote Cluster Link `link_name` into the local broker.
    fn on_link_message(&self, link_name: &str, msg: ForwardedMessage);
}

// The public lifecycle API is synchronous, including on current-thread Tokio
// callers. Keep runner I/O on a shared executor that can finish during a stop.
static LINK_RUNTIME: LazyLock<std::io::Result<tokio::runtime::Runtime>> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("relayx-cluster-link")
        .enable_all()
        .build()
});

const STOP_TIMEOUT: Duration = Duration::from_millis(500);

struct ActiveLink {
    config: ClusterLinkConfig,
    metrics: Arc<ClusterLinkMetrics>,
    buffer: Arc<LinkSpillBuffer>,
    shutdown_tx: watch::Sender<bool>,
    stopped: parking_lot::Mutex<mpsc::Receiver<()>>,
}

/// Manages outbound/inbound Multi-Cluster Links for one local cluster.
pub struct ClusterLinkManager {
    local_cluster: String,
    link_count: AtomicUsize,
    lifecycle: parking_lot::Mutex<()>,
    links: DashMap<String, Arc<ActiveLink>, RandomState>,
    callback: Arc<parking_lot::RwLock<Option<Arc<dyn ClusterLinkCallback>>>>,
}

impl ClusterLinkManager {
    /// Create a new manager scoped to `local_cluster_name` (used in hop/origin loop headers).
    pub fn new(local_cluster_name: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            local_cluster: local_cluster_name.into(),
            link_count: AtomicUsize::new(0),
            lifecycle: parking_lot::Mutex::new(()),
            links: DashMap::with_hasher(RandomState::new()),
            callback: Arc::new(parking_lot::RwLock::new(None)),
        })
    }

    /// Return the logical name of this local cluster stamped on forwarded messages.
    #[inline]
    pub fn local_cluster_name(&self) -> &str {
        &self.local_cluster
    }

    /// ~1ns atomic fast-path guard returning `true` only when at least one Cluster Link is active.
    #[inline]
    pub fn has_links(&self) -> bool {
        self.link_count.load(Ordering::Relaxed) > 0
    }

    /// Return the current number of registered Cluster Links.
    #[inline]
    pub fn link_count(&self) -> usize {
        self.link_count.load(Ordering::Relaxed)
    }

    /// Register or replace the callback invoked when remote messages arrive over any link.
    pub fn set_inbound_callback(&self, cb: Arc<dyn ClusterLinkCallback>) {
        *self.callback.write() = Some(cb);
    }

    /// Register and start a new Cluster Link task with optional persistent WAN spillover buffer.
    ///
    /// Fails with [`ClusterError::InvalidConfig`] on malformed settings, [`ClusterError::LinkAlreadyExists`]
    /// on duplicate names, or [`ClusterError::Io`] if optional TLS certificates or buffer directory fail.
    pub fn add_link(&self, cfg: ClusterLinkConfig) -> Result<(), ClusterError> {
        let tls = Self::prepare(&cfg)?;
        let _guard = self.lifecycle.lock();
        self.start_locked(cfg, tls)
    }

    fn prepare(cfg: &ClusterLinkConfig) -> Result<Option<Arc<ClusterTlsContext>>, ClusterError> {
        cfg.validate()?;
        let tls = cfg
            .tls
            .as_ref()
            .map(ClusterTlsContext::from_config)
            .transpose()?;
        Ok(tls.map(Arc::new))
    }

    fn start_locked(
        &self,
        cfg: ClusterLinkConfig,
        tls: Option<Arc<ClusterTlsContext>>,
    ) -> Result<(), ClusterError> {
        let runtime = LINK_RUNTIME
            .as_ref()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let (done, stopped) = mpsc::channel();
        let metrics = Arc::new(ClusterLinkMetrics::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // Atomically claim the slot BEFORE opening the disk WAL so duplicate `add_link` calls
        // never touch an active link's WAL or double-increment `link_count`
        let buffer = match self.links.entry(cfg.name.clone()) {
            Entry::Occupied(_) => return Err(ClusterError::LinkAlreadyExists(cfg.name)),
            Entry::Vacant(slot) => {
                let buffer = LinkSpillBuffer::open_with_byte_limit(
                    &cfg.name,
                    cfg.max_buffer_messages,
                    cfg.max_buffer_bytes,
                    cfg.buffer_dir.as_deref(),
                )?;
                let entry = Arc::new(ActiveLink {
                    config: cfg.clone(),
                    metrics: Arc::clone(&metrics),
                    buffer: Arc::clone(&buffer),
                    shutdown_tx,
                    stopped: parking_lot::Mutex::new(stopped),
                });
                slot.insert(entry);
                self.link_count.fetch_add(1, Ordering::Release);
                buffer
            }
        };

        let runner_ctx = Arc::new(RunnerContext {
            local_cluster: self.local_cluster.clone(),
            config: cfg,
            tls,
            metrics,
            buffer,
            callback_slot: Arc::clone(&self.callback),
        });
        runtime.spawn(async move {
            run_link_loop(runner_ctx, shutdown_rx).await;
            // The runner future (including its buffer and socket) has been dropped.
            let _ = done.send(());
        });
        Ok(())
    }

    /// Stop and remove a registered Cluster Link by name.
    pub fn remove_link(&self, name: &str) -> Result<(), ClusterError> {
        let _guard = self.lifecycle.lock();
        self.stop_locked(name, STOP_TIMEOUT)
    }

    fn stop_locked(&self, name: &str, timeout: Duration) -> Result<(), ClusterError> {
        // Never hold a map guard while waiting: inbound callbacks may publish.
        let link = self
            .links
            .get(name)
            .map(|e| Arc::clone(e.value()))
            .ok_or_else(|| ClusterError::LinkNotFound(name.to_owned()))?;
        let _ = link.shutdown_tx.send(true);
        if let Err(mpsc::RecvTimeoutError::Timeout) = link.stopped.lock().recv_timeout(timeout) {
            // Keep the name reserved until a later stop observes completion.
            return Err(ClusterError::Timeout(format!(
                "stopping cluster link {name}"
            )));
        }
        link.metrics.connected.store(false, Ordering::Release);
        self.links.remove(name);
        self.link_count.fetch_sub(1, Ordering::Release);
        Ok(())
    }

    /// Validate first, then wait for the old WAL owner to exit before reopening it.
    pub fn update_link(&self, cfg: ClusterLinkConfig) -> Result<(), ClusterError> {
        let tls = Self::prepare(&cfg)?;
        let _guard = self.lifecycle.lock();
        self.stop_locked(&cfg.name, STOP_TIMEOUT)?;
        self.start_locked(cfg, tls)
    }

    /// Forward a locally published message to all matching remote Cluster Links.
    ///
    /// Messages are enqueued into each matching link's FIFO [`LinkSpillBuffer`] so publishes
    /// survive temporary remote disconnects. Disk-backed links batch their WAL syncs.
    pub fn forward_publish(&self, msg: &ForwardedMessage) -> usize {
        if !self.has_links() {
            return 0;
        }

        let mut forwarded = 0usize;
        for entry in self.links.iter() {
            let link = entry.value();
            if !topic_matches_any(&link.config.topics, &msg.topic) {
                continue;
            }
            if is_inbound_loop(msg, &self.local_cluster)
                || would_loop_to_target(msg, link.config.target_cluster())
            {
                link.metrics.loop_prevented.fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let mut outbound = msg.clone();
            stamp_cluster_hop(&mut outbound, &self.local_cluster);
            if link.buffer.push(outbound) {
                forwarded += 1;
            } else {
                link.metrics.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        forwarded
    }

    /// Return status views (redacted config + live metrics) for all registered links sorted by name.
    pub fn list_links(&self) -> Vec<ClusterLinkView> {
        let mut views: Vec<ClusterLinkView> = self
            .links
            .iter()
            .map(|e| {
                let link = e.value();
                ClusterLinkView::from_parts(
                    link.config.clone(),
                    link.metrics.snapshot(link.buffer.len()),
                )
            })
            .collect();
        views.sort_by(|a, b| a.config.name.cmp(&b.config.name));
        views
    }

    /// Look up the status view for a single link by name.
    pub fn get_link(&self, name: &str) -> Option<ClusterLinkView> {
        self.links.get(name).map(|e| {
            let link = e.value();
            ClusterLinkView::from_parts(
                link.config.clone(),
                link.metrics.snapshot(link.buffer.len()),
            )
        })
    }

    /// Query live metrics for a single link by name.
    pub fn metrics(&self, name: &str) -> Option<ClusterLinkMetricsView> {
        self.links
            .get(name)
            .map(|e| e.value().metrics.snapshot(e.value().buffer.len()))
    }

    /// Query live metrics for all registered links sorted by name.
    pub fn all_metrics(&self) -> Vec<(String, ClusterLinkMetricsView)> {
        let mut out: Vec<(String, ClusterLinkMetricsView)> = self
            .links
            .iter()
            .map(|e| {
                (
                    e.key().clone(),
                    e.value().metrics.snapshot(e.value().buffer.len()),
                )
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Gracefully stop and remove all active Cluster Links.
    pub fn stop_all(&self) {
        let _guard = self.lifecycle.lock();
        let deadline = Instant::now() + STOP_TIMEOUT;
        let names: Vec<String> = self
            .links
            .iter()
            .map(|e| {
                let _ = e.shutdown_tx.send(true);
                e.key().clone()
            })
            .collect();
        for name in names {
            if let Err(err) =
                self.stop_locked(&name, deadline.saturating_duration_since(Instant::now()))
            {
                tracing::error!(%err, "Cluster Link shutdown failed");
            }
        }
    }
}
