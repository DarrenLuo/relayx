//! Dynamic runtime listener lifecycle manager (`ListenerManager`) mirroring EMQX `/api/v5/listeners`.
//!
//! Supports creating, inspecting, hot-updating (`setopts` or rebind), starting, stopping,
//! restarting, and deleting live `Tcp`, `Tls`, `Ws`, `Wss`, and `Quic` listeners at runtime
//! without restarting the broker.

mod types;

pub(crate) use types::ListenerRuntimeOpts;
pub use types::{ListenerError, ListenerInfo, ListenerKind, ListenerPatch, ListenerSpec};

use crate::broker::Broker;
use crate::connection::{bind_addr, serve_tcp_managed, serve_tls_managed, serve_ws_managed};
use crate::tls::ReloadableTlsAcceptor;
use ahash::RandomState;
use dashmap::DashMap;
use relayx_gateway::quic::{start_quic_gateway, QuicConfig};
use relayx_gateway::{BridgeHandle, GatewayBridge, GatewayClientInfo, GatewayStats};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;

const STOP_JOIN_TIMEOUT: Duration = Duration::from_secs(2);

struct RunningHandle {
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

struct ListenerRecord {
    spec: ListenerSpec,
    opts: Arc<ListenerRuntimeOpts>,
    bound_addr: Option<String>,
    last_bound_addr: Option<String>,
    tls_acceptor: Option<ReloadableTlsAcceptor>,
    quic_stats: Option<Arc<GatewayStats>>,
    handle: Option<RunningHandle>,
}

impl ListenerRecord {
    fn to_info(&self) -> ListenerInfo {
        let running = self.handle.is_some() && self.opts.running.load(Ordering::Acquire);
        let (current_connections, accepted_connections) = if let Some(qs) = &self.quic_stats {
            (
                qs.connections_active.load(Ordering::Relaxed) as usize,
                qs.connections_total.load(Ordering::Relaxed),
            )
        } else {
            (
                self.opts.current_connections.load(Ordering::Relaxed),
                self.opts.accepted_connections.load(Ordering::Relaxed),
            )
        };
        let bind = self
            .bound_addr
            .clone()
            .unwrap_or_else(|| self.spec.bind_addr.clone());
        ListenerInfo {
            id: self.spec.id.clone(),
            name: self.spec.display_name(),
            kind: self.spec.kind,
            listener_type: self.spec.kind.emqx_type().to_string(),
            bind_addr: self.spec.bind_addr.clone(),
            bound_addr: self.bound_addr.clone(),
            bind,
            enabled: self.spec.enabled,
            running,
            max_connections: self.opts.max_connections.load(Ordering::Acquire),
            max_conn_rate: self.opts.max_conn_rate.load(Ordering::Acquire),
            current_connections,
            accepted_connections,
            rejected_connections: self.opts.rejected_connections.load(Ordering::Relaxed),
            ws_path: self.spec.ws_path.clone(),
            tls_cert_path: self.spec.tls_cert_path.clone(),
            tls_key_path: self.spec.tls_key_path.clone(),
            tls_ca_cert_path: self.spec.tls_ca_cert_path.clone(),
            proxy_protocol: self.spec.proxy_protocol,
            spec: self.spec.clone(),
        }
    }
}

struct StartedListener {
    opts: Arc<ListenerRuntimeOpts>,
    bound_addr: String,
    tls_acceptor: Option<ReloadableTlsAcceptor>,
    quic_stats: Option<Arc<GatewayStats>>,
    handle: RunningHandle,
}

/// Runtime registry managing dynamic TCP, TLS, WS, WSS, and QUIC broker listeners.
pub struct ListenerManager {
    broker_weak: OnceLock<Weak<Broker>>,
    entries: DashMap<String, ListenerRecord, RandomState>,
    lifecycle_lock: Mutex<()>,
}

impl Default for ListenerManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ListenerManager {
    /// Create an empty listener manager (attached automatically by [`Broker::new`] / [`Broker::try_new`]).
    pub fn new() -> Self {
        Self {
            broker_weak: OnceLock::new(),
            entries: DashMap::with_hasher(RandomState::new()),
            lifecycle_lock: Mutex::new(()),
        }
    }

    pub(crate) fn attach_broker(&self, weak: Weak<Broker>) {
        let _ = self.broker_weak.set(weak);
    }

    fn upgrade_broker(&self) -> Result<Arc<Broker>, ListenerError> {
        self.broker_weak
            .get()
            .and_then(Weak::upgrade)
            .ok_or(ListenerError::BrokerUnavailable)
    }

    /// List all registered listeners sorted by identifier.
    pub fn list(&self) -> Vec<ListenerInfo> {
        let mut items: Vec<ListenerInfo> =
            self.entries.iter().map(|e| e.value().to_info()).collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        items
    }

    /// Inspect a single registered listener by identifier.
    pub fn get(&self, id: &str) -> Option<ListenerInfo> {
        self.entries.get(id).map(|e| e.value().to_info())
    }

    /// Register a new listener and immediately bind & start accepting if `spec.enabled` is `true`.
    pub async fn create(&self, spec: ListenerSpec) -> Result<ListenerInfo, ListenerError> {
        spec.validate()?;
        let _op = self.lifecycle_lock.lock().await;
        if self.entries.contains_key(&spec.id) {
            return Err(ListenerError::AlreadyExists(spec.id));
        }
        let record = if spec.enabled {
            let broker = self.upgrade_broker()?;
            let started = spawn_listener(&broker, &spec, None).await?;
            ListenerRecord {
                last_bound_addr: Some(started.bound_addr.clone()),
                bound_addr: Some(started.bound_addr),
                opts: started.opts,
                tls_acceptor: started.tls_acceptor,
                quic_stats: started.quic_stats,
                handle: Some(started.handle),
                spec,
            }
        } else {
            let opts = Arc::new(ListenerRuntimeOpts::from_spec(&spec));
            ListenerRecord {
                spec,
                opts,
                bound_addr: None,
                last_bound_addr: None,
                tls_acceptor: None,
                quic_stats: None,
                handle: None,
            }
        };
        let info = record.to_info();
        self.entries.insert(info.id.clone(), record);
        Ok(info)
    }

    /// Hot-update a listener's settings (`setopts` for limits; transparent rebind for address/TLS).
    pub async fn update(
        &self,
        id: &str,
        patch: ListenerPatch,
    ) -> Result<ListenerInfo, ListenerError> {
        let _op = self.lifecycle_lock.lock().await;
        let (old_spec, was_running, last_bound) = {
            let entry = self
                .entries
                .get(id)
                .ok_or_else(|| ListenerError::NotFound(id.to_string()))?;
            (
                entry.spec.clone(),
                entry.handle.is_some(),
                entry.last_bound_addr.clone(),
            )
        };

        let new_spec = apply_patch(&old_spec, &patch);
        new_spec.validate()?;

        let addr_changed = old_spec.bind_addr != new_spec.bind_addr;
        let needs_rebind = addr_changed
            || old_spec.ws_path != new_spec.ws_path
            || old_spec.tls_cert_path != new_spec.tls_cert_path
            || old_spec.tls_key_path != new_spec.tls_key_path
            || old_spec.tls_ca_cert_path != new_spec.tls_ca_cert_path
            || old_spec.proxy_protocol != new_spec.proxy_protocol
            || (new_spec.kind == ListenerKind::Quic
                && old_spec.max_connections != new_spec.max_connections);

        let should_run = patch.enabled.unwrap_or(was_running);
        if !should_run {
            let old_handle = self.take_running_handle(id);
            stop_handle(old_handle).await;
            return self.commit_stopped_spec(id, new_spec, addr_changed);
        }

        if was_running && !needs_rebind {
            let mut entry = self
                .entries
                .get_mut(id)
                .ok_or_else(|| ListenerError::NotFound(id.to_string()))?;
            entry
                .opts
                .set_limits(new_spec.max_connections, new_spec.max_conn_rate);
            entry.spec = new_spec;
            return Ok(entry.to_info());
        }

        let broker = self.upgrade_broker()?;
        if addr_changed {
            let started = spawn_listener(&broker, &new_spec, None).await?;
            stop_handle(self.take_running_handle(id)).await;
            return self.commit_started_spec(id, new_spec, started);
        }

        // Reusing the socket address requires a stop. Check TLS before giving it up.
        if was_running && new_spec.kind.requires_tls_files() {
            build_listener_tls(&new_spec)?;
        }
        stop_handle(self.take_running_handle(id)).await;
        let reuse_addr = last_bound.as_deref();
        match spawn_listener(&broker, &new_spec, reuse_addr).await {
            Ok(started) => self.commit_started_spec(id, new_spec, started),
            Err(error) => {
                if was_running {
                    let rollback = spawn_listener(&broker, &old_spec, reuse_addr)
                        .await
                        .and_then(|started| self.commit_started_spec(id, old_spec, started));
                    if let Err(rollback_error) = rollback {
                        tracing::error!(id, %error, %rollback_error, "Listener rollback failed");
                    }
                }
                Err(error)
            }
        }
    }

    /// Start a stopped listener (no-op if already running).
    pub async fn start(&self, id: &str) -> Result<ListenerInfo, ListenerError> {
        let _op = self.lifecycle_lock.lock().await;
        let (mut spec, last_bound) = {
            let entry = self
                .entries
                .get(id)
                .ok_or_else(|| ListenerError::NotFound(id.to_string()))?;
            if entry.handle.is_some() {
                return Ok(entry.to_info());
            }
            (entry.spec.clone(), entry.last_bound_addr.clone())
        };
        spec.enabled = true;
        let broker = self.upgrade_broker()?;
        let started = spawn_listener(&broker, &spec, last_bound.as_deref()).await?;
        self.commit_started_spec(id, spec, started)
    }

    /// Stop a running listener cleanly via its `watch::Sender<bool>` shutdown channel.
    pub async fn stop(&self, id: &str) -> Result<ListenerInfo, ListenerError> {
        let _op = self.lifecycle_lock.lock().await;
        if !self.entries.contains_key(id) {
            return Err(ListenerError::NotFound(id.to_string()));
        }
        let old_handle = self.take_running_handle(id);
        stop_handle(old_handle).await;
        let mut entry = self
            .entries
            .get_mut(id)
            .ok_or_else(|| ListenerError::NotFound(id.to_string()))?;
        entry.spec.enabled = false;
        entry.bound_addr = None;
        entry.tls_acceptor = None;
        Ok(entry.to_info())
    }

    /// Restart a listener by cleanly stopping its accept loop and re-binding.
    pub async fn restart(&self, id: &str) -> Result<ListenerInfo, ListenerError> {
        let _op = self.lifecycle_lock.lock().await;
        let (mut spec, last_bound) = {
            let entry = self
                .entries
                .get(id)
                .ok_or_else(|| ListenerError::NotFound(id.to_string()))?;
            (entry.spec.clone(), entry.last_bound_addr.clone())
        };
        let old_handle = self.take_running_handle(id);
        stop_handle(old_handle).await;
        spec.enabled = true;
        let broker = self.upgrade_broker()?;
        let started = spawn_listener(&broker, &spec, last_bound.as_deref()).await?;
        self.commit_started_spec(id, spec, started)
    }

    /// Stop (if running) and permanently remove a listener from the manager.
    pub async fn delete(&self, id: &str) -> Result<ListenerInfo, ListenerError> {
        let _op = self.lifecycle_lock.lock().await;
        let old_handle = self.take_running_handle(id);
        stop_handle(old_handle).await;
        let (_, mut record) = self
            .entries
            .remove(id)
            .ok_or_else(|| ListenerError::NotFound(id.to_string()))?;
        record.spec.enabled = false;
        record.bound_addr = None;
        record.opts.running.store(false, Ordering::Release);
        Ok(record.to_info())
    }

    /// Release registry shard guards before reading any certificate files.
    pub(crate) fn snapshot_running_tls(&self) -> Vec<(String, ReloadableTlsAcceptor)> {
        self.entries
            .iter()
            .filter(|entry| entry.handle.is_some() && entry.opts.running.load(Ordering::Acquire))
            .filter_map(|entry| Some((entry.key().clone(), entry.tls_acceptor.clone()?)))
            .collect()
    }

    /// Hot-reload all running TLS/WSS listeners if every certificate validates.
    pub fn reload_all_tls(&self) -> io::Result<Option<u64>> {
        crate::tls::reload_tls_batch(self.snapshot_running_tls(), None)
    }

    /// Signal every running listener task to shut down immediately (called on broker shutdown).
    pub fn shutdown_all(&self) {
        for mut entry in self.entries.iter_mut() {
            entry.opts.running.store(false, Ordering::Release);
            if let Some(handle) = entry.handle.take() {
                let _ = handle.shutdown_tx.send(true);
            }
            entry.bound_addr = None;
            entry.tls_acceptor = None;
        }
    }

    fn take_running_handle(&self, id: &str) -> Option<RunningHandle> {
        let mut entry = self.entries.get_mut(id)?;
        entry.opts.running.store(false, Ordering::Release);
        entry.bound_addr = None;
        entry.tls_acceptor = None;
        entry.handle.take()
    }

    fn commit_stopped_spec(
        &self,
        id: &str,
        spec: ListenerSpec,
        clear_last_bound: bool,
    ) -> Result<ListenerInfo, ListenerError> {
        let mut entry = self
            .entries
            .get_mut(id)
            .ok_or_else(|| ListenerError::NotFound(id.to_string()))?;
        entry
            .opts
            .set_limits(spec.max_connections, spec.max_conn_rate);
        if clear_last_bound {
            entry.last_bound_addr = None;
        }
        entry.bound_addr = None;
        entry.tls_acceptor = None;
        entry.spec = spec;
        Ok(entry.to_info())
    }

    fn commit_started_spec(
        &self,
        id: &str,
        spec: ListenerSpec,
        started: StartedListener,
    ) -> Result<ListenerInfo, ListenerError> {
        let mut entry = self
            .entries
            .get_mut(id)
            .ok_or_else(|| ListenerError::NotFound(id.to_string()))?;
        entry.spec = spec;
        entry.opts = started.opts;
        entry.last_bound_addr = Some(started.bound_addr.clone());
        entry.bound_addr = Some(started.bound_addr);
        entry.tls_acceptor = started.tls_acceptor;
        entry.quic_stats = started.quic_stats;
        entry.handle = Some(started.handle);
        Ok(entry.to_info())
    }
}

fn apply_patch(base: &ListenerSpec, patch: &ListenerPatch) -> ListenerSpec {
    let mut next = base.clone();
    if let Some(addr) = &patch.bind_addr {
        next.bind_addr = addr.clone();
    }
    if let Some(en) = patch.enabled {
        next.enabled = en;
    }
    if let Some(mc) = patch.max_connections {
        next.max_connections = mc;
    }
    if let Some(mr) = patch.max_conn_rate {
        next.max_conn_rate = mr;
    }
    if let Some(ws_path) = &patch.ws_path {
        next.ws_path = ws_path.clone();
    }
    if let Some(cert) = &patch.tls_cert_path {
        next.tls_cert_path = opt_non_empty(cert);
    }
    if let Some(key) = &patch.tls_key_path {
        next.tls_key_path = opt_non_empty(key);
    }
    if let Some(ca) = &patch.tls_ca_cert_path {
        next.tls_ca_cert_path = opt_non_empty(ca);
    }
    if let Some(pp) = patch.proxy_protocol {
        next.proxy_protocol = pp;
    }
    next
}

fn opt_non_empty(s: &str) -> Option<String> {
    if s.trim().is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

async fn stop_handle(handle: Option<RunningHandle>) {
    let Some(h) = handle else {
        return;
    };
    let _ = h.shutdown_tx.send(true);
    let abort_handle = h.task.abort_handle();
    if tokio::time::timeout(STOP_JOIN_TIMEOUT, h.task)
        .await
        .is_err()
    {
        abort_handle.abort();
    }
}

fn bind_with_ephemeral_reuse(
    id: &str,
    spec_addr: &str,
    reuse_addr: Option<&str>,
    backlog: u32,
) -> Result<(tokio::net::TcpListener, String), ListenerError> {
    let is_ephemeral = spec_addr
        .parse::<SocketAddr>()
        .is_ok_and(|sa| sa.port() == 0);
    if is_ephemeral {
        if let Some(prev) = reuse_addr {
            if let Ok(listener) = bind_addr(prev, backlog) {
                let bound = listener
                    .local_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| prev.to_string());
                return Ok((listener, bound));
            }
        }
    }
    let listener = bind_addr(spec_addr, backlog).map_err(|source| ListenerError::BindFailed {
        id: id.to_string(),
        addr: spec_addr.to_string(),
        source,
    })?;
    let bound = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| spec_addr.to_string());
    Ok((listener, bound))
}

async fn spawn_listener(
    broker: &Arc<Broker>,
    spec: &ListenerSpec,
    reuse_addr: Option<&str>,
) -> Result<StartedListener, ListenerError> {
    let tcp_backlog = broker.config_snapshot().tcp_backlog;
    let opts = Arc::new(ListenerRuntimeOpts::from_spec(spec));
    opts.running.store(true, Ordering::Release);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    match spec.kind {
        ListenerKind::Tcp => {
            let (listener, bound_addr) =
                bind_with_ephemeral_reuse(&spec.id, &spec.bind_addr, reuse_addr, tcp_backlog)?;
            let b = Arc::clone(broker);
            let o = Arc::clone(&opts);
            let task = tokio::spawn(async move {
                let _ = serve_tcp_managed(b, listener, o.clone(), shutdown_rx).await;
                o.running.store(false, Ordering::Release);
            });
            Ok(StartedListener {
                opts,
                bound_addr,
                tls_acceptor: None,
                quic_stats: None,
                handle: RunningHandle { shutdown_tx, task },
            })
        }
        ListenerKind::Tls => {
            let acc = build_listener_tls(spec)?;
            let (listener, bound_addr) =
                bind_with_ephemeral_reuse(&spec.id, &spec.bind_addr, reuse_addr, tcp_backlog)?;
            let b = Arc::clone(broker);
            let o = Arc::clone(&opts);
            let acc_c = acc.clone();
            let task = tokio::spawn(async move {
                let _ = serve_tls_managed(b, listener, acc_c, o.clone(), shutdown_rx).await;
                o.running.store(false, Ordering::Release);
            });
            Ok(StartedListener {
                opts,
                bound_addr,
                tls_acceptor: Some(acc),
                quic_stats: None,
                handle: RunningHandle { shutdown_tx, task },
            })
        }
        ListenerKind::Ws | ListenerKind::Wss => {
            let acc = if spec.kind == ListenerKind::Wss {
                Some(build_listener_tls(spec)?)
            } else {
                None
            };
            let (listener, bound_addr) =
                bind_with_ephemeral_reuse(&spec.id, &spec.bind_addr, reuse_addr, tcp_backlog)?;
            let b = Arc::clone(broker);
            let o = Arc::clone(&opts);
            let acc_c = acc.clone();
            let task = tokio::spawn(async move {
                let _ = serve_ws_managed(b, listener, acc_c, o.clone(), shutdown_rx).await;
                o.running.store(false, Ordering::Release);
            });
            Ok(StartedListener {
                opts,
                bound_addr,
                tls_acceptor: acc,
                quic_stats: None,
                handle: RunningHandle { shutdown_tx, task },
            })
        }
        ListenerKind::Quic => {
            spawn_quic_listener(broker, spec, reuse_addr, opts, shutdown_tx, shutdown_rx).await
        }
    }
}

async fn spawn_quic_listener(
    broker: &Arc<Broker>,
    spec: &ListenerSpec,
    reuse_addr: Option<&str>,
    opts: Arc<ListenerRuntimeOpts>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<StartedListener, ListenerError> {
    let target_addr = match reuse_addr {
        Some(prev)
            if spec
                .bind_addr
                .parse::<SocketAddr>()
                .is_ok_and(|sa| sa.port() == 0) =>
        {
            prev.to_string()
        }
        _ => spec.bind_addr.clone(),
    };
    let cfg = broker.config_snapshot();
    let qcfg = QuicConfig {
        listen_addr: target_addr,
        cert_path: spec.tls_cert_path.clone(),
        key_path: spec.tls_key_path.clone(),
        max_connections: spec.max_connections,
        max_packet_size: cfg.max_packet_size,
        channel_capacity: cfg.channel_capacity,
        ..QuicConfig::default()
    };
    let bridge = BridgeHandle::from_weak(Arc::downgrade(broker) as Weak<dyn GatewayBridge>);
    let stats = Arc::new(GatewayStats::default());
    let clients = Arc::new(DashMap::<String, GatewayClientInfo>::new());
    let (local_addr, _certs, inner_task) =
        start_quic_gateway(qcfg, bridge, Arc::clone(&stats), clients, shutdown_rx)
            .await
            .map_err(|e| ListenerError::QuicFailed {
                id: spec.id.clone(),
                message: e.to_string(),
            })?;
    let o = Arc::clone(&opts);
    let task = tokio::spawn(async move {
        let _ = inner_task.await;
        o.running.store(false, Ordering::Release);
    });
    Ok(StartedListener {
        opts,
        bound_addr: local_addr.to_string(),
        tls_acceptor: None,
        quic_stats: Some(stats),
        handle: RunningHandle { shutdown_tx, task },
    })
}

fn build_listener_tls(spec: &ListenerSpec) -> Result<ReloadableTlsAcceptor, ListenerError> {
    let cert = spec
        .tls_cert_path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ListenerError::TlsFailed {
            id: spec.id.clone(),
            message: "missing tls_cert_path".to_string(),
        })?;
    let key = spec
        .tls_key_path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ListenerError::TlsFailed {
            id: spec.id.clone(),
            message: "missing tls_key_path".to_string(),
        })?;
    ReloadableTlsAcceptor::from_paths(cert, key, spec.tls_ca_cert_path.as_deref()).map_err(|e| {
        ListenerError::TlsFailed {
            id: spec.id.clone(),
            message: e.to_string(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_rejects_unsupported_security_and_partial_tls_options() {
        let base = ListenerSpec {
            kind: ListenerKind::Quic,
            ..ListenerSpec::tcp("quic:test", "127.0.0.1:0")
        };
        assert!(base.validate().is_ok());
        for spec in [
            ListenerSpec {
                tls_ca_cert_path: Some("ca.pem".into()),
                ..base.clone()
            },
            ListenerSpec {
                tls_cert_path: Some("cert.pem".into()),
                ..base.clone()
            },
            ListenerSpec {
                tls_key_path: Some("key.pem".into()),
                ..base.clone()
            },
            ListenerSpec {
                proxy_protocol: true,
                ..base.clone()
            },
            ListenerSpec {
                max_conn_rate: 1,
                ..base.clone()
            },
        ] {
            assert!(matches!(
                spec.validate(),
                Err(ListenerError::InvalidConfig(_))
            ));
        }
    }

    #[tokio::test]
    async fn tls_reload_validates_static_and_running_managed_listeners_before_commit() {
        let broker = Broker::new(Default::default());
        let mgr = &broker.listeners;
        let root = std::env::temp_dir().join(format!("relayx-tls-batch-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pem = root.join("cert.pem");
        let key = root.join("key.pem");
        let other = root.join("other.pem");
        std::fs::write(&pem, cert.cert.pem()).unwrap();
        std::fs::write(&key, cert.key_pair.serialize_pem()).unwrap();
        std::fs::copy(&pem, &other).unwrap();
        let fixed =
            ReloadableTlsAcceptor::from_paths(pem.to_str().unwrap(), key.to_str().unwrap(), None)
                .unwrap();
        let current = fixed.current();
        broker.set_tls_acceptor(fixed.clone());
        for (id, path) in [
            ("ssl:good", &pem),
            ("ssl:default", &pem),
            ("wss:default", &pem),
            ("ssl:broken", &other),
        ] {
            mgr.create(ListenerSpec {
                kind: if id == "wss:default" {
                    ListenerKind::Wss
                } else {
                    ListenerKind::Tls
                },
                tls_cert_path: Some(path.to_string_lossy().into_owned()),
                tls_key_path: Some(key.to_string_lossy().into_owned()),
                ..ListenerSpec::tcp(id, "127.0.0.1:0")
            })
            .await
            .unwrap();
        }
        let running = mgr.snapshot_running_tls();
        assert_eq!(running.len(), 4);
        let next = root.join("next.pem");
        std::fs::copy(&pem, &next).unwrap();
        broker
            .update_config(serde_json::json!({"tls_cert_path": next, "tls_key_path": key}))
            .unwrap();
        std::fs::write(&other, "broken").unwrap();
        assert!(broker.reload_tls_certs().is_err());
        assert!(mgr.reload_all_tls().is_err());
        assert_eq!(fixed.reload_count(), 0);
        assert!(Arc::ptr_eq(&current, &fixed.current()));
        assert!(running.iter().all(|(_, acc)| acc.reload_count() == 0));
        mgr.stop("ssl:broken").await.unwrap();
        assert_eq!(mgr.snapshot_running_tls().len(), 3);
        assert_eq!(mgr.reload_all_tls().unwrap(), Some(1));
        assert_eq!(broker.reload_tls_certs().unwrap(), 2);
        assert_eq!(fixed.reload_count(), 1);
        assert_eq!(fixed.cert_path().as_deref(), next.to_str());
        for (id, acc) in mgr.snapshot_running_tls() {
            let expected = if id == "ssl:good" { &pem } else { &next };
            assert_eq!(acc.cert_path().as_deref(), expected.to_str());
        }
        mgr.shutdown_all();
        assert!(mgr.snapshot_running_tls().is_empty());
        assert!(mgr.entries.iter().all(|e| e.tls_acceptor.is_none()));
        std::fs::remove_dir_all(root).unwrap();
    }
}
