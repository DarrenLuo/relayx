//! Central Broker facade mirroring `emqx_broker.erl` with full enterprise integration:
//! - Core+Replicant clustering (`relayx-cluster`)
//! - Security AuthN/AuthZ/Banned/Limiter (`relayx-security`)
//! - Crash-safe WAL persistence (`relayx-storage`)
//! - SQL Rule Engine & Bridges (`relayx-rule-engine`, `relayx-bridges`)
//! - `$SYS/brokers/{node}/...` system topics and OpenTelemetry tracing/metrics.

mod admin;
mod backup;
mod cluster_cb;
mod enterprise;
mod events;
mod gateway_bridge;
mod lifecycle;
mod mq_streams;
mod pipelines;
mod plugin_auth_bridge;
mod publish;
mod runtime_config;
mod storage_init;

pub use backup::{
    BackupImportCounts, BackupImportError, BackupRetainedItem, BrokerBackupBundle,
    BACKUP_BUNDLE_FORMAT,
};
pub(crate) use publish::PublishError;
pub use publish::{PublishOrigin, RuleEvalPolicy};

use self::enterprise::ClusterLinkInboundBridge;
pub(crate) use self::mq_streams::StreamReplay;
use self::mq_streams::{wire_mq_dlq_callback, MqStreamBridge};
use self::plugin_auth_bridge::GrpcPluginAuthBridge;
use self::storage_init::{hydrate_from_all_stores, open_all_durable_stores};
use crate::cm::ConnectionManager;
use crate::config::{BrokerConfig, HOT_RELOADABLE_CONFIG_KEYS};
use crate::delayed::DelayedManager;
use crate::exclusive::ExclusiveRegistry;
use crate::listener_mgr::ListenerManager;
use crate::metrics::BrokerMetrics;
use crate::otel::OtelTracer;
use crate::retainer::Retainer;
use crate::router::{Delivery, Message, Router, SessionId};
use crate::tls::ReloadableTlsAcceptor;
use crate::trace::TraceManager;
use ahash::RandomState;
use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::RwLock;
use relayx_bridges::{BridgeManager, BridgeMessage};
use relayx_cluster::{parse_queue_topic, parse_stream_topic, ClusterCallbacks, ClusterEngine};
use relayx_exhook::{ExHookManager, PluginManager};
use relayx_gateway::{
    A2aRegistry, ExtSubManager, GatewayBridge, GatewayClientInfo, GatewayManager,
};
use relayx_proto::{parse_exclusive_filter, MqttStr, QoS, ReasonCode, SubOptions};
use relayx_rule_engine::RuleEngine;
use relayx_security::SecurityEngine;
use relayx_storage::{
    DurableSessionStore, DurableTimerStore, FileTransferManager, SegmentedDurableStorage,
    StorageBackend,
};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

/// Serializable view of an active subscription for `/api/v5/subscriptions`.
#[derive(Debug, Clone, Serialize)]
pub struct SubscriptionView {
    /// Subscribed MQTT client identifier.
    pub clientid: String,
    /// Subscription topic filter.
    pub topic: String,
    /// Maximum granted QoS (`0`, `1`, `2`).
    pub qos: u8,
    /// MQTT 5.0 No-Local flag (`0` or `1`).
    pub nl: u8,
    /// MQTT 5.0 Retain-As-Published flag (`0` or `1`).
    pub rap: u8,
    /// MQTT 5.0 Retain-Handling option (`0`, `1`, or `2`).
    pub rh: u8,
    /// Cluster node identifier hosting this subscription.
    pub node: String,
}

pub(super) struct GatewaySessionState {
    pub(super) session_id: SessionId,
    pub(super) info: Option<GatewayClientInfo>,
    pub(super) subs: DashMap<String, tokio::task::JoinHandle<()>, RandomState>,
}

/// Validates, persists and applies replicated credentials while management is attached.
pub trait MgmtAuthSyncHook: Send + Sync + 'static {
    /// Create or replace a dashboard user.
    fn on_dashboard_user_put(&self, user: relayx_cluster::ReplicatedDashboardUser);
    /// Delete a dashboard user by login name.
    fn on_dashboard_user_del(&self, username: &str);
    /// Revoke a token until its Unix expiry time in seconds.
    fn on_jwt_revoke(&self, jti: &str, expires_at_secs: u64);
    /// Create or replace a management API key.
    fn on_api_key_put(&self, key: relayx_cluster::ReplicatedApiKey);
    /// Delete an API key by application ID.
    fn on_api_key_del(&self, app_id: &str);
}

/// Central MQTT broker instance coordinating routing, sessions, clustering, security,
/// persistence, SQL rules, data bridges, gateways, ExHook/plugins, and telemetry.
pub struct Broker {
    mgmt_auth_hook: RwLock<Option<Weak<dyn MgmtAuthSyncHook>>>,
    base_config: Arc<BrokerConfig>,
    runtime_config: RwLock<Arc<BrokerConfig>>,
    /// Hybrid exact-map + wildcard trie + shared subscription topic router.
    pub router: Router,
    /// Retained message store with expiry support.
    pub retainer: Retainer,
    /// `$delayed/{DelayInterval}/{Topic}` timer registry.
    pub delayed: DelayedManager,
    /// `$exclusive/{TopicFilter}` single-owner lock registry.
    pub exclusive: ExclusiveRegistry,
    /// Live client/topic/IP event tracer.
    pub trace: TraceManager,
    /// OpenTelemetry OTLP/HTTP distributed tracer and metrics exporter.
    pub otel: OtelTracer,
    /// Active connection & parked persistent session manager.
    pub cm: ConnectionManager,
    /// Dynamic runtime listener lifecycle manager (TCP, TLS, WS, WSS, QUIC).
    pub listeners: Arc<ListenerManager>,
    /// Lock-free atomic broker metrics.
    pub metrics: BrokerMetrics,
    /// Core+Replicant Raft clustering engine.
    pub cluster: Arc<ClusterEngine>,
    /// Authentication, ACL, rate limiting, namespaces, and overload protection engine.
    pub security: Arc<SecurityEngine>,
    /// SQL rule engine, schema validation, and message transformations.
    pub rules: Arc<RuleEngine>,
    /// Outbound/inbound external data bridges manager.
    pub bridges: Arc<BridgeManager>,
    /// Multi-protocol IoT gateway manager (QUIC, MQTT-SN, CoAP, STOMP, LwM2M, automotive, etc.).
    pub gateways: Arc<GatewayManager>,
    /// Agent-to-Agent (A2A) agent card registry (`$a2a/v1/...`).
    pub a2a: Arc<A2aRegistry>,
    /// External subscriptions manager (`emqx_extsub`).
    pub extsub: Arc<ExtSubManager>,
    /// External gRPC/HTTP hook manager.
    pub exhook: Arc<ExHookManager>,
    exhook_notify_sem: Arc<tokio::sync::Semaphore>,
    /// Native/bytecode plugin manager.
    pub plugins: Arc<PluginManager>,
    /// Chunked `$file/` MQTT file transfer storage manager.
    pub file_transfer: Arc<FileTransferManager>,
    /// Bound the number of file commands submitted to the blocking pool.
    pub(crate) file_io_sem: Arc<tokio::sync::Semaphore>,
    /// Optional trait-object WAL persistence backend.
    pub storage: Option<Arc<dyn StorageBackend>>,
    /// Optional segmented durable storage engine (when `data_dir` is configured).
    pub durable_storage: Option<Arc<SegmentedDurableStorage>>,
    /// Optional crash-safe delayed publish timer store (when `data_dir` is configured).
    pub durable_timers: Option<Arc<DurableTimerStore>>,
    /// Optional crash-safe offline persistent session & inflight store (when `data_dir` is configured).
    pub durable_sessions: Option<Arc<DurableSessionStore>>,
    pub(super) subscriptions: DashMap<(MqttStr, MqttStr), SubOptions, RandomState>,
    pub(super) gateway_sessions: DashMap<String, Arc<GatewaySessionState>, RandomState>,
    mq_streams: MqStreamBridge,
    pub(super) accepting: AtomicBool,
    pub(super) shutting_down: AtomicBool,
    pub(super) tls_acceptor: RwLock<Option<ReloadableTlsAcceptor>>,
    pub(super) sweepers_stop: watch::Sender<bool>,
    pub(super) self_weak: OnceLock<Weak<Self>>,
    started_at: Instant,
}

impl Broker {
    /// Construct a broker, panicking on invalid runtime limits.
    /// Storage or cluster initialization errors are logged and surfaced on `cluster.start()`.
    pub fn new(config: BrokerConfig) -> Arc<Self> {
        Self::build_inner(config, false).expect("invalid broker configuration")
    }

    /// Fallible production constructor validating durable storage, Raft WAL, and inter-node mTLS
    /// immediately on startup.
    pub fn try_new(config: BrokerConfig) -> std::io::Result<Arc<Self>> {
        Self::build_inner(config, true)
    }

    fn build_inner(mut config: BrokerConfig, strict: bool) -> std::io::Result<Arc<Self>> {
        config
            .validate()
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
        if config.security.node_name == "relayx@127.0.0.1"
            && config.cluster.node_id != "relayx@127.0.0.1"
        {
            config.security.node_name = config.cluster.node_id.clone();
        }
        let opened = open_all_durable_stores(&config, strict)?;
        let durable_storage = opened.durable_storage;
        let storage = opened.storage;
        let durable_timers = opened.durable_timers;
        let durable_sessions = opened.durable_sessions;

        let security = if strict {
            SecurityEngine::try_new(config.security.clone(), storage.clone())
                .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?
        } else {
            SecurityEngine::new(config.security.clone(), storage.clone())
        };
        let rules = RuleEngine::new(storage.clone());
        let bridges = BridgeManager::new();
        let gateways = GatewayManager::new();
        let a2a = Arc::new(A2aRegistry::new());
        let extsub = Arc::new(ExtSubManager::new());
        let (sweepers_stop, a2a_sweeper_rx) = watch::channel(false);
        let cluster = init_cluster_engine(&config, strict)?;
        let exhook = Arc::new(ExHookManager::new(config.cluster.node_id.clone()));
        let plugins = Arc::new(PluginManager::new(Arc::clone(&exhook)));
        let file_transfer = init_file_transfer(&config, strict)?;
        let otel = OtelTracer::new(config.otel.clone());

        let config = Arc::new(config);
        let broker = Arc::new(Self {
            mgmt_auth_hook: RwLock::new(None),
            file_io_sem: Arc::new(tokio::sync::Semaphore::new(
                config.file_transfer.max_concurrent_transfers.clamp(8, 64),
            )),
            exhook_notify_sem: Arc::new(tokio::sync::Semaphore::new(
                config.exhook_notify_concurrency,
            )),
            retainer: Retainer::with_storage(
                storage.clone(),
                config.max_retained_messages,
                config.max_retained_bytes,
            ),
            runtime_config: RwLock::new(Arc::clone(&config)),
            base_config: config,
            router: Router::new(),
            delayed: DelayedManager::with_timer_store(
                100_000,
                storage.clone(),
                durable_timers.clone(),
            ),
            exclusive: ExclusiveRegistry::new(),
            trace: TraceManager::new(),
            otel,
            cm: ConnectionManager::new(),
            listeners: Arc::new(ListenerManager::new()),
            metrics: BrokerMetrics::default(),
            cluster,
            security,
            rules,
            bridges,
            gateways,
            a2a,
            extsub,
            exhook,
            plugins,
            file_transfer,
            storage,
            durable_storage,
            durable_timers,
            durable_sessions,
            subscriptions: DashMap::with_hasher(RandomState::new()),
            gateway_sessions: DashMap::with_hasher(RandomState::new()),
            mq_streams: MqStreamBridge::new(),
            accepting: AtomicBool::new(true),
            shutting_down: AtomicBool::new(false),
            tls_acceptor: RwLock::new(None),
            sweepers_stop,
            self_weak: OnceLock::new(),
            started_at: Instant::now(),
        });
        let _ = broker.self_weak.set(Arc::downgrade(&broker));
        broker.listeners.attach_broker(Arc::downgrade(&broker));

        wire_subsystem_callbacks(&broker);
        if tokio::runtime::Handle::try_current().is_ok() {
            broker.spawn_retainer_sweeper();
            drop(
                broker
                    .a2a
                    .spawn_expiry_sweeper(Duration::from_secs(5), a2a_sweeper_rx),
            );
        }
        hydrate_from_all_stores(&broker, strict)?;
        broker.attach_cluster_callbacks();
        Ok(broker)
    }

    pub(crate) fn spawn_exhook_notification<F>(&self, build: impl FnOnce(Arc<ExHookManager>) -> F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let Ok(permit) = self.exhook_notify_sem.clone().try_acquire_owned() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let notification = build(self.exhook.clone());
        handle.spawn(async move {
            let _permit = permit;
            notification.await;
        });
    }

    fn attach_cluster_callbacks(self: &Arc<Self>) {
        // A broker WAL may extend past the last compacted Raft snapshot. Keep
        // those local writes until OpenRaft replays the committed suffix.
        let newer = self.newer_retained_records();
        self.cluster
            .set_callbacks(Arc::downgrade(self) as Weak<dyn ClusterCallbacks>);
        for msg in newer {
            self.store_retained_publish(&msg, None, false);
        }
        self.metrics
            .retained_count
            .store(self.retainer.len() as u64, Ordering::Relaxed);
    }

    fn newer_retained_records(&self) -> Vec<Arc<Message>> {
        let (Some(storage), Some(dir)) = (&self.storage, &self.cluster.options.raft_data_dir)
        else {
            return Vec::new();
        };
        if !self.cluster.config.enabled || self.retainer.is_empty() {
            return Vec::new();
        }
        // The wire message carries no timestamp. Only records written strictly
        // after the snapshot file are known to postdate its committed cut.
        let Some(cut) = std::fs::metadata(dir.join("raft.snap"))
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        else {
            return Vec::new();
        };
        let Ok(wal) = storage.load_snapshot() else {
            return Vec::new();
        };
        wal.retained
            .into_values()
            .filter(|r| u128::from(r.stored_at_ms) > cut.as_millis())
            .flat_map(|r| self.retainer.match_filter(&r.topic))
            .collect()
    }

    /// Return broker process uptime in whole seconds.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Attach the local management service to replicated credential callbacks.
    pub fn set_mgmt_auth_sync_hook(&self, hook: Weak<dyn MgmtAuthSyncHook>) {
        *self.mgmt_auth_hook.write() = Some(hook);
    }

    /// Snapshot the effective runtime configuration without copying its contents.
    #[inline]
    pub fn config_snapshot(&self) -> Arc<BrokerConfig> {
        Arc::clone(&self.runtime_config.read())
    }

    /// Read current runtime broker configuration (for `/api/v5/configs`).
    pub fn get_config(&self) -> BrokerConfig {
        (*self.config_snapshot()).clone()
    }

    /// Update slow subscriber tracking and the runtime snapshot in the same write.
    pub fn sync_slow_subs_config(&self, cfg: &relayx_security::SlowSubsConfig) {
        let mut config = self.runtime_config.write();
        self.security.slow_subs.update_config(cfg);
        Arc::make_mut(&mut config).security.slow_subs = self.security.slow_subs.config_snapshot();
    }

    /// Validate a partial or full configuration against the current runtime snapshot.
    pub fn validate_config_patch(&self, patch: &serde_json::Value) -> Result<BrokerConfig, String> {
        Self::validated_config(&self.config_snapshot(), patch)
    }

    fn validated_config(
        cfg: &BrokerConfig,
        patch: &serde_json::Value,
    ) -> Result<BrokerConfig, String> {
        let src = patch
            .as_object()
            .ok_or("config patch must be a JSON object")?;
        let mut current = serde_json::to_value(cfg).map_err(|e| e.to_string())?;
        for (key, value) in src {
            let prev = current
                .get_mut(key)
                .ok_or_else(|| format!("unknown config key: {key}"))?;
            if !crate::config::json_values_equivalent(prev, value) {
                if !HOT_RELOADABLE_CONFIG_KEYS.contains(&key.as_str()) {
                    return Err(format!("changing {key} requires a restart"));
                }
                *prev = value.clone();
            }
        }
        let updated: BrokerConfig = serde_json::from_value(current).map_err(|e| e.to_string())?;
        updated.validate()?;
        Ok(updated)
    }

    /// Validate and apply a runtime configuration update atomically.
    pub fn update_config(&self, patch: serde_json::Value) -> Result<BrokerConfig, String> {
        // Serialize read-modify-write so concurrent partial patches compose.
        let cfg = self.runtime_config.upgradable_read();
        let updated = Self::validated_config(&cfg, &patch)?;
        if let Some(path) = self.runtime_config_path() {
            self.persist_runtime_config(&path, &updated, self.cluster_config())
                .map_err(|err| err.to_string())?;
        }
        let next = Arc::new(updated.clone());
        *parking_lot::RwLockUpgradableReadGuard::upgrade(cfg) = next;
        Ok(updated)
    }

    /// Subscribe a client, enforcing `$exclusive/{TopicFilter}` single-client ownership
    /// and recording the subscription for `/api/v5/subscriptions`.
    pub fn subscribe_client(
        &self,
        client_id: &MqttStr,
        filter: &MqttStr,
        session_id: SessionId,
        opts: SubOptions,
        tx: mpsc::Sender<Delivery>,
    ) -> Result<bool, ReasonCode> {
        // The router indexes an exclusive subscription by its inner filter.
        let exclusive = parse_exclusive_filter(filter.as_str());
        let sibling = match exclusive {
            Some(inner) => MqttStr::from(inner),
            None => MqttStr::from(format!("$exclusive/{filter}")),
        };
        if self
            .subscriptions
            .contains_key(&(client_id.clone(), sibling))
        {
            return Err(ReasonCode::TopicFilterInvalid);
        }
        if let Some(qname) = parse_queue_topic(filter.as_str()) {
            let guard = self.mq_streams.lifecycle.read();
            if self.cluster.mq.get_queue(qname).is_none() {
                return Err(ReasonCode::TopicFilterInvalid);
            }
            let is_new = self
                .mq_streams
                .register_queue_consumer(qname, client_id, session_id, opts, tx);
            if is_new {
                self.metrics
                    .subscriptions_active
                    .fetch_add(1, Ordering::Relaxed);
            }
            self.subscriptions
                .insert((client_id.to_compact(), filter.to_compact()), opts);
            drop(guard);
            self.dispatch_queue_leases(qname);
            return Ok(is_new);
        }
        if let Some(sname) = parse_stream_topic(filter.as_str()) {
            if self.cluster.streams.get_stream(sname).is_none() {
                return Err(ReasonCode::TopicFilterInvalid);
            }
        }
        if let Some(inner) = exclusive {
            if !self.exclusive.try_acquire(inner, client_id.as_str()) {
                return Err(ReasonCode::TopicFilterInvalid);
            }
        }
        let is_new = self.subscribe(filter, session_id, opts, tx);
        self.subscriptions
            .insert((client_id.to_compact(), filter.to_compact()), opts);
        Ok(is_new)
    }

    /// Unsubscribe a client, releasing any `$exclusive/` lock, `$q/` consumer, and subscription records.
    pub fn unsubscribe_client(
        &self,
        client_id: &MqttStr,
        filter: &str,
        session_id: SessionId,
    ) -> bool {
        let key = (client_id.clone(), MqttStr::from(filter));
        if self.subscriptions.remove(&key).is_none() {
            return false;
        }
        if let Some(qname) = parse_queue_topic(filter) {
            let removed = self
                .mq_streams
                .remove_queue_consumer(qname, client_id, session_id);
            if removed {
                self.metrics
                    .subscriptions_active
                    .fetch_sub(1, Ordering::Relaxed);
            }
            return removed;
        }
        if let Some(inner) = parse_exclusive_filter(filter) {
            self.exclusive.release(inner, client_id.as_str());
        }
        self.unsubscribe(filter, session_id)
    }

    /// Remove tracked subscription metadata, `$q/` consumers, and exclusive locks for a destroyed session.
    pub fn remove_client_subscription_records(&self, client_id: &MqttStr, filters: &[MqttStr]) {
        for f in filters {
            let key = (client_id.clone(), f.clone());
            self.subscriptions.remove(&key);
            if let Some(qname) = parse_queue_topic(f.as_str()) {
                self.mq_streams
                    .remove_client_from_queue(qname, client_id.as_str());
            }
            if let Some(inner) = parse_exclusive_filter(f.as_str()) {
                self.exclusive.release(inner, client_id.as_str());
            }
        }
    }

    /// List all active subscriptions on this node (for `/api/v5/subscriptions`).
    pub fn list_subscriptions(&self) -> Vec<SubscriptionView> {
        let (mut out, _) = self.list_subscriptions_page(None, None, None, 0, usize::MAX);
        out.sort_by(|a, b| a.clientid.cmp(&b.clientid).then(a.topic.cmp(&b.topic)));
        out
    }

    /// Return a window of matching subscriptions in registry order and the total match count.
    /// A topic matches an identical filter or any filter that subscribes to the topic.
    pub fn list_subscriptions_page(
        &self,
        topic: Option<&str>,
        clientid: Option<&str>,
        qos: Option<u8>,
        offset: usize,
        limit: usize,
    ) -> (Vec<SubscriptionView>, usize) {
        let mut total = 0;
        let mut page = Vec::new();
        for entry in &self.subscriptions {
            let (cid, filter) = entry.key();
            let opts = entry.value();
            if clientid.is_some_and(|c| c != cid.as_str())
                || qos.is_some_and(|q| q != opts.qos.as_u8())
                || topic.is_some_and(|t| {
                    t != filter.as_str() && !relayx_proto::topic_matches(t, filter)
                })
            {
                continue;
            }
            if total >= offset && page.len() < limit {
                page.push(SubscriptionView {
                    clientid: cid.to_string(),
                    topic: filter.to_string(),
                    qos: opts.qos.as_u8(),
                    nl: opts.no_local as u8,
                    rap: opts.retain_as_published as u8,
                    rh: opts.retain_handling,
                    node: self.cluster.config.node_id.clone(),
                });
            }
            total += 1;
        }
        (page, total)
    }

    /// List active subscriptions for a single `client_id`.
    pub fn list_client_subscriptions(&self, client_id: &str) -> Vec<SubscriptionView> {
        let node = &self.cluster.config.node_id;
        self.subscriptions
            .iter()
            .filter(|e| e.key().0.as_str() == client_id)
            .map(|e| {
                let opts = *e.value();
                SubscriptionView {
                    clientid: e.key().0.as_str().to_string(),
                    topic: e.key().1.as_str().to_string(),
                    qos: opts.qos.as_u8(),
                    nl: opts.no_local as u8,
                    rap: opts.retain_as_published as u8,
                    rh: opts.retain_handling,
                    node: node.clone(),
                }
            })
            .collect()
    }

    /// Register a route in the local router and replicate to cluster routing tables if enabled.
    pub fn subscribe(
        &self,
        filter: &MqttStr,
        session_id: SessionId,
        opts: SubOptions,
        tx: mpsc::Sender<Delivery>,
    ) -> bool {
        let is_new = self.router.subscribe(filter, session_id, opts, tx);
        if is_new {
            self.metrics
                .subscriptions_active
                .fetch_add(1, Ordering::Relaxed);
            if self.cluster.config.enabled {
                let cluster_filter =
                    parse_exclusive_filter(filter.as_str()).unwrap_or(filter.as_str());
                self.cluster.on_local_subscribe(cluster_filter);
            }
        }
        is_new
    }

    /// Unregister a route from the local router and cluster routing tables if enabled.
    pub fn unsubscribe(&self, filter: &str, session_id: SessionId) -> bool {
        let existed = self.router.unsubscribe(filter, session_id);
        if existed {
            self.metrics
                .subscriptions_active
                .fetch_sub(1, Ordering::Relaxed);
            if self.cluster.config.enabled {
                let cluster_filter = parse_exclusive_filter(filter).unwrap_or(filter);
                self.cluster.on_local_unsubscribe(cluster_filter);
            }
        }
        existed
    }

    /// Kick a client either on this node or on any remote node in the cluster.
    pub async fn kick_client(&self, client_id: &str) -> bool {
        if self.cm.kick_local(client_id).await {
            return true;
        }
        if self.cluster.config.enabled {
            return self.cluster.kick_client_cluster(client_id).await;
        }
        false
    }
}

fn init_cluster_engine(config: &BrokerConfig, strict: bool) -> std::io::Result<Arc<ClusterEngine>> {
    let cluster_cfg = config.to_cluster_config();
    let cluster_opts = config.to_cluster_options();
    match ClusterEngine::open_with_options(cluster_cfg.clone(), cluster_opts.clone()) {
        Ok(c) => Ok(c),
        Err(e) if strict => Err(e),
        Err(e) => {
            tracing::error!("ClusterEngine initialization error: {}", e);
            Ok(ClusterEngine::with_options(cluster_cfg, cluster_opts))
        }
    }
}

fn init_file_transfer(
    config: &BrokerConfig,
    strict: bool,
) -> std::io::Result<Arc<FileTransferManager>> {
    match FileTransferManager::new(config.file_transfer.clone()) {
        Ok(ft) => Ok(Arc::new(ft)),
        Err(err) if strict => Err(std::io::Error::other(err.to_string())),
        Err(err) => {
            tracing::error!("FileTransferManager initialization error: {}", err);
            let mut disabled = config.file_transfer.clone();
            disabled.enabled = false;
            Ok(Arc::new(
                FileTransferManager::new(disabled)
                    .map_err(|e| std::io::Error::other(e.to_string()))?,
            ))
        }
    }
}

fn wire_subsystem_callbacks(broker: &Arc<Broker>) {
    broker
        .security
        .set_plugin_auth_hook(Arc::new(GrpcPluginAuthBridge::new(
            Arc::clone(broker.bridges.plugin_registry()),
            Arc::downgrade(&broker.security),
        )));
    wire_mq_dlq_callback(broker);
    broker
        .cluster
        .cluster_links
        .set_inbound_callback(Arc::new(ClusterLinkInboundBridge {
            broker: Arc::downgrade(broker),
        }));
    let weak_gw = Arc::downgrade(broker) as Weak<dyn GatewayBridge>;
    broker.gateways.set_weak_bridge(weak_gw.clone());
    broker.extsub.set_weak_bridge(weak_gw);

    let weak_metrics = Arc::downgrade(broker);
    broker.otel.attach_metrics_provider(Arc::new(move || {
        weak_metrics
            .upgrade()
            .map(|b| b.metrics.snapshot())
            .unwrap_or_default()
    }));

    let weak_ft = Arc::downgrade(broker);
    broker
        .file_transfer
        .set_completed_hook(Arc::new(move |info| {
            let Some(b) = weak_ft.upgrade() else { return };
            if !b.router.has_sys_subscribers() {
                return;
            }
            let topic = format!(
                "$SYS/brokers/{}/file_transfer/completed",
                b.cluster.config.node_id
            );
            let payload = serde_json::to_vec(&info).unwrap_or_default();
            let msg = Arc::new(Message {
                topic: MqttStr::from(topic),
                payload: Bytes::from(payload),
                qos: QoS::AtMostOnce,
                retain: false,
                sender_session_id: 0,
                properties: None,
                created_at: Instant::now(),
            });
            b.with_parked_spill(|notify| b.router.dispatch_with(&msg, notify));
        }));

    wire_rule_and_bridge_callbacks(broker);
}

fn wire_rule_and_bridge_callbacks(broker: &Arc<Broker>) {
    let weak_broker = Arc::downgrade(broker);
    broker.rules.set_republish_callback(Arc::new(move |cmd| {
        if let Some(b) = weak_broker.upgrade() {
            let msg = Arc::new(Message {
                topic: MqttStr::from(cmd.topic),
                payload: Bytes::from(cmd.payload),
                qos: QoS::from_u8(cmd.qos).unwrap_or(QoS::AtMostOnce),
                retain: cmd.retain,
                sender_session_id: 0,
                properties: None,
                created_at: Instant::now(),
            });
            b.publish_with_options(
                msg,
                Some("rule_engine"),
                None,
                PublishOrigin::Local,
                RuleEvalPolicy::Skip,
            );
        }
    }));

    let weak_for_bridge_action = Arc::downgrade(broker);
    broker.rules.set_bridge_callback(Arc::new(move |cmd| {
        if let Some(b) = weak_for_bridge_action.upgrade() {
            let mut bmsg = BridgeMessage::new(cmd.topic, cmd.payload);
            bmsg.qos = cmd.qos;
            bmsg.retain = cmd.retain;
            bmsg.client_id = cmd.client_id;
            bmsg.username = cmd.username;
            bmsg.metadata = cmd.output;
            let _ = b.bridges.send_to_bridge(&cmd.bridge_name, bmsg);
        }
    }));

    let weak_for_ingress = Arc::downgrade(broker);
    broker.bridges.set_ingress_callback(Arc::new(move |bmsg| {
        if let Some(b) = weak_for_ingress.upgrade() {
            let msg = Arc::new(Message {
                topic: MqttStr::from(bmsg.topic),
                payload: Bytes::from(bmsg.payload),
                qos: QoS::from_u8(bmsg.qos).unwrap_or(QoS::AtMostOnce),
                retain: bmsg.retain,
                sender_session_id: 0,
                properties: None,
                created_at: Instant::now(),
            });
            let cid = if bmsg.client_id.is_empty() {
                "bridge_ingress"
            } else {
                bmsg.client_id.as_str()
            };
            b.publish_with_options(
                msg,
                Some(cid),
                bmsg.username.as_deref(),
                PublishOrigin::Local,
                RuleEvalPolicy::Evaluate,
            );
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graceful_shutdown_timeout_is_hot_reloadable() {
        let broker = Broker::new(BrokerConfig::default());
        let startup = broker.config_snapshot();
        broker
            .update_config(serde_json::json!({"graceful_shutdown_timeout_secs": 7}))
            .unwrap();
        assert_eq!(broker.config_snapshot().graceful_shutdown_timeout_secs, 7);
        assert_ne!(startup.graceful_shutdown_timeout_secs, 7);
    }

    #[test]
    fn config_patches_validate_before_swapping_and_ignore_cluster_restart_keys() {
        use serde_json::json;
        let broker = Broker::new(Default::default());
        let startup = broker.config_snapshot();
        assert_eq!(
            (
                startup.max_subscriptions,
                startup.max_subscriptions_per_packet
            ),
            (1024, 128)
        );
        for patch in [
            json!({"unknown":true}),
            json!({"listen_addr":"none"}),
            json!({"security":{}}),
            json!({"max_packet_size":255}),
            json!({"receive_maximum":0}),
            json!({"max_inflight":0}),
            json!({"max_mqueue_len":0}),
            json!({"keepalive_multiplier":0.0}),
            json!({"retry_interval_secs":0}),
            json!({"handshake_timeout_secs":0}),
            json!({"channel_capacity":0}),
            json!([]),
        ] {
            assert!(broker.validate_config_patch(&patch).is_err());
            assert!(broker.update_config(patch).is_err());
        }
        assert!(Arc::ptr_eq(&startup, &broker.config_snapshot()));
        let mut full = serde_json::to_value(&*startup).unwrap();
        full["max_packet_size"] = json!(256);
        assert_eq!(
            broker.validate_config_patch(&full).unwrap().max_packet_size,
            256
        );
        assert!(Arc::ptr_eq(&startup, &broker.config_snapshot()));
        broker.update_config(full).unwrap();
        assert_eq!(broker.get_config().max_packet_size, 256);
        assert_eq!(
            startup.max_packet_size,
            BrokerConfig::default().max_packet_size
        );
        broker.apply_cluster_config_patch(
            &[
                ("max_packet_size".into(), "512".into()),
                ("listen_addr".into(), "none".into()),
                ("auto_subscribe_check_acl".into(), "true".into()),
            ]
            .into(),
        );
        broker.apply_cluster_config_patch(
            &[
                ("max_packet_size".into(), "2".into()),
                ("tls_cert_path".into(), "other.pem".into()),
                ("auto_subscribe_check_acl".into(), "false".into()),
            ]
            .into(),
        );
        let cfg = broker.config_snapshot();
        assert_eq!(cfg.max_packet_size, 512);
        assert!(!cfg.auto_subscribe_check_acl);
        assert!(cfg.tls_cert_path.is_none());
        assert_eq!(cfg.listen_addr, startup.listen_addr);
    }

    #[test]
    fn subscription_pages_apply_mqtt_and_identity_filters_before_offset() {
        let broker = Broker::new(Default::default());
        for (id, filter, qos) in [
            ("a", "jobs/+", QoS::AtLeastOnce),
            ("a", "jobs/1", QoS::AtLeastOnce),
            ("b", "jobs/+", QoS::AtLeastOnce),
            ("a", "jobs/#", QoS::AtMostOnce),
            ("a", "other", QoS::AtLeastOnce),
        ] {
            broker.subscriptions.insert(
                (id.into(), filter.into()),
                SubOptions {
                    qos,
                    ..Default::default()
                },
            );
        }
        let (page, total) =
            broker.list_subscriptions_page(Some("jobs/1"), Some("a"), Some(1), 1, 1);
        assert_eq!(total, 2);
        assert_eq!(page.len(), 1);
        assert_eq!((page[0].clientid.as_str(), page[0].qos), ("a", 1));
        assert!(matches!(page[0].topic.as_str(), "jobs/+" | "jobs/1"));
        assert_eq!(
            broker
                .list_subscriptions_page(None, None, None, usize::MAX, 0)
                .1,
            5
        );
    }

    #[tokio::test]
    async fn saturated_exhook_does_not_build_notification() {
        let broker = Broker::new(BrokerConfig {
            exhook_notify_concurrency: 1,
            ..Default::default()
        });
        let permit = broker.exhook_notify_sem.try_acquire().unwrap();
        broker.spawn_exhook_notification(|_| -> std::future::Ready<()> {
            panic!("notification built while saturated")
        });
        drop(permit);
        let (tx, rx) = tokio::sync::oneshot::channel();
        broker.spawn_exhook_notification(|_| async move {
            tx.send(()).unwrap();
        });
        rx.await.unwrap();
    }

    #[test]
    fn strict_startup_rejects_invalid_master_key() {
        // Run the environment-dependent assertion in isolation from other broker tests.
        const INVALID: &str = "invalid-test-key";
        if std::env::var("RELAYX_MASTER_KEY").as_deref() == Ok(INVALID) {
            let Err(err) = Broker::try_new(BrokerConfig::default()) else {
                panic!("invalid key accepted");
            };
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .env("RELAYX_MASTER_KEY", INVALID)
            .args([
                "--exact",
                "broker::tests::strict_startup_rejects_invalid_master_key",
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn conflicting_aliases_preserve_original_route_and_lock() {
        let broker = Broker::new(BrokerConfig::default());
        let client = MqttStr::from("worker");
        for (first, sibling, locks) in [
            ("jobs", "$exclusive/jobs", 0),
            ("$exclusive/jobs", "jobs", 1),
        ] {
            let (tx, mut rx) = mpsc::channel(1);
            let (other, _other_rx) = mpsc::channel(1);
            let subscribe = |filter: &str, tx| {
                broker.subscribe_client(&client, &filter.into(), 1, SubOptions::default(), tx)
            };
            assert_eq!(subscribe(first, tx), Ok(true));
            assert_eq!(
                subscribe(sibling, other),
                Err(ReasonCode::TopicFilterInvalid)
            );
            assert!(!broker.unsubscribe_client(&client, sibling, 1));
            assert_eq!(broker.exclusive.len(), locks);
            assert_eq!(broker.list_subscriptions().len(), 1);
            let msg = Arc::new(Message {
                topic: "jobs".into(),
                payload: Bytes::from_static(b"job"),
                qos: QoS::AtMostOnce,
                retain: false,
                sender_session_id: 0,
                properties: None,
                created_at: Instant::now(),
            });
            assert_eq!(broker.publish(Arc::clone(&msg)).delivered, 1);
            assert!(Arc::ptr_eq(&rx.try_recv().unwrap().msg, &msg));
            assert!(broker.unsubscribe_client(&client, first, 1));
            assert!(broker.exclusive.is_empty());
            assert_eq!(broker.metrics.snapshot().subscriptions_active, 0);
        }
    }
}
