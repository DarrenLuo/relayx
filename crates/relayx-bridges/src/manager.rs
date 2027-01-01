//! `BridgeManager`: lifecycle, topic routing, fast-path guard, metrics, and CRUD for all Data Bridges.

use crate::aggregator::BatchAggregatorSink;
use crate::buffer::{run_sink_worker, HybridBuffer, PushResult};
use crate::circuit_breaker::CircuitBreaker;
use crate::cloud::{
    AzureEventHubsSink, DorisSink, DynamoDbSink, GcpPubSubSink, GreptimeDbSink, IoTdbSink,
    KinesisSink, PulsarSink, RocketMqSink,
};
use crate::connector::ResourceRegistry;
use crate::elasticsearch::ElasticsearchSink;
use crate::plugin_grpc::ConnectorPluginRegistry;
#[cfg(feature = "grpc")]
use crate::plugin_grpc::{GrpcPluginSink, GrpcPluginSource};
use crate::s3::S3Sink;
use crate::tdengine::TdengineSink;
use crate::tsdb::{ClickHouseSink, InfluxDbSink, TimescaleDbSink};
#[cfg(any(feature = "mq", feature = "grpc"))]
use crate::types::Source;
use crate::types::{
    BridgeConfig, BridgeError, BridgeHealth, BridgeMessage, BridgeMetrics, BridgeSpec, BridgeView,
    IngressCallback, Sink,
};
use crate::webhook::WebhookSink;
#[cfg(feature = "mq")]
use crate::{KafkaSink, KafkaSource, MqttBridge, NatsSink, RabbitMqSink, RabbitMqSource};
#[cfg(feature = "db")]
use crate::{MongoSink, MysqlSink, RedisSink};
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use relayx_proto::topic_matches;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;

struct ManagedBridge {
    spec: BridgeSpec,
    buffer: Arc<HybridBuffer>,
    breaker: Arc<CircuitBreaker>,
    metrics: Arc<BridgeMetrics>,
    health: Arc<RwLock<BridgeHealth>>,
    admitting: RwLock<bool>,
    stop_tx: watch::Sender<bool>,
    done: Mutex<std::sync::mpsc::Receiver<()>>,
    #[cfg(feature = "mq")]
    mqtt_bridge: Option<Arc<MqttBridge>>,
    is_source_only: bool,
}

const STOP_GRACE: Duration = Duration::from_millis(500);

// CRUD is synchronous, including on current-thread runtimes. Run the workers
// independently so waiting for an exit never blocks the executor needed to exit.
fn worker_runtime() -> Result<&'static tokio::runtime::Runtime, BridgeError> {
    static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("relayx-bridge")
                .enable_all()
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| BridgeError::Connection(e.clone()))
}

impl ManagedBridge {
    fn matches(&self, topic: &str) -> bool {
        self.spec.enable
            && !self.is_source_only
            && self.spec.topics.iter().any(|f| topic_matches(topic, f))
    }

    fn wait_stopped(&self, grace: Duration) {
        if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
            self.done.lock().recv_timeout(grace)
        {
            tracing::warn!(id = %self.spec.id, "bridge shutdown grace elapsed");
        }
        // Fence even a worker still inside a connector call. Late completions
        // cannot acknowledge a lease after ownership of the directory changes.
        self.buffer.stop();
        *self.health.write() = BridgeHealth::Stopped;
    }

    #[cfg(feature = "mq")]
    fn install_mqtt_callback(&self, cb: &IngressCallback) {
        if let Some(mqtt) = &self.mqtt_bridge {
            let cb = cb.clone();
            let metrics = self.metrics.clone();
            mqtt.set_ingress_callback(Arc::new(move |msg| {
                cb(msg);
                metrics.received.fetch_add(1, Ordering::Relaxed);
            }));
        }
    }

    fn worker(
        &self,
        built: BuiltBridge,
        #[cfg(any(feature = "mq", feature = "grpc"))] mut callbacks: watch::Receiver<
            Option<IngressCallback>,
        >,
        stop: watch::Receiver<bool>,
    ) -> impl std::future::Future<Output = ()> + Send + 'static {
        let buffer = self.buffer.clone();
        let breaker = self.breaker.clone();
        let metrics = self.metrics.clone();
        let health = self.health.clone();
        let config = self.spec.buffer.clone();
        async move {
            if *stop.borrow() {
                return;
            }
            match built {
                BuiltBridge::Sink {
                    sink, aggregator, ..
                } => {
                    let timer = aggregator.map(|agg| agg.spawn_flush_timer(stop.clone()));
                    run_sink_worker(sink, buffer, breaker, metrics, health, config, stop).await;
                    if let Some(timer) = timer {
                        let _ = timer.await;
                    }
                }
                #[cfg(any(feature = "mq", feature = "grpc"))]
                BuiltBridge::Source(source) => {
                    let mut stop = stop;
                    tokio::select! {
                        biased;
                        _ = stop.changed() => return,
                        ready = callbacks.wait_for(Option::is_some) => if ready.is_err() { return; },
                    }
                    if *stop.borrow() {
                        return;
                    }
                    let forward: IngressCallback = Arc::new(move |msg| {
                        // This slot only transitions from None to Some or Some to Some.
                        let cb = callbacks.borrow().clone().expect("ready ingress callback");
                        cb(msg);
                        metrics.received.fetch_add(1, Ordering::Relaxed);
                    });
                    *health.write() = BridgeHealth::Connected;
                    let result = source.start_ingress(forward, stop).await;
                    *health.write() = match result {
                        Ok(()) => BridgeHealth::Stopped,
                        Err(e) => BridgeHealth::Disconnected {
                            reason: e.to_string(),
                        },
                    };
                }
            }
        }
    }

    fn view(&self) -> BridgeView {
        let health = self.health.read().clone();
        BridgeView {
            id: self.spec.id.clone(),
            name: self.spec.name.clone(),
            bridge_type: self.spec.config.kind_name().to_string(),
            enable: self.spec.enable,
            status: health.status_str().to_string(),
            health,
            circuit_state: self.breaker.state().as_str().to_string(),
            topics: self.spec.topics.clone(),
            metrics: self.metrics.snapshot(),
        }
    }
}

/// Manages the lifecycle, routing, metrics, and CRUD operations for all configured Data Bridges.
pub struct BridgeManager {
    bridges: DashMap<String, Arc<ManagedBridge>>,
    active_count: AtomicUsize,
    ingress_cb: watch::Sender<Option<IngressCallback>>,
    lifecycle: Mutex<()>,
    resources: Arc<ResourceRegistry>,
    plugins: Arc<ConnectorPluginRegistry>,
}

impl Default for BridgeManager {
    fn default() -> Self {
        Self {
            bridges: DashMap::new(),
            active_count: AtomicUsize::new(0),
            ingress_cb: watch::channel(None).0,
            lifecycle: Mutex::new(()),
            resources: Arc::new(ResourceRegistry::new()),
            plugins: Arc::new(ConnectorPluginRegistry::new()),
        }
    }
}

impl BridgeManager {
    /// Construct a new empty [`BridgeManager`] with an integrated three-layer [`ResourceRegistry`]
    /// and [`ConnectorPluginRegistry`].
    pub fn new() -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            bridges: DashMap::new(),
            active_count: AtomicUsize::new(0),
            ingress_cb: watch::channel(None).0,
            lifecycle: Mutex::new(()),
            resources: Arc::new(ResourceRegistry::with_weak_bridge_manager(weak.clone())),
            plugins: Arc::new(ConnectorPluginRegistry::new()),
        })
    }

    /// Access the three-layer Connector / Action / Source [`ResourceRegistry`] synchronized with this manager.
    pub fn resources(&self) -> &Arc<ResourceRegistry> {
        &self.resources
    }

    /// Access the external gRPC [`ConnectorPluginRegistry`] shared by plugin connectors, sources, and AuthN/AuthZ hooks.
    pub fn plugin_registry(&self) -> &Arc<ConnectorPluginRegistry> {
        &self.plugins
    }

    /// Ultra-fast ~1ns atomic guard so hot publish paths pay near-zero overhead when no bridges are active.
    #[inline]
    pub fn has_active_bridges(&self) -> bool {
        self.active_count.load(Ordering::Acquire) > 0
    }

    /// Register or replace the synchronous handoff. A watch receiver also sees a
    /// callback installed before its worker was spawned.
    pub fn set_ingress_callback(&self, cb: IngressCallback) {
        let _lifecycle = self.lifecycle.lock();
        self.ingress_cb.send_replace(Some(cb.clone()));
        #[cfg(feature = "mq")]
        for entry in self.bridges.iter() {
            entry.install_mqtt_callback(&cb);
        }
    }

    /// Create or update a Data Bridge by ID. No worker or admission path may
    /// access the old queue once it is transferred to the replacement.
    pub fn create_or_update(&self, mut spec: BridgeSpec) -> Result<BridgeView, BridgeError> {
        if spec.id.trim().is_empty() {
            return Err(BridgeError::Config("bridge id cannot be empty".into()));
        }
        let _lifecycle = self.lifecycle.lock();
        let built = build_bridge(
            &spec,
            #[cfg(feature = "grpc")]
            &self.plugins,
        )?;
        let runtime = if spec.enable && tokio::runtime::Handle::try_current().is_ok() {
            Some(worker_runtime()?)
        } else {
            None
        };
        let old = self.bridges.get(&spec.id).map(|b| Arc::clone(b.value()));
        let buffer = self.prepare_buffer(old.as_deref(), &mut spec)?;
        #[cfg(feature = "mq")]
        let mqtt_bridge = match &built {
            BuiltBridge::Sink { mqtt, .. } => mqtt.clone(),
            BuiltBridge::Source(_) => None,
        };
        #[cfg(any(feature = "mq", feature = "grpc"))]
        let is_source_only = matches!(built, BuiltBridge::Source(_));
        #[cfg(not(any(feature = "mq", feature = "grpc")))]
        let is_source_only = false;
        let metrics = Arc::new(BridgeMetrics::default());
        metrics
            .buffered
            .store(buffer.len() as u64, Ordering::Relaxed);
        let (stop_tx, stop_rx) = watch::channel(false);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let managed = Arc::new(ManagedBridge {
            admitting: RwLock::new(spec.enable && !is_source_only),
            breaker: Arc::new(CircuitBreaker::new(spec.circuit_breaker.clone())),
            health: Arc::new(RwLock::new(if spec.enable {
                BridgeHealth::Connecting
            } else {
                BridgeHealth::Stopped
            })),
            spec,
            buffer: Arc::new(buffer),
            metrics,
            stop_tx,
            done: Mutex::new(done_rx),
            #[cfg(feature = "mq")]
            mqtt_bridge,
            is_source_only,
        });
        #[cfg(feature = "mq")]
        if let Some(cb) = self.ingress_cb.borrow().as_ref() {
            managed.install_mqtt_callback(cb);
        }
        self.bridges
            .insert(managed.spec.id.clone(), managed.clone());
        if *managed.admitting.read() {
            self.active_count.fetch_add(1, Ordering::Release);
        }
        if let Some(runtime) = runtime {
            let task = managed.worker(
                built,
                #[cfg(any(feature = "mq", feature = "grpc"))]
                self.ingress_cb.subscribe(),
                stop_rx,
            );
            runtime.spawn(async move {
                task.await;
                drop(done_tx);
            });
        }
        Ok(managed.view())
    }

    fn prepare_buffer(
        &self,
        old: Option<&ManagedBridge>,
        spec: &mut BridgeSpec,
    ) -> Result<HybridBuffer, BridgeError> {
        if let Some(dir) = &mut spec.buffer.disk_dir {
            match std::fs::canonicalize(&*dir) {
                Ok(path) => *dir = path,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
            self.check_directory(&spec.id, dir)?;
        }
        let Some(old) = old else {
            return self.open_buffer(spec);
        };
        let mut admitting = old.admitting.write();
        let different = old.buffer.disk_dir() != spec.buffer.disk_dir.as_deref();
        let shrinking = spec.buffer.max_disk_bytes < old.spec.buffer.max_disk_bytes;
        let bytes = old.buffer.disk_bytes();
        if (different && bytes > 0) || (shrinking && bytes > spec.buffer.max_disk_bytes) {
            return Err(BridgeError::Config(
                "drain spill backlog before moving or shrinking disk storage".into(),
            ));
        }
        // Open a distinct destination only after validating ownership and backlog,
        // and before stopping a healthy worker in case the open fails.
        let prepared = different.then(|| self.open_buffer(spec)).transpose()?;
        self.pause(old, &mut admitting);
        drop(admitting);
        old.wait_stopped(STOP_GRACE);
        HybridBuffer::replace(&old.buffer, spec.buffer.clone(), prepared)
    }

    fn open_buffer(&self, spec: &mut BridgeSpec) -> Result<HybridBuffer, BridgeError> {
        if let Some(dir) = &mut spec.buffer.disk_dir {
            if !dir.try_exists()? {
                std::fs::create_dir_all(&*dir)?;
                *dir = std::fs::canonicalize(&*dir)?;
                self.check_directory(&spec.id, dir)?;
            }
        }
        HybridBuffer::new(spec.buffer.clone())
    }

    fn check_directory(&self, id: &str, dir: &std::path::Path) -> Result<(), BridgeError> {
        if self
            .bridges
            .iter()
            .any(|b| b.key() != id && b.buffer.disk_dir() == Some(dir))
        {
            return Err(BridgeError::Config(
                "disk_dir is already assigned to another bridge".into(),
            ));
        }
        Ok(())
    }

    fn pause(&self, bridge: &ManagedBridge, admitting: &mut bool) {
        if std::mem::take(admitting) {
            self.active_count.fetch_sub(1, Ordering::Release);
        }
        bridge.stop_tx.send_replace(true);
    }

    /// Stop admission and wait for the worker to release its queue before deletion.
    pub fn delete(&self, id: &str) -> bool {
        let _lifecycle = self.lifecycle.lock();
        let Some(old) = self.bridges.get(id).map(|b| Arc::clone(b.value())) else {
            return false;
        };
        self.pause(&old, &mut old.admitting.write());
        old.wait_stopped(STOP_GRACE);
        self.bridges.remove(id);
        true
    }

    /// Return the current runtime view for bridge `id`, if registered.
    pub fn get(&self, id: &str) -> Option<BridgeView> {
        self.bridges.get(id).map(|e| e.value().view())
    }

    /// List all registered bridges sorted by identifier.
    pub fn list(&self) -> Vec<BridgeView> {
        let mut out: Vec<BridgeView> = self.bridges.iter().map(|e| e.value().view()).collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Enqueue a message directly into a specific egress bridge (e.g. from a SQL Rule Action).
    pub fn send_to_bridge(&self, id_or_name: &str, msg: BridgeMessage) -> Result<(), BridgeError> {
        let target = self
            .bridges
            .get(id_or_name)
            .map(|e| Arc::clone(e.value()))
            .or_else(|| {
                self.bridges
                    .iter()
                    .find(|e| e.value().spec.name == id_or_name)
                    .map(|e| Arc::clone(e.value()))
            });
        let Some(bridge) = target else {
            return Err(BridgeError::Config(format!(
                "bridge '{}' not found",
                id_or_name
            )));
        };
        if bridge.is_source_only {
            return Err(BridgeError::Config(format!(
                "bridge '{}' is an ingress source, not an egress sink",
                id_or_name
            )));
        }
        if !bridge.spec.enable {
            return Err(BridgeError::Stopped);
        }
        enqueue_into_bridge(&bridge, msg)
    }

    /// Whether any active egress bridge subscribes to this topic.
    pub fn has_matching_bridge(&self, topic: &str) -> bool {
        self.has_active_bridges()
            && self
                .bridges
                .iter()
                .any(|entry| entry.value().matches(topic))
    }

    /// Topic-matched local publish dispatch into all enabled egress bridges matching msg.topic.
    pub fn on_publish(&self, msg: &BridgeMessage) {
        if !self.has_active_bridges() {
            return;
        }
        for entry in self.bridges.iter() {
            let bridge = entry.value();
            if bridge.matches(&msg.topic) {
                let _ = enqueue_into_bridge(bridge, msg.clone());
            }
        }
    }

    /// Gracefully stop all running bridge worker tasks and mark their health stopped.
    pub fn shutdown_all(&self) {
        let _lifecycle = self.lifecycle.lock();
        let all: Vec<_> = self.bridges.iter().map(|e| e.value().clone()).collect();
        for bridge in &all {
            self.pause(bridge, &mut bridge.admitting.write());
        }
        self.active_count.store(0, Ordering::Release);
        let start = Instant::now();
        for bridge in all {
            bridge.wait_stopped(STOP_GRACE.saturating_sub(start.elapsed()));
        }
    }
}

fn enqueue_into_bridge(bridge: &ManagedBridge, msg: BridgeMessage) -> Result<(), BridgeError> {
    let admitting = bridge.admitting.read();
    if !*admitting {
        return Err(BridgeError::Stopped);
    }
    bridge.metrics.matched.fetch_add(1, Ordering::Relaxed);
    let result = bridge.buffer.try_push(msg);
    if !matches!(
        result,
        Ok(PushResult::QueuedMemory | PushResult::SpilledToDisk)
    ) {
        bridge.metrics.dropped.fetch_add(1, Ordering::Relaxed);
    }
    bridge
        .metrics
        .buffered
        .store(bridge.buffer.len() as u64, Ordering::Relaxed);
    match result? {
        PushResult::DroppedNewest => Err(BridgeError::BufferFull),
        _ => Ok(()),
    }
}

enum BuiltBridge {
    Sink {
        sink: Arc<dyn Sink>,
        #[cfg(feature = "mq")]
        mqtt: Option<Arc<MqttBridge>>,
        aggregator: Option<Arc<BatchAggregatorSink>>,
    },
    #[cfg(any(feature = "mq", feature = "grpc"))]
    Source(Arc<dyn Source>),
}

fn build_bridge(
    spec: &BridgeSpec,
    #[cfg(feature = "grpc")] plugins: &Arc<ConnectorPluginRegistry>,
) -> Result<BuiltBridge, BridgeError> {
    let name = &spec.name;
    let config = &spec.config;
    #[cfg(not(all(feature = "db", feature = "mq", feature = "grpc")))]
    let disabled = |feature| Err(BridgeError::missing_feature(config.kind_name(), feature));
    let sink: Arc<dyn Sink> = match config {
        #[cfg(not(feature = "db"))]
        BridgeConfig::Redis(_) | BridgeConfig::Mysql(_) | BridgeConfig::Mongodb(_) => {
            return disabled("db")
        }
        #[cfg(not(feature = "mq"))]
        BridgeConfig::Mqtt(_)
        | BridgeConfig::Kafka(_)
        | BridgeConfig::KafkaSource(_)
        | BridgeConfig::Rabbitmq(_)
        | BridgeConfig::RabbitmqSource(_)
        | BridgeConfig::Nats(_) => return disabled("mq"),
        #[cfg(not(feature = "grpc"))]
        BridgeConfig::GrpcPlugin(_) | BridgeConfig::GrpcPluginSource(_) => return disabled("grpc"),
        BridgeConfig::Webhook(cfg) => Arc::new(WebhookSink::new(name, cfg.clone())?),
        #[cfg(feature = "mq")]
        BridgeConfig::Mqtt(cfg) => {
            let b = Arc::new(MqttBridge::new(name, cfg.clone())?);
            return Ok(BuiltBridge::Sink {
                sink: Arc::clone(&b) as Arc<dyn Sink>,
                mqtt: Some(b),
                aggregator: None,
            });
        }
        #[cfg(feature = "db")]
        BridgeConfig::Redis(cfg) => Arc::new(RedisSink::new(name, cfg.clone())?),
        #[cfg(feature = "mq")]
        BridgeConfig::Kafka(cfg) => Arc::new(KafkaSink::new(name, cfg.clone())?),
        #[cfg(feature = "mq")]
        BridgeConfig::KafkaSource(cfg) => {
            let src = Arc::new(KafkaSource::new(name, cfg.clone())?);
            return Ok(BuiltBridge::Source(src));
        }
        BridgeConfig::Clickhouse(cfg) => Arc::new(ClickHouseSink::new(name, cfg.clone())?),
        BridgeConfig::Influxdb(cfg) => Arc::new(InfluxDbSink::new(name, cfg.clone())?),
        BridgeConfig::Timescaledb(cfg) => Arc::new(TimescaleDbSink::new(name, cfg.clone())?),
        BridgeConfig::S3(cfg) => Arc::new(S3Sink::new(name, cfg.clone())?),
        BridgeConfig::S3Aggregator(cfg) => {
            let agg = Arc::new(BatchAggregatorSink::with_s3(name, cfg.clone())?);
            return Ok(BuiltBridge::Sink {
                sink: Arc::clone(&agg) as Arc<dyn Sink>,
                #[cfg(feature = "mq")]
                mqtt: None,
                aggregator: Some(agg),
            });
        }
        #[cfg(feature = "db")]
        BridgeConfig::Mysql(cfg) => Arc::new(MysqlSink::new(name, cfg.clone())?),
        BridgeConfig::Elasticsearch(cfg) => Arc::new(ElasticsearchSink::new(name, cfg.clone())?),
        BridgeConfig::Tdengine(cfg) => Arc::new(TdengineSink::new(name, cfg.clone())?),
        #[cfg(feature = "mq")]
        BridgeConfig::Rabbitmq(cfg) => Arc::new(RabbitMqSink::new(name, cfg.clone())?),
        #[cfg(feature = "mq")]
        BridgeConfig::RabbitmqSource(cfg) => {
            let src = Arc::new(RabbitMqSource::new(name, cfg.clone())?);
            return Ok(BuiltBridge::Source(src));
        }
        #[cfg(feature = "mq")]
        BridgeConfig::Nats(cfg) => Arc::new(NatsSink::new(name, cfg.clone())?),
        #[cfg(feature = "db")]
        BridgeConfig::Mongodb(cfg) => Arc::new(MongoSink::new(name, cfg.clone())?),
        BridgeConfig::Doris(cfg) => Arc::new(DorisSink::new(name, cfg.clone())?),
        BridgeConfig::Greptimedb(cfg) => Arc::new(GreptimeDbSink::new(name, cfg.clone())?),
        BridgeConfig::Iotdb(cfg) => Arc::new(IoTdbSink::new(name, cfg.clone())?),
        BridgeConfig::Kinesis(cfg) => Arc::new(KinesisSink::new(name, cfg.clone())?),
        BridgeConfig::Dynamodb(cfg) => Arc::new(DynamoDbSink::new(name, cfg.clone())?),
        BridgeConfig::GcpPubsub(cfg) => Arc::new(GcpPubSubSink::new(name, (**cfg).clone())?),
        BridgeConfig::AzureEventHubs(cfg) => {
            Arc::new(AzureEventHubsSink::new(name, (**cfg).clone())?)
        }
        BridgeConfig::Pulsar(cfg) => Arc::new(PulsarSink::new(name, (**cfg).clone())?),
        BridgeConfig::Rocketmq(cfg) => Arc::new(RocketMqSink::new(name, cfg.clone())?),
        #[cfg(feature = "grpc")]
        BridgeConfig::GrpcPlugin(cfg) => Arc::new(GrpcPluginSink::with_registry(
            name,
            cfg.clone(),
            Arc::clone(plugins),
        )?),
        #[cfg(feature = "grpc")]
        BridgeConfig::GrpcPluginSource(cfg) => {
            let src = Arc::new(GrpcPluginSource::with_registry(
                name,
                cfg.clone(),
                Arc::clone(plugins),
            )?);
            return Ok(BuiltBridge::Source(src));
        }
    };
    Ok(BuiltBridge::Sink {
        sink,
        #[cfg(feature = "mq")]
        mqtt: None,
        aggregator: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_worker_does_not_block_replacement_or_leave_a_deleted_bridge() {
        let manager = BridgeManager::new();
        let spec = BridgeSpec {
            id: "slow".into(),
            name: "slow".into(),
            enable: true,
            topics: vec![],
            buffer: Default::default(),
            circuit_breaker: Default::default(),
            config: BridgeConfig::Webhook(
                serde_json::from_value(serde_json::json!({
                    "url": "http://127.0.0.1:1/hook"
                }))
                .unwrap(),
            ),
        };
        manager.create_or_update(spec.clone()).unwrap();
        manager
            .send_to_bridge("slow", BridgeMessage::new("t", vec![]))
            .unwrap();
        // Keep the completion channels open past the grace period.
        let (_old_worker, old_rx) = std::sync::mpsc::channel();
        *manager.bridges.get("slow").unwrap().done.lock() = old_rx;
        assert_eq!(manager.create_or_update(spec).unwrap().metrics.buffered, 1);
        assert!(manager.has_active_bridges());
        let (_new_worker, new_rx) = std::sync::mpsc::channel();
        *manager.bridges.get("slow").unwrap().done.lock() = new_rx;
        assert!(manager.delete("slow"));
        assert!(manager.get("slow").is_none());
        assert!(!manager.has_active_bridges());
    }
}
