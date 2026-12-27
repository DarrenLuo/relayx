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
use crate::kafka::{KafkaSink, KafkaSource};
use crate::mongo_sink::MongoSink;
use crate::mqtt::MqttBridge;
use crate::mysql_sink::MysqlSink;
use crate::nats::NatsSink;
use crate::plugin_grpc::{ConnectorPluginRegistry, GrpcPluginSink, GrpcPluginSource};
use crate::rabbitmq::{RabbitMqSink, RabbitMqSource};
use crate::redis::RedisSink;
use crate::s3::S3Sink;
use crate::tdengine::TdengineSink;
use crate::tsdb::{ClickHouseSink, InfluxDbSink, TimescaleDbSink};
use crate::types::{
    BridgeConfig, BridgeError, BridgeHealth, BridgeMessage, BridgeMetrics, BridgeSpec, BridgeView,
    IngressCallback, Sink, Source,
};
use crate::webhook::WebhookSink;
use dashmap::DashMap;
use parking_lot::RwLock;
use relayx_proto::topic_matches;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::watch;

struct ManagedBridge {
    spec: BridgeSpec,
    buffer: Arc<HybridBuffer>,
    breaker: Arc<CircuitBreaker>,
    metrics: Arc<BridgeMetrics>,
    health: Arc<RwLock<BridgeHealth>>,
    stop_tx: RwLock<Option<watch::Sender<bool>>>,
    mqtt_bridge: Option<Arc<MqttBridge>>,
    is_source_only: bool,
}

impl ManagedBridge {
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
    ingress_cb: Arc<RwLock<Option<IngressCallback>>>,
    resources: Arc<ResourceRegistry>,
    plugins: Arc<ConnectorPluginRegistry>,
}

impl Default for BridgeManager {
    fn default() -> Self {
        Self {
            bridges: DashMap::new(),
            active_count: AtomicUsize::new(0),
            ingress_cb: Arc::new(RwLock::new(None)),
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
            ingress_cb: Arc::new(RwLock::new(None)),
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

    /// Register callback invoked when ingress bridges (MQTT bridge, Kafka consumer source) receive messages.
    pub fn set_ingress_callback(&self, cb: IngressCallback) {
        *self.ingress_cb.write() = Some(Arc::clone(&cb));
        for entry in self.bridges.iter() {
            if let Some(mqtt) = &entry.value().mqtt_bridge {
                let metrics = Arc::clone(&entry.value().metrics);
                let cb_c = Arc::clone(&cb);
                mqtt.set_ingress_callback(Arc::new(move |msg| {
                    metrics.received.fetch_add(1, Ordering::Relaxed);
                    cb_c(msg);
                }));
            }
        }
    }

    /// Create or update a Data Bridge by `spec.id` and automatically start its worker if enabled.
    pub fn create_or_update(&self, spec: BridgeSpec) -> Result<BridgeView, BridgeError> {
        if spec.id.trim().is_empty() {
            return Err(BridgeError::Config("bridge id cannot be empty".into()));
        }

        let built = build_bridge(&spec, &self.plugins)?;
        let buffer = Arc::new(HybridBuffer::new(spec.buffer.clone())?);
        let breaker = Arc::new(CircuitBreaker::new(spec.circuit_breaker.clone()));
        let metrics = Arc::new(BridgeMetrics::default());
        let health = Arc::new(RwLock::new(if spec.enable {
            BridgeHealth::Connecting
        } else {
            BridgeHealth::Stopped
        }));

        let (stop_tx, mqtt_bridge, is_source_only) =
            self.start_bridge_task(&spec, built, &buffer, &breaker, &metrics, &health);

        let enabled = spec.enable;
        let id = spec.id.clone();
        let managed = Arc::new(ManagedBridge {
            spec,
            buffer,
            breaker,
            metrics,
            health,
            stop_tx: RwLock::new(stop_tx),
            mqtt_bridge,
            is_source_only,
        });

        let view = managed.view();
        if let Some(old) = self.bridges.insert(id, managed) {
            if let Some(tx) = old.stop_tx.write().take() {
                let _ = tx.send(true);
            }
            match (old.spec.enable, enabled) {
                (true, false) => {
                    self.active_count.fetch_sub(1, Ordering::Release);
                }
                (false, true) => {
                    self.active_count.fetch_add(1, Ordering::Release);
                }
                _ => {}
            }
        } else if enabled {
            self.active_count.fetch_add(1, Ordering::Release);
        }

        Ok(view)
    }

    fn start_bridge_task(
        &self,
        spec: &BridgeSpec,
        built: BuiltBridge,
        buffer: &Arc<HybridBuffer>,
        breaker: &Arc<CircuitBreaker>,
        metrics: &Arc<BridgeMetrics>,
        health: &Arc<RwLock<BridgeHealth>>,
    ) -> (Option<watch::Sender<bool>>, Option<Arc<MqttBridge>>, bool) {
        match built {
            BuiltBridge::Sink {
                sink,
                mqtt,
                aggregator,
            } => {
                if let (Some(mqtt_ref), Some(cb)) = (&mqtt, self.ingress_cb.read().clone()) {
                    let metrics_c = Arc::clone(metrics);
                    mqtt_ref.set_ingress_callback(Arc::new(move |msg| {
                        metrics_c.received.fetch_add(1, Ordering::Relaxed);
                        cb(msg);
                    }));
                }
                let stop_tx = if spec.enable {
                    tokio::runtime::Handle::try_current().ok().map(|handle| {
                        let (tx, rx) = watch::channel(false);
                        if let Some(agg) = aggregator {
                            drop(agg.spawn_flush_timer(rx.clone()));
                        }
                        handle.spawn(run_sink_worker(
                            sink,
                            Arc::clone(buffer),
                            Arc::clone(breaker),
                            Arc::clone(metrics),
                            Arc::clone(health),
                            spec.buffer.clone(),
                            rx,
                        ));
                        tx
                    })
                } else {
                    None
                };
                (stop_tx, mqtt, false)
            }
            BuiltBridge::Source(source) => {
                let stop_tx = if spec.enable {
                    tokio::runtime::Handle::try_current().ok().map(|handle| {
                        let (tx, rx) = watch::channel(false);
                        let metrics_c = Arc::clone(metrics);
                        let health_c = Arc::clone(health);
                        let cb_slot = Arc::clone(&self.ingress_cb);
                        let forward_cb: IngressCallback = Arc::new(move |msg| {
                            metrics_c.received.fetch_add(1, Ordering::Relaxed);
                            if let Some(cb) = cb_slot.read().clone() {
                                cb(msg);
                            }
                        });
                        handle.spawn(async move {
                            *health_c.write() = BridgeHealth::Connected;
                            let res = source.start_ingress(forward_cb, rx).await;
                            *health_c.write() = match res {
                                Ok(()) => BridgeHealth::Stopped,
                                Err(e) => BridgeHealth::Disconnected {
                                    reason: e.to_string(),
                                },
                            };
                        });
                        tx
                    })
                } else {
                    None
                };
                (stop_tx, None, true)
            }
        }
    }

    /// Delete a bridge by `id`, stopping its background task if running.
    pub fn delete(&self, id: &str) -> bool {
        if let Some((_, old)) = self.bridges.remove(id) {
            if let Some(tx) = old.stop_tx.write().take() {
                let _ = tx.send(true);
            }
            if old.spec.enable {
                self.active_count.fetch_sub(1, Ordering::Release);
            }
            true
        } else {
            false
        }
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
        enqueue_into_bridge(&bridge, msg);
        Ok(())
    }

    /// Topic-matched local publish dispatch into all enabled egress bridges matching `msg.topic`.
    pub fn on_publish(&self, msg: &BridgeMessage) {
        if !self.has_active_bridges() {
            return;
        }
        for entry in self.bridges.iter() {
            let bridge = entry.value();
            if !bridge.spec.enable || bridge.is_source_only || bridge.spec.topics.is_empty() {
                continue;
            }
            if bridge
                .spec
                .topics
                .iter()
                .any(|f| topic_matches(&msg.topic, f))
            {
                enqueue_into_bridge(bridge, msg.clone());
            }
        }
    }

    /// Gracefully stop all running bridge worker tasks and mark their health stopped.
    pub fn shutdown_all(&self) {
        for entry in self.bridges.iter() {
            if let Some(tx) = entry.value().stop_tx.write().take() {
                let _ = tx.send(true);
            }
            *entry.value().health.write() = BridgeHealth::Stopped;
        }
    }
}

fn enqueue_into_bridge(bridge: &ManagedBridge, msg: BridgeMessage) {
    bridge.metrics.matched.fetch_add(1, Ordering::Relaxed);
    match bridge.buffer.push(msg) {
        PushResult::QueuedMemory | PushResult::SpilledToDisk => {}
        PushResult::DroppedOldest | PushResult::DroppedNewest => {
            bridge.metrics.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    bridge
        .metrics
        .buffered
        .store(bridge.buffer.len() as u64, Ordering::Relaxed);
}

enum BuiltBridge {
    Sink {
        sink: Arc<dyn Sink>,
        mqtt: Option<Arc<MqttBridge>>,
        aggregator: Option<Arc<BatchAggregatorSink>>,
    },
    Source(Arc<dyn Source>),
}

fn build_bridge(
    spec: &BridgeSpec,
    plugins: &Arc<ConnectorPluginRegistry>,
) -> Result<BuiltBridge, BridgeError> {
    let sink: Arc<dyn Sink> = match &spec.config {
        BridgeConfig::Webhook(cfg) => Arc::new(WebhookSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::Mqtt(cfg) => {
            let b = Arc::new(MqttBridge::new(&spec.name, cfg.clone())?);
            return Ok(BuiltBridge::Sink {
                sink: Arc::clone(&b) as Arc<dyn Sink>,
                mqtt: Some(b),
                aggregator: None,
            });
        }
        BridgeConfig::Redis(cfg) => Arc::new(RedisSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::Kafka(cfg) => Arc::new(KafkaSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::KafkaSource(cfg) => {
            let src = Arc::new(KafkaSource::new(&spec.name, cfg.clone())?);
            return Ok(BuiltBridge::Source(src));
        }
        BridgeConfig::Clickhouse(cfg) => Arc::new(ClickHouseSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::Influxdb(cfg) => Arc::new(InfluxDbSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::Timescaledb(cfg) => Arc::new(TimescaleDbSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::S3(cfg) => Arc::new(S3Sink::new(&spec.name, cfg.clone())?),
        BridgeConfig::S3Aggregator(cfg) => {
            let agg = Arc::new(BatchAggregatorSink::with_s3(&spec.name, cfg.clone())?);
            return Ok(BuiltBridge::Sink {
                sink: Arc::clone(&agg) as Arc<dyn Sink>,
                mqtt: None,
                aggregator: Some(agg),
            });
        }
        BridgeConfig::Mysql(cfg) => Arc::new(MysqlSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::Elasticsearch(cfg) => {
            Arc::new(ElasticsearchSink::new(&spec.name, cfg.clone())?)
        }
        BridgeConfig::Tdengine(cfg) => Arc::new(TdengineSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::Rabbitmq(cfg) => Arc::new(RabbitMqSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::RabbitmqSource(cfg) => {
            let src = Arc::new(RabbitMqSource::new(&spec.name, cfg.clone())?);
            return Ok(BuiltBridge::Source(src));
        }
        BridgeConfig::Nats(cfg) => Arc::new(NatsSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::Mongodb(cfg) => Arc::new(MongoSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::Doris(cfg) => Arc::new(DorisSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::Greptimedb(cfg) => Arc::new(GreptimeDbSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::Iotdb(cfg) => Arc::new(IoTdbSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::Kinesis(cfg) => Arc::new(KinesisSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::Dynamodb(cfg) => Arc::new(DynamoDbSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::GcpPubsub(cfg) => Arc::new(GcpPubSubSink::new(&spec.name, (**cfg).clone())?),
        BridgeConfig::AzureEventHubs(cfg) => {
            Arc::new(AzureEventHubsSink::new(&spec.name, (**cfg).clone())?)
        }
        BridgeConfig::Pulsar(cfg) => Arc::new(PulsarSink::new(&spec.name, (**cfg).clone())?),
        BridgeConfig::Rocketmq(cfg) => Arc::new(RocketMqSink::new(&spec.name, cfg.clone())?),
        BridgeConfig::GrpcPlugin(cfg) => Arc::new(GrpcPluginSink::with_registry(
            &spec.name,
            cfg.clone(),
            Arc::clone(plugins),
        )?),
        BridgeConfig::GrpcPluginSource(cfg) => {
            let src = Arc::new(GrpcPluginSource::with_registry(
                &spec.name,
                cfg.clone(),
                Arc::clone(plugins),
            )?);
            return Ok(BuiltBridge::Source(src));
        }
    };
    Ok(BuiltBridge::Sink {
        sink,
        mqtt: None,
        aggregator: None,
    })
}
