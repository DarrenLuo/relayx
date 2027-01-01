//! Pure-Rust Kafka Consumer Source (`emqx_bridge_kafka` ingress) with optional
//! Consumer Group coordination (`FindCoordinator`/`JoinGroup`/`SyncGroup`/`Heartbeat`/`OffsetCommit`/`OffsetFetch`),
//! multi-broker bootstrap failover, per-partition `Metadata v1` leader discovery,
//! and atomic local disk offset checkpoints.

use super::{KafkaSaslConfig, KafkaTlsConfig};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[cfg(feature = "mq")]
use {
    super::consumer_wire::{
        decode_fetch_response_v4, decode_list_offsets_response_v1, encode_fetch_request_v4,
        encode_list_offsets_request_v1, FetchRequestParams, KafkaConsumedRecord,
    },
    super::group::OffsetCheckpointStore,
    super::group_session::GroupSession,
    super::transport::{open_kafka_stream, KafkaConnParams, KafkaStream},
    super::wire::{decode_metadata_response_v1, encode_metadata_request_v1},
    crate::auth_tls::build_tls_connector,
    crate::template::render_value_template,
    crate::types::{BridgeError, BridgeHealth, BridgeMessage, Connector, IngressCallback, Source},
    async_trait::async_trait,
    dashmap::DashMap,
    parking_lot::RwLock,
    serde_json::{json, Value},
    std::collections::HashMap,
    std::sync::atomic::{AtomicI32, Ordering},
    std::time::Duration,
    tokio::sync::watch,
    tokio_rustls::TlsConnector,
};

/// Initial offset strategy when starting consumption on a partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KafkaOffsetReset {
    /// Start at the latest (tail) offset returned by `ListOffsets(-1)`.
    #[default]
    Latest,
    /// Start at the earliest available offset returned by `ListOffsets(-2)`.
    Earliest,
    /// Start at an explicit absolute offset.
    Offset(i64),
}

/// Configuration for `KafkaSource` ingress consumption.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KafkaSourceConfig {
    /// Primary Kafka broker `host:port`.
    pub broker: String,
    /// Optional additional bootstrap brokers for failover and cluster metadata discovery.
    #[serde(default)]
    pub bootstrap_brokers: Vec<String>,
    /// Kafka topic to consume.
    pub topic: String,
    /// Partitions to consume (defaults to `[0]` when empty and no group/metadata assigns partitions).
    #[serde(default)]
    pub partitions: Vec<i32>,
    /// Initial offset reset policy when neither committed nor checkpointed offset exists.
    #[serde(default)]
    pub start_offset: KafkaOffsetReset,
    /// Target MQTT topic template (supports `${topic}`, `${partition}`, `${offset}`, `${key}`).
    #[serde(default = "default_topic_template")]
    pub topic_template: String,
    /// MQTT QoS (0..=2) applied to consumed messages.
    #[serde(default)]
    pub qos: u8,
    /// MQTT retain flag applied to consumed messages.
    #[serde(default)]
    pub retain: bool,
    /// Kafka `client_id` sent in request headers.
    #[serde(default = "default_client_id")]
    pub client_id: String,
    /// Server-side max wait time per `Fetch` request (ms).
    #[serde(default = "default_max_wait_ms")]
    pub max_wait_ms: i32,
    /// Minimum bytes returned per `Fetch` request.
    #[serde(default = "default_min_bytes")]
    pub min_bytes: i32,
    /// Maximum bytes returned per `Fetch` request / partition.
    #[serde(default = "default_max_bytes")]
    pub max_bytes: i32,
    /// Delay between empty polls (ms).
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    /// Socket / RPC timeout (ms).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: i32,
    /// Optional TLS/mTLS configuration.
    #[serde(default)]
    pub tls: Option<KafkaTlsConfig>,
    /// Optional SASL PLAIN or SCRAM-SHA-256 credentials.
    #[serde(default)]
    pub sasl: Option<KafkaSaslConfig>,
    /// Optional Kafka Consumer Group ID enabling coordinator join/sync/heartbeat/offset-commit.
    #[serde(default)]
    pub group_id: Option<String>,
    /// Optional local JSON file path for atomic persistent offset checkpoints across restarts.
    #[serde(default)]
    pub offset_store_path: Option<PathBuf>,
    /// Proactively discover per-partition leader brokers via `Metadata v1`.
    #[serde(default)]
    pub discover_metadata: bool,
    /// Consumer group session timeout in milliseconds (used when `group_id` is set).
    #[serde(default = "default_session_timeout_ms")]
    pub session_timeout_ms: i32,
    /// Consumer group rebalance timeout in milliseconds (used when `group_id` is set).
    #[serde(default = "default_rebalance_timeout_ms")]
    pub rebalance_timeout_ms: i32,
    /// Periodic consumer group heartbeat interval in milliseconds.
    #[serde(default = "default_heartbeat_interval_ms")]
    pub heartbeat_interval_ms: u64,
    /// Periodic consumer group offset commit interval in milliseconds.
    #[serde(default = "default_auto_commit_interval_ms")]
    pub auto_commit_interval_ms: u64,
}

fn default_topic_template() -> String {
    "kafka/${topic}".into()
}
fn default_client_id() -> String {
    "relayx-kafka-consumer".into()
}
fn default_max_wait_ms() -> i32 {
    250
}
fn default_min_bytes() -> i32 {
    1
}
fn default_max_bytes() -> i32 {
    1_048_576
}
fn default_poll_interval_ms() -> u64 {
    100
}
fn default_timeout_ms() -> i32 {
    5_000
}
fn default_session_timeout_ms() -> i32 {
    10_000
}
fn default_rebalance_timeout_ms() -> i32 {
    30_000
}
fn default_heartbeat_interval_ms() -> u64 {
    3_000
}
fn default_auto_commit_interval_ms() -> u64 {
    5_000
}

#[cfg(feature = "mq")]
/// Pure-Rust Kafka Consumer Source implementing [`Connector`] and [`Source`].
pub struct KafkaSource {
    pub(super) name: String,
    pub(super) config: KafkaSourceConfig,
    tls_connector: Option<TlsConnector>,
    pub(super) offsets: DashMap<i32, i64>,
    partition_leaders: RwLock<HashMap<i32, String>>,
    last_good_broker: RwLock<Option<String>>,
    checkpoint: Option<OffsetCheckpointStore>,
    pub(super) corr_id: AtomicI32,
}

#[cfg(feature = "mq")]
impl KafkaSource {
    /// Validate configuration, hydrate any local disk offset checkpoints, and construct a `KafkaSource`.
    pub fn new(name: impl Into<String>, config: KafkaSourceConfig) -> Result<Self, BridgeError> {
        if config.broker.trim().is_empty() && config.bootstrap_brokers.is_empty() {
            return Err(BridgeError::Config(
                "kafka source broker address cannot be empty".into(),
            ));
        }
        if config.topic.trim().is_empty() {
            return Err(BridgeError::Config(
                "kafka source topic cannot be empty".into(),
            ));
        }
        let tls_connector = match &config.tls {
            Some(tls_cfg) => Some(build_tls_connector(tls_cfg)?),
            None => None,
        };
        let offsets = DashMap::new();
        let checkpoint = config
            .offset_store_path
            .clone()
            .map(OffsetCheckpointStore::new);
        if let Some(store) = &checkpoint {
            match store.load_topic(&config.topic) {
                Ok(saved) => {
                    for (part, off) in saved {
                        offsets.insert(part, off);
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        topic = %config.topic,
                        path = %store.path().display(),
                        error = %e,
                        "Failed to load Kafka offset checkpoint; starting fresh"
                    );
                }
            }
        }
        Ok(Self {
            name: name.into(),
            config,
            tls_connector,
            offsets,
            partition_leaders: RwLock::new(HashMap::new()),
            last_good_broker: RwLock::new(None),
            checkpoint,
            corr_id: AtomicI32::new(1),
        })
    }

    /// Inspect the next offset to be fetched for `partition`.
    pub fn current_offset(&self, partition: i32) -> Option<i64> {
        self.offsets.get(&partition).map(|v| *v)
    }

    /// Inspect the currently discovered leader address for `partition`, if metadata was refreshed.
    pub fn cached_partition_leader(&self, partition: i32) -> Option<String> {
        self.partition_leaders.read().get(&partition).cloned()
    }

    pub(super) fn timeout(&self) -> Duration {
        Duration::from_millis((self.config.timeout_ms.max(200)) as u64)
    }

    pub(super) fn configured_partitions(&self) -> Vec<i32> {
        if !self.config.partitions.is_empty() {
            return self.config.partitions.clone();
        }
        let discovered: Vec<i32> = {
            let mut ks: Vec<i32> = self.partition_leaders.read().keys().copied().collect();
            ks.sort_unstable();
            ks
        };
        if !discovered.is_empty() {
            discovered
        } else {
            vec![0]
        }
    }

    fn candidate_addrs(&self) -> Vec<String> {
        let mut addrs = Vec::new();
        if let Some(good) = self.last_good_broker.read().as_deref() {
            if !good.is_empty() {
                addrs.push(good.to_string());
            }
        }
        let primary = self.config.broker.trim();
        if !primary.is_empty() && !addrs.iter().any(|x| x == primary) {
            addrs.push(primary.to_string());
        }
        for b in &self.config.bootstrap_brokers {
            let t = b.trim();
            if !t.is_empty() && !addrs.iter().any(|x| x == t) {
                addrs.push(t.to_string());
            }
        }
        for leader in self.partition_leaders.read().values() {
            if !addrs.iter().any(|x| x == leader) {
                addrs.push(leader.clone());
            }
        }
        addrs
    }

    pub(super) async fn open_stream_to(&self, addr: &str) -> Result<KafkaStream, BridgeError> {
        let params = KafkaConnParams {
            tls_connector: self.tls_connector.as_ref(),
            sni_override: self
                .config
                .tls
                .as_ref()
                .and_then(|t| t.server_name.as_deref()),
            sasl: self.config.sasl.as_ref(),
            client_id: &self.config.client_id,
            timeout: self.timeout(),
            corr_id: &self.corr_id,
        };
        open_kafka_stream(addr, &params).await
    }

    pub(super) async fn connect_any_bootstrap(&self) -> Result<(String, KafkaStream), BridgeError> {
        let mut last_err = BridgeError::Connection("no Kafka bootstrap brokers configured".into());
        for addr in self.candidate_addrs() {
            match self.open_stream_to(&addr).await {
                Ok(stream) => {
                    *self.last_good_broker.write() = Some(addr.clone());
                    return Ok((addr, stream));
                }
                Err(e) => {
                    tracing::warn!(
                        bridge = %self.name,
                        broker = %addr,
                        error = %e,
                        "Kafka source bootstrap connect failed; trying next broker"
                    );
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    /// Refresh per-partition leader assignments via Kafka `Metadata v1`.
    pub async fn refresh_partition_leaders(&self) -> Result<(), BridgeError> {
        let (_addr, mut stream) = self.connect_any_bootstrap().await?;
        let cid = self.corr_id.fetch_add(1, Ordering::Relaxed);
        let req = encode_metadata_request_v1(
            cid,
            &self.config.client_id,
            std::slice::from_ref(&self.config.topic),
        );
        let resp = stream.roundtrip_timed(&req, self.timeout()).await?;
        let (rcid, meta) = decode_metadata_response_v1(&resp)?;
        if rcid != cid {
            return Err(BridgeError::Protocol(
                "Kafka Metadata correlation_id mismatch".into(),
            ));
        }
        let broker_map: HashMap<i32, String> =
            meta.brokers.iter().map(|b| (b.node_id, b.addr())).collect();
        if let Some(topic_meta) = meta.topics.iter().find(|t| t.name == self.config.topic) {
            let mut leaders = self.partition_leaders.write();
            leaders.clear();
            for p in &topic_meta.partitions {
                if let Some(addr) = broker_map.get(&p.leader_id) {
                    leaders.insert(p.partition_index, addr.clone());
                }
            }
        }
        Ok(())
    }

    fn persist_checkpoint(&self) {
        let Some(store) = &self.checkpoint else {
            return;
        };
        let snapshot: HashMap<i32, i64> = self
            .offsets
            .iter()
            .map(|e| (*e.key(), *e.value()))
            .collect();
        if let Err(e) = store.save_topic(&self.config.topic, &snapshot) {
            tracing::warn!(
                bridge = %self.name,
                topic = %self.config.topic,
                error = %e,
                "Failed to persist Kafka offset checkpoint"
            );
        }
    }

    async fn resolve_initial_offset(
        &self,
        stream: &mut KafkaStream,
        partition: i32,
    ) -> Result<i64, BridgeError> {
        if let Some(existing) = self.current_offset(partition) {
            return Ok(existing);
        }
        let ts = match self.config.start_offset {
            KafkaOffsetReset::Offset(off) => {
                self.offsets.insert(partition, off);
                return Ok(off);
            }
            KafkaOffsetReset::Latest => -1,
            KafkaOffsetReset::Earliest => -2,
        };
        let cid = self.corr_id.fetch_add(1, Ordering::Relaxed);
        let req = encode_list_offsets_request_v1(
            cid,
            &self.config.client_id,
            &self.config.topic,
            partition,
            ts,
        );
        let resp_bytes = stream.roundtrip_timed(&req, self.timeout()).await?;
        let (rcid, results) = decode_list_offsets_response_v1(&resp_bytes)?;
        if rcid != cid {
            return Err(BridgeError::Protocol(
                "Kafka ListOffsets correlation_id mismatch".into(),
            ));
        }
        let entry = results
            .into_iter()
            .find(|r| r.partition == partition)
            .ok_or_else(|| {
                BridgeError::Protocol("Kafka ListOffsets missing target partition".into())
            })?;
        if entry.error_code != 0 {
            return Err(BridgeError::Protocol(format!(
                "Kafka ListOffsets partition {} error {}",
                partition, entry.error_code
            )));
        }
        let resolved = entry.offset.max(0);
        self.offsets.insert(partition, resolved);
        Ok(resolved)
    }

    fn build_bridge_message(&self, partition: i32, rec: KafkaConsumedRecord) -> BridgeMessage {
        let key_str = rec
            .key
            .as_ref()
            .map(|k| String::from_utf8_lossy(k).into_owned())
            .unwrap_or_default();
        let payload_json = serde_json::from_slice::<Value>(&rec.value)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&rec.value).into_owned()));
        let tpl_ctx = json!({
            "topic": self.config.topic,
            "partition": partition,
            "offset": rec.offset,
            "key": key_str,
            "payload": payload_json,
        });
        let mqtt_topic = render_value_template(&self.config.topic_template, &tpl_ctx);
        let mut msg = BridgeMessage::new(mqtt_topic, rec.value);
        msg.qos = self.config.qos.min(2);
        msg.retain = self.config.retain;
        if rec.timestamp_ms > 0 {
            msg.timestamp_ms = rec.timestamp_ms as u64;
        }
        msg.headers = rec
            .headers
            .into_iter()
            .map(|(k, v)| (k, String::from_utf8_lossy(&v).into_owned()))
            .collect();
        msg.metadata = json!({
            "kafka_topic": self.config.topic,
            "partition": partition,
            "offset": rec.offset,
            "key": key_str,
        });
        msg
    }

    async fn poll_partitions(
        &self,
        streams: &mut HashMap<String, KafkaStream>,
        fallback_addr: &str,
        partitions: &[i32],
        cb: &IngressCallback,
        shutdown: &watch::Receiver<bool>,
        mut group: Option<&mut GroupSession>,
    ) -> Result<usize, BridgeError> {
        let mut delivered = 0usize;
        for &partition in partitions {
            if *shutdown.borrow() {
                break;
            }
            let leader = self
                .cached_partition_leader(partition)
                .unwrap_or_else(|| fallback_addr.to_string());
            if !streams.contains_key(&leader) {
                let s = self.open_stream_to(&leader).await?;
                streams.insert(leader.clone(), s);
            }
            let Some(stream) = streams.get_mut(&leader) else {
                continue;
            };
            let fetch_offset = self.resolve_initial_offset(stream, partition).await?;
            let cid = self.corr_id.fetch_add(1, Ordering::Relaxed);
            let req = encode_fetch_request_v4(&FetchRequestParams {
                correlation_id: cid,
                client_id: &self.config.client_id,
                max_wait_ms: self.config.max_wait_ms.max(10),
                min_bytes: self.config.min_bytes.max(1),
                max_bytes: self.config.max_bytes.max(1024),
                topic: &self.config.topic,
                partition,
                fetch_offset,
            });
            let resp_bytes = stream.roundtrip_timed(&req, self.timeout()).await?;
            let (rcid, parts) = decode_fetch_response_v4(&resp_bytes)?;
            if rcid != cid {
                return Err(BridgeError::Protocol(
                    "Kafka Fetch correlation_id mismatch".into(),
                ));
            }
            for part in parts {
                if part.error_code != 0 {
                    return Err(BridgeError::Protocol(format!(
                        "Kafka Fetch partition {} error {}",
                        part.partition, part.error_code
                    )));
                }
                for rec in part.records {
                    if *shutdown.borrow() {
                        break;
                    }
                    if rec.offset < fetch_offset {
                        continue;
                    }
                    let next_offset = rec.offset.saturating_add(1);
                    crate::types::handoff(
                        cb,
                        self.build_bridge_message(part.partition, rec),
                        shutdown,
                    )?;
                    self.offsets.insert(part.partition, next_offset);
                    if let Some(grp) = group.as_mut() {
                        grp.dirty_offsets.insert(part.partition);
                    }
                    delivered += 1;
                }
            }
        }
        if delivered > 0 {
            self.persist_checkpoint();
        }
        Ok(delivered)
    }

    async fn ensure_ready(
        &self,
        group_session: &mut Option<GroupSession>,
        streams: &mut HashMap<String, KafkaStream>,
        fallback_addr: &mut String,
    ) -> Result<(), BridgeError> {
        if self.config.discover_metadata && self.partition_leaders.read().is_empty() {
            if let Err(e) = self.refresh_partition_leaders().await {
                tracing::warn!(
                    bridge = %self.name,
                    error = %e,
                    "Kafka source metadata discovery failed"
                );
            }
        }
        if let Some(gid) = self
            .config
            .group_id
            .as_deref()
            .filter(|g| !g.trim().is_empty())
        {
            if group_session.is_none() {
                *group_session = Some(self.join_consumer_group(gid).await?);
            }
        }
        if streams.is_empty()
            && !group_session
                .as_ref()
                .is_some_and(|g| g.assigned_partitions.is_empty())
        {
            let (addr, stream) = self.connect_any_bootstrap().await?;
            *fallback_addr = addr.clone();
            streams.insert(addr, stream);
        }
        Ok(())
    }
}

#[cfg(feature = "mq")]
#[async_trait]
impl Connector for KafkaSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "kafka_source"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        let _ = self.connect_any_bootstrap().await?;
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        self.persist_checkpoint();
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        match self.connect_any_bootstrap().await {
            Ok(_) => BridgeHealth::Connected,
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[cfg(feature = "mq")]
#[async_trait]
impl Source for KafkaSource {
    async fn start_ingress(
        &self,
        cb: IngressCallback,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), BridgeError> {
        let poll_delay = Duration::from_millis(self.config.poll_interval_ms.max(10));
        let mut streams: HashMap<String, KafkaStream> = HashMap::new();
        let mut fallback_addr = String::new();
        let mut group_session: Option<GroupSession> = None;

        while !*shutdown.borrow() {
            let setup = tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                result = self.ensure_ready(&mut group_session, &mut streams, &mut fallback_addr) => result,
            };
            if let Err(e) = setup {
                tracing::warn!(bridge = %self.name, error = %e, "Kafka source setup failed; retrying");
                if sleep_or_shutdown(&mut shutdown, poll_delay).await {
                    break;
                }
                continue;
            }

            let partitions = group_session
                .as_ref()
                .map(|g| g.assigned_partitions.clone())
                .unwrap_or_else(|| self.configured_partitions());
            let stop = shutdown.clone();
            let count = tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                res = self.poll_partitions(&mut streams, &fallback_addr, &partitions, &cb, &stop, group_session.as_mut()) => match res {
                    Ok(n) => n,
                    Err(e) => {
                        tracing::warn!(bridge = %self.name, error = %e, "Kafka source fetch error; resetting streams");
                        streams.clear();
                        self.partition_leaders.write().clear();
                        *self.last_good_broker.write() = None;
                        0
                    }
                }
            };

            if let Some(grp) = group_session.as_mut() {
                if let Err(e) = self.maintain_group_session(grp).await {
                    tracing::warn!(bridge = %self.name, group_id = %grp.group_id, error = %e, "Kafka group maintenance failed; rejoining");
                    group_session = None;
                }
            }
            let delay = if partitions.is_empty() {
                Duration::from_millis(self.config.heartbeat_interval_ms.max(20))
            } else {
                poll_delay
            };
            if count == 0 && sleep_or_shutdown(&mut shutdown, delay).await {
                break;
            }
        }

        if let Some(mut grp) = group_session {
            if !grp.dirty_offsets.is_empty() {
                if let Err(e) = self.commit_group_offsets(&mut grp).await {
                    tracing::warn!(bridge = %self.name, group_id = %grp.group_id, error = %e, "Final Kafka OffsetCommit on shutdown failed");
                }
            }
        }
        self.persist_checkpoint();
        Ok(())
    }
}

#[cfg(feature = "mq")]
async fn sleep_or_shutdown(shutdown: &mut watch::Receiver<bool>, delay: Duration) -> bool {
    tokio::select! {
        _ = shutdown.changed() => true,
        _ = tokio::time::sleep(delay) => false,
    }
}
