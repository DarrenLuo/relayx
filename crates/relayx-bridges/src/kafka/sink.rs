//! `KafkaSink` connector, per-broker connection pooling, Metadata leader routing, and retry loop.

use super::crc32c;
use super::transport::{open_kafka_stream, KafkaConnParams, KafkaStream};
use super::wire::{
    decode_metadata_response_v1, decode_produce_response_v3, encode_api_versions_request_v0,
    encode_metadata_request_v1, encode_produce_request_v3, encode_record_batch_v2_with_compression,
    is_retriable_leader_error,
};
use super::{
    KafkaClusterMetadata, KafkaProducePartitionResult, KafkaRecord, KafkaSinkConfig,
    TopicProduceBatch,
};
use crate::auth_tls::build_tls_connector;
use crate::template::render_message_template;
use crate::types::{BridgeError, BridgeHealth, BridgeMessage, Connector, Sink};
use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};
use tokio_rustls::TlsConnector;

#[derive(Debug, Default)]
struct MetadataCache {
    brokers: HashMap<i32, String>,
    topic_leaders: HashMap<String, HashMap<i32, String>>,
    topic_partition_counts: HashMap<String, i32>,
    updated_at: Option<Instant>,
}

type BrokerTopicBatches = HashMap<String, HashMap<String, Vec<(i32, Vec<u8>)>>>;

struct AttemptOutcome {
    retry_keys: HashSet<(String, i32)>,
    need_meta_refresh: bool,
}

/// Pure-Rust Kafka / Redpanda Produce v3 Sink implementing [`Connector`] and [`Sink`].
pub struct KafkaSink {
    name: String,
    config: KafkaSinkConfig,
    tls_connector: Option<TlsConnector>,
    pools: DashMap<String, Mutex<Vec<KafkaStream>>>,
    metadata: RwLock<MetadataCache>,
    corr_id: AtomicI32,
}

impl KafkaSink {
    /// Validate configuration and build a [`KafkaSink`].
    pub fn new(name: impl Into<String>, config: KafkaSinkConfig) -> Result<Self, BridgeError> {
        if config.broker.trim().is_empty() && config.bootstrap_brokers.is_empty() {
            return Err(BridgeError::Config(
                "kafka broker address cannot be empty".into(),
            ));
        }
        if config.topic.trim().is_empty() {
            return Err(BridgeError::Config("kafka topic cannot be empty".into()));
        }
        let tls_connector = match &config.tls {
            Some(tls_cfg) => Some(build_tls_connector(tls_cfg)?),
            None => None,
        };
        Ok(Self {
            name: name.into(),
            config,
            tls_connector,
            pools: DashMap::new(),
            metadata: RwLock::new(MetadataCache::default()),
            corr_id: AtomicI32::new(1),
        })
    }

    fn next_corr_id(&self) -> i32 {
        self.corr_id.fetch_add(1, Ordering::Relaxed)
    }

    fn bootstrap_addrs(&self) -> Vec<String> {
        let mut addrs = Vec::new();
        if !self.config.broker.trim().is_empty() {
            addrs.push(self.config.broker.trim().to_string());
        }
        for b in &self.config.bootstrap_brokers {
            let trimmed = b.trim();
            if !trimmed.is_empty() && !addrs.iter().any(|x| x == trimmed) {
                addrs.push(trimmed.to_string());
            }
        }
        let cached_brokers: Vec<String> = self.metadata.read().brokers.values().cloned().collect();
        for b in cached_brokers {
            if !addrs.iter().any(|x| x == &b) {
                addrs.push(b);
            }
        }
        addrs
    }

    async fn acquire_for(&self, addr: &str) -> Result<KafkaStream, BridgeError> {
        if let Some(entry) = self.pools.get(addr) {
            if let Some(s) = entry.value().lock().pop() {
                return Ok(s);
            }
        }
        self.open_authenticated_stream(addr).await
    }

    fn release_for(&self, addr: &str, stream: KafkaStream) {
        let pool_cap = self.config.pool_size.max(1);
        let entry = self
            .pools
            .entry(addr.to_string())
            .or_insert_with(|| Mutex::new(Vec::new()));
        let mut guard = entry.value().lock();
        if guard.len() < pool_cap {
            guard.push(stream);
        }
    }

    fn evict_broker_pool(&self, addr: &str) {
        if let Some(entry) = self.pools.get(addr) {
            entry.value().lock().clear();
        }
    }

    async fn open_authenticated_stream(&self, addr: &str) -> Result<KafkaStream, BridgeError> {
        let params = KafkaConnParams {
            tls_connector: self.tls_connector.as_ref(),
            sni_override: self
                .config
                .tls
                .as_ref()
                .and_then(|t| t.server_name.as_deref()),
            sasl: self.config.sasl.as_ref(),
            client_id: &self.config.client_id,
            timeout: Duration::from_millis((self.config.timeout_ms.max(200)) as u64),
            corr_id: &self.corr_id,
        };
        open_kafka_stream(addr, &params).await
    }

    /// Fetch Kafka cluster `Metadata` v1 for `topics` and update the partition -> Leader cache.
    pub async fn refresh_metadata(
        &self,
        topics: &[String],
    ) -> Result<KafkaClusterMetadata, BridgeError> {
        let timeout = Duration::from_millis((self.config.timeout_ms.max(200)) as u64);
        let candidates = self.bootstrap_addrs();
        let mut last_err = BridgeError::Connection("no Kafka bootstrap brokers configured".into());

        for addr in candidates {
            let mut stream = match self.acquire_for(&addr).await {
                Ok(s) => s,
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            let cid = self.next_corr_id();
            let req = encode_metadata_request_v1(cid, &self.config.client_id, topics);
            match stream.roundtrip_timed(&req, timeout).await {
                Ok(body) => match decode_metadata_response_v1(&body) {
                    Ok((resp_cid, meta)) if resp_cid == cid => {
                        self.release_for(&addr, stream);
                        self.update_metadata_cache(&meta);
                        return Ok(meta);
                    }
                    Ok(_) => {
                        last_err =
                            BridgeError::Protocol("Kafka Metadata correlation_id mismatch".into());
                    }
                    Err(e) => last_err = e,
                },
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn update_metadata_cache(&self, meta: &KafkaClusterMetadata) {
        let mut cache = self.metadata.write();
        let MetadataCache {
            brokers,
            topic_leaders,
            topic_partition_counts,
            updated_at,
        } = &mut *cache;
        brokers.clear();
        for b in &meta.brokers {
            brokers.insert(b.node_id, b.addr());
        }
        for t in &meta.topics {
            if t.error_code != 0 {
                continue;
            }
            let pmap = topic_leaders.entry(t.name.clone()).or_default();
            pmap.clear();
            let mut valid_count = 0i32;
            for p in &t.partitions {
                valid_count += 1;
                if let Some(addr) = brokers.get(&p.leader_id).cloned() {
                    pmap.insert(p.partition_index, addr);
                }
            }
            if valid_count > 0 {
                topic_partition_counts.insert(t.name.clone(), valid_count);
            }
        }
        *updated_at = Some(Instant::now());
    }

    fn metadata_is_stale(&self, topics: &HashSet<String>) -> bool {
        let cache = self.metadata.read();
        let Some(updated) = cache.updated_at else {
            return true;
        };
        if updated.elapsed() >= Duration::from_millis(self.config.metadata_ttl_ms.max(1_000)) {
            return true;
        }
        topics.iter().any(|t| !cache.topic_leaders.contains_key(t))
    }

    fn select_partition(&self, topic: &str, key: Option<&[u8]>) -> i32 {
        if let Some(p) = self.config.partition {
            return p;
        }
        let discovered = self
            .metadata
            .read()
            .topic_partition_counts
            .get(topic)
            .copied();
        let num = discovered.unwrap_or(self.config.num_partitions).max(1) as u32;
        if num == 1 {
            return 0;
        }
        match key {
            Some(k) => (crc32c(k) % num) as i32,
            None => 0,
        }
    }

    fn resolve_leader_addr(&self, topic: &str, partition: i32) -> String {
        let cache = self.metadata.read();
        if let Some(addr) = cache
            .topic_leaders
            .get(topic)
            .and_then(|pm| pm.get(&partition))
        {
            return addr.clone();
        }
        if !self.config.broker.trim().is_empty() {
            self.config.broker.clone()
        } else {
            self.config
                .bootstrap_brokers
                .first()
                .cloned()
                .unwrap_or_default()
        }
    }

    /// Inspect currently cached leader address for `(topic, partition)` (for diagnostics/tests).
    pub fn cached_leader(&self, topic: &str, partition: i32) -> Option<String> {
        self.metadata
            .read()
            .topic_leaders
            .get(topic)
            .and_then(|pm| pm.get(&partition))
            .cloned()
    }

    async fn produce_to_broker(
        &self,
        addr: &str,
        topic_batches: &[TopicProduceBatch<'_>],
    ) -> Result<Vec<KafkaProducePartitionResult>, BridgeError> {
        let cid = self.next_corr_id();
        let frame = encode_produce_request_v3(
            cid,
            &self.config.client_id,
            self.config.acks,
            self.config.timeout_ms,
            topic_batches,
        );
        let timeout = Duration::from_millis((self.config.timeout_ms.max(200)) as u64);
        let mut stream = self.acquire_for(addr).await?;

        let res: Result<Vec<KafkaProducePartitionResult>, BridgeError> =
            tokio::time::timeout(timeout, async {
                stream.write_all_flush(&frame).await?;
                if self.config.acks != 0 {
                    let resp_body = stream.read_frame().await?;
                    let (resp_cid, part_results) = decode_produce_response_v3(&resp_body)?;
                    if resp_cid != cid {
                        return Err(BridgeError::Protocol(format!(
                            "Kafka correlation_id mismatch: expected {}, got {}",
                            cid, resp_cid
                        )));
                    }
                    Ok(part_results)
                } else {
                    Ok(Vec::new())
                }
            })
            .await
            .map_err(|_| BridgeError::Timeout)?;

        if res.is_ok() {
            self.release_for(addr, stream);
        } else {
            self.evict_broker_pool(addr);
        }
        res
    }

    fn prepare_records(
        &self,
        batch: &[BridgeMessage],
    ) -> (HashSet<String>, Vec<(String, KafkaRecord)>) {
        let mut topics_seen = HashSet::new();
        let mut prepared = Vec::with_capacity(batch.len());
        for msg in batch {
            let topic = render_message_template(&self.config.topic, msg);
            topics_seen.insert(topic.clone());
            let key = self
                .config
                .key_template
                .as_deref()
                .map(|tpl| render_message_template(tpl, msg).into_bytes());
            let value = match &self.config.value_template {
                Some(tpl) => render_message_template(tpl, msg).into_bytes(),
                None => msg.payload.clone(),
            };
            let headers = msg
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.as_bytes().to_vec()))
                .collect();
            prepared.push((
                topic,
                KafkaRecord {
                    timestamp_ms: msg.timestamp_ms as i64,
                    key,
                    value,
                    headers,
                },
            ));
        }
        (topics_seen, prepared)
    }

    fn group_by_leader_broker(
        &self,
        pending: &HashMap<(String, i32), Vec<KafkaRecord>>,
    ) -> BrokerTopicBatches {
        let mut by_broker: BrokerTopicBatches = HashMap::new();
        for ((topic, part), recs) in pending {
            let leader = self.resolve_leader_addr(topic, *part);
            let batch_bytes =
                encode_record_batch_v2_with_compression(recs, self.config.compression);
            by_broker
                .entry(leader)
                .or_default()
                .entry(topic.clone())
                .or_default()
                .push((*part, batch_bytes));
        }
        by_broker
    }

    async fn dispatch_broker_batches(
        &self,
        by_broker: BrokerTopicBatches,
        can_retry_io: bool,
    ) -> Result<AttemptOutcome, BridgeError> {
        let mut retry_keys = HashSet::new();
        let mut need_meta_refresh = false;
        let mut fatal_err: Option<BridgeError> = None;

        for (broker_addr, topic_map) in by_broker {
            type OwnedTopicBatches = Vec<(String, Vec<(i32, Vec<u8>)>)>;
            let owned_topics: OwnedTopicBatches = topic_map.into_iter().collect();
            let ref_topics: Vec<TopicProduceBatch<'_>> = owned_topics
                .iter()
                .map(|(t, p)| (t.as_str(), p.as_slice()))
                .collect();

            match self.produce_to_broker(&broker_addr, &ref_topics).await {
                Ok(results) => {
                    for pr in results {
                        if pr.error_code == 0 {
                            continue;
                        }
                        if is_retriable_leader_error(pr.error_code) {
                            retry_keys.insert((pr.topic, pr.partition));
                            need_meta_refresh = true;
                        } else {
                            fatal_err = Some(BridgeError::Protocol(format!(
                                "Kafka Produce error {} for topic '{}' partition {}",
                                pr.error_code, pr.topic, pr.partition
                            )));
                        }
                    }
                }
                Err(e @ (BridgeError::Connection(_) | BridgeError::Io(_))) if can_retry_io => {
                    for (t, parts) in &owned_topics {
                        for (p, _) in parts {
                            retry_keys.insert((t.clone(), *p));
                        }
                    }
                    need_meta_refresh = true;
                    tracing::warn!(broker = %broker_addr, error = %e, "Kafka produce transport failure; retrying after metadata refresh");
                }
                Err(e) => return Err(e),
            }
        }

        if let Some(err) = fatal_err {
            return Err(err);
        }
        Ok(AttemptOutcome {
            retry_keys,
            need_meta_refresh,
        })
    }
}

#[async_trait]
impl Connector for KafkaSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "kafka"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        let addr = self
            .bootstrap_addrs()
            .into_iter()
            .next()
            .ok_or_else(|| BridgeError::Config("no kafka broker configured".into()))?;
        let stream = self.acquire_for(&addr).await?;
        self.release_for(&addr, stream);
        if (self.config.discover_metadata || !self.config.bootstrap_brokers.is_empty())
            && !self.config.topic.contains("${")
        {
            let _ = self
                .refresh_metadata(std::slice::from_ref(&self.config.topic))
                .await;
        }
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        self.pools.clear();
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let timeout = Duration::from_millis((self.config.timeout_ms.max(200)) as u64);
        let Some(addr) = self.bootstrap_addrs().into_iter().next() else {
            return BridgeHealth::Disconnected {
                reason: "no kafka broker configured".into(),
            };
        };
        match self.acquire_for(&addr).await {
            Ok(mut stream) => {
                let cid = self.next_corr_id();
                let req = encode_api_versions_request_v0(cid, &self.config.client_id);
                match stream.roundtrip_timed(&req, timeout).await {
                    Ok(_) => {
                        self.release_for(&addr, stream);
                        BridgeHealth::Connected
                    }
                    Err(e) => BridgeHealth::Disconnected {
                        reason: e.to_string(),
                    },
                }
            }
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[async_trait]
impl Sink for KafkaSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }

        let (topics_seen, prepared) = self.prepare_records(batch);
        let proactive_meta =
            self.config.discover_metadata || !self.config.bootstrap_brokers.is_empty();
        if proactive_meta && self.metadata_is_stale(&topics_seen) {
            let topic_list: Vec<String> = topics_seen.iter().cloned().collect();
            self.refresh_metadata(&topic_list).await?;
        }

        let mut pending_partitions: HashMap<(String, i32), Vec<KafkaRecord>> = HashMap::new();
        for (topic, rec) in prepared {
            let part = self.select_partition(&topic, rec.key.as_deref());
            pending_partitions
                .entry((topic, part))
                .or_default()
                .push(rec);
        }

        let max_attempts = self
            .config
            .max_redirect_retries
            .clamp(1, 32)
            .saturating_add(1);
        for attempt in 0..max_attempts {
            let by_broker = self.group_by_leader_broker(&pending_partitions);
            let outcome = self
                .dispatch_broker_batches(by_broker, attempt + 1 < max_attempts)
                .await?;
            if outcome.retry_keys.is_empty() {
                return Ok(());
            }
            if attempt + 1 >= max_attempts {
                return Err(BridgeError::Protocol(
                    "Kafka Produce exhausted leader-redirect metadata retries".into(),
                ));
            }
            pending_partitions.retain(|k, _| outcome.retry_keys.contains(k));
            if outcome.need_meta_refresh {
                let refresh_topics: Vec<String> = pending_partitions
                    .keys()
                    .map(|(t, _)| t.clone())
                    .collect::<HashSet<_>>()
                    .into_iter()
                    .collect();
                self.refresh_metadata(&refresh_topics).await?;
            }
        }
        Ok(())
    }
}
