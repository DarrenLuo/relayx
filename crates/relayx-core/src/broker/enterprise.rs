//! Enterprise facade methods on [`Broker`]:
//! - Multi-Cluster Links (`cluster_links` inbound bridge + CRUD/metrics helpers)
//! - Automatic Connection Rebalance (`start_rebalance`, `rebalance_status`, `stop_rebalance`)
//! - Dynamic Raft §6 Voter Membership (`add_raft_voter`, `remove_raft_voter`)
//! - Raft-Replicated Live Cluster Configuration (`update_cluster_config`, `cluster_config`)
//! - Replicated Durable Storage (`replicated_ds`)
//! - X.509 CRL Hot Reload (`reload_crl`), File Transfer stats, and OpenTelemetry control.

use super::cluster_cb::forwarded_to_msg;
use super::{Broker, PublishOrigin, RuleEvalPolicy};
use crate::otel::{OtelConfig, OtelStats};
use relayx_cluster::{
    ClusterError, ClusterLinkCallback, ClusterLinkConfig, ClusterLinkMetricsView, ClusterLinkView,
    ForwardedMessage, RebalanceConfig, RebalanceStatus, ReplicatedDsStore,
};
use relayx_security::RevocationError;
use relayx_storage::FileTransferStats;
use std::collections::BTreeMap;
use std::sync::Weak;

/// Weak-referenced bridge delivering inbound Cluster Link messages into the local [`Broker`].
pub(super) struct ClusterLinkInboundBridge {
    pub(super) broker: Weak<Broker>,
}

impl ClusterLinkCallback for ClusterLinkInboundBridge {
    fn on_link_message(&self, link_name: &str, fwd: ForwardedMessage) {
        let Some(broker) = self.broker.upgrade() else {
            return;
        };
        let msg = forwarded_to_msg(fwd);
        let client_id = format!("cluster_link:{}", link_name);
        broker.publish_with_options(
            msg,
            Some(&client_id),
            None,
            PublishOrigin::Local,
            RuleEvalPolicy::Evaluate,
        );
    }
}

impl Broker {
    // -----------------------------------------------------------------------
    // Multi-Cluster Links (`ClusterLinkManager`)
    // -----------------------------------------------------------------------

    /// Start all static Cluster Links declared under `[cluster.links]` in configuration.
    pub fn start_configured_cluster_links(&self) {
        for link_cfg in &self.config.cluster.links {
            match self.cluster.cluster_links.add_link(link_cfg.clone()) {
                Ok(()) => tracing::info!(
                    link = %link_cfg.name,
                    remote = %link_cfg.remote_addr,
                    "Started configured Multi-Cluster Link"
                ),
                Err(err) => tracing::error!(
                    link = %link_cfg.name,
                    "Failed to start configured Multi-Cluster Link: {}",
                    err
                ),
            }
        }
    }

    /// Register and start a new Multi-Cluster Link dynamically at runtime.
    pub fn add_cluster_link(&self, cfg: ClusterLinkConfig) -> Result<(), ClusterError> {
        self.cluster.cluster_links.add_link(cfg)
    }

    /// Stop and remove a Multi-Cluster Link by name.
    pub fn remove_cluster_link(&self, name: &str) -> Result<(), ClusterError> {
        self.cluster.cluster_links.remove_link(name)
    }

    /// Replace an existing Multi-Cluster Link configuration cleanly.
    pub fn update_cluster_link(&self, cfg: ClusterLinkConfig) -> Result<(), ClusterError> {
        self.cluster.cluster_links.update_link(cfg)
    }

    /// List all configured Multi-Cluster Links (with passwords redacted).
    pub fn list_cluster_links(&self) -> Vec<ClusterLinkView> {
        self.cluster.cluster_links.list_links()
    }

    /// Retrieve live traffic metrics for a single Multi-Cluster Link.
    pub fn cluster_link_metrics(&self, name: &str) -> Option<ClusterLinkMetricsView> {
        self.cluster.cluster_links.metrics(name)
    }

    /// Retrieve live traffic metrics for all Multi-Cluster Links.
    pub fn all_cluster_link_metrics(&self) -> Vec<(String, ClusterLinkMetricsView)> {
        self.cluster.cluster_links.all_metrics()
    }

    // -----------------------------------------------------------------------
    // Automatic Connection Rebalance
    // -----------------------------------------------------------------------

    /// Compute a live cluster connection rebalance plan and execute local donor transfers.
    pub async fn start_rebalance(
        &self,
        cfg: RebalanceConfig,
    ) -> Result<RebalanceStatus, ClusterError> {
        self.cluster.start_rebalance(cfg).await
    }

    /// Snapshot current automatic connection rebalance status.
    pub fn rebalance_status(&self) -> RebalanceStatus {
        self.cluster.rebalance.status()
    }

    /// Request cooperative cancellation of an in-flight rebalance operation.
    pub fn stop_rebalance(&self) {
        self.cluster.rebalance.request_stop();
    }

    // -----------------------------------------------------------------------
    // Dynamic Raft §6 Voter Membership, Live Cluster Config & Replicated DS
    // -----------------------------------------------------------------------

    /// Dynamically add a Core voting member via single-server Raft §6 configuration change.
    pub async fn add_raft_voter(
        &self,
        node_id: String,
        cluster_addr: String,
    ) -> Result<u64, ClusterError> {
        self.cluster.add_raft_voter(node_id, cluster_addr).await
    }

    /// Dynamically remove a Core voting member via single-server Raft §6 configuration change.
    pub async fn remove_raft_voter(&self, node_id: String) -> Result<u64, ClusterError> {
        self.cluster.remove_raft_voter(node_id).await
    }

    /// Linearizably replicate a live cluster configuration key-value patch through Core Raft
    /// consensus, fan it out to all Replicants, and apply matching runtime fields locally.
    pub async fn update_cluster_config(
        &self,
        patch: BTreeMap<String, String>,
    ) -> Result<u64, ClusterError> {
        let index = self.cluster.replicate_cluster_config(patch.clone()).await?;
        self.apply_cluster_config_patch(&patch);
        Ok(index)
    }

    /// Read the authoritative Raft-replicated cluster configuration key-value map.
    pub fn cluster_config(&self) -> BTreeMap<String, String> {
        self.cluster.cluster_config()
    }

    /// Apply a replicated cluster configuration key-value patch to local runtime config fields.
    ///
    /// Keys matching top-level [`crate::BrokerConfig`] fields are parsed as JSON (falling back
    /// to plain string values) and merged cleanly without failing on unknown/cluster-only keys.
    pub fn apply_cluster_config_patch(&self, patch: &BTreeMap<String, String>) {
        if patch.is_empty() {
            return;
        }
        let mut cfg = self.runtime_config.write();
        let Ok(mut current) = serde_json::to_value(&*cfg) else {
            return;
        };
        let Some(dst) = current.as_object_mut() else {
            return;
        };
        let mut changed = false;
        for (k, raw) in patch {
            if !dst.contains_key(k) {
                continue;
            }
            let parsed = serde_json::from_str::<serde_json::Value>(raw)
                .unwrap_or_else(|_| serde_json::Value::String(raw.clone()));
            dst.insert(k.clone(), parsed);
            changed = true;
        }
        if changed {
            if let Ok(updated) = serde_json::from_value(current) {
                *cfg = updated;
            }
        }
    }

    /// Obtain a high-level handle to Raft-replicated durable message streams & offline queues.
    pub fn replicated_ds(&self) -> ReplicatedDsStore {
        self.cluster.replicated_ds()
    }

    // -----------------------------------------------------------------------
    // X.509 Revocation, MQTT File Transfer & OpenTelemetry Controls
    // -----------------------------------------------------------------------

    /// Hot-reload the configured X.509 Certificate Revocation List (CRL) from disk.
    pub fn reload_crl(&self) -> Result<usize, RevocationError> {
        self.security.revocation.reload_crl()
    }

    /// Snapshot runtime statistics for the MQTT `$file/` transfer storage engine.
    pub fn file_transfer_stats(&self) -> FileTransferStats {
        self.file_transfer.status_snapshot()
    }

    /// Snapshot OpenTelemetry OTLP tracer status and span/metrics export counters.
    pub fn otel_stats(&self) -> OtelStats {
        self.otel.stats()
    }

    /// Hot-reconfigure OpenTelemetry OTLP exporter settings at runtime.
    pub fn reconfigure_otel(&self, config: OtelConfig) {
        self.otel.reconfigure(config);
    }

    /// Observe an inbound `$a2a/v1/...` MQTT publish and update the A2A Agent Registry.
    #[cold]
    pub(super) fn observe_a2a_publish(
        &self,
        msg: &crate::router::Message,
        client_id: Option<&str>,
    ) {
        if client_id == Some("a2a-registry") {
            return;
        }
        if let Err(err) = self
            .a2a
            .handle_mqtt_message(msg.topic.as_str(), &msg.payload, Some(self))
        {
            tracing::debug!(
                topic = %msg.topic,
                "Ignored invalid $a2a/v1 payload: {}",
                err
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::Message;
    use crate::BrokerConfig;
    use bytes::Bytes;
    use relayx_gateway::{a2a_card_topic, A2aDiscoveryFilter, ExtSubSourceType, ExtSubSpec};
    use relayx_proto::{MqttStr, QoS, SubOptions};
    use std::collections::HashMap;
    use std::time::Instant;
    use tokio::sync::mpsc;

    #[test]
    fn test_broker_a2a_mqtt_intercept_and_extsub_bridge() {
        let broker = Broker::new(BrokerConfig::default());

        // 1. Publishing a valid AgentCard JSON on `$a2a/v1/{ns}/{id}/card` registers it live
        let card_topic = a2a_card_topic("prod", "agent-01");
        let card_json = br#"{"agent_id":"agent-01","namespace":"prod","name":"Planner","capabilities":["mqtt","sql"],"ttl_secs":120}"#;
        let msg = std::sync::Arc::new(Message {
            topic: MqttStr::from(card_topic),
            payload: Bytes::from_static(card_json),
            qos: QoS::AtMostOnce,
            retain: false,
            sender_session_id: 0,
            properties: None,
            created_at: Instant::now(),
        });
        broker.publish_from_client(msg, "agent-01", None);

        let found = broker.a2a.discover(&A2aDiscoveryFilter {
            namespace: Some("prod".to_string()),
            capability: Some("sql".to_string()),
            ..Default::default()
        });
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].agent_id, "agent-01");

        // 2. External subscription ingests a remote message into a local MQTT subscriber
        let (tx, mut rx) = mpsc::channel(8);
        let filter = MqttStr::from("ext/kafka/#");
        let cid = MqttStr::from("local-sub");
        broker
            .subscribe_client(&cid, &filter, 42, SubOptions::default(), tx)
            .expect("subscribe");

        broker
            .extsub
            .create(ExtSubSpec {
                name: "k1".to_string(),
                source_type: ExtSubSourceType::Kafka,
                remote_endpoint: "127.0.0.1:9092".to_string(),
                remote_topic: "events".to_string(),
                local_topic_prefix: "ext/kafka".to_string(),
                qos: 1,
                enabled: true,
                config: HashMap::new(),
            })
            .expect("create extsub");
        broker
            .extsub
            .ingest_message("k1", "events", Bytes::from_static(b"hello-ext"), None)
            .expect("ingest");
        let delivery = rx.try_recv().expect("forwarded delivery");
        assert_eq!(delivery.msg.topic.as_str(), "ext/kafka/events");
        assert_eq!(delivery.msg.payload.as_ref(), b"hello-ext");
    }
}
