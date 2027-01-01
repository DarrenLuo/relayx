//! Pure-Rust Kubernetes Operator controller (`relayx-operator`) for `RelayXCluster` CRs.
//!
//! Deterministically reconciles:
//! - Cluster `ConfigMap` (`relayx.toml`)
//! - Headless `Service` (stable Core Raft DNS identities)
//! - Core OpenRaft `StatefulSet` (ordered rolling upgrade verifying Raft quorum at every partition step)
//! - Replicant `Deployment` (held during Core rolling upgrades, then rolled out cleanly)
//! - Dynamic OpenRaft §6 voter membership (`POST/DELETE /api/v5/cluster/raft/voters`)
//! - `RelayXCluster/status` subresource (`phase`, `ready_cores`, `ready_replicants`, `raft_leader`, `conditions`).

pub mod client;
pub mod error;
pub mod manifests;
#[cfg(test)]
mod tests;
pub mod types;

pub use client::{K8sRestClient, MgmtRaftStatus};
pub use error::OperatorError;
pub use manifests::{
    build_config_map, build_core_statefulset, build_headless_service, build_replicant_deployment,
    compute_core_rollout_plan, render_relayx_toml, resource_needs_update, CoreRolloutPlan,
};
pub use types::{
    ClusterCondition, ClusterPhase, K8sClientConfig, ObjectMeta, ReconcileAction, ReconcileOutcome,
    RelayXCluster, RelayXClusterSpec, RelayXClusterStatus, UpgradeStrategy, CRD_GROUP, CRD_KIND,
    CRD_PLURAL, CRD_VERSION, DEFAULT_CLUSTER_PORT, DEFAULT_MANAGEMENT_PORT, DEFAULT_MQTT_PORT,
    DEFAULT_NAMESPACE, DEFAULT_STORAGE_SIZE, SA_CA_CERT_PATH, SA_TOKEN_PATH,
};

use manifests::{attach_owner_reference, extract_container_image, extract_status_u32};
use relayx_common::time::now_epoch_ms;
use serde_json::Value;
use std::collections::BTreeSet;
use std::time::Duration;
use tokio::sync::watch;

/// Deterministic Kubernetes reconciliation controller for `RelayXCluster` resources.
#[derive(Clone)]
pub struct OperatorReconciler {
    client: K8sRestClient,
}

/// Snapshot before any writes in this pass. Never treat a successful voter
/// request as an observation of the resulting membership.
struct CoreState {
    replicas: u32,
    ready: u32,
    leader: Option<String>,
    leader_url: Option<String>,
    voters: BTreeSet<String>,
    quorum_healthy: bool,
}

impl CoreState {
    async fn observe(
        client: &K8sRestClient,
        spec: &RelayXClusterSpec,
        sts: Option<&Value>,
    ) -> Result<Self, OperatorError> {
        let replicas = match sts {
            None => 0,
            Some(sts) => sts["spec"]["replicas"]
                .as_u64()
                .and_then(|count| u32::try_from(count).ok())
                .ok_or_else(|| {
                    OperatorError::Kubernetes("invalid StatefulSet replica count".into())
                })?,
        };
        let ready = sts.map_or(0, |sts| extract_status_u32(sts, "readyReplicas"));
        let endpoints =
            (0..replicas).map(|n| (spec.core_pod_node_id(n), spec.core_management_url(n)));
        let mut state = Self {
            replicas,
            ready,
            leader: None,
            leader_url: None,
            voters: BTreeSet::new(),
            quorum_healthy: false,
        };
        if let Some(view) = client.probe_cores(endpoints).await {
            state.leader = view.status.leader_id;
            state.leader_url = view.leader_url;
            state.voters = view.status.voters.into_iter().collect();
            state.quorum_healthy = state.has_quorum(spec);
        }
        Ok(state)
    }

    fn has_quorum(&self, spec: &RelayXClusterSpec) -> bool {
        let quorum = self.replicas / 2 + 1;
        let Some(leader) = self.leader.as_ref() else {
            return false;
        };
        if self.leader_url.is_none() || self.ready < quorum || !self.voters.contains(leader) {
            return false;
        }
        let managed = (0..self.replicas).map(|n| spec.core_pod_node_id(n));
        if !managed.clone().any(|id| id == *leader) {
            return false;
        }
        // After the final 2 -> 1 removal, the entire committed membership is
        // Core 0. Still require both pods ready until the StatefulSet shrinks.
        if self.replicas == 2 && spec.core_replicas == 1 && self.voters.len() == 1 {
            return leader == &spec.core_pod_node_id(0);
        }
        managed.filter(|id| self.voters.contains(id)).count() >= quorum as usize
    }

    async fn step_down(
        &self,
        client: &K8sRestClient,
        spec: &RelayXClusterSpec,
        actions: &mut Vec<ReconcileAction>,
    ) -> Result<u32, String> {
        let Some(url) = self.leader_url.as_deref().filter(|_| self.quorum_healthy) else {
            return Err(format!(
                "Holding {} Core pods until Raft leader, voters and readiness confirm quorum ({} ready, {} voters)",
                self.replicas, self.ready, self.voters.len()
            ));
        };
        let ordinal = self.replicas - 1;
        let node_id = spec.core_pod_node_id(ordinal);
        if !self.voters.contains(&node_id) {
            return Ok(ordinal);
        }
        let remaining = (0..ordinal)
            .filter(|&i| self.voters.contains(&spec.core_pod_node_id(i)))
            .count();
        if remaining <= (ordinal / 2) as usize {
            return Err(format!(
                "Insufficient remaining Core voters to safely remove {node_id}"
            ));
        }
        client
            .remove_raft_voter(url, &node_id)
            .await
            .map_err(|err| format!("Cannot remove {node_id}, holding Core replicas: {err}"))?;
        actions.push(ReconcileAction::RemoveRaftVoter { node_id });
        Ok(self.replicas)
    }
}

impl OperatorReconciler {
    /// Create a reconciler backed by explicit [`K8sClientConfig`].
    pub fn new(config: K8sClientConfig) -> Result<Self, OperatorError> {
        Ok(Self {
            client: K8sRestClient::new(config)?,
        })
    }

    /// Create a reconciler automatically configured from in-cluster Kubernetes service-account files.
    pub fn from_in_cluster() -> Result<Self, OperatorError> {
        Self::new(K8sClientConfig::in_cluster()?)
    }

    /// Access the underlying pure-Rust [`K8sRestClient`].
    pub fn client(&self) -> &K8sRestClient {
        &self.client
    }

    /// Execute one deterministic reconciliation pass for `spec`, returning the updated
    /// [`RelayXClusterStatus`] and ordered list of applied [`ReconcileAction`]s.
    pub async fn reconcile(
        &self,
        spec: &RelayXClusterSpec,
    ) -> Result<ReconcileOutcome, OperatorError> {
        spec.validate()?;
        let path = format!(
            "/apis/{CRD_GROUP}/{CRD_VERSION}/namespaces/{}/{CRD_PLURAL}/{}",
            spec.namespace, spec.name
        );
        let cr = self.client.get_resource(&path).await?;
        let owner_uid = cr.as_ref().and_then(|v| v["metadata"]["uid"].as_str());
        let previous = cr
            .as_ref()
            .and_then(|v| serde_json::from_value(v["status"].clone()).ok());
        if cr
            .as_ref()
            .is_some_and(|v| !v["metadata"]["deletionTimestamp"].is_null())
        {
            return Ok(ReconcileOutcome {
                status: previous.unwrap_or_default(),
                actions: Vec::new(),
            });
        }
        self.reconcile_spec(spec, owner_uid, previous.as_ref())
            .await
    }

    async fn reconcile_spec(
        &self,
        spec: &RelayXClusterSpec,
        owner_uid: Option<&str>,
        previous: Option<&RelayXClusterStatus>,
    ) -> Result<ReconcileOutcome, OperatorError> {
        let mut actions = Vec::new();
        let ns = &spec.namespace;
        let sts_path = format!(
            "/apis/apps/v1/namespaces/{ns}/statefulsets/{}",
            spec.core_statefulset_name()
        );
        let deploy_path = format!(
            "/apis/apps/v1/namespaces/{ns}/deployments/{}",
            spec.replicant_deployment_name()
        );
        let current_sts = self.client.get_resource(&sts_path).await?;
        let current_deploy = self.client.get_resource(&deploy_path).await?;
        let cores = CoreState::observe(&self.client, spec, current_sts.as_ref()).await?;
        let shrinking = cores.replicas > spec.core_replicas;
        let mut effective = spec.clone();
        let mut blocked = None;
        if shrinking {
            // Keep both the bootstrap list and the StatefulSet at the safe step.
            effective.core_replicas = match cores.step_down(&self.client, spec, &mut actions).await
            {
                Ok(count) => count,
                Err(reason) => {
                    blocked = Some(reason);
                    cores.replicas
                }
            };
        }
        self.reconcile_config_map(&effective, owner_uid, &mut actions)
            .await?;
        self.reconcile_headless_service(spec, owner_uid, &mut actions)
            .await?;

        let rollout = compute_core_rollout_plan(
            current_sts.as_ref(),
            current_deploy.as_ref(),
            &effective,
            cores.ready,
            cores.quorum_healthy && !shrinking,
        );
        if let Some(ref reason) = rollout.paused_reason {
            actions.push(ReconcileAction::RollingUpgradePaused {
                reason: reason.clone(),
            });
        }
        let updated_sts = self
            .reconcile_core_statefulset(
                &effective,
                current_sts.as_ref(),
                &rollout,
                owner_uid,
                shrinking,
                &mut actions,
            )
            .await?;
        self.reconcile_replicant_deployment(
            spec,
            current_deploy.as_ref(),
            &rollout.replicant_image,
            owner_uid,
            &mut actions,
        )
        .await?;
        if !shrinking {
            self.sync_raft_voters(spec, &cores, &mut actions).await?;
        }

        let mut status = build_cluster_status(StatusInput {
            spec,
            cores: &cores,
            ready_replicants: current_deploy
                .as_ref()
                .map_or(0, |v| extract_status_u32(v, "readyReplicas")),
            current_version: extract_container_image(&updated_sts)
                .map(extract_tag)
                .unwrap_or_else(|| spec.image_version()),
            rollout: &rollout,
            blocked,
            storage: current_sts.as_ref().and_then(manifests::core_storage_size),
        });
        status.preserve_transition_times(previous);
        if previous != Some(&status)
            && self
                .client
                .patch_cluster_status(ns, &spec.name, &status)
                .await?
        {
            actions.push(ReconcileAction::UpdateClusterStatus {
                phase: status.phase,
            });
        }
        Ok(ReconcileOutcome { status, actions })
    }

    /// Reconcile each CR independently, returning the successful outcomes.
    pub async fn reconcile_all(
        &self,
        namespace: Option<&str>,
    ) -> Result<Vec<(String, ReconcileOutcome)>, OperatorError> {
        let clusters = self.client.list_relayx_clusters(namespace).await?;
        let mut results = Vec::with_capacity(clusters.len());
        for cr in clusters {
            if cr.metadata.deletion_timestamp.is_some() {
                continue;
            }
            let previous = cr.status.as_ref();
            let uid = cr.metadata.uid.as_deref();
            let name = cr.metadata.name;
            let ns = if cr.metadata.namespace.is_empty() {
                DEFAULT_NAMESPACE.to_owned()
            } else {
                cr.metadata.namespace
            };
            // Even a failure status must never be addressed using an untrusted spec.
            if namespace.is_some_and(|scope| scope != ns)
                || types::validate_k8s_dns_label("name", &name).is_err()
                || types::validate_k8s_dns_label("namespace", &ns).is_err()
            {
                tracing::warn!(%ns, %name, "Skipping invalid or out-of-scope RelayXCluster metadata");
                continue;
            }
            match self
                .reconcile_resource(&ns, &name, cr.spec, uid, previous)
                .await
            {
                Ok(outcome) => results.push((format!("{ns}/{name}"), outcome)),
                Err(OperatorError::InvalidConfig(message)) => {
                    self.report_invalid_spec(&ns, &name, message, previous)
                        .await;
                }
                Err(err) => tracing::warn!(%ns, %name, %err, "RelayXCluster reconciliation failed"),
            }
        }
        Ok(results)
    }

    async fn reconcile_resource(
        &self,
        ns: &str,
        name: &str,
        mut spec: RelayXClusterSpec,
        owner_uid: Option<&str>,
        previous: Option<&RelayXClusterStatus>,
    ) -> Result<ReconcileOutcome, OperatorError> {
        if !spec.namespace.is_empty() && spec.namespace != ns {
            return Err(OperatorError::InvalidConfig(
                "spec.namespace must match metadata.namespace".into(),
            ));
        }
        if !spec.name.is_empty() && spec.name != name {
            return Err(OperatorError::InvalidConfig(
                "spec.name must match metadata.name".into(),
            ));
        }
        spec.namespace = ns.to_owned();
        spec.name = name.to_owned();
        spec.validate()?;
        self.reconcile_spec(&spec, owner_uid, previous).await
    }

    async fn report_invalid_spec(
        &self,
        ns: &str,
        name: &str,
        message: String,
        previous: Option<&RelayXClusterStatus>,
    ) {
        tracing::warn!(%ns, %name, %message, "Invalid RelayXCluster spec");
        let mut status = RelayXClusterStatus {
            phase: ClusterPhase::Failed,
            conditions: vec![ClusterCondition {
                r#type: "Available".into(),
                status: "False".into(),
                reason: "InvalidSpec".into(),
                message,
                last_transition_time_ms: now_epoch_ms(),
            }],
            ..Default::default()
        };
        status.preserve_transition_times(previous);
        if previous == Some(&status) {
            return;
        }
        if let Err(err) = self.client.patch_cluster_status(ns, name, &status).await {
            tracing::warn!(%ns, %name, %err, "Failed to report invalid RelayXCluster spec");
        }
    }

    async fn reconcile_config_map(
        &self,
        spec: &RelayXClusterSpec,
        owner_uid: Option<&str>,
        actions: &mut Vec<ReconcileAction>,
    ) -> Result<(), OperatorError> {
        let col = format!("/api/v1/namespaces/{}/configmaps", spec.namespace);
        let item = format!("{col}/{}", spec.config_map_name());
        let mut desired = build_config_map(spec);
        attach_owner_reference(&mut desired, spec, owner_uid);
        match self.client.get_resource(&item).await? {
            None => {
                self.client.create_resource(&col, &desired).await?;
                actions.push(ReconcileAction::CreateConfigMap {
                    name: spec.config_map_name(),
                });
            }
            Some(existing) if resource_needs_update(&existing, &desired) => {
                self.client.patch_resource(&item, &desired).await?;
                actions.push(ReconcileAction::UpdateConfigMap {
                    name: spec.config_map_name(),
                });
            }
            Some(_) => {}
        }
        Ok(())
    }

    async fn reconcile_headless_service(
        &self,
        spec: &RelayXClusterSpec,
        owner_uid: Option<&str>,
        actions: &mut Vec<ReconcileAction>,
    ) -> Result<(), OperatorError> {
        let col = format!("/api/v1/namespaces/{}/services", spec.namespace);
        let item = format!("{col}/{}", spec.headless_service_name());
        let mut desired = build_headless_service(spec);
        attach_owner_reference(&mut desired, spec, owner_uid);
        match self.client.get_resource(&item).await? {
            None => {
                self.client.create_resource(&col, &desired).await?;
                actions.push(ReconcileAction::CreateHeadlessService {
                    name: spec.headless_service_name(),
                });
            }
            Some(existing) if resource_needs_update(&existing, &desired) => {
                self.client.patch_resource(&item, &desired).await?;
                actions.push(ReconcileAction::UpdateHeadlessService {
                    name: spec.headless_service_name(),
                });
            }
            Some(_) => {}
        }
        Ok(())
    }

    async fn reconcile_core_statefulset(
        &self,
        spec: &RelayXClusterSpec,
        existing: Option<&Value>,
        rollout: &CoreRolloutPlan,
        owner_uid: Option<&str>,
        shrinking: bool,
        actions: &mut Vec<ReconcileAction>,
    ) -> Result<Value, OperatorError> {
        let col = format!("/apis/apps/v1/namespaces/{}/statefulsets", spec.namespace);
        let item = format!("{col}/{}", spec.core_statefulset_name());
        let mut desired = build_core_statefulset(spec, &rollout.core_image, rollout.core_partition);
        attach_owner_reference(&mut desired, spec, owner_uid);
        let Some(current) = existing else {
            let created = self.client.create_resource(&col, &desired).await?;
            actions.push(ReconcileAction::CreateCoreStatefulSet {
                name: spec.core_statefulset_name(),
            });
            return Ok(created);
        };
        manifests::prepare_core_patch(
            &mut desired,
            current,
            shrinking,
            rollout.paused_reason.is_some(),
        );
        if !resource_needs_update(current, &desired) {
            return Ok(current.clone());
        }
        let updated = self.client.patch_resource(&item, &desired).await?;
        actions.push(ReconcileAction::UpdateCoreStatefulSet {
            name: spec.core_statefulset_name(),
            partition: rollout.core_partition,
        });
        Ok(updated)
    }

    async fn reconcile_replicant_deployment(
        &self,
        spec: &RelayXClusterSpec,
        existing: Option<&Value>,
        image: &str,
        owner_uid: Option<&str>,
        actions: &mut Vec<ReconcileAction>,
    ) -> Result<(), OperatorError> {
        let col = format!("/apis/apps/v1/namespaces/{}/deployments", spec.namespace);
        let item = format!("{col}/{}", spec.replicant_deployment_name());
        let mut desired = build_replicant_deployment(spec, image);
        attach_owner_reference(&mut desired, spec, owner_uid);
        match existing {
            None => {
                self.client.create_resource(&col, &desired).await?;
                actions.push(ReconcileAction::CreateReplicantDeployment {
                    name: spec.replicant_deployment_name(),
                });
            }
            Some(cur) if resource_needs_update(cur, &desired) => {
                self.client.patch_resource(&item, &desired).await?;
                actions.push(ReconcileAction::UpdateReplicantDeployment {
                    name: spec.replicant_deployment_name(),
                });
            }
            Some(_) => {}
        }
        Ok(())
    }

    async fn sync_raft_voters(
        &self,
        spec: &RelayXClusterSpec,
        cores: &CoreState,
        actions: &mut Vec<ReconcileAction>,
    ) -> Result<(), OperatorError> {
        let Some(url) = cores.leader_url.as_deref() else {
            return Ok(());
        };
        if !cores
            .leader
            .as_ref()
            .is_some_and(|id| cores.voters.contains(id))
        {
            return Ok(());
        }
        // Add at most one ready Core. A fresh cluster may still be building up
        // to the configured quorum, so this path must allow a smaller membership.
        let mut desired = BTreeSet::new();
        for ordinal in 0..spec.core_replicas {
            let node_id = spec.core_pod_node_id(ordinal);
            if !cores.voters.contains(&node_id) && cores.ready > ordinal {
                let cluster_addr = spec.core_pod_cluster_addr(ordinal);
                self.client
                    .add_raft_voter(url, &node_id, &cluster_addr)
                    .await?;
                actions.push(ReconcileAction::AddRaftVoter {
                    node_id,
                    cluster_addr,
                });
                return Ok(());
            }
            desired.insert(node_id);
        }
        // Repair a leftover voter from a previous, already completed scale-in.
        if cores.quorum_healthy && desired.is_subset(&cores.voters) {
            if let Some(node_id) = cores.voters.difference(&desired).next() {
                self.client.remove_raft_voter(url, node_id).await?;
                actions.push(ReconcileAction::RemoveRaftVoter {
                    node_id: node_id.clone(),
                });
            }
        }
        Ok(())
    }
}

/// Long-running `relayx-operator` control loop ready for `relayx-ctl operator`.
pub async fn run_operator_loop(
    config: K8sClientConfig,
    namespace: Option<String>,
    poll_interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), OperatorError> {
    let reconciler = OperatorReconciler::new(config)?;
    let mut ticker = tokio::time::interval(poll_interval.max(Duration::from_secs(1)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if let Err(err) = reconciler.reconcile_all(namespace.as_deref()).await {
            tracing::warn!("RelayX Kubernetes operator reconcile cycle failed: {err}");
        }
        tokio::select! {
            _ = ticker.tick() => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
    Ok(())
}

impl RelayXClusterStatus {
    fn preserve_transition_times(&mut self, previous: Option<&Self>) {
        let Some(previous) = previous else {
            return;
        };
        for condition in &mut self.conditions {
            if let Some(old) = previous
                .conditions
                .iter()
                .find(|old| old.r#type == condition.r#type && old.status == condition.status)
            {
                condition.last_transition_time_ms = old.last_transition_time_ms;
            }
        }
    }
}

struct StatusInput<'a> {
    spec: &'a RelayXClusterSpec,
    cores: &'a CoreState,
    ready_replicants: u32,
    current_version: String,
    rollout: &'a CoreRolloutPlan,
    blocked: Option<String>,
    storage: Option<&'a str>,
}

impl StatusInput<'_> {
    fn phase(&self) -> ClusterPhase {
        if self.blocked.is_some() {
            ClusterPhase::Degraded
        } else if self.cores.replicas > self.spec.core_replicas {
            ClusterPhase::Scaling
        } else if self.rollout.upgrading {
            ClusterPhase::Upgrading
        } else if self.cores.ready == 0 {
            ClusterPhase::Initializing
        } else if !self.cores.quorum_healthy || self.cores.ready < self.spec.core_replicas {
            ClusterPhase::Degraded
        } else if self.ready_replicants < self.spec.replicant_replicas
            || self.cores.voters.len() != self.spec.core_replicas as usize
        {
            ClusterPhase::Scaling
        } else {
            ClusterPhase::Running
        }
    }
}

fn build_cluster_status(input: StatusInput<'_>) -> RelayXClusterStatus {
    let phase = input.phase();
    let StatusInput {
        spec,
        cores,
        ready_replicants,
        current_version,
        rollout,
        blocked,
        storage,
    } = input;
    let ready_cores = cores.ready;
    let raft_quorum_healthy = cores.quorum_healthy;
    let raft_leader = cores.leader.clone();
    let observed_voters: Vec<_> = cores.voters.iter().cloned().collect();
    let now_ms = now_epoch_ms();
    let available = phase == ClusterPhase::Running;
    let mut conditions = vec![
        ClusterCondition {
            r#type: "Available".into(),
            status: if available { "True" } else { "False" }.into(),
            reason: format!("{phase:?}"),
            message: format!(
                "cores={ready_cores}/{} replicants={ready_replicants}/{}",
                spec.core_replicas, spec.replicant_replicas
            ),
            last_transition_time_ms: now_ms,
        },
        ClusterCondition {
            r#type: "RaftQuorum".into(),
            status: if raft_quorum_healthy { "True" } else { "False" }.into(),
            reason: if raft_quorum_healthy {
                "QuorumHealthy".into()
            } else {
                "QuorumUnavailable".into()
            },
            message: format!("leader={:?} voters={}", raft_leader, observed_voters.len()),
            last_transition_time_ms: now_ms,
        },
        ClusterCondition {
            r#type: "RollingUpgrade".into(),
            status: if rollout.upgrading { "True" } else { "False" }.into(),
            reason: if rollout.paused_reason.is_some() {
                "Paused".into()
            } else if rollout.upgrading {
                "InProgress".into()
            } else {
                "Complete".into()
            },
            message: rollout
                .paused_reason
                .clone()
                .unwrap_or_else(|| format!("target_version={}", spec.image_version())),
            last_transition_time_ms: now_ms,
        },
    ];

    if let Some(message) = blocked {
        conditions.push(ClusterCondition {
            r#type: "Degraded".into(),
            status: "True".into(),
            reason: "ScaleDownBlocked".into(),
            message,
            last_transition_time_ms: now_ms,
        });
    }
    if let Some(size) = storage.filter(|size| *size != spec.storage_size) {
        conditions.push(ClusterCondition {
            r#type: "StorageResizeUnsupported".into(),
            status: "True".into(),
            reason: "StorageResizeUnsupported".into(),
            message: format!(
                "Core storage_size is immutable (existing {size}, requested {})",
                spec.storage_size
            ),
            last_transition_time_ms: now_ms,
        });
    }

    RelayXClusterStatus {
        phase,
        ready_cores,
        ready_replicants,
        raft_leader,
        current_version,
        observed_voters,
        conditions,
    }
}

fn extract_tag(image: &str) -> String {
    match image.rsplit_once(':') {
        Some((_, tag)) if !tag.contains('/') && !tag.is_empty() => tag.to_string(),
        _ => image.to_string(),
    }
}
