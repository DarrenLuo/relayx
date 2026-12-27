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
pub mod manifests;
#[cfg(test)]
mod tests;
pub mod types;

pub use client::{K8sRestClient, MgmtRaftStatus};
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

use crate::error::ClusterError;
use manifests::{extract_container_image, extract_status_u32};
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

impl OperatorReconciler {
    /// Create a reconciler backed by explicit [`K8sClientConfig`].
    pub fn new(config: K8sClientConfig) -> Result<Self, ClusterError> {
        Ok(Self {
            client: K8sRestClient::new(config)?,
        })
    }

    /// Create a reconciler automatically configured from in-cluster Kubernetes service-account files.
    pub fn from_in_cluster() -> Result<Self, ClusterError> {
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
    ) -> Result<ReconcileOutcome, ClusterError> {
        spec.validate()?;
        let mut actions = Vec::new();
        let ns = &spec.namespace;

        // 1. Reconcile ConfigMap & Headless Service
        self.reconcile_config_map(spec, &mut actions).await?;
        self.reconcile_headless_service(spec, &mut actions).await?;

        // 2. Observe current workloads + live OpenRaft quorum status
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

        let ready_cores = current_sts
            .as_ref()
            .map(|v| extract_status_u32(v, "readyReplicas"))
            .unwrap_or(0);
        let ready_replicants = current_deploy
            .as_ref()
            .map(|v| extract_status_u32(v, "readyReplicas"))
            .unwrap_or(0);

        let mgmt_base = self
            .client
            .management_base_override()
            .map(str::to_string)
            .unwrap_or_else(|| spec.default_management_url());
        let raft_status = self.client.get_raft_status(&mgmt_base).await?;
        let quorum_needed = (spec.core_replicas / 2) + 1;
        let raft_quorum_healthy = raft_status
            .as_ref()
            .is_some_and(|r| r.leader_id.is_some() && (r.voters.len() as u32) >= quorum_needed);

        // 3. Ordered Core rolling-upgrade step check & StatefulSet reconciliation
        let rollout = compute_core_rollout_plan(
            current_sts.as_ref(),
            current_deploy.as_ref(),
            spec,
            ready_cores,
            raft_quorum_healthy,
        );
        if let Some(ref reason) = rollout.paused_reason {
            actions.push(ReconcileAction::RollingUpgradePaused {
                reason: reason.clone(),
            });
        }
        let updated_sts = self
            .reconcile_core_statefulset(spec, current_sts.as_ref(), &rollout, &mut actions)
            .await?;

        // 4. Replicant Deployment reconciliation (holds image until Core rollout completes)
        self.reconcile_replicant_deployment(
            spec,
            current_deploy.as_ref(),
            &rollout.replicant_image,
            &mut actions,
        )
        .await?;

        // 5. Automatic OpenRaft voter membership sync (`add_voter` / `remove_voter`)
        let observed_voters = self
            .sync_raft_voters(
                spec,
                &mgmt_base,
                raft_status.as_ref(),
                ready_cores,
                &mut actions,
            )
            .await?;

        // 6. Compute & persist RelayXClusterStatus subresource
        let current_version = updated_sts
            .as_ref()
            .and_then(extract_container_image)
            .map(extract_tag)
            .unwrap_or_else(|| spec.image_version());
        let status = build_cluster_status(StatusInput {
            spec,
            ready_cores,
            ready_replicants,
            raft_leader: raft_status.as_ref().and_then(|r| r.leader_id.clone()),
            observed_voters,
            current_version,
            raft_quorum_healthy,
            rollout: &rollout,
        });
        if self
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
    ) -> Result<Vec<(String, ReconcileOutcome)>, ClusterError> {
        let clusters = self.client.list_relayx_clusters(namespace).await?;
        let mut results = Vec::with_capacity(clusters.len());
        for cr in clusters {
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
            match self.reconcile_resource(&ns, &name, cr.spec).await {
                Ok(outcome) => results.push((format!("{ns}/{name}"), outcome)),
                Err(ClusterError::InvalidConfig(message)) => {
                    self.report_invalid_spec(&ns, &name, message).await;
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
    ) -> Result<ReconcileOutcome, ClusterError> {
        if !spec.namespace.is_empty() && spec.namespace != ns {
            return Err(ClusterError::InvalidConfig(
                "spec.namespace must match metadata.namespace".into(),
            ));
        }
        if !spec.name.is_empty() && spec.name != name {
            return Err(ClusterError::InvalidConfig(
                "spec.name must match metadata.name".into(),
            ));
        }
        spec.namespace = ns.to_owned();
        spec.name = name.to_owned();
        self.reconcile(&spec).await
    }

    async fn report_invalid_spec(&self, ns: &str, name: &str, message: String) {
        tracing::warn!(%ns, %name, %message, "Invalid RelayXCluster spec");
        let status = RelayXClusterStatus {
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
        if let Err(err) = self.client.patch_cluster_status(ns, name, &status).await {
            tracing::warn!(%ns, %name, %err, "Failed to report invalid RelayXCluster spec");
        }
    }

    async fn reconcile_config_map(
        &self,
        spec: &RelayXClusterSpec,
        actions: &mut Vec<ReconcileAction>,
    ) -> Result<(), ClusterError> {
        let col = format!("/api/v1/namespaces/{}/configmaps", spec.namespace);
        let item = format!("{col}/{}", spec.config_map_name());
        let desired = build_config_map(spec);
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
        actions: &mut Vec<ReconcileAction>,
    ) -> Result<(), ClusterError> {
        let col = format!("/api/v1/namespaces/{}/services", spec.namespace);
        let item = format!("{col}/{}", spec.headless_service_name());
        let desired = build_headless_service(spec);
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
        actions: &mut Vec<ReconcileAction>,
    ) -> Result<Option<Value>, ClusterError> {
        let col = format!("/apis/apps/v1/namespaces/{}/statefulsets", spec.namespace);
        let item = format!("{col}/{}", spec.core_statefulset_name());
        let desired = build_core_statefulset(spec, &rollout.core_image, rollout.core_partition);
        match existing {
            None => {
                let created = self.client.create_resource(&col, &desired).await?;
                actions.push(ReconcileAction::CreateCoreStatefulSet {
                    name: spec.core_statefulset_name(),
                });
                Ok(Some(created))
            }
            Some(cur) if resource_needs_update(cur, &desired) => {
                let updated = self.client.patch_resource(&item, &desired).await?;
                actions.push(ReconcileAction::UpdateCoreStatefulSet {
                    name: spec.core_statefulset_name(),
                    partition: rollout.core_partition,
                });
                Ok(Some(updated))
            }
            Some(cur) => Ok(Some(cur.clone())),
        }
    }

    async fn reconcile_replicant_deployment(
        &self,
        spec: &RelayXClusterSpec,
        existing: Option<&Value>,
        image: &str,
        actions: &mut Vec<ReconcileAction>,
    ) -> Result<(), ClusterError> {
        let col = format!("/apis/apps/v1/namespaces/{}/deployments", spec.namespace);
        let item = format!("{col}/{}", spec.replicant_deployment_name());
        let desired = build_replicant_deployment(spec, image);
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
        mgmt_base: &str,
        raft_status: Option<&MgmtRaftStatus>,
        ready_cores: u32,
        actions: &mut Vec<ReconcileAction>,
    ) -> Result<Vec<String>, ClusterError> {
        let Some(raft) = raft_status else {
            return Ok(Vec::new());
        };
        let mut current: BTreeSet<String> = raft.voters.iter().cloned().collect();
        if raft.leader_id.is_none() {
            return Ok(current.into_iter().collect());
        }

        let desired_list: Vec<(String, String)> = (0..spec.core_replicas)
            .map(|i| (spec.core_pod_node_id(i), spec.core_pod_cluster_addr(i)))
            .collect();
        let desired_set: BTreeSet<String> = desired_list.iter().map(|(id, _)| id.clone()).collect();

        // Raft §6 single-server safety: add at most one newly-ready missing Core voter per pass
        for (ord, (node_id, cluster_addr)) in desired_list.iter().enumerate() {
            if !current.contains(node_id) && ready_cores > (ord as u32) {
                self.client
                    .add_raft_voter(mgmt_base, node_id, cluster_addr)
                    .await?;
                current.insert(node_id.clone());
                actions.push(ReconcileAction::AddRaftVoter {
                    node_id: node_id.clone(),
                    cluster_addr: cluster_addr.clone(),
                });
                return Ok(current.into_iter().collect());
            }
        }

        // Remove at most one surplus voter outside `0..core_replicas` (never remove the last voter)
        if current.len() > 1 {
            if let Some(surplus) = current
                .iter()
                .rev()
                .find(|v| !desired_set.contains(*v))
                .cloned()
            {
                self.client.remove_raft_voter(mgmt_base, &surplus).await?;
                current.remove(&surplus);
                actions.push(ReconcileAction::RemoveRaftVoter { node_id: surplus });
            }
        }

        Ok(current.into_iter().collect())
    }
}

/// Long-running `relayx-operator` control loop ready for `relayx-ctl operator`.
pub async fn run_operator_loop(
    config: K8sClientConfig,
    namespace: Option<String>,
    poll_interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ClusterError> {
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

struct StatusInput<'a> {
    spec: &'a RelayXClusterSpec,
    ready_cores: u32,
    ready_replicants: u32,
    raft_leader: Option<String>,
    observed_voters: Vec<String>,
    current_version: String,
    raft_quorum_healthy: bool,
    rollout: &'a CoreRolloutPlan,
}

fn build_cluster_status(input: StatusInput<'_>) -> RelayXClusterStatus {
    let StatusInput {
        spec,
        ready_cores,
        ready_replicants,
        raft_leader,
        observed_voters,
        current_version,
        raft_quorum_healthy,
        rollout,
    } = input;
    let now_ms = now_epoch_ms();
    let phase = if rollout.upgrading {
        ClusterPhase::Upgrading
    } else if ready_cores == 0 {
        ClusterPhase::Initializing
    } else if !raft_quorum_healthy || ready_cores < spec.core_replicas {
        ClusterPhase::Degraded
    } else if ready_replicants < spec.replicant_replicas
        || (observed_voters.len() as u32) != spec.core_replicas
    {
        ClusterPhase::Scaling
    } else {
        ClusterPhase::Running
    };

    let available = phase == ClusterPhase::Running;
    let conditions = vec![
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
