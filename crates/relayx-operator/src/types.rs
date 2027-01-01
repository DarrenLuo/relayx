//! Custom Resource types, reconciliation status, and Kubernetes client configuration
//! for the RelayX Kubernetes Operator (`apps.relayx.io/v1alpha1`).

use crate::error::OperatorError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// CustomResourceDefinition API group for RelayX clusters.
pub const CRD_GROUP: &str = "apps.relayx.io";

/// CustomResourceDefinition API version.
pub const CRD_VERSION: &str = "v1alpha1";

/// CustomResourceDefinition plural resource name.
pub const CRD_PLURAL: &str = "relayxclusters";

/// CustomResourceDefinition Kind name.
pub const CRD_KIND: &str = "RelayXCluster";

/// Default Kubernetes namespace when omitted.
pub const DEFAULT_NAMESPACE: &str = "default";

/// Default persistent volume size requested per Core StatefulSet pod.
pub const DEFAULT_STORAGE_SIZE: &str = "20Gi";

/// Default MQTT TCP client listener port.
pub const DEFAULT_MQTT_PORT: u16 = 1883;

/// Default inter-node Raft/mesh cluster port.
pub const DEFAULT_CLUSTER_PORT: u16 = 5369;

/// Default HTTP REST Management API port.
pub const DEFAULT_MANAGEMENT_PORT: u16 = 18083;

/// Default in-cluster service account bearer token path.
pub const SA_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";

/// Default in-cluster service account CA certificate path.
pub const SA_CA_CERT_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

fn default_namespace() -> String {
    DEFAULT_NAMESPACE.to_string()
}

fn default_core_replicas() -> u32 {
    3
}

fn default_replicant_replicas() -> u32 {
    2
}

fn default_storage_size() -> String {
    DEFAULT_STORAGE_SIZE.to_string()
}

fn default_mqtt_port() -> u16 {
    DEFAULT_MQTT_PORT
}

fn default_cluster_port() -> u16 {
    DEFAULT_CLUSTER_PORT
}

fn default_management_port() -> u16 {
    DEFAULT_MANAGEMENT_PORT
}

/// Strategy governing Core StatefulSet & Replicant Deployment upgrades.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum UpgradeStrategy {
    /// Ordered pod-by-pod rolling upgrade verifying Raft quorum & Core readiness at each step.
    #[default]
    RollingUpdate,
    /// Only upgrade pods when deleted manually by an operator.
    OnDelete,
}

/// High-level lifecycle phase reported in `RelayXClusterStatus.phase`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum ClusterPhase {
    /// Cluster resources have not yet been created.
    #[default]
    Pending,
    /// Initial workloads are starting and electing the first OpenRaft leader.
    Initializing,
    /// All Core and Replicant replicas are ready and OpenRaft quorum is healthy.
    Running,
    /// Cluster is scaling Core or Replicant replicas or syncing OpenRaft voters.
    Scaling,
    /// Ordered rolling upgrade is actively progressing across Core/Replicant pods.
    Upgrading,
    /// Cluster is running with fewer ready replicas than desired or lost Raft quorum.
    Degraded,
    /// Unrecoverable specification or API failure encountered during reconciliation.
    Failed,
}

/// Structured Kubernetes-style condition entry in `RelayXClusterStatus.conditions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterCondition {
    /// Condition identifier (e.g. `"Available"`, `"RaftQuorum"`, `"RollingUpgrade"`).
    pub r#type: String,
    /// Condition state (`"True"`, `"False"`, or `"Unknown"`).
    pub status: String,
    /// Machine-readable transition reason.
    pub reason: String,
    /// Human-readable diagnostic detail.
    pub message: String,
    /// Unix epoch millisecond timestamp of this condition update.
    pub last_transition_time_ms: u64,
}

/// Desired state specification for a Kubernetes-managed RelayX cluster (`RelayXCluster.spec`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayXClusterSpec {
    /// Optional DNS label that must match `metadata.name` when supplied.
    #[serde(default)]
    pub name: String,
    /// Optional namespace that must match `metadata.namespace` when supplied.
    #[serde(default)]
    pub namespace: String,
    /// Container image reference (e.g. `"relayx/relayx:0.2.0"`).
    pub image: String,
    /// Desired number of Core OpenRaft StatefulSet replicas (`>= 1`, odd quorum recommended).
    #[serde(default = "default_core_replicas")]
    pub core_replicas: u32,
    /// Desired number of stateless Replicant Deployment replicas.
    #[serde(default = "default_replicant_replicas")]
    pub replicant_replicas: u32,
    /// PersistentVolumeClaim storage size per Core pod (e.g. `"20Gi"`).
    #[serde(default = "default_storage_size")]
    pub storage_size: String,
    /// Optional Kubernetes TLS Secret name mounted for inter-node mTLS.
    #[serde(default)]
    pub tls_secret: Option<String>,
    /// Rolling upgrade orchestration strategy (default `RollingUpdate`).
    #[serde(default)]
    pub upgrade_strategy: UpgradeStrategy,
    /// MQTT TCP listener port (default `1883`).
    #[serde(default = "default_mqtt_port")]
    pub mqtt_port: u16,
    /// Inter-node Raft/mesh cluster port (default `5369`).
    #[serde(default = "default_cluster_port")]
    pub cluster_port: u16,
    /// HTTP Management API port (default `18083`).
    #[serde(default = "default_management_port")]
    pub management_port: u16,
    /// Optional extra key-value overrides rendered into the cluster `ConfigMap`.
    #[serde(default)]
    pub extra_config: BTreeMap<String, String>,
}

impl RelayXClusterSpec {
    /// Validate Kubernetes DNS naming rules, image reference, and replica bounds.
    pub fn validate(&self) -> Result<(), OperatorError> {
        validate_k8s_dns_label("name", &self.name)?;
        validate_k8s_dns_label("namespace", &self.namespace)?;
        if [self.mqtt_port, self.cluster_port, self.management_port].contains(&0) {
            return Err(OperatorError::InvalidConfig(
                "RelayXCluster ports must be in 1..=65535".into(),
            ));
        }
        if self.image.trim().is_empty() {
            return Err(OperatorError::InvalidConfig(
                "RelayXClusterSpec.image cannot be empty".into(),
            ));
        }
        if self.core_replicas == 0 {
            return Err(OperatorError::InvalidConfig(
                "RelayXClusterSpec.core_replicas must be >= 1".into(),
            ));
        }
        if self.storage_size.trim().is_empty() {
            return Err(OperatorError::InvalidConfig(
                "RelayXClusterSpec.storage_size cannot be empty".into(),
            ));
        }
        if let Some(ref sec) = self.tls_secret {
            validate_k8s_dns_label("tls_secret", sec)?;
        }
        for key in self.extra_config.keys() {
            if !self.valid_extra_key(key) {
                return Err(OperatorError::InvalidConfig(format!(
                    "invalid, conflicting or operator-managed extra_config key: {key:?}"
                )));
            }
        }
        Ok(())
    }

    pub(super) fn valid_extra_key(&self, key: &str) -> bool {
        if key.split('.').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        }) {
            return false;
        }
        if matches!(key, "cluster" | "cluster.tls")
            || (key.starts_with("cluster.tls.") && self.tls_secret.is_none())
        {
            return false;
        }
        // A scalar cannot also be the parent table of another key.
        let mut path = key;
        loop {
            if matches!(
                path,
                "listen_addr"
                    | "stats_addr"
                    | "data_dir"
                    | "cluster.enabled"
                    | "cluster.cluster_name"
                    | "cluster.bind_addr"
                    | "cluster.node_id"
                    | "cluster.role"
                    | "cluster.advertise_addr"
                    | "cluster.seeds"
                    | "cluster.discovery_dns"
                    | "cluster.discovery_dns_port"
                    | "cluster.core_voters"
                    | "cluster.raft_data_dir"
                    | "cluster.tls.cert_path"
                    | "cluster.tls.key_path"
                    | "cluster.tls.ca_cert_path"
                    | "cluster.tls.verify_peer"
            ) {
                return false;
            }
            let Some((parent, _)) = path.rsplit_once('.') else {
                return true;
            };
            if self.extra_config.contains_key(parent) {
                return false;
            }
            path = parent;
        }
    }

    /// Canonical ConfigMap resource name (`"{name}-config"`).
    pub fn config_map_name(&self) -> String {
        format!("{}-config", self.name)
    }

    /// Canonical headless Service resource name (`"{name}-headless"`).
    pub fn headless_service_name(&self) -> String {
        format!("{}-headless", self.name)
    }

    /// Canonical Core StatefulSet resource name (`"{name}-core"`).
    pub fn core_statefulset_name(&self) -> String {
        format!("{}-core", self.name)
    }

    /// Canonical Replicant Deployment resource name (`"{name}-replicant"`).
    pub fn replicant_deployment_name(&self) -> String {
        format!("{}-replicant", self.name)
    }

    /// Stable Kubernetes DNS FQDN for Core pod `ordinal`.
    pub fn core_pod_fqdn(&self, ordinal: u32) -> String {
        format!(
            "{}-{ordinal}.{}",
            self.core_statefulset_name(),
            self.headless_fqdn()
        )
    }

    pub(super) fn headless_fqdn(&self) -> String {
        format!(
            "{}.{}.svc.cluster.local",
            self.headless_service_name(),
            self.namespace
        )
    }

    /// Canonical RelayX Core `node_id` for StatefulSet pod `ordinal`.
    pub fn core_pod_node_id(&self, ordinal: u32) -> String {
        format!("relayx@{}", self.core_pod_fqdn(ordinal))
    }

    /// Inter-node cluster TCP address (`fqdn:cluster_port`) for Core pod `ordinal`.
    pub fn core_pod_cluster_addr(&self, ordinal: u32) -> String {
        format!("{}:{}", self.core_pod_fqdn(ordinal), self.cluster_port)
    }

    /// Default Management API base URL targeting the headless service (`core-0`).
    pub fn default_management_url(&self) -> String {
        self.core_management_url(0)
    }

    pub(super) fn core_management_url(&self, ordinal: u32) -> String {
        format!(
            "http://{}:{}",
            self.core_pod_fqdn(ordinal),
            self.management_port
        )
    }

    /// Extract image version tag (after the final `:`) or fall back to the full image string.
    pub fn image_version(&self) -> String {
        match self.image.rsplit_once(':') {
            Some((_, tag)) if !tag.contains('/') && !tag.is_empty() => tag.to_string(),
            _ => self.image.clone(),
        }
    }
}

/// Observed status subresource reported by [`super::OperatorReconciler`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayXClusterStatus {
    /// Current lifecycle phase.
    pub phase: ClusterPhase,
    /// Number of ready Core StatefulSet pods.
    pub ready_cores: u32,
    /// Number of ready Replicant Deployment pods.
    pub ready_replicants: u32,
    /// Currently elected OpenRaft Leader `node_id`, if known.
    pub raft_leader: Option<String>,
    /// Active software version running across the cluster.
    pub current_version: String,
    /// Current OpenRaft voting members observed from the Core Management API.
    #[serde(default)]
    pub observed_voters: Vec<String>,
    /// Detailed Kubernetes-style readiness, quorum, and upgrade conditions.
    #[serde(default)]
    pub conditions: Vec<ClusterCondition>,
}

/// Minimal Kubernetes ObjectMeta envelope for deserializing `RelayXCluster` CRs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectMeta {
    /// Custom resource name.
    pub name: String,
    /// Custom resource namespace.
    #[serde(default = "default_namespace")]
    pub namespace: String,
    /// Optional K8s `resourceVersion`.
    #[serde(default, rename = "resourceVersion")]
    pub resource_version: Option<String>,
    /// Kubernetes UID used by dependent controller references.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    /// Set by Kubernetes while the resource is being deleted.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "deletionTimestamp"
    )]
    pub deletion_timestamp: Option<String>,
    /// Generation of the desired state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<i64>,
}

/// Full `RelayXCluster` Kubernetes Custom Resource object (`apps.relayx.io/v1alpha1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayXCluster {
    /// Kubernetes `apiVersion` (`"apps.relayx.io/v1alpha1"`).
    #[serde(default, rename = "apiVersion")]
    pub api_version: String,
    /// Kubernetes `kind` (`"RelayXCluster"`).
    #[serde(default)]
    pub kind: String,
    /// Standard Kubernetes metadata.
    pub metadata: ObjectMeta,
    /// Desired cluster specification.
    pub spec: RelayXClusterSpec,
    /// Last reconciled cluster status subresource.
    #[serde(default)]
    pub status: Option<RelayXClusterStatus>,
}

/// Connection configuration for the pure-Rust Kubernetes API & RelayX Management REST client.
#[derive(Debug, Clone)]
pub struct K8sClientConfig {
    /// Kubernetes API server base URL (e.g. `"https://kubernetes.default.svc"`).
    pub api_server_url: String,
    /// Optional service-account Bearer token sent in `Authorization: Bearer <token>`.
    pub bearer_token: Option<String>,
    /// Optional PEM-encoded cluster CA certificate verifying the Kubernetes API server.
    pub ca_cert_pem: Option<String>,
    /// Optional Management API base URL override (useful for tests or gateway endpoints).
    pub management_api_base: Option<String>,
    /// Optional Bearer token for authenticating to RelayX Management API `/api/v5/cluster/raft*`.
    pub management_bearer_token: Option<String>,
    /// Per-request HTTP timeout in seconds (default `10`).
    pub timeout_secs: u64,
}

impl K8sClientConfig {
    /// Discover in-cluster Kubernetes API coordinates, bearer token, and CA bundle from the pod
    /// environment (`KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT`, service-account files).
    pub fn in_cluster() -> Result<Self, OperatorError> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").map_err(|_| {
            OperatorError::Kubernetes("KUBERNETES_SERVICE_HOST env var not set".into())
        })?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
        let api_server_url = if host.contains(':') {
            format!("https://[{host}]:{port}")
        } else {
            format!("https://{host}:{port}")
        };
        let bearer_token = std::fs::read_to_string(SA_TOKEN_PATH)
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty());
        let ca_cert_pem = std::fs::read_to_string(SA_CA_CERT_PATH).ok();
        let management_bearer_token = ["RELAYX_API_TOKEN", "RELAYX_TOKEN"]
            .into_iter()
            .find_map(|key| std::env::var(key).ok().filter(|v| !v.trim().is_empty()));
        Ok(Self {
            api_server_url,
            bearer_token,
            ca_cert_pem,
            management_api_base: None,
            management_bearer_token,
            timeout_secs: 10,
        })
    }
}

/// Single deterministic action taken or decision recorded during one reconciliation pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ReconcileAction {
    /// Created missing cluster ConfigMap.
    CreateConfigMap {
        /// ConfigMap resource name.
        name: String,
    },
    /// Patched drifted cluster ConfigMap.
    UpdateConfigMap {
        /// ConfigMap resource name.
        name: String,
    },
    /// Created missing headless Service.
    CreateHeadlessService {
        /// Service resource name.
        name: String,
    },
    /// Patched drifted headless Service.
    UpdateHeadlessService {
        /// Service resource name.
        name: String,
    },
    /// Created missing Core OpenRaft StatefulSet.
    CreateCoreStatefulSet {
        /// StatefulSet resource name.
        name: String,
    },
    /// Patched Core StatefulSet replicas, image, or rolling-upgrade partition.
    UpdateCoreStatefulSet {
        /// StatefulSet resource name.
        name: String,
        /// Applied `updateStrategy.rollingUpdate.partition` ordinal, if any.
        partition: Option<u32>,
    },
    /// Created missing Replicant Deployment.
    CreateReplicantDeployment {
        /// Deployment resource name.
        name: String,
    },
    /// Patched Replicant Deployment replicas or image.
    UpdateReplicantDeployment {
        /// Deployment resource name.
        name: String,
    },
    /// Ordered Core rolling upgrade paused until quorum & Core pod readiness recover.
    RollingUpgradePaused {
        /// Reason why partition advance was held.
        reason: String,
    },
    /// Added a newly ready Core pod into OpenRaft voter membership via Management API.
    AddRaftVoter {
        /// Added Core node identifier.
        node_id: String,
        /// Inter-node cluster address of the added Core pod.
        cluster_addr: String,
    },
    /// Removed a scaled-in Core pod from OpenRaft voter membership via Management API.
    RemoveRaftVoter {
        /// Removed Core node identifier.
        node_id: String,
    },
    /// Persisted updated `RelayXClusterStatus` to the CRD `/status` subresource.
    UpdateClusterStatus {
        /// Reconciled cluster phase.
        phase: ClusterPhase,
    },
}

/// Full result returned by [`super::OperatorReconciler::reconcile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileOutcome {
    /// Newly computed cluster status subresource.
    pub status: RelayXClusterStatus,
    /// Ordered list of Kubernetes & Raft actions performed during this pass.
    pub actions: Vec<ReconcileAction>,
}

pub(super) fn validate_k8s_dns_label(field: &str, value: &str) -> Result<(), OperatorError> {
    let valid_len = !value.is_empty() && value.len() <= 63;
    let valid_chars = value
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    let valid_edges = !value.starts_with('-') && !value.ends_with('-');
    if !(valid_len && valid_chars && valid_edges) {
        return Err(OperatorError::InvalidConfig(format!(
            "RelayXClusterSpec.{field} '{value}' must be a lowercase RFC 1123 DNS label (1..=63 chars)"
        )));
    }
    Ok(())
}
