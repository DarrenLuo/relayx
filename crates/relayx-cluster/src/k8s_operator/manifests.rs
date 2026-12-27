//! Deterministic Kubernetes manifest builders, semantic diffing, and ordered Core rolling
//! upgrade partition calculations for [`super::OperatorReconciler`].

use super::types::{RelayXClusterSpec, UpgradeStrategy};
use serde_json::{json, Value};

/// Deterministic plan governing the next Core StatefulSet and Replicant Deployment rollout step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreRolloutPlan {
    /// Image to apply to the Core StatefulSet in this reconcile step.
    pub core_image: String,
    /// Ordered `StatefulSet.spec.updateStrategy.rollingUpdate.partition` ordinal (`None` for OnDelete).
    pub core_partition: Option<u32>,
    /// Image to apply to the Replicant Deployment (held at old version while Core rolls over).
    pub replicant_image: String,
    /// `true` while an image rolling upgrade is still in progress.
    pub upgrading: bool,
    /// Optional reason if rollout advance is paused waiting for Raft quorum or Core readiness.
    pub paused_reason: Option<String>,
}

/// Render the cluster `relayx.toml` contents stored in the managed `ConfigMap`.
pub fn render_relayx_toml(spec: &RelayXClusterSpec) -> String {
    let voters: Vec<String> = (0..spec.core_replicas)
        .map(|i| format!("\"{}\"", spec.core_pod_node_id(i)))
        .collect();
    let seeds: Vec<String> = (0..spec.core_replicas)
        .map(|i| format!("\"{}\"", spec.core_pod_cluster_addr(i)))
        .collect();

    let mut out = format!(
        "listen_addr = \"0.0.0.0:{}\"\n\
         dashboard_addr = \"0.0.0.0:{}\"\n\
         \n\
         [cluster]\n\
         enabled = true\n\
         cluster_name = \"{}\"\n\
         bind_addr = \"0.0.0.0:{}\"\n\
         seeds = [{}]\n\
         core_voters = [{}]\n\
         raft_data_dir = \"/var/lib/relayx/raft\"\n",
        spec.mqtt_port,
        spec.management_port,
        spec.name,
        spec.cluster_port,
        seeds.join(", "),
        voters.join(", "),
    );

    if spec.tls_secret.is_some() {
        out.push_str(
            "tls_cert_path = \"/etc/relayx/tls/tls.crt\"\n\
             tls_key_path = \"/etc/relayx/tls/tls.key\"\n\
             tls_ca_cert_path = \"/etc/relayx/tls/ca.crt\"\n",
        );
    }
    for (k, v) in &spec.extra_config {
        out.push_str(&format!("{k} = \"{v}\"\n"));
    }
    out
}

/// Build the desired Kubernetes `ConfigMap` manifest for `spec`.
pub fn build_config_map(spec: &RelayXClusterSpec) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": spec.config_map_name(),
            "namespace": spec.namespace,
            "labels": common_labels(spec, "config"),
        },
        "data": {
            "relayx.toml": render_relayx_toml(spec),
        }
    })
}

/// Build the desired Kubernetes headless `Service` manifest enabling stable Core DNS identities.
pub fn build_headless_service(spec: &RelayXClusterSpec) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": spec.headless_service_name(),
            "namespace": spec.namespace,
            "labels": common_labels(spec, "headless"),
        },
        "spec": {
            "clusterIP": "None",
            "publishNotReadyAddresses": true,
            "selector": {
                "app.kubernetes.io/name": "relayx",
                "app.kubernetes.io/instance": spec.name,
            },
            "ports": [
                { "name": "mqtt", "port": spec.mqtt_port, "targetPort": spec.mqtt_port },
                { "name": "cluster", "port": spec.cluster_port, "targetPort": spec.cluster_port },
                { "name": "mgmt", "port": spec.management_port, "targetPort": spec.management_port }
            ]
        }
    })
}

/// Build the desired Kubernetes Core `StatefulSet` manifest with PVC storage and ordered rollout.
pub fn build_core_statefulset(
    spec: &RelayXClusterSpec,
    image: &str,
    partition: Option<u32>,
) -> Value {
    let update_strategy = match spec.upgrade_strategy {
        UpgradeStrategy::RollingUpdate => json!({
            "type": "RollingUpdate",
            "rollingUpdate": { "partition": partition.unwrap_or(0) }
        }),
        UpgradeStrategy::OnDelete => json!({ "type": "OnDelete" }),
    };

    let (volumes, mut mounts) = build_common_volumes(spec);
    mounts.push(json!({ "name": "raft-data", "mountPath": "/var/lib/relayx" }));

    json!({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {
            "name": spec.core_statefulset_name(),
            "namespace": spec.namespace,
            "labels": common_labels(spec, "core"),
        },
        "spec": {
            "serviceName": spec.headless_service_name(),
            "podManagementPolicy": "OrderedReady",
            "replicas": spec.core_replicas,
            "updateStrategy": update_strategy,
            "selector": {
                "matchLabels": {
                    "app.kubernetes.io/name": "relayx",
                    "app.kubernetes.io/instance": spec.name,
                    "relayx.io/role": "core",
                }
            },
            "template": {
                "metadata": {
                    "labels": {
                        "app.kubernetes.io/name": "relayx",
                        "app.kubernetes.io/instance": spec.name,
                        "relayx.io/role": "core",
                    }
                },
                "spec": {
                    "containers": [{
                        "name": "relayx",
                        "image": image,
                        "args": ["--config", "/etc/relayx/relayx.toml", "--cluster-role", "core"],
                        "ports": [
                            { "name": "mqtt", "containerPort": spec.mqtt_port },
                            { "name": "cluster", "containerPort": spec.cluster_port },
                            { "name": "mgmt", "containerPort": spec.management_port }
                        ],
                        "readinessProbe": {
                            "httpGet": { "path": "/api/v5/status", "port": spec.management_port },
                            "initialDelaySeconds": 3,
                            "periodSeconds": 5
                        },
                        "volumeMounts": mounts,
                    }],
                    "volumes": volumes,
                }
            },
            "volumeClaimTemplates": [{
                "metadata": { "name": "raft-data" },
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "resources": { "requests": { "storage": spec.storage_size } }
                }
            }]
        }
    })
}

/// Build the desired Kubernetes Replicant `Deployment` manifest for stateless edge fan-out.
pub fn build_replicant_deployment(spec: &RelayXClusterSpec, image: &str) -> Value {
    let (volumes, mounts) = build_common_volumes(spec);
    json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": spec.replicant_deployment_name(),
            "namespace": spec.namespace,
            "labels": common_labels(spec, "replicant"),
        },
        "spec": {
            "replicas": spec.replicant_replicas,
            "strategy": {
                "type": "RollingUpdate",
                "rollingUpdate": { "maxUnavailable": 1, "maxSurge": 1 }
            },
            "selector": {
                "matchLabels": {
                    "app.kubernetes.io/name": "relayx",
                    "app.kubernetes.io/instance": spec.name,
                    "relayx.io/role": "replicant",
                }
            },
            "template": {
                "metadata": {
                    "labels": {
                        "app.kubernetes.io/name": "relayx",
                        "app.kubernetes.io/instance": spec.name,
                        "relayx.io/role": "replicant",
                    }
                },
                "spec": {
                    "containers": [{
                        "name": "relayx",
                        "image": image,
                        "args": ["--config", "/etc/relayx/relayx.toml", "--cluster-role", "replicant"],
                        "ports": [
                            { "name": "mqtt", "containerPort": spec.mqtt_port },
                            { "name": "cluster", "containerPort": spec.cluster_port },
                            { "name": "mgmt", "containerPort": spec.management_port }
                        ],
                        "readinessProbe": {
                            "httpGet": { "path": "/api/v5/status", "port": spec.management_port },
                            "initialDelaySeconds": 3,
                            "periodSeconds": 5
                        },
                        "volumeMounts": mounts,
                    }],
                    "volumes": volumes,
                }
            }
        }
    })
}

/// Compute the safe ordered Core rolling-upgrade step based on current StatefulSet state,
/// ready Core count, and OpenRaft quorum health.
///
/// Enforces Raft safety:
/// 1. When transitioning from an older image to `spec.image`, starts at partition `core_replicas - 1`
///    and only decrements partition by 1 when `ready_cores >= spec.core_replicas` AND Raft quorum is healthy.
/// 2. Holds the Replicant Deployment on the previous image until all Core pods finish upgrading.
pub fn compute_core_rollout_plan(
    current_sts: Option<&Value>,
    current_deploy: Option<&Value>,
    spec: &RelayXClusterSpec,
    ready_cores: u32,
    raft_quorum_healthy: bool,
) -> CoreRolloutPlan {
    if spec.upgrade_strategy == UpgradeStrategy::OnDelete {
        return CoreRolloutPlan {
            core_image: spec.image.clone(),
            core_partition: None,
            replicant_image: spec.image.clone(),
            upgrading: false,
            paused_reason: None,
        };
    }

    let Some(sts) = current_sts else {
        return CoreRolloutPlan {
            core_image: spec.image.clone(),
            core_partition: Some(0),
            replicant_image: spec.image.clone(),
            upgrading: false,
            paused_reason: None,
        };
    };

    let current_core_image = extract_container_image(sts).unwrap_or(&spec.image);
    let current_rep_image = current_deploy
        .and_then(extract_container_image)
        .unwrap_or(current_core_image);
    let current_partition = extract_sts_partition(sts).unwrap_or(0);
    let updated_replicas = extract_status_u32(sts, "updatedReplicas");

    // Case 1: Image already matches AND partition reached 0 AND all replicas updated -> steady state!
    if current_core_image == spec.image
        && current_partition == 0
        && updated_replicas >= spec.core_replicas
    {
        return CoreRolloutPlan {
            core_image: spec.image.clone(),
            core_partition: Some(0),
            replicant_image: spec.image.clone(),
            upgrading: false,
            paused_reason: None,
        };
    }

    // Safety gate: never begin or advance a Core partition step while degraded or lacking quorum!
    if !raft_quorum_healthy || ready_cores < spec.core_replicas {
        let held_partition = if current_core_image != spec.image {
            spec.core_replicas
        } else {
            current_partition
        };
        let reason = if !raft_quorum_healthy {
            "Raft quorum unhealthy; pausing Core rolling upgrade".to_string()
        } else {
            format!(
                "only {ready_cores}/{} Core pods ready; pausing Core rolling upgrade",
                spec.core_replicas
            )
        };
        return CoreRolloutPlan {
            core_image: current_core_image.to_string(),
            core_partition: Some(held_partition),
            replicant_image: current_rep_image.to_string(),
            upgrading: true,
            paused_reason: Some(reason),
        };
    }

    // Starting a new upgrade: set partition to highest ordinal (`core_replicas - 1`) first
    let next_partition = if current_core_image != spec.image {
        spec.core_replicas.saturating_sub(1)
    } else {
        // Only step down once the pods at `>= current_partition` have finished updating
        let expected_updated = spec.core_replicas.saturating_sub(current_partition);
        if updated_replicas >= expected_updated {
            current_partition.saturating_sub(1)
        } else {
            current_partition
        }
    };

    CoreRolloutPlan {
        core_image: spec.image.clone(),
        core_partition: Some(next_partition),
        replicant_image: current_rep_image.to_string(),
        upgrading: true,
        paused_reason: None,
    }
}

/// Deterministic subset diff: returns `true` when any field in `desired` differs from `existing`
/// (ignoring server-managed fields such as `status`, `uid`, and `resourceVersion`).
pub fn resource_needs_update(existing: &Value, desired: &Value) -> bool {
    match (existing, desired) {
        (Value::Object(e_map), Value::Object(d_map)) => d_map.iter().any(|(k, d_val)| {
            e_map
                .get(k)
                .is_none_or(|e_val| resource_needs_update(e_val, d_val))
        }),
        (Value::Array(e_arr), Value::Array(d_arr)) => {
            e_arr.len() != d_arr.len()
                || e_arr
                    .iter()
                    .zip(d_arr.iter())
                    .any(|(e, d)| resource_needs_update(e, d))
        }
        _ => existing != desired,
    }
}

/// Extract `status.<field>` as `u32` from a Kubernetes workload JSON object (`0` when absent).
pub fn extract_status_u32(obj: &Value, field: &str) -> u32 {
    obj.get("status")
        .and_then(|s| s.get(field))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0)
}

/// Extract the primary container image from a `StatefulSet` or `Deployment` JSON object.
pub fn extract_container_image(obj: &Value) -> Option<&str> {
    obj.pointer("/spec/template/spec/containers/0/image")
        .and_then(Value::as_str)
}

/// Extract `spec.updateStrategy.rollingUpdate.partition` from a `StatefulSet` JSON object.
pub fn extract_sts_partition(obj: &Value) -> Option<u32> {
    obj.pointer("/spec/updateStrategy/rollingUpdate/partition")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
}

fn common_labels(spec: &RelayXClusterSpec, component: &str) -> Value {
    json!({
        "app.kubernetes.io/name": "relayx",
        "app.kubernetes.io/instance": spec.name,
        "app.kubernetes.io/component": component,
        "app.kubernetes.io/managed-by": "relayx-operator",
    })
}

fn build_common_volumes(spec: &RelayXClusterSpec) -> (Vec<Value>, Vec<Value>) {
    let mut volumes = vec![json!({
        "name": "config",
        "configMap": { "name": spec.config_map_name() }
    })];
    let mut mounts = vec![json!({
        "name": "config",
        "mountPath": "/etc/relayx",
        "readOnly": true
    })];
    if let Some(ref secret) = spec.tls_secret {
        volumes.push(json!({
            "name": "tls-certs",
            "secret": { "secretName": secret }
        }));
        mounts.push(json!({
            "name": "tls-certs",
            "mountPath": "/etc/relayx/tls",
            "readOnly": true
        }));
    }
    (volumes, mounts)
}
