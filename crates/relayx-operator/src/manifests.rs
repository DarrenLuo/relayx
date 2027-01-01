//! Deterministic Kubernetes manifest builders, semantic diffing, and ordered Core rolling
//! upgrade partition calculations for [`super::OperatorReconciler`].

use super::types::{RelayXClusterSpec, UpgradeStrategy, CRD_GROUP, CRD_KIND, CRD_VERSION};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write;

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
    let voters: Vec<_> = (0..spec.core_replicas)
        .map(|i| spec.core_pod_node_id(i))
        .collect();
    let mut out = format!(
        "listen_addr = \"0.0.0.0:{}\"\n\
         stats_addr = \"0.0.0.0:{}\"\n\
         data_dir = \"/var/lib/relayx\"\n",
        spec.mqtt_port, spec.management_port,
    );
    let mut sections = BTreeMap::new();
    sections.insert(
        "cluster",
        format!(
            "enabled = true\n\
         cluster_name = {}\n\
         bind_addr = \"0.0.0.0:{}\"\n\
         discovery_dns = {}\n\
         discovery_dns_port = {}\n\
         core_voters = {}\n\
         raft_data_dir = \"/var/lib/relayx/raft\"\n",
            toml_string(&spec.name),
            spec.cluster_port,
            toml_string(&spec.headless_fqdn()),
            spec.cluster_port,
            json!(voters),
        ),
    );
    if spec.tls_secret.is_some() {
        sections.insert(
            "cluster.tls",
            "cert_path = \"/etc/relayx/tls/tls.crt\"\n\
             key_path = \"/etc/relayx/tls/tls.key\"\n\
             ca_cert_path = \"/etc/relayx/tls/ca.crt\"\n\
             verify_peer = true\n"
                .to_string(),
        );
    }
    for (key, value) in &spec.extra_config {
        // The public builder can also be called without a preceding validate().
        if !spec.valid_extra_key(key) {
            continue;
        }
        let (body, field) = match key.rsplit_once('.') {
            Some((section, field)) => (sections.entry(section).or_default(), field),
            None => (&mut out, key.as_str()),
        };
        let scalar = match value.as_str() {
            "true" | "false" => value.clone(),
            _ => value
                .parse::<i64>()
                .map_or_else(|_| toml_string(value), |n| n.to_string()),
        };
        writeln!(body, "{field} = {scalar}").unwrap();
    }
    for (section, body) in sections {
        write!(out, "\n[{section}]\n{body}").unwrap();
    }
    out
}

fn toml_string(value: &str) -> String {
    // JSON string escapes emitted by serde_json are valid TOML basic string escapes.
    // TOML additionally forbids literal DEL.
    json!(value).to_string().replace('\u{7f}', "\\u007f")
}

pub(super) fn attach_owner_reference(
    manifest: &mut Value,
    spec: &RelayXClusterSpec,
    uid: Option<&str>,
) {
    if let Some(uid) = uid.filter(|uid| !uid.trim().is_empty()) {
        manifest["metadata"]["ownerReferences"] = json!([{
            "apiVersion": format!("{CRD_GROUP}/{CRD_VERSION}"),
            "kind": CRD_KIND,
            "name": spec.name,
            "uid": uid,
            "controller": true,
            "blockOwnerDeletion": true,
        }]);
    }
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
                "spec": broker_pod(spec, image, PodRole::Core)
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
                "spec": broker_pod(spec, image, PodRole::Replicant)
            }
        }
    })
}

pub(super) fn core_storage_size(sts: &Value) -> Option<&str> {
    sts["spec"]["volumeClaimTemplates"]
        .as_array()?
        .iter()
        .find(|claim| claim["metadata"]["name"] == "raft-data")?
        .pointer("/spec/resources/requests/storage")?
        .as_str()
}

pub(super) fn prepare_core_patch(
    desired: &mut Value,
    current: &Value,
    shrinking: bool,
    paused: bool,
) {
    let fields = desired["spec"]
        .as_object_mut()
        .expect("built StatefulSet spec");
    for field in [
        "volumeClaimTemplates",
        "selector",
        "serviceName",
        "podManagementPolicy",
    ] {
        fields.remove(field);
    }
    if shrinking {
        // A membership change and an automatic pod restart must not race.
        fields.remove("template");
    }
    if shrinking || paused {
        fields.remove("updateStrategy");
    } else if fields["updateStrategy"]["type"] == "OnDelete"
        && !current["spec"]["updateStrategy"]["rollingUpdate"].is_null()
    {
        fields["updateStrategy"]["rollingUpdate"] = Value::Null;
    }
    // Reject stale writes if another controller changed replicas after observation.
    if let Some(version) = current["metadata"]["resourceVersion"].as_str() {
        desired["metadata"]["resourceVersion"] = json!(version);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PodRole {
    Core,
    Replicant,
}

impl PodRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Replicant => "replicant",
        }
    }
}

fn broker_pod(spec: &RelayXClusterSpec, image: &str, role: PodRole) -> Value {
    let (volumes, mut mounts) = build_common_volumes(spec);
    let (host, advertise) = match role {
        PodRole::Core => {
            let fqdn = format!("$(POD_NAME).{}", spec.headless_fqdn());
            (fqdn.clone(), fqdn)
        }
        PodRole::Replicant => ("$(POD_NAME)".into(), "$(POD_IP)".into()),
    };
    let mut args = vec![
        "--config".into(),
        "/etc/relayx/relayx.toml".into(),
        "--role".into(),
        role.as_str().into(),
        "--node-id".into(),
        format!("relayx@{host}"),
        "--cluster-advertise".into(),
        format!("{advertise}:{}", spec.cluster_port),
    ];
    if role == PodRole::Core {
        mounts.push(json!({ "name": "raft-data", "mountPath": "/var/lib/relayx" }));
        args.extend(["--data-dir".to_string(), "/var/lib/relayx".to_string()]);
    }
    json!({
        "securityContext": {
            "runAsNonRoot": true, "runAsUser": 1000, "runAsGroup": 1000, "fsGroup": 1000,
            "seccompProfile": { "type": "RuntimeDefault" }
        },
        "containers": [{
            "name": "relayx",
            "image": image,
            "securityContext": {
                "allowPrivilegeEscalation": false,
                "capabilities": { "drop": ["ALL"] }
            },
            "env": [
                { "name": "POD_NAME", "valueFrom": { "fieldRef": { "fieldPath": "metadata.name" } } },
                { "name": "POD_IP", "valueFrom": { "fieldRef": { "fieldPath": "status.podIP" } } }
            ],
            "args": args,
            "ports": [
                { "name": "mqtt", "containerPort": spec.mqtt_port },
                { "name": "cluster", "containerPort": spec.cluster_port },
                { "name": "mgmt", "containerPort": spec.management_port }
            ],
            "readinessProbe": {
                "httpGet": { "path": "/readyz", "port": spec.management_port },
                "initialDelaySeconds": 3,
                "periodSeconds": 5
            },
            "livenessProbe": {
                "httpGet": { "path": "/healthz", "port": spec.management_port },
                "initialDelaySeconds": 15,
                "periodSeconds": 10
            },
            "volumeMounts": mounts,
        }],
        "volumes": volumes,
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

    // Finishing the Replicant rollout also requires a healthy Core cluster.
    let can_advance = raft_quorum_healthy && ready_cores >= spec.core_replicas;
    if current_core_image == spec.image
        && current_partition == 0
        && updated_replicas >= spec.core_replicas
        && (current_rep_image == spec.image || can_advance)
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
    if !can_advance {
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
            core_partition: Some(current_partition),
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
