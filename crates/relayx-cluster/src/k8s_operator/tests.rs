use super::*;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockApiState {
    resources: BTreeMap<String, Value>,
    crs: Vec<Value>,
    status_patches: Vec<(String, Value)>,
    raft_leader: Option<String>,
    raft_voters: BTreeSet<String>,
    added_voters: Vec<(String, String)>,
    removed_voters: Vec<String>,
    last_auth_header: Option<String>,
}

async fn spawn_mock_k8s_and_mgmt_server(
    state: Arc<Mutex<MockApiState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                let mut filled = 0usize;
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(n) = sock.read(&mut buf[filled..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    filled += n;
                    if header_end.is_none() {
                        if let Some(pos) = find_subslice(&buf[..filled], b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let hdr = String::from_utf8_lossy(&buf[..pos]);
                            for line in hdr.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if filled >= end + content_len {
                            break;
                        }
                    }
                }
                let end = header_end.unwrap();
                let hdr_text = String::from_utf8_lossy(&buf[..end - 4]).to_string();
                let body = String::from_utf8_lossy(&buf[end..end + content_len]).to_string();
                let mut lines = hdr_text.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let auth = lines.find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("authorization")
                        .then(|| v.trim().to_string())
                });
                let (code, resp_body) = handle_mock_request(&st, method, path, auth, &body);
                let resp = format!(
                    "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), handle)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn handle_mock_request(
    state: &Arc<Mutex<MockApiState>>,
    method: &str,
    path: &str,
    auth: Option<String>,
    body: &str,
) -> (&'static str, String) {
    let mut g = state.lock();
    if auth.is_some() {
        g.last_auth_header = auth;
    }

    if path == "/api/v5/cluster/raft" && method == "GET" {
        let val = json!({
            "leader_id": g.raft_leader,
            "term": 2,
            "voters": g.raft_voters.iter().cloned().collect::<Vec<_>>(),
        });
        return ("200 OK", val.to_string());
    }
    if path == "/api/v5/cluster/raft/voters" && method == "POST" {
        let v: Value = serde_json::from_str(body).unwrap_or_default();
        let nid = v["node_id"].as_str().unwrap_or("").to_string();
        let addr = v["cluster_addr"].as_str().unwrap_or("").to_string();
        g.raft_voters.insert(nid.clone());
        g.added_voters.push((nid, addr));
        return ("200 OK", json!({ "ok": true }).to_string());
    }
    if let Some(encoded) = path.strip_prefix("/api/v5/cluster/raft/voters/") {
        if method == "DELETE" {
            let nid = decode_pct(encoded);
            g.raft_voters.remove(&nid);
            g.removed_voters.push(nid);
            return ("200 OK", json!({ "ok": true }).to_string());
        }
    }
    if path.ends_with("/relayxclusters") && method == "GET" {
        let val = json!({ "items": g.crs });
        return ("200 OK", val.to_string());
    }
    if path.ends_with("/status") && method == "PATCH" {
        let v: Value = serde_json::from_str(body).unwrap_or_default();
        g.status_patches.push((path.to_string(), v.clone()));
        return ("200 OK", v.to_string());
    }

    match method {
        "GET" => match g.resources.get(path) {
            Some(v) => ("200 OK", v.to_string()),
            None => ("404 Not Found", json!({ "code": 404 }).to_string()),
        },
        "POST" => {
            let v: Value = serde_json::from_str(body).unwrap_or_default();
            let name = v
                .pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let item_path = format!("{path}/{name}");
            g.resources.insert(item_path, v.clone());
            ("201 Created", v.to_string())
        }
        "PATCH" | "PUT" => {
            let patch: Value = serde_json::from_str(body).unwrap_or_default();
            let merged = match g.resources.get(path) {
                Some(existing) => merge_json(existing.clone(), patch),
                None => patch,
            };
            g.resources.insert(path.to_string(), merged.clone());
            ("200 OK", merged.to_string())
        }
        _ => ("405 Method Not Allowed", "{}".into()),
    }
}

fn merge_json(mut base: Value, patch: Value) -> Value {
    match (&mut base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                let entry = b.remove(&k).unwrap_or(Value::Null);
                b.insert(k, merge_json(entry, v));
            }
            base
        }
        (_, p) => p,
    }
}

fn decode_pct(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn sample_spec() -> RelayXClusterSpec {
    RelayXClusterSpec {
        name: "prod".into(),
        namespace: "iot".into(),
        image: "relayx/relayx:0.2.0".into(),
        core_replicas: 3,
        replicant_replicas: 2,
        storage_size: "20Gi".into(),
        tls_secret: Some("relayx-mtls".into()),
        upgrade_strategy: UpgradeStrategy::RollingUpdate,
        mqtt_port: 1883,
        cluster_port: 5369,
        management_port: 18083,
        extra_config: BTreeMap::new(),
    }
}

#[test]
fn test_k8s_spec_validation_and_manifest_builders() {
    let spec = sample_spec();
    spec.validate().unwrap();
    assert_eq!(spec.image_version(), "0.2.0");

    let mut bad = spec.clone();
    bad.name = "Invalid_Upper".into();
    assert!(bad.validate().is_err());

    let cm = build_config_map(&spec);
    let toml_str = cm.pointer("/data/relayx.toml").unwrap().as_str().unwrap();
    assert!(toml_str.contains("tls_cert_path"));
    assert!(toml_str.contains("prod-core-2.prod-headless.iot.svc.cluster.local"));

    let sts = build_core_statefulset(&spec, &spec.image, Some(0));
    assert_eq!(sts.pointer("/spec/replicas").unwrap(), 3);
    assert!(!resource_needs_update(&sts, &sts));
}

async fn setup_mock_reconciler(
    spec: &RelayXClusterSpec,
) -> (
    Arc<Mutex<MockApiState>>,
    OperatorReconciler,
    tokio::task::JoinHandle<()>,
) {
    let state = Arc::new(Mutex::new(MockApiState::default()));
    {
        let mut g = state.lock();
        g.raft_leader = Some(spec.core_pod_node_id(0));
        for ord in 0..spec.core_replicas {
            g.raft_voters.insert(spec.core_pod_node_id(ord));
        }
        g.crs.push(json!(RelayXCluster {
            api_version: format!("{CRD_GROUP}/{CRD_VERSION}"),
            kind: CRD_KIND.into(),
            metadata: ObjectMeta {
                name: spec.name.clone(),
                namespace: spec.namespace.clone(),
                resource_version: Some("1".into()),
            },
            spec: spec.clone(),
            status: None,
        }));
    }
    let (base_url, server_handle) = spawn_mock_k8s_and_mgmt_server(Arc::clone(&state)).await;
    let reconciler = OperatorReconciler::new(K8sClientConfig {
        api_server_url: base_url.clone(),
        bearer_token: Some("k8s-sa-token".into()),
        ca_cert_pem: None,
        management_api_base: Some(base_url),
        management_bearer_token: Some("mgmt-token".into()),
        timeout_secs: 5,
    })
    .unwrap();
    (state, reconciler, server_handle)
}

#[tokio::test]
async fn minimal_cr_uses_metadata_and_survives_bad_neighbors() -> Result<(), ClusterError> {
    let (state, reconciler, server) = setup_mock_reconciler(&sample_spec()).await;
    let minimal = json!({
        "metadata": {"name": "good", "namespace": "tenant-a"},
        "spec": {"image": "relayx/relayx:0.2.0"}
    });
    state.lock().crs = vec![
        json!({
            "metadata": {"name": "malformed", "namespace": "tenant-a"},
            "spec": {"image": "relayx", "mqtt_port": 65536}
        }),
        json!({
            "metadata": {"name": "invalid", "namespace": "tenant-a"},
            "spec": {"image": "", "management_port": 0}
        }),
        minimal,
    ];
    let parsed = reconciler
        .client()
        .list_relayx_clusters(Some("tenant-a"))
        .await?;
    assert_eq!(parsed.len(), 2);
    assert!(parsed
        .iter()
        .all(|cr| cr.spec.name.is_empty() && cr.spec.namespace.is_empty()));
    let results = reconciler.reconcile_all(Some("tenant-a")).await?;
    assert!(matches!(results.as_slice(), [(key, _)] if key == "tenant-a/good"));
    let guard = state.lock();
    assert_eq!(guard.resources.len(), 4);
    assert!(guard
        .resources
        .keys()
        .all(|path| path.contains("/namespaces/tenant-a/") && path.contains("/good-")));
    assert_eq!(guard.status_patches.len(), 2);
    server.abort();
    Ok(())
}

#[tokio::test]
async fn rejects_identity_overrides_and_only_patches_canonical_status() -> Result<(), ClusterError>
{
    let (state, reconciler, server) = setup_mock_reconciler(&sample_spec()).await;
    state.lock().crs = vec![
        json!({
            "metadata": {"name": "bad-ns", "namespace": "tenant-a"},
            "spec": {"image": "relayx", "namespace": "kube-system"}
        }),
        json!({
            "metadata": {"name": "bad-name", "namespace": "tenant-a"},
            "spec": {"image": "relayx", "name": "other"}
        }),
    ];
    assert!(reconciler.reconcile_all(None).await?.is_empty());
    let guard = state.lock();
    assert!(guard.resources.is_empty());
    assert_eq!(guard.status_patches.len(), 2);
    for ((path, body), name) in guard.status_patches.iter().zip(["bad-ns", "bad-name"]) {
        assert_eq!(
            path,
            &format!(
                "/apis/{CRD_GROUP}/{CRD_VERSION}/namespaces/tenant-a/{CRD_PLURAL}/{name}/status"
            )
        );
        assert_eq!(body.pointer("/status/phase"), Some(&json!("Failed")));
        assert_eq!(
            body.pointer("/status/conditions/0/reason"),
            Some(&json!("InvalidSpec"))
        );
    }
    server.abort();
    Ok(())
}

#[tokio::test]
async fn test_operator_reconcile_create_idempotent_and_ordered_rolling_upgrade() {
    let spec = sample_spec();
    let (state, reconciler, server_handle) = setup_mock_reconciler(&spec).await;

    // 1. First reconcile creates ConfigMap, headless Service, Core StatefulSet, Replicant Deployment
    let pass1 = reconciler.reconcile(&spec).await.unwrap();
    assert!(pass1.actions.contains(&ReconcileAction::CreateConfigMap {
        name: "prod-config".into()
    }));
    assert!(pass1
        .actions
        .contains(&ReconcileAction::CreateHeadlessService {
            name: "prod-headless".into()
        }));
    assert!(pass1
        .actions
        .contains(&ReconcileAction::CreateCoreStatefulSet {
            name: "prod-core".into()
        }));
    assert!(pass1
        .actions
        .contains(&ReconcileAction::CreateReplicantDeployment {
            name: "prod-replicant".into()
        }));

    let sts_path = "/apis/apps/v1/namespaces/iot/statefulsets/prod-core";
    let dep_path = "/apis/apps/v1/namespaces/iot/deployments/prod-replicant";
    {
        let mut g = state.lock();
        g.resources.get_mut(sts_path).unwrap()["status"] =
            json!({ "readyReplicas": 3, "updatedReplicas": 3 });
        g.resources.get_mut(dep_path).unwrap()["status"] = json!({ "readyReplicas": 2 });
    }

    // 2. Second reconcile is idempotent & reports Running
    let pass2 = reconciler.reconcile(&spec).await.unwrap();
    assert_eq!(pass2.status.phase, ClusterPhase::Running);
    assert_eq!(pass2.status.ready_cores, 3);
    assert_eq!(pass2.status.ready_replicants, 2);
    assert_eq!(pass2.actions.len(), 1);

    // 3. Ordered Core rolling upgrade (0.2.0 -> 0.3.0): degraded Core MUST pause rollout!
    let mut upgraded = spec.clone();
    upgraded.image = "relayx/relayx:0.3.0".into();
    state.lock().resources.get_mut(sts_path).unwrap()["status"] =
        json!({ "readyReplicas": 2, "updatedReplicas": 3 });
    let paused = reconciler.reconcile(&upgraded).await.unwrap();
    assert_eq!(paused.status.phase, ClusterPhase::Upgrading);
    assert!(paused
        .actions
        .iter()
        .any(|a| matches!(a, ReconcileAction::RollingUpgradePaused { .. })));
    assert_eq!(
        extract_container_image(state.lock().resources.get(dep_path).unwrap()),
        Some("relayx/relayx:0.2.0")
    );

    // Recover readiness -> partition steps 2 -> 1 -> 0, then Replicant upgrades to 0.3.0
    for (updated, expected_part) in [(0, 2), (1, 1), (2, 0)] {
        state.lock().resources.get_mut(sts_path).unwrap()["status"] =
            json!({ "readyReplicas": 3, "updatedReplicas": updated });
        let step = reconciler.reconcile(&upgraded).await.unwrap();
        assert!(step
            .actions
            .contains(&ReconcileAction::UpdateCoreStatefulSet {
                name: "prod-core".into(),
                partition: Some(expected_part),
            }));
    }
    state.lock().resources.get_mut(sts_path).unwrap()["status"] =
        json!({ "readyReplicas": 3, "updatedReplicas": 3 });
    let rep_upgrade = reconciler.reconcile(&upgraded).await.unwrap();
    assert!(rep_upgrade
        .actions
        .contains(&ReconcileAction::UpdateReplicantDeployment {
            name: "prod-replicant".into(),
        }));
    assert_eq!(
        extract_container_image(state.lock().resources.get(dep_path).unwrap()),
        Some("relayx/relayx:0.3.0")
    );

    server_handle.abort();
}

#[tokio::test]
async fn test_operator_raft_voter_scale_sync_and_reconcile_all() {
    let spec = sample_spec();
    let (state, reconciler, server_handle) = setup_mock_reconciler(&spec).await;

    let _ = reconciler.reconcile(&spec).await.unwrap();
    let sts_path = "/apis/apps/v1/namespaces/iot/statefulsets/prod-core";
    let dep_path = "/apis/apps/v1/namespaces/iot/deployments/prod-replicant";
    state.lock().resources.get_mut(dep_path).unwrap()["status"] = json!({ "readyReplicas": 2 });

    // Scale Core 3 -> 4 (add_voter)
    let mut scaled_out = spec.clone();
    scaled_out.core_replicas = 4;
    state.lock().resources.get_mut(sts_path).unwrap()["status"] =
        json!({ "readyReplicas": 4, "updatedReplicas": 4 });
    let add_pass = reconciler.reconcile(&scaled_out).await.unwrap();
    assert!(add_pass.actions.iter().any(|a| matches!(
        a,
        ReconcileAction::AddRaftVoter { node_id, .. } if node_id == &scaled_out.core_pod_node_id(3)
    )));
    assert_eq!(state.lock().added_voters.len(), 1);

    // Scale Core back 4 -> 3 (remove_voter)
    let scale_in_pass = reconciler.reconcile(&spec).await.unwrap();
    assert!(scale_in_pass.actions.iter().any(|a| matches!(
        a,
        ReconcileAction::RemoveRaftVoter { node_id } if node_id == &scaled_out.core_pod_node_id(3)
    )));
    assert_eq!(state.lock().removed_voters.len(), 1);

    // reconcile_all discovers RelayXCluster CRs from CRD list endpoint
    let all = reconciler.reconcile_all(Some("iot")).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].0, "iot/prod");
    assert_eq!(
        state.lock().last_auth_header.as_deref(),
        Some("Bearer k8s-sa-token")
    );

    server_handle.abort();
}
