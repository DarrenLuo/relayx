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
    sts_patches: Vec<Value>,
    raft_response: Option<Value>,
    reject_removal: bool,
    delay_removal: bool,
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
        if let Some(response) = &g.raft_response {
            return ("200 OK", response.to_string());
        }
        let val = json!({
            "role": "core",
            "raft": {
                "node_id": g.raft_leader,
                "role": "leader",
                "leader_id": g.raft_leader,
                "term": 2,
                "voters": g.raft_voters,
            },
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
            if g.reject_removal {
                return ("503 Service Unavailable", "{}".into());
            }
            if !g.delay_removal {
                g.raft_voters.remove(&nid);
            }
            g.removed_voters.push(nid);
            return ("200 OK", json!({ "ok": true }).to_string());
        }
    }
    if path.ends_with("/relayxclusters") && method == "GET" {
        let val = json!({ "items": g.crs });
        return ("200 OK", val.to_string());
    }
    if let Some((_, suffix)) = path.split_once("/relayxclusters/") {
        let name = suffix.trim_end_matches("/status");
        let cr = g.crs.iter_mut().find(|cr| cr["metadata"]["name"] == name);
        if method == "GET" {
            return match cr {
                Some(cr) => ("200 OK", cr.to_string()),
                None => ("404 Not Found", "{}".into()),
            };
        }
        if path.ends_with("/status") && method == "PATCH" {
            let v: Value = serde_json::from_str(body).unwrap();
            if let Some(cr) = cr {
                cr["status"] = v["status"].clone();
            }
            g.status_patches.push((path.to_string(), v.clone()));
            return ("200 OK", v.to_string());
        }
    }
    handle_resource_request(&mut g, method, path, body)
}

fn handle_resource_request(
    g: &mut MockApiState,
    method: &str,
    path: &str,
    body: &str,
) -> (&'static str, String) {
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
            if path.contains("/statefulsets/") {
                g.sts_patches.push(patch.clone());
                if [
                    "volumeClaimTemplates",
                    "selector",
                    "serviceName",
                    "podManagementPolicy",
                ]
                .iter()
                .any(|field| patch["spec"].get(field).is_some())
                {
                    return ("422 Unprocessable Entity", "{}".into());
                }
            }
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

const CORE: &str = "/apis/apps/v1/namespaces/iot/statefulsets/prod-core";
const REPLICANTS: &str = "/apis/apps/v1/namespaces/iot/deployments/prod-replicant";

fn set_ready(state: &Mutex<MockApiState>, ready: u32) {
    let mut g = state.lock();
    g.resources.get_mut(CORE).unwrap()["status"] =
        json!({ "readyReplicas": ready, "updatedReplicas": ready });
    g.resources.get_mut(REPLICANTS).unwrap()["status"] = json!({ "readyReplicas": 2 });
}

#[test]
fn extra_config_rejects_malformed_reserved_and_colliding_paths() {
    for key in [
        "",
        ".a",
        "a.",
        "a..b",
        "a b",
        "a=b",
        "a\n[evil]",
        "café",
        "cluster",
        "cluster.tls",
        "cluster.node_id",
        "stats_addr",
        "data_dir.child",
        "cluster.core_voters",
        "cluster.discovery_dns_port",
        "cluster.tls.verify_peer",
        "cluster.tls.key_path.extra",
    ] {
        let mut spec = sample_spec();
        spec.extra_config
            .insert(key.to_string(), "unsafe-value".into());
        assert!(spec.validate().is_err(), "accepted {key:?}");
        assert!(!render_relayx_toml(&spec).contains("unsafe-value"));
    }
    let mut spec = sample_spec();
    spec.extra_config.insert("a.b".into(), "42".into());
    spec.extra_config.insert("a.b.c".into(), "42".into());
    assert!(spec.validate().is_err());
    spec.extra_config.clear();
    spec.tls_secret = None;
    spec.extra_config
        .insert("cluster.tls.server_name".into(), "example.com".into());
    assert!(spec.validate().is_err());
    assert!(!render_relayx_toml(&spec).contains("[cluster.tls]"));
}

#[tokio::test]
async fn reconciled_resources_have_controller_owners_and_stable_status() {
    let spec = sample_spec();
    let (state, reconciler, server) = setup_mock_reconciler(&spec).await;
    reconciler.reconcile_all(Some("iot")).await.unwrap();
    {
        let g = state.lock();
        assert_eq!(g.resources.len(), 4);
        for obj in g.resources.values() {
            assert_eq!(
                obj["metadata"]["ownerReferences"],
                json!([{
                    "apiVersion": "apps.relayx.io/v1alpha1", "kind": "RelayXCluster",
                    "name": "prod", "uid": "prod-uid", "controller": true, "blockOwnerDeletion": true
                }])
            );
        }
        assert!(
            g.resources[CORE]["spec"]["volumeClaimTemplates"][0]["metadata"]
                .get("ownerReferences")
                .is_none()
        );
    }
    set_ready(&state, 3);
    reconciler.reconcile_all(Some("iot")).await.unwrap();
    // Force recognizable times so this also catches a rewrite in the same millisecond.
    for condition in state.lock().crs[0]["status"]["conditions"]
        .as_array_mut()
        .unwrap()
    {
        condition["last_transition_time_ms"] = json!(7);
    }
    let all = reconciler.reconcile_all(Some("iot")).await.unwrap();
    assert!(all[0].1.actions.is_empty());
    assert!(all[0]
        .1
        .status
        .conditions
        .iter()
        .all(|c| c.last_transition_time_ms == 7));
    assert_eq!(state.lock().status_patches.len(), 2);
    state.lock().raft_leader = Some(spec.core_pod_node_id(1));
    let changed = reconciler.reconcile(&spec).await.unwrap();
    assert!(changed
        .status
        .conditions
        .iter()
        .all(|c| c.last_transition_time_ms == 7));
    assert_eq!(state.lock().status_patches.len(), 3);
    {
        let mut g = state.lock();
        g.crs[0]["metadata"]["deletionTimestamp"] = json!("2026-01-02T00:00:00Z");
        g.resources.clear();
    }
    assert!(reconciler
        .reconcile_all(Some("iot"))
        .await
        .unwrap()
        .is_empty());
    assert!(state.lock().resources.is_empty());
    server.abort();
}

#[tokio::test]
async fn storage_drift_warns_without_replacing_immutable_fields_or_stalling_mutable_updates() {
    let mut spec = sample_spec();
    let (state, reconciler, server) = setup_mock_reconciler(&spec).await;
    reconciler.reconcile(&spec).await.unwrap();
    set_ready(&state, 3);
    spec.storage_size = "40Gi".into();
    let drift = reconciler.reconcile(&spec).await.unwrap();
    assert!(drift
        .status
        .conditions
        .iter()
        .any(|c| c.reason == "StorageResizeUnsupported"
            && c.message.contains("20Gi")
            && c.message.contains("40Gi")));
    assert!(state.lock().sts_patches.is_empty());
    spec.image = "relayx/relayx:0.3.0".into();
    reconciler.reconcile(&spec).await.unwrap();
    let g = state.lock();
    assert_eq!(g.sts_patches.len(), 1);
    assert_eq!(
        extract_container_image(&g.resources[CORE]),
        Some(spec.image.as_str())
    );
    assert_eq!(
        manifests::core_storage_size(&g.resources[CORE]),
        Some("20Gi")
    );
    server.abort();
}

#[tokio::test]
async fn missing_raft_holds_core_partition_and_replicant_image() {
    let mut spec = sample_spec();
    let (state, reconciler, server) = setup_mock_reconciler(&spec).await;
    reconciler.reconcile(&spec).await.unwrap();
    set_ready(&state, 3);
    state.lock().raft_response = Some(json!({"raft": null}));
    let old_image = spec.image.clone();
    spec.image = "relayx/relayx:0.3.0".into();
    // Simulate an unstarted rollout, a partial rollout and completed Core pods.
    for (image, partition) in [(&old_image, 0), (&spec.image, 2), (&spec.image, 0)] {
        {
            let mut g = state.lock();
            let sts = g.resources.get_mut(CORE).unwrap();
            sts["spec"]["template"]["spec"]["containers"][0]["image"] = json!(image);
            sts["spec"]["updateStrategy"]["rollingUpdate"]["partition"] = json!(partition);
        }
        let result = reconciler.reconcile(&spec).await.unwrap();
        assert!(result
            .actions
            .iter()
            .any(|a| matches!(a, ReconcileAction::RollingUpgradePaused { .. })));
        let g = state.lock();
        assert!(g.sts_patches.is_empty());
        assert_eq!(
            extract_container_image(&g.resources[REPLICANTS]),
            Some(old_image.as_str())
        );
    }
    server.abort();
}

#[tokio::test]
async fn scale_down_waits_for_each_committed_highest_ordinal_removal() {
    let mut spec = sample_spec();
    let (state, reconciler, server) = setup_mock_reconciler(&spec).await;
    reconciler.reconcile(&spec).await.unwrap();
    spec.core_replicas = 1;
    for count in [3, 2] {
        set_ready(&state, count);
        let highest = spec.core_pod_node_id(count - 1);
        state.lock().delay_removal = true;
        let request = reconciler.reconcile(&spec).await.unwrap();
        assert_eq!(request.status.phase, ClusterPhase::Scaling);
        assert!(request.status.observed_voters.contains(&highest));
        assert!(request.actions.contains(&ReconcileAction::RemoveRaftVoter {
            node_id: highest.clone(),
        }));
        assert_eq!(state.lock().resources[CORE]["spec"]["replicas"], count);
        // A successful DELETE alone cannot authorize a shrink, even on a later pass.
        reconciler.reconcile(&spec).await.unwrap();
        {
            let mut g = state.lock();
            assert_eq!(g.resources[CORE]["spec"]["replicas"], count);
            assert_eq!(g.removed_voters.last(), Some(&highest));
            assert!(g.raft_voters.remove(&highest));
        }
        let confirmed = reconciler.reconcile(&spec).await.unwrap();
        assert!(!confirmed.status.observed_voters.contains(&highest));
        assert!(!confirmed.actions.iter().any(|action| matches!(
            action,
            ReconcileAction::RemoveRaftVoter { .. } | ReconcileAction::AddRaftVoter { .. }
        )));
        assert_eq!(state.lock().resources[CORE]["spec"]["replicas"], count - 1);
    }
    set_ready(&state, 1);
    let settled = reconciler.reconcile(&spec).await.unwrap();
    assert_eq!(settled.status.phase, ClusterPhase::Running);
    assert_eq!(state.lock().sts_patches.len(), 2);
    server.abort();
}

#[tokio::test]
async fn unverified_raft_or_quorum_and_failed_delete_block_scale_down() {
    let mut spec = sample_spec();
    let (state, reconciler, server) = setup_mock_reconciler(&spec).await;
    reconciler.reconcile(&spec).await.unwrap();
    spec.core_replicas = 1;
    let leader = spec.core_pod_node_id(0);
    let voters = [
        leader.clone(),
        spec.core_pod_node_id(1),
        spec.core_pod_node_id(2),
    ];
    for (ready, response) in [
        (3, Some(json!({"raft": null}))),
        (3, Some(json!({"leader_id": leader, "voters": voters}))),
        (3, Some(json!({"raft": {"leader_id": leader}}))),
        (
            3,
            Some(json!({"raft": {"leader_id": null, "voters": voters}})),
        ),
        (
            3,
            Some(json!({"raft": {"leader_id": leader, "voters": [leader, leader]}})),
        ),
        (
            3,
            Some(json!({"raft": {"leader_id": leader, "voters": [leader, "unrelated"]}})),
        ),
        (1, None),
        (3, None),
    ] {
        set_ready(&state, ready);
        {
            let mut g = state.lock();
            g.reject_removal = response.is_none() && ready == 3;
            g.raft_response = response;
        }
        let result = reconciler.reconcile(&spec).await.unwrap();
        assert_eq!(result.status.phase, ClusterPhase::Degraded);
        assert!(result
            .status
            .conditions
            .iter()
            .any(|c| c.reason == "ScaleDownBlocked"));
        let g = state.lock();
        assert_eq!(g.resources[CORE]["spec"]["replicas"], 3);
        assert!(g.sts_patches.is_empty() && g.removed_voters.is_empty());
    }
    server.abort();
}

#[tokio::test]
async fn core_probes_skip_unavailable_and_stale_followers_and_select_leader() {
    let spec = sample_spec();
    let (state, reconciler, server) = setup_mock_reconciler(&spec).await;
    let url = reconciler.client().management_base_override().unwrap();
    let client = K8sRestClient::new(K8sClientConfig {
        api_server_url: url.to_string(),
        bearer_token: None,
        ca_cert_pem: None,
        management_api_base: None,
        management_bearer_token: Some("mgmt-token".into()),
        timeout_secs: 2,
    })
    .unwrap();
    state.lock().raft_leader = Some(spec.core_pod_node_id(2));
    let (follower, follower_server) = spawn_mock_k8s_and_mgmt_server(Arc::clone(&state)).await;
    let endpoints = [
        (spec.core_pod_node_id(0), format!("{url}/unavailable")),
        (spec.core_pod_node_id(1), follower),
        (spec.core_pod_node_id(2), url.to_owned()),
    ];
    let stale = client
        .probe_cores(endpoints[..2].iter().cloned())
        .await
        .unwrap();
    assert!(stale.leader_url.is_none());
    let result = client.probe_cores(endpoints).await.unwrap();
    assert_eq!(result.status.term, 2);
    assert_eq!(result.leader_url.as_deref(), Some(url));
    assert_eq!(
        state.lock().last_auth_header.as_deref(),
        Some("Bearer mgmt-token")
    );
    for response in [json!({"raft": null}), json!({})] {
        state.lock().raft_response = Some(response);
        assert_eq!(client.get_raft_status(url).await.unwrap(), None);
    }
    follower_server.abort();
    server.abort();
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
    assert!(toml_str.contains("[cluster.tls]"));
    assert!(toml_str.contains("cert_path = \"/etc/relayx/tls/tls.crt\""));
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
                uid: Some("prod-uid".into()),
                ..Default::default()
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
async fn minimal_cr_uses_metadata_and_survives_bad_neighbors() -> Result<(), OperatorError> {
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
        .values()
        .all(|v| v["metadata"].get("ownerReferences").is_none()));
    assert!(guard
        .resources
        .keys()
        .all(|path| path.contains("/namespaces/tenant-a/") && path.contains("/good-")));
    assert_eq!(guard.status_patches.len(), 2);
    server.abort();
    Ok(())
}

#[tokio::test]
async fn rejects_identity_overrides_and_only_patches_canonical_status() -> Result<(), OperatorError>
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
    assert!(!paused
        .actions
        .iter()
        .any(|action| matches!(action, ReconcileAction::UpdateCoreStatefulSet { .. })));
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
    assert_eq!(state.lock().resources[sts_path]["spec"]["replicas"], 4);

    // reconcile_all discovers RelayXCluster CRs from CRD list endpoint
    let all = reconciler.reconcile_all(Some("iot")).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].0, "iot/prod");
    assert_eq!(state.lock().resources[sts_path]["spec"]["replicas"], 3);
    assert_eq!(
        state.lock().last_auth_header.as_deref(),
        Some("Bearer k8s-sa-token")
    );

    server_handle.abort();
}
