//! Pure-Rust Kubernetes API server & RelayX Management REST client powered by `reqwest` + `rustls`.

use super::types::{
    K8sClientConfig, RelayXCluster, RelayXClusterStatus, CRD_GROUP, CRD_PLURAL, CRD_VERSION,
};
use crate::error::OperatorError;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

/// Lightweight Raft consensus status view deserialized from `GET /api/v5/cluster/raft`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct MgmtRaftStatus {
    /// Currently elected OpenRaft Leader node identifier.
    #[serde(default)]
    pub leader_id: Option<String>,
    /// Current Raft term.
    #[serde(default)]
    pub term: u64,
    /// Current voting member node IDs.
    pub voters: Vec<String>,
}

#[derive(Deserialize)]
struct RaftEnvelope {
    raft: Option<MgmtRaftStatus>,
}

/// A follower's local membership may lag a committed change. Only a confirmed
/// leader (or the explicitly configured management endpoint) can authorize writes.
pub(super) struct RaftView {
    pub status: MgmtRaftStatus,
    pub leader_url: Option<String>,
}

/// Async pure-Rust HTTP/TLS client talking to Kubernetes API Server & RelayX Management API.
#[derive(Clone)]
pub struct K8sRestClient {
    http: Client,
    api_base: String,
    k8s_token: Option<String>,
    mgmt_base_override: Option<String>,
    mgmt_token: Option<String>,
}

impl K8sRestClient {
    /// Construct a new [`K8sRestClient`] with `rustls` (ring provider) and optional cluster CA.
    pub fn new(config: K8sClientConfig) -> Result<Self, OperatorError> {
        let _ = rustls::crypto::CryptoProvider::install_default(
            (*relayx_common::tls::ring_provider()).clone(),
        );
        let mut builder = Client::builder()
            .use_rustls_tls()
            .no_proxy()
            .timeout(Duration::from_secs(config.timeout_secs.max(1)));

        if let Some(ref pem) = config.ca_cert_pem {
            let cert = reqwest::Certificate::from_pem(pem.as_bytes()).map_err(|e| {
                OperatorError::Kubernetes(format!("invalid K8s CA PEM certificate: {e}"))
            })?;
            builder = builder.add_root_certificate(cert);
        }

        let http = builder
            .build()
            .map_err(|e| OperatorError::Kubernetes(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            http,
            api_base: config.api_server_url.trim_end_matches('/').to_string(),
            k8s_token: config.bearer_token,
            mgmt_base_override: config
                .management_api_base
                .map(|s| s.trim_end_matches('/').to_string()),
            mgmt_token: config.management_bearer_token,
        })
    }

    /// Return the configured Management API override base URL, if set.
    pub fn management_base_override(&self) -> Option<&str> {
        self.mgmt_base_override.as_deref()
    }

    /// Fetch a Kubernetes resource JSON object by API path (`404` returns `Ok(None)`).
    pub async fn get_resource(&self, path: &str) -> Result<Option<Value>, OperatorError> {
        let url = format!("{}{}", self.api_base, path);
        let req = self.apply_k8s_auth(self.http.request(Method::GET, &url));
        let resp = req
            .send()
            .await
            .map_err(|e| OperatorError::Kubernetes(format!("GET {path} failed: {e}")))?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| OperatorError::Kubernetes(format!("read GET {path} body failed: {e}")))?;
        if !status.is_success() {
            return Err(OperatorError::Kubernetes(format!(
                "GET {path} returned HTTP {status}: {body}"
            )));
        }
        let val = serde_json::from_str(&body)
            .map_err(|e| OperatorError::Kubernetes(format!("invalid JSON from GET {path}: {e}")))?;
        Ok(Some(val))
    }

    /// Create a Kubernetes resource via `POST` to `collection_path`.
    pub async fn create_resource(
        &self,
        collection_path: &str,
        body: &Value,
    ) -> Result<Value, OperatorError> {
        let url = format!("{}{}", self.api_base, collection_path);
        let req = self
            .apply_k8s_auth(self.http.request(Method::POST, &url))
            .json(body);
        let resp = req.send().await.map_err(|e| {
            OperatorError::Kubernetes(format!("POST {collection_path} failed: {e}"))
        })?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| {
            OperatorError::Kubernetes(format!("read POST {collection_path} body failed: {e}"))
        })?;
        if !status.is_success() {
            return Err(OperatorError::Kubernetes(format!(
                "POST {collection_path} returned HTTP {status}: {text}"
            )));
        }
        serde_json::from_str(&text).map_err(|e| {
            OperatorError::Kubernetes(format!("invalid JSON from POST {collection_path}: {e}"))
        })
    }

    /// Apply a strategic/merge `PATCH` to `item_path` (falling back to `PUT` if `405`).
    pub async fn patch_resource(
        &self,
        item_path: &str,
        body: &Value,
    ) -> Result<Value, OperatorError> {
        let url = format!("{}{}", self.api_base, item_path);
        let req = self
            .apply_k8s_auth(self.http.request(Method::PATCH, &url))
            .header(CONTENT_TYPE, "application/merge-patch+json")
            .json(body);
        let resp = req
            .send()
            .await
            .map_err(|e| OperatorError::Kubernetes(format!("PATCH {item_path} failed: {e}")))?;
        // A mutable-fields-only StatefulSet patch is never a valid replacement.
        if resp.status() == StatusCode::METHOD_NOT_ALLOWED && body["kind"] != "StatefulSet" {
            return self.put_resource(item_path, body).await;
        }
        let status = resp.status();
        let text = resp.text().await.map_err(|e| {
            OperatorError::Kubernetes(format!("read PATCH {item_path} body failed: {e}"))
        })?;
        if !status.is_success() {
            return Err(OperatorError::Kubernetes(format!(
                "PATCH {item_path} returned HTTP {status}: {text}"
            )));
        }
        serde_json::from_str(&text).map_err(|e| {
            OperatorError::Kubernetes(format!("invalid JSON from PATCH {item_path}: {e}"))
        })
    }

    /// List all `RelayXCluster` custom resources in `namespace` (or cluster-wide when `None`).
    pub async fn list_relayx_clusters(
        &self,
        namespace: Option<&str>,
    ) -> Result<Vec<RelayXCluster>, OperatorError> {
        let path = match namespace {
            Some(ns) => format!("/apis/{CRD_GROUP}/{CRD_VERSION}/namespaces/{ns}/{CRD_PLURAL}"),
            None => format!("/apis/{CRD_GROUP}/{CRD_VERSION}/{CRD_PLURAL}"),
        };
        let Some(mut val) = self.get_resource(&path).await? else {
            return Ok(Vec::new());
        };
        let items = val
            .get_mut("items")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| {
                OperatorError::Kubernetes("RelayXCluster list requires an items array".into())
            })?;
        let mut out = Vec::with_capacity(items.len());
        for (index, item) in items.drain(..).enumerate() {
            match serde_json::from_value(item) {
                Ok(cr) => out.push(cr),
                Err(err) => tracing::warn!(index, %path, %err, "Skipping malformed RelayXCluster"),
            }
        }
        Ok(out)
    }

    /// Update the `/status` subresource of a `RelayXCluster` custom resource.
    pub async fn patch_cluster_status(
        &self,
        namespace: &str,
        name: &str,
        status: &RelayXClusterStatus,
    ) -> Result<bool, OperatorError> {
        let path = format!(
            "/apis/{CRD_GROUP}/{CRD_VERSION}/namespaces/{namespace}/{CRD_PLURAL}/{name}/status"
        );
        let url = format!("{}{}", self.api_base, path);
        let req = self
            .apply_k8s_auth(self.http.request(Method::PATCH, &url))
            .header(CONTENT_TYPE, "application/merge-patch+json")
            .json(&json!({ "status": status }));
        let resp = req
            .send()
            .await
            .map_err(|e| OperatorError::Kubernetes(format!("PATCH {path} failed: {e}")))?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if !resp.status().is_success() {
            let code = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(OperatorError::Kubernetes(format!(
                "PATCH {path} returned HTTP {code}: {text}"
            )));
        }
        Ok(true)
    }

    /// Query OpenRaft leader & voter membership from RelayX Management API `/api/v5/cluster/raft`.
    pub async fn get_raft_status(
        &self,
        mgmt_base: &str,
    ) -> Result<Option<MgmtRaftStatus>, OperatorError> {
        let url = format!("{}/api/v5/cluster/raft", mgmt_base.trim_end_matches('/'));
        let req = self.apply_mgmt_auth(self.http.request(Method::GET, &url));
        let Ok(resp) = req.send().await else {
            return Ok(None);
        };
        if !resp.status().is_success() {
            return Ok(None);
        }
        let body = resp.text().await.unwrap_or_default();
        let parsed: RaftEnvelope = serde_json::from_str(&body).map_err(|e| {
            OperatorError::Kubernetes(format!("invalid /api/v5/cluster/raft JSON: {e}"))
        })?;
        Ok(parsed.raft)
    }

    /// Only send the management token to configured endpoints or operator-built
    /// pod URLs. Never construct a destination from an untrusted leader string.
    pub(super) async fn probe_cores(
        &self,
        cores: impl IntoIterator<Item = (String, String)>,
    ) -> Option<RaftView> {
        if let Some(url) = self.management_base_override() {
            let status = self.read_raft(url).await?;
            return Some(RaftView {
                leader_url: status.leader_id.as_ref().map(|_| url.to_owned()),
                status,
            });
        }

        let mut follower = None;
        for (id, url) in cores {
            let Some(status) = self.read_raft(&url).await else {
                continue;
            };
            if status.leader_id.as_deref() == Some(id.as_str()) {
                return Some(RaftView {
                    status,
                    leader_url: Some(url),
                });
            }
            follower = Some(RaftView {
                status,
                leader_url: None,
            });
        }
        follower
    }

    async fn read_raft(&self, url: &str) -> Option<MgmtRaftStatus> {
        match self.get_raft_status(url).await {
            Ok(status) => status,
            Err(err) => {
                tracing::warn!(%url, %err, "Ignoring invalid Core Raft status");
                None
            }
        }
    }

    /// Dynamically add an OpenRaft Core voter via `POST /api/v5/cluster/raft/voters`.
    pub async fn add_raft_voter(
        &self,
        mgmt_base: &str,
        node_id: &str,
        cluster_addr: &str,
    ) -> Result<(), OperatorError> {
        let url = format!(
            "{}/api/v5/cluster/raft/voters",
            mgmt_base.trim_end_matches('/')
        );
        let req = self
            .apply_mgmt_auth(self.http.request(Method::POST, &url))
            .json(&json!({ "node_id": node_id, "cluster_addr": cluster_addr }));
        let resp = req
            .send()
            .await
            .map_err(|e| OperatorError::Kubernetes(format!("POST add_raft_voter failed: {e}")))?;
        if !resp.status().is_success() {
            let code = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(OperatorError::Kubernetes(format!(
                "POST add_raft_voter returned HTTP {code}: {text}"
            )));
        }
        Ok(())
    }

    /// Dynamically remove an OpenRaft Core voter via `DELETE /api/v5/cluster/raft/voters/{node_id}`.
    pub async fn remove_raft_voter(
        &self,
        mgmt_base: &str,
        node_id: &str,
    ) -> Result<(), OperatorError> {
        let encoded = encode_path_segment(node_id);
        let url = format!(
            "{}/api/v5/cluster/raft/voters/{encoded}",
            mgmt_base.trim_end_matches('/')
        );
        let req = self.apply_mgmt_auth(self.http.request(Method::DELETE, &url));
        let resp = req.send().await.map_err(|e| {
            OperatorError::Kubernetes(format!("DELETE remove_raft_voter failed: {e}"))
        })?;
        if !resp.status().is_success() && resp.status() != StatusCode::NOT_FOUND {
            let code = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(OperatorError::Kubernetes(format!(
                "DELETE remove_raft_voter returned HTTP {code}: {text}"
            )));
        }
        Ok(())
    }

    async fn put_resource(&self, item_path: &str, body: &Value) -> Result<Value, OperatorError> {
        let url = format!("{}{}", self.api_base, item_path);
        let req = self
            .apply_k8s_auth(self.http.request(Method::PUT, &url))
            .json(body);
        let resp = req
            .send()
            .await
            .map_err(|e| OperatorError::Kubernetes(format!("PUT {item_path} failed: {e}")))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(OperatorError::Kubernetes(format!(
                "PUT {item_path} returned HTTP {status}: {text}"
            )));
        }
        serde_json::from_str(&text).map_err(|e| {
            OperatorError::Kubernetes(format!("invalid JSON from PUT {item_path}: {e}"))
        })
    }

    fn apply_k8s_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.k8s_token {
            Some(tok) => req.header(AUTHORIZATION, format!("Bearer {tok}")),
            None => req,
        }
    }

    fn apply_mgmt_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.mgmt_token {
            Some(tok) => req.header(AUTHORIZATION, format!("Bearer {tok}")),
            None => req,
        }
    }
}

fn encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
