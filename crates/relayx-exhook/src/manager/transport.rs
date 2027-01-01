//! Remote HTTP/JSON (`reqwest`) and native HTTP/2 gRPC (`tonic`) transport for ExHook.

#[cfg(feature = "grpc")]
use super::grpc::ExHookGrpcClient;
use super::{ExHookError, ExHookManager};
use crate::types::{
    ExHookProtocol, ExHookServerConfig, ExHookTlsConfig, HookOutcome, HookPoint, HookRequest,
    LoadedResponse, RemoteHookResponse, RequestMeta,
};
use relayx_common::http::{read_bounded_body, BoundedBodyError};
use std::time::Duration;

/// Limit HTTP response bodies and decoded gRPC messages to 4 MiB.
pub(super) const MAX_EXHOOK_GRPC_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub(super) enum RemoteTransport {
    Http(reqwest::Client),
    #[cfg(feature = "grpc")]
    Grpc(ExHookGrpcClient),
}

pub(super) fn build_transport(cfg: &ExHookServerConfig) -> Result<RemoteTransport, ExHookError> {
    let validate_url = || {
        relayx_common::url::validate_http_url(&cfg.url)
            .map_err(|err| ExHookError::RemoteRpc(format!("invalid server URL: {err}")))
    };
    match cfg.protocol {
        ExHookProtocol::HttpJson => {
            validate_url()?;
            Ok(RemoteTransport::Http(build_http_client(cfg.tls.as_ref())?))
        }
        #[cfg(not(feature = "grpc"))]
        ExHookProtocol::GrpcCompat => Err(ExHookError::RemoteRpc(
            "ExHook gRPC transport requires the `grpc` feature of `relayx-exhook`".into(),
        )),
        #[cfg(feature = "grpc")]
        ExHookProtocol::GrpcCompat => {
            validate_url()?;
            Ok(RemoteTransport::Grpc(ExHookGrpcClient::connect_lazy(cfg)?))
        }
    }
}

impl ExHookManager {
    fn build_request_meta(&self) -> RequestMeta {
        RequestMeta {
            node: self.node_name.read().clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            sysdescr: "relayx".to_string(),
            cluster_name: "relayx".to_string(),
        }
    }

    pub(super) async fn call_provider_loaded(
        &self,
        transport: &RemoteTransport,
        cfg: &ExHookServerConfig,
    ) -> Result<LoadedResponse, ExHookError> {
        let meta = self.build_request_meta();
        let timeout_ms = cfg.request_timeout_ms;
        match transport {
            #[cfg(feature = "grpc")]
            RemoteTransport::Grpc(grpc) => grpc.call_provider_loaded(&meta, timeout_ms).await,
            RemoteTransport::Http(client) => {
                let base = cfg.url.trim_end_matches('/');
                let body_json = serde_json::json!({ "meta": meta });
                let bytes = send_http_json_bytes(
                    client,
                    cfg,
                    timeout_ms,
                    &format!("{}/v1/provider/loaded", base),
                    &body_json,
                )
                .await?;
                serde_json::from_slice::<LoadedResponse>(&bytes).map_err(|e| {
                    ExHookError::RemoteRpc(format!("invalid LoadedResponse JSON: {}", e))
                })
            }
        }
    }

    pub(super) async fn call_provider_unloaded(
        &self,
        transport: &RemoteTransport,
        cfg: &ExHookServerConfig,
    ) -> Result<(), ExHookError> {
        let meta = self.build_request_meta();
        let timeout_ms = cfg.request_timeout_ms;
        match transport {
            #[cfg(feature = "grpc")]
            RemoteTransport::Grpc(grpc) => grpc.call_provider_unloaded(&meta, timeout_ms).await,
            RemoteTransport::Http(client) => {
                let base = cfg.url.trim_end_matches('/');
                let body_json = serde_json::json!({ "meta": meta });
                let _ = send_http_json_bytes(
                    client,
                    cfg,
                    timeout_ms,
                    &format!("{}/v1/provider/unloaded", base),
                    &body_json,
                )
                .await?;
                Ok(())
            }
        }
    }

    pub(super) async fn invoke_remote_hook(
        &self,
        transport: &RemoteTransport,
        cfg: &ExHookServerConfig,
        timeout_ms: u64,
        hook: HookPoint,
        req: &HookRequest,
    ) -> Result<HookOutcome, ExHookError> {
        match transport {
            #[cfg(feature = "grpc")]
            RemoteTransport::Grpc(grpc) => grpc.invoke_hook(hook, req, timeout_ms).await,
            RemoteTransport::Http(client) => {
                let base = cfg.url.trim_end_matches('/');
                let http_url = format!("{}/v1/hooks/{}", base, hook.as_str());
                let bytes = send_http_json_bytes(client, cfg, timeout_ms, &http_url, req).await?;
                if bytes.is_empty() {
                    return Ok(HookOutcome::Ignore);
                }
                let remote_resp: RemoteHookResponse =
                    serde_json::from_slice(&bytes).map_err(|e| {
                        ExHookError::RemoteRpc(format!("invalid hook response JSON: {}", e))
                    })?;
                Ok(remote_resp.into_outcome())
            }
        }
    }
}

async fn send_http_json_bytes<T: serde::Serialize + ?Sized>(
    client: &reqwest::Client,
    cfg: &ExHookServerConfig,
    timeout_ms: u64,
    http_url: &str,
    payload: &T,
) -> Result<Vec<u8>, ExHookError> {
    let timeout_ms = timeout_ms.clamp(1, 300_000);
    let timeout = Duration::from_millis(timeout_ms);
    let json_bytes = serde_json::to_vec(payload)
        .map_err(|e| ExHookError::RemoteRpc(format!("serialize request failed: {}", e)))?;

    let mut builder = client
        .post(http_url)
        .timeout(timeout)
        .header("content-type", "application/json")
        .body(json_bytes);
    for (k, v) in &cfg.headers {
        builder = builder.header(k, v);
    }

    let resp = builder.send().await.map_err(|e| {
        if e.is_timeout() {
            ExHookError::Timeout(timeout_ms)
        } else {
            ExHookError::RemoteRpc(format!("HTTP send error: {}", e))
        }
    })?;

    if !resp.status().is_success() {
        return Err(ExHookError::RemoteRpc(format!(
            "non-2xx status: {}",
            resp.status()
        )));
    }

    read_bounded_body(resp, MAX_EXHOOK_GRPC_BYTES)
        .await
        .map_err(|e| match e {
            BoundedBodyError::Timeout(_) => ExHookError::Timeout(timeout_ms),
            BoundedBodyError::TooLarge { max_bytes, .. } => ExHookError::RemoteRpc(format!(
                "response body exceeds max allowed size ({} bytes)",
                max_bytes
            )),
            BoundedBodyError::Transport(msg) => {
                ExHookError::RemoteRpc(format!("read body failed: {}", msg))
            }
        })
}

fn parse_pem_root_certs(
    pem_bytes: &[u8],
    source: &str,
) -> Result<Vec<reqwest::Certificate>, ExHookError> {
    let text = std::str::from_utf8(pem_bytes)
        .map_err(|_| ExHookError::TlsConfig(format!("{} is not valid UTF-8 PEM", source)))?;
    if !text.contains("-----BEGIN CERTIFICATE-----") || !text.contains("-----END CERTIFICATE-----")
    {
        return Err(ExHookError::TlsConfig(format!(
            "{} does not contain a PEM CERTIFICATE block",
            source
        )));
    }
    let certs = reqwest::Certificate::from_pem_bundle(pem_bytes)
        .map_err(|e| ExHookError::TlsConfig(format!("invalid PEM in {}: {}", source, e)))?;
    if certs.is_empty() {
        return Err(ExHookError::TlsConfig(format!(
            "{} contained zero valid certificates",
            source
        )));
    }
    Ok(certs)
}

fn build_http_client(tls: Option<&ExHookTlsConfig>) -> Result<reqwest::Client, ExHookError> {
    let _ = std::sync::Arc::unwrap_or_clone(relayx_common::tls::ring_provider()).install_default();
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(16);
    if let Some(t) = tls {
        if t.enable {
            if let Some(ref pem) = t.ca_cert_pem {
                for cert in parse_pem_root_certs(pem.as_bytes(), "ca_cert_pem")? {
                    builder = builder.add_root_certificate(cert);
                }
            }
            if let Some(ref path) = t.ca_cert_path {
                let bytes = std::fs::read(path).map_err(|e| {
                    ExHookError::TlsConfig(format!("failed reading ca_cert_path '{}': {}", path, e))
                })?;
                for cert in parse_pem_root_certs(&bytes, path)? {
                    builder = builder.add_root_certificate(cert);
                }
            }
            if t.insecure_skip_verify {
                builder = builder.danger_accept_invalid_certs(true);
            }
        }
    }
    builder
        .build()
        .map_err(|e| ExHookError::TlsConfig(format!("failed building HTTP/TLS client: {}", e)))
}
