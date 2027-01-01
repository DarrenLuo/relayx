//! Pure-Rust HTTP/2 `tonic 0.12` + `prost 0.13` gRPC client for `relayx.connector.v1.ConnectorPlugin`.

use crate::types::BridgeError;

#[cfg(feature = "grpc")]
use {
    super::proto::{
        AuthenticateRequest, AuthenticateResponse, AuthorizeRequest, AuthorizeResponse,
        ConnectorPluginSpec, DescribeRequest, DescribeResponse, PluginAuthDecision,
        PluginAuthRequest, PluginAuthResult, PluginAuthzRequest, PluginAuthzResult,
        PluginBatchOutcome, PluginBridgeMessage, PluginProbeOutcome, ProbeRequest, ProbeResponse,
        SendBatchRequest, SendBatchResponse, SourceMessage, SubscribeRequest,
        GRPC_PATH_AUTHENTICATE, GRPC_PATH_AUTHORIZE, GRPC_PATH_DESCRIBE, GRPC_PATH_PROBE,
        GRPC_PATH_SEND_BATCH, GRPC_PATH_SUBSCRIBE,
    },
    crate::auth_tls::install_rustls_ring_provider,
    crate::types::BridgeMessage,
    http::uri::PathAndQuery,
    serde_json::Value,
    std::collections::HashMap,
    std::time::{Duration, Instant},
    tokio::sync::RwLock,
    tonic::codec::ProstCodec,
    tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint},
};

/// Validate that a plugin gRPC endpoint uses `http://` or `https://` and has a non-empty host.
pub fn validate_plugin_endpoint(endpoint: &str) -> Result<String, BridgeError> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .ok_or_else(|| {
            BridgeError::Config("gRPC plugin endpoint must start with http:// or https://".into())
        })?;
    let host = rest.split('/').next().unwrap_or("");
    if host.trim().is_empty() {
        return Err(BridgeError::Config(
            "gRPC plugin endpoint must specify a host".into(),
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(feature = "grpc")]
/// Thread-safe lazy HTTP/2 `tonic` client talking to one external `ConnectorPlugin` process.
pub struct GrpcPluginClient {
    spec: ConnectorPluginSpec,
    normalized_endpoint: String,
    channel: RwLock<Option<Channel>>,
}

#[cfg(feature = "grpc")]
impl GrpcPluginClient {
    /// Validate `spec` and construct a `GrpcPluginClient`.
    pub fn new(spec: ConnectorPluginSpec) -> Result<Self, BridgeError> {
        let normalized_endpoint = validate_plugin_endpoint(&spec.endpoint)?;
        install_rustls_ring_provider();
        Ok(Self {
            spec,
            normalized_endpoint,
            channel: RwLock::new(None),
        })
    }

    /// Borrow the underlying [`ConnectorPluginSpec`].
    pub fn spec(&self) -> &ConnectorPluginSpec {
        &self.spec
    }

    /// Return the normalized endpoint URL.
    pub fn endpoint(&self) -> &str {
        &self.normalized_endpoint
    }

    /// Drop any cached HTTP/2 channel so the next RPC reconnects cleanly.
    pub async fn reset_channel(&self) {
        *self.channel.write().await = None;
    }

    async fn with_timeout<T>(
        &self,
        fut: impl std::future::Future<Output = Result<T, BridgeError>>,
    ) -> Result<T, BridgeError> {
        tokio::time::timeout(Duration::from_millis(self.spec.timeout_ms.max(250)), fut)
            .await
            .map_err(|_| BridgeError::Timeout)?
    }

    async fn ready(&self) -> Result<tonic::client::Grpc<Channel>, BridgeError> {
        let mut grpc = tonic::client::Grpc::new(self.channel().await?);
        grpc.ready()
            .await
            .map_err(|e| BridgeError::Connection(format!("gRPC plugin not ready: {e}")))?;
        Ok(grpc)
    }

    fn unary_request<T>(&self, body: T) -> tonic::Request<T> {
        let mut req = tonic::Request::new(body);
        req.set_timeout(Duration::from_millis(self.spec.timeout_ms.max(250)));
        req
    }

    async fn channel(&self) -> Result<Channel, BridgeError> {
        if let Some(ch) = self.channel.read().await.as_ref() {
            return Ok(ch.clone());
        }
        let timeout = Duration::from_millis(self.spec.timeout_ms.max(250));
        let mut ep = Endpoint::from_shared(self.normalized_endpoint.clone())
            .map_err(|e| BridgeError::Config(format!("invalid gRPC plugin endpoint: {e}")))?
            .connect_timeout(timeout);
        if self.normalized_endpoint.starts_with("https://") {
            let mut tls = ClientTlsConfig::new().with_webpki_roots();
            if let Some(ref pem) = self.spec.tls_ca_pem {
                if !pem.trim().is_empty() {
                    tls = tls.ca_certificate(Certificate::from_pem(pem.as_bytes()));
                }
            }
            ep = ep
                .tls_config(tls)
                .map_err(|e| BridgeError::Config(format!("invalid gRPC plugin TLS config: {e}")))?;
        }
        let ch = ep
            .connect()
            .await
            .map_err(|e| BridgeError::Connection(format!("gRPC plugin connect failed: {e}")))?;
        let mut guard = self.channel.write().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        *guard = Some(ch.clone());
        Ok(ch)
    }

    /// Invoke `ConnectorPlugin/Describe` to discover plugin capabilities and JSON Schema.
    pub async fn describe(&self) -> Result<DescribeResponse, BridgeError> {
        self.with_timeout(async {
            let mut grpc = self.ready().await?;
            let codec = ProstCodec::<DescribeRequest, DescribeResponse>::default();
            let path = PathAndQuery::from_static(GRPC_PATH_DESCRIBE);
            let resp = grpc
                .unary(self.unary_request(DescribeRequest {}), path, codec)
                .await
                .map_err(|s| rpc_error("Describe", s))?;
            Ok(resp.into_inner())
        })
        .await
    }

    /// Invoke `ConnectorPlugin/Probe` for a connector instance configuration.
    pub async fn probe(
        &self,
        connector_name: &str,
        config_json: &Value,
    ) -> Result<PluginProbeOutcome, BridgeError> {
        let started = Instant::now();
        self.with_timeout(async {
            let mut grpc = self.ready().await?;
            let codec = ProstCodec::<ProbeRequest, ProbeResponse>::default();
            let path = PathAndQuery::from_static(GRPC_PATH_PROBE);
            let req = ProbeRequest {
                connector_name: connector_name.to_string(),
                config_json: config_json.to_string(),
            };
            let resp = grpc
                .unary(self.unary_request(req), path, codec)
                .await
                .map_err(|s| rpc_error("Probe", s))?
                .into_inner();
            let latency_ms = if resp.latency_ms > 0 {
                resp.latency_ms
            } else {
                started.elapsed().as_millis() as u64
            };
            Ok(PluginProbeOutcome {
                ok: resp.ok,
                latency_ms,
                message: resp.message,
            })
        })
        .await
    }

    /// Invoke `ConnectorPlugin/SendBatch` to deliver a batch of [`BridgeMessage`]s.
    pub async fn send_batch(
        &self,
        connector_name: &str,
        config_json: &Value,
        batch: &[BridgeMessage],
    ) -> Result<PluginBatchOutcome, BridgeError> {
        self.with_timeout(async {
            let mut grpc = self.ready().await?;
            let messages = batch.iter().map(bridge_msg_to_proto).collect();
            let req = SendBatchRequest {
                connector_name: connector_name.to_string(),
                config_json: config_json.to_string(),
                messages,
            };
            let codec = ProstCodec::<SendBatchRequest, SendBatchResponse>::default();
            let path = PathAndQuery::from_static(GRPC_PATH_SEND_BATCH);
            let resp = grpc
                .unary(self.unary_request(req), path, codec)
                .await
                .map_err(|s| rpc_error("SendBatch", s))?
                .into_inner();
            let error_message = if resp.error_message.trim().is_empty() {
                None
            } else {
                Some(resp.error_message)
            };
            Ok(PluginBatchOutcome {
                accepted: resp.accepted,
                failed: resp.failed,
                error_message,
            })
        })
        .await
    }

    /// Invoke server-streaming `ConnectorPlugin/Subscribe` for an ingress source.
    pub async fn subscribe(
        &self,
        source_name: &str,
        config_json: &Value,
    ) -> Result<tonic::Streaming<SourceMessage>, BridgeError> {
        self.with_timeout(async {
            let mut grpc = self.ready().await?;
            let req = SubscribeRequest {
                source_name: source_name.to_string(),
                config_json: config_json.to_string(),
            };
            let codec = ProstCodec::<SubscribeRequest, SourceMessage>::default();
            let path = PathAndQuery::from_static(GRPC_PATH_SUBSCRIBE);
            let resp = grpc
                .server_streaming(tonic::Request::new(req), path, codec)
                .await
                .map_err(|s| rpc_error("Subscribe", s))?;
            Ok(resp.into_inner())
        })
        .await
    }

    /// Invoke `ConnectorPlugin/Authenticate` for an external AuthN chain check.
    pub async fn authenticate(
        &self,
        config_json: &Value,
        req: &PluginAuthRequest,
    ) -> Result<PluginAuthResult, BridgeError> {
        self.with_timeout(async {
            let mut grpc = self.ready().await?;
            let wire = AuthenticateRequest {
                config_json: config_json.to_string(),
                client_id: req.client_id.clone(),
                username: req.username.clone().unwrap_or_default(),
                password: req.password.clone().unwrap_or_default(),
                peer_host: req.peer_host.clone(),
                cert_cn: req.cert_cn.clone().unwrap_or_default(),
            };
            let codec = ProstCodec::<AuthenticateRequest, AuthenticateResponse>::default();
            let path = PathAndQuery::from_static(GRPC_PATH_AUTHENTICATE);
            let resp = grpc
                .unary(self.unary_request(wire), path, codec)
                .await
                .map_err(|s| rpc_error("Authenticate", s))?
                .into_inner();
            Ok(PluginAuthResult {
                decision: PluginAuthDecision::from_proto_i32(resp.decision),
                is_superuser: resp.is_superuser,
                reason: (!resp.reason.trim().is_empty()).then_some(resp.reason),
            })
        })
        .await
    }

    /// Invoke `ConnectorPlugin/Authorize` for an external AuthZ chain check.
    pub async fn authorize(
        &self,
        config_json: &Value,
        req: &PluginAuthzRequest,
    ) -> Result<PluginAuthzResult, BridgeError> {
        self.with_timeout(async {
            let mut grpc = self.ready().await?;
            let wire = AuthorizeRequest {
                config_json: config_json.to_string(),
                client_id: req.client_id.clone(),
                username: req.username.clone().unwrap_or_default(),
                peer_host: req.peer_host.clone(),
                cert_cn: req.cert_cn.clone().unwrap_or_default(),
                action: req.action.clone(),
                topic: req.topic.clone(),
            };
            let codec = ProstCodec::<AuthorizeRequest, AuthorizeResponse>::default();
            let path = PathAndQuery::from_static(GRPC_PATH_AUTHORIZE);
            let resp = grpc
                .unary(self.unary_request(wire), path, codec)
                .await
                .map_err(|s| rpc_error("Authorize", s))?
                .into_inner();
            Ok(PluginAuthzResult {
                decision: PluginAuthDecision::from_proto_i32(resp.decision),
                reason: (!resp.reason.trim().is_empty()).then_some(resp.reason),
            })
        })
        .await
    }
}

#[cfg(feature = "grpc")]
fn rpc_error(method: &str, status: tonic::Status) -> BridgeError {
    // Tonic 0.12 reports its transport timeout as Cancelled. It can win
    // the race with the outer deadline when both timers wake together.
    if status.code() == tonic::Code::DeadlineExceeded
        || (status.code() == tonic::Code::Cancelled && status.message() == "Timeout expired")
    {
        BridgeError::Timeout
    } else {
        BridgeError::Protocol(format!("plugin {method} RPC failed: {status}"))
    }
}

#[cfg(feature = "grpc")]
fn bridge_msg_to_proto(msg: &BridgeMessage) -> PluginBridgeMessage {
    let mut headers = HashMap::with_capacity(msg.headers.len());
    for (k, v) in &msg.headers {
        headers.insert(k.clone(), v.clone());
    }
    PluginBridgeMessage {
        id: msg.id.clone(),
        topic: msg.topic.clone(),
        payload: msg.payload.clone(),
        qos: u32::from(msg.qos),
        retain: msg.retain,
        client_id: msg.client_id.clone(),
        username: msg.username.clone().unwrap_or_default(),
        timestamp_ms: msg.timestamp_ms,
        headers,
    }
}
