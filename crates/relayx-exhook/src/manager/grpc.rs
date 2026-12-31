//! Native HTTP/2 `tonic` + `prost` gRPC transport for EMQX ExHook v2 (`emqx.exhook.v2.HookProvider`).
//!
//! Replaces hand-rolled 5-byte HTTP/1.1 framing with real HTTP/2 multiplexed `tonic::transport::Channel`
//! and zero-`protoc` `#[derive(prost::Message)]` protobuf codecs.

use super::ExHookError;
use crate::types::{
    ExHookServerConfig, ExHookTlsConfig, HookAuthzAction, HookClientInfo, HookConnInfo,
    HookMessage, HookOutcome, HookPoint, HookRequest, HookSpec, HookTopicFilter, HookValue,
    LoadedResponse, RequestMeta,
};
use http::uri::PathAndQuery;
use prost::Message;
use std::collections::HashMap;
use std::time::Duration;
use tonic::codec::ProstCodec;
use tonic::metadata::{Ascii, MetadataKey, MetadataValue};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint};

/// Hard cap on decoded gRPC response message size (4 MiB).
pub(crate) const MAX_EXHOOK_GRPC_BYTES: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Prost Wire Schema (`emqx.exhook.v2.HookProvider`)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoRequestMeta {
    #[prost(string, tag = "1")]
    pub node: String,
    #[prost(string, tag = "2")]
    pub version: String,
    #[prost(string, tag = "3")]
    pub sysdescr: String,
    #[prost(string, tag = "4")]
    pub cluster_name: String,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoClientInfo {
    #[prost(string, tag = "1")]
    pub node: String,
    #[prost(string, tag = "2")]
    pub clientid: String,
    #[prost(string, tag = "3")]
    pub username: String,
    #[prost(string, optional, tag = "4")]
    pub password: Option<String>,
    #[prost(string, tag = "5")]
    pub peerhost: String,
    #[prost(uint32, tag = "6")]
    pub sockport: u32,
    #[prost(string, tag = "7")]
    pub protocol: String,
    #[prost(string, tag = "8")]
    pub mountpoint: String,
    #[prost(bool, tag = "9")]
    pub is_superuser: bool,
    #[prost(bool, tag = "10")]
    pub anonymous: bool,
    #[prost(string, tag = "11")]
    pub cn: String,
    #[prost(string, tag = "12")]
    pub dn: String,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoConnInfo {
    #[prost(string, tag = "1")]
    pub node: String,
    #[prost(string, tag = "2")]
    pub clientid: String,
    #[prost(string, tag = "3")]
    pub username: String,
    #[prost(string, tag = "4")]
    pub peerhost: String,
    #[prost(uint32, tag = "5")]
    pub sockport: u32,
    #[prost(string, tag = "6")]
    pub proto_name: String,
    #[prost(uint32, tag = "7")]
    pub proto_ver: u32,
    #[prost(uint32, tag = "8")]
    pub keepalive: u32,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoTopicFilter {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(uint32, tag = "2")]
    pub qos: u32,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoMessage {
    #[prost(string, tag = "1")]
    pub node: String,
    #[prost(string, tag = "2")]
    pub id: String,
    #[prost(uint32, tag = "3")]
    pub qos: u32,
    #[prost(string, tag = "4")]
    pub from: String,
    #[prost(string, tag = "5")]
    pub topic: String,
    #[prost(bytes = "vec", tag = "6")]
    pub payload: Vec<u8>,
    #[prost(bool, tag = "7")]
    pub retain: bool,
    #[prost(uint64, tag = "8")]
    pub timestamp: u64,
    #[prost(map = "string, string", tag = "9")]
    pub headers: HashMap<String, String>,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoHookSpec {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, repeated, tag = "2")]
    pub topics: Vec<String>,
    #[prost(uint64, optional, tag = "3")]
    pub request_timeout_ms: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoProviderLoadedRequest {
    #[prost(message, optional, tag = "1")]
    pub meta: Option<ProtoRequestMeta>,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoLoadedResponse {
    #[prost(message, repeated, tag = "1")]
    pub hooks: Vec<ProtoHookSpec>,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoProviderUnloadedRequest {
    #[prost(message, optional, tag = "1")]
    pub meta: Option<ProtoRequestMeta>,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoEmptySuccess {}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoHookRequest {
    #[prost(string, tag = "1")]
    pub hook: String,
    #[prost(message, optional, tag = "2")]
    pub meta: Option<ProtoRequestMeta>,
    #[prost(message, optional, tag = "3")]
    pub conninfo: Option<ProtoConnInfo>,
    #[prost(message, optional, tag = "4")]
    pub clientinfo: Option<ProtoClientInfo>,
    #[prost(map = "string, string", tag = "5")]
    pub props: HashMap<String, String>,
    #[prost(string, optional, tag = "6")]
    pub result_code: Option<String>,
    #[prost(string, optional, tag = "7")]
    pub reason: Option<String>,
    #[prost(bool, optional, tag = "8")]
    pub result: Option<bool>,
    #[prost(string, optional, tag = "9")]
    pub topic: Option<String>,
    #[prost(string, optional, tag = "10")]
    pub action: Option<String>,
    #[prost(message, repeated, tag = "11")]
    pub topic_filters: Vec<ProtoTopicFilter>,
    #[prost(message, optional, tag = "12")]
    pub message: Option<ProtoMessage>,
}

/// Wire equivalent of `exhook.proto` `ValuedResponse`.
///
/// `resp_type`: `0 = CONTINUE`, `1 = STOP_AND_RETURN`, `2 = IGNORE`.
#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoValuedResponse {
    #[prost(int32, tag = "1")]
    pub resp_type: i32,
    #[prost(bool, optional, tag = "2")]
    pub bool_result: Option<bool>,
    #[prost(message, optional, tag = "3")]
    pub message: Option<ProtoMessage>,
    #[prost(map = "string, string", tag = "4")]
    pub props: HashMap<String, String>,
    #[prost(bool, optional, tag = "5")]
    pub drop: Option<bool>,
}

// ---------------------------------------------------------------------------
// Wire Conversions
// ---------------------------------------------------------------------------

impl From<&RequestMeta> for ProtoRequestMeta {
    fn from(m: &RequestMeta) -> Self {
        Self {
            node: m.node.clone(),
            version: m.version.clone(),
            sysdescr: m.sysdescr.clone(),
            cluster_name: m.cluster_name.clone(),
        }
    }
}

impl From<&HookClientInfo> for ProtoClientInfo {
    fn from(c: &HookClientInfo) -> Self {
        Self {
            node: c.node.clone(),
            clientid: c.clientid.clone(),
            username: c.username.clone(),
            password: c.password.clone(),
            peerhost: c.peerhost.clone(),
            sockport: u32::from(c.sockport),
            protocol: c.protocol.clone(),
            mountpoint: c.mountpoint.clone(),
            is_superuser: c.is_superuser,
            anonymous: c.anonymous,
            cn: c.cn.clone(),
            dn: c.dn.clone(),
        }
    }
}

impl From<&HookConnInfo> for ProtoConnInfo {
    fn from(c: &HookConnInfo) -> Self {
        Self {
            node: c.node.clone(),
            clientid: c.clientid.clone(),
            username: c.username.clone(),
            peerhost: c.peerhost.clone(),
            sockport: u32::from(c.sockport),
            proto_name: c.proto_name.clone(),
            proto_ver: u32::from(c.proto_ver),
            keepalive: u32::from(c.keepalive),
        }
    }
}

impl From<&HookTopicFilter> for ProtoTopicFilter {
    fn from(tf: &HookTopicFilter) -> Self {
        Self {
            name: tf.name.clone(),
            qos: u32::from(tf.qos),
        }
    }
}

impl From<&HookMessage> for ProtoMessage {
    fn from(m: &HookMessage) -> Self {
        Self {
            node: m.node.clone(),
            id: m.id.clone(),
            qos: u32::from(m.qos),
            from: m.from.clone(),
            topic: m.topic.clone(),
            payload: m.payload.clone(),
            retain: m.retain,
            timestamp: m.timestamp,
            headers: m.headers.clone(),
        }
    }
}

impl From<ProtoMessage> for HookMessage {
    fn from(m: ProtoMessage) -> Self {
        Self {
            node: m.node,
            id: m.id,
            qos: m.qos.min(2) as u8,
            from: m.from,
            topic: m.topic,
            payload: m.payload,
            retain: m.retain,
            timestamp: m.timestamp,
            headers: m.headers,
        }
    }
}

impl From<&HookRequest> for ProtoHookRequest {
    fn from(r: &HookRequest) -> Self {
        Self {
            hook: r.hook.clone(),
            meta: Some(ProtoRequestMeta::from(&r.meta)),
            conninfo: r.conninfo.as_ref().map(ProtoConnInfo::from),
            clientinfo: r.clientinfo.as_ref().map(ProtoClientInfo::from),
            props: r.props.clone(),
            result_code: r.result_code.clone(),
            reason: r.reason.clone(),
            result: r.result,
            topic: r.topic.clone(),
            action: r.action.map(|a| match a {
                HookAuthzAction::Publish => "PUBLISH".to_string(),
                HookAuthzAction::Subscribe => "SUBSCRIBE".to_string(),
            }),
            topic_filters: r.topic_filters.iter().map(ProtoTopicFilter::from).collect(),
            message: r.message.as_ref().map(ProtoMessage::from),
        }
    }
}

impl ProtoValuedResponse {
    pub(crate) fn into_outcome(self) -> HookOutcome {
        let val = if self.drop == Some(true) {
            HookValue::DropMessage
        } else if let Some(m) = self.message {
            HookValue::Message(HookMessage::from(m))
        } else if let Some(b) = self.bool_result {
            HookValue::Bool(b)
        } else if !self.props.is_empty() {
            HookValue::Props(self.props)
        } else {
            HookValue::Empty
        };

        match self.resp_type {
            0 => HookOutcome::Continue { value: val },
            1 => HookOutcome::StopAndReturn { value: val },
            _ => HookOutcome::Ignore,
        }
    }
}

// ---------------------------------------------------------------------------
// Native Tonic HTTP/2 Client
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub(super) struct ExHookGrpcClient {
    channel: Channel,
    headers: Vec<(MetadataKey<Ascii>, MetadataValue<Ascii>)>,
}

impl ExHookGrpcClient {
    pub(super) fn connect_lazy(cfg: &ExHookServerConfig) -> Result<Self, ExHookError> {
        let _ =
            std::sync::Arc::unwrap_or_clone(relayx_common::tls::ring_provider()).install_default();
        let mut endpoint = Endpoint::from_shared(cfg.url.clone())
            .map_err(|e| ExHookError::RemoteRpc(format!("invalid gRPC URL '{}': {}", cfg.url, e)))?
            .connect_timeout(Duration::from_millis(
                cfg.request_timeout_ms.clamp(100, 30_000),
            ));

        if cfg.url.starts_with("https://") || cfg.tls.as_ref().is_some_and(|t| t.enable) {
            let tls_cfg = build_grpc_tls(cfg.tls.as_ref())?;
            endpoint = endpoint.tls_config(tls_cfg).map_err(|e| {
                ExHookError::TlsConfig(format!("failed applying gRPC TLS config: {}", e))
            })?;
        }

        let mut headers = Vec::with_capacity(cfg.headers.len());
        for (k, v) in &cfg.headers {
            let key = MetadataKey::from_bytes(k.to_ascii_lowercase().as_bytes()).map_err(|e| {
                ExHookError::InvalidHook(format!("invalid gRPC metadata key '{}': {}", k, e))
            })?;
            let val = MetadataValue::try_from(v.as_str()).map_err(|e| {
                ExHookError::InvalidHook(format!("invalid gRPC metadata value for '{}': {}", k, e))
            })?;
            headers.push((key, val));
        }

        Ok(Self {
            channel: endpoint.connect_lazy(),
            headers,
        })
    }

    pub(super) async fn call_provider_loaded(
        &self,
        meta: &RequestMeta,
        timeout_ms: u64,
    ) -> Result<LoadedResponse, ExHookError> {
        let resp: ProtoLoadedResponse = self
            .unary(
                "/emqx.exhook.v2.HookProvider/OnProviderLoaded",
                ProtoProviderLoadedRequest {
                    meta: Some(ProtoRequestMeta::from(meta)),
                },
                timeout_ms,
            )
            .await?;
        Ok(LoadedResponse {
            hooks: resp
                .hooks
                .into_iter()
                .map(|h| HookSpec {
                    name: h.name,
                    topics: h.topics,
                    request_timeout_ms: h.request_timeout_ms,
                })
                .collect(),
        })
    }

    pub(super) async fn call_provider_unloaded(
        &self,
        meta: &RequestMeta,
        timeout_ms: u64,
    ) -> Result<(), ExHookError> {
        let _: ProtoEmptySuccess = self
            .unary(
                "/emqx.exhook.v2.HookProvider/OnProviderUnloaded",
                ProtoProviderUnloadedRequest {
                    meta: Some(ProtoRequestMeta::from(meta)),
                },
                timeout_ms,
            )
            .await?;
        Ok(())
    }

    pub(super) async fn invoke_hook(
        &self,
        hook: HookPoint,
        req: &HookRequest,
        timeout_ms: u64,
    ) -> Result<HookOutcome, ExHookError> {
        let path = format!("/emqx.exhook.v2.HookProvider/{}", hook.grpc_method());
        let resp: ProtoValuedResponse = self
            .unary(&path, ProtoHookRequest::from(req), timeout_ms)
            .await?;
        Ok(resp.into_outcome())
    }

    async fn unary<Req, Resp>(
        &self,
        method_path: &str,
        payload: Req,
        timeout_ms: u64,
    ) -> Result<Resp, ExHookError>
    where
        Req: Message + 'static,
        Resp: Message + Default + 'static,
    {
        let timeout_ms = timeout_ms.clamp(1, 300_000);
        let timeout = Duration::from_millis(timeout_ms);
        let path = PathAndQuery::try_from(method_path)
            .map_err(|e| ExHookError::RemoteRpc(format!("invalid gRPC method path: {}", e)))?;
        let mut req = tonic::Request::new(payload);
        req.set_timeout(timeout);
        for (k, v) in &self.headers {
            req.metadata_mut().insert(k.clone(), v.clone());
        }

        let mut grpc = tonic::client::Grpc::new(self.channel.clone())
            .max_decoding_message_size(MAX_EXHOOK_GRPC_BYTES);
        let rpc_fut = async {
            grpc.ready()
                .await
                .map_err(|e| ExHookError::RemoteRpc(format!("gRPC channel not ready: {}", e)))?;
            let codec = ProstCodec::<Req, Resp>::default();
            grpc.unary(req, path, codec)
                .await
                .map(|r| r.into_inner())
                .map_err(|status| map_grpc_status(status, timeout_ms))
        };

        tokio::time::timeout(timeout, rpc_fut)
            .await
            .map_err(|_| ExHookError::Timeout(timeout_ms))?
    }
}

fn map_grpc_status(status: tonic::Status, timeout_ms: u64) -> ExHookError {
    let is_timeout = status.code() == tonic::Code::DeadlineExceeded
        || (status.code() == tonic::Code::Cancelled
            && (status.message().to_ascii_lowercase().contains("timeout")
                || std::error::Error::source(&status)
                    .is_some_and(|e| e.is::<tonic::TimeoutExpired>())));
    if is_timeout {
        ExHookError::Timeout(timeout_ms)
    } else {
        ExHookError::RemoteRpc(format!(
            "gRPC status {} ({})",
            status.code(),
            status.message()
        ))
    }
}

fn validate_pem_bundle(pem_bytes: &[u8], source: &str) -> Result<(), ExHookError> {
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
    Ok(())
}

fn build_grpc_tls(tls: Option<&ExHookTlsConfig>) -> Result<ClientTlsConfig, ExHookError> {
    let mut cfg = ClientTlsConfig::new().with_webpki_roots();
    if let Some(t) = tls {
        if t.enable {
            if t.insecure_skip_verify {
                return Err(ExHookError::TlsConfig(
                    "insecure_skip_verify is not supported for gRPC TLS; supply ca_cert_pem or ca_cert_path"
                        .into(),
                ));
            }
            if let Some(ref pem) = t.ca_cert_pem {
                validate_pem_bundle(pem.as_bytes(), "ca_cert_pem")?;
                cfg = cfg.ca_certificate(Certificate::from_pem(pem.as_bytes()));
            }
            if let Some(ref path) = t.ca_cert_path {
                let bytes = std::fs::read(path).map_err(|e| {
                    ExHookError::TlsConfig(format!("failed reading ca_cert_path '{}': {}", path, e))
                })?;
                validate_pem_bundle(&bytes, path)?;
                cfg = cfg.ca_certificate(Certificate::from_pem(bytes));
            }
        }
    }
    Ok(cfg)
}
