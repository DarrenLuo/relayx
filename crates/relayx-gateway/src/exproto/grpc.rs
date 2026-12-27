//! Native HTTP/2 `tonic` + `prost` gRPC transport for EMQX ExProto v1
//! (`emqx.exproto.v1.ConnectionHandler`).

use super::{ExProtoCommand, ExProtoConfig, ExProtoHandlerResponse};
use crate::bridge::GatewayError;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use http::uri::PathAndQuery;
use prost::Message;
use serde_json::Value;
use std::time::Duration;
use tonic::codec::ProstCodec;
use tonic::metadata::{Ascii, MetadataKey, MetadataValue};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};

/// Hard cap on decoded ExProto gRPC response payload size (4 MiB).
pub(crate) const MAX_EXPROTO_GRPC_BYTES: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Prost Wire Schema (`emqx.exproto.v1.ConnectionHandler`)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoExProtoConnInfo {
    #[prost(string, tag = "1")]
    pub socktype: String,
    #[prost(string, tag = "2")]
    pub peername: String,
    #[prost(string, tag = "3")]
    pub sockname: String,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoExProtoMessage {
    #[prost(string, tag = "1")]
    pub topic: String,
    #[prost(uint32, tag = "2")]
    pub qos: u32,
    #[prost(bool, tag = "3")]
    pub retain: bool,
    #[prost(bytes = "vec", tag = "4")]
    pub payload: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoExProtoRequest {
    #[prost(string, tag = "1")]
    pub conn: String,
    #[prost(message, optional, tag = "2")]
    pub conninfo: Option<ProtoExProtoConnInfo>,
    #[prost(bytes = "vec", tag = "3")]
    pub bytes: Vec<u8>,
    #[prost(message, repeated, tag = "4")]
    pub messages: Vec<ProtoExProtoMessage>,
    #[prost(string, tag = "5")]
    pub reason: String,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoExProtoCommand {
    /// `"send"`, `"close"`, `"authenticate"`, `"publish"`, `"subscribe"`, or `"unsubscribe"`.
    #[prost(string, tag = "1")]
    pub cmd: String,
    #[prost(bytes = "vec", tag = "2")]
    pub bytes: Vec<u8>,
    #[prost(string, optional, tag = "3")]
    pub reason: Option<String>,
    #[prost(string, tag = "4")]
    pub client_id: String,
    #[prost(string, optional, tag = "5")]
    pub username: Option<String>,
    #[prost(string, optional, tag = "6")]
    pub password: Option<String>,
    #[prost(uint32, optional, tag = "7")]
    pub keepalive: Option<u32>,
    #[prost(string, tag = "8")]
    pub topic: String,
    #[prost(bytes = "vec", tag = "9")]
    pub payload: Vec<u8>,
    #[prost(uint32, tag = "10")]
    pub qos: u32,
    #[prost(bool, tag = "11")]
    pub retain: bool,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct ProtoExProtoResponse {
    #[prost(message, repeated, tag = "1")]
    pub commands: Vec<ProtoExProtoCommand>,
}

// ---------------------------------------------------------------------------
// Wire Conversions
// ---------------------------------------------------------------------------

fn value_to_proto_request(val: &Value) -> ProtoExProtoRequest {
    let conn = val
        .get("conn")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let conninfo = val
        .get("conninfo")
        .and_then(Value::as_object)
        .map(|ci| ProtoExProtoConnInfo {
            socktype: ci
                .get("socktype")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            peername: ci
                .get("peername")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            sockname: ci
                .get("sockname")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        });
    let bytes = val
        .get("bytes_b64")
        .and_then(Value::as_str)
        .and_then(|s| BASE64.decode(s).ok())
        .unwrap_or_default();
    let messages = val
        .get("messages")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|m| ProtoExProtoMessage {
                    topic: m
                        .get("topic")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    qos: m.get("qos").and_then(Value::as_u64).unwrap_or(0) as u32,
                    retain: m.get("retain").and_then(Value::as_bool).unwrap_or(false),
                    payload: m
                        .get("payload_b64")
                        .and_then(Value::as_str)
                        .and_then(|s| BASE64.decode(s).ok())
                        .unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default();
    let reason = val
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    ProtoExProtoRequest {
        conn,
        conninfo,
        bytes,
        messages,
        reason,
    }
}

impl From<ProtoExProtoResponse> for ExProtoHandlerResponse {
    fn from(resp: ProtoExProtoResponse) -> Self {
        let commands = resp
            .commands
            .into_iter()
            .filter_map(|c| match c.cmd.as_str() {
                "send" => Some(ExProtoCommand::Send {
                    bytes_b64: BASE64.encode(&c.bytes),
                }),
                "close" => Some(ExProtoCommand::Close { reason: c.reason }),
                "authenticate" => Some(ExProtoCommand::Authenticate {
                    client_id: c.client_id,
                    username: c.username,
                    password: c.password,
                    keepalive: c.keepalive.map(|k| k.min(u32::from(u16::MAX)) as u16),
                }),
                "publish" => Some(ExProtoCommand::Publish {
                    topic: c.topic,
                    payload_b64: BASE64.encode(&c.payload),
                    qos: c.qos.min(2) as u8,
                    retain: c.retain,
                }),
                "subscribe" => Some(ExProtoCommand::Subscribe {
                    topic: c.topic,
                    qos: c.qos.min(2) as u8,
                }),
                "unsubscribe" => Some(ExProtoCommand::Unsubscribe { topic: c.topic }),
                _ => None,
            })
            .collect();
        Self { commands }
    }
}

// ---------------------------------------------------------------------------
// Native Tonic HTTP/2 Client
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub(super) struct ExProtoGrpcClient {
    channel: Channel,
    headers: Vec<(MetadataKey<Ascii>, MetadataValue<Ascii>)>,
    timeout: Duration,
    max_resp_bytes: usize,
}

impl ExProtoGrpcClient {
    pub(super) fn connect_lazy(config: &ExProtoConfig) -> Result<Self, GatewayError> {
        let _ =
            std::sync::Arc::unwrap_or_clone(relayx_common::tls::ring_provider()).install_default();
        let timeout = Duration::from_millis(config.handler_timeout_ms.max(50));
        let mut endpoint = Endpoint::from_shared(config.handler_url.clone()).map_err(|e| {
            GatewayError::Protocol(format!(
                "ExProto invalid gRPC handler_url '{}': {}",
                config.handler_url, e
            ))
        })?;
        endpoint = endpoint.connect_timeout(timeout.min(Duration::from_secs(30)));

        if config.handler_url.starts_with("https://") {
            let tls_cfg = ClientTlsConfig::new().with_webpki_roots();
            endpoint = endpoint.tls_config(tls_cfg).map_err(|e| {
                GatewayError::Protocol(format!("ExProto gRPC TLS config error: {}", e))
            })?;
        }

        let mut headers = Vec::with_capacity(config.handler_headers.len());
        for (k, v) in &config.handler_headers {
            let key = MetadataKey::from_bytes(k.to_ascii_lowercase().as_bytes()).map_err(|e| {
                GatewayError::Protocol(format!("ExProto invalid gRPC header key '{}': {}", k, e))
            })?;
            let val = MetadataValue::try_from(v.as_str()).map_err(|e| {
                GatewayError::Protocol(format!(
                    "ExProto invalid gRPC header value for '{}': {}",
                    k, e
                ))
            })?;
            headers.push((key, val));
        }

        let max_resp_bytes = config
            .max_buffer_bytes
            .saturating_mul(2)
            .clamp(4096, MAX_EXPROTO_GRPC_BYTES);

        Ok(Self {
            channel: endpoint.connect_lazy(),
            headers,
            timeout,
            max_resp_bytes,
        })
    }

    pub(super) async fn call(
        &self,
        grpc_method: &str,
        payload: &Value,
    ) -> Result<ExProtoHandlerResponse, GatewayError> {
        let method_path = format!("/emqx.exproto.v1.ConnectionHandler/{}", grpc_method);
        let path = PathAndQuery::try_from(method_path.as_str()).map_err(|e| {
            GatewayError::Protocol(format!("ExProto invalid gRPC method path: {}", e))
        })?;

        let mut req = tonic::Request::new(value_to_proto_request(payload));
        req.set_timeout(self.timeout);
        for (k, v) in &self.headers {
            req.metadata_mut().insert(k.clone(), v.clone());
        }

        let mut grpc = tonic::client::Grpc::new(self.channel.clone())
            .max_decoding_message_size(self.max_resp_bytes);
        let rpc_fut = async {
            grpc.ready().await.map_err(|e| {
                GatewayError::Protocol(format!("ExProto gRPC channel not ready: {}", e))
            })?;
            let codec = ProstCodec::<ProtoExProtoRequest, ProtoExProtoResponse>::default();
            grpc.unary(req, path, codec)
                .await
                .map(|r| ExProtoHandlerResponse::from(r.into_inner()))
                .map_err(|st| {
                    GatewayError::Protocol(format!(
                        "ExProto gRPC status {} ({})",
                        st.code(),
                        st.message()
                    ))
                })
        };

        tokio::time::timeout(self.timeout, rpc_fut)
            .await
            .map_err(|_| GatewayError::Protocol("ExProto gRPC handler timed out".into()))?
    }
}
