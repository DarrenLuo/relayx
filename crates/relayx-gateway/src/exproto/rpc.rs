//! External HTTP/JSON (`reqwest`) and native HTTP/2 gRPC (`tonic`) RPC client for ExProto handlers.

use super::grpc::{ExProtoGrpcClient, MAX_EXPROTO_GRPC_BYTES};
use super::{ExProtoConfig, ExProtoHandlerProtocol, ExProtoHandlerResponse};
use crate::bridge::GatewayError;
use relayx_common::http::read_bounded_body;
use serde::Serialize;
use std::time::Duration;

enum RpcTransport {
    Http(reqwest::Client),
    Grpc(Result<ExProtoGrpcClient, String>),
}

pub(super) struct ExProtoRpcClient {
    transport: RpcTransport,
    config: ExProtoConfig,
}

impl ExProtoRpcClient {
    pub(super) fn new(config: ExProtoConfig) -> Self {
        let _ =
            std::sync::Arc::unwrap_or_clone(relayx_common::tls::ring_provider()).install_default();
        let transport = match config.handler_protocol {
            ExProtoHandlerProtocol::HttpJson => {
                let http = reqwest::Client::builder()
                    .pool_max_idle_per_host(config.udp_workers.clamp(16, 64))
                    .build()
                    .unwrap_or_default();
                RpcTransport::Http(http)
            }
            ExProtoHandlerProtocol::GrpcCompat => RpcTransport::Grpc(
                ExProtoGrpcClient::connect_lazy(&config).map_err(|e| e.to_string()),
            ),
        };
        Self { transport, config }
    }

    pub(super) async fn call<T: Serialize + ?Sized>(
        &self,
        http_path: &str,
        grpc_method: &str,
        payload: &T,
    ) -> Result<ExProtoHandlerResponse, GatewayError> {
        match &self.transport {
            RpcTransport::Grpc(Ok(grpc)) => {
                let val = serde_json::to_value(payload).map_err(|e| {
                    GatewayError::Protocol(format!("ExProto serialize error: {}", e))
                })?;
                grpc.call(grpc_method, &val).await
            }
            RpcTransport::Grpc(Err(err)) => Err(GatewayError::Protocol(err.clone())),
            RpcTransport::Http(http) => self.call_http_json(http, http_path, payload).await,
        }
    }

    async fn call_http_json<T: Serialize + ?Sized>(
        &self,
        http: &reqwest::Client,
        http_path: &str,
        payload: &T,
    ) -> Result<ExProtoHandlerResponse, GatewayError> {
        let base = self.config.handler_url.trim_end_matches('/');
        let timeout = Duration::from_millis(self.config.handler_timeout_ms.max(50));
        let json_bytes = serde_json::to_vec(payload)
            .map_err(|e| GatewayError::Protocol(format!("ExProto serialize error: {}", e)))?;

        let mut builder = http
            .post(format!("{}{}", base, http_path))
            .timeout(timeout)
            .header("content-type", "application/json")
            .body(json_bytes);
        for (k, v) in &self.config.handler_headers {
            builder = builder.header(k, v);
        }

        let resp = builder
            .send()
            .await
            .map_err(|e| GatewayError::Protocol(format!("ExProto handler RPC error: {}", e)))?;
        if !resp.status().is_success() {
            return Err(GatewayError::Protocol(format!(
                "ExProto handler returned HTTP {}",
                resp.status()
            )));
        }

        let max_resp_bytes = self
            .config
            .max_buffer_bytes
            .saturating_mul(2)
            .clamp(4096, MAX_EXPROTO_GRPC_BYTES);

        let body = read_bounded_body(resp, max_resp_bytes)
            .await
            .map_err(|e| GatewayError::Protocol(format!("ExProto {}", e)))?;

        if body.is_empty() {
            return Ok(ExProtoHandlerResponse::default());
        }
        serde_json::from_slice(&body)
            .map_err(|e| GatewayError::Protocol(format!("ExProto invalid response JSON: {}", e)))
    }
}
