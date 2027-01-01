//! ExProto Custom-Protocol Gateway (mirrors EMQX `emqx_gateway_exproto`).
//!
//! Generic TCP & UDP binary-protocol adapter allowing proprietary IoT wire protocols to be
//! decoded and bridged to MQTT by an external HTTP/JSON or native HTTP/2 gRPC (`tonic`) handler.
//!
//! Lifecycle RPCs sent to external handler:
//! - `OnSocketCreated`
//! - `OnReceivedBytes`
//! - `OnReceivedMessages` (MQTT broker -> custom binary device downlink)
//! - `OnSocketClosed`
//!
//! Server callback commands returned by the handler (`ExProtoCommand`):
//! - `send`, `close`, `authenticate`, `publish`, `subscribe`, `unsubscribe`

#[cfg(feature = "exproto")]
pub(crate) mod grpc;
#[cfg(feature = "exproto")]
mod rpc;
#[cfg(feature = "exproto")]
mod tcp;
#[cfg(all(test, feature = "exproto"))]
mod tests;
#[cfg(feature = "exproto")]
mod udp;

use crate::bridge::{BridgeHandle, GatewayClientInfo, GatewayError};
use crate::manager::GatewayStats;
use crate::udp_guard::UdpGuardConfig;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
#[cfg(feature = "exproto")]
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[cfg(feature = "exproto")]
pub(crate) static EXPROTO_CONN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Network transport accepted by an ExProto listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExProtoTransport {
    /// Stream-oriented TCP listener.
    #[default]
    Tcp,
    /// Datagram-oriented UDP listener.
    Udp,
}

/// Wire protocol used to call the external ExProto handler service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExProtoHandlerProtocol {
    /// Plain HTTP/1.1 JSON RPC callbacks.
    #[default]
    HttpJson,
    /// Native HTTP/2 gRPC (`tonic` + `prost`) handler (`emqx.exproto.v1.ConnectionHandler`).
    #[serde(alias = "grpc")]
    GrpcCompat,
}

/// ExProto gateway configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ExProtoConfig {
    /// TCP or UDP bind address (default `0.0.0.0:7993`).
    pub listen_addr: String,
    /// Socket transport (`tcp` or `udp`).
    pub transport: ExProtoTransport,
    /// External handler base URL (HTTP or HTTPS).
    pub handler_url: String,
    /// External handler framing (`http_json` or `grpc_compat`).
    pub handler_protocol: ExProtoHandlerProtocol,
    /// External handler RPC timeout in milliseconds.
    pub handler_timeout_ms: u64,
    /// Optional custom HTTP headers sent on every handler RPC (e.g. Authorization).
    pub handler_headers: HashMap<String, String>,
    /// Strict per-connection inbound buffer / frame cap in bytes (prevents OOM DoS).
    pub max_buffer_bytes: usize,
    /// Idle timeout in seconds before closing inactive connections/UDP peers.
    pub idle_timeout_secs: u64,
    /// Maximum concurrent TCP connections (`0` = unlimited).
    pub max_connections: usize,
    /// Per-connection MQTT downlink channel capacity.
    pub channel_capacity: usize,
    /// Number of peer-partitioned UDP workers (default 32).
    pub udp_workers: usize,
    /// Maximum queued datagrams per UDP worker (default 256).
    pub udp_worker_queue_capacity: usize,
    /// UDP flood & session-cap protection (applied in UDP mode).
    pub udp_guard: UdpGuardConfig,
}

impl Default for ExProtoConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:7993".to_string(),
            transport: ExProtoTransport::Tcp,
            handler_url: "http://127.0.0.1:9001".to_string(),
            handler_protocol: ExProtoHandlerProtocol::HttpJson,
            handler_timeout_ms: 5_000,
            handler_headers: HashMap::new(),
            max_buffer_bytes: 65_536,
            idle_timeout_secs: 120,
            max_connections: 10_000,
            channel_capacity: 256,
            udp_workers: 32,
            udp_worker_queue_capacity: 256,
            udp_guard: UdpGuardConfig::default(),
        }
    }
}

/// Server callback command returned by the external ExProto handler (mirrors `ConnectionAdapter`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ExProtoCommand {
    /// Send raw bytes back to the connected device socket.
    Send {
        /// Base64-encoded raw bytes to transmit to the device.
        bytes_b64: String,
    },
    /// Close the device connection cleanly.
    Close {
        /// Optional disconnect reason reported in `OnSocketClosed`.
        #[serde(default)]
        reason: Option<String>,
    },
    /// Authenticate and register this socket as a named MQTT gateway client.
    Authenticate {
        /// Unique MQTT client identifier assigned to the device.
        client_id: String,
        /// Optional authentication username.
        #[serde(default)]
        username: Option<String>,
        /// Optional authentication password.
        #[serde(default)]
        password: Option<String>,
        /// Optional keepalive duration in seconds.
        #[serde(default)]
        keepalive: Option<u16>,
    },
    /// Publish a decoded message into the MQTT broker router.
    Publish {
        /// Destination MQTT topic.
        topic: String,
        /// Base64-encoded MQTT payload bytes.
        payload_b64: String,
        /// MQTT QoS level (`0`, `1`, or `2`).
        #[serde(default)]
        qos: u8,
        /// MQTT retain flag.
        #[serde(default)]
        retain: bool,
    },
    /// Subscribe this connection to an MQTT topic filter (deliveries trigger `OnReceivedMessages`).
    Subscribe {
        /// MQTT topic filter to subscribe to.
        topic: String,
        /// Maximum granted QoS (`0`, `1`, or `2`).
        #[serde(default)]
        qos: u8,
    },
    /// Unsubscribe this connection from an MQTT topic filter.
    Unsubscribe {
        /// MQTT topic filter to unsubscribe from.
        topic: String,
    },
}

/// Response envelope returned by the external ExProto handler.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExProtoHandlerResponse {
    /// Ordered list of gateway commands to execute for the connection.
    #[serde(default)]
    pub commands: Vec<ExProtoCommand>,
}

/// Starting this listener requires the `exproto` feature.
#[cfg(not(feature = "exproto"))]
pub async fn start_exproto_gateway(
    _config: ExProtoConfig,
    _bridge: BridgeHandle,
    _stats: Arc<GatewayStats>,
    _clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    _shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    Err(GatewayError::Protocol(
        "ExProto gateway requires the `exproto` feature of `relayx-gateway`".into(),
    ))
}

/// Start the ExProto TCP or UDP custom-protocol gateway.
#[cfg(feature = "exproto")]
pub async fn start_exproto_gateway(
    config: ExProtoConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    match config.transport {
        ExProtoTransport::Tcp => {
            tcp::start_exproto_tcp(config, bridge, stats, clients_registry, shutdown_rx).await
        }
        ExProtoTransport::Udp => {
            udp::start_exproto_udp(config, bridge, stats, clients_registry, shutdown_rx).await
        }
    }
}
