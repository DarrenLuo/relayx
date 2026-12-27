//! External gRPC Connector Plugin ecosystem (`relayx.connector.v1.ConnectorPlugin`).
//!
//! Enables polyglot out-of-process plugins (Go, Java, Python, Rust) to provide custom
//! Sinks, streaming Sources, and AuthN/AuthZ hooks over HTTP/2 `tonic` + `prost` with
//! dynamic JSON Schema discovery (`Describe`) rendered directly in RelayX Console.

pub mod client;
pub mod proto;
pub mod registry;
pub mod sink;

pub use client::{validate_plugin_endpoint, GrpcPluginClient};
pub use proto::{
    AuthenticateRequest, AuthenticateResponse, AuthorizeRequest, AuthorizeResponse,
    ConnectorPluginInfo, ConnectorPluginSpec, DescribeRequest, DescribeResponse,
    PluginAuthDecision, PluginAuthRequest, PluginAuthResult, PluginAuthzRequest, PluginAuthzResult,
    PluginBatchOutcome, PluginBridgeMessage, PluginCapability, PluginProbeOutcome, ProbeRequest,
    ProbeResponse, SendBatchRequest, SendBatchResponse, SourceMessage, SubscribeRequest,
    GRPC_PATH_AUTHENTICATE, GRPC_PATH_AUTHORIZE, GRPC_PATH_DESCRIBE, GRPC_PATH_PROBE,
    GRPC_PATH_SEND_BATCH, GRPC_PATH_SUBSCRIBE, GRPC_SERVICE_NAME,
};
pub use registry::ConnectorPluginRegistry;
pub use sink::{GrpcPluginSink, GrpcPluginSinkConfig, GrpcPluginSource, GrpcPluginSourceConfig};
