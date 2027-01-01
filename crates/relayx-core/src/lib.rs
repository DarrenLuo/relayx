//! Core MQTT broker engine mirroring EMQX's architecture + Phase 1 multi-node platform features:
//! - `router`: hybrid exact-map + wildcard trie + shared subscription router
//! - `retainer`: retained message store with expiry, WAL persistence & cluster sync
//! - `session`: MQTT 3.1.1/5.0 session state machine with inflight window, mqueue, QoS 2 dedup
//! - `cm`: connection manager with local & cross-node session takeover, kick, and persistent sessions
//! - `broker`: central pub/sub coordinator integrating Cluster, Security, Storage, RuleEngine & $SYS
//! - `connection`: TCP high-speed loop + generic TLS/mTLS & WebSocket/WSS listeners
//! - `tls`: `rustls` TLS/mTLS acceptor loader
//! - `metrics`: lock-free atomic broker metrics
//! - `otel`: OpenTelemetry OTLP/HTTP distributed tracing with W3C `traceparent` propagation
//! - `file_transfer`: MQTT `$file/{file_id}/...` chunked file transfer protocol handler

pub mod broker;
pub mod cm;
pub mod config;
pub mod connection;
pub mod delayed;
pub mod enhanced_auth;
pub mod exclusive;
pub mod file_transfer;
pub mod listener_mgr;
pub mod metrics;
pub mod otel;
pub mod retainer;
pub mod router;
pub mod session;
pub mod tls;
pub mod trace;

pub use broker::{Broker, MgmtAuthSyncHook, SubscriptionView};
pub use config::{BrokerConfig, ForceShutdownConfig};
pub use delayed::{DelayedManager, DelayedMessageView};
pub use exclusive::ExclusiveRegistry;
pub use file_transfer::{
    handle_file_transfer_publish, parse_file_topic, spawn_file_transfer_reaper,
    FileTransferCommand, FileTransferOutcome,
};
pub use listener_mgr::{
    ListenerError, ListenerInfo, ListenerKind, ListenerManager, ListenerPatch, ListenerSpec,
};
pub use metrics::{BrokerMetrics, MetricsSnapshot};
pub use otel::{OtelConfig, OtelStats, OtelTracer, TraceParent};
pub use retainer::RetainedMessageView;
pub use tls::ReloadableTlsAcceptor;
pub use trace::{TraceEvent, TraceFilterType, TraceManager, TraceSessionInfo};
