//! Broker configuration structs loadable from TOML (`relayx.toml`) or CLI/env overrides.

use crate::otel::OtelConfig;
use relayx_cluster::{
    ClusterConfig, ClusterLinkConfig, ClusterOptions, ClusterTlsConfig, DiscoveryStrategy,
    DnsRecordType, NodeRole, SharedDispatchStrategy, DEFAULT_DS_SHARDS,
};
use relayx_gateway::{
    CoapConfig, ExProtoConfig, Gbt32960Config, Jt808Config, LwM2mConfig, MqttSnConfig,
    NatsGatewayConfig, OcppConfig, QuicConfig, StompConfig,
};
use relayx_security::SecurityConfig;
use relayx_storage::{DurableStorageConfig, FileTransferConfig};
use serde::{Deserialize, Serialize};

/// Core configuration for `relayx` broker, loadable from TOML (`relayx.toml`) or CLI/env.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BrokerConfig {
    /// `[startup-only]` MQTT TCP listen address (default `0.0.0.0:1883`).
    pub listen_addr: String,
    /// `[startup-only]` Optional MQTT over TLS / mTLS listen address (e.g. `0.0.0.0:8883`).
    pub tls_listen_addr: Option<String>,
    /// `[hot-reloadable]` PEM certificate chain path for TLS/WSS listeners.
    pub tls_cert_path: Option<String>,
    /// `[hot-reloadable]` PEM private key path for TLS/WSS listeners.
    pub tls_key_path: Option<String>,
    /// `[hot-reloadable]` Optional CA PEM path to enable mTLS (client certificate verification).
    pub tls_ca_cert_path: Option<String>,
    /// `[startup-only]` Optional MQTT over WebSocket listen address (e.g. `0.0.0.0:8083`).
    pub ws_listen_addr: Option<String>,
    /// `[startup-only]` Optional MQTT over WSS (WebSocket + TLS) listen address (e.g. `0.0.0.0:8084`).
    pub wss_listen_addr: Option<String>,
    /// `[startup-only]` WebSocket endpoint path (EMQX default `/mqtt`).
    pub ws_path: String,
    /// `[startup-only]` Optional EMQX v5 compatible REST API + Prometheus endpoint (e.g. `0.0.0.0:18083`).
    pub stats_addr: Option<String>,
    /// `[startup-only]` Optional data directory for crash-safe WAL + Snapshot persistence.
    pub data_dir: Option<String>,
    /// `[startup-only]` `$SYS/brokers/{node}/...` publish interval in seconds (0 = disabled).
    pub sys_interval_secs: u64,
    /// `[hot-reloadable]` Maximum allowed MQTT packet size in bytes (EMQX default: 1 MiB).
    pub max_packet_size: usize,
    /// `[hot-reloadable]` Server Receive Maximum (max concurrent inbound QoS 1/2 packets from client).
    pub receive_maximum: u16,
    /// `[hot-reloadable]` Maximum outbound unacknowledged QoS 1/2 inflight window per session.
    pub max_inflight: u16,
    /// `[hot-reloadable]` Maximum queued outbound messages per session when inflight is full or offline.
    pub max_mqueue_len: usize,
    /// `[hot-reloadable]` Whether to store QoS 0 messages in per-session mqueue when offline or backpressured.
    pub mqueue_store_qos0: bool,
    /// `[hot-reloadable]` EMQX-style slow-consumer force shutdown limits.
    pub force_shutdown: ForceShutdownConfig,
    /// `[hot-reloadable]` Graceful shutdown timeout in seconds (eviction drain + durable storage flush).
    pub graceful_shutdown_timeout_secs: u64,
    /// `[hot-reloadable]` Maximum MQTT 5.0 Topic Alias supported by server.
    pub topic_alias_maximum: u16,
    /// `[hot-reloadable]` Maximum subscriptions per session. Zero disables this limit.
    #[serde(default = "default_max_subscriptions")]
    pub max_subscriptions: usize,
    /// `[hot-reloadable]` Maximum filters per SUBSCRIBE. Zero leaves only the protocol decoder limit.
    #[serde(default = "default_max_subscriptions_per_packet")]
    pub max_subscriptions_per_packet: usize,
    /// `[hot-reloadable]` Check ACLs and authorization hooks for automatic subscriptions.
    #[serde(default)]
    pub auto_subscribe_check_acl: bool,
    /// `[startup-only]` Maximum retained topics. Zero disables the limit.
    pub max_retained_messages: usize,
    /// `[startup-only]` Maximum retained payload bytes. Zero disables the limit.
    pub max_retained_bytes: usize,
    /// `[startup-only]` Period between retained expiry sweeps. Zero disables the sweeper.
    pub retainer_expiry_sweep_interval_secs: u64,
    /// `[hot-reloadable]` Write stall timeout in seconds. Zero disables the timeout.
    pub write_timeout_secs: u64,
    /// `[startup-only]` Concurrent detached ExHook notifications. Zero disables notifications.
    pub exhook_notify_concurrency: usize,
    /// `[hot-reloadable]` Keep-alive timeout multiplier (MQTT spec: 1.5x).
    pub keepalive_multiplier: f64,
    /// `[hot-reloadable]` Inflight QoS 1/2 retransmission interval in seconds.
    pub retry_interval_secs: u64,
    /// `[hot-reloadable]` Handshake (CONNECT) timeout in seconds.
    pub handshake_timeout_secs: u64,
    /// `[hot-reloadable]` Per-session internal delivery channel capacity.
    pub channel_capacity: usize,
    /// `[startup-only]` Enable HAProxy / AWS NLB / Envoy Proxy Protocol v1/v2 parsing on TCP/TLS/WS listeners.
    pub proxy_protocol: bool,
    /// `[hot-reloadable]` Enable TCP_NODELAY on accepted sockets.
    pub tcp_nodelay: bool,
    /// `[startup-only]` TCP listen backlog.
    pub tcp_backlog: u32,
    /// `[startup-only]` Distributed Core+Replicant clustering configuration.
    pub cluster: ClusterSection,
    /// `[startup-only]` Segmented durable storage configuration (sync mode, disk quota, stream TTL).
    pub storage: DurableStorageConfig,
    /// `[startup-only]` Security (AuthN / AuthZ / Banned / Rate Limit / Governance) configuration.
    pub security: SecurityConfig,
    /// `[startup-only]` Optional Multi-Protocol Gateways (QUIC, MQTT-SN, CoAP, LwM2M, ExProto, STOMP, JT/T 808, GB/T 32960, OCPP 1.6J, NATS).
    #[serde(alias = "gateway")]
    pub gateways: GatewaysSection,
    /// `[startup-only]` OpenTelemetry OTLP/HTTP distributed tracing configuration.
    pub otel: OtelConfig,
    /// `[startup-only]` MQTT `$file/` chunked file transfer storage configuration.
    pub file_transfer: FileTransferConfig,
}

/// EMQX-style slow-consumer `force_shutdown` backpressure thresholds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ForceShutdownConfig {
    /// Enable automatic disconnection of stalled consumers whose outbound backlog exceeds limits.
    pub enable: bool,
    /// Maximum outbound mailbox backlog (`rx` + `mqueue`) in messages before force shutdown (0 = disabled).
    pub max_mailbox_size: usize,
    /// Maximum outbound write buffer size in bytes before force shutdown (0 = disabled).
    pub max_heap_size: usize,
}

impl Default for ForceShutdownConfig {
    fn default() -> Self {
        Self {
            enable: true,
            max_mailbox_size: 4096,
            max_heap_size: 32 * 1024 * 1024,
        }
    }
}

/// Multi-protocol gateway configuration section (`[gateways]` / `[gateway]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewaysSection {
    /// MQTT over QUIC (0-RTT UDP) listener configuration.
    pub quic: Option<QuicConfig>,
    /// MQTT-SN v1.2 UDP gateway configuration.
    pub mqttsn: Option<MqttSnConfig>,
    /// CoAP (RFC 7252/7641) UDP gateway configuration.
    pub coap: Option<CoapConfig>,
    /// OMA LwM2M 1.0/1.1 UDP gateway configuration.
    pub lwm2m: Option<LwM2mConfig>,
    /// ExProto external custom-protocol gateway configuration.
    pub exproto: Option<ExProtoConfig>,
    /// STOMP 1.2 TCP gateway configuration.
    pub stomp: Option<StompConfig>,
    /// JT/T 808 automotive TCP gateway configuration.
    pub jt808: Option<Jt808Config>,
    /// GB/T 32960 NEV automotive TCP gateway configuration.
    pub gbt32960: Option<Gbt32960Config>,
    /// OCPP 1.6J/2.0.1 EV charger WebSocket gateway configuration.
    pub ocpp: Option<OcppConfig>,
    /// NATS Server Protocol TCP gateway configuration.
    pub nats: Option<NatsGatewayConfig>,
}

/// Distributed Core+Replicant clustering configuration section (`[cluster]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClusterSection {
    /// Master enable switch for distributed clustering.
    pub enabled: bool,
    /// Logical cluster name shared by all participating nodes.
    pub cluster_name: String,
    /// Unique identifier for this node (e.g. `relayx@node1`).
    pub node_id: String,
    /// Node role (`Core` consensus voter or `Replicant` horizontal scaling worker).
    pub role: NodeRole,
    /// Inter-node cluster TCP/mTLS bind address.
    pub bind_addr: String,
    /// Address advertised to peer cluster nodes.
    pub advertise_addr: String,
    /// Static seed peer `host:port` endpoints.
    pub seeds: Vec<String>,
    /// Optional DNS hostname for automatic peer discovery.
    pub discovery_dns: Option<String>,
    /// Port used with DNS `A`-record peer discovery.
    pub discovery_dns_port: u16,
    /// DNS discovery record type (`"a"` or `"srv"`).
    pub discovery_dns_type: String,
    /// Initial Core Raft voting member node IDs.
    pub core_voters: Vec<String>,
    /// Cluster-wide shared subscription dispatch strategy name.
    pub shared_dispatch_strategy: String,
    /// Cluster peer heartbeat interval in seconds.
    pub heartbeat_interval_secs: u64,
    /// Cluster peer liveness timeout in seconds.
    pub peer_timeout_secs: u64,
    /// Optional directory for crash-safe Raft WAL, HardState & Snapshot persistence on Core nodes.
    pub raft_data_dir: Option<String>,
    /// Strictly fsync Raft HardState & WAL commits before replying to peers (default `true`).
    pub raft_fsync: bool,
    /// Explicit local Multi-Raft shard directory. Requires the `multi-raft-ds` feature
    /// when the shard count is positive. Unset by default, even with `data_dir`.
    pub multi_raft_ds_dir: Option<String>,
    /// Number of independent OpenRaft shards for Multi-Raft Durable Storage (`0` disables).
    pub multi_raft_ds_shards: u16,
    /// Optional inter-node mutual TLS (mTLS) configuration for cluster control & data channels.
    pub tls: Option<ClusterTlsConfig>,
    /// Static Multi-Cluster Links started automatically with the broker (`[[cluster.links]]`).
    pub links: Vec<ClusterLinkConfig>,
}

impl Default for ClusterSection {
    fn default() -> Self {
        Self {
            enabled: false,
            cluster_name: "relayxcl".to_string(),
            node_id: "relayx@127.0.0.1".to_string(),
            role: NodeRole::Core,
            bind_addr: "0.0.0.0:5369".to_string(),
            advertise_addr: "127.0.0.1:5369".to_string(),
            seeds: Vec::new(),
            discovery_dns: None,
            discovery_dns_port: 5369,
            discovery_dns_type: "a".to_string(),
            core_voters: Vec::new(),
            shared_dispatch_strategy: "round_robin".to_string(),
            heartbeat_interval_secs: 2,
            peer_timeout_secs: 10,
            raft_data_dir: None,
            raft_fsync: true,
            multi_raft_ds_dir: None,
            multi_raft_ds_shards: DEFAULT_DS_SHARDS,
            tls: None,
            links: Vec::new(),
        }
    }
}

impl BrokerConfig {
    /// Convert the `[cluster]` section into a [`ClusterConfig`] for [`relayx_cluster::ClusterEngine`].
    pub fn to_cluster_config(&self) -> ClusterConfig {
        ClusterConfig {
            enabled: self.cluster.enabled,
            node_id: self.cluster.node_id.clone(),
            role: self.cluster.role,
            bind_addr: self.cluster.bind_addr.clone(),
            advertise_addr: self.cluster.advertise_addr.clone(),
            mqtt_addr: self.listen_addr.clone(),
            seeds: self.cluster.seeds.clone(),
            heartbeat_interval_secs: self.cluster.heartbeat_interval_secs,
            peer_timeout_secs: self.cluster.peer_timeout_secs,
        }
    }

    /// Build extended [`ClusterOptions`] (discovery, Raft WAL, mTLS, shared strategy).
    pub fn to_cluster_options(&self) -> ClusterOptions {
        let discovery = self.cluster.discovery_dns.as_ref().map(|name| {
            let record_type = if self.cluster.discovery_dns_type.eq_ignore_ascii_case("srv") {
                DnsRecordType::Srv
            } else {
                DnsRecordType::A
            };
            DiscoveryStrategy::Dns {
                name: name.clone(),
                port: self.cluster.discovery_dns_port,
                record_type,
                dns_server: None,
            }
        });
        let shared_strategy =
            SharedDispatchStrategy::from_str_name(&self.cluster.shared_dispatch_strategy)
                .unwrap_or(SharedDispatchStrategy::RoundRobin);

        let multi_raft_ds_dir = self
            .cluster
            .multi_raft_ds_dir
            .as_ref()
            .map(std::path::PathBuf::from);

        ClusterOptions {
            cluster_name: self.cluster.cluster_name.clone(),
            discovery,
            shared_strategy,
            core_voters: self.cluster.core_voters.clone(),
            raft_data_dir: self
                .cluster
                .raft_data_dir
                .as_ref()
                .map(std::path::PathBuf::from),
            raft_fsync: self.cluster.raft_fsync,
            tls: self.cluster.tls.clone(),
            multi_raft_ds_dir,
            multi_raft_ds_shards: self.cluster.multi_raft_ds_shards,
            ..ClusterOptions::default()
        }
    }

    /// Validate the runtime limits used by new connections.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_packet_size < 256 {
            return Err("max_packet_size must be at least 256".into());
        }
        if !self.keepalive_multiplier.is_finite() || self.keepalive_multiplier <= 0.0 {
            return Err("keepalive_multiplier must be finite and positive".into());
        }
        for (name, zero) in [
            ("receive_maximum", self.receive_maximum == 0),
            ("max_inflight", self.max_inflight == 0),
            ("max_mqueue_len", self.max_mqueue_len == 0),
            ("retry_interval_secs", self.retry_interval_secs == 0),
            ("handshake_timeout_secs", self.handshake_timeout_secs == 0),
            ("channel_capacity", self.channel_capacity == 0),
        ] {
            if zero {
                return Err(format!("{name} must be at least 1"));
            }
        }
        Ok(())
    }

    /// Load and parse a [`BrokerConfig`] from a TOML file on disk.
    pub fn from_toml_file(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        Self::from_toml_file_with_default_stats(path, None)
    }

    /// Load TOML, using the caller's management listener default only when omitted.
    pub fn from_toml_file_with_default_stats(
        path: &str,
        default_stats_addr: Option<&str>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let content = std::fs::read_to_string(path)?;
        let table: toml::Table = toml::from_str(&content)?;
        let explicit = table.contains_key("stats_addr");
        let mut cfg: Self = table.try_into()?;
        cfg.stats_addr = if explicit {
            cfg.stats_addr
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                .map(str::to_owned)
        } else {
            default_stats_addr.map(str::to_owned)
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

fn default_max_subscriptions() -> usize {
    1024
}

fn default_max_subscriptions_per_packet() -> usize {
    128
}

/// Broker options that may be changed without rebuilding subsystems.
pub const HOT_RELOADABLE_CONFIG_KEYS: &[&str] = &[
    "max_packet_size",
    "receive_maximum",
    "max_inflight",
    "max_mqueue_len",
    "mqueue_store_qos0",
    "force_shutdown",
    "graceful_shutdown_timeout_secs",
    "topic_alias_maximum",
    "max_subscriptions",
    "max_subscriptions_per_packet",
    "auto_subscribe_check_acl",
    "write_timeout_secs",
    "keepalive_multiplier",
    "retry_interval_secs",
    "handshake_timeout_secs",
    "channel_capacity",
    "tcp_nodelay",
    "tls_cert_path",
    "tls_key_path",
    "tls_ca_cert_path",
];

/// Node-specific settings that must never be copied to peers via Raft.
pub const NODE_LOCAL_CONFIG_KEYS: &[&str] = &[
    "listen_addr",
    "tls_listen_addr",
    "tls_cert_path",
    "tls_key_path",
    "tls_ca_cert_path",
    "ws_listen_addr",
    "wss_listen_addr",
    "stats_addr",
    "data_dir",
    "cluster",
    "storage",
    "gateways",
];

/// Whether this broker setting only applies to the current node.
pub fn is_node_local_config_key(key: &str) -> bool {
    NODE_LOCAL_CONFIG_KEYS.contains(&key)
}

/// Compare two JSON values with RFC 8259 numeric equivalence (`1 == 1.0`) without
/// losing precision on 64-bit integers larger than 2^53.
pub fn json_values_equivalent(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    use serde_json::Value;
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => json_numbers_equivalent(x, y),
        (Value::Array(xs), Value::Array(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys.iter())
                    .all(|(x, y)| json_values_equivalent(x, y))
        }
        (Value::Object(xm), Value::Object(ym)) => {
            xm.len() == ym.len()
                && xm
                    .iter()
                    .all(|(k, xv)| ym.get(k).is_some_and(|yv| json_values_equivalent(xv, yv)))
        }
        _ => a == b,
    }
}

fn json_numbers_equivalent(x: &serde_json::Number, y: &serde_json::Number) -> bool {
    if x == y {
        return true;
    }
    if let (Some(xi), Some(yi)) = (x.as_i64(), y.as_i64()) {
        return xi == yi;
    }
    if let (Some(xu), Some(yu)) = (x.as_u64(), y.as_u64()) {
        return xu == yu;
    }
    if x.as_i64().is_some() || y.as_i64().is_some() {
        return int_eq_number(x, y);
    }
    if x.as_u64().is_some() || y.as_u64().is_some() {
        return uint_eq_number(x, y);
    }
    matches!((x.as_f64(), y.as_f64()), (Some(xf), Some(yf)) if xf.is_finite() && yf.is_finite() && xf == yf)
}

fn int_eq_number(x: &serde_json::Number, y: &serde_json::Number) -> bool {
    let (xi, other) = match (x.as_i64(), y.as_i64()) {
        (Some(xi), None) => (xi, y),
        (None, Some(yi)) => (yi, x),
        _ => return false,
    };
    if let Some(ou) = other.as_u64() {
        return xi >= 0 && xi as u64 == ou;
    }
    other.as_f64().is_some_and(|of| {
        of.is_finite() && of.fract() == 0.0 && (xi as f64) == of && (of as i64) == xi
    })
}

fn uint_eq_number(x: &serde_json::Number, y: &serde_json::Number) -> bool {
    let (xu, other) = match (x.as_u64(), y.as_u64()) {
        (Some(xu), None) => (xu, y),
        (None, Some(yu)) => (yu, x),
        _ => return false,
    };
    other.as_f64().is_some_and(|of| {
        of.is_finite() && of >= 0.0 && of.fract() == 0.0 && (xu as f64) == of && (of as u64) == xu
    })
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:1883".to_string(),
            tls_listen_addr: None,
            tls_cert_path: None,
            tls_key_path: None,
            tls_ca_cert_path: None,
            ws_listen_addr: None,
            wss_listen_addr: None,
            ws_path: "/mqtt".to_string(),
            stats_addr: None,
            data_dir: None,
            sys_interval_secs: 0,
            max_packet_size: 1024 * 1024,
            receive_maximum: 65535,
            max_inflight: 128,
            max_mqueue_len: 1000,
            mqueue_store_qos0: true,
            force_shutdown: ForceShutdownConfig::default(),
            graceful_shutdown_timeout_secs: 30,
            topic_alias_maximum: 1024,
            max_subscriptions: default_max_subscriptions(),
            max_subscriptions_per_packet: default_max_subscriptions_per_packet(),
            auto_subscribe_check_acl: false,
            max_retained_messages: 100_000,
            max_retained_bytes: 256 * 1024 * 1024,
            retainer_expiry_sweep_interval_secs: 30,
            write_timeout_secs: 15,
            exhook_notify_concurrency: 1024,
            keepalive_multiplier: 1.5,
            retry_interval_secs: 30,
            handshake_timeout_secs: 15,
            channel_capacity: 4096,
            proxy_protocol: false,
            tcp_nodelay: true,
            tcp_backlog: 4096,
            cluster: ClusterSection::default(),
            storage: DurableStorageConfig::default(),
            security: SecurityConfig::default(),
            gateways: GatewaysSection::default(),
            otel: OtelConfig::default(),
            file_transfer: FileTransferConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hot_reloadable_keys_exist_in_serialized_config() {
        let config = serde_json::to_value(BrokerConfig::default()).unwrap();
        for &key in HOT_RELOADABLE_CONFIG_KEYS {
            assert!(
                config.get(key).is_some(),
                "unknown hot-reloadable key: {key}"
            );
        }
    }

    #[test]
    fn test_example_toml_parses() {
        let content = include_str!("../../../relayx.toml.example");
        let cfg: BrokerConfig = toml::from_str(content).expect("relayx.toml.example must parse");
        assert_eq!(cfg.listen_addr, "0.0.0.0:1883");
        assert_eq!(cfg.cluster.cluster_name, "relayxcl");
        assert_eq!(cfg.cluster.shared_dispatch_strategy, "round_robin");
    }
}
