use clap::{Parser, ValueEnum};
use relayx_cluster::{ClusterTlsConfig, NodeRole};
use relayx_core::BrokerConfig;
use relayx_storage::SyncMode;
use std::io::{Read, Write};
use std::net::TcpStream as StdTcpStream;
use std::sync::OnceLock;
use std::time::Duration;

fn version_string() -> &'static str {
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION.get_or_init(|| {
        let features = relayx_mgmt::compiled_features();
        let names = if features.is_empty() {
            "none".into()
        } else {
            features.join(", ")
        };
        format!(
            "{} (profile={}, features={names})",
            env!("CARGO_PKG_VERSION"),
            relayx_mgmt::compiled_profile()
        )
    })
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Role {
    Core,
    Replicant,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
#[value(rename_all = "snake_case")]
enum SharedStrategy {
    #[value(alias = "round-robin")]
    RoundRobin,
    #[value(alias = "round-robin-per-group")]
    RoundRobinPerGroup,
    Local,
    Random,
    Sticky,
    #[value(name = "hash_clientid", aliases = ["hash-clientid", "hash_client_id", "hash-client-id"])]
    HashClientId,
    #[value(alias = "hash-topic")]
    HashTopic,
}

#[derive(Debug, Parser)]
#[command(
    name = "relayx",
    version = version_string(),
    about = "Distributed Core+Replicant MQTT 3.1.1 / 5.0 IoT Platform in Rust (EMQX replacement)"
)]
pub(crate) struct Args {
    /// Run a lightweight HTTP health probe (e.g. `http://127.0.0.1:18083/healthz`) and exit 0/1
    #[arg(long)]
    pub healthcheck: Option<String>,

    /// Optional TOML configuration file (CLI flags override file values when explicitly set)
    #[arg(short = 'c', long)]
    pub config: Option<String>,

    /// MQTT TCP listen address
    #[arg(short, long)]
    pub listen: Option<String>,

    /// Optional MQTT TLS/mTLS listen address (e.g. 0.0.0.0:8883)
    #[arg(long)]
    pub tls_listen: Option<String>,

    /// TLS certificate chain PEM path
    #[arg(long)]
    pub tls_cert: Option<String>,

    /// TLS private key PEM path
    #[arg(long)]
    pub tls_key: Option<String>,

    /// Optional TLS client CA PEM path (enables mTLS)
    #[arg(long)]
    pub tls_ca: Option<String>,

    /// Optional MQTT over WebSocket listen address (e.g. 0.0.0.0:8083)
    #[arg(long)]
    pub ws_listen: Option<String>,

    /// Optional MQTT over WSS listen address (e.g. 0.0.0.0:8084)
    #[arg(long)]
    pub wss_listen: Option<String>,

    /// Optional MQTT over QUIC UDP listen address (e.g. 0.0.0.0:14567)
    #[arg(long)]
    pub quic_listen: Option<String>,

    /// Optional MQTT-SN UDP gateway listen address (e.g. 0.0.0.0:1884)
    #[arg(long)]
    pub mqttsn_listen: Option<String>,

    /// Optional CoAP UDP gateway listen address (e.g. 0.0.0.0:5683)
    #[arg(long)]
    pub coap_listen: Option<String>,

    /// Optional OMA LwM2M 1.0/1.1 UDP gateway listen address (e.g. 0.0.0.0:5684)
    #[arg(long)]
    pub lwm2m_listen: Option<String>,

    /// Optional ExProto custom-protocol TCP/UDP gateway listen address (e.g. 0.0.0.0:7993)
    #[arg(long)]
    pub exproto_listen: Option<String>,

    /// Optional ExProto external HTTP/gRPC-compat handler URL
    #[arg(long)]
    pub exproto_handler_url: Option<String>,

    /// Optional STOMP TCP gateway listen address (e.g. 0.0.0.0:61613)
    #[arg(long)]
    pub stomp_listen: Option<String>,

    /// Optional JT/T 808 Automotive TCP gateway listen address (e.g. 0.0.0.0:6207)
    #[arg(long)]
    pub jt808_listen: Option<String>,

    /// Optional GB/T 32960 NEV Automotive TCP gateway listen address (e.g. 0.0.0.0:7329)
    #[arg(long)]
    pub gbt32960_listen: Option<String>,

    /// Optional OCPP 1.6J EV Charger WebSocket gateway listen address (e.g. 0.0.0.0:33033)
    #[arg(long)]
    pub ocpp_listen: Option<String>,

    /// Optional NATS Server Protocol TCP gateway listen address (e.g. 0.0.0.0:4222)
    #[arg(long)]
    pub nats_listen: Option<String>,

    /// Optional OpenTelemetry OTLP/HTTP traces endpoint (e.g. http://127.0.0.1:4318/v1/traces)
    #[arg(long)]
    pub otel_endpoint: Option<String>,

    /// Enable HAProxy / NLB Proxy Protocol v1/v2 parsing on TCP/TLS listeners
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub proxy_protocol: Option<bool>,

    /// EMQX v5 REST API + Prometheus endpoint address (pass "none" to disable)
    #[arg(long)]
    pub stats_addr: Option<String>,

    /// Optional WAL persistence data directory
    #[arg(long)]
    pub data_dir: Option<String>,

    /// Durable storage sync mode: `always` | `periodic:<ms>` | `os`
    #[arg(long)]
    pub storage_sync_mode: Option<String>,

    /// Durable storage maximum disk quota in bytes (0 = unlimited)
    #[arg(long)]
    pub storage_max_disk_bytes: Option<u64>,

    /// Durable stream retention TTL in milliseconds (0 = unlimited)
    #[arg(long)]
    pub storage_stream_retention_ms: Option<u64>,

    /// Enable Core+Replicant clustering
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub cluster: Option<bool>,

    /// Cluster node identifier (e.g. relayx@node1)
    #[arg(long)]
    pub node_id: Option<String>,

    /// Cluster node role
    #[arg(long, value_enum, ignore_case = true)]
    role: Option<Role>,

    /// Cluster inter-node TCP bind address (default 0.0.0.0:5369)
    #[arg(long)]
    pub cluster_bind: Option<String>,

    /// Cluster advertise address reachable by peer nodes (e.g. node1:5369)
    #[arg(long)]
    pub cluster_advertise: Option<String>,

    /// Comma-separated seed peer addresses (e.g. core1:5369,core2:5369)
    #[arg(long)]
    pub seeds: Option<String>,

    /// Optional DNS name for automatic cluster peer discovery (A or SRV)
    #[arg(long)]
    pub discovery_dns: Option<String>,

    /// Comma-separated Core node IDs forming a Multi-Core Raft consensus group
    #[arg(long)]
    pub core_voters: Option<String>,

    /// Optional directory for crash-safe Raft WAL, HardState & Snapshot persistence
    #[arg(long)]
    pub raft_data_dir: Option<String>,

    /// Fsync Raft HardState & WAL commits before replying to peers (default true)
    #[arg(long)]
    pub raft_fsync: Option<bool>,

    /// Optional local shard directory (requires the `multi-raft-ds` build feature)
    #[arg(long)]
    pub multi_raft_ds_dir: Option<String>,

    /// Number of independent OpenRaft shards for Multi-Raft Durable Storage (0 disables)
    #[arg(long)]
    pub multi_raft_ds_shards: Option<u16>,

    /// Inter-node cluster mTLS certificate chain PEM path
    #[arg(long)]
    pub cluster_tls_cert: Option<String>,

    /// Inter-node cluster mTLS private key PEM path
    #[arg(long)]
    pub cluster_tls_key: Option<String>,

    /// Inter-node cluster mTLS CA certificate PEM path
    #[arg(long)]
    pub cluster_tls_ca: Option<String>,

    /// Optional SNI server name for inter-node cluster mTLS peer connections
    #[arg(long)]
    pub cluster_tls_server_name: Option<String>,

    /// Cluster-wide shared subscription dispatch strategy
    #[arg(long, value_enum, ignore_case = true)]
    shared_strategy: Option<SharedStrategy>,

    /// `$SYS` system topic publish interval in seconds (0 = disabled)
    #[arg(long)]
    pub sys_interval: Option<u64>,

    /// Allow anonymous connections (default true)
    #[arg(long)]
    pub allow_anonymous: Option<bool>,

    /// Optional HS256 JWT secret
    #[arg(long)]
    pub jwt_secret: Option<String>,

    /// Number of Tokio worker threads (defaults to available CPU parallelism)
    #[arg(short, long)]
    pub workers: Option<usize>,

    /// Maximum MQTT packet size in bytes
    #[arg(long)]
    pub max_packet_size: Option<usize>,

    /// Maximum outbound QoS 1/2 inflight window per session
    #[arg(long)]
    pub max_inflight: Option<u16>,

    /// Maximum queued outbound messages per session
    #[arg(long)]
    pub max_mqueue_len: Option<usize>,

    /// Store QoS 0 messages in per-session mqueue when offline or backpressured
    #[arg(long)]
    pub mqueue_store_qos0: Option<bool>,

    /// Maximum outbound mailbox backlog before force-shutting down a stalled consumer (0 = disabled)
    #[arg(long)]
    pub force_shutdown_max_mailbox: Option<usize>,

    /// Graceful shutdown timeout in seconds (cluster drain + durable storage flush)
    #[arg(long)]
    pub graceful_shutdown_timeout: Option<u64>,

    /// Per-session internal delivery channel capacity
    #[arg(long)]
    pub channel_capacity: Option<usize>,

    /// Log filter overriding RUST_LOG (defaults to info when neither is set)
    #[arg(long)]
    pub log_level: Option<String>,
}

impl Args {
    /// Load TOML configuration (if supplied) and apply CLI overrides.
    pub(crate) fn into_broker_config(
        self,
    ) -> Result<(BrokerConfig, Option<usize>), Box<dyn std::error::Error>> {
        const DEFAULT_STATS_ADDR: &str = "127.0.0.1:18083";
        let workers = self.workers;
        let mut config = match self.config.as_deref() {
            Some(path) => {
                BrokerConfig::from_toml_file_with_default_stats(path, Some(DEFAULT_STATS_ADDR))
                    .map_err(|e| format!("invalid configuration: {e}"))?
            }
            None => BrokerConfig {
                stats_addr: Some(DEFAULT_STATS_ADDR.to_owned()),
                ..BrokerConfig::default()
            },
        };

        apply_transport_overrides(&mut config, &self);
        apply_gateway_overrides(&mut config, &self);
        apply_storage_overrides(&mut config, &self)?;
        apply_cluster_overrides(&mut config, &self)?;
        apply_broker_overrides(&mut config, &self);

        config
            .validate()
            .map_err(|e| format!("invalid configuration: {e}"))?;
        Ok((config, workers))
    }
}

fn apply_transport_overrides(config: &mut BrokerConfig, args: &Args) {
    if let Some(v) = &args.listen {
        config.listen_addr = v.clone();
    }
    if let Some(v) = &args.tls_listen {
        config.tls_listen_addr = Some(v.clone());
    }
    if let Some(v) = &args.tls_cert {
        config.tls_cert_path = Some(v.clone());
    }
    if let Some(v) = &args.tls_key {
        config.tls_key_path = Some(v.clone());
    }
    if let Some(v) = &args.tls_ca {
        config.tls_ca_cert_path = Some(v.clone());
    }
    if let Some(v) = &args.ws_listen {
        config.ws_listen_addr = Some(v.clone());
    }
    if let Some(v) = &args.wss_listen {
        config.wss_listen_addr = Some(v.clone());
    }
    if let Some(v) = &args.otel_endpoint {
        config.otel.enabled = true;
        config.otel.endpoint = v.clone();
    }
    if let Some(enabled) = args.proxy_protocol {
        config.proxy_protocol = enabled;
    }
    if let Some(v) = &args.stats_addr {
        let t = v.trim();
        config.stats_addr = if t.is_empty() || t.eq_ignore_ascii_case("none") {
            None
        } else {
            Some(t.to_string())
        };
    }
}

fn apply_gateway_overrides(config: &mut BrokerConfig, args: &Args) {
    if let Some(v) = &args.quic_listen {
        let mut q = config.gateways.quic.take().unwrap_or_default();
        q.listen_addr = v.clone();
        if q.cert_path.is_none() {
            q.cert_path = config.tls_cert_path.clone();
        }
        if q.key_path.is_none() {
            q.key_path = config.tls_key_path.clone();
        }
        config.gateways.quic = Some(q);
    }
    if let Some(v) = &args.mqttsn_listen {
        let mut c = config.gateways.mqttsn.take().unwrap_or_default();
        c.listen_addr = v.clone();
        config.gateways.mqttsn = Some(c);
    }
    if let Some(v) = &args.coap_listen {
        let mut c = config.gateways.coap.take().unwrap_or_default();
        c.listen_addr = v.clone();
        config.gateways.coap = Some(c);
    }
    if let Some(v) = &args.lwm2m_listen {
        let mut c = config.gateways.lwm2m.take().unwrap_or_default();
        c.listen_addr = v.clone();
        config.gateways.lwm2m = Some(c);
    }
    if let Some(v) = &args.exproto_listen {
        let mut c = config.gateways.exproto.take().unwrap_or_default();
        c.listen_addr = v.clone();
        if let Some(url) = &args.exproto_handler_url {
            c.handler_url = url.clone();
        }
        config.gateways.exproto = Some(c);
    } else if let Some(url) = &args.exproto_handler_url {
        if let Some(c) = config.gateways.exproto.as_mut() {
            c.handler_url = url.clone();
        }
    }
    if let Some(v) = &args.stomp_listen {
        let mut c = config.gateways.stomp.take().unwrap_or_default();
        c.listen_addr = v.clone();
        config.gateways.stomp = Some(c);
    }
    if let Some(v) = &args.jt808_listen {
        let mut c = config.gateways.jt808.take().unwrap_or_default();
        c.listen_addr = v.clone();
        config.gateways.jt808 = Some(c);
    }
    if let Some(v) = &args.gbt32960_listen {
        let mut c = config.gateways.gbt32960.take().unwrap_or_default();
        c.listen_addr = v.clone();
        config.gateways.gbt32960 = Some(c);
    }
    if let Some(v) = &args.ocpp_listen {
        let mut c = config.gateways.ocpp.take().unwrap_or_default();
        c.listen_addr = v.clone();
        config.gateways.ocpp = Some(c);
    }
    if let Some(v) = &args.nats_listen {
        let mut c = config.gateways.nats.take().unwrap_or_default();
        c.listen_addr = v.clone();
        config.gateways.nats = Some(c);
    }
}

fn apply_storage_overrides(
    config: &mut BrokerConfig,
    args: &Args,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(v) = &args.data_dir {
        config.data_dir = Some(v.clone());
    }
    if let Some(mode) = &args.storage_sync_mode {
        let m = mode.trim().to_ascii_lowercase();
        if m == "always" {
            config.storage.sync_mode = SyncMode::Always;
        } else if m == "os" || m == "os_buffered" {
            config.storage.sync_mode = SyncMode::OsBuffered;
        } else if let Some(ms) = m.strip_prefix("periodic:") {
            let interval = ms
                .parse::<u64>()
                .map_err(|_| format!("invalid --storage-sync-mode '{}'", mode))?;
            config.storage.sync_mode = SyncMode::PeriodicMs(interval.max(1));
        } else {
            return Err(format!(
                "invalid --storage-sync-mode '{}': expected always | periodic:<ms> | os",
                mode
            )
            .into());
        }
        config.storage.sync_on_commit = !matches!(config.storage.sync_mode, SyncMode::OsBuffered);
    }
    if let Some(v) = args.storage_max_disk_bytes {
        config.storage.max_disk_bytes = v;
    }
    if let Some(v) = args.storage_stream_retention_ms {
        config.storage.stream_retention_ms = v;
    }
    Ok(())
}

fn apply_cluster_overrides(
    config: &mut BrokerConfig,
    args: &Args,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(v) = &args.node_id {
        config.cluster.node_id = v.clone();
    }
    if let Some(role) = args.role {
        config.cluster.role = match role {
            Role::Core => NodeRole::Core,
            Role::Replicant => NodeRole::Replicant,
        };
    }
    if let Some(v) = &args.cluster_bind {
        config.cluster.bind_addr = v.clone();
    }
    if let Some(v) = &args.cluster_advertise {
        config.cluster.advertise_addr = v.clone();
    }
    if let Some(v) = &args.seeds {
        config.cluster.seeds = v
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !config.cluster.seeds.is_empty() {
            config.cluster.enabled = true;
        }
    }
    if let Some(v) = &args.discovery_dns {
        config.cluster.discovery_dns = Some(v.clone());
        config.cluster.enabled = true;
    }
    if let Some(v) = &args.core_voters {
        config.cluster.core_voters = v
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !config.cluster.core_voters.is_empty() {
            config.cluster.enabled = true;
        }
    }
    if let Some(v) = &args.raft_data_dir {
        config.cluster.raft_data_dir = Some(v.clone());
    }
    if let Some(v) = args.raft_fsync {
        config.cluster.raft_fsync = v;
    }
    if let Some(v) = &args.multi_raft_ds_dir {
        config.cluster.multi_raft_ds_dir = Some(v.clone());
    }
    if let Some(v) = args.multi_raft_ds_shards {
        config.cluster.multi_raft_ds_shards = v;
    }
    apply_cluster_tls_overrides(config, args)?;
    if let Some(strategy) = args.shared_strategy {
        config.cluster.shared_dispatch_strategy =
            strategy.to_possible_value().unwrap().get_name().to_owned();
    }
    // Explicit --cluster=false also wins over implicit enablement by discovery flags.
    if let Some(enabled) = args.cluster {
        config.cluster.enabled = enabled;
    }
    Ok(())
}

fn apply_cluster_tls_overrides(
    config: &mut BrokerConfig,
    args: &Args,
) -> Result<(), Box<dyn std::error::Error>> {
    if args.cluster_tls_cert.is_some()
        || args.cluster_tls_key.is_some()
        || args.cluster_tls_ca.is_some()
    {
        let existing = config.cluster.tls.take();
        let cert_path = args
            .cluster_tls_cert
            .clone()
            .or_else(|| existing.as_ref().map(|t| t.cert_path.clone()))
            .ok_or("--cluster-tls-cert required when cluster mTLS is configured")?;
        let key_path = args
            .cluster_tls_key
            .clone()
            .or_else(|| existing.as_ref().map(|t| t.key_path.clone()))
            .ok_or("--cluster-tls-key required when cluster mTLS is configured")?;
        let ca_cert_path = args
            .cluster_tls_ca
            .clone()
            .or_else(|| existing.as_ref().map(|t| t.ca_cert_path.clone()))
            .ok_or("--cluster-tls-ca required when cluster mTLS is configured")?;
        let verify_peer = existing.as_ref().map(|t| t.verify_peer).unwrap_or(true);
        let server_name = args
            .cluster_tls_server_name
            .clone()
            .or_else(|| existing.and_then(|t| t.server_name));
        config.cluster.tls = Some(ClusterTlsConfig {
            cert_path,
            key_path,
            ca_cert_path,
            verify_peer,
            server_name,
        });
    } else if let Some(sn) = &args.cluster_tls_server_name {
        if let Some(tls) = config.cluster.tls.as_mut() {
            tls.server_name = Some(sn.clone());
        }
    }
    Ok(())
}

fn apply_broker_overrides(config: &mut BrokerConfig, args: &Args) {
    if let Some(v) = args.sys_interval {
        config.sys_interval_secs = v;
    }
    if let Some(v) = args.allow_anonymous {
        config.security.allow_anonymous = v;
    }
    if let Some(v) = &args.jwt_secret {
        config.security.jwt_secret = Some(v.clone());
    }
    if let Some(v) = args.max_packet_size {
        config.max_packet_size = v;
    }
    if let Some(v) = args.max_inflight {
        config.max_inflight = v;
    }
    if let Some(v) = args.max_mqueue_len {
        config.max_mqueue_len = v;
    }
    if let Some(v) = args.mqueue_store_qos0 {
        config.mqueue_store_qos0 = v;
    }
    if let Some(v) = args.force_shutdown_max_mailbox {
        config.force_shutdown.max_mailbox_size = v;
        if v > 0 {
            config.force_shutdown.enable = true;
        }
    }
    if let Some(v) = args.graceful_shutdown_timeout {
        config.graceful_shutdown_timeout_secs = v;
    }
    if let Some(v) = args.channel_capacity {
        config.channel_capacity = v;
    }
}

/// Zero-dependency HTTP/1.1 GET health probe (for Docker `HEALTHCHECK` in slim containers).
pub(crate) fn run_healthcheck(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "healthcheck URL must start with http://".to_string())?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/healthz"),
    };
    let timeout = Duration::from_secs(3);
    let addrs: Vec<std::net::SocketAddr> = std::net::ToSocketAddrs::to_socket_addrs(host_port)
        .map_err(|e| format!("resolve {} failed: {}", host_port, e))?
        .collect();
    let addr = addrs
        .first()
        .copied()
        .ok_or_else(|| format!("no addresses resolved for {}", host_port))?;
    let mut stream = StdTcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect {} failed: {}", host_port, e))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        path, host_port
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {}", e))?;
    let mut buf = [0u8; 256];
    let n = stream
        .read(&mut buf)
        .map_err(|e| format!("read failed: {}", e))?;
    let head = std::str::from_utf8(&buf[..n]).unwrap_or("");
    let status_line = head.lines().next().unwrap_or("");
    if status_line.contains(" 200 ") || status_line.ends_with(" 200") {
        Ok(())
    } else {
        Err(format!("unhealthy response: '{}'", status_line))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_flags_report_compiled_capabilities() {
        let features = relayx_mgmt::compiled_features();
        let names = if features.is_empty() {
            "none".into()
        } else {
            features.join(", ")
        };
        let expected = format!(
            "relayx {} (profile={}, features={names})",
            env!("CARGO_PKG_VERSION"),
            relayx_mgmt::compiled_profile()
        );
        for flag in ["--version", "-V"] {
            let version = Args::try_parse_from(["relayx", flag]).unwrap_err();
            assert_eq!(version.kind(), clap::error::ErrorKind::DisplayVersion);
            assert_eq!(version.exit_code(), 0);
            assert_eq!(version.to_string().trim(), expected);
        }
    }

    #[test]
    fn reject_unknown_role_and_strategy() {
        for (flag, value) in [("--role", "replica"), ("--shared-strategy", "typo")] {
            let err = Args::try_parse_from(["relayx", flag, value]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
        }
    }

    #[test]
    fn shared_strategy_aliases_use_broker_names() {
        for (name, canonical) in [
            ("round-robin", "round_robin"),
            ("round-robin-per-group", "round_robin_per_group"),
            ("hash-clientid", "hash_clientid"),
            ("hash_client_id", "hash_clientid"),
            ("hash-topic", "hash_topic"),
            ("sticky", "sticky"),
            ("random", "random"),
            ("local", "local"),
        ] {
            for input in [name, canonical] {
                let args = Args::try_parse_from([
                    "relayx",
                    "--role",
                    "replicant",
                    "--shared-strategy",
                    input,
                ])
                .unwrap();
                let (config, _) = args.into_broker_config().unwrap();
                assert_eq!(config.cluster.role, NodeRole::Replicant);
                assert_eq!(config.cluster.shared_dispatch_strategy, canonical);
            }
        }
    }

    #[test]
    fn zero_mailbox_limit_preserves_heap_protection() {
        let args = Args::try_parse_from(["relayx", "--force-shutdown-max-mailbox", "0"]).unwrap();
        let (config, _) = args.into_broker_config().unwrap();
        assert_eq!(config.force_shutdown.max_mailbox_size, 0);
        assert!(config.force_shutdown.enable);
        assert!(config.force_shutdown.max_heap_size > 0);
    }

    fn config_from_file(
        name: &str,
        toml: &str,
        flags: &[&str],
    ) -> Result<BrokerConfig, Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!("relayx-{name}-{}.toml", std::process::id()));
        let args = Args::try_parse_from(
            ["relayx", "--config", path.to_str().unwrap()]
                .into_iter()
                .chain(flags.iter().copied()),
        )
        .unwrap();
        std::fs::write(&path, toml).unwrap();
        let result = args.into_broker_config();
        std::fs::remove_file(path).unwrap();
        result.map(|(config, _)| config)
    }

    #[test]
    fn stats_default_and_explicit_overrides_with_config_file() {
        for (toml, flags, expected) in [
            ("", &[][..], Some("127.0.0.1:18083")),
            (r#"stats_addr = """#, &[], None),
            (r#"stats_addr = "none""#, &[], None),
            (r#"stats_addr = " NoNe ""#, &[], None),
            (
                r#"stats_addr = " 127.0.0.1:9300 ""#,
                &[],
                Some("127.0.0.1:9300"),
            ),
            (
                r#"stats_addr = "127.0.0.1:9300""#,
                &["--stats-addr", "none"],
                None,
            ),
        ] {
            let cfg = config_from_file("stats", toml, flags).unwrap();
            assert_eq!(cfg.stats_addr.as_deref(), expected);
        }
    }

    #[test]
    fn boolean_flags_override_toml_in_both_directions() {
        for (initial, flags, expected) in [
            (false, &["--cluster", "--proxy-protocol"][..], true),
            (false, &["--cluster=true", "--proxy-protocol=true"], true),
            (true, &["--cluster=false", "--proxy-protocol=false"], false),
            (true, &[], true),
        ] {
            let toml = format!("proxy_protocol = {initial}\n[cluster]\nenabled = {initial}\n");
            let config = config_from_file("booleans", &toml, flags).unwrap();
            assert_eq!(config.cluster.enabled, expected);
            assert_eq!(config.proxy_protocol, expected);
        }
    }

    #[test]
    fn invalid_file_and_cli_limits_fail_before_startup() {
        let err = config_from_file("keepalive", "keepalive_multiplier = 0.0", &[]).unwrap_err();
        assert!(err
            .to_string()
            .starts_with("invalid configuration: keepalive_multiplier"));
        let args = Args::try_parse_from(["relayx", "--max-inflight", "0"]).unwrap();
        let err = args.into_broker_config().unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid configuration: max_inflight must be at least 1"
        );
    }

    #[test]
    fn log_level_only_overrides_environment_when_explicit() {
        assert_eq!(Args::try_parse_from(["relayx"]).unwrap().log_level, None);
        let args = Args::try_parse_from(["relayx", "--log-level", "relayx=trace"]).unwrap();
        assert_eq!(args.log_level.as_deref(), Some("relayx=trace"));
    }

    #[test]
    fn explicit_sync_mode_overrides_legacy_boolean() {
        let mut cfg = BrokerConfig::default();
        for (value, expected) in [
            ("os", SyncMode::OsBuffered),
            ("always", SyncMode::Always),
            ("periodic:50", SyncMode::PeriodicMs(50)),
        ] {
            cfg.storage.sync_on_commit = matches!(expected, SyncMode::OsBuffered);
            let args = Args::try_parse_from(["relayx", "--storage-sync-mode", value]).unwrap();
            apply_storage_overrides(&mut cfg, &args).unwrap();
            assert_eq!(cfg.storage.effective_sync_mode(), expected);
            assert_eq!(
                cfg.storage.sync_on_commit,
                !matches!(expected, SyncMode::OsBuffered)
            );
        }
    }
}
