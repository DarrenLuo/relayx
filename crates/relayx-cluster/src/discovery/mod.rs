//! Cluster Discovery (`ekka`-style Static + DNS A/SRV) & Graceful Session Eviction (`emqx_eviction_agent`).
//!
//! Features:
//! - Static seed discovery + runtime `join(addr)` / `leave()` lifecycle
//! - DNS A/AAAA discovery via `tokio::net::lookup_host`
//! - Pure-Rust RFC 1035 / RFC 2782 DNS SRV wire query & safe bounds-checked response parser
//! - [`EvictionAgent`] mirroring EMQX `emqx_eviction_agent` for rate-limited client/session draining
//!   to peer Replicants before rolling upgrades or node shutdown.

pub mod dns;
pub mod eviction;
#[cfg(test)]
mod tests;

pub use dns::{
    build_dns_srv_query, parse_dns_srv_response, query_dns_srv, resolve_dns_a, SrvRecord,
};
pub use eviction::{EvictionAgent, EvictionConfig, EvictionPhase, EvictionReport, EvictionStatus};

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// DNS record type used for cluster peer auto-discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsRecordType {
    /// Standard A / AAAA lookup using `tokio::net::lookup_host` (e.g. Kubernetes headless Service).
    #[default]
    A,
    /// RFC 2782 SRV lookup (e.g. `_emqx._tcp.emqx-headless.default.svc.cluster.local`).
    Srv,
}

/// Cluster peer discovery strategy (mirrors EMQX `cluster.discovery_strategy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum DiscoveryStrategy {
    /// Manual cluster join via `ClusterEngine::join(addr)` / REST `/api/v5/cluster/join`.
    Manual,
    /// Static seed node addresses (`host:port`).
    Static {
        /// Initial peer cluster addresses to dial during mesh bootstrap.
        seeds: Vec<String>,
    },
    /// DNS A/AAAA or SRV auto-discovery.
    Dns {
        /// DNS hostname or SRV name (e.g. `emqx-headless.default.svc.cluster.local`).
        name: String,
        /// Cluster port used for `A` records (or fallback when SRV omits port).
        port: u16,
        /// `a` or `srv`.
        record_type: DnsRecordType,
        /// Optional explicit DNS resolver `ip:port` for SRV queries (e.g. `10.96.0.10:53`).
        /// When `None`, falls back to `/etc/resolv.conf` nameserver or `lookup_host`.
        dns_server: Option<String>,
    },
}

impl Default for DiscoveryStrategy {
    fn default() -> Self {
        Self::Static { seeds: Vec::new() }
    }
}

impl DiscoveryStrategy {
    /// Return a short snake_case name identifying this discovery strategy.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Static { .. } => "static",
            Self::Dns {
                record_type: DnsRecordType::A,
                ..
            } => "dns_a",
            Self::Dns {
                record_type: DnsRecordType::Srv,
                ..
            } => "dns_srv",
        }
    }
}

/// Resolve peer cluster addresses (`ip:port` or `host:port`) according to `strategy`.
pub async fn discover_peer_addrs(strategy: &DiscoveryStrategy) -> Vec<String> {
    match strategy {
        DiscoveryStrategy::Manual => Vec::new(),
        DiscoveryStrategy::Static { seeds } => seeds.clone(),
        DiscoveryStrategy::Dns {
            name,
            port,
            record_type: DnsRecordType::A,
            ..
        } => resolve_dns_a(name, *port).await,
        DiscoveryStrategy::Dns {
            name,
            port,
            record_type: DnsRecordType::Srv,
            dns_server,
        } => discover_dns_srv(name, *port, dns_server.as_deref()).await,
    }
}

async fn discover_dns_srv(name: &str, port: u16, dns_server: Option<&str>) -> Vec<String> {
    let server = dns_server
        .map(str::to_string)
        .or_else(dns::detect_system_nameserver);
    if let Some(srv_addr) = server {
        if let Ok(records) = query_dns_srv(&srv_addr, name, Duration::from_secs(2)).await {
            if !records.is_empty() {
                let mut addrs = Vec::new();
                for rec in records {
                    let target_port = if rec.port > 0 { rec.port } else { port };
                    let resolved = resolve_dns_a(&rec.target, target_port).await;
                    if resolved.is_empty() {
                        addrs.push(format!("{}:{}", rec.target, target_port));
                    } else {
                        addrs.extend(resolved);
                    }
                }
                return addrs;
            }
        }
    }
    resolve_dns_a(name, port).await
}
