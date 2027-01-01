//! Configuration types, runtime views, errors, and lock-free accept limits for [`super::ListenerManager`].

use crate::cm::now_epoch_ms;
use serde::{Deserialize, Serialize};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use thiserror::Error;

const DEFAULT_MAX_CONNECTIONS: usize = 1_024_000;

fn default_true() -> bool {
    true
}

fn default_max_connections() -> usize {
    DEFAULT_MAX_CONNECTIONS
}

fn default_ws_path() -> String {
    "/mqtt".to_string()
}

/// Transport protocol kind supported by [`super::ListenerManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenerKind {
    /// Plain MQTT over TCP (`tcp://`).
    #[serde(alias = "TCP")]
    Tcp,
    /// MQTT over TLS / mTLS (`tls://` / `ssl://`).
    #[serde(alias = "ssl", alias = "TLS", alias = "SSL")]
    Tls,
    /// MQTT over WebSocket (`ws://`).
    #[serde(alias = "WS")]
    Ws,
    /// MQTT over WebSocket Secure (`wss://`).
    #[serde(alias = "WSS")]
    Wss,
    /// MQTT over QUIC (`quic://`, UDP).
    #[serde(alias = "QUIC")]
    Quic,
}

impl ListenerKind {
    /// Canonical lowercase kind string (`"tcp"`, `"tls"`, `"ws"`, `"wss"`, `"quic"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Ws => "ws",
            Self::Wss => "wss",
            Self::Quic => "quic",
        }
    }

    /// EMQX v5 REST API listener type string (`"tcp"`, `"ssl"`, `"ws"`, `"wss"`, `"quic"`).
    pub fn emqx_type(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tls => "ssl",
            Self::Ws => "ws",
            Self::Wss => "wss",
            Self::Quic => "quic",
        }
    }

    /// Whether this listener kind requires PEM certificate and private key paths.
    pub fn requires_tls_files(self) -> bool {
        matches!(self, Self::Tls | Self::Wss)
    }
}

/// Configuration specification for creating or describing a managed runtime listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerSpec {
    /// Unique listener identifier (e.g. `"tcp:default"`, `"tcp:edge"`, `"ws:web"`).
    pub id: String,
    /// Transport protocol type (`tcp`, `tls`/`ssl`, `ws`, `wss`, `quic`).
    #[serde(alias = "type")]
    pub kind: ListenerKind,
    /// Socket bind address (`"0.0.0.0:1883"`, `"127.0.0.1:0"`, etc.).
    #[serde(alias = "bind")]
    pub bind_addr: String,
    /// Whether the listener should bind and accept connections immediately on creation.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Maximum concurrent active connections on this listener (`0` = unlimited).
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Maximum newly accepted connections per second on this listener (`0` = unlimited).
    #[serde(default)]
    pub max_conn_rate: u64,
    /// WebSocket HTTP upgrade path for `ws`/`wss` listeners (default `"/mqtt"`).
    #[serde(default = "default_ws_path")]
    pub ws_path: String,
    /// PEM certificate chain path (required for `tls` and `wss`; optional for `quic`).
    #[serde(default)]
    pub tls_cert_path: Option<String>,
    /// PEM private key path (required for `tls` and `wss`; optional for `quic`).
    #[serde(default)]
    pub tls_key_path: Option<String>,
    /// Optional client CA PEM path enabling mutual TLS (mTLS) verification.
    #[serde(default)]
    pub tls_ca_cert_path: Option<String>,
    /// Enable HAProxy / AWS NLB / Envoy Proxy Protocol v1/v2 parsing on this listener.
    #[serde(default)]
    pub proxy_protocol: bool,
}

impl ListenerSpec {
    /// Construct a plain TCP listener specification with sensible defaults.
    pub fn tcp(id: impl Into<String>, bind_addr: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            kind: ListenerKind::Tcp,
            bind_addr: bind_addr.into(),
            enabled: true,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_conn_rate: 0,
            ws_path: default_ws_path(),
            tls_cert_path: None,
            tls_key_path: None,
            tls_ca_cert_path: None,
            proxy_protocol: false,
        }
    }

    pub(super) fn validate(&self) -> Result<SocketAddr, ListenerError> {
        if self.id.trim().is_empty() {
            return Err(ListenerError::InvalidConfig(
                "listener id cannot be empty".to_string(),
            ));
        }
        let addr: SocketAddr = self.bind_addr.parse().map_err(|e| {
            ListenerError::InvalidConfig(format!("invalid bind_addr '{}': {}", self.bind_addr, e))
        })?;
        if self.kind == ListenerKind::Quic {
            if self
                .tls_ca_cert_path
                .as_deref()
                .is_some_and(|p| !p.is_empty())
            {
                return Err(ListenerError::InvalidConfig(
                    "QUIC does not support tls_ca_cert_path".into(),
                ));
            }
            if self.max_conn_rate > 0 || self.proxy_protocol {
                return Err(ListenerError::InvalidConfig(
                    "QUIC does not support max_conn_rate or proxy_protocol".into(),
                ));
            }
            let pair_valid = match (&self.tls_cert_path, &self.tls_key_path) {
                (None, None) => true,
                (Some(cert), Some(key)) => !cert.trim().is_empty() && !key.trim().is_empty(),
                _ => false,
            };
            if !pair_valid {
                return Err(ListenerError::InvalidConfig(
                    "QUIC requires both certificate and key paths when supplied".into(),
                ));
            }
        }
        if self.kind.requires_tls_files()
            && (self.tls_cert_path.as_deref().unwrap_or("").is_empty()
                || self.tls_key_path.as_deref().unwrap_or("").is_empty())
        {
            return Err(ListenerError::InvalidConfig(format!(
                "{} listener '{}' requires tls_cert_path and tls_key_path",
                self.kind.as_str(),
                self.id
            )));
        }
        Ok(addr)
    }

    pub(super) fn display_name(&self) -> String {
        self.id
            .split_once(':')
            .map(|(_, rest)| rest.to_string())
            .unwrap_or_else(|| self.id.clone())
    }
}

/// Partial update patch applied via [`super::ListenerManager::update`].
///
/// Updating only `max_connections` or `max_conn_rate` applies live via lock-free atomic
/// `setopts` without dropping active connections or rebinding the socket. Changing `bind_addr`,
/// `ws_path`, TLS paths, or `proxy_protocol` transparently rebinds the listener if running.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListenerPatch {
    /// Replacement bind address (triggers rebind if changed while running).
    #[serde(default, alias = "bind")]
    pub bind_addr: Option<String>,
    /// Start (`Some(true)`) or stop (`Some(false)`) the listener.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Live hot-updated maximum concurrent connections (`0` = unlimited).
    #[serde(default)]
    pub max_connections: Option<usize>,
    /// Live hot-updated maximum new connections per second (`0` = unlimited).
    #[serde(default)]
    pub max_conn_rate: Option<u64>,
    /// Replacement WebSocket path (triggers rebind on `ws`/`wss` if changed while running).
    #[serde(default)]
    pub ws_path: Option<String>,
    /// Replacement TLS certificate chain PEM path (empty string clears).
    #[serde(default)]
    pub tls_cert_path: Option<String>,
    /// Replacement TLS private key PEM path (empty string clears).
    #[serde(default)]
    pub tls_key_path: Option<String>,
    /// Replacement TLS client CA PEM path (empty string clears).
    #[serde(default)]
    pub tls_ca_cert_path: Option<String>,
    /// Replacement Proxy Protocol v1/v2 parsing flag.
    #[serde(default)]
    pub proxy_protocol: Option<bool>,
}

/// Serializable runtime view of a managed listener for `/api/v5/listeners`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerInfo {
    /// Unique listener identifier.
    pub id: String,
    /// Human-friendly listener name (suffix after `:` or full ID).
    pub name: String,
    /// Transport protocol kind.
    pub kind: ListenerKind,
    /// EMQX-compatible type label (`"tcp"`, `"ssl"`, `"ws"`, `"wss"`, `"quic"`).
    #[serde(rename = "type")]
    pub listener_type: String,
    /// Configured bind address from [`ListenerSpec::bind_addr`].
    pub bind_addr: String,
    /// Actual bound socket address when running (resolves port `0` to the OS-assigned port).
    pub bound_addr: Option<String>,
    /// Effective bind display string (`bound_addr` when running, otherwise `bind_addr`).
    pub bind: String,
    /// Whether the listener is enabled in its configuration spec.
    pub enabled: bool,
    /// Whether the listener accept loop is currently running.
    pub running: bool,
    /// Active maximum concurrent connections limit (`0` = unlimited).
    pub max_connections: usize,
    /// Active maximum new connections per second limit (`0` = unlimited).
    pub max_conn_rate: u64,
    /// Live active connections currently served by this listener.
    pub current_connections: usize,
    /// Cumulative connections accepted by this listener.
    pub accepted_connections: u64,
    /// Cumulative connections rejected due to `max_connections` or `max_conn_rate`.
    pub rejected_connections: u64,
    /// Configured WebSocket endpoint path.
    pub ws_path: String,
    /// Configured TLS certificate chain PEM path.
    pub tls_cert_path: Option<String>,
    /// Configured TLS private key PEM path.
    pub tls_key_path: Option<String>,
    /// Configured TLS client CA PEM path.
    pub tls_ca_cert_path: Option<String>,
    /// Whether Proxy Protocol v1/v2 parsing is enabled.
    pub proxy_protocol: bool,
    /// Full [`ListenerSpec`] snapshot.
    pub spec: ListenerSpec,
}

/// Errors returned by [`super::ListenerManager`] lifecycle operations.
#[derive(Debug, Error)]
pub enum ListenerError {
    /// A listener with the same ID is already registered.
    #[error("listener '{0}' already exists")]
    AlreadyExists(String),
    /// No listener with the requested ID exists.
    #[error("listener '{0}' not found")]
    NotFound(String),
    /// Invalid bind address, missing TLS path, or malformed listener configuration.
    #[error("invalid listener config: {0}")]
    InvalidConfig(String),
    /// Parent [`crate::Broker`] has not been attached or has already been dropped.
    #[error("broker instance is unavailable")]
    BrokerUnavailable,
    /// OS socket bind failed.
    #[error("failed to bind listener '{id}' on '{addr}': {source}")]
    BindFailed {
        /// Listener identifier.
        id: String,
        /// Target bind address.
        addr: String,
        /// Underlying OS I/O error.
        #[source]
        source: io::Error,
    },
    /// TLS certificate or private key loading failed.
    #[error("TLS setup failed for listener '{id}': {message}")]
    TlsFailed {
        /// Listener identifier.
        id: String,
        /// Human-readable error message.
        message: String,
    },
    /// QUIC endpoint initialization failed.
    #[error("QUIC setup failed for listener '{id}': {message}")]
    QuicFailed {
        /// Listener identifier.
        id: String,
        /// Human-readable error message.
        message: String,
    },
}

/// Lock-free per-listener runtime limits and connection counters (hot-updatable via `setopts`).
pub(crate) struct ListenerRuntimeOpts {
    pub(super) max_connections: AtomicUsize,
    pub(super) max_conn_rate: AtomicU64,
    pub(super) current_connections: AtomicUsize,
    pub(super) accepted_connections: AtomicU64,
    pub(super) rejected_connections: AtomicU64,
    rate_window_sec: AtomicU64,
    rate_window_count: AtomicU64,
    pub(super) running: AtomicBool,
    pub(crate) ws_path: String,
    pub(crate) proxy_protocol: bool,
}

/// RAII connection slot permit automatically decrementing per-listener `current_connections`.
pub(crate) struct ListenerConnGuard {
    opts: Arc<ListenerRuntimeOpts>,
}

impl Drop for ListenerConnGuard {
    fn drop(&mut self) {
        self.opts.current_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ListenerRuntimeOpts {
    pub(super) fn from_spec(spec: &ListenerSpec) -> Self {
        Self {
            max_connections: AtomicUsize::new(spec.max_connections),
            max_conn_rate: AtomicU64::new(spec.max_conn_rate),
            current_connections: AtomicUsize::new(0),
            accepted_connections: AtomicU64::new(0),
            rejected_connections: AtomicU64::new(0),
            rate_window_sec: AtomicU64::new(0),
            rate_window_count: AtomicU64::new(0),
            running: AtomicBool::new(false),
            ws_path: spec.ws_path.clone(),
            proxy_protocol: spec.proxy_protocol,
        }
    }

    pub(super) fn set_limits(&self, max_connections: usize, max_conn_rate: u64) {
        self.max_connections
            .store(max_connections, Ordering::Release);
        self.max_conn_rate.store(max_conn_rate, Ordering::Release);
    }

    /// Enforce per-listener `max_conn_rate` and `max_connections` atomically at accept time.
    pub(crate) fn try_accept_connection(self: &Arc<Self>) -> Option<ListenerConnGuard> {
        let max_rate = self.max_conn_rate.load(Ordering::Relaxed);
        if max_rate > 0 && !self.allow_rate_slot(max_rate) {
            self.rejected_connections.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let max_conns = self.max_connections.load(Ordering::Acquire);
        loop {
            let cur = self.current_connections.load(Ordering::Acquire);
            if max_conns > 0 && cur >= max_conns {
                self.rejected_connections.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            if self
                .current_connections
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.accepted_connections.fetch_add(1, Ordering::Relaxed);
                return Some(ListenerConnGuard {
                    opts: Arc::clone(self),
                });
            }
        }
    }

    fn allow_rate_slot(&self, max_rate: u64) -> bool {
        let sec = now_epoch_ms() / 1000;
        let cur_sec = self.rate_window_sec.load(Ordering::Acquire);
        if cur_sec != sec
            && self
                .rate_window_sec
                .compare_exchange(cur_sec, sec, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.rate_window_count.store(1, Ordering::Release);
            return true;
        }
        self.rate_window_count.fetch_add(1, Ordering::AcqRel) < max_rate
    }
}
