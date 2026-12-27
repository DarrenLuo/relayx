//! Unified `GatewayManager` registry exposing status, live stats, client visibility, and
//! dynamic start/stop lifecycle for EMQX `/api/v5/gateways`.

#[cfg(test)]
mod tests;

use crate::bridge::{now_epoch_ms, BridgeHandle, GatewayBridge, GatewayClientInfo, GatewayError};
use crate::coap::{start_coap_gateway, CoapConfig};
use crate::exproto::{start_exproto_gateway, ExProtoConfig};
use crate::gbt32960::{start_gbt32960_gateway, Gbt32960Config};
use crate::jt808::{start_jt808_gateway, Jt808Config};
use crate::lwm2m::{start_lwm2m_gateway, LwM2mConfig};
use crate::mqttsn::{start_mqttsn_gateway, MqttSnConfig};
use crate::nats_gw::{start_nats_gateway, NatsGatewayConfig};
use crate::ocpp::{start_ocpp_gateway, OcppConfig};
use crate::psk::{start_psk_gateway, PskGatewayConfig, PskStore};
use crate::quic::{start_quic_gateway, QuicConfig};
use crate::stomp::{start_stomp_gateway, StompConfig};
use dashmap::DashMap;
use parking_lot::RwLock;
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Supported protocol gateway identifiers (mirrors EMQX v5 `/api/v5/gateways/{name}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GatewayType {
    /// MQTT over QUIC listener.
    Quic,
    /// MQTT-SN v1.2 UDP gateway.
    MqttSn,
    /// RFC 7252 CoAP + Observe UDP gateway.
    Coap,
    /// STOMP 1.2 TCP gateway.
    Stomp,
    /// JT/T 808 automotive TCP gateway.
    Jt808,
    /// OMA LwM2M 1.0/1.1 UDP gateway.
    LwM2m,
    /// ExProto custom binary TCP/UDP gateway.
    ExProto,
    /// GB/T 32960.3 national NEV automotive TCP gateway.
    Gbt32960,
    /// OCPP 1.6J / 2.0.1 EV charger WebSocket gateway.
    Ocpp,
    /// NATS server protocol TCP gateway.
    Nats,
    /// NB-IoT / constrained-device TLS-PSK TCP gateway.
    Psk,
}

impl GatewayType {
    /// All supported gateway variants in canonical display order.
    pub const ALL: [GatewayType; 11] = [
        GatewayType::Quic,
        GatewayType::MqttSn,
        GatewayType::Coap,
        GatewayType::Stomp,
        GatewayType::Jt808,
        GatewayType::LwM2m,
        GatewayType::ExProto,
        GatewayType::Gbt32960,
        GatewayType::Ocpp,
        GatewayType::Nats,
        GatewayType::Psk,
    ];

    /// Canonical lowercase gateway name used in EMQX `/api/v5/gateways/{name}`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quic => "quic",
            Self::MqttSn => "mqttsn",
            Self::Coap => "coap",
            Self::Stomp => "stomp",
            Self::Jt808 => "jt808",
            Self::LwM2m => "lwm2m",
            Self::ExProto => "exproto",
            Self::Gbt32960 => "gbt32960",
            Self::Ocpp => "ocpp",
            Self::Nats => "nats",
            Self::Psk => "psk",
        }
    }

    /// Parse a gateway identifier or common alias (case-insensitive).
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "quic" | "mqtt-quic" => Some(Self::Quic),
            "mqttsn" | "mqtt-sn" => Some(Self::MqttSn),
            "coap" => Some(Self::Coap),
            "stomp" => Some(Self::Stomp),
            "jt808" | "jt/t808" => Some(Self::Jt808),
            "lwm2m" | "oma-lwm2m" => Some(Self::LwM2m),
            "exproto" => Some(Self::ExProto),
            "gbt32960" | "gb/t32960" => Some(Self::Gbt32960),
            "ocpp" | "ocpp1.6" | "ocpp2.0.1" => Some(Self::Ocpp),
            "nats" => Some(Self::Nats),
            "psk" | "tls-psk" | "nb-iot-psk" => Some(Self::Psk),
            _ => None,
        }
    }
}

/// Lifecycle state of a registered gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GatewayStatus {
    /// Gateway has never been started.
    Unloaded,
    /// Gateway was started and subsequently stopped.
    Stopped,
    /// Gateway listener is actively accepting traffic.
    Running,
}

/// Lock-free atomic metrics tracked per gateway.
#[derive(Debug, Default)]
pub struct GatewayStats {
    /// Currently active client sessions.
    pub connections_active: AtomicU64,
    /// Peak concurrent client sessions observed since startup.
    pub connections_max: AtomicU64,
    /// Cumulative client connections accepted.
    pub connections_total: AtomicU64,
    /// Cumulative inbound protocol messages published to the broker.
    pub messages_in: AtomicU64,
    /// Cumulative outbound messages delivered to gateway clients.
    pub messages_out: AtomicU64,
    /// Cumulative raw inbound bytes received.
    pub bytes_in: AtomicU64,
    /// Cumulative raw outbound bytes transmitted.
    pub bytes_out: AtomicU64,
    /// Cumulative protocol, transport, or rate-limit errors.
    pub errors: AtomicU64,
}

impl GatewayStats {
    /// Record a new active client connection and update peak concurrency.
    #[inline]
    pub fn on_connect(&self) {
        self.connections_total.fetch_add(1, Ordering::Relaxed);
        let cur = self.connections_active.fetch_add(1, Ordering::Relaxed) + 1;
        let mut max = self.connections_max.load(Ordering::Relaxed);
        while cur > max {
            match self.connections_max.compare_exchange_weak(
                max,
                cur,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(v) => max = v,
            }
        }
    }

    /// Record a client disconnect using saturating CAS decrement.
    #[inline]
    pub fn on_disconnect(&self) {
        let mut cur = self.connections_active.load(Ordering::Relaxed);
        while cur > 0 {
            match self.connections_active.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(v) => cur = v,
            }
        }
    }

    /// Capture a point-in-time snapshot of all atomic counters.
    pub fn snapshot(&self) -> GatewayStatsSnapshot {
        GatewayStatsSnapshot {
            connections_active: self.connections_active.load(Ordering::Relaxed),
            connections_max: self.connections_max.load(Ordering::Relaxed),
            connections_total: self.connections_total.load(Ordering::Relaxed),
            messages_in: self.messages_in.load(Ordering::Relaxed),
            messages_out: self.messages_out.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

/// Point-in-time snapshot of a gateway's counters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GatewayStatsSnapshot {
    /// Currently active client sessions.
    pub connections_active: u64,
    /// Peak concurrent client sessions observed.
    pub connections_max: u64,
    /// Cumulative client connections accepted.
    pub connections_total: u64,
    /// Cumulative inbound protocol messages published to the broker.
    pub messages_in: u64,
    /// Cumulative outbound messages delivered to gateway clients.
    pub messages_out: u64,
    /// Cumulative raw inbound bytes received.
    pub bytes_in: u64,
    /// Cumulative raw outbound bytes transmitted.
    pub bytes_out: u64,
    /// Cumulative protocol, transport, or rate-limit errors.
    pub errors: u64,
}

/// Serializable gateway status view mirroring EMQX v5 `GET /api/v5/gateways`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayInfo {
    /// Canonical lowercase gateway name.
    pub name: String,
    /// Current lifecycle state.
    pub status: GatewayStatus,
    /// Bound socket address when running or previously started.
    pub listen_addr: Option<String>,
    /// Epoch millisecond timestamp when the gateway entered `Running`.
    pub started_at: Option<u64>,
    /// Currently active connections.
    pub connections_count: u64,
    /// Peak concurrent connections.
    pub connections_max: u64,
    /// Cumulative accepted connections.
    pub connections_total: u64,
    /// Cumulative inbound messages.
    pub messages_in: u64,
    /// Cumulative outbound messages.
    pub messages_out: u64,
    /// Cumulative inbound bytes.
    pub bytes_in: u64,
    /// Cumulative outbound bytes.
    pub bytes_out: u64,
    /// Cumulative errors.
    pub errors: u64,
}

struct GatewaySlot {
    status: GatewayStatus,
    listen_addr: Option<String>,
    started_at: Option<u64>,
    stats: Arc<GatewayStats>,
    clients: Arc<DashMap<String, GatewayClientInfo>>,
    shutdown_tx: Option<watch::Sender<bool>>,
    task_handle: Option<JoinHandle<()>>,
}

impl GatewaySlot {
    fn new() -> Self {
        Self {
            status: GatewayStatus::Unloaded,
            listen_addr: None,
            started_at: None,
            stats: Arc::new(GatewayStats::default()),
            clients: Arc::new(DashMap::new()),
            shutdown_tx: None,
            task_handle: None,
        }
    }

    fn info(&self, gw_type: GatewayType) -> GatewayInfo {
        let s = self.stats.snapshot();
        GatewayInfo {
            name: gw_type.as_str().to_string(),
            status: self.status,
            listen_addr: self.listen_addr.clone(),
            started_at: self.started_at,
            connections_count: s.connections_active,
            connections_max: s.connections_max,
            connections_total: s.connections_total,
            messages_in: s.messages_in,
            messages_out: s.messages_out,
            bytes_in: s.bytes_in,
            bytes_out: s.bytes_out,
            errors: s.errors,
        }
    }
}

struct StartContext {
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients: Arc<DashMap<String, GatewayClientInfo>>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

/// Unified multi-protocol gateway manager.
///
/// Supports binding to `Broker` via `Weak<dyn GatewayBridge>` (`set_weak_bridge`) so
/// `Broker` can own `Arc<GatewayManager>` with zero circular `Arc` references.
pub struct GatewayManager {
    bridge: RwLock<Option<BridgeHandle>>,
    slots: RwLock<HashMap<GatewayType, GatewaySlot>>,
    psk_store: Arc<PskStore>,
}

impl GatewayManager {
    /// Create a new `GatewayManager` with all 11 protocol slots initialized in `Unloaded` state.
    pub fn new() -> Arc<Self> {
        let mut map = HashMap::new();
        for gw in GatewayType::ALL {
            map.insert(gw, GatewaySlot::new());
        }
        Arc::new(Self {
            bridge: RwLock::new(None),
            slots: RwLock::new(map),
            psk_store: Arc::new(PskStore::new()),
        })
    }

    /// Return the shared [`PskStore`] backing the NB-IoT TLS-PSK gateway (`psk`).
    pub fn psk_store(&self) -> Arc<PskStore> {
        Arc::clone(&self.psk_store)
    }

    /// Create a `GatewayManager` bound strongly to a `GatewayBridge` (useful for standalone tests).
    pub fn with_bridge(bridge: Arc<dyn GatewayBridge>) -> Arc<Self> {
        let mgr = Self::new();
        mgr.set_bridge(bridge);
        mgr
    }

    /// Attach a strong `Arc<dyn GatewayBridge>` (do NOT use if the bridge owns this manager).
    pub fn set_bridge(&self, bridge: Arc<dyn GatewayBridge>) {
        *self.bridge.write() = Some(BridgeHandle::from_arc(bridge));
    }

    /// Attach a weak `Weak<dyn GatewayBridge>` (recommended when `Broker` owns `GatewayManager`).
    pub fn set_weak_bridge(&self, bridge: Weak<dyn GatewayBridge>) {
        *self.bridge.write() = Some(BridgeHandle::from_weak(bridge));
    }

    fn get_bridge_handle(&self) -> Result<BridgeHandle, GatewayError> {
        self.bridge
            .read()
            .clone()
            .ok_or(GatewayError::BridgeUnavailable)
    }

    fn prepare_start(&self, gw: GatewayType) -> Result<StartContext, GatewayError> {
        let bridge = self.get_bridge_handle()?;
        let slots = self.slots.read();
        let slot = slots
            .get(&gw)
            .ok_or_else(|| GatewayError::NotRunning(gw.as_str().to_string()))?;
        if slot.status == GatewayStatus::Running {
            return Err(GatewayError::AlreadyRunning(gw.as_str().to_string()));
        }
        let stats = Arc::clone(&slot.stats);
        let clients = Arc::clone(&slot.clients);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Ok(StartContext {
            bridge,
            stats,
            clients,
            shutdown_tx,
            shutdown_rx,
        })
    }

    fn commit_started(
        &self,
        gw: GatewayType,
        addr: SocketAddr,
        shutdown_tx: watch::Sender<bool>,
        task_handle: JoinHandle<()>,
    ) -> Result<SocketAddr, GatewayError> {
        let mut slots = self.slots.write();
        let slot = slots
            .get_mut(&gw)
            .ok_or_else(|| GatewayError::NotRunning(gw.as_str().to_string()))?;
        if slot.status == GatewayStatus::Running {
            let _ = shutdown_tx.send(true);
            task_handle.abort();
            return Err(GatewayError::AlreadyRunning(gw.as_str().to_string()));
        }
        slot.status = GatewayStatus::Running;
        slot.listen_addr = Some(addr.to_string());
        slot.started_at = Some(now_epoch_ms());
        slot.shutdown_tx = Some(shutdown_tx);
        slot.task_handle = Some(task_handle);
        Ok(addr)
    }

    /// Start the MQTT-over-QUIC listener and return `(local_addr, cert_chain_der)`.
    pub async fn start_quic(
        &self,
        config: QuicConfig,
    ) -> Result<(SocketAddr, Vec<CertificateDer<'static>>), GatewayError> {
        let ctx = self.prepare_start(GatewayType::Quic)?;
        let (addr, certs, handle) =
            start_quic_gateway(config, ctx.bridge, ctx.stats, ctx.clients, ctx.shutdown_rx).await?;
        self.commit_started(GatewayType::Quic, addr, ctx.shutdown_tx, handle)?;
        Ok((addr, certs))
    }

    /// Start the MQTT-SN v1.2 UDP gateway and return the bound `SocketAddr`.
    pub async fn start_mqttsn(&self, config: MqttSnConfig) -> Result<SocketAddr, GatewayError> {
        let ctx = self.prepare_start(GatewayType::MqttSn)?;
        let (addr, handle) =
            start_mqttsn_gateway(config, ctx.bridge, ctx.stats, ctx.clients, ctx.shutdown_rx)
                .await?;
        self.commit_started(GatewayType::MqttSn, addr, ctx.shutdown_tx, handle)
    }

    /// Start the RFC 7252 CoAP UDP gateway and return the bound `SocketAddr`.
    pub async fn start_coap(&self, config: CoapConfig) -> Result<SocketAddr, GatewayError> {
        let ctx = self.prepare_start(GatewayType::Coap)?;
        let (addr, handle) =
            start_coap_gateway(config, ctx.bridge, ctx.stats, ctx.clients, ctx.shutdown_rx).await?;
        self.commit_started(GatewayType::Coap, addr, ctx.shutdown_tx, handle)
    }

    /// Start the STOMP 1.2 TCP gateway and return the bound `SocketAddr`.
    pub async fn start_stomp(&self, config: StompConfig) -> Result<SocketAddr, GatewayError> {
        let ctx = self.prepare_start(GatewayType::Stomp)?;
        let (addr, handle) =
            start_stomp_gateway(config, ctx.bridge, ctx.stats, ctx.clients, ctx.shutdown_rx)
                .await?;
        self.commit_started(GatewayType::Stomp, addr, ctx.shutdown_tx, handle)
    }

    /// Start the JT/T 808 Automotive TCP gateway and return the bound `SocketAddr`.
    pub async fn start_jt808(&self, config: Jt808Config) -> Result<SocketAddr, GatewayError> {
        let ctx = self.prepare_start(GatewayType::Jt808)?;
        let (addr, handle) =
            start_jt808_gateway(config, ctx.bridge, ctx.stats, ctx.clients, ctx.shutdown_rx)
                .await?;
        self.commit_started(GatewayType::Jt808, addr, ctx.shutdown_tx, handle)
    }

    /// Start the OMA LwM2M 1.0/1.1 UDP gateway and return the bound `SocketAddr`.
    pub async fn start_lwm2m(&self, config: LwM2mConfig) -> Result<SocketAddr, GatewayError> {
        let ctx = self.prepare_start(GatewayType::LwM2m)?;
        let (addr, handle) =
            start_lwm2m_gateway(config, ctx.bridge, ctx.stats, ctx.clients, ctx.shutdown_rx)
                .await?;
        self.commit_started(GatewayType::LwM2m, addr, ctx.shutdown_tx, handle)
    }

    /// Start the ExProto custom-protocol TCP/UDP gateway and return the bound `SocketAddr`.
    pub async fn start_exproto(&self, config: ExProtoConfig) -> Result<SocketAddr, GatewayError> {
        let ctx = self.prepare_start(GatewayType::ExProto)?;
        let (addr, handle) =
            start_exproto_gateway(config, ctx.bridge, ctx.stats, ctx.clients, ctx.shutdown_rx)
                .await?;
        self.commit_started(GatewayType::ExProto, addr, ctx.shutdown_tx, handle)
    }

    /// Start the GB/T 32960 national NEV automotive TCP gateway and return the bound `SocketAddr`.
    pub async fn start_gbt32960(&self, config: Gbt32960Config) -> Result<SocketAddr, GatewayError> {
        let ctx = self.prepare_start(GatewayType::Gbt32960)?;
        let (addr, handle) =
            start_gbt32960_gateway(config, ctx.bridge, ctx.stats, ctx.clients, ctx.shutdown_rx)
                .await?;
        self.commit_started(GatewayType::Gbt32960, addr, ctx.shutdown_tx, handle)
    }

    /// Start the OCPP 1.6J / 2.0.1 EV charger WebSocket gateway and return the bound `SocketAddr`.
    pub async fn start_ocpp(&self, config: OcppConfig) -> Result<SocketAddr, GatewayError> {
        let ctx = self.prepare_start(GatewayType::Ocpp)?;
        let (addr, handle) =
            start_ocpp_gateway(config, ctx.bridge, ctx.stats, ctx.clients, ctx.shutdown_rx).await?;
        self.commit_started(GatewayType::Ocpp, addr, ctx.shutdown_tx, handle)
    }

    /// Start the NATS server protocol TCP gateway and return the bound `SocketAddr`.
    pub async fn start_nats(&self, config: NatsGatewayConfig) -> Result<SocketAddr, GatewayError> {
        let ctx = self.prepare_start(GatewayType::Nats)?;
        let (addr, handle) =
            start_nats_gateway(config, ctx.bridge, ctx.stats, ctx.clients, ctx.shutdown_rx).await?;
        self.commit_started(GatewayType::Nats, addr, ctx.shutdown_tx, handle)
    }

    /// Start the NB-IoT TLS-PSK TCP gateway backed by [`Self::psk_store`] and return the bound `SocketAddr`.
    pub async fn start_psk(&self, config: PskGatewayConfig) -> Result<SocketAddr, GatewayError> {
        let ctx = self.prepare_start(GatewayType::Psk)?;
        let (addr, handle) = start_psk_gateway(
            config,
            Arc::clone(&self.psk_store),
            ctx.bridge,
            ctx.stats,
            ctx.clients,
            ctx.shutdown_rx,
        )
        .await?;
        self.commit_started(GatewayType::Psk, addr, ctx.shutdown_tx, handle)
    }

    /// Stop a running gateway by `GatewayType`.
    pub fn stop(&self, gw: GatewayType) -> Result<(), GatewayError> {
        let mut slots = self.slots.write();
        let slot = slots
            .get_mut(&gw)
            .ok_or_else(|| GatewayError::NotRunning(gw.as_str().to_string()))?;
        if slot.status != GatewayStatus::Running {
            return Err(GatewayError::NotRunning(gw.as_str().to_string()));
        }
        if let Some(tx) = slot.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = slot.task_handle.take() {
            drop(handle);
        }
        slot.status = GatewayStatus::Stopped;
        slot.started_at = None;
        Ok(())
    }

    /// Stop a gateway by string name (e.g., `"quic"`, `"mqttsn"`, `"coap"`, `"stomp"`, `"jt808"`).
    pub fn stop_by_name(&self, name: &str) -> Result<(), GatewayError> {
        let gw =
            GatewayType::parse(name).ok_or_else(|| GatewayError::NotRunning(name.to_string()))?;
        self.stop(gw)
    }

    /// Gracefully stop every running gateway.
    pub fn shutdown_all(&self) {
        for gw in GatewayType::ALL {
            let _ = self.stop(gw);
        }
    }

    /// List status & stats of all 11 gateways (`GET /api/v5/gateways`).
    pub fn list_gateways(&self) -> Vec<GatewayInfo> {
        let slots = self.slots.read();
        GatewayType::ALL
            .iter()
            .filter_map(|&gw| slots.get(&gw).map(|s| s.info(gw)))
            .collect()
    }

    /// Fetch status & stats of a single gateway (`GET /api/v5/gateways/{name}`).
    pub fn get_gateway(&self, name: &str) -> Option<GatewayInfo> {
        let gw = GatewayType::parse(name)?;
        let slots = self.slots.read();
        slots.get(&gw).map(|s| s.info(gw))
    }

    /// List connected clients across all gateways, or filtered by a specific gateway name.
    pub fn list_clients(&self, gateway_name: Option<&str>) -> Vec<GatewayClientInfo> {
        let filter_gw = gateway_name.and_then(GatewayType::parse);
        let slots = self.slots.read();
        let mut out = Vec::new();
        for &gw in &GatewayType::ALL {
            if let Some(want) = filter_gw {
                if gw != want {
                    continue;
                }
            }
            if let Some(slot) = slots.get(&gw) {
                for entry in slot.clients.iter() {
                    out.push(entry.value().clone());
                }
            }
        }
        out
    }

    /// Total active connections across all gateways.
    pub fn total_active_connections(&self) -> u64 {
        let slots = self.slots.read();
        slots
            .values()
            .map(|s| s.stats.connections_active.load(Ordering::Relaxed))
            .sum()
    }
}

impl Drop for GatewayManager {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

impl Default for GatewayManager {
    fn default() -> Self {
        let mut map = HashMap::new();
        for gw in GatewayType::ALL {
            map.insert(gw, GatewaySlot::new());
        }
        Self {
            bridge: RwLock::new(None),
            slots: RwLock::new(map),
            psk_store: Arc::new(PskStore::new()),
        }
    }
}
