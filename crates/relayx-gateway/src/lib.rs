//! EMQX-compatible Multi-Protocol Gateways & Modern Transport Suite:
//! - `bridge`: decoupled `GatewayBridge` trait + `BridgeHandle` + `InMemoryBridge`
//! - `udp_guard`: production UDP flood / DoS protection (`UdpPeerGuard`)
//! - `proxy_proto`: HAProxy / AWS NLB / Envoy Proxy Protocol v1 & v2 parser
//! - `quic`: MQTT 3.1.1 / 5.0 over QUIC (0-RTT + replay safety + stream/conn caps via `quinn`)
//! - `mqttsn`: MQTT-SN v1.2 UDP gateway (default `:1884`)
//! - `coap`: RFC 7252 CoAP + RFC 7641 Observe UDP gateway (default `:5683`)
//! - `lwm2m`: OMA LwM2M 1.0/1.1 UDP gateway (default `:5684`)
//! - `stomp`: STOMP 1.2 TCP gateway (default `:61613`)
//! - `jt808`: JT/T 808 Automotive TCP gateway (`0x7E`/`0x7D` framing + BCC, default `:6207`)
//! - `exproto`: ExProto custom binary TCP/UDP gateway with HTTP/JSON & native HTTP/2 `tonic` gRPC adapter (default `:7993`)
//! - `gbt32960`: GB/T 32960.3 national NEV automotive TCP gateway (default `:7329`)
//! - `ocpp`: OCPP 1.6J EV charger WebSocket gateway (default `:33033`)
//! - `nats_gw`: NATS server protocol TCP gateway (default `:4222`)
//! - `psk`: TLS-PSK credential store, RFC 4279 / RFC 8446 binder, and NB-IoT PSK gateway (default `:8884`)
//! - `a2a`: Agent-to-Agent (A2A) agent card registry, discovery, TTL expiry, and `$a2a/` MQTT helpers
//! - `extsub`: External subscriptions manager (`mqtt`/`kafka`/`rabbitmq`/`nats`) with dedup & metrics
//! - `manager`: unified `GatewayManager` registry for EMQX `/api/v5/gateways`
//!
//! The default `full` feature enables `quic`, `exproto`, and `ocpp`. Each can be
//! selected independently. Disabled listeners retain their configuration types
//! and return a protocol error on startup.

pub mod a2a;
pub mod bridge;
pub mod coap;
pub mod exproto;
pub mod extsub;
pub mod gbt32960;
pub mod jt808;
pub mod lwm2m;
pub mod manager;
pub mod mqttsn;
pub mod nats_gw;
pub mod ocpp;
pub mod proxy_proto;
pub mod psk;
pub mod quic;
pub mod stomp;
pub mod udp_guard;

pub use a2a::{
    a2a_card_topic, a2a_inbox_topic, a2a_presence_topic, a2a_rpc_reply_topic,
    a2a_rpc_request_topic, parse_a2a_topic, A2aDiscoveryFilter, A2aMqttAction, A2aRegistry,
    A2aRegistryMetrics, A2aTopicRoute, AgentCard, AgentSkill, A2A_TOPIC_PREFIX,
    DEFAULT_A2A_TTL_SECS,
};
pub use bridge::{
    now_epoch_ms, BridgeHandle, GatewayBridge, GatewayClientInfo, GatewayError, GatewayMessage,
    InMemoryBridge,
};
pub use coap::CoapConfig;
pub use exproto::{
    ExProtoCommand, ExProtoConfig, ExProtoHandlerProtocol, ExProtoHandlerResponse, ExProtoTransport,
};
pub use extsub::{
    map_local_topic, ExtSubIngestResult, ExtSubManager, ExtSubManagerMetrics,
    ExtSubMetricsSnapshot, ExtSubSourceType, ExtSubSpec, ExtSubStatus, ExtSubView,
};
pub use gbt32960::{
    decode_telemetry_payload, AlarmData, DriveMotorData, ExtremumData, Gbt32960Config,
    Gbt32960Telemetry, GbtTimestamp, LocationData, VehicleData,
};
pub use jt808::Jt808Config;
pub use lwm2m::LwM2mConfig;
pub use manager::{
    GatewayInfo, GatewayManager, GatewayStats, GatewayStatsSnapshot, GatewayStatus, GatewayType,
};
pub use mqttsn::MqttSnConfig;
pub use nats_gw::NatsGatewayConfig;
pub use ocpp::{
    build_csms_reply_frame, parse_csms_reply_topic, OcppConfig, MAX_PENDING_CSMS_REPLIES,
    OCPP201_SUBPROTOCOL, OCPP_SUBPROTOCOL,
};
pub use proxy_proto::{parse_proxy_header, read_proxy_header, ParseOutcome, ProxyHeader, ProxyTlv};
pub use psk::{
    build_rfc4279_premaster_secret, compute_psk_challenge_binder, compute_tls13_psk_binder,
    start_psk_gateway, verify_psk_challenge_binder, verify_tls13_psk_binder, PskBinderKind,
    PskEntry, PskEntryView, PskGatewayConfig, PskMetricsSnapshot, PskStore, PSK_BINDER_LEN,
};
pub use quic::QuicConfig;
pub use stomp::StompConfig;
pub use udp_guard::{UdpGuardConfig, UdpGuardSnapshot, UdpPeerGuard};
