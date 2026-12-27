//! Multi-Protocol Gateway management REST handlers (`/api/v5/gateways`, backed by `broker.gateways`).

use crate::api::{api_error, paginated_json, percent_decode, PaginationQuery};
use crate::state::MgmtState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use relayx_gateway::{
    CoapConfig, ExProtoConfig, GatewayInfo, GatewayStatus, GatewayType, Gbt32960Config,
    Jt808Config, LwM2mConfig, MqttSnConfig, NatsGatewayConfig, OcppConfig, PskGatewayConfig,
    QuicConfig, StompConfig,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

fn gateway_protocol_label(name: &str) -> &'static str {
    match name {
        "quic" => "MQTT over QUIC (UDP)",
        "mqttsn" => "MQTT-SN v1.2 (UDP)",
        "coap" => "CoAP RFC 7252 (UDP)",
        "stomp" => "STOMP 1.2 (TCP)",
        "jt808" => "JT/T 808 Automotive (TCP)",
        "lwm2m" => "OMA LwM2M 1.0/1.1 (UDP)",
        "exproto" => "ExProto Custom Binary (TCP/UDP)",
        "gbt32960" => "GB/T 32960 National NEV Automotive (TCP)",
        "ocpp" => "OCPP 1.6J/2.0.1 EV Charger (WebSocket)",
        "nats" => "NATS Server Protocol (TCP)",
        "psk" => "TLS-PSK / NB-IoT Pre-Shared Key (TCP)",
        _ => "Gateway",
    }
}

fn gateway_default_addr(name: &str) -> &'static str {
    match name {
        "quic" => "0.0.0.0:14567",
        "mqttsn" => "0.0.0.0:1884",
        "coap" => "0.0.0.0:5683",
        "stomp" => "0.0.0.0:61613",
        "jt808" => "0.0.0.0:6207",
        "lwm2m" => "0.0.0.0:5684",
        "exproto" => "0.0.0.0:7993",
        "gbt32960" => "0.0.0.0:7329",
        "ocpp" => "0.0.0.0:33033",
        "nats" => "0.0.0.0:4222",
        _ => "-",
    }
}

fn gateway_info_to_json(g: GatewayInfo) -> Value {
    let running = matches!(g.status, GatewayStatus::Running);
    let default_addr = gateway_default_addr(&g.name);
    let status_str = match g.status {
        GatewayStatus::Running => "running",
        GatewayStatus::Stopped | GatewayStatus::Unloaded => "stopped",
    };
    json!({
        "name": g.name,
        "protocol": gateway_protocol_label(&g.name),
        "status": status_str,
        "enable": running,
        "listen_addr": g.listen_addr.unwrap_or_else(|| default_addr.to_string()),
        "started_at": g.started_at,
        "current_connections": g.connections_count,
        "connections_count": g.connections_count,
        "connections_max": g.connections_max,
        "connections_total": g.connections_total,
        "messages_in": g.messages_in,
        "messages_out": g.messages_out,
        "bytes_in": g.bytes_in,
        "bytes_out": g.bytes_out,
        "errors": g.errors,
    })
}

/// List all multi-protocol gateways and their live telemetry (`GET /api/v5/gateways`).
pub async fn list_gateways(
    State(state): State<Arc<MgmtState>>,
    Query(p): Query<PaginationQuery>,
) -> Json<Value> {
    let data: Vec<Value> = state
        .broker
        .gateways
        .list_gateways()
        .into_iter()
        .map(gateway_info_to_json)
        .collect();
    Json(paginated_json(data, p.page, p.limit))
}

/// Fetch status and counters for a single protocol gateway (`GET /api/v5/gateways/{name}`).
pub async fn get_gateway(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    match state.broker.gateways.get_gateway(&name) {
        Some(g) => (StatusCode::OK, Json(gateway_info_to_json(g))),
        None => api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Gateway '{}' not found", name),
        ),
    }
}

/// List connected clients on a specific protocol gateway (`GET /api/v5/gateways/{name}/clients`).
pub async fn list_gateway_clients(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Query(p): Query<PaginationQuery>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    if GatewayType::parse(&name).is_none() {
        return api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Gateway '{}' not found", name),
        );
    }
    let clients = state.broker.gateways.list_clients(Some(&name));
    (
        StatusCode::OK,
        Json(paginated_json(clients, p.page, p.limit)),
    )
}

/// Request body for `PUT /api/v5/gateways/{name}` and `POST /api/v5/gateways/{name}/enable`.
#[derive(Deserialize, Default)]
pub struct UpdateGatewayReq {
    /// Start (`Some(true)`) or stop (`Some(false)`) the gateway.
    pub enable: Option<bool>,
    /// Optional bind address override (`host:port`).
    pub listen_addr: Option<String>,
}

async fn start_gateway_inner(
    state: &MgmtState,
    gw: GatewayType,
    listen_addr: Option<String>,
) -> Result<GatewayInfo, String> {
    let gws = &state.broker.gateways;
    let res = match gw {
        GatewayType::Quic => {
            let mut cfg = QuicConfig::default();
            if let Some(a) = listen_addr {
                cfg.listen_addr = a;
            }
            gws.start_quic(cfg).await.map(|(addr, _)| addr)
        }
        GatewayType::MqttSn => {
            let mut cfg = MqttSnConfig::default();
            if let Some(a) = listen_addr {
                cfg.listen_addr = a;
            }
            gws.start_mqttsn(cfg).await
        }
        GatewayType::Coap => {
            let mut cfg = CoapConfig::default();
            if let Some(a) = listen_addr {
                cfg.listen_addr = a;
            }
            gws.start_coap(cfg).await
        }
        GatewayType::Stomp => {
            let mut cfg = StompConfig::default();
            if let Some(a) = listen_addr {
                cfg.listen_addr = a;
            }
            gws.start_stomp(cfg).await
        }
        GatewayType::Jt808 => {
            let mut cfg = Jt808Config::default();
            if let Some(a) = listen_addr {
                cfg.listen_addr = a;
            }
            gws.start_jt808(cfg).await
        }
        GatewayType::LwM2m => {
            let mut cfg = LwM2mConfig::default();
            if let Some(a) = listen_addr {
                cfg.listen_addr = a;
            }
            gws.start_lwm2m(cfg).await
        }
        GatewayType::ExProto => {
            let mut cfg = ExProtoConfig::default();
            if let Some(a) = listen_addr {
                cfg.listen_addr = a;
            }
            gws.start_exproto(cfg).await
        }
        GatewayType::Gbt32960 => {
            let mut cfg = Gbt32960Config::default();
            if let Some(a) = listen_addr {
                cfg.listen_addr = a;
            }
            gws.start_gbt32960(cfg).await
        }
        GatewayType::Ocpp => {
            let mut cfg = OcppConfig::default();
            if let Some(a) = listen_addr {
                cfg.listen_addr = a;
            }
            gws.start_ocpp(cfg).await
        }
        GatewayType::Nats => {
            let mut cfg = NatsGatewayConfig::default();
            if let Some(a) = listen_addr {
                cfg.listen_addr = a;
            }
            gws.start_nats(cfg).await
        }
        GatewayType::Psk => {
            let mut cfg = PskGatewayConfig::default();
            if let Some(a) = listen_addr {
                cfg.listen_addr = a;
            }
            gws.start_psk(cfg).await
        }
    };
    res.map_err(|e| e.to_string())?;
    gws.get_gateway(gw.as_str())
        .ok_or_else(|| "gateway info unavailable".to_string())
}

/// Enable, disable, or reconfigure a multi-protocol gateway (`PUT /api/v5/gateways/{name}`).
pub async fn update_gateway(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    Json(req): Json<UpdateGatewayReq>,
) -> impl IntoResponse {
    let name = percent_decode(&name);
    let Some(gw) = GatewayType::parse(&name) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Gateway '{}' not found", name),
        );
    };

    match req.enable {
        Some(true) => {
            let _ = state.broker.gateways.stop(gw);
            match start_gateway_inner(&state, gw, req.listen_addr).await {
                Ok(info) => {
                    state.record_audit(
                        "gateway.enable",
                        gw.as_str(),
                        "ok",
                        json!({ "listen_addr": info.listen_addr }),
                    );
                    (StatusCode::OK, Json(gateway_info_to_json(info)))
                }
                Err(msg) => api_error(StatusCode::BAD_REQUEST, "GATEWAY_START_FAILED", msg),
            }
        }
        Some(false) => {
            let _ = state.broker.gateways.stop(gw);
            state.record_audit("gateway.disable", gw.as_str(), "ok", json!({}));
            match state.broker.gateways.get_gateway(gw.as_str()) {
                Some(info) => (StatusCode::OK, Json(gateway_info_to_json(info))),
                None => api_error(StatusCode::NOT_FOUND, "NOT_FOUND", "gateway not found"),
            }
        }
        None => match state.broker.gateways.get_gateway(gw.as_str()) {
            Some(info) => (StatusCode::OK, Json(gateway_info_to_json(info))),
            None => api_error(StatusCode::NOT_FOUND, "NOT_FOUND", "gateway not found"),
        },
    }
}

/// Start a protocol gateway (`POST /api/v5/gateways/{name}/enable`).
pub async fn enable_gateway(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
    maybe_body: Option<Json<UpdateGatewayReq>>,
) -> impl IntoResponse {
    let req = maybe_body.map(|Json(r)| r).unwrap_or_default();
    update_gateway(
        State(state),
        Path(name),
        Json(UpdateGatewayReq {
            enable: Some(true),
            listen_addr: req.listen_addr,
        }),
    )
    .await
}

/// Stop a protocol gateway (`POST /api/v5/gateways/{name}/disable`).
pub async fn disable_gateway(
    State(state): State<Arc<MgmtState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    update_gateway(
        State(state),
        Path(name),
        Json(UpdateGatewayReq {
            enable: Some(false),
            listen_addr: None,
        }),
    )
    .await
}
