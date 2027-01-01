//! OCPP 1.6J / 2.0.1 EV Charger WebSocket Gateway (mirrors EMQX `emqx_gateway_ocpp`).
//!
//! Default WebSocket port: `0.0.0.0:33033`.
//! - Accepts WebSocket upgrades on `/ocpp/{cp_id}` negotiating `ocpp1.6` or `ocpp2.0.1`.
//! - Validates ChargePoint IDs against wildcard/path injection and supports optional HTTP Basic Auth.
//! - Routes ChargePoint `CALL` requests (`BootNotification`, `Heartbeat`, `StatusNotification`,
//!   `Authorize`, `StartTransaction`, `MeterValues`, `StopTransaction`, `TransactionEvent`,
//!   `NotifyEvent`, etc.) to `{mountpoint}cp/{id}/up/{action}`.
//! - Supports optional asynchronous CSMS replies on `{mountpoint}cp/{id}/dn/reply/{unique_id}`
//!   (when `csms_reply_timeout_ms > 0`) with non-blocking timeout fallback to default `CALLRESULT`.
//! - Translates MQTT downlink commands on `{mountpoint}cp/{id}/dn/{action}` into WebSocket `CALL`
//!   frames and routes ChargePoint `CALLRESULT`/`CALLERROR` replies to `{mountpoint}cp/{id}/up/reply`.

pub mod codec;
pub mod csms;
#[cfg(all(test, feature = "ocpp"))]
mod tests;

pub use codec::{
    build_default_call_result, build_default_call_result_for_protocol, decode_ocpp_frame,
    encode_ocpp_frame, extract_charge_point_id, format_utc_rfc3339, is_valid_action_name,
    is_valid_charge_point_id, OcppFrame, MAX_ACTION_LEN, MAX_CP_ID_LEN, OCPP201_SUBPROTOCOL,
    OCPP_SUBPROTOCOL,
};
pub use csms::{build_csms_reply_frame, parse_csms_reply_topic, MAX_PENDING_CSMS_REPLIES};

use crate::bridge::{BridgeHandle, GatewayClientInfo, GatewayError};
use crate::manager::GatewayStats;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[cfg(feature = "ocpp")]
use {
    crate::bridge::{now_epoch_ms, try_acquire_conn_permit, GatewayBridge, GatewayMessage},
    bytes::Bytes,
    codec::{build_downlink_call, parse_basic_auth},
    csms::{negotiate_subprotocol, PendingCsmsReplies},
    futures_util::{SinkExt, StreamExt},
    relayx_proto::QoS,
    serde_json::{json, Value},
    std::sync::atomic::{AtomicUsize, Ordering},
    std::sync::Mutex,
    std::time::Duration,
    tokio::net::{TcpListener, TcpStream},
    tokio::sync::mpsc,
    tokio::time::Instant,
    tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response},
    tokio_tungstenite::tungstenite::http::StatusCode,
    tokio_tungstenite::tungstenite::protocol::WebSocketConfig,
    tokio_tungstenite::tungstenite::Message as WsMessage,
    tokio_tungstenite::WebSocketStream,
};

/// Explicit per-message connection control flow for OCPP WebSocket handlers.
#[cfg(feature = "ocpp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnFlow {
    Continue,
    Close,
}

fn default_subprotocols() -> Vec<String> {
    vec![
        OCPP_SUBPROTOCOL.to_string(),
        OCPP201_SUBPROTOCOL.to_string(),
    ]
}

/// OCPP 1.6J / 2.0.1 EV charger gateway configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OcppConfig {
    /// TCP/WebSocket bind address (default `0.0.0.0:33033`).
    pub listen_addr: String,
    /// MQTT topic prefix (default `"ocpp/"`, producing `ocpp/cp/{id}/up/{action}`).
    pub mountpoint: String,
    /// Primary negotiated WebSocket subprotocol token (default `"ocpp1.6"`).
    pub subprotocol: String,
    /// Ordered list of supported WebSocket subprotocols (default `["ocpp1.6", "ocpp2.0.1"]`).
    #[serde(default = "default_subprotocols")]
    pub subprotocols: Vec<String>,
    /// Optional timeout (ms) waiting for an MQTT CSMS reply on `{mountpoint}cp/{id}/dn/reply/{uid}`.
    /// `0` (default) replies immediately with the protocol default `CALLRESULT`.
    #[serde(default)]
    pub csms_reply_timeout_ms: u64,
    /// Default heartbeat interval advertised in `BootNotification` responses (seconds).
    pub heartbeat_interval_secs: u64,
    /// Idle WebSocket read timeout in seconds.
    pub idle_timeout_secs: u64,
    /// Maximum concurrent ChargePoint connections (`0` = unlimited).
    pub max_connections: usize,
    /// Maximum WebSocket frame/message size in bytes.
    pub max_message_bytes: usize,
    /// Per-ChargePoint downlink MQTT delivery channel capacity.
    pub channel_capacity: usize,
}

impl Default for OcppConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:33033".to_string(),
            mountpoint: "ocpp/".to_string(),
            subprotocol: OCPP_SUBPROTOCOL.to_string(),
            subprotocols: default_subprotocols(),
            csms_reply_timeout_ms: 0,
            heartbeat_interval_secs: 60,
            idle_timeout_secs: 180,
            max_connections: 10_000,
            max_message_bytes: 65_536,
            channel_capacity: 256,
        }
    }
}

#[cfg(feature = "ocpp")]
impl OcppConfig {
    fn supported_subprotocols(&self) -> Vec<String> {
        let mut list = Vec::new();
        if !self.subprotocol.is_empty() {
            list.push(self.subprotocol.clone());
        }
        for proto in &self.subprotocols {
            if !proto.is_empty() && !list.iter().any(|p| p.eq_ignore_ascii_case(proto)) {
                list.push(proto.clone());
            }
        }
        list
    }
}

#[cfg(feature = "ocpp")]
#[derive(Clone)]
struct OcppShared {
    config: OcppConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
}

/// Starting this listener requires the `ocpp` feature.
#[cfg(not(feature = "ocpp"))]
pub async fn start_ocpp_gateway(
    _config: OcppConfig,
    _bridge: BridgeHandle,
    _stats: Arc<GatewayStats>,
    _clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    _shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    Err(GatewayError::Protocol(
        "OCPP gateway requires the `ocpp` feature of `relayx-gateway`".into(),
    ))
}

/// Start the OCPP 1.6J / 2.0.1 WebSocket EV charger gateway.
#[cfg(feature = "ocpp")]
pub async fn start_ocpp_gateway(
    config: OcppConfig,
    bridge: BridgeHandle,
    stats: Arc<GatewayStats>,
    clients_registry: Arc<DashMap<String, GatewayClientInfo>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), GatewayError> {
    let listener = TcpListener::bind(&config.listen_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!("OCPP WebSocket gateway listening on {}", local_addr);

    let shared = OcppShared {
        config,
        bridge,
        stats,
        clients_registry,
    };

    let handle = tokio::spawn(async move {
        let active_conns = Arc::new(AtomicUsize::new(0));
        loop {
            tokio::select! {
                res = listener.accept() => {
                    match res {
                        Ok((stream, peer)) => {
                            let Some(permit) = try_acquire_conn_permit(
                                &active_conns,
                                shared.config.max_connections,
                            ) else {
                                shared.stats.errors.fetch_add(1, Ordering::Relaxed);
                                drop(stream);
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let shared_c = shared.clone();
                            let shut_c = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_ocpp_connection(stream, peer, shared_c, shut_c).await;
                            });
                        }
                        Err(e) => {
                            shared.stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("OCPP accept error: {}", e);
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
        tracing::info!("OCPP gateway stopped ({})", local_addr);
    });

    Ok((local_addr, handle))
}

#[cfg(feature = "ocpp")]
struct HandshakeCapture {
    cp_id: String,
    basic_auth: Option<(String, Vec<u8>)>,
    negotiated_protocol: String,
}

#[cfg(feature = "ocpp")]
async fn accept_ocpp_handshake(
    stream: TcpStream,
    peer: SocketAddr,
    shared: &OcppShared,
    br: &Arc<dyn GatewayBridge>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Option<(WebSocketStream<TcpStream>, HandshakeCapture)> {
    let captured: Arc<Mutex<Option<HandshakeCapture>>> = Arc::new(Mutex::new(None));
    let cap_c = Arc::clone(&captured);
    let br_c = Arc::clone(br);
    let supported = shared.config.supported_subprotocols();
    let default_proto = shared.config.subprotocol.clone();

    let callback = move |req: &Request, mut resp: Response| -> Result<Response, ErrorResponse> {
        let Some(cp_id) = extract_charge_point_id(req.uri().path()) else {
            let mut err = ErrorResponse::new(Some("Invalid OCPP ChargePoint path".to_string()));
            *err.status_mut() = StatusCode::BAD_REQUEST;
            return Err(err);
        };
        let basic_auth = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_basic_auth);
        let user = basic_auth.as_ref().map(|(u, _)| u.as_str());
        let pass = basic_auth.as_ref().map(|(_, p)| p.as_slice());
        if !br_c.authenticate(&cp_id, user, pass, peer) {
            let mut err = ErrorResponse::new(Some("Unauthorized".to_string()));
            *err.status_mut() = StatusCode::UNAUTHORIZED;
            return Err(err);
        }
        let negotiated = negotiate_subprotocol(req, &mut resp, &supported)
            .unwrap_or_else(|| default_proto.clone());
        if let Ok(mut guard) = cap_c.lock() {
            *guard = Some(HandshakeCapture {
                cp_id,
                basic_auth,
                negotiated_protocol: negotiated,
            });
        }
        Ok(resp)
    };

    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(shared.config.max_message_bytes);
    ws_cfg.max_frame_size = Some(shared.config.max_message_bytes);

    let hs_timeout = Duration::from_secs(shared.config.idle_timeout_secs.clamp(1, 30));
    let ws = tokio::select! {
        res = tokio::time::timeout(
            hs_timeout,
            tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_cfg)),
        ) => match res {
            Ok(Ok(ws)) => ws,
            _ => {
                shared.stats.errors.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        },
        _ = shutdown_rx.changed() => return None,
    };

    let capture = captured.lock().ok().and_then(|mut g| g.take())?;
    Some((ws, capture))
}

#[cfg(feature = "ocpp")]
async fn handle_ocpp_connection(
    stream: TcpStream,
    peer: SocketAddr,
    shared: OcppShared,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Ok(br) = shared.bridge.upgrade() else {
        return;
    };
    let Some((ws, capture)) =
        accept_ocpp_handshake(stream, peer, &shared, &br, &mut shutdown_rx).await
    else {
        return;
    };

    let info = GatewayClientInfo {
        client_id: capture.cp_id.clone(),
        protocol: capture.negotiated_protocol.clone(),
        peer_addr: peer,
        username: capture.basic_auth.map(|(u, _)| u),
        keepalive: shared.config.idle_timeout_secs.min(u16::MAX as u64) as u16,
        connected_at_ms: now_epoch_ms(),
    };
    if br.register_client(info.clone()).is_err() {
        return;
    }

    let (tx, rx) = mpsc::channel::<GatewayMessage>(shared.config.channel_capacity);
    let dn_filter = format!("{}cp/{}/dn/#", shared.config.mountpoint, capture.cp_id);
    if br
        .subscribe(&dn_filter, QoS::AtMostOnce, &capture.cp_id, tx)
        .is_err()
    {
        br.unregister_client(&capture.cp_id);
        return;
    }

    shared.clients_registry.insert(capture.cp_id.clone(), info);
    shared.stats.on_connect();

    let mut conn = OcppConnState {
        ws,
        cp_id: capture.cp_id,
        negotiated_protocol: capture.negotiated_protocol,
        config: shared.config,
        br,
        stats: shared.stats,
        pending_replies: PendingCsmsReplies::default(),
    };
    conn.run_session_loop(rx, shutdown_rx).await;

    let _ = conn.br.unsubscribe(&dn_filter, &conn.cp_id);
    shared.clients_registry.remove(&conn.cp_id);
    conn.br.unregister_client(&conn.cp_id);
    conn.stats.on_disconnect();
}

#[cfg(feature = "ocpp")]
struct OcppConnState {
    ws: WebSocketStream<TcpStream>,
    cp_id: String,
    negotiated_protocol: String,
    config: OcppConfig,
    br: Arc<dyn GatewayBridge>,
    stats: Arc<GatewayStats>,
    pending_replies: PendingCsmsReplies,
}

#[cfg(feature = "ocpp")]
async fn wait_next_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

#[cfg(feature = "ocpp")]
impl OcppConnState {
    async fn run_session_loop(
        &mut self,
        mut rx: mpsc::Receiver<GatewayMessage>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let idle_timeout = Duration::from_secs(self.config.idle_timeout_secs.max(1));
        loop {
            let next_deadline = self.pending_replies.next_deadline();
            let flow = tokio::select! {
                msg_res = tokio::time::timeout(idle_timeout, self.ws.next()) => {
                    self.handle_ws_event(msg_res).await
                }
                Some(mqtt_msg) = rx.recv() => {
                    self.handle_mqtt_downlink(&mqtt_msg).await
                }
                () = wait_next_deadline(next_deadline), if next_deadline.is_some() => {
                    self.flush_expired_csms_replies().await
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            self.ws.close(None),
                        )
                        .await;
                        ConnFlow::Close
                    } else {
                        ConnFlow::Continue
                    }
                }
            };
            if flow == ConnFlow::Close {
                break;
            }
        }
    }

    async fn handle_ws_event(
        &mut self,
        msg_res: Result<
            Option<Result<WsMessage, tokio_tungstenite::tungstenite::Error>>,
            tokio::time::error::Elapsed,
        >,
    ) -> ConnFlow {
        match msg_res {
            Ok(Some(Ok(WsMessage::Text(text)))) => {
                self.stats
                    .bytes_in
                    .fetch_add(text.len() as u64, Ordering::Relaxed);
                self.handle_text_message(text.as_str()).await
            }
            Ok(Some(Ok(WsMessage::Ping(p)))) => self.send_ws_msg(WsMessage::Pong(p)).await,
            Ok(Some(Ok(WsMessage::Pong(_)))) => ConnFlow::Continue,
            _ => ConnFlow::Close,
        }
    }

    async fn send_ws_msg(&mut self, msg: WsMessage) -> ConnFlow {
        let timeout = Duration::from_secs(self.config.idle_timeout_secs.max(1));
        if matches!(
            tokio::time::timeout(timeout, self.ws.send(msg)).await,
            Ok(Ok(()))
        ) {
            ConnFlow::Continue
        } else {
            ConnFlow::Close
        }
    }

    async fn handle_text_message(&mut self, text: &str) -> ConnFlow {
        let frame = match decode_ocpp_frame(text) {
            Ok(f) => f,
            Err(e) => {
                self.stats.errors.fetch_add(1, Ordering::Relaxed);
                let err_frame = OcppFrame::CallError {
                    unique_id: "0".to_string(),
                    error_code: "FormationViolation".to_string(),
                    error_description: e.to_string(),
                    error_details: json!({}),
                };
                return self.send_frame(&err_frame).await;
            }
        };

        match frame {
            OcppFrame::Call {
                unique_id,
                action,
                payload,
            } => self.handle_uplink_call(unique_id, action, payload).await,
            OcppFrame::CallResult { unique_id, payload } => {
                let topic = format!("{}cp/{}/up/reply", self.config.mountpoint, self.cp_id);
                let body = json!({
                    "message_type": 3,
                    "unique_id": unique_id,
                    "charge_point_id": self.cp_id,
                    "protocol": self.negotiated_protocol,
                    "payload": payload,
                });
                self.publish_json(&topic, &body);
                ConnFlow::Continue
            }
            OcppFrame::CallError {
                unique_id,
                error_code,
                error_description,
                error_details,
            } => {
                let topic = format!("{}cp/{}/up/reply", self.config.mountpoint, self.cp_id);
                let body = json!({
                    "message_type": 4,
                    "unique_id": unique_id,
                    "charge_point_id": self.cp_id,
                    "protocol": self.negotiated_protocol,
                    "error_code": error_code,
                    "error_description": error_description,
                    "error_details": error_details,
                });
                self.publish_json(&topic, &body);
                ConnFlow::Continue
            }
        }
    }

    async fn handle_uplink_call(
        &mut self,
        unique_id: String,
        action: String,
        payload: Value,
    ) -> ConnFlow {
        let topic = format!("{}cp/{}/up/{}", self.config.mountpoint, self.cp_id, action);
        let body = json!({
            "unique_id": unique_id,
            "action": action,
            "charge_point_id": self.cp_id,
            "protocol": self.negotiated_protocol,
            "payload": payload,
        });
        self.publish_json(&topic, &body);

        if self.config.csms_reply_timeout_ms > 0 {
            let timeout_ms = self.config.csms_reply_timeout_ms.min(300_000);
            if let Some(deadline) = Instant::now().checked_add(Duration::from_millis(timeout_ms)) {
                if self
                    .pending_replies
                    .insert(unique_id.clone(), action.clone(), deadline)
                {
                    return ConnFlow::Continue;
                }
            }
        }

        self.send_default_reply(unique_id, &action).await
    }

    async fn handle_mqtt_downlink(&mut self, msg: &GatewayMessage) -> ConnFlow {
        if let Some(reply_uid) =
            parse_csms_reply_topic(&self.config.mountpoint, &self.cp_id, &msg.topic)
        {
            let Some(action) = self.pending_replies.resolve(reply_uid) else {
                return ConnFlow::Continue;
            };
            let Some(frame) = build_csms_reply_frame(reply_uid.to_string(), &msg.payload) else {
                self.stats.errors.fetch_add(1, Ordering::Relaxed);
                return self
                    .send_default_reply(reply_uid.to_string(), &action)
                    .await;
            };
            let flow = self.send_frame(&frame).await;
            if flow == ConnFlow::Continue {
                self.stats.messages_out.fetch_add(1, Ordering::Relaxed);
            }
            return flow;
        }
        self.send_downlink_call(msg).await
    }

    async fn flush_expired_csms_replies(&mut self) -> ConnFlow {
        let expired = self.pending_replies.drain_expired(Instant::now());
        for (unique_id, action) in expired {
            if self.send_default_reply(unique_id, &action).await == ConnFlow::Close {
                return ConnFlow::Close;
            }
        }
        ConnFlow::Continue
    }

    async fn send_default_reply(&mut self, unique_id: String, action: &str) -> ConnFlow {
        let reply = match build_default_call_result_for_protocol(
            &self.negotiated_protocol,
            action,
            self.config.heartbeat_interval_secs,
        ) {
            Some(res_payload) => OcppFrame::CallResult {
                unique_id,
                payload: res_payload,
            },
            None => OcppFrame::CallError {
                unique_id,
                error_code: "NotImplemented".to_string(),
                error_description: format!("unsupported OCPP action '{}'", action),
                error_details: json!({}),
            },
        };
        self.send_frame(&reply).await
    }

    async fn send_downlink_call(&mut self, msg: &GatewayMessage) -> ConnFlow {
        let Some(frame) = build_downlink_call(msg) else {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            return ConnFlow::Continue;
        };
        let flow = self.send_frame(&frame).await;
        if flow == ConnFlow::Continue {
            self.stats.messages_out.fetch_add(1, Ordering::Relaxed);
        }
        flow
    }

    async fn send_frame(&mut self, frame: &OcppFrame) -> ConnFlow {
        let Ok(text) = encode_ocpp_frame(frame) else {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
            return ConnFlow::Continue;
        };
        let len = text.len() as u64;
        if self.send_ws_msg(WsMessage::Text(text.into())).await == ConnFlow::Close {
            return ConnFlow::Close;
        }
        self.stats.bytes_out.fetch_add(len, Ordering::Relaxed);
        ConnFlow::Continue
    }

    fn publish_json(&self, topic: &str, body: &Value) {
        if self
            .br
            .publish(
                topic,
                Bytes::from(body.to_string().into_bytes()),
                QoS::AtMostOnce,
                false,
                &self.cp_id,
            )
            .is_ok()
        {
            self.stats.messages_in.fetch_add(1, Ordering::Relaxed);
        }
    }
}
