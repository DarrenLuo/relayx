//! OCPP 1.6J (Open Charge Point Protocol JSON-over-WebSocket) RPC framing codec.
//!
//! Implements OCPP-J 1.6 §4 RPC envelopes:
//! - `CALL` (`2`): `[2, "<UniqueId>", "<Action>", {<Payload>}]`
//! - `CALLRESULT` (`3`): `[3, "<UniqueId>", {<Payload>}]`
//! - `CALLERROR` (`4`): `[4, "<UniqueId>", "<ErrorCode>", "<ErrorDescription>", {<ErrorDetails>}]`
//!
//! Strictly validates ChargePoint IDs and Action names to prevent MQTT topic/wildcard injection.

use crate::bridge::{GatewayError, GatewayMessage};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use relayx_common::time::now_epoch_secs;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// Standard OCPP 1.6 JSON WebSocket subprotocol token.
pub const OCPP_SUBPROTOCOL: &str = "ocpp1.6";

/// Standard OCPP 2.0.1 JSON WebSocket subprotocol token.
pub const OCPP201_SUBPROTOCOL: &str = "ocpp2.0.1";

/// Maximum permitted ChargePoint identifier length in bytes.
pub const MAX_CP_ID_LEN: usize = 128;

/// Maximum permitted OCPP action name length in bytes.
pub const MAX_ACTION_LEN: usize = 64;

static TX_ID_SEQ: AtomicI64 = AtomicI64::new(1);
static DOWNLINK_UID_SEQ: AtomicU64 = AtomicU64::new(1);

/// OCPP-J 1.6 / 2.0.1 RPC message frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcppFrame {
    /// `[2, unique_id, action, payload]` — RPC request initiated by peer.
    Call {
        /// Unique RPC correlation identifier.
        unique_id: String,
        /// OCPP RPC action name (e.g. `BootNotification`, `TransactionEvent`).
        action: String,
        /// JSON object payload for the action.
        payload: Value,
    },
    /// `[3, unique_id, payload]` — Successful RPC response.
    CallResult {
        /// Unique RPC correlation identifier matching the originating `CALL`.
        unique_id: String,
        /// JSON object response payload.
        payload: Value,
    },
    /// `[4, unique_id, error_code, error_description, error_details]` — Error RPC response.
    CallError {
        /// Unique RPC correlation identifier matching the originating `CALL`.
        unique_id: String,
        /// Standard OCPP error code string (e.g. `NotImplemented`, `FormationViolation`).
        error_code: String,
        /// Human-readable error explanation.
        error_description: String,
        /// Structured JSON object with supplementary error details.
        error_details: Value,
    },
}

/// Validate an OCPP ChargePoint identifier (`cp_id`) before using it in MQTT topics.
///
/// Rejects empty, oversized, wildcard (`+`, `#`), separator (`/`), `..`, NUL, whitespace,
/// and control characters.
pub fn is_valid_charge_point_id(cp_id: &str) -> bool {
    !cp_id.is_empty()
        && cp_id.len() <= MAX_CP_ID_LEN
        && !cp_id.contains("..")
        && !cp_id.chars().any(|c| {
            c == '+' || c == '#' || c == '/' || c == '\0' || c.is_control() || c.is_whitespace()
        })
}

/// Validate an OCPP action name before interpolating it into MQTT topics.
pub fn is_valid_action_name(action: &str) -> bool {
    !action.is_empty()
        && action.len() <= MAX_ACTION_LEN
        && action
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Extract and validate `{cp_id}` from an OCPP WebSocket upgrade URI path (`/ocpp/{cp_id}`).
pub fn extract_charge_point_id(uri_path: &str) -> Option<String> {
    let trimmed = uri_path.trim_end_matches('/');
    let rest = trimmed.strip_prefix("/ocpp/")?;
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    if !is_valid_charge_point_id(rest) {
        return None;
    }
    Some(rest.to_string())
}

/// Decode an OCPP 1.6J JSON text message into a typed [`OcppFrame`].
pub fn decode_ocpp_frame(text: &str) -> Result<OcppFrame, GatewayError> {
    let val: Value = serde_json::from_str(text)
        .map_err(|e| GatewayError::Protocol(format!("invalid OCPP JSON: {}", e)))?;
    let arr = val
        .as_array()
        .ok_or_else(|| GatewayError::Protocol("OCPP frame must be a JSON array".into()))?;
    if arr.len() < 3 {
        return Err(GatewayError::Protocol(
            "OCPP frame array has fewer than 3 elements".into(),
        ));
    }

    let msg_type = arr[0]
        .as_u64()
        .ok_or_else(|| GatewayError::Protocol("OCPP message type must be an integer".into()))?;
    let unique_id = arr[1]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .ok_or_else(|| GatewayError::Protocol("OCPP uniqueId must be a non-empty string".into()))?
        .to_string();

    match msg_type {
        2 => {
            if arr.len() != 4 {
                return Err(GatewayError::Protocol(
                    "OCPP CALL frame must have exactly 4 elements".into(),
                ));
            }
            let action = arr[2]
                .as_str()
                .filter(|s| is_valid_action_name(s))
                .ok_or_else(|| GatewayError::Protocol("invalid OCPP CALL action name".into()))?
                .to_string();
            if !arr[3].is_object() {
                return Err(GatewayError::Protocol(
                    "OCPP CALL payload must be a JSON object".into(),
                ));
            }
            Ok(OcppFrame::Call {
                unique_id,
                action,
                payload: arr[3].clone(),
            })
        }
        3 => {
            if arr.len() != 3 {
                return Err(GatewayError::Protocol(
                    "OCPP CALLRESULT frame must have exactly 3 elements".into(),
                ));
            }
            if !arr[2].is_object() {
                return Err(GatewayError::Protocol(
                    "OCPP CALLRESULT payload must be a JSON object".into(),
                ));
            }
            Ok(OcppFrame::CallResult {
                unique_id,
                payload: arr[2].clone(),
            })
        }
        4 => {
            if arr.len() != 5 {
                return Err(GatewayError::Protocol(
                    "OCPP CALLERROR frame must have exactly 5 elements".into(),
                ));
            }
            let error_code = arr[2]
                .as_str()
                .ok_or_else(|| GatewayError::Protocol("OCPP errorCode must be a string".into()))?
                .to_string();
            let error_description = arr[3]
                .as_str()
                .ok_or_else(|| {
                    GatewayError::Protocol("OCPP errorDescription must be a string".into())
                })?
                .to_string();
            if !arr[4].is_object() {
                return Err(GatewayError::Protocol(
                    "OCPP errorDetails must be a JSON object".into(),
                ));
            }
            Ok(OcppFrame::CallError {
                unique_id,
                error_code,
                error_description,
                error_details: arr[4].clone(),
            })
        }
        other => Err(GatewayError::Protocol(format!(
            "unsupported OCPP message type {}",
            other
        ))),
    }
}

/// Encode an [`OcppFrame`] into its OCPP 1.6J JSON wire string.
pub fn encode_ocpp_frame(frame: &OcppFrame) -> Result<String, GatewayError> {
    let val = match frame {
        OcppFrame::Call {
            unique_id,
            action,
            payload,
        } => json!([2, unique_id, action, payload]),
        OcppFrame::CallResult { unique_id, payload } => json!([3, unique_id, payload]),
        OcppFrame::CallError {
            unique_id,
            error_code,
            error_description,
            error_details,
        } => json!([4, unique_id, error_code, error_description, error_details]),
    };
    serde_json::to_string(&val)
        .map_err(|e| GatewayError::Protocol(format!("OCPP encode failed: {}", e)))
}

/// Build a spec-compliant default OCPP 1.6J / 2.0.1 `CALLRESULT` payload for standard actions.
///
/// Returns `None` for unrecognized actions (caller emits `CALLERROR` `NotImplemented`).
pub fn build_default_call_result(action: &str, heartbeat_interval_secs: u64) -> Option<Value> {
    build_default_call_result_for_protocol(OCPP_SUBPROTOCOL, action, heartbeat_interval_secs)
}

/// Build a protocol-aware default OCPP 1.6J or OCPP 2.0.1 `CALLRESULT` payload.
pub fn build_default_call_result_for_protocol(
    protocol: &str,
    action: &str,
    heartbeat_interval_secs: u64,
) -> Option<Value> {
    let now = format_utc_rfc3339(now_epoch_secs());
    let is_201 = protocol.eq_ignore_ascii_case(OCPP201_SUBPROTOCOL);
    match action {
        "BootNotification" => Some(json!({
            "currentTime": now,
            "interval": heartbeat_interval_secs,
            "status": "Accepted"
        })),
        "Heartbeat" => Some(json!({ "currentTime": now })),
        "StatusNotification"
        | "MeterValues"
        | "TransactionEvent"
        | "NotifyEvent"
        | "NotifyReport"
        | "NotifyMonitoringReport"
        | "LogStatusNotification"
        | "FirmwareStatusNotification"
        | "SecurityEventNotification" => Some(json!({})),
        "Authorize" => {
            if is_201 {
                Some(json!({ "idTokenInfo": { "status": "Accepted" } }))
            } else {
                Some(json!({ "idTagInfo": { "status": "Accepted" } }))
            }
        }
        "StopTransaction" => Some(json!({ "idTagInfo": { "status": "Accepted" } })),
        "StartTransaction" => {
            let tx_id = TX_ID_SEQ.fetch_add(1, Ordering::Relaxed);
            Some(json!({
                "idTagInfo": { "status": "Accepted" },
                "transactionId": tx_id
            }))
        }
        "DataTransfer"
        | "SignCertificate"
        | "RequestStartTransaction"
        | "RequestStopTransaction" => Some(json!({ "status": "Accepted" })),
        _ => None,
    }
}

/// Format Unix epoch seconds as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_rfc3339(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second
    )
}

/// Parse an HTTP `Authorization: Basic <base64>` header into `(username, password)`.
pub(crate) fn parse_basic_auth(header_val: &str) -> Option<(String, Vec<u8>)> {
    let encoded = header_val.strip_prefix("Basic ")?.trim();
    let decoded = BASE64.decode(encoded).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_string(), pass.as_bytes().to_vec()))
}

/// Translate an inbound MQTT downlink message on `{mountpoint}cp/{id}/dn/{action}` into an OCPP `CALL`.
pub(crate) fn build_downlink_call(msg: &GatewayMessage) -> Option<OcppFrame> {
    let parsed: Value = serde_json::from_slice(&msg.payload).unwrap_or_else(|_| json!({}));
    let topic_action = msg.topic.rsplit('/').next().unwrap_or("");
    let action = parsed
        .get("action")
        .and_then(|v| v.as_str())
        .filter(|a| is_valid_action_name(a))
        .or_else(|| is_valid_action_name(topic_action).then_some(topic_action))?;

    let unique_id = parsed
        .get("unique_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("dn-{}", DOWNLINK_UID_SEQ.fetch_add(1, Ordering::Relaxed)));

    let payload = parsed
        .get("payload")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| {
            if parsed.is_object() {
                parsed.clone()
            } else {
                json!({})
            }
        });

    Some(OcppFrame::Call {
        unique_id,
        action: action.to_string(),
        payload,
    })
}
