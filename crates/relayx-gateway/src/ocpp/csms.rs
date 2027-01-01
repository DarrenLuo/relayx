//! OCPP 1.6J / 2.0.1 CSMS asynchronous reply correlation and subprotocol negotiation.
//!
//! Provides a non-blocking, bounded (`MAX_PENDING_CSMS_REPLIES`) pending-reply tracker so
//! ChargePoint uplink `CALL` frames can wait for an asynchronous MQTT CSMS reply published on
//! `{mountpoint}cp/{cp_id}/dn/reply/{unique_id}` without stalling the WebSocket session loop,
//! falling back to the protocol-appropriate default `CALLRESULT`/`CALLERROR` on timeout.

use super::codec::OcppFrame;
use serde_json::{json, Value};
#[cfg(feature = "ocpp")]
use {
    std::collections::HashMap,
    tokio::time::Instant,
    tokio_tungstenite::tungstenite::handshake::server::{Request, Response},
};

/// Maximum number of concurrent in-flight CSMS reply waiters per ChargePoint connection.
pub const MAX_PENDING_CSMS_REPLIES: usize = 256;

/// Non-blocking bounded tracker for ChargePoint `CALL` frames awaiting MQTT CSMS replies.
#[cfg(feature = "ocpp")]
#[derive(Debug, Default)]
pub(crate) struct PendingCsmsReplies {
    entries: HashMap<String, PendingEntry>,
}

#[cfg(feature = "ocpp")]
#[derive(Debug)]
struct PendingEntry {
    action: String,
    deadline: Instant,
}

#[cfg(feature = "ocpp")]
impl PendingCsmsReplies {
    /// Register a pending uplink `CALL` with an expiration deadline.
    ///
    /// Returns `false` when capacity (`MAX_PENDING_CSMS_REPLIES`) is full or `unique_id` is
    /// already pending so the caller falls back cleanly to a default immediate response.
    pub(crate) fn insert(&mut self, unique_id: String, action: String, deadline: Instant) -> bool {
        if self.entries.len() >= MAX_PENDING_CSMS_REPLIES || self.entries.contains_key(&unique_id) {
            return false;
        }
        self.entries
            .insert(unique_id, PendingEntry { action, deadline });
        true
    }

    /// Remove and return the action for a matching CSMS reply `unique_id`.
    pub(crate) fn resolve(&mut self, unique_id: &str) -> Option<String> {
        self.entries.remove(unique_id).map(|e| e.action)
    }

    /// Return the earliest expiration instant among pending replies, if any.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.entries.values().map(|e| e.deadline).min()
    }

    /// Drain all entries whose deadline has elapsed at or before `now`.
    pub(crate) fn drain_expired(&mut self, now: Instant) -> Vec<(String, String)> {
        let expired_ids: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.deadline <= now)
            .map(|(uid, _)| uid.clone())
            .collect();
        let mut out = Vec::with_capacity(expired_ids.len());
        for uid in expired_ids {
            if let Some(entry) = self.entries.remove(&uid) {
                out.push((uid, entry.action));
            }
        }
        out
    }
}

/// Extract `{unique_id}` if `topic` matches `{mountpoint}cp/{cp_id}/dn/reply/{unique_id}`.
pub fn parse_csms_reply_topic<'a>(
    mountpoint: &str,
    cp_id: &str,
    topic: &'a str,
) -> Option<&'a str> {
    let rest = topic.strip_prefix(mountpoint)?;
    let rest = rest.strip_prefix("cp/")?;
    let rest = rest.strip_prefix(cp_id)?;
    let uid = rest.strip_prefix("/dn/reply/")?;
    (!uid.is_empty() && !uid.contains('/')).then_some(uid)
}

/// Build an OCPP `CALLRESULT` or `CALLERROR` reply frame from an MQTT CSMS reply payload.
///
/// Accepts either:
/// - A raw OCPP JSON array (`[3, uid, {...}]` or `[4, uid, code, desc, {...}]`)
/// - A JSON object with `"error_code"` (emitting `CallError`)
/// - A JSON object with `"payload"` object, or a direct JSON object payload (emitting `CallResult`)
pub fn build_csms_reply_frame(unique_id: String, raw_payload: &[u8]) -> Option<OcppFrame> {
    let val: Value = serde_json::from_slice(raw_payload).ok()?;

    if let Some(arr) = val.as_array() {
        return parse_array_reply(unique_id, arr);
    }

    let obj = val.as_object()?;
    if let Some(code) = obj.get("error_code").and_then(Value::as_str) {
        let desc = obj
            .get("error_description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let details = obj
            .get("error_details")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}));
        return Some(OcppFrame::CallError {
            unique_id,
            error_code: code.to_string(),
            error_description: desc,
            error_details: details,
        });
    }

    let payload = obj
        .get("payload")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or(val);
    Some(OcppFrame::CallResult { unique_id, payload })
}

fn parse_array_reply(unique_id: String, arr: &[Value]) -> Option<OcppFrame> {
    match arr.first().and_then(Value::as_u64)? {
        3 if arr.len() == 3 && arr[2].is_object() => Some(OcppFrame::CallResult {
            unique_id,
            payload: arr[2].clone(),
        }),
        4 if arr.len() == 5 => Some(OcppFrame::CallError {
            unique_id,
            error_code: arr[2].as_str()?.to_string(),
            error_description: arr[3].as_str()?.to_string(),
            error_details: if arr[4].is_object() {
                arr[4].clone()
            } else {
                json!({})
            },
        }),
        _ => None,
    }
}

/// Negotiate the first mutually supported WebSocket subprotocol from `Sec-WebSocket-Protocol`.
///
/// Inserts the negotiated token into `resp` and returns it (or `None` when no match exists).
#[cfg(feature = "ocpp")]
pub(crate) fn negotiate_subprotocol(
    req: &Request,
    resp: &mut Response,
    supported: &[String],
) -> Option<String> {
    for header in req
        .headers()
        .get_all("sec-websocket-protocol")
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        for offered in header.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(matched) = supported.iter().find(|p| p.eq_ignore_ascii_case(offered)) {
                if let Ok(hv) = matched.parse() {
                    resp.headers_mut().insert("sec-websocket-protocol", hv);
                }
                return Some(matched.clone());
            }
        }
    }
    None
}
