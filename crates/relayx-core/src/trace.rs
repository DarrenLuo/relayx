//! Live Client / Topic / IP Tracing engine mirroring EMQX's `emqx_trace`.
//!
//! Guarded by an `AtomicUsize` active-trace counter so normal packet processing pays
//! a single relaxed atomic load (~0.5ns) and zero allocations when no trace is running.

use crate::cm::now_epoch_ms;
use parking_lot::{Mutex, RwLock};
use relayx_proto::topic_matches;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

const DEFAULT_MAX_TRACE_ENTRIES: usize = 2048;
const MAX_PAYLOAD_PREVIEW_BYTES: usize = 256;

/// Filter dimension used by a live trace session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TraceFilterType {
    /// Match events by exact MQTT `clientid`.
    Clientid,
    /// Match events by MQTT topic filter (supports `+` and `#` wildcards).
    Topic,
    /// Match events by peer IP address string.
    IpAddress,
}

/// Borrowed event payload passed into [`TraceManager::record`].
#[derive(Debug, Clone, Copy)]
pub struct TraceRecord<'a> {
    /// Client identifier associated with the event.
    pub clientid: &'a str,
    /// Optional peer IP address string.
    pub peer_ip: Option<&'a str>,
    /// Optional MQTT topic name or filter.
    pub topic: Option<&'a str>,
    /// Dot-delimited event name (e.g. `packet.publish`, `client.connected`).
    pub event: &'a str,
    /// Optional QoS level (`0`, `1`, `2`).
    pub qos: Option<u8>,
    /// Optional raw payload bytes (truncated previewed on capture).
    pub payload: Option<&'a [u8]>,
    /// Optional human-readable diagnostic detail.
    pub detail: Option<&'a str>,
}

/// Captured event entry stored in a trace session's bounded ring buffer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEvent {
    /// Capture timestamp (Unix epoch ms).
    pub timestamp_ms: u64,
    /// Log severity level (e.g. `"info"`).
    pub level: String,
    /// Event identifier (e.g. `"packet.publish"`).
    pub event: String,
    /// Client identifier.
    pub clientid: String,
    /// Optional peer IP address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_ip: Option<String>,
    /// Optional MQTT topic or filter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// Optional QoS level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qos: Option<u8>,
    /// Optional truncated UTF-8 payload preview.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_preview: Option<String>,
    /// Optional extra detail text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Summary metadata for an active or stopped trace session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceSessionInfo {
    /// Unique trace session name.
    pub name: String,
    /// Dimension matched by this trace.
    pub filter_type: TraceFilterType,
    /// Match pattern or exact target value.
    pub filter_value: String,
    /// Lifecycle status (`"running"` or `"stopped"`).
    pub status: String,
    /// Creation timestamp (Unix epoch ms).
    pub created_at_ms: u64,
    /// Number of currently buffered log events.
    pub log_count: usize,
}

struct TraceSession {
    name: String,
    filter_type: TraceFilterType,
    filter_value: String,
    running: AtomicBool,
    created_at_ms: u64,
    max_entries: usize,
    logs: Mutex<VecDeque<TraceEvent>>,
}

impl TraceSession {
    fn matches(&self, clientid: &str, peer_ip: Option<&str>, topic: Option<&str>) -> bool {
        if !self.running.load(Ordering::Relaxed) {
            return false;
        }
        match self.filter_type {
            TraceFilterType::Clientid => self.filter_value == clientid,
            TraceFilterType::IpAddress => peer_ip.is_some_and(|ip| ip == self.filter_value),
            TraceFilterType::Topic => topic.is_some_and(|t| topic_matches(t, &self.filter_value)),
        }
    }

    fn push(&self, evt: TraceEvent) {
        let mut logs = self.logs.lock();
        if logs.len() >= self.max_entries {
            logs.pop_front();
        }
        logs.push_back(evt);
    }

    fn info(&self) -> TraceSessionInfo {
        let running = self.running.load(Ordering::Relaxed);
        let log_count = self.logs.lock().len();
        TraceSessionInfo {
            name: self.name.clone(),
            filter_type: self.filter_type.clone(),
            filter_value: self.filter_value.clone(),
            status: if running {
                "running".to_string()
            } else {
                "stopped".to_string()
            },
            created_at_ms: self.created_at_ms,
            log_count,
        }
    }
}

/// Live client/topic/IP event trace manager owned by [`crate::Broker`].
pub struct TraceManager {
    active_count: AtomicUsize,
    sessions: RwLock<Vec<Arc<TraceSession>>>,
}

impl Default for TraceManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TraceManager {
    /// Construct an empty trace manager with zero active sessions.
    pub fn new() -> Self {
        Self {
            active_count: AtomicUsize::new(0),
            sessions: RwLock::new(Vec::new()),
        }
    }

    /// Zero-overhead fast-path check (~0.5ns when no trace sessions are running).
    #[inline]
    pub fn is_active(&self) -> bool {
        self.active_count.load(Ordering::Relaxed) > 0
    }

    /// Create and start a new trace session (errors on empty name/filter or duplicate name).
    pub fn start(
        &self,
        name: String,
        filter_type: TraceFilterType,
        filter_value: String,
    ) -> Result<TraceSessionInfo, String> {
        if name.trim().is_empty() {
            return Err("trace name cannot be empty".to_string());
        }
        if filter_value.trim().is_empty() {
            return Err("trace filter value cannot be empty".to_string());
        }

        let mut sessions = self.sessions.write();
        if sessions.iter().any(|s| s.name == name) {
            return Err(format!("trace '{}' already exists", name));
        }
        let session = Arc::new(TraceSession {
            name,
            filter_type,
            filter_value,
            running: AtomicBool::new(true),
            created_at_ms: now_epoch_ms(),
            max_entries: DEFAULT_MAX_TRACE_ENTRIES,
            logs: Mutex::new(VecDeque::with_capacity(64)),
        });
        let info = session.info();
        sessions.push(session);
        self.active_count.fetch_add(1, Ordering::Release);
        Ok(info)
    }

    /// Stop a running trace session (preserves captured logs for inspection).
    pub fn stop(&self, name: &str) -> bool {
        let sessions = self.sessions.read();
        if let Some(sess) = sessions.iter().find(|s| s.name == name) {
            if sess.running.swap(false, Ordering::AcqRel) {
                self.active_count.fetch_sub(1, Ordering::Release);
            }
            true
        } else {
            false
        }
    }

    /// Delete a trace session and discard its captured logs.
    pub fn delete(&self, name: &str) -> bool {
        let mut sessions = self.sessions.write();
        if let Some(pos) = sessions.iter().position(|s| s.name == name) {
            let sess = sessions.remove(pos);
            if sess.running.swap(false, Ordering::AcqRel) {
                self.active_count.fetch_sub(1, Ordering::Release);
            }
            true
        } else {
            false
        }
    }

    /// List metadata for all trace sessions (running and stopped).
    pub fn list(&self) -> Vec<TraceSessionInfo> {
        let sessions = self.sessions.read();
        sessions.iter().map(|s| s.info()).collect()
    }

    /// Fetch captured events for a named trace session.
    pub fn get_log(&self, name: &str) -> Option<Vec<TraceEvent>> {
        let sessions = self.sessions.read();
        sessions
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.logs.lock().iter().cloned().collect())
    }

    /// Record a broker/packet event into any matching active trace sessions.
    #[inline]
    pub fn record(&self, rec: TraceRecord<'_>) {
        if !self.is_active() {
            return;
        }
        self.record_slow(rec);
    }

    #[cold]
    fn record_slow(&self, rec: TraceRecord<'_>) {
        let sessions = self.sessions.read();
        let mut evt: Option<TraceEvent> = None;

        for sess in sessions.iter() {
            if sess.matches(rec.clientid, rec.peer_ip, rec.topic) {
                let e = evt.get_or_insert_with(|| TraceEvent {
                    timestamp_ms: now_epoch_ms(),
                    level: "info".to_string(),
                    event: rec.event.to_string(),
                    clientid: rec.clientid.to_string(),
                    peer_ip: rec.peer_ip.map(str::to_string),
                    topic: rec.topic.map(str::to_string),
                    qos: rec.qos,
                    payload_preview: rec.payload.map(format_payload_preview),
                    detail: rec.detail.map(str::to_string),
                });
                sess.push(e.clone());
            }
        }
    }
}

fn format_payload_preview(data: &[u8]) -> String {
    let slice = if data.len() > MAX_PAYLOAD_PREVIEW_BYTES {
        &data[..MAX_PAYLOAD_PREVIEW_BYTES]
    } else {
        data
    };
    let mut s = String::from_utf8_lossy(slice).into_owned();
    if data.len() > MAX_PAYLOAD_PREVIEW_BYTES {
        s.push_str("...(truncated)");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trace_client_topic_and_ip() {
        let tm = TraceManager::new();
        assert!(!tm.is_active());

        tm.start("t-client".into(), TraceFilterType::Clientid, "dev-1".into())
            .unwrap();
        tm.start(
            "t-topic".into(),
            TraceFilterType::Topic,
            "sensors/+/temp".into(),
        )
        .unwrap();
        tm.start("t-ip".into(), TraceFilterType::IpAddress, "10.0.0.5".into())
            .unwrap();
        assert!(tm.is_active());

        tm.record(TraceRecord {
            clientid: "dev-1",
            peer_ip: Some("10.0.0.5"),
            topic: Some("sensors/room1/temp"),
            event: "packet.publish",
            qos: Some(1),
            payload: Some(b"25.4"),
            detail: None,
        });
        tm.record(TraceRecord {
            clientid: "dev-2",
            peer_ip: Some("10.0.0.9"),
            topic: Some("other/topic"),
            event: "packet.publish",
            qos: Some(0),
            payload: Some(b"ignored"),
            detail: None,
        });

        assert_eq!(tm.get_log("t-client").unwrap().len(), 1);
        assert_eq!(tm.get_log("t-topic").unwrap().len(), 1);
        assert_eq!(tm.get_log("t-ip").unwrap().len(), 1);

        assert!(tm.stop("t-client"));
        tm.record(TraceRecord {
            clientid: "dev-1",
            peer_ip: Some("10.0.0.5"),
            topic: Some("sensors/room2/temp"),
            event: "packet.publish",
            qos: Some(0),
            payload: Some(b"26.0"),
            detail: None,
        });
        assert_eq!(tm.get_log("t-client").unwrap().len(), 1);
        assert_eq!(tm.get_log("t-topic").unwrap().len(), 2);

        assert!(tm.delete("t-client"));
        assert!(tm.delete("t-topic"));
        assert!(tm.delete("t-ip"));
        assert!(!tm.is_active());
    }
}
