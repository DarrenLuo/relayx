//! Lightweight zero-dependency HTTP/1.1 JSON client for probing `/api/v5/status`.

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_HTTP_RESPONSE_BYTES: usize = 256 * 1024;
const BYTES_PER_MIB: f64 = 1_048_576.0;
const KIB_PER_MIB: f64 = 1024.0;

/// Parsed fields extracted from a broker HTTP status endpoint response.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct StatusProbe {
    pub rss_mb: Option<f64>,
    pub broker_ready: Option<bool>,
    pub broker_dropped: Option<u64>,
    pub broker_connections: Option<u64>,
}

/// Parsed HTTP target address, Host header value, and request path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpTarget {
    pub connect_addr: String,
    pub host_header: String,
    pub path: String,
}

/// Parse an `http://host[:port][/path]` URL into connect address, Host header, and request path.
pub(crate) fn parse_http_url(url: &str) -> Result<HttpTarget, String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported status URL scheme (expected http://): {trimmed}"))?;
    if rest.is_empty() {
        return Err("empty status URL host".to_string());
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/api/v5/status".to_string()),
    };
    if authority.is_empty() {
        return Err("missing host in status URL".to_string());
    }
    let connect_addr = if authority.starts_with('[') {
        if authority.contains("]:") {
            authority.to_string()
        } else {
            format!("{authority}:80")
        }
    } else if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    Ok(HttpTarget {
        connect_addr,
        host_header: authority.to_string(),
        path,
    })
}

/// Fetch and parse a JSON payload from an HTTP/1.1 endpoint without external HTTP dependencies.
pub(crate) async fn fetch_status_json(
    url: &str,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let target = parse_http_url(url)?;
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(&target.connect_addr))
        .await
        .map_err(|_| format!("timeout connecting to {}", target.connect_addr))?
        .map_err(|e| format!("connect failed to {}: {e}", target.connect_addr))?;

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        target.path, target.host_header
    );
    tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "timeout writing HTTP status request".to_string())?
        .map_err(|e| format!("HTTP write failed: {e}"))?;

    let raw = read_bounded_response(&mut stream, timeout).await?;
    let (head_bytes, body_bytes) = split_http_response(&raw)?;
    let head = String::from_utf8_lossy(head_bytes);
    validate_http_status_line(&head)?;

    let is_chunked = head.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let payload = if is_chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    serde_json::from_slice(&payload).map_err(|e| format!("invalid JSON from status endpoint: {e}"))
}

async fn read_bounded_response(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return Err("timeout reading HTTP status response".to_string());
        }
        let n = tokio::time::timeout(remain, stream.read(&mut chunk))
            .await
            .map_err(|_| "timeout reading HTTP status response".to_string())?
            .map_err(|e| format!("HTTP read failed: {e}"))?;
        if n == 0 {
            break;
        }
        let allowed = MAX_HTTP_RESPONSE_BYTES.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..n.min(allowed)]);
        if buf.len() >= MAX_HTTP_RESPONSE_BYTES {
            break;
        }
    }
    Ok(buf)
}

fn split_http_response(raw: &[u8]) -> Result<(&[u8], &[u8]), String> {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| (&raw[..pos], &raw[pos + 4..]))
        .ok_or_else(|| "malformed HTTP response: missing header terminator".to_string())
}

fn validate_http_status_line(head: &str) -> Result<(), String> {
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| "empty HTTP status line".to_string())?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("unparseable HTTP status line: {status_line}"))?;
    if (200..300).contains(&code) {
        Ok(())
    } else {
        Err(format!("non-2xx HTTP status from broker: {code}"))
    }
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body.
pub(crate) fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len());
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "invalid chunked encoding: missing size CRLF".to_string())?;
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "invalid UTF-8 in chunk size".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid hex chunk size: {size_hex}"))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if size.checked_add(2).is_none_or(|need| input.len() < need) {
            return Err("truncated chunked HTTP body".to_string());
        }
        if &input[size..size + 2] != b"\r\n" {
            return Err("invalid chunked encoding: missing chunk CRLF".to_string());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

/// Extract RSS memory, readiness, dropped counter, and connection count from status JSON.
pub(crate) fn extract_status_probe(val: &serde_json::Value) -> StatusProbe {
    let rss_mb = extract_rss_mb_from_value(val).filter(|v| v.is_finite() && *v > 0.0);
    let broker_ready = val
        .get("ready")
        .and_then(serde_json::Value::as_bool)
        .or_else(|| {
            val.get("status")
                .and_then(serde_json::Value::as_str)
                .map(|s| matches!(s, "running" | "ready" | "ok"))
        });
    let broker_dropped = first_u64(
        val,
        &["messages_dropped", "messages.dropped", "dropped_msgs"],
    );
    let broker_connections = first_u64(
        val,
        &[
            "connections",
            "connections_active",
            "connections.count",
            "live_connections",
        ],
    );
    StatusProbe {
        rss_mb,
        broker_ready,
        broker_dropped,
        broker_connections,
    }
}

fn extract_rss_mb_from_value(val: &serde_json::Value) -> Option<f64> {
    if let Some(mb) = first_f64(val, &["rss_mb", "memory_rss_mb", "process_rss_mb"]) {
        return Some(mb);
    }
    if let Some(bytes) = first_f64(
        val,
        &[
            "rss_bytes",
            "memory_rss_bytes",
            "process_rss_bytes",
            "memory_used_bytes",
            "memory_used",
        ],
    ) {
        return Some(bytes / BYTES_PER_MIB);
    }
    if let Some(kb) = first_f64(val, &["rss_kb", "vm_rss_kb"]) {
        return Some(kb / KIB_PER_MIB);
    }
    val.get("memory").and_then(extract_nested_memory_mb)
}

fn extract_nested_memory_mb(mem: &serde_json::Value) -> Option<f64> {
    if let Some(mb) = first_f64(mem, &["rss_mb", "used_mb"]) {
        return Some(mb);
    }
    if let Some(bytes) = first_f64(mem, &["rss_bytes", "used_bytes", "used"]) {
        return Some(bytes / BYTES_PER_MIB);
    }
    first_f64(mem, &["rss_kb", "vm_rss_kb"]).map(|kb| kb / KIB_PER_MIB)
}

fn first_f64(val: &serde_json::Value, keys: &[&str]) -> Option<f64> {
    keys.iter()
        .find_map(|k| val.get(*k).and_then(serde_json::Value::as_f64))
}

fn first_u64(val: &serde_json::Value, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|k| val.get(*k).and_then(serde_json::Value::as_u64))
}
