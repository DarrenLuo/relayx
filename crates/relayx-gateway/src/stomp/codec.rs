//! STOMP 1.2 binary-safe streaming wire codec (escaping, `content-length`, heartbeat EOLs).

use crate::bridge::GatewayError;
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// Maximum STOMP frame size accepted (default 1 MiB).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;

const MAX_HEADERS: usize = 128;

/// Parsed STOMP 1.2 frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StompFrame {
    /// STOMP command verb (e.g. `"CONNECT"`, `"SEND"`, `"MESSAGE"`).
    pub command: String,
    /// Ordered header `(key, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Optional binary frame body (preceding the NUL frame terminator).
    pub body: Bytes,
}

impl StompFrame {
    /// Construct a new STOMP frame with empty headers and body.
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            headers: Vec::new(),
            body: Bytes::new(),
        }
    }

    /// Append a `(key, value)` header pair to the frame.
    pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }

    /// Attach a binary payload body to the frame.
    pub fn with_body(mut self, body: Bytes) -> Self {
        self.body = body;
        self
    }

    /// Return the first header value matching `name` (per STOMP 1.2 §Repeated Header Entries).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

fn escape_header(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            ':' => out.push_str("\\c"),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out
}

fn unescape_header(s: &str) -> Result<String, GatewayError> {
    if !s.contains('\\') {
        return Ok(s.to_string());
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('r') => out.push('\r'),
                Some('n') => out.push('\n'),
                Some('c') => out.push(':'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    return Err(GatewayError::Protocol(format!(
                        "invalid STOMP header escape \\{}",
                        other
                    )))
                }
                None => {
                    return Err(GatewayError::Protocol(
                        "dangling backslash in STOMP header".into(),
                    ))
                }
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// Encode a STOMP 1.2 frame into wire bytes terminated by `\0`.
pub fn encode_frame(frame: &StompFrame) -> Bytes {
    let skip_escape = frame.command == "CONNECT" || frame.command == "CONNECTED";
    let mut out = BytesMut::with_capacity(64 + frame.body.len());
    out.put_slice(frame.command.as_bytes());
    out.put_u8(b'\n');

    let mut has_content_length = false;
    for (k, v) in &frame.headers {
        if k == "content-length" {
            has_content_length = true;
        }
        if skip_escape {
            out.put_slice(k.as_bytes());
            out.put_u8(b':');
            out.put_slice(v.as_bytes());
        } else {
            out.put_slice(escape_header(k).as_bytes());
            out.put_u8(b':');
            out.put_slice(escape_header(v).as_bytes());
        }
        out.put_u8(b'\n');
    }

    if !frame.body.is_empty() && !has_content_length {
        out.put_slice(b"content-length:");
        out.put_slice(frame.body.len().to_string().as_bytes());
        out.put_u8(b'\n');
    }

    out.put_u8(b'\n');
    out.put_slice(&frame.body);
    out.put_u8(0);
    out.freeze()
}

/// Streaming STOMP 1.2 frame decoder.
/// Returns `Ok(None)` when more bytes are needed. Strips leading heartbeat `\r`/`\n` EOLs.
pub fn decode_frame(
    buf: &mut BytesMut,
    max_frame_size: usize,
) -> Result<Option<StompFrame>, GatewayError> {
    while let Some(&b) = buf.first() {
        if b == b'\n' || b == b'\r' {
            buf.advance(1);
        } else {
            break;
        }
    }
    if buf.is_empty() {
        return Ok(None);
    }

    let Some((hdr_bytes_end, body_start)) = find_header_end(buf) else {
        if buf.len() > max_frame_size {
            return Err(GatewayError::Protocol(
                "STOMP headers exceed maximum frame size".into(),
            ));
        }
        return Ok(None);
    };

    let (command, headers, content_length) =
        parse_header_block(&buf[..hdr_bytes_end], max_frame_size)?;
    let Some((body_end, frame_end)) =
        locate_body_bounds(buf, body_start, content_length, max_frame_size)?
    else {
        return Ok(None);
    };

    let body = Bytes::copy_from_slice(&buf[body_start..body_end]);
    buf.advance(frame_end);
    Ok(Some(StompFrame {
        command,
        headers,
        body,
    }))
}

type ParsedHeaders = (String, Vec<(String, String)>, Option<usize>);

fn parse_header_block(
    hdr_bytes: &[u8],
    max_frame_size: usize,
) -> Result<ParsedHeaders, GatewayError> {
    let header_str = std::str::from_utf8(hdr_bytes)
        .map_err(|_| GatewayError::Protocol("STOMP header section is not valid UTF-8".into()))?;

    let mut lines = header_str.split('\n');
    let raw_cmd = lines
        .next()
        .ok_or_else(|| GatewayError::Protocol("missing STOMP command".into()))?
        .trim_end_matches('\r');
    if raw_cmd.is_empty() {
        return Err(GatewayError::Protocol("empty STOMP command".into()));
    }
    let command = raw_cmd.to_string();
    let skip_unescape = command == "CONNECT" || command == "CONNECTED";

    let mut headers = Vec::new();
    let mut content_length = None;
    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(GatewayError::Protocol(
                "STOMP header count exceeds limit".into(),
            ));
        }
        let (rk, rv) = line
            .split_once(':')
            .ok_or_else(|| GatewayError::Protocol("malformed STOMP header missing ':'".into()))?;
        let (k, v) = if skip_unescape {
            (rk.to_string(), rv.to_string())
        } else {
            (unescape_header(rk)?, unescape_header(rv)?)
        };
        if k == "content-length" && content_length.is_none() {
            let parsed: usize = v.parse().map_err(|_| {
                GatewayError::Protocol(format!("invalid STOMP content-length '{}'", v))
            })?;
            if parsed > max_frame_size {
                return Err(GatewayError::Protocol(
                    "STOMP content-length exceeds maximum frame size".into(),
                ));
            }
            content_length = Some(parsed);
        }
        headers.push((k, v));
    }
    Ok((command, headers, content_length))
}

fn locate_body_bounds(
    buf: &[u8],
    body_start: usize,
    content_length: Option<usize>,
    max_frame_size: usize,
) -> Result<Option<(usize, usize)>, GatewayError> {
    if let Some(cl) = content_length {
        let nul_idx = body_start
            .checked_add(cl)
            .ok_or_else(|| GatewayError::Protocol("STOMP body length overflow".into()))?;
        let total = nul_idx + 1;
        if total > max_frame_size {
            return Err(GatewayError::Protocol(
                "STOMP frame exceeds maximum size".into(),
            ));
        }
        if buf.len() < total {
            return Ok(None);
        }
        if buf[nul_idx] != 0 {
            return Err(GatewayError::Protocol(
                "STOMP frame missing NUL terminator after content-length bytes".into(),
            ));
        }
        return Ok(Some((nul_idx, total)));
    }

    match buf[body_start..].iter().position(|&b| b == 0) {
        Some(rel_nul) => {
            let nul_idx = body_start + rel_nul;
            if nul_idx + 1 > max_frame_size {
                return Err(GatewayError::Protocol(
                    "STOMP frame exceeds maximum size".into(),
                ));
            }
            Ok(Some((nul_idx, nul_idx + 1)))
        }
        None => {
            if buf.len() > max_frame_size {
                return Err(GatewayError::Protocol(
                    "STOMP frame body exceeds maximum size without NUL".into(),
                ));
            }
            Ok(None)
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, i + 2));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, i + 4));
        }
        i += 1;
    }
    None
}
