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

fn heartbeat_len(buf: &[u8]) -> usize {
    buf.iter()
        .take_while(|&&b| matches!(b, b'\r' | b'\n'))
        .count()
}

fn frame_too_large() -> GatewayError {
    GatewayError::Protocol("STOMP frame exceeds maximum size".into())
}

/// Decode one frame, leaving the entire buffer intact on incomplete input.
pub fn decode_frame(
    buf: &mut BytesMut,
    max_frame_size: usize,
) -> Result<Option<StompFrame>, GatewayError> {
    let skip = heartbeat_len(buf);
    let frame = &buf[skip..];
    let Some((hdr_end, body_start)) = find_header_end(frame) else {
        if frame.len() > max_frame_size {
            return Err(frame_too_large());
        }
        return Ok(None);
    };
    let budget = max_frame_size.saturating_sub(body_start);
    let (command, headers, content_length) = parse_header_block(&frame[..hdr_end], budget)?;
    let Some(len) = body_length(&frame[body_start..], content_length, 0, budget)? else {
        if frame.len() > max_frame_size {
            return Err(frame_too_large());
        }
        return Ok(None);
    };
    buf.advance(skip + body_start);
    let body = buf.split_to(len).freeze();
    buf.advance(1);
    Ok(Some(StompFrame {
        command,
        headers,
        body,
    }))
}

enum DecodePhase {
    Headers {
        scan_offset: usize,
    },
    Body {
        command: String,
        headers: Vec<(String, String)>,
        content_length: Option<usize>,
        header_wire_len: usize,
        scan_offset: usize,
    },
}

/// Incremental STOMP decoder. Keep one decoder and receive buffer per connection.
pub struct StompDecoder {
    phase: DecodePhase,
    max_frame_size: usize,
}

impl StompDecoder {
    /// Limit each frame including headers and the terminating NUL.
    pub fn new(max_frame_size: usize) -> Self {
        Self {
            phase: DecodePhase::Headers { scan_offset: 0 },
            max_frame_size,
        }
    }

    /// Consume heartbeats and complete headers even when the body is still pending.
    pub fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<StompFrame>, GatewayError> {
        if let DecodePhase::Headers { scan_offset } = &mut self.phase {
            if *scan_offset == 0 {
                buf.advance(heartbeat_len(buf));
            }
            let Some((end, start)) = find_header_end(&buf[*scan_offset..]) else {
                if buf.len() > self.max_frame_size {
                    return Err(frame_too_large());
                }
                // A CRLF CRLF separator can straddle the next read.
                *scan_offset = buf.len().saturating_sub(3);
                return Ok(None);
            };
            let header_wire_len = *scan_offset + start;
            if header_wire_len >= self.max_frame_size {
                return Err(frame_too_large());
            }
            let (command, headers, content_length) = parse_header_block(
                &buf[..*scan_offset + end],
                self.max_frame_size - header_wire_len,
            )?;
            buf.advance(header_wire_len);
            self.phase = DecodePhase::Body {
                command,
                headers,
                content_length,
                header_wire_len,
                scan_offset: 0,
            };
        }

        let DecodePhase::Body {
            command,
            headers,
            content_length,
            header_wire_len,
            scan_offset,
        } = &mut self.phase
        else {
            unreachable!()
        };
        let Some(len) = body_length(
            buf,
            *content_length,
            *scan_offset,
            self.max_frame_size - *header_wire_len,
        )?
        else {
            if buf.len() >= self.max_frame_size - *header_wire_len {
                return Err(frame_too_large());
            }
            *scan_offset = buf.len();
            return Ok(None);
        };
        let frame = StompFrame {
            command: std::mem::take(command),
            headers: std::mem::take(headers),
            body: buf.split_to(len).freeze(),
        };
        buf.advance(1);
        self.phase = DecodePhase::Headers { scan_offset: 0 };
        Ok(Some(frame))
    }
}

type ParsedHeaders = (String, Vec<(String, String)>, Option<usize>);

fn parse_header_block(hdr_bytes: &[u8], body_budget: usize) -> Result<ParsedHeaders, GatewayError> {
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
            // Leave one byte for the NUL without adding to an untrusted length.
            if parsed >= body_budget {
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

fn body_length(
    buf: &[u8],
    content_length: Option<usize>,
    scan_offset: usize,
    budget: usize,
) -> Result<Option<usize>, GatewayError> {
    if let Some(len) = content_length {
        return match buf.get(len) {
            None => Ok(None),
            Some(0) => Ok(Some(len)),
            Some(_) => Err(GatewayError::Protocol(
                "STOMP frame missing NUL terminator after content-length bytes".into(),
            )),
        };
    }
    let end = buf[scan_offset..]
        .iter()
        .position(|&b| b == 0)
        .map(|n| n + scan_offset);
    if end.is_some_and(|len| len >= budget) {
        return Err(frame_too_large());
    }
    Ok(end)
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
