//! Pure-Rust NATS server protocol wire codec and bidirectional MQTT topic translator.
//!
//! Supports `INFO`, `CONNECT`, `PUB`, `HPUB`, `SUB`, `UNSUB`, `PING`, `PONG`, `MSG`, `HMSG`, `+OK`, `-ERR`
//! with strict bounded line and payload limits to prevent OOM DoS.

use crate::bridge::GatewayError;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde_json::json;

/// Decoded inbound NATS client command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NatsCommand {
    /// `CONNECT <json>\r\n`
    Connect {
        /// Raw JSON options object from the NATS `CONNECT` line.
        options_json: String,
    },
    /// `PUB <subject> [reply-to] <#bytes>\r\n<payload>\r\n`
    Pub {
        /// Target NATS subject.
        subject: String,
        /// Optional reply-to subject for request-reply flows.
        reply_to: Option<String>,
        /// Raw message payload bytes.
        payload: Bytes,
    },
    /// `HPUB <subject> [reply-to] <#hdr_bytes> <#total_bytes>\r\n<headers><payload>\r\n`
    HPub {
        /// Target NATS subject.
        subject: String,
        /// Optional reply-to subject.
        reply_to: Option<String>,
        /// Raw NATS header block bytes (`NATS/1.0\r\n...`).
        headers: Bytes,
        /// Raw message payload bytes following the header block.
        payload: Bytes,
    },
    /// `SUB <subject> [queue group] <sid>\r\n`
    Sub {
        /// Target NATS subject or wildcard pattern.
        subject: String,
        /// Optional queue group name.
        queue_group: Option<String>,
        /// Client-assigned subscription identifier (`sid`).
        sid: String,
    },
    /// `UNSUB <sid> [max_msgs]\r\n`
    Unsub {
        /// Subscription identifier to cancel.
        sid: String,
        /// Optional message count limit before automatic unsubscribe.
        max_msgs: Option<u64>,
    },
    /// `PING\r\n`
    Ping,
    /// `PONG\r\n`
    Pong,
}

/// Result of incremental NATS protocol line/payload decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NatsDecodeStatus {
    /// Complete command decoded and consumed from the buffer.
    Complete(NatsCommand),
    /// More bytes needed before a full command or payload is available.
    Incomplete,
}

/// Validate a NATS subject or subscription pattern and translate it into an MQTT topic/filter.
///
/// Translation rules:
/// - `.` -> `/`
/// - Single-token wildcard `*` -> `+`
/// - Trailing multi-token wildcard `>` -> `#` (rejected if not the final token)
/// - Rejects empty tokens (`..`), whitespace, `\0`, `/`, `+`, `#`.
pub fn nats_subject_to_mqtt_topic(subject: &str) -> Result<String, GatewayError> {
    if subject.is_empty()
        || subject
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'\0' || b == b'/' || b == b'+' || b == b'#')
    {
        return Err(GatewayError::InvalidTopic(format!(
            "invalid NATS subject '{}'",
            subject
        )));
    }

    let tokens: Vec<&str> = subject.split('.').collect();
    let last_idx = tokens.len() - 1;
    let mut out = Vec::with_capacity(tokens.len());

    for (idx, tok) in tokens.iter().enumerate() {
        if tok.is_empty() {
            return Err(GatewayError::InvalidTopic(format!(
                "empty token in NATS subject '{}'",
                subject
            )));
        }
        match *tok {
            "*" => out.push("+"),
            ">" => {
                if idx != last_idx {
                    return Err(GatewayError::InvalidTopic(format!(
                        "wildcard '>' must be final token in '{}'",
                        subject
                    )));
                }
                out.push("#");
            }
            other if other.contains('*') || other.contains('>') => {
                return Err(GatewayError::InvalidTopic(format!(
                    "partial wildcard token '{}' invalid in NATS subject",
                    other
                )));
            }
            literal => out.push(literal),
        }
    }

    Ok(out.join("/"))
}

/// Return `true` if `subject` is a concrete (non-wildcard) NATS publish subject.
pub fn is_concrete_nats_subject(subject: &str) -> bool {
    !subject.contains('*') && !subject.contains('>') && nats_subject_to_mqtt_topic(subject).is_ok()
}

/// Translate an MQTT topic name (`a/b/c`) into a NATS subject (`a.b.c`).
pub fn mqtt_topic_to_nats_subject(topic: &str) -> String {
    topic
        .split('/')
        .map(|seg| match seg {
            "+" => "*",
            "#" => ">",
            other => other,
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Decode one NATS client command from `buf`, enforcing `max_line_bytes` and `max_payload_bytes`.
pub fn decode_command(
    buf: &mut BytesMut,
    max_line_bytes: usize,
    max_payload_bytes: usize,
) -> Result<NatsDecodeStatus, GatewayError> {
    let Some(crlf_pos) = find_crlf(buf) else {
        if buf.len() > max_line_bytes {
            return Err(GatewayError::Protocol(format!(
                "NATS control line exceeds {} bytes",
                max_line_bytes
            )));
        }
        return Ok(NatsDecodeStatus::Incomplete);
    };
    if crlf_pos > max_line_bytes {
        return Err(GatewayError::Protocol(format!(
            "NATS control line exceeds {} bytes",
            max_line_bytes
        )));
    }

    let line = std::str::from_utf8(&buf[..crlf_pos])
        .map_err(|_| GatewayError::Protocol("NATS command line is not valid UTF-8".into()))?
        .to_string();
    let line_end = crlf_pos + 2;

    let trimmed = line.trim_start();
    let mut parts = trimmed.split_whitespace();
    let Some(verb) = parts.next() else {
        buf.advance(line_end);
        return Err(GatewayError::Protocol("empty NATS command line".into()));
    };

    match verb.to_ascii_uppercase().as_str() {
        "PING" => {
            buf.advance(line_end);
            Ok(NatsDecodeStatus::Complete(NatsCommand::Ping))
        }
        "PONG" => {
            buf.advance(line_end);
            Ok(NatsDecodeStatus::Complete(NatsCommand::Pong))
        }
        "CONNECT" => {
            let json_part = trimmed.get(verb.len()..).unwrap_or("").trim().to_string();
            buf.advance(line_end);
            Ok(NatsDecodeStatus::Complete(NatsCommand::Connect {
                options_json: json_part,
            }))
        }
        "PUB" => decode_pub(buf, line_end, parts.collect(), max_payload_bytes),
        "HPUB" => decode_hpub(buf, line_end, parts.collect(), max_payload_bytes),
        "SUB" => {
            let args: Vec<&str> = parts.collect();
            buf.advance(line_end);
            decode_sub(&args)
        }
        "UNSUB" => {
            let args: Vec<&str> = parts.collect();
            buf.advance(line_end);
            decode_unsub(&args)
        }
        other => Err(GatewayError::Protocol(format!(
            "unsupported NATS command '{}'",
            other
        ))),
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn decode_pub(
    buf: &mut BytesMut,
    line_end: usize,
    args: Vec<&str>,
    max_payload_bytes: usize,
) -> Result<NatsDecodeStatus, GatewayError> {
    let (subject, reply_to, len_str) = match args.as_slice() {
        [subj, len] => (*subj, None, *len),
        [subj, reply, len] => (*subj, Some((*reply).to_string()), *len),
        _ => {
            return Err(GatewayError::Protocol(
                "malformed NATS PUB arguments".into(),
            ))
        }
    };
    let payload_len: usize = len_str
        .parse()
        .map_err(|_| GatewayError::Protocol("invalid NATS PUB payload length".into()))?;
    if payload_len > max_payload_bytes {
        return Err(GatewayError::Protocol(format!(
            "NATS PUB payload {} exceeds max {}",
            payload_len, max_payload_bytes
        )));
    }
    let total_needed = line_end
        .checked_add(payload_len)
        .and_then(|v| v.checked_add(2))
        .ok_or_else(|| GatewayError::Protocol("NATS PUB length overflow".into()))?;
    if buf.len() < total_needed {
        return Ok(NatsDecodeStatus::Incomplete);
    }
    if &buf[line_end + payload_len..total_needed] != b"\r\n" {
        return Err(GatewayError::Protocol(
            "NATS PUB payload missing trailing CRLF".into(),
        ));
    }
    let payload = Bytes::copy_from_slice(&buf[line_end..line_end + payload_len]);
    buf.advance(total_needed);
    Ok(NatsDecodeStatus::Complete(NatsCommand::Pub {
        subject: subject.to_string(),
        reply_to,
        payload,
    }))
}

fn decode_hpub(
    buf: &mut BytesMut,
    line_end: usize,
    args: Vec<&str>,
    max_payload_bytes: usize,
) -> Result<NatsDecodeStatus, GatewayError> {
    let (subject, reply_to, hdr_str, total_str) = match args.as_slice() {
        [subj, hdr_len, total_len] => (*subj, None, *hdr_len, *total_len),
        [subj, reply, hdr_len, total_len] => {
            (*subj, Some((*reply).to_string()), *hdr_len, *total_len)
        }
        _ => {
            return Err(GatewayError::Protocol(
                "malformed NATS HPUB arguments".into(),
            ))
        }
    };
    let hdr_len: usize = hdr_str
        .parse()
        .map_err(|_| GatewayError::Protocol("invalid NATS HPUB header length".into()))?;
    let total_len: usize = total_str
        .parse()
        .map_err(|_| GatewayError::Protocol("invalid NATS HPUB total length".into()))?;
    if hdr_len > total_len || total_len > max_payload_bytes {
        return Err(GatewayError::Protocol(format!(
            "NATS HPUB lengths invalid (hdr={}, total={}, max={})",
            hdr_len, total_len, max_payload_bytes
        )));
    }
    let total_needed = line_end
        .checked_add(total_len)
        .and_then(|v| v.checked_add(2))
        .ok_or_else(|| GatewayError::Protocol("NATS HPUB length overflow".into()))?;
    if buf.len() < total_needed {
        return Ok(NatsDecodeStatus::Incomplete);
    }
    if &buf[line_end + total_len..total_needed] != b"\r\n" {
        return Err(GatewayError::Protocol(
            "NATS HPUB body missing trailing CRLF".into(),
        ));
    }
    let headers = Bytes::copy_from_slice(&buf[line_end..line_end + hdr_len]);
    let payload = Bytes::copy_from_slice(&buf[line_end + hdr_len..line_end + total_len]);
    buf.advance(total_needed);
    Ok(NatsDecodeStatus::Complete(NatsCommand::HPub {
        subject: subject.to_string(),
        reply_to,
        headers,
        payload,
    }))
}

fn decode_sub(args: &[&str]) -> Result<NatsDecodeStatus, GatewayError> {
    match args {
        [subj, sid] => Ok(NatsDecodeStatus::Complete(NatsCommand::Sub {
            subject: (*subj).to_string(),
            queue_group: None,
            sid: (*sid).to_string(),
        })),
        // Preserve extra tokens as an invalid queue name so the connection
        // returns the same queue-group error for embedded whitespace.
        [subj, queue @ .., sid] => Ok(NatsDecodeStatus::Complete(NatsCommand::Sub {
            subject: (*subj).to_string(),
            queue_group: Some(queue.join(" ")),
            sid: (*sid).to_string(),
        })),
        _ => Err(GatewayError::Protocol(
            "malformed NATS SUB arguments".into(),
        )),
    }
}

fn decode_unsub(args: &[&str]) -> Result<NatsDecodeStatus, GatewayError> {
    match args {
        [sid] => Ok(NatsDecodeStatus::Complete(NatsCommand::Unsub {
            sid: (*sid).to_string(),
            max_msgs: None,
        })),
        [sid, max] => {
            let max_msgs: u64 = max
                .parse()
                .map_err(|_| GatewayError::Protocol("invalid NATS UNSUB max_msgs".into()))?;
            Ok(NatsDecodeStatus::Complete(NatsCommand::Unsub {
                sid: (*sid).to_string(),
                max_msgs: Some(max_msgs),
            }))
        }
        _ => Err(GatewayError::Protocol(
            "malformed NATS UNSUB arguments".into(),
        )),
    }
}

/// Format the initial NATS server `INFO {...}\r\n` handshake banner.
pub fn encode_info(server_id: &str, max_payload: usize, headers: bool) -> String {
    let payload = json!({
        "server_id": server_id,
        "server_name": server_id,
        "version": env!("CARGO_PKG_VERSION"),
        "proto": 1,
        "headers": headers,
        "max_payload": max_payload,
    });
    format!("INFO {}\r\n", payload)
}

/// Encode a NATS `MSG <subject> <sid> [reply-to] <#bytes>\r\n<payload>\r\n` delivery frame.
pub fn encode_msg(subject: &str, sid: &str, reply_to: Option<&str>, payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(32 + subject.len() + sid.len() + payload.len());
    out.put_slice(b"MSG ");
    out.put_slice(subject.as_bytes());
    out.put_u8(b' ');
    out.put_slice(sid.as_bytes());
    if let Some(reply) = reply_to {
        out.put_u8(b' ');
        out.put_slice(reply.as_bytes());
    }
    out.put_u8(b' ');
    out.put_slice(payload.len().to_string().as_bytes());
    out.put_slice(b"\r\n");
    out.put_slice(payload);
    out.put_slice(b"\r\n");
    out.freeze()
}

/// A queue group becomes one literal MQTT shared subscription level.
pub fn is_valid_queue_group(group: &str) -> bool {
    !group.is_empty()
        && group
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'+' | b'#' | b'/'))
}

/// Validate an optional NATS client name (printable ASCII, at most 128 bytes).
pub fn is_valid_client_name(name: &str) -> bool {
    name.len() <= 128 && is_valid_queue_group(name)
}

fn valid_header(key: &str, value: &str) -> bool {
    !key.is_empty()
        && key.bytes().all(|b| b.is_ascii_graphic() && b != b':')
        && !value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        && u16::try_from(key.len()).is_ok()
        && u16::try_from(value.len()).is_ok()
}

/// Parse a complete NATS header block into ordered MQTT user properties.
pub fn parse_headers(raw: &[u8]) -> Result<Vec<(String, String)>, GatewayError> {
    let invalid = || GatewayError::Protocol("Invalid Headers".into());
    let block = std::str::from_utf8(raw)
        .map_err(|_| invalid())?
        .strip_suffix("\r\n\r\n")
        .ok_or_else(invalid)?;
    let mut lines = block.split("\r\n");
    if lines.next() != Some("NATS/1.0") {
        return Err(invalid());
    }
    lines
        .map(|line| {
            let (key, value) = line.split_once(':').ok_or_else(invalid)?;
            if !valid_header(key, value) {
                return Err(invalid());
            }
            Ok((key.to_owned(), value.trim_matches([' ', '\t']).to_owned()))
        })
        .collect()
}

/// Encode a NATS HMSG with byte counts covering the entire header block.
pub fn encode_hmsg(
    subject: &str,
    sid: &str,
    reply_to: Option<&str>,
    headers: &[(String, String)],
    payload: &[u8],
) -> Bytes {
    let mut block = String::from("NATS/1.0\r\n");
    for (key, value) in headers {
        // MQTT can carry properties that cannot be represented as NATS header lines.
        if valid_header(key, value) {
            block.push_str(key);
            block.push_str(": ");
            block.push_str(value);
            block.push_str("\r\n");
        }
    }
    block.push_str("\r\n");
    let reply = reply_to.map(|r| format!(" {r}")).unwrap_or_default();
    let line = format!(
        "HMSG {subject} {sid}{reply} {} {}\r\n",
        block.len(),
        block.len() + payload.len()
    );
    let mut out = BytesMut::with_capacity(line.len() + block.len() + payload.len() + 2);
    out.put_slice(line.as_bytes());
    out.put_slice(block.as_bytes());
    out.put_slice(payload);
    out.put_slice(b"\r\n");
    out.freeze()
}

/// Encode a NATS `-ERR '<message>'\r\n` protocol error response.
pub fn encode_err(msg: &str) -> String {
    let safe = msg.replace(['\'', '\r', '\n'], " ");
    format!("-ERR '{}'\r\n", safe)
}
