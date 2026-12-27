//! HAProxy / AWS NLB / Envoy Proxy Protocol v1 (text) & v2 (binary) parser and encoder.
//!
//! Safely extracts the true client `SocketAddr` from connections arriving through L4 load
//! balancers without mutating or losing any trailing application payload bytes (e.g. MQTT
//! `CONNECT` packets coalesced in the same TCP segment).

#[cfg(test)]
mod tests;

use crate::bridge::GatewayError;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Proxy Protocol v1 text prefix (`"PROXY "`).
pub const V1_PREFIX: &[u8; 6] = b"PROXY ";

/// Maximum length of a valid Proxy Protocol v1 header including `\r\n` (HAProxy spec §2.1).
pub const V1_MAX_LEN: usize = 107;

/// Proxy Protocol v2 12-byte binary signature.
pub const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// Minimum Proxy Protocol v2 header length (12B sig + 1B ver/cmd + 1B fam/proto + 2B len).
pub const V2_MIN_HEADER_LEN: usize = 16;

/// Transport protocol reported in Proxy Protocol headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyTransport {
    /// Unspecified transport protocol (`0x0`).
    Unspec,
    /// Stream-oriented transport such as TCP (`0x1`).
    Stream,
    /// Datagram-oriented transport such as UDP (`0x2`).
    Datagram,
}

/// Optional Proxy Protocol v2 Type-Length-Value extension entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyTlv {
    /// Registered HAProxy v2 TLV type byte (e.g., `0x01` ALPN, `0x02` AUTHORITY).
    pub tlv_type: u8,
    /// Raw TLV value bytes.
    pub value: Bytes,
}

/// Decoded Proxy Protocol v1 or v2 header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyHeader {
    /// Proxy Protocol v1 TCP4 / TCP6 proxied connection.
    V1 {
        /// Original client source socket address.
        src: SocketAddr,
        /// Target proxy destination socket address.
        dst: SocketAddr,
    },
    /// Proxy Protocol v1 `UNKNOWN` (preserve transport peer address).
    V1Unknown,
    /// Proxy Protocol v2 `PROXY` command with IPv4 / IPv6 addresses and optional TLVs.
    V2Proxied {
        /// Original client source socket address.
        src: SocketAddr,
        /// Target proxy destination socket address.
        dst: SocketAddr,
        /// Transport protocol reported in the v2 header.
        transport: ProxyTransport,
        /// Trailing Proxy Protocol v2 TLV extensions.
        tlvs: Vec<ProxyTlv>,
    },
    /// Proxy Protocol v2 `LOCAL` command (health checks / unproxied) or `AF_UNSPEC` / `AF_UNIX`.
    V2Local {
        /// Trailing Proxy Protocol v2 TLV extensions.
        tlvs: Vec<ProxyTlv>,
    },
}

impl ProxyHeader {
    /// Return the effective client `SocketAddr`, falling back to `transport_peer` for
    /// `LOCAL` / `UNKNOWN` proxy headers.
    #[inline]
    pub fn client_addr(&self, transport_peer: SocketAddr) -> SocketAddr {
        match self {
            ProxyHeader::V1 { src, .. } => *src,
            ProxyHeader::V2Proxied { src, .. } => *src,
            ProxyHeader::V1Unknown | ProxyHeader::V2Local { .. } => transport_peer,
        }
    }

    /// Return the destination `SocketAddr` advertised by the proxy, if any.
    #[inline]
    pub fn destination_addr(&self) -> Option<SocketAddr> {
        match self {
            ProxyHeader::V1 { dst, .. } => Some(*dst),
            ProxyHeader::V2Proxied { dst, .. } => Some(*dst),
            ProxyHeader::V1Unknown | ProxyHeader::V2Local { .. } => None,
        }
    }
}

/// Result of attempting to parse a Proxy Protocol header from a streaming buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseOutcome {
    /// Header parsed successfully; second field is the exact number of bytes consumed.
    Complete(ProxyHeader, usize),
    /// More bytes are required before a decision can be made.
    Incomplete,
}

/// Attempt to parse a Proxy Protocol v1 or v2 header from `input`.
///
/// Never panics on malformed or truncated input. Returns `Ok(ParseOutcome::Incomplete)` if
/// the buffer is a valid prefix of a v1 or v2 header that hasn't fully arrived yet.
pub fn parse_proxy_header(input: &[u8]) -> Result<ParseOutcome, GatewayError> {
    if input.is_empty() {
        return Ok(ParseOutcome::Incomplete);
    }

    if input[0] == V2_SIGNATURE[0] {
        let cmp_len = input.len().min(V2_SIGNATURE.len());
        if input[..cmp_len] != V2_SIGNATURE[..cmp_len] {
            return Err(GatewayError::Protocol(
                "invalid proxy protocol v2 signature".into(),
            ));
        }
        if input.len() < V2_MIN_HEADER_LEN {
            return Ok(ParseOutcome::Incomplete);
        }
        return parse_v2(input);
    }

    if input[0] == V1_PREFIX[0] {
        let cmp_len = input.len().min(V1_PREFIX.len());
        if input[..cmp_len] != V1_PREFIX[..cmp_len] {
            return Err(GatewayError::Protocol(
                "invalid proxy protocol v1 prefix".into(),
            ));
        }
        if input.len() < V1_PREFIX.len() {
            return Ok(ParseOutcome::Incomplete);
        }
        return parse_v1(input);
    }

    Err(GatewayError::Protocol(
        "unrecognized proxy protocol header signature".into(),
    ))
}

fn parse_v1(input: &[u8]) -> Result<ParseOutcome, GatewayError> {
    let search_len = input.len().min(V1_MAX_LEN);
    let crlf_pos = (V1_PREFIX.len()..search_len.saturating_sub(1))
        .find(|&i| input[i] == b'\r' && input[i + 1] == b'\n');

    let Some(crlf_idx) = crlf_pos else {
        if input.len() >= V1_MAX_LEN {
            return Err(GatewayError::Protocol(
                "proxy protocol v1 header exceeds 107 bytes without CRLF".into(),
            ));
        }
        return Ok(ParseOutcome::Incomplete);
    };

    let consumed = crlf_idx + 2;
    let line = std::str::from_utf8(&input[..crlf_idx]).map_err(|_| {
        GatewayError::Protocol("proxy protocol v1 header is not valid UTF-8".into())
    })?;

    if line.contains('\r') || line.contains('\n') {
        return Err(GatewayError::Protocol(
            "unexpected CR or LF inside proxy protocol v1 header".into(),
        ));
    }

    let rest = line
        .strip_prefix("PROXY ")
        .ok_or_else(|| GatewayError::Protocol("missing PROXY prefix".into()))?;

    if rest == "UNKNOWN" || rest.starts_with("UNKNOWN ") {
        return Ok(ParseOutcome::Complete(ProxyHeader::V1Unknown, consumed));
    }

    let parts: Vec<&str> = rest.split(' ').collect();
    if parts.len() != 5 {
        return Err(GatewayError::Protocol(format!(
            "proxy protocol v1 expected 5 fields after PROXY, got {}",
            parts.len()
        )));
    }

    let src_port = parse_v1_port(parts[3])?;
    let dst_port = parse_v1_port(parts[4])?;

    match parts[0] {
        "TCP4" => {
            let src_ip: Ipv4Addr = parts[1].parse().map_err(|_| {
                GatewayError::Protocol("invalid IPv4 source address in proxy v1".into())
            })?;
            let dst_ip: Ipv4Addr = parts[2].parse().map_err(|_| {
                GatewayError::Protocol("invalid IPv4 destination address in proxy v1".into())
            })?;
            Ok(ParseOutcome::Complete(
                ProxyHeader::V1 {
                    src: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                    dst: SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
                },
                consumed,
            ))
        }
        "TCP6" => {
            let src_ip: Ipv6Addr = parts[1].parse().map_err(|_| {
                GatewayError::Protocol("invalid IPv6 source address in proxy v1".into())
            })?;
            let dst_ip: Ipv6Addr = parts[2].parse().map_err(|_| {
                GatewayError::Protocol("invalid IPv6 destination address in proxy v1".into())
            })?;
            Ok(ParseOutcome::Complete(
                ProxyHeader::V1 {
                    src: SocketAddr::new(IpAddr::V6(src_ip), src_port),
                    dst: SocketAddr::new(IpAddr::V6(dst_ip), dst_port),
                },
                consumed,
            ))
        }
        other => Err(GatewayError::Protocol(format!(
            "unsupported proxy protocol v1 transport '{}'",
            other
        ))),
    }
}

fn parse_v1_port(s: &str) -> Result<u16, GatewayError> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(GatewayError::Protocol(format!(
            "invalid proxy protocol v1 port '{}'",
            s
        )));
    }
    s.parse::<u16>()
        .map_err(|_| GatewayError::Protocol(format!("proxy protocol v1 port out of range '{}'", s)))
}

fn parse_v2(input: &[u8]) -> Result<ParseOutcome, GatewayError> {
    let ver_cmd = input[12];
    let version = ver_cmd >> 4;
    let command = ver_cmd & 0x0F;
    if version != 0x02 {
        return Err(GatewayError::Protocol(format!(
            "unsupported proxy protocol v2 version {}",
            version
        )));
    }

    let fam_proto = input[13];
    let family = fam_proto >> 4;
    let transport = parse_v2_transport(fam_proto & 0x0F)?;

    let payload_len = u16::from_be_bytes([input[14], input[15]]) as usize;
    let total_len = V2_MIN_HEADER_LEN + payload_len;
    if input.len() < total_len {
        return Ok(ParseOutcome::Incomplete);
    }

    let body = &input[V2_MIN_HEADER_LEN..total_len];
    let header = match command {
        0x0 => ProxyHeader::V2Local {
            tlvs: parse_v2_tlvs(body)?,
        },
        0x1 => parse_v2_proxied_family(family, transport, body)?,
        _ => {
            return Err(GatewayError::Protocol(format!(
                "invalid proxy protocol v2 command 0x{:X}",
                command
            )))
        }
    };
    Ok(ParseOutcome::Complete(header, total_len))
}

fn parse_v2_transport(proto_bits: u8) -> Result<ProxyTransport, GatewayError> {
    match proto_bits {
        0x0 => Ok(ProxyTransport::Unspec),
        0x1 => Ok(ProxyTransport::Stream),
        0x2 => Ok(ProxyTransport::Datagram),
        _ => Err(GatewayError::Protocol(format!(
            "invalid proxy protocol v2 transport 0x{:X}",
            proto_bits
        ))),
    }
}

fn parse_v2_proxied_family(
    family: u8,
    transport: ProxyTransport,
    body: &[u8],
) -> Result<ProxyHeader, GatewayError> {
    match family {
        0x0 => Ok(ProxyHeader::V2Local {
            tlvs: parse_v2_tlvs(body)?,
        }),
        0x1 => parse_v2_inet4(transport, body),
        0x2 => parse_v2_inet6(transport, body),
        0x3 => {
            if body.len() < 216 {
                return Err(GatewayError::Protocol(
                    "proxy protocol v2 AF_UNIX address block truncated".into(),
                ));
            }
            Ok(ProxyHeader::V2Local {
                tlvs: parse_v2_tlvs(&body[216..])?,
            })
        }
        _ => Err(GatewayError::Protocol(format!(
            "invalid proxy protocol v2 address family 0x{:X}",
            family
        ))),
    }
}

fn parse_v2_inet4(transport: ProxyTransport, body: &[u8]) -> Result<ProxyHeader, GatewayError> {
    if body.len() < 12 {
        return Err(GatewayError::Protocol(
            "proxy protocol v2 AF_INET address block truncated".into(),
        ));
    }
    let src_ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
    let dst_ip = Ipv4Addr::new(body[4], body[5], body[6], body[7]);
    let src_port = u16::from_be_bytes([body[8], body[9]]);
    let dst_port = u16::from_be_bytes([body[10], body[11]]);
    Ok(ProxyHeader::V2Proxied {
        src: SocketAddr::new(IpAddr::V4(src_ip), src_port),
        dst: SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
        transport,
        tlvs: parse_v2_tlvs(&body[12..])?,
    })
}

fn parse_v2_inet6(transport: ProxyTransport, body: &[u8]) -> Result<ProxyHeader, GatewayError> {
    if body.len() < 36 {
        return Err(GatewayError::Protocol(
            "proxy protocol v2 AF_INET6 address block truncated".into(),
        ));
    }
    let mut src_octets = [0u8; 16];
    let mut dst_octets = [0u8; 16];
    src_octets.copy_from_slice(&body[0..16]);
    dst_octets.copy_from_slice(&body[16..32]);
    let src_port = u16::from_be_bytes([body[32], body[33]]);
    let dst_port = u16::from_be_bytes([body[34], body[35]]);
    Ok(ProxyHeader::V2Proxied {
        src: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src_octets)), src_port),
        dst: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst_octets)), dst_port),
        transport,
        tlvs: parse_v2_tlvs(&body[36..])?,
    })
}

fn parse_v2_tlvs(mut slice: &[u8]) -> Result<Vec<ProxyTlv>, GatewayError> {
    let mut tlvs = Vec::new();
    while !slice.is_empty() {
        if slice.len() < 3 {
            return Err(GatewayError::Protocol(
                "truncated proxy protocol v2 TLV header".into(),
            ));
        }
        let tlv_type = slice[0];
        let tlv_len = u16::from_be_bytes([slice[1], slice[2]]) as usize;
        if slice.len() < 3 + tlv_len {
            return Err(GatewayError::Protocol(
                "truncated proxy protocol v2 TLV value".into(),
            ));
        }
        let value = Bytes::copy_from_slice(&slice[3..3 + tlv_len]);
        tlvs.push(ProxyTlv { tlv_type, value });
        slice = &slice[3 + tlv_len..];
    }
    Ok(tlvs)
}

/// Read and consume a Proxy Protocol v1/v2 header from an async stream into `read_buf`.
///
/// Any trailing bytes belonging to the inner protocol (e.g. MQTT `CONNECT`) remain
/// untouched inside `read_buf` for the caller to decode next.
pub async fn read_proxy_header<R: AsyncRead + Unpin>(
    stream: &mut R,
    read_buf: &mut BytesMut,
    transport_peer: SocketAddr,
) -> Result<(ProxyHeader, SocketAddr), GatewayError> {
    const MAX_PROXY_BYTES: usize = 65_551;

    loop {
        match parse_proxy_header(read_buf)? {
            ParseOutcome::Complete(header, consumed) => {
                read_buf.advance(consumed);
                let real_addr = header.client_addr(transport_peer);
                return Ok((header, real_addr));
            }
            ParseOutcome::Incomplete => {
                if read_buf.len() >= MAX_PROXY_BYTES {
                    return Err(GatewayError::Protocol(
                        "proxy protocol header exceeds maximum size".into(),
                    ));
                }
                let n = stream.read_buf(read_buf).await?;
                if n == 0 {
                    return Err(GatewayError::Protocol(
                        "EOF before complete proxy protocol header".into(),
                    ));
                }
            }
        }
    }
}

/// Encode a Proxy Protocol v1 header (`TCP4` or `TCP6`).
pub fn encode_v1(src: SocketAddr, dst: SocketAddr) -> Result<Bytes, GatewayError> {
    let line = match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            format!(
                "PROXY TCP4 {} {} {} {}\r\n",
                s.ip(),
                d.ip(),
                s.port(),
                d.port()
            )
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            format!(
                "PROXY TCP6 {} {} {} {}\r\n",
                s.ip(),
                d.ip(),
                s.port(),
                d.port()
            )
        }
        _ => {
            return Err(GatewayError::Protocol(
                "proxy v1 src and dst must share IP address family".into(),
            ))
        }
    };
    Ok(Bytes::from(line.into_bytes()))
}

/// Encode a Proxy Protocol v2 binary header with optional TLVs.
pub fn encode_v2(
    src: Option<SocketAddr>,
    dst: Option<SocketAddr>,
    transport: ProxyTransport,
    tlvs: &[ProxyTlv],
) -> Result<Bytes, GatewayError> {
    let mut payload = BytesMut::new();
    let (ver_cmd, fam_proto) = match (src, dst) {
        (Some(SocketAddr::V4(s)), Some(SocketAddr::V4(d))) => {
            payload.put_slice(&s.ip().octets());
            payload.put_slice(&d.ip().octets());
            payload.put_u16(s.port());
            payload.put_u16(d.port());
            (0x21u8, 0x10u8 | transport_to_bits(transport))
        }
        (Some(SocketAddr::V6(s)), Some(SocketAddr::V6(d))) => {
            payload.put_slice(&s.ip().octets());
            payload.put_slice(&d.ip().octets());
            payload.put_u16(s.port());
            payload.put_u16(d.port());
            (0x21u8, 0x20u8 | transport_to_bits(transport))
        }
        (None, None) => (0x20u8, 0x00u8),
        _ => {
            return Err(GatewayError::Protocol(
                "proxy v2 src and dst must both be present with matching family, or both None"
                    .into(),
            ))
        }
    };

    for tlv in tlvs {
        if tlv.value.len() > u16::MAX as usize {
            return Err(GatewayError::Protocol(
                "proxy v2 TLV exceeds u16::MAX".into(),
            ));
        }
        payload.put_u8(tlv.tlv_type);
        payload.put_u16(tlv.value.len() as u16);
        payload.put_slice(&tlv.value);
    }

    if payload.len() > u16::MAX as usize {
        return Err(GatewayError::Protocol(
            "proxy v2 payload exceeds u16::MAX".into(),
        ));
    }

    let mut out = BytesMut::with_capacity(V2_MIN_HEADER_LEN + payload.len());
    out.put_slice(V2_SIGNATURE);
    out.put_u8(ver_cmd);
    out.put_u8(fam_proto);
    out.put_u16(payload.len() as u16);
    out.put_slice(&payload);
    Ok(out.freeze())
}

#[inline]
fn transport_to_bits(transport: ProxyTransport) -> u8 {
    match transport {
        ProxyTransport::Unspec => 0x0,
        ProxyTransport::Stream => 0x1,
        ProxyTransport::Datagram => 0x2,
    }
}
