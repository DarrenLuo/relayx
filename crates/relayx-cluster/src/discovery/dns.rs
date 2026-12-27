//! Pure-Rust DNS A/AAAA and RFC 1035 / RFC 2782 DNS SRV wire query & response codec.

use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{lookup_host, UdpSocket};

/// Parsed DNS SRV record (RFC 2782).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrvRecord {
    /// RFC 2782 record priority (lower values are preferred).
    pub priority: u16,
    /// Relative selection weight among equal-priority records.
    pub weight: u16,
    /// Target TCP cluster service port.
    pub port: u16,
    /// Target hostname resolved from the SRV RDATA.
    pub target: String,
}

/// Resolve A / AAAA records for `name:port` via `tokio::net::lookup_host`.
pub async fn resolve_dns_a(name: &str, port: u16) -> Vec<String> {
    let query = if name.contains(':') {
        name.to_string()
    } else {
        format!("{}:{}", name, port)
    };
    let resolved =
        match tokio::time::timeout(Duration::from_secs(3), lookup_host(query.as_str())).await {
            Ok(Ok(addrs)) => addrs.map(|a: SocketAddr| a.to_string()).collect(),
            _ => Vec::new(),
        };
    resolved
}

/// Build an RFC 1035 / RFC 2782 UDP DNS query packet for `QTYPE=SRV (33)`, `QCLASS=IN (1)`.
pub fn build_dns_srv_query(tx_id: u16, name: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&tx_id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label '{}'", label));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0); // Root label terminator
    buf.extend_from_slice(&33u16.to_be_bytes()); // QTYPE = SRV (33)
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    Ok(buf)
}

/// Parse an RFC 1035 / RFC 2782 DNS response packet, extracting all SRV records safely
/// (bounds-checked with pointer-loop guard; zero panics on malformed network packets).
pub fn parse_dns_srv_response(
    packet: &[u8],
    expected_tx_id: u16,
) -> Result<Vec<SrvRecord>, String> {
    if packet.len() < 12 {
        return Err("DNS packet shorter than 12-byte header".into());
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if tx_id != expected_tx_id {
        return Err("DNS transaction ID mismatch".into());
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(format!("DNS server returned RCODE {}", rcode));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next_pos) = read_dns_name(packet, pos, 0)?;
        if next_pos + 4 > packet.len() {
            return Err("truncated DNS question".into());
        }
        pos = next_pos + 4;
    }

    let mut records = Vec::new();
    for _ in 0..ancount {
        let (_, next_pos) = read_dns_name(packet, pos, 0)?;
        if next_pos + 10 > packet.len() {
            return Err("truncated DNS resource record header".into());
        }
        let rtype = u16::from_be_bytes([packet[next_pos], packet[next_pos + 1]]);
        let rdlength = u16::from_be_bytes([packet[next_pos + 8], packet[next_pos + 9]]) as usize;
        let rdata_start = next_pos + 10;
        let rdata_end = rdata_start
            .checked_add(rdlength)
            .ok_or_else(|| "DNS rdlength overflow".to_string())?;
        if rdata_end > packet.len() {
            return Err("truncated DNS rdata".into());
        }

        if rtype == 33 && rdlength >= 7 {
            if let Some(rec) = parse_srv_rdata(packet, rdata_start)? {
                records.push(rec);
            }
        }
        pos = rdata_end;
    }

    records.sort_by_key(|r| (r.priority, std::cmp::Reverse(r.weight)));
    Ok(records)
}

/// Send an asynchronous UDP DNS SRV query to `dns_server` (`ip:port`).
pub async fn query_dns_srv(
    dns_server: &str,
    srv_name: &str,
    timeout: Duration,
) -> io::Result<Vec<SrvRecord>> {
    let tx_id = (now_epoch_ms() & 0xFFFF) as u16;
    let query = build_dns_srv_query(tx_id, srv_name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let bind_addr = if dns_server.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(dns_server).await?;
    sock.send(&query).await?;

    let mut resp = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, sock.recv(&mut resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS SRV query timeout"))??;
    parse_dns_srv_response(&resp[..n], tx_id)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub(super) fn detect_system_nameserver() -> Option<String> {
    let content = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver") {
            let ip = rest.split_whitespace().next()?;
            return if ip.contains(':') {
                Some(format!("[{}]:53", ip))
            } else {
                Some(format!("{}:53", ip))
            };
        }
    }
    None
}

fn parse_srv_rdata(packet: &[u8], rdata_start: usize) -> Result<Option<SrvRecord>, String> {
    let priority = u16::from_be_bytes([packet[rdata_start], packet[rdata_start + 1]]);
    let weight = u16::from_be_bytes([packet[rdata_start + 2], packet[rdata_start + 3]]);
    let port = u16::from_be_bytes([packet[rdata_start + 4], packet[rdata_start + 5]]);
    let (target, _) = read_dns_name(packet, rdata_start + 6, 0)?;
    if target.is_empty() {
        return Ok(None);
    }
    Ok(Some(SrvRecord {
        priority,
        weight,
        port,
        target,
    }))
}

fn read_dns_name(packet: &[u8], start: usize, depth: usize) -> Result<(String, usize), String> {
    if depth > 16 {
        return Err("DNS compression pointer loop detected".into());
    }
    let mut labels = Vec::new();
    let mut pos = start;
    let end_pos;

    loop {
        if pos >= packet.len() {
            return Err("unexpected EOF reading DNS name".into());
        }
        let len = packet[pos];
        if len == 0 {
            end_pos = pos + 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err("truncated DNS compression pointer".into());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            end_pos = pos + 2;
            let (rest, _) = read_dns_name(packet, ptr, depth + 1)?;
            if !rest.is_empty() {
                labels.push(rest);
            }
            break;
        }
        if (len & 0xC0) != 0 {
            return Err("unsupported DNS label type".into());
        }
        let next = pos + 1 + (len as usize);
        if next > packet.len() {
            return Err("truncated DNS label".into());
        }
        let s = std::str::from_utf8(&packet[pos + 1..next])
            .map_err(|_| "invalid UTF-8 in DNS label".to_string())?;
        labels.push(s.to_string());
        pos = next;
    }

    Ok((labels.join("."), end_pos))
}
