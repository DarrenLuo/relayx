//! RFC 5424 Syslog formatting (CR/LF & structured-data injection safe) and UDP/TCP
//! transport helpers for [`super::AuditExporter`].

use relayx_storage::StoredAuditEntry;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{lookup_host, TcpStream, UdpSocket};

pub(super) const DEFAULT_SYSLOG_APP_NAME: &str = "relayx";
const IO_TIMEOUT: Duration = Duration::from_secs(3);

/// Format a [`StoredAuditEntry`] as a single-line RFC 5424 Syslog message,
/// escaping structured-data parameter values and stripping CR/LF/control injection bytes.
pub fn format_rfc5424(
    entry: &StoredAuditEntry,
    facility: u8,
    hostname: &str,
    app_name: &str,
) -> String {
    let severity: u8 = if entry.result.eq_ignore_ascii_case("deny")
        || entry.result.eq_ignore_ascii_case("banned")
    {
        4 // Warning
    } else if entry.result.eq_ignore_ascii_case("failure")
        || entry.result.eq_ignore_ascii_case("failed")
        || entry.result.eq_ignore_ascii_case("error")
    {
        3 // Error
    } else {
        6 // Informational
    };
    let pri = (facility.min(23) as u16) * 8 + (severity as u16);
    let ts = format_rfc3339_utc_ms(entry.timestamp_ms);
    let host = sanitize_syslog_token(hostname, 255, "relayx");
    let app = sanitize_syslog_token(app_name, 48, DEFAULT_SYSLOG_APP_NAME);
    let msgid = sanitize_syslog_token(&entry.action, 32, "audit");

    let sd_actor = escape_sd_param(&entry.actor);
    let sd_action = escape_sd_param(&entry.action);
    let sd_resource = escape_sd_param(&entry.resource);
    let sd_result = escape_sd_param(&entry.result);
    let sd_ip = escape_sd_param(entry.source_ip.as_deref().unwrap_or("-"));

    let details_json = serde_json::to_string(&entry.details).unwrap_or_else(|_| "{}".to_string());
    let msg = sanitize_syslog_msg(&format!(
        "actor={} action={} resource={} result={} details={}",
        entry.actor, entry.action, entry.resource, entry.result, details_json
    ));

    format!(
        "<{pri}>1 {ts} {host} {app} - {msgid} [relayx@0 id=\"{}\" actor=\"{sd_actor}\" action=\"{sd_action}\" resource=\"{sd_resource}\" result=\"{sd_result}\" source_ip=\"{sd_ip}\"] {msg}",
        entry.id
    )
}

pub(super) async fn send_syslog_udp(addr: &str, lines: &[String]) -> Result<(), String> {
    let target = resolve_first_addr(addr).await?;
    let bind_addr = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("udp bind failed: {e}"))?;
    tokio::time::timeout(IO_TIMEOUT, async {
        for line in lines {
            sock.send_to(line.as_bytes(), target)
                .await
                .map_err(|e| format!("udp send failed: {e}"))?;
        }
        Ok(())
    })
    .await
    .map_err(|_| "udp batch send timed out".to_string())?
}

pub(super) async fn send_syslog_tcp(
    conn: &mut Option<TcpStream>,
    addr: &str,
    lines: &[String],
) -> Result<(), String> {
    let mut payload = String::new();
    for line in lines {
        payload.push_str(line);
        payload.push('\n');
    }
    for attempt in 0..2 {
        if conn.is_none() {
            let target = resolve_first_addr(addr).await?;
            let stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(target))
                .await
                .map_err(|_| "tcp connect timed out".to_string())?
                .map_err(|e| format!("tcp connect failed: {e}"))?;
            *conn = Some(stream);
        }
        if let Some(stream) = conn.as_mut() {
            match tokio::time::timeout(IO_TIMEOUT, stream.write_all(payload.as_bytes())).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => {
                    *conn = None;
                    if attempt == 1 {
                        return Err(format!("tcp write failed: {e}"));
                    }
                }
                Err(_) => {
                    *conn = None;
                    if attempt == 1 {
                        return Err("tcp write timed out".to_string());
                    }
                }
            }
        }
    }
    Err("tcp syslog delivery failed".to_string())
}

pub(super) fn normalize_opt_host_port(
    val: Option<String>,
    field: &str,
) -> Result<Option<String>, String> {
    let Some(raw) = val else {
        return Ok(None);
    };
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(format!("{field} must not contain control characters"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(format!("{field} must not contain whitespace"));
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(format!("{field} must be formatted as host:port"));
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("{field} contains invalid port '{port_str}'"))?;
    if host.is_empty() || port == 0 {
        return Err(format!(
            "{field} requires a non-empty host and port 1..=65535"
        ));
    }
    Ok(Some(trimmed.to_string()))
}

async fn resolve_first_addr(addr: &str) -> Result<SocketAddr, String> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok(sock);
    }
    let mut iter = tokio::time::timeout(IO_TIMEOUT, lookup_host(addr))
        .await
        .map_err(|_| "dns lookup timed out".to_string())?
        .map_err(|e| format!("dns lookup failed: {e}"))?;
    iter.next()
        .ok_or_else(|| format!("no socket address resolved for '{addr}'"))
}

fn sanitize_syslog_token(raw: &str, max_len: usize, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| c.is_ascii() && (0x21..=0x7E).contains(&(c as u8)))
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn escape_sd_param(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            ']' => out.push_str("\\]"),
            c if (c as u32) < 0x20 || c == '\x7F' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_syslog_msg(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if (c as u32) < 0x20 || c == '\x7F' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn format_rfc3339_utc_ms(epoch_ms: u64) -> String {
    let secs = (epoch_ms / 1_000) as i64;
    let ms = epoch_ms % 1_000;
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}
