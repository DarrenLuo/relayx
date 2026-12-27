//! JT/T 808-2013 & 2019 automotive telematics wire codec (`0x7E`/`0x7D` escaping, BCC, BCD).

use crate::bridge::GatewayError;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

/// Frame start/end delimiter byte (`0x7E`).
pub const FRAME_DELIMITER: u8 = 0x7E;
/// Byte-stuffing escape prefix (`0x7D`).
pub const ESCAPE_BYTE: u8 = 0x7D;
/// Maximum allowed raw JT/T 808 wire frame buffer size in bytes.
pub const MAX_FRAME_LEN: usize = 64 * 1024;

/// Common JT/T 808 message IDs.
pub mod msg_id {
    /// Terminal general response (`0x0001`).
    pub const TERMINAL_GENERAL_RESP: u16 = 0x0001;
    /// Terminal heartbeat (`0x0002`).
    pub const TERMINAL_HEARTBEAT: u16 = 0x0002;
    /// Terminal logout (`0x0003`).
    pub const TERMINAL_LOGOUT: u16 = 0x0003;
    /// Terminal registration (`0x0100`).
    pub const TERMINAL_REGISTER: u16 = 0x0100;
    /// Terminal authentication (`0x0102`).
    pub const TERMINAL_AUTH: u16 = 0x0102;
    /// Terminal GNSS location report (`0x0200`).
    pub const LOCATION_REPORT: u16 = 0x0200;

    /// Platform general response (`0x8001`).
    pub const PLATFORM_GENERAL_RESP: u16 = 0x8001;
    /// Platform terminal registration response (`0x8100`).
    pub const TERMINAL_REGISTER_RESP: u16 = 0x8100;
}

/// Decoded JT/T 808 frame (after unescaping and verifying BCC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jt808Frame {
    /// 16-bit JT/T 808 message identifier.
    pub msg_id: u16,
    /// Decoded decimal terminal phone number (12 digits for 2013, 20 digits for 2019).
    pub phone: String,
    /// 16-bit packet sequence number.
    pub seq: u16,
    /// `true` when JT/T 808-2019 header bit `0x4000` is set.
    pub is_v2019: bool,
    /// JT/T 808-2019 protocol version byte (`0` for 2013 frames).
    pub protocol_version: u8,
    /// Optional subpackage metadata `(total_packages, package_index)`.
    pub subpackage: Option<(u16, u16)>,
    /// Unescaped message body bytes.
    pub body: Bytes,
}

/// Parsed `0x0100` Terminal Registration payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationInfo {
    /// Province numeric code.
    pub province_id: u16,
    /// City/county numeric code.
    pub city_id: u16,
    /// 5-byte manufacturer identifier.
    pub manufacturer_id: String,
    /// 20-byte terminal model string.
    pub terminal_model: String,
    /// 7-byte terminal hardware ID.
    pub terminal_id: String,
    /// License plate color code.
    pub plate_color: u8,
    /// Vehicle license plate number.
    pub plate_no: String,
}

/// Parsed `0x0200` Location Information Report payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocationReport {
    /// 32-bit terminal alarm flag bitmask.
    pub alarm_flag: u32,
    /// 32-bit terminal status flag bitmask.
    pub status: u32,
    /// Signed latitude in decimal degrees (negative for South).
    pub latitude: f64,
    /// Signed longitude in decimal degrees (negative for West).
    pub longitude: f64,
    /// Altitude in meters above sea level.
    pub altitude_m: u16,
    /// Vehicle speed in km/h (`0.1 km/h` resolution).
    pub speed_kmh: f64,
    /// Heading angle in degrees (`0..=359`).
    pub direction: u16,
    /// Formatted `YYYY-MM-DD hh:mm:ss` timestamp.
    pub timestamp: String,
    /// Hex-encoded trailing additional location info TLVs.
    pub extra_hex: String,
}

/// Compute JT/T 808 BCC checksum (XOR of all bytes).
#[inline]
pub fn compute_bcc(data: &[u8]) -> u8 {
    data.iter().fold(0u8, |acc, &b| acc ^ b)
}

/// Apply JT/T 808 byte escaping (`0x7D -> 0x7D 0x01`, `0x7E -> 0x7D 0x02`).
pub fn escape_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 8);
    for &b in raw {
        match b {
            ESCAPE_BYTE => {
                out.push(ESCAPE_BYTE);
                out.push(0x01);
            }
            FRAME_DELIMITER => {
                out.push(ESCAPE_BYTE);
                out.push(0x02);
            }
            _ => out.push(b),
        }
    }
    out
}

/// Reverse JT/T 808 byte escaping (`0x7D 0x01 -> 0x7D`, `0x7D 0x02 -> 0x7E`).
pub fn unescape_bytes(escaped: &[u8]) -> Result<Vec<u8>, GatewayError> {
    let mut out = Vec::with_capacity(escaped.len());
    let mut i = 0;
    while i < escaped.len() {
        let b = escaped[i];
        if b == ESCAPE_BYTE {
            if i + 1 >= escaped.len() {
                return Err(GatewayError::Protocol(
                    "JT808 dangling 0x7D escape byte".into(),
                ));
            }
            match escaped[i + 1] {
                0x01 => out.push(ESCAPE_BYTE),
                0x02 => out.push(FRAME_DELIMITER),
                other => {
                    return Err(GatewayError::Protocol(format!(
                        "JT808 invalid escape sequence 0x7D 0x{:02X}",
                        other
                    )))
                }
            }
            i += 2;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Ok(out)
}

/// Decode BCD-encoded bytes (e.g. phone number or timestamp) into decimal ASCII digits.
pub fn decode_bcd(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi = (b >> 4) & 0x0F;
        let lo = b & 0x0F;
        out.push(char::from_digit(hi as u32, 16).unwrap_or('0'));
        out.push(char::from_digit(lo as u32, 16).unwrap_or('0'));
    }
    out
}

/// Encode an ASCII digit string into fixed-length BCD bytes (left-padded with zeros).
pub fn encode_bcd(digits: &str, byte_len: usize) -> Vec<u8> {
    let target_chars = byte_len * 2;
    let clean: Vec<u8> = digits
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect();

    let mut padded = vec![0u8; target_chars];
    let take_len = clean.len().min(target_chars);
    let src_start = clean.len().saturating_sub(target_chars);
    let dst_start = target_chars - take_len;
    padded[dst_start..].copy_from_slice(&clean[src_start..]);

    let mut out = Vec::with_capacity(byte_len);
    for chunk in padded.as_chunks::<2>().0 {
        out.push((chunk[0] << 4) | (chunk[1] & 0x0F));
    }
    out
}

/// Encode a `Jt808Frame` into a wire-ready `0x7E ... 0x7E` escaped packet with BCC checksum.
pub fn encode_frame(frame: &Jt808Frame) -> Result<Bytes, GatewayError> {
    if frame.body.len() > 0x03FF {
        return Err(GatewayError::Protocol(
            "JT808 body exceeds 1023-byte single-packet limit".into(),
        ));
    }
    let mut props: u16 = (frame.body.len() as u16) & 0x03FF;
    if frame.subpackage.is_some() {
        props |= 0x2000;
    }
    if frame.is_v2019 {
        props |= 0x4000;
    }

    let mut raw = BytesMut::with_capacity(24 + frame.body.len());
    raw.put_u16(frame.msg_id);
    raw.put_u16(props);
    if frame.is_v2019 {
        raw.put_u8(frame.protocol_version);
        raw.put_slice(&encode_bcd(&frame.phone, 10));
    } else {
        raw.put_slice(&encode_bcd(&frame.phone, 6));
    }
    raw.put_u16(frame.seq);
    if let Some((total, idx)) = frame.subpackage {
        raw.put_u16(total);
        raw.put_u16(idx);
    }
    raw.put_slice(&frame.body);

    let bcc = compute_bcc(&raw);
    raw.put_u8(bcc);

    let escaped = escape_bytes(&raw);
    let mut out = BytesMut::with_capacity(escaped.len() + 2);
    out.put_u8(FRAME_DELIMITER);
    out.put_slice(&escaped);
    out.put_u8(FRAME_DELIMITER);
    Ok(out.freeze())
}

/// Decode a single complete JT/T 808 frame (including leading & trailing `0x7E`).
pub fn decode_frame(wire: &[u8]) -> Result<Jt808Frame, GatewayError> {
    if wire.len() < 2 || wire[0] != FRAME_DELIMITER || wire[wire.len() - 1] != FRAME_DELIMITER {
        return Err(GatewayError::Protocol(
            "JT808 frame missing 0x7E delimiters".into(),
        ));
    }
    let inner = &wire[1..wire.len() - 1];
    if inner.is_empty() {
        return Err(GatewayError::Protocol("JT808 empty frame".into()));
    }

    let unescaped = unescape_bytes(inner)?;
    if unescaped.len() < 13 {
        return Err(GatewayError::Protocol(
            "JT808 frame too short for header + BCC".into(),
        ));
    }

    let payload = &unescaped[..unescaped.len() - 1];
    let expected_bcc = unescaped[unescaped.len() - 1];
    let actual_bcc = compute_bcc(payload);
    if actual_bcc != expected_bcc {
        return Err(GatewayError::Protocol(format!(
            "JT808 BCC checksum mismatch: expected 0x{:02X}, got 0x{:02X}",
            expected_bcc, actual_bcc
        )));
    }

    let msg_id = u16::from_be_bytes([payload[0], payload[1]]);
    let body_props = u16::from_be_bytes([payload[2], payload[3]]);
    let body_len = (body_props & 0x03FF) as usize;
    let has_subpackage = (body_props & 0x2000) != 0;
    let is_v2019 = (body_props & 0x4000) != 0;

    let mut pos = 4usize;
    let (protocol_version, phone) = decode_header_phone(payload, is_v2019, &mut pos)?;
    if payload.len() < pos + 2 {
        return Err(GatewayError::Protocol(
            "JT808 missing sequence number".into(),
        ));
    }
    let seq = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
    pos += 2;

    let subpackage = if has_subpackage {
        if payload.len() < pos + 4 {
            return Err(GatewayError::Protocol(
                "JT808 missing subpackage header".into(),
            ));
        }
        let total = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let idx = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]);
        pos += 4;
        Some((total, idx))
    } else {
        None
    };

    let remaining = payload.len().saturating_sub(pos);
    if remaining != body_len {
        return Err(GatewayError::Protocol(format!(
            "JT808 body length mismatch: header declares {}, frame contains {}",
            body_len, remaining
        )));
    }

    Ok(Jt808Frame {
        msg_id,
        phone,
        seq,
        is_v2019,
        protocol_version,
        subpackage,
        body: Bytes::copy_from_slice(&payload[pos..pos + body_len]),
    })
}

fn decode_header_phone(
    payload: &[u8],
    is_v2019: bool,
    pos: &mut usize,
) -> Result<(u8, String), GatewayError> {
    if is_v2019 {
        if payload.len() < *pos + 13 {
            return Err(GatewayError::Protocol("JT808-2019 header truncated".into()));
        }
        let ver = payload[*pos];
        *pos += 1;
        let phone = decode_bcd(&payload[*pos..*pos + 10]);
        *pos += 10;
        Ok((ver, phone))
    } else {
        if payload.len() < *pos + 8 {
            return Err(GatewayError::Protocol("JT808-2013 header truncated".into()));
        }
        let phone = decode_bcd(&payload[*pos..*pos + 6]);
        *pos += 6;
        Ok((0, phone))
    }
}

/// Extract the next `0x7E ... 0x7E` frame from a streaming TCP buffer.
pub fn extract_frame(buf: &mut BytesMut) -> Result<Option<Jt808Frame>, GatewayError> {
    if let Some(start) = buf.iter().position(|&b| b == FRAME_DELIMITER) {
        if start > 0 {
            buf.advance(start);
        }
    } else {
        if buf.len() > MAX_FRAME_LEN {
            buf.clear();
            return Err(GatewayError::Protocol(
                "JT808 stream exceeded max frame length without 0x7E".into(),
            ));
        }
        return Ok(None);
    }

    while buf.len() >= 2 && buf[0] == FRAME_DELIMITER && buf[1] == FRAME_DELIMITER {
        buf.advance(1);
    }

    if let Some(rel_end) = buf[1..].iter().position(|&b| b == FRAME_DELIMITER) {
        let frame_slice = buf.split_to(rel_end + 2);
        Ok(Some(decode_frame(&frame_slice)?))
    } else {
        if buf.len() > MAX_FRAME_LEN {
            buf.clear();
            return Err(GatewayError::Protocol(
                "JT808 frame exceeds max length".into(),
            ));
        }
        Ok(None)
    }
}

/// Parse a `0x0100` Terminal Registration body (JT/T 808-2013 layout).
pub fn parse_registration(body: &[u8]) -> Result<RegistrationInfo, GatewayError> {
    if body.len() < 37 {
        return Err(GatewayError::Protocol(format!(
            "JT808 0x0100 registration body too short ({} < 37)",
            body.len()
        )));
    }
    Ok(RegistrationInfo {
        province_id: u16::from_be_bytes([body[0], body[1]]),
        city_id: u16::from_be_bytes([body[2], body[3]]),
        manufacturer_id: trim_nul_ascii(&body[4..9]),
        terminal_model: trim_nul_ascii(&body[9..29]),
        terminal_id: trim_nul_ascii(&body[29..36]),
        plate_color: body[36],
        plate_no: String::from_utf8_lossy(&body[37..])
            .trim_end_matches('\0')
            .to_string(),
    })
}

/// Parse a `0x0200` Location Information Report body.
pub fn parse_location_report(body: &[u8]) -> Result<LocationReport, GatewayError> {
    if body.len() < 28 {
        return Err(GatewayError::Protocol(format!(
            "JT808 0x0200 location body too short ({} < 28)",
            body.len()
        )));
    }
    let alarm_flag = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let status = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let lat_raw = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
    let lon_raw = u32::from_be_bytes([body[12], body[13], body[14], body[15]]);
    let altitude_m = u16::from_be_bytes([body[16], body[17]]);
    let speed_tenths = u16::from_be_bytes([body[18], body[19]]);
    let direction = u16::from_be_bytes([body[20], body[21]]);

    let ts_digits = decode_bcd(&body[22..28]);
    let timestamp = if ts_digits.len() == 12 {
        format!(
            "20{}-{}-{} {}:{}:{}",
            &ts_digits[0..2],
            &ts_digits[2..4],
            &ts_digits[4..6],
            &ts_digits[6..8],
            &ts_digits[8..10],
            &ts_digits[10..12]
        )
    } else {
        ts_digits
    };

    let mut latitude = (lat_raw as f64) / 1_000_000.0;
    if (status & 0x0000_0004) != 0 {
        latitude = -latitude;
    }
    let mut longitude = (lon_raw as f64) / 1_000_000.0;
    if (status & 0x0000_0008) != 0 {
        longitude = -longitude;
    }

    Ok(LocationReport {
        alarm_flag,
        status,
        latitude,
        longitude,
        altitude_m,
        speed_kmh: (speed_tenths as f64) / 10.0,
        direction,
        timestamp,
        extra_hex: to_hex(&body[28..]),
    })
}

fn trim_nul_ascii(slice: &[u8]) -> String {
    String::from_utf8_lossy(slice)
        .trim_end_matches('\0')
        .trim()
        .to_string()
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

/// Build a Platform General Response (`0x8001`) body: `ack_seq (u16) + ack_msg_id (u16) + result (u8)`.
pub fn build_general_response(
    phone: &str,
    server_seq: u16,
    ack_seq: u16,
    ack_msg_id: u16,
    result: u8,
    is_v2019: bool,
    protocol_version: u8,
) -> Jt808Frame {
    let mut body = BytesMut::with_capacity(5);
    body.put_u16(ack_seq);
    body.put_u16(ack_msg_id);
    body.put_u8(result);
    Jt808Frame {
        msg_id: msg_id::PLATFORM_GENERAL_RESP,
        phone: phone.to_string(),
        seq: server_seq,
        is_v2019,
        protocol_version,
        subpackage: None,
        body: body.freeze(),
    }
}

/// Build a Terminal Registration Response (`0x8100`) body: `ack_seq (u16) + result (u8) + auth_code`.
pub fn build_registration_response(
    phone: &str,
    server_seq: u16,
    ack_seq: u16,
    result: u8,
    auth_code: &str,
    is_v2019: bool,
    protocol_version: u8,
) -> Jt808Frame {
    let mut body = BytesMut::with_capacity(3 + auth_code.len());
    body.put_u16(ack_seq);
    body.put_u8(result);
    if result == 0 {
        body.put_slice(auth_code.as_bytes());
    }
    Jt808Frame {
        msg_id: msg_id::TERMINAL_REGISTER_RESP,
        phone: phone.to_string(),
        seq: server_seq,
        is_v2019,
        protocol_version,
        subpackage: None,
        body: body.freeze(),
    }
}
