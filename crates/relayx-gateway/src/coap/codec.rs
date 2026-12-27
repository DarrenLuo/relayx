//! RFC 7252 CoAP + RFC 7641 Observe binary packet codec.

use crate::bridge::GatewayError;
use bytes::{BufMut, Bytes, BytesMut};

/// CoAP version 1 (RFC 7252 §3).
pub const COAP_VERSION: u8 = 1;

/// Standard CoAP Option numbers used by the gateway.
pub mod opt {
    /// RFC 7641 Observe option (`6`).
    pub const OBSERVE: u16 = 6;
    /// Location-Path option (`8`).
    pub const LOCATION_PATH: u16 = 8;
    /// Uri-Path option (`11`).
    pub const URI_PATH: u16 = 11;
    /// Content-Format option (`12`).
    pub const CONTENT_FORMAT: u16 = 12;
    /// Uri-Query option (`15`).
    pub const URI_QUERY: u16 = 15;
}

/// Standard CoAP Method & Response codes (`(class << 5) | detail`).
pub mod code {
    /// Empty message (`0.00`).
    pub const EMPTY: u8 = 0x00;
    /// GET request method (`0.01`).
    pub const GET: u8 = 0x01;
    /// POST request method (`0.02`).
    pub const POST: u8 = 0x02;
    /// PUT request method (`0.03`).
    pub const PUT: u8 = 0x03;
    /// DELETE request method (`0.04`).
    pub const DELETE: u8 = 0x04;

    /// Created response (`2.01`).
    pub const CREATED: u8 = (2 << 5) | 1;
    /// Deleted response (`2.02`).
    pub const DELETED: u8 = (2 << 5) | 2;
    /// Changed response (`2.04`).
    pub const CHANGED: u8 = (2 << 5) | 4;
    /// Content response (`2.05`).
    pub const CONTENT: u8 = (2 << 5) | 5;

    /// Bad Request response (`4.00`).
    pub const BAD_REQUEST: u8 = 4 << 5;
    /// Unauthorized response (`4.01`).
    pub const UNAUTHORIZED: u8 = (4 << 5) | 1;
    /// Not Found response (`4.04`).
    pub const NOT_FOUND: u8 = (4 << 5) | 4;
    /// Method Not Allowed response (`4.05`).
    pub const METHOD_NOT_ALLOWED: u8 = (4 << 5) | 5;

    /// Internal Server Error response (`5.00`).
    pub const INTERNAL_SERVER_ERROR: u8 = 5 << 5;
}

/// CoAP message type (2-bit field in fixed header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CoapType {
    /// Confirmable message requiring ACK (`0`).
    Confirmable = 0,
    /// Non-confirmable fire-and-forget message (`1`).
    NonConfirmable = 1,
    /// Acknowledgement response (`2`).
    Acknowledgement = 2,
    /// Reset / cancellation message (`3`).
    Reset = 3,
}

impl CoapType {
    /// Decode the 2-bit message type nibble.
    pub fn from_u8(v: u8) -> Self {
        match v & 0x03 {
            0 => Self::Confirmable,
            1 => Self::NonConfirmable,
            2 => Self::Acknowledgement,
            _ => Self::Reset,
        }
    }
}

/// Decoded CoAP option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoapOption {
    /// CoAP option number (e.g., `opt::URI_PATH`).
    pub number: u16,
    /// Raw option value bytes.
    pub value: Bytes,
}

/// RFC 7252 CoAP Packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoapPacket {
    /// CoAP reliability/message type.
    pub msg_type: CoapType,
    /// Method or response code byte.
    pub code: u8,
    /// 16-bit CoAP message identifier.
    pub message_id: u16,
    /// 0..=8 byte request/response correlation token.
    pub token: Bytes,
    /// Decoded option list.
    pub options: Vec<CoapOption>,
    /// Optional binary payload following `0xFF`.
    pub payload: Bytes,
}

impl CoapPacket {
    /// Extract the URI path segments from `Uri-Path` (11) options.
    pub fn uri_path_segments(&self) -> Vec<String> {
        self.options
            .iter()
            .filter(|o| o.number == opt::URI_PATH)
            .map(|o| String::from_utf8_lossy(&o.value).into_owned())
            .collect()
    }

    /// Extract `(key, value)` pairs from `Uri-Query` (15) options.
    pub fn uri_queries(&self) -> Vec<(String, String)> {
        self.options
            .iter()
            .filter(|o| o.number == opt::URI_QUERY)
            .map(|o| {
                let s = String::from_utf8_lossy(&o.value);
                match s.split_once('=') {
                    Some((k, v)) => (k.to_string(), v.to_string()),
                    None => (s.into_owned(), String::new()),
                }
            })
            .collect()
    }

    /// Extract the RFC 7641 `Observe` unsigned integer option value (0..=0xFFFFFF), if present.
    pub fn observe_value(&self) -> Option<u32> {
        self.options
            .iter()
            .find(|o| o.number == opt::OBSERVE)
            .map(|o| decode_uint(&o.value))
    }

    /// Build a reply matching token and message ID.
    pub fn reply(&self, msg_type: CoapType, code: u8, payload: Bytes) -> CoapPacket {
        CoapPacket {
            msg_type,
            code,
            message_id: self.message_id,
            token: self.token.clone(),
            options: Vec::new(),
            payload,
        }
    }
}

/// Decode a CoAP variable-length big-endian unsigned integer (0..4 bytes).
pub fn decode_uint(b: &[u8]) -> u32 {
    let mut v = 0u32;
    for &byte in b.iter().take(4) {
        v = (v << 8) | (byte as u32);
    }
    v
}

/// Encode a CoAP variable-length big-endian unsigned integer (minimal bytes; 0 -> empty).
pub fn encode_uint(v: u32) -> Bytes {
    if v == 0 {
        Bytes::new()
    } else if v <= 0xFF {
        Bytes::copy_from_slice(&[v as u8])
    } else if v <= 0xFFFF {
        Bytes::copy_from_slice(&(v as u16).to_be_bytes())
    } else if v <= 0xFF_FFFF {
        let b = v.to_be_bytes();
        Bytes::copy_from_slice(&b[1..4])
    } else {
        Bytes::copy_from_slice(&v.to_be_bytes())
    }
}

/// Decode a CoAP packet from raw UDP bytes per RFC 7252 §3.
pub fn decode_packet(buf: &[u8]) -> Result<CoapPacket, GatewayError> {
    if buf.len() < 4 {
        return Err(GatewayError::Protocol(
            "CoAP packet shorter than 4-byte header".into(),
        ));
    }

    let b0 = buf[0];
    let version = b0 >> 6;
    if version != COAP_VERSION {
        return Err(GatewayError::Protocol(format!(
            "unsupported CoAP version {}",
            version
        )));
    }
    let msg_type = CoapType::from_u8((b0 >> 4) & 0x03);
    let tkl = (b0 & 0x0F) as usize;
    if tkl > 8 {
        return Err(GatewayError::Protocol(format!(
            "invalid CoAP token length {} (>8)",
            tkl
        )));
    }
    let pkt_code = buf[1];
    let message_id = u16::from_be_bytes([buf[2], buf[3]]);

    if buf.len() < 4 + tkl {
        return Err(GatewayError::Protocol("truncated CoAP token".into()));
    }
    let token = Bytes::copy_from_slice(&buf[4..4 + tkl]);
    let mut pos = 4 + tkl;

    let mut options = Vec::new();
    let mut current_opt: u16 = 0;
    let mut payload = Bytes::new();

    while pos < buf.len() {
        let byte = buf[pos];
        pos += 1;

        if byte == 0xFF {
            if pos >= buf.len() {
                return Err(GatewayError::Protocol(
                    "CoAP payload marker 0xFF with zero-length payload".into(),
                ));
            }
            payload = Bytes::copy_from_slice(&buf[pos..]);
            break;
        }

        let delta = read_extended_nibble(byte >> 4, buf, &mut pos)?;
        let opt_len = read_extended_nibble(byte & 0x0F, buf, &mut pos)? as usize;

        current_opt = current_opt
            .checked_add(delta)
            .ok_or_else(|| GatewayError::Protocol("CoAP option number overflow".into()))?;

        if pos + opt_len > buf.len() {
            return Err(GatewayError::Protocol("truncated CoAP option value".into()));
        }
        let value = Bytes::copy_from_slice(&buf[pos..pos + opt_len]);
        pos += opt_len;
        options.push(CoapOption {
            number: current_opt,
            value,
        });
    }

    Ok(CoapPacket {
        msg_type,
        code: pkt_code,
        message_id,
        token,
        options,
        payload,
    })
}

fn read_extended_nibble(nibble: u8, buf: &[u8], pos: &mut usize) -> Result<u16, GatewayError> {
    match nibble {
        0..=12 => Ok(nibble as u16),
        13 => {
            if *pos >= buf.len() {
                return Err(GatewayError::Protocol(
                    "truncated 1-byte CoAP option extension".into(),
                ));
            }
            let v = buf[*pos] as u16 + 13;
            *pos += 1;
            Ok(v)
        }
        14 => {
            if *pos + 2 > buf.len() {
                return Err(GatewayError::Protocol(
                    "truncated 2-byte CoAP option extension".into(),
                ));
            }
            let raw = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
            *pos += 2;
            raw.checked_add(269)
                .ok_or_else(|| GatewayError::Protocol("CoAP extended value overflow".into()))
        }
        _ => Err(GatewayError::Protocol(
            "reserved CoAP option nibble 15".into(),
        )),
    }
}

/// Encode a CoAP packet per RFC 7252 §3.
pub fn encode_packet(pkt: &CoapPacket) -> Result<Bytes, GatewayError> {
    if pkt.token.len() > 8 {
        return Err(GatewayError::Protocol(
            "CoAP token length exceeds 8 bytes".into(),
        ));
    }

    let mut out = BytesMut::with_capacity(32 + pkt.payload.len());
    let b0 = (COAP_VERSION << 6) | ((pkt.msg_type as u8) << 4) | (pkt.token.len() as u8);
    out.put_u8(b0);
    out.put_u8(pkt.code);
    out.put_u16(pkt.message_id);
    out.put_slice(&pkt.token);

    let mut sorted = pkt.options.clone();
    sorted.sort_by_key(|o| o.number);

    let mut prev_num: u16 = 0;
    for o in &sorted {
        let delta = o.number - prev_num;
        prev_num = o.number;

        if o.value.len() > (u16::MAX as usize) + 269 {
            return Err(GatewayError::Protocol("CoAP option value too large".into()));
        }
        let (d_nib, d_ext) = encode_nibble(delta as usize)?;
        let (l_nib, l_ext) = encode_nibble(o.value.len())?;

        out.put_u8((d_nib << 4) | l_nib);
        put_ext_bytes(&mut out, d_ext);
        put_ext_bytes(&mut out, l_ext);
        out.put_slice(&o.value);
    }

    if !pkt.payload.is_empty() {
        out.put_u8(0xFF);
        out.put_slice(&pkt.payload);
    }

    Ok(out.freeze())
}

enum ExtBytes {
    None,
    One(u8),
    Two(u16),
}

fn put_ext_bytes(out: &mut BytesMut, ext: ExtBytes) {
    match ext {
        ExtBytes::None => {}
        ExtBytes::One(b) => out.put_u8(b),
        ExtBytes::Two(v) => out.put_u16(v),
    }
}

fn encode_nibble(val: usize) -> Result<(u8, ExtBytes), GatewayError> {
    if val < 13 {
        Ok((val as u8, ExtBytes::None))
    } else if val < 269 {
        Ok((13, ExtBytes::One((val - 13) as u8)))
    } else if val <= (u16::MAX as usize) + 269 {
        Ok((14, ExtBytes::Two((val - 269) as u16)))
    } else {
        Err(GatewayError::Protocol(
            "CoAP option delta/length exceeds RFC 7252 limit".into(),
        ))
    }
}
