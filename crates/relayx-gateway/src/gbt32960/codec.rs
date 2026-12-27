//! GB/T 32960.3 national NEV automotive binary frame codec.
//!
//! Frame layout per GB/T 32960.3 §7.1:
//! - Bytes `0..2`: Start delimiter `0x23 0x23` (`"##"`)
//! - Byte `2`: Command identifier (`0x01` Login .. `0x08` TimeSync)
//! - Byte `3`: Response flag (`0x01` Success, `0x02` Error, `0x03` VIN Duplicate, `0xFE` Command)
//! - Bytes `4..21`: 17-character ASCII VIN (strictly validated against MQTT topic injection)
//! - Byte `21`: Data unit encryption mode (`0x01` None, `0x02` RSA, `0x03` AES-128)
//! - Bytes `22..24`: Big-endian `u16` data unit length (`0..=65531`)
//! - Bytes `24..24+len`: Data unit payload
//! - Byte `24+len`: BCC checksum (XOR of bytes `2..24+len`)

use crate::bridge::GatewayError;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use relayx_common::time::now_epoch_secs;
use serde::{Deserialize, Serialize};

/// GB/T 32960.3 two-byte start marker (`"##"`).
pub const FRAME_HEADER: [u8; 2] = [0x23, 0x23];

/// Exact byte length of a standard ISO 3779 / GB/T 32960 Vehicle Identification Number.
pub const VIN_LEN: usize = 17;

/// Minimum valid frame size: 24-byte fixed header + 1-byte trailing BCC checksum.
pub const MIN_FRAME_LEN: usize = 25;

/// Maximum data unit payload size permitted by GB/T 32960.3 (`0xFFFB`).
pub const MAX_PAYLOAD_LEN: usize = 65_531;

/// GB/T 32960.3 command identifier byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CommandId {
    /// `0x01` Vehicle login.
    VehicleLogin,
    /// `0x02` Real-time telemetry report.
    RealtimeData,
    /// `0x03` Reissued buffered telemetry report.
    ReissueData,
    /// `0x04` Vehicle logout.
    VehicleLogout,
    /// `0x05` Platform login.
    PlatformLogin,
    /// `0x06` Platform logout.
    PlatformLogout,
    /// `0x07` Heartbeat keepalive.
    Heartbeat,
    /// `0x08` Terminal clock synchronization request.
    TimeSync,
    /// Platform/vendor command byte outside `0x01..=0x08` (e.g. `0x80` query, `0x81` config, `0x82` control).
    Custom(u8),
}

impl CommandId {
    /// Decode a wire command byte into a typed [`CommandId`].
    pub const fn from_u8(byte: u8) -> Self {
        match byte {
            0x01 => Self::VehicleLogin,
            0x02 => Self::RealtimeData,
            0x03 => Self::ReissueData,
            0x04 => Self::VehicleLogout,
            0x05 => Self::PlatformLogin,
            0x06 => Self::PlatformLogout,
            0x07 => Self::Heartbeat,
            0x08 => Self::TimeSync,
            other => Self::Custom(other),
        }
    }

    /// Encode this [`CommandId`] back to its wire byte.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::VehicleLogin => 0x01,
            Self::RealtimeData => 0x02,
            Self::ReissueData => 0x03,
            Self::VehicleLogout => 0x04,
            Self::PlatformLogin => 0x05,
            Self::PlatformLogout => 0x06,
            Self::Heartbeat => 0x07,
            Self::TimeSync => 0x08,
            Self::Custom(v) => v,
        }
    }

    /// Return the MQTT topic suffix segment for this command (e.g. `"login"`, `"realtime"`).
    pub const fn topic_slug(self) -> &'static str {
        match self {
            Self::VehicleLogin => "login",
            Self::RealtimeData => "realtime",
            Self::ReissueData => "reissue",
            Self::VehicleLogout => "logout",
            Self::PlatformLogin => "platform_login",
            Self::PlatformLogout => "platform_logout",
            Self::Heartbeat => "heartbeat",
            Self::TimeSync => "time_sync",
            Self::Custom(_) => "custom",
        }
    }

    /// Parse a human-readable slug or hex/decimal command identifier (for MQTT downlink messages).
    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "login" | "vehicle_login" => Some(Self::VehicleLogin),
            "realtime" | "realtime_data" => Some(Self::RealtimeData),
            "reissue" | "reissue_data" => Some(Self::ReissueData),
            "logout" | "vehicle_logout" => Some(Self::VehicleLogout),
            "platform_login" => Some(Self::PlatformLogin),
            "platform_logout" => Some(Self::PlatformLogout),
            "heartbeat" => Some(Self::Heartbeat),
            "time_sync" | "timesync" => Some(Self::TimeSync),
            "query" => Some(Self::Custom(0x80)),
            "set_params" | "config" => Some(Self::Custom(0x81)),
            "control" | "cmd" => Some(Self::Custom(0x82)),
            other => {
                let parsed = if let Some(hex) = other.strip_prefix("0x") {
                    u8::from_str_radix(hex, 16).ok()
                } else {
                    other.parse::<u8>().ok()
                };
                parsed.map(Self::from_u8)
            }
        }
    }
}

/// GB/T 32960.3 response flag byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResponseFlag {
    /// `0x01` Command accepted / processed successfully.
    Success,
    /// `0x02` Error / command rejected.
    Error,
    /// `0x03` Duplicate VIN already active.
    VinDuplicate,
    /// `0xFE` Request / command packet (not a response).
    Command,
    /// Vendor/reserved flag byte.
    Other(u8),
}

impl ResponseFlag {
    /// Decode a wire response flag byte.
    pub const fn from_u8(byte: u8) -> Self {
        match byte {
            0x01 => Self::Success,
            0x02 => Self::Error,
            0x03 => Self::VinDuplicate,
            0xFE => Self::Command,
            other => Self::Other(other),
        }
    }

    /// Encode this response flag to its wire byte.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Success => 0x01,
            Self::Error => 0x02,
            Self::VinDuplicate => 0x03,
            Self::Command => 0xFE,
            Self::Other(v) => v,
        }
    }
}

/// GB/T 32960.3 payload encryption mode byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionMode {
    /// `0x01` Unencrypted payload.
    None,
    /// `0x02` RSA encrypted payload.
    Rsa,
    /// `0x03` AES-128 encrypted payload.
    Aes128,
    /// `0xFE` Encryption abnormal.
    Abnormal,
    /// `0xFF` Encryption invalid.
    Invalid,
    /// Other/reserved mode byte.
    Other(u8),
}

impl EncryptionMode {
    /// Decode a wire encryption mode byte.
    pub const fn from_u8(byte: u8) -> Self {
        match byte {
            0x01 => Self::None,
            0x02 => Self::Rsa,
            0x03 => Self::Aes128,
            0xFE => Self::Abnormal,
            0xFF => Self::Invalid,
            other => Self::Other(other),
        }
    }

    /// Encode this encryption mode to its wire byte.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::None => 0x01,
            Self::Rsa => 0x02,
            Self::Aes128 => 0x03,
            Self::Abnormal => 0xFE,
            Self::Invalid => 0xFF,
            Self::Other(v) => v,
        }
    }
}

/// Decoded GB/T 32960.3 frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gbt32960Frame {
    /// Command identifier (`0x01..=0xFF`).
    pub command: CommandId,
    /// Response flag (`0xFE` for commands, `0x01`/`0x02`/`0x03` for responses).
    pub response_flag: ResponseFlag,
    /// 17-character validated VIN.
    pub vin: String,
    /// Payload encryption mode.
    pub encryption: EncryptionMode,
    /// Data unit payload bytes.
    pub payload: Bytes,
}

/// Result of incremental stream decoding for GB/T 32960.3 frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeStatus {
    /// A complete, checksum-verified frame was decoded and removed from the buffer.
    Complete(Gbt32960Frame),
    /// More bytes are required before a complete frame is available.
    Incomplete,
}

/// Validate a 17-character GB/T 32960 VIN before interpolating it into MQTT topics.
///
/// Rejects wrong lengths and any MQTT wildcard/separator/control characters (`+`, `#`, `/`, `\0`, whitespace).
pub fn is_valid_vin(vin: &str) -> bool {
    vin.len() == VIN_LEN
        && vin
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Compute the GB/T 32960.3 BCC checksum (XOR across command byte through final payload byte).
#[inline]
pub fn compute_bcc(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, &b| acc ^ b)
}

/// Encode a [`Gbt32960Frame`] into wire bytes including `0x23 0x23` header and trailing BCC.
pub fn encode_frame(frame: &Gbt32960Frame) -> Result<Bytes, GatewayError> {
    if !is_valid_vin(&frame.vin) {
        return Err(GatewayError::Protocol(format!(
            "invalid GB/T 32960 VIN '{}'",
            frame.vin
        )));
    }
    if frame.payload.len() > MAX_PAYLOAD_LEN {
        return Err(GatewayError::Protocol(format!(
            "GB/T 32960 payload length {} exceeds {}",
            frame.payload.len(),
            MAX_PAYLOAD_LEN
        )));
    }

    let mut out = BytesMut::with_capacity(MIN_FRAME_LEN + frame.payload.len());
    out.put_slice(&FRAME_HEADER);
    out.put_u8(frame.command.as_u8());
    out.put_u8(frame.response_flag.as_u8());
    out.put_slice(frame.vin.as_bytes());
    out.put_u8(frame.encryption.as_u8());
    out.put_u16(frame.payload.len() as u16);
    out.put_slice(&frame.payload);

    let bcc = compute_bcc(&out[2..]);
    out.put_u8(bcc);
    Ok(out.freeze())
}

/// Decode at most one [`Gbt32960Frame`] from `buf`, enforcing `max_payload_len` and BCC integrity.
pub fn decode_frame(
    buf: &mut BytesMut,
    max_payload_len: usize,
) -> Result<DecodeStatus, GatewayError> {
    if buf.len() < 2 {
        return Ok(DecodeStatus::Incomplete);
    }
    if buf[0] != FRAME_HEADER[0] || buf[1] != FRAME_HEADER[1] {
        return Err(GatewayError::Protocol(format!(
            "invalid GB/T 32960 header 0x{:02X}{:02X} (expected 0x2323)",
            buf[0], buf[1]
        )));
    }
    if buf.len() < MIN_FRAME_LEN {
        return Ok(DecodeStatus::Incomplete);
    }

    let payload_len = u16::from_be_bytes([buf[22], buf[23]]) as usize;
    let effective_max = max_payload_len.min(MAX_PAYLOAD_LEN);
    if payload_len > effective_max {
        return Err(GatewayError::Protocol(format!(
            "GB/T 32960 payload length {} exceeds max {}",
            payload_len, effective_max
        )));
    }

    let total_len = 24 + payload_len + 1;
    if buf.len() < total_len {
        return Ok(DecodeStatus::Incomplete);
    }

    let expected_bcc = compute_bcc(&buf[2..total_len - 1]);
    let actual_bcc = buf[total_len - 1];
    if expected_bcc != actual_bcc {
        return Err(GatewayError::Protocol(format!(
            "GB/T 32960 BCC checksum mismatch: expected 0x{:02X}, got 0x{:02X}",
            expected_bcc, actual_bcc
        )));
    }

    let vin = std::str::from_utf8(&buf[4..21])
        .map_err(|_| GatewayError::Protocol("GB/T 32960 VIN is not valid UTF-8".into()))?;
    if !is_valid_vin(vin) {
        return Err(GatewayError::Protocol(
            "invalid GB/T 32960 VIN characters".into(),
        ));
    }

    let frame = Gbt32960Frame {
        command: CommandId::from_u8(buf[2]),
        response_flag: ResponseFlag::from_u8(buf[3]),
        vin: vin.to_string(),
        encryption: EncryptionMode::from_u8(buf[21]),
        payload: Bytes::copy_from_slice(&buf[24..24 + payload_len]),
    };
    buf.advance(total_len);
    Ok(DecodeStatus::Complete(frame))
}

/// Build the 6-byte GB/T 32960 UTC timestamp payload `[YY, MM, DD, hh, mm, ss]` for TimeSync (`0x08`).
pub fn current_time_sync_payload() -> Bytes {
    encode_utc_time_6(now_epoch_secs())
}

/// Convert Unix epoch seconds into GB/T 32960 6-byte UTC timestamp `[year%100, month, day, h, m, s]`.
pub fn encode_utc_time_6(epoch_secs: u64) -> Bytes {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let hour = (secs_of_day / 3600) as u8;
    let minute = ((secs_of_day % 3600) / 60) as u8;
    let second = (secs_of_day % 60) as u8;

    // Howard Hinnant's branchless civil_from_days algorithm (exact proleptic Gregorian)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    let year = if month <= 2 { y + 1 } else { y };
    let yy = year.rem_euclid(100) as u8;

    Bytes::copy_from_slice(&[yy, month, day, hour, minute, second])
}
