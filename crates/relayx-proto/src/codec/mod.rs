//! Zero-copy streaming MQTT 3.1 / 3.1.1 / 5.0 packet decoder and high-speed encoder.
//!
//! Mirrors EMQX's `emqx_frame.erl` framing semantics:
//! - [`decode_packet`]: streaming variable-length frame parser returning zero-copy [`bytes::Bytes`] payloads.
//! - [`encode_packet`] & [`encode_publish_frame`]: allocation-free packet serializers.
//! - MQTT 5.0 property decoders and encoders (`props` submodule).

mod decode;
mod encode;
mod props;
#[cfg(test)]
mod tests;

pub use decode::{decode_packet, MAX_FILTERS_PER_PACKET};
pub use encode::{
    encode_packet, encode_publish_frame, try_encode_packet, try_encode_publish_frame,
    try_encode_publish_frame_with_overrides,
};

use crate::properties::PublishProperties;
use crate::types::{MqttStr, ProtocolVersion, QoS, ReasonCode};
use bytes::{Buf, Bytes};
use thiserror::Error;

/// Maximum MQTT Remaining Length representable in a 4-byte Variable Byte Integer (`256 MiB - 1`).
pub const MAX_PACKET_SIZE_LIMIT: usize = 268_435_455;

/// Decoding limits and protocol version context passed to [`decode_packet`].
#[derive(Debug, Clone, Copy)]
pub struct DecodeOptions {
    /// Active MQTT protocol version for the connection.
    pub protocol_version: ProtocolVersion,
    /// Hard upper bound on total frame size in bytes (header + remaining length).
    pub max_packet_size: usize,
}

impl Default for DecodeOptions {
    fn default() -> Self {
        Self {
            protocol_version: ProtocolVersion::V311,
            max_packet_size: 1024 * 1024, // 1 MiB default (same as EMQX default)
        }
    }
}

/// Errors returned while decoding malformed, oversized, or protocol-invalid MQTT frames.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CodecError {
    /// Wire syntax error in fixed header, variable header, properties, or payload.
    #[error("malformed packet: {0}")]
    MalformedPacket(&'static str),
    /// Frame violated MQTT specification semantics (e.g. QoS 0 with DUP=1, packet ID 0).
    #[error("protocol error: {0}")]
    ProtocolError(&'static str),
    /// `CONNECT` packet declared an unrecognized protocol name or version level.
    #[error("unsupported protocol version")]
    UnsupportedProtocolVersion,
    /// Decoded frame exceeded [`DecodeOptions::max_packet_size`].
    #[error("packet too large: {0} bytes")]
    PacketTooLarge(usize),
}

impl CodecError {
    /// Map this codec error to the corresponding MQTT 5.0 [`ReasonCode`].
    pub fn reason_code(&self) -> ReasonCode {
        match self {
            CodecError::MalformedPacket(_) => ReasonCode::MalformedPacket,
            CodecError::ProtocolError(_) => ReasonCode::ProtocolError,
            CodecError::UnsupportedProtocolVersion => ReasonCode::UnsupportedProtocolVersion,
            CodecError::PacketTooLarge(_) => ReasonCode::PacketTooLarge,
        }
    }
}

/// Borrowed view of an outbound MQTT `PUBLISH` frame for zero-allocation hot-path encoding.
#[derive(Debug, Clone, Copy)]
pub struct PublishFrame<'a> {
    /// Redelivery flag (`DUP`; must be `false` for QoS 0).
    pub dup: bool,
    /// Delivery Quality of Service level.
    pub qos: QoS,
    /// Whether the broker should retain this message.
    pub retain: bool,
    /// UTF-8 target MQTT topic name.
    pub topic: &'a str,
    /// Packet identifier (required for QoS 1 and QoS 2, ignored for QoS 0).
    pub packet_id: Option<u16>,
    /// Binary message payload bytes.
    pub payload: &'a [u8],
    /// Optional MQTT 5.0 `PUBLISH` properties.
    pub properties: Option<&'a PublishProperties>,
}

/// Effective MQTT 5 properties that vary by delivery. Other properties come from the frame.
#[derive(Clone, Copy, Debug, Default)]
pub struct PublishPropertyOverrides<'a> {
    /// Remaining message lifetime, or omit this property.
    pub message_expiry_interval: Option<u32>,
    /// Outbound topic alias, or omit this property.
    pub topic_alias: Option<u16>,
    /// Matching subscription IDs in delivery order.
    pub subscription_identifiers: &'a [u32],
}

/// Zero-copy cursor over a frozen [`Bytes`] buffer backed by `Bytes::split_to`.
pub(super) struct SliceReader {
    buf: Bytes,
}

impl SliceReader {
    #[inline]
    pub(super) fn new(buf: Bytes) -> Self {
        Self { buf }
    }

    #[inline]
    pub(super) fn remaining(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub(super) fn read_u8(&mut self) -> Result<u8, CodecError> {
        if self.buf.is_empty() {
            return Err(CodecError::MalformedPacket("unexpected EOF reading u8"));
        }
        Ok(self.buf.get_u8())
    }

    #[inline]
    pub(super) fn read_u16(&mut self) -> Result<u16, CodecError> {
        if self.buf.len() < 2 {
            return Err(CodecError::MalformedPacket("unexpected EOF reading u16"));
        }
        Ok(self.buf.get_u16())
    }

    #[inline]
    pub(super) fn read_u32(&mut self) -> Result<u32, CodecError> {
        if self.buf.len() < 4 {
            return Err(CodecError::MalformedPacket("unexpected EOF reading u32"));
        }
        Ok(self.buf.get_u32())
    }

    #[inline]
    pub(super) fn read_varint(&mut self) -> Result<usize, CodecError> {
        let mut multiplier: usize = 1;
        let mut value: usize = 0;
        for _ in 0..4 {
            let byte = self.read_u8()?;
            value += ((byte & 0x7F) as usize) * multiplier;
            if (byte & 0x80) == 0 {
                return Ok(value);
            }
            multiplier <<= 7;
        }
        Err(CodecError::MalformedPacket("varint exceeds 4 bytes"))
    }

    #[inline]
    pub(super) fn read_bytes(&mut self) -> Result<Bytes, CodecError> {
        let len = self.read_u16()? as usize;
        if self.buf.len() < len {
            return Err(CodecError::MalformedPacket("unexpected EOF reading binary"));
        }
        Ok(self.buf.split_to(len))
    }

    #[inline]
    pub(super) fn read_str(&mut self) -> Result<MqttStr, CodecError> {
        let b = self.read_bytes()?;
        MqttStr::from_bytes(b).map_err(|_| CodecError::MalformedPacket("invalid UTF-8 string"))
    }

    #[inline]
    pub(super) fn read_rest(&mut self) -> Bytes {
        let len = self.buf.len();
        self.buf.split_to(len)
    }

    #[inline]
    pub(super) fn split_sub(&mut self, len: usize) -> Result<SliceReader, CodecError> {
        if self.buf.len() < len {
            return Err(CodecError::MalformedPacket(
                "properties length exceeds packet",
            ));
        }
        Ok(SliceReader::new(self.buf.split_to(len)))
    }
}
