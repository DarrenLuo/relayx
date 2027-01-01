//! MQTT 3.1 / 3.1.1 / 5.0 protocol types, zero-copy codec, and topic utilities.
//!
//! Mirrors EMQX's `emqx_frame`, `emqx_packet`, `emqx_mqtt_props`, `emqx_reason_codes`,
//! and `emqx_topic` modules.

pub mod codec;
pub mod packet;
pub mod properties;
pub mod topic;
pub mod types;

pub use codec::{
    decode_packet, encode_packet, encode_publish_frame, try_encode_packet,
    try_encode_publish_frame, try_encode_publish_frame_with_overrides, CodecError, DecodeOptions,
    PublishFrame, PublishPropertyOverrides, MAX_FILTERS_PER_PACKET,
};
pub use packet::*;
pub use properties::*;
pub use topic::{
    is_valid_topic_filter, is_valid_topic_name, parse_delayed_topic, parse_exclusive_filter,
    parse_shared_filter, topic_has_wildcard, topic_matches, ParsedFilter, MAX_DELAY_INTERVAL_SECS,
    MAX_TOPIC_LEVELS,
};
pub use types::*;
