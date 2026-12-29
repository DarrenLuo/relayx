//! Pure-Rust HTTP-protocol TSDB & OLAP Sinks (`ClickHouse`, `InfluxDB`, `TimescaleDB/PostgreSQL`).
//!
//! Zero C dependencies — communicates over standard HTTP interfaces via `reqwest`
//! (or native PostgreSQL Wire Protocol v3 for `TimescaleMode::Wire`).

mod clickhouse;
mod influx;
mod timescale;

pub use clickhouse::{ClickHouseSink, ClickHouseSinkConfig};
pub use influx::{
    escape_influx_measurement, escape_influx_string, escape_influx_tag, InfluxDbSink,
    InfluxDbSinkConfig,
};
pub use timescale::{TimescaleDbSink, TimescaleDbSinkConfig, TimescaleMode};

use crate::types::BridgeError;

pub(super) fn default_timeout_ms() -> u64 {
    5_000
}

pub(crate) fn scale_timestamp_ms(timestamp_ms: u64, precision: &str) -> u64 {
    match precision {
        "s" => timestamp_ms / 1_000,
        "us" => timestamp_ms.saturating_mul(1_000),
        "ns" => timestamp_ms.saturating_mul(1_000_000),
        _ => timestamp_ms,
    }
}

pub(super) fn validate_sql_ident(ident: &str) -> Result<(), BridgeError> {
    if ident.is_empty()
        || !ident
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return Err(BridgeError::Config(format!(
            "invalid SQL identifier '{}'",
            ident
        )));
    }
    Ok(())
}
