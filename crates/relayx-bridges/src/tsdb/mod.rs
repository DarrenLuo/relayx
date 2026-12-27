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
