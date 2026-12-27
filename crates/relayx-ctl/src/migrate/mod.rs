//! EMQX v5 `emqx.conf` (HOCON) -> `relayx.toml` Configuration Migrator.
//!
//! Pure-Rust zero-dependency HOCON parser supporting:
//! - UTF-8 BOM stripping (Windows PowerShell / Notepad files)
//! - Nested `{ ... }` blocks and dotted path keys (`listeners.tcp.default.bind = "0.0.0.0:1883"`)
//! - `#` and `//` line comments (preserving URLs inside quoted strings)
//! - Quoted (`"..."`, `"""..."""`) and unquoted strings, ints, floats, booleans, and arrays `[...]`
//! - EMQX duration literals (`500ms`, `15s`, `5m`, `2h`, `1d`) and byte sizes (`64KB`, `1MB`, `2GiB`)
//! - Translation of `node`, `cluster`, `listeners.*`, `dashboard`, `mqtt`, `authentication`,
//!   `authorization`, `flapping_detect`, `overload_protection`, `retainer`, and `gateway.*`
//!   into a valid `relayx.toml` with actionable warnings for unsupported keys.

mod hocon;
mod mapping;
mod render;

#[cfg(test)]
mod tests;

pub use hocon::parse_hocon;
pub use render::migrate_hocon_to_toml;

use std::collections::BTreeMap;

/// Parsed HOCON AST value supporting primitives, arrays, and nested objects.
#[derive(Debug, Clone, PartialEq)]
pub enum HoconValue {
    /// String scalar.
    String(String),
    /// Boolean scalar.
    Bool(bool),
    /// Signed 64-bit integer scalar.
    Int(i64),
    /// 64-bit floating-point scalar.
    Float(f64),
    /// Ordered array of HOCON values.
    Array(Vec<HoconValue>),
    /// Key-sorted map of nested HOCON fields.
    Object(BTreeMap<String, HoconValue>),
}

impl HoconValue {
    /// Convert scalar variants into a string representation.
    pub fn as_str(&self) -> Option<String> {
        match self {
            HoconValue::String(s) => Some(s.clone()),
            HoconValue::Int(i) => Some(i.to_string()),
            HoconValue::Float(f) => Some(f.to_string()),
            HoconValue::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    /// Interpret boolean or truthy/falsy string literals (`true`/`on`/`yes`/`1`, `false`/`off`/`no`/`0`).
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            HoconValue::Bool(b) => Some(*b),
            HoconValue::String(s) => match s.to_ascii_lowercase().as_str() {
                "true" | "on" | "yes" | "1" => Some(true),
                "false" | "off" | "no" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    /// Interpret non-negative integer or numeric string values as `u64`.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            HoconValue::Int(i) if *i >= 0 => Some(*i as u64),
            HoconValue::String(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    /// Interpret numeric or string values as `f64`.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            HoconValue::Float(f) => Some(*f),
            HoconValue::Int(i) => Some(*i as f64),
            HoconValue::String(s) => s.trim().parse::<f64>().ok(),
            _ => None,
        }
    }

    /// Borrow an inner HOCON object map if this value is [`HoconValue::Object`].
    pub fn as_object(&self) -> Option<&BTreeMap<String, HoconValue>> {
        match self {
            HoconValue::Object(m) => Some(m),
            _ => None,
        }
    }

    /// Borrow an inner HOCON array slice if this value is [`HoconValue::Array`].
    pub fn as_array(&self) -> Option<&[HoconValue]> {
        match self {
            HoconValue::Array(a) => Some(a),
            _ => None,
        }
    }
}

/// Output of migrating an EMQX v5 `emqx.conf` (HOCON) into `relayx.toml`.
#[derive(Debug, Clone)]
pub struct MigrationReport {
    /// Rendered `relayx.toml` configuration text.
    pub toml: String,
    /// Actionable warnings for unsupported or manual-action keys.
    pub warnings: Vec<String>,
    /// Number of EMQX HOCON keys mapped automatically.
    pub mapped_keys: usize,
}

/// Parse EMQX duration literals (`15s`, `5m`, `2h`, `1d`, `500ms`, or bare seconds) into seconds.
pub fn parse_duration_secs(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Some(v) = s.strip_suffix("ms") {
        let ms: u64 = v.trim().parse().ok()?;
        return Some(if ms == 0 {
            0
        } else {
            ms.saturating_add(999) / 1000
        });
    }
    if let Some(v) = s.strip_suffix('s') {
        return v.trim().parse::<u64>().ok();
    }
    if let Some(v) = s.strip_suffix('m') {
        return v.trim().parse::<u64>().ok()?.checked_mul(60);
    }
    if let Some(v) = s.strip_suffix('h') {
        return v.trim().parse::<u64>().ok()?.checked_mul(3600);
    }
    if let Some(v) = s.strip_suffix('d') {
        return v.trim().parse::<u64>().ok()?.checked_mul(86400);
    }
    s.parse::<u64>().ok()
}

/// Parse EMQX duration literals into milliseconds.
pub fn parse_duration_ms(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(v) = s.strip_suffix("ms") {
        return v.trim().parse::<u64>().ok();
    }
    parse_duration_secs(&s)?.checked_mul(1000)
}

/// Parse EMQX byte size literals (`512B`, `64KB`, `1MB`, `2GB`, `1MiB`) into bytes.
pub fn parse_size_bytes(raw: &str) -> Option<usize> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    let suffixes: &[(&str, usize)] = &[
        ("gib", 1024 * 1024 * 1024),
        ("gb", 1024 * 1024 * 1024),
        ("mib", 1024 * 1024),
        ("mb", 1024 * 1024),
        ("kib", 1024),
        ("kb", 1024),
        ("g", 1024 * 1024 * 1024),
        ("m", 1024 * 1024),
        ("k", 1024),
        ("b", 1),
    ];
    for (suf, mult) in suffixes {
        if let Some(num) = s.strip_suffix(suf) {
            let n: usize = num.trim().parse().ok()?;
            return n.checked_mul(*mult);
        }
    }
    s.parse::<usize>().ok()
}
