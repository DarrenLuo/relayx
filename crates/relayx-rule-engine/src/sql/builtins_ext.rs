//! Extended EMQX SQL built-in functions (date/time, binary/hex/subbits, regex, JSONPath,
//! strings, collections, and math).

use super::builtins::value_to_string;
use super::builtins_coll::{eval_collection_and_math_ext, eval_map_and_json_fn};
use super::eval::values_equal;
use super::{eval::ValRef, SqlCompiledCache};
use regex_automata::meta::{Config as RegexConfig, Regex};
use serde_json::{Number, Value};
use std::ops::Deref;

const MAX_REGEX_PATTERN_BYTES: usize = 2048;
const MAX_REGEX_NFA_BYTES: usize = 256 * 1024;
const MAX_REGEX_REPLACE_OUTPUT_BYTES: usize = 1024 * 1024;

pub(super) fn compile_bounded_regex(pat: &str) -> Option<Regex> {
    if pat.len() > MAX_REGEX_PATTERN_BYTES {
        return None;
    }
    Regex::builder()
        .configure(RegexConfig::new().nfa_size_limit(Some(MAX_REGEX_NFA_BYTES)))
        .build(pat)
        .ok()
}

pub(super) fn eval_builtin_ext(
    name: &str,
    args: &[ValRef<'_>],
    cache: Option<&SqlCompiledCache>,
) -> Option<Value> {
    if let Some(v) = eval_datetime_fn(name, args) {
        return Some(v);
    }
    if let Some(v) = eval_binary_fn(name, args) {
        return Some(v);
    }
    if let Some(v) = eval_regex_and_string_ext(name, args, cache) {
        return Some(v);
    }
    if let Some(v) = eval_map_and_json_fn(name, args, cache) {
        return Some(v);
    }
    eval_collection_and_math_ext(name, args)
}

// ----------------------------------------------------------------------------
// Date / Time
// ----------------------------------------------------------------------------

fn eval_datetime_fn(name: &str, args: &[ValRef<'_>]) -> Option<Value> {
    match name {
        "date_to_unix_ts" => Some(fn_date_to_unix_ts(args)),
        "unix_ts_to_rfc3339" => Some(fn_unix_ts_to_rfc3339(args)),
        _ => None,
    }
}

fn fn_date_to_unix_ts(args: &[ValRef<'_>]) -> Value {
    let (unit, date_str) = match args.len() {
        1 => ("second", args[0].as_str()),
        2 => (args[0].as_str().unwrap_or("second"), args[1].as_str()),
        3.. => (args[0].as_str().unwrap_or("second"), args[2].as_str()),
        _ => return Value::Null,
    };
    let Some(raw) = date_str else {
        return Value::Null;
    };
    let Some((secs, nanos)) = parse_rfc3339_utc(raw.trim()) else {
        return Value::Null;
    };
    let val = match unit.to_ascii_lowercase().as_str() {
        "second" | "s" => secs,
        "millisecond" | "ms" => secs
            .saturating_mul(1_000)
            .saturating_add((nanos / 1_000_000) as i64),
        "microsecond" | "us" => secs
            .saturating_mul(1_000_000)
            .saturating_add((nanos / 1_000) as i64),
        "nanosecond" | "ns" => secs
            .saturating_mul(1_000_000_000)
            .saturating_add(nanos as i64),
        _ => return Value::Null,
    };
    Value::Number(val.into())
}

fn fn_unix_ts_to_rfc3339(args: &[ValRef<'_>]) -> Value {
    let Some(ts) = args.first().and_then(|v| v.as_i64()) else {
        return Value::Null;
    };
    let unit = args.get(1).and_then(|v| v.as_str()).unwrap_or("second");
    let (secs, sub_nanos) = match unit.to_ascii_lowercase().as_str() {
        "second" | "s" => (ts, 0u32),
        "millisecond" | "ms" => (
            ts.div_euclid(1_000),
            (ts.rem_euclid(1_000) as u32) * 1_000_000,
        ),
        "microsecond" | "us" => (
            ts.div_euclid(1_000_000),
            (ts.rem_euclid(1_000_000) as u32) * 1_000,
        ),
        "nanosecond" | "ns" => (
            ts.div_euclid(1_000_000_000),
            ts.rem_euclid(1_000_000_000) as u32,
        ),
        _ => return Value::Null,
    };
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let formatted = if sub_nanos == 0 {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            year, month, day, hour, min, sec
        )
    } else if sub_nanos % 1_000_000 == 0 {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            year,
            month,
            day,
            hour,
            min,
            sec,
            sub_nanos / 1_000_000
        )
    } else {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
            year, month, day, hour, min, sec, sub_nanos
        )
    };
    Value::String(formatted)
}

fn parse_rfc3339_utc(s: &str) -> Option<(i64, u32)> {
    if !s.is_ascii() || s.len() < 19 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let min: u32 = s[14..16].parse().ok()?;
    let sec: u32 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let mut rest = &s[19..];
    let mut nanos = 0u32;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        if digits_len == 0 {
            return None;
        }
        let frac = &after_dot[..digits_len.min(9)];
        let mut val: u32 = frac.parse().ok()?;
        for _ in frac.len()..9 {
            val *= 10;
        }
        nanos = val;
        rest = &after_dot[digits_len..];
    }

    let tz_offset_secs = parse_tz_offset(rest)?;
    let days = days_from_civil(year, month, day);
    let secs =
        days * 86_400 + (hour as i64) * 3600 + (min as i64) * 60 + (sec as i64) - tz_offset_secs;
    Some((secs, nanos))
}

fn parse_tz_offset(rest: &str) -> Option<i64> {
    if rest.is_empty() || rest == "Z" || rest == "z" {
        return Some(0);
    }
    let sign = match rest.as_bytes().first().copied() {
        Some(b'+') => 1i64,
        Some(b'-') => -1i64,
        _ => return None,
    };
    let body = &rest[1..];
    let (h_str, m_str) = if body.len() == 5 && body.as_bytes()[2] == b':' {
        (&body[0..2], &body[3..5])
    } else if body.len() == 4 {
        (&body[0..2], &body[2..4])
    } else {
        return None;
    };
    let hh: i64 = h_str.parse().ok()?;
    let mm: i64 = m_str.parse().ok()?;
    if hh > 23 || mm > 59 {
        return None;
    }
    Some(sign * (hh * 3600 + mm * 60))
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

// ----------------------------------------------------------------------------
// Binary / Hex / Bit-slicing (`subbits`)
// ----------------------------------------------------------------------------

fn eval_binary_fn(name: &str, args: &[ValRef<'_>]) -> Option<Value> {
    let res = match name {
        "bin2hex" => args
            .first()
            .map(Deref::deref)
            .and_then(value_to_bytes)
            .map(|b| Value::String(hex::encode(b)))
            .unwrap_or(Value::Null),
        "bin2hexstr" => args
            .first()
            .map(Deref::deref)
            .and_then(value_to_bytes)
            .map(|b| Value::String(hex::encode_upper(b)))
            .unwrap_or(Value::Null),
        "hex2bin" | "hexstr2bin" => args
            .first()
            .and_then(|v| v.as_str())
            .and_then(|s| hex::decode(s.trim()).ok())
            .map(|b| Value::String(String::from_utf8_lossy(&b).into_owned()))
            .unwrap_or(Value::Null),
        "subbits" => fn_subbits(args),
        _ => return None,
    };
    Some(res)
}

fn value_to_bytes(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::String(s) => Some(s.as_bytes().to_vec()),
        Value::Array(arr) => arr
            .iter()
            .map(|el| el.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect(),
        _ => None,
    }
}

fn fn_subbits(args: &[ValRef<'_>]) -> Value {
    let Some(bytes) = args.first().map(Deref::deref).and_then(value_to_bytes) else {
        return Value::Null;
    };
    let (start_bit, bit_len, dtype_idx) = if args.len() == 2 {
        let Some(len) = args[1].as_u64() else {
            return Value::Null;
        };
        (0usize, len as usize, 2usize)
    } else if args.len() >= 3 {
        let (Some(start), Some(len)) = (args[1].as_u64(), args[2].as_u64()) else {
            return Value::Null;
        };
        // EMQX subbits uses 1-based bit offset (Start = 1 means bit index 0).
        let zero_start = start.saturating_sub(1) as usize;
        (zero_start, len as usize, 3usize)
    } else {
        return Value::Null;
    };

    if bit_len == 0 || start_bit.saturating_add(bit_len) > bytes.len().saturating_mul(8) {
        return Value::Null;
    }

    let dtype = args
        .get(dtype_idx)
        .and_then(|v| v.as_str())
        .unwrap_or("integer");
    let signed = args
        .get(dtype_idx + 1)
        .and_then(|v| v.as_str())
        .map(|s| s.eq_ignore_ascii_case("signed"))
        .unwrap_or(false);
    let little_endian = args
        .get(dtype_idx + 2)
        .and_then(|v| v.as_str())
        .map(|s| s.eq_ignore_ascii_case("little"))
        .unwrap_or(false);

    if dtype.eq_ignore_ascii_case("bits") {
        let extracted = extract_bits_bytes(&bytes, start_bit, bit_len);
        return Value::String(hex::encode(extracted));
    }
    if bit_len > 64 {
        return Value::Null;
    }

    let mut raw = extract_bits_u64(&bytes, start_bit, bit_len);
    if little_endian && bit_len % 8 == 0 {
        let nbytes = bit_len / 8;
        let be = raw.to_be_bytes();
        let mut le = [0u8; 8];
        for i in 0..nbytes {
            le[i] = be[8 - nbytes + i];
        }
        raw = u64::from_le_bytes(le);
    }

    if dtype.eq_ignore_ascii_case("float") {
        let f = match bit_len {
            32 => f32::from_bits(raw as u32) as f64,
            64 => f64::from_bits(raw),
            _ => return Value::Null,
        };
        return Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }

    if signed && bit_len < 64 {
        let shift = 64 - bit_len;
        let signed_val = ((raw << shift) as i64) >> shift;
        Value::Number(signed_val.into())
    } else if signed {
        Value::Number((raw as i64).into())
    } else {
        Value::Number(raw.into())
    }
}

fn extract_bits_u64(bytes: &[u8], start_bit: usize, bit_len: usize) -> u64 {
    let mut acc = 0u64;
    for offset in 0..bit_len {
        let bit_idx = start_bit + offset;
        let bit = (bytes[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        acc = (acc << 1) | u64::from(bit);
    }
    acc
}

fn extract_bits_bytes(bytes: &[u8], start_bit: usize, bit_len: usize) -> Vec<u8> {
    let out_len = bit_len.div_ceil(8);
    let mut out = vec![0u8; out_len];
    for offset in 0..bit_len {
        let bit_idx = start_bit + offset;
        let bit = (bytes[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1;
        out[offset / 8] |= bit << (7 - (offset % 8));
    }
    out
}

// ----------------------------------------------------------------------------
// Regex & Extended String Built-ins
// ----------------------------------------------------------------------------

fn regex_for(pat: &str, cache: Option<&SqlCompiledCache>) -> Option<std::sync::Arc<Regex>> {
    if let Some(re) = cache.and_then(|c| c.regexes.get(pat)) {
        return re.clone();
    }
    compile_bounded_regex(pat).map(std::sync::Arc::new)
}

fn eval_regex_and_string_ext(
    name: &str,
    args: &[ValRef<'_>],
    cache: Option<&SqlCompiledCache>,
) -> Option<Value> {
    let res = match name {
        "regex_match" => match (
            args.first().and_then(|v| v.as_str()),
            args.get(1).and_then(|v| v.as_str()),
        ) {
            (Some(text), Some(pat)) => Value::Bool(
                regex_for(pat, cache)
                    .map(|re| re.is_match(text))
                    .unwrap_or(false),
            ),
            _ => Value::Bool(false),
        },
        "regex_replace" => fn_regex_replace(args, cache),
        "regex_extract" => match (
            args.first().and_then(|v| v.as_str()),
            args.get(1).and_then(|v| v.as_str()),
        ) {
            (Some(text), Some(pat)) => regex_for(pat, cache)
                .and_then(|re| re.find(text))
                .map(|m| Value::String(text[m.start()..m.end()].to_string()))
                .unwrap_or(Value::Null),
            _ => Value::Null,
        },
        "join" => fn_join(args),
        "contains" => fn_contains(args),
        "starts_with" => match (
            args.first().and_then(|v| v.as_str()),
            args.get(1).and_then(|v| v.as_str()),
        ) {
            (Some(s), Some(p)) => Value::Bool(s.starts_with(p)),
            _ => Value::Bool(false),
        },
        "ends_with" => match (
            args.first().and_then(|v| v.as_str()),
            args.get(1).and_then(|v| v.as_str()),
        ) {
            (Some(s), Some(suf)) => Value::Bool(s.ends_with(suf)),
            _ => Value::Bool(false),
        },
        "find" | "str_index" => match (
            args.first().and_then(|v| v.as_str()),
            args.get(1).and_then(|v| v.as_str()),
        ) {
            (Some(s), Some(needle)) => match s.find(needle) {
                Some(byte_idx) => Value::Number((s[..byte_idx].chars().count() as i64).into()),
                None => Value::Number((-1i64).into()),
            },
            _ => Value::Null,
        },
        "reverse" => match args.first().map(Deref::deref) {
            Some(Value::String(s)) => Value::String(s.chars().rev().collect()),
            Some(Value::Array(arr)) => {
                let mut rev = arr.clone();
                rev.reverse();
                Value::Array(rev)
            }
            _ => Value::Null,
        },
        "pad" => fn_pad(args),
        "sprintf" => fn_sprintf(args),
        "url_encode" => args
            .first()
            .and_then(|v| v.as_str())
            .map(|s| Value::String(relayx_common::url::percent_encode_segment(s)))
            .unwrap_or(Value::Null),
        "url_decode" => args
            .first()
            .and_then(|v| v.as_str())
            .and_then(|s| relayx_common::url::percent_decode(s).ok())
            .map(Value::String)
            .unwrap_or(Value::Null),
        _ => return None,
    };
    Some(res)
}

fn fn_regex_replace(args: &[ValRef<'_>], cache: Option<&SqlCompiledCache>) -> Value {
    let (Some(text), Some(pat), Some(rep)) = (
        args.first().and_then(|v| v.as_str()),
        args.get(1).and_then(|v| v.as_str()),
        args.get(2).and_then(|v| v.as_str()),
    ) else {
        return Value::Null;
    };
    let Some(re) = regex_for(pat, cache) else {
        return Value::Null;
    };
    let mut out = String::with_capacity(text.len().min(65_536));
    let mut last = 0usize;
    for m in re.find_iter(text) {
        let prefix_len = m.start().saturating_sub(last);
        let projected = out
            .len()
            .saturating_add(prefix_len)
            .saturating_add(rep.len());
        if projected > MAX_REGEX_REPLACE_OUTPUT_BYTES {
            return Value::Null;
        }
        out.push_str(&text[last..m.start()]);
        out.push_str(rep);
        last = m.end();
    }
    let tail_len = text.len().saturating_sub(last);
    if out.len().saturating_add(tail_len) > MAX_REGEX_REPLACE_OUTPUT_BYTES {
        return Value::Null;
    }
    out.push_str(&text[last..]);
    Value::String(out)
}

fn fn_join(args: &[ValRef<'_>]) -> Value {
    let (sep, arr) = match (
        args.first().map(Deref::deref),
        args.get(1).map(Deref::deref),
    ) {
        (Some(Value::String(s)), Some(Value::Array(a))) => (s.as_str(), a),
        (Some(Value::Array(a)), Some(Value::String(s))) => (s.as_str(), a),
        (Some(Value::Array(a)), None) => ("", a),
        _ => return Value::Null,
    };
    let parts: Vec<String> = arr.iter().map(value_to_string).collect();
    Value::String(parts.join(sep))
}

fn fn_contains(args: &[ValRef<'_>]) -> Value {
    let Some(needle) = args.get(1).map(Deref::deref) else {
        return Value::Bool(false);
    };
    match args.first().map(Deref::deref) {
        Some(Value::String(s)) => {
            Value::Bool(needle.as_str().map(|n| s.contains(n)).unwrap_or(false))
        }
        Some(Value::Array(arr)) => Value::Bool(arr.iter().any(|el| values_equal(el, needle))),
        Some(Value::Object(map)) => Value::Bool(
            needle
                .as_str()
                .map(|k| map.contains_key(k))
                .unwrap_or(false),
        ),
        _ => Value::Bool(false),
    }
}

fn fn_pad(args: &[ValRef<'_>]) -> Value {
    let (Some(s), Some(target_len)) = (
        args.first().and_then(|v| v.as_str()),
        args.get(1).and_then(|v| v.as_u64()),
    ) else {
        return Value::Null;
    };
    let pad_ch = args
        .get(2)
        .and_then(|v| v.as_str())
        .and_then(|p| p.chars().next())
        .unwrap_or(' ');
    let leading = args
        .get(3)
        .and_then(|v| v.as_str())
        .map(|side| side.eq_ignore_ascii_case("leading"))
        .unwrap_or(false);
    let cur = s.chars().count();
    let target = (target_len as usize).min(65_536);
    if cur >= target {
        return Value::String(s.to_string());
    }
    let filler: String = std::iter::repeat_n(pad_ch, target - cur).collect();
    if leading {
        Value::String(format!("{}{}", filler, s))
    } else {
        Value::String(format!("{}{}", s, filler))
    }
}

fn fn_sprintf(args: &[ValRef<'_>]) -> Value {
    let Some(fmt) = args.first().and_then(|v| v.as_str()) else {
        return Value::Null;
    };
    let mut out = String::with_capacity(fmt.len());
    let mut chars = fmt.chars().peekable();
    let mut idx = 1usize;
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('%') => out.push('%'),
                Some('s') => {
                    if let Some(v) = args.get(idx).map(Deref::deref) {
                        out.push_str(&value_to_string(v));
                        idx += 1;
                    }
                }
                Some('d') => {
                    if let Some(v) = args.get(idx).and_then(|a| a.as_i64()) {
                        out.push_str(&v.to_string());
                        idx += 1;
                    }
                }
                Some('f') => {
                    if let Some(v) = args.get(idx).and_then(|a| a.as_f64()) {
                        out.push_str(&v.to_string());
                        idx += 1;
                    }
                }
                Some(other) => {
                    out.push('%');
                    out.push(other);
                }
                None => out.push('%'),
            }
        } else {
            out.push(c);
        }
    }
    Value::String(out)
}
