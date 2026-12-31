//! Core built-in EMQX SQL scalar, crypto, time, and type functions.

use super::builtins_ext::eval_builtin_ext;
use super::eval::is_truthy;
use super::{eval::ValRef, SqlCompiledCache};
use base64::Engine as _;
use md5::{Digest as _, Md5};
use serde_json::{Number, Value};
use sha2::Sha256;
use std::ops::Deref;
use std::time::{SystemTime, UNIX_EPOCH};

/// Compute the lowercase hex-encoded RFC 1321 MD5 digest of `data`.
pub fn md5_hex(data: &[u8]) -> String {
    hex::encode(Md5::digest(data))
}

pub(super) fn value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

pub(super) fn eval_builtin(
    name: &str,
    args: &[ValRef<'_>],
    topic: &str,
    cache: Option<&SqlCompiledCache>,
) -> Value {
    if let Some(v) = eval_encoding_and_crypto(name, args) {
        return v;
    }
    if let Some(v) = eval_string_core(name, args) {
        return v;
    }
    if let Some(v) = eval_math_and_cast(name, args) {
        return v;
    }
    if let Some(v) = eval_context_and_type(name, args, topic) {
        return v;
    }
    eval_builtin_ext(name, args, cache).unwrap_or(Value::Null)
}

fn eval_encoding_and_crypto(name: &str, args: &[ValRef<'_>]) -> Option<Value> {
    let res = match name {
        "json_decode" => match args.first().map(Deref::deref) {
            Some(Value::String(s)) => serde_json::from_str(s).unwrap_or(Value::Null),
            Some(other) => other.clone(),
            None => Value::Null,
        },
        "json_encode" => match args.first().map(Deref::deref) {
            Some(v) => Value::String(serde_json::to_string(v).unwrap_or_default()),
            None => Value::Null,
        },
        "base64_encode" => match args.first().map(Deref::deref) {
            Some(v) => Value::String(
                base64::engine::general_purpose::STANDARD.encode(value_to_string(v).as_bytes()),
            ),
            None => Value::Null,
        },
        "base64_decode" => match args.first().and_then(|v| v.as_str()) {
            Some(s) => base64::engine::general_purpose::STANDARD
                .decode(s)
                .map(|bytes| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
                .unwrap_or(Value::Null),
            None => Value::Null,
        },
        "md5" => match args.first().map(Deref::deref) {
            Some(v) if !v.is_null() => Value::String(md5_hex(value_to_string(v).as_bytes())),
            _ => Value::Null,
        },
        "sha256" => match args.first().map(Deref::deref) {
            Some(v) if !v.is_null() => {
                let digest = Sha256::digest(value_to_string(v).as_bytes());
                Value::String(hex::encode(digest))
            }
            _ => Value::Null,
        },
        _ => return None,
    };
    Some(res)
}

fn eval_string_core(name: &str, args: &[ValRef<'_>]) -> Option<Value> {
    let res = match name {
        "lower" | "lowercase" => match args.first().map(Deref::deref) {
            Some(v) if !v.is_null() => Value::String(value_to_string(v).to_lowercase()),
            _ => Value::Null,
        },
        "upper" | "uppercase" => match args.first().map(Deref::deref) {
            Some(v) if !v.is_null() => Value::String(value_to_string(v).to_uppercase()),
            _ => Value::Null,
        },
        "concat" => {
            let mut out = String::new();
            for a in args {
                if !a.is_null() {
                    out.push_str(&value_to_string(a));
                }
            }
            Value::String(out)
        }
        "split" => eval_split(args),
        "substr" => eval_substr(args),
        "trim" => args
            .first()
            .and_then(|v| v.as_str())
            .map(|s| Value::String(s.trim().into()))
            .unwrap_or(Value::Null),
        "ltrim" => args
            .first()
            .and_then(|v| v.as_str())
            .map(|s| Value::String(s.trim_start().into()))
            .unwrap_or(Value::Null),
        "rtrim" => args
            .first()
            .and_then(|v| v.as_str())
            .map(|s| Value::String(s.trim_end().into()))
            .unwrap_or(Value::Null),
        "strlen" | "length" => match args.first().map(Deref::deref) {
            Some(Value::String(s)) => Value::Number((s.chars().count() as u64).into()),
            Some(Value::Array(a)) => Value::Number((a.len() as u64).into()),
            Some(Value::Object(m)) => Value::Number((m.len() as u64).into()),
            _ => Value::Null,
        },
        "replace" => match (
            args.first().and_then(|v| v.as_str()),
            args.get(1).and_then(|v| v.as_str()),
            args.get(2).and_then(|v| v.as_str()),
        ) {
            (Some(s), Some(from), Some(to)) => Value::String(s.replace(from, to)),
            _ => Value::Null,
        },
        _ => return None,
    };
    Some(res)
}

fn eval_split(args: &[ValRef<'_>]) -> Value {
    let Some(s) = args.first().and_then(|v| v.as_str()) else {
        return Value::Null;
    };
    let delim = args.get(1).and_then(|v| v.as_str()).unwrap_or("");
    let mode = args.get(2).and_then(|v| v.as_str()).unwrap_or("all");
    let parts: Vec<Value> = match mode {
        "leading" => match s.split_once(delim) {
            Some((a, b)) => vec![Value::String(a.into()), Value::String(b.into())],
            None => vec![Value::String(s.into())],
        },
        "trailing" => match s.rsplit_once(delim) {
            Some((a, b)) => vec![Value::String(a.into()), Value::String(b.into())],
            None => vec![Value::String(s.into())],
        },
        _ => s.split(delim).map(|p| Value::String(p.into())).collect(),
    };
    Value::Array(parts)
}

fn eval_substr(args: &[ValRef<'_>]) -> Value {
    let Some(s) = args.first().and_then(|v| v.as_str()) else {
        return Value::Null;
    };
    let start_i = args.get(1).and_then(|v| v.as_i64()).unwrap_or(0);
    let chars: Vec<char> = s.chars().collect();
    let start = if start_i < 0 {
        chars.len().saturating_sub(start_i.unsigned_abs() as usize)
    } else {
        (start_i as usize).min(chars.len())
    };
    let sliced = if let Some(len_i) = args.get(2).and_then(|v| v.as_i64()) {
        if len_i <= 0 {
            &chars[0..0]
        } else {
            let end = start.saturating_add(len_i as usize).min(chars.len());
            &chars[start..end]
        }
    } else {
        &chars[start..]
    };
    Value::String(sliced.iter().collect())
}

fn eval_math_and_cast(name: &str, args: &[ValRef<'_>]) -> Option<Value> {
    let res = match name {
        "coalesce" => args
            .iter()
            .find(|v| !v.is_null())
            .map(|v| (**v).clone())
            .unwrap_or(Value::Null),
        "abs" => match args.first().map(Deref::deref) {
            Some(Value::Number(n)) => n
                .as_i64()
                .map(|i| Value::Number(i.saturating_abs().into()))
                .or_else(|| {
                    n.as_f64()
                        .and_then(|f| Number::from_f64(f.abs()))
                        .map(Value::Number)
                })
                .unwrap_or(Value::Null),
            _ => Value::Null,
        },
        "ceil" => args
            .first()
            .and_then(|v| v.as_f64())
            .map(|f| Value::Number((f.ceil() as i64).into()))
            .unwrap_or(Value::Null),
        "floor" => args
            .first()
            .and_then(|v| v.as_f64())
            .map(|f| Value::Number((f.floor() as i64).into()))
            .unwrap_or(Value::Null),
        "round" => eval_round(args),
        "str" => args
            .first()
            .map(Deref::deref)
            .map(|v| Value::String(value_to_string(v)))
            .unwrap_or(Value::Null),
        "int" => eval_int_cast(args.first().map(Deref::deref)),
        "float" => eval_float_cast(args.first().map(Deref::deref)),
        "bool" => args
            .first()
            .map(Deref::deref)
            .map(|v| Value::Bool(is_truthy(v)))
            .unwrap_or(Value::Bool(false)),
        _ => return None,
    };
    Some(res)
}

fn eval_round(args: &[ValRef<'_>]) -> Value {
    let Some(f) = args.first().and_then(|v| v.as_f64()) else {
        return Value::Null;
    };
    if let Some(digits) = args.get(1).and_then(|v| v.as_i64()) {
        let factor = 10_f64.powi(digits.clamp(-12, 12) as i32);
        return Number::from_f64((f * factor).round() / factor)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }
    Value::Number((f.round() as i64).into())
}

fn eval_int_cast(val: Option<&Value>) -> Value {
    match val {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .map(|i| Value::Number(i.into()))
            .unwrap_or(Value::Null),
        Some(Value::String(s)) => s
            .trim()
            .parse::<i64>()
            .map(|i| Value::Number(i.into()))
            .unwrap_or(Value::Null),
        Some(Value::Bool(b)) => Value::Number((if *b { 1i64 } else { 0i64 }).into()),
        _ => Value::Null,
    }
}

fn eval_float_cast(val: Option<&Value>) -> Value {
    match val {
        Some(Value::Number(n)) => n
            .as_f64()
            .and_then(Number::from_f64)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        Some(Value::String(s)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .and_then(Number::from_f64)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

fn eval_context_and_type(name: &str, args: &[ValRef<'_>], topic: &str) -> Option<Value> {
    let res = match name {
        "now_timestamp" => eval_now_timestamp(args),
        "topic" => eval_topic(args, topic),
        "nth" => match (
            args.first().and_then(|v| v.as_i64()),
            args.get(1).map(Deref::deref),
        ) {
            (Some(idx), Some(Value::Array(arr))) if idx > 0 => {
                arr.get((idx - 1) as usize).cloned().unwrap_or(Value::Null)
            }
            _ => Value::Null,
        },
        "map_get" => match (
            args.first().and_then(|v| v.as_str()),
            args.get(1).map(Deref::deref),
        ) {
            (Some(k), Some(Value::Object(m))) => m.get(k).cloned().unwrap_or_else(|| {
                args.get(2)
                    .map(Deref::deref)
                    .cloned()
                    .unwrap_or(Value::Null)
            }),
            _ => args
                .get(2)
                .map(Deref::deref)
                .cloned()
                .unwrap_or(Value::Null),
        },
        "is_null" => Value::Bool(
            args.first()
                .map(Deref::deref)
                .map(|v| v.is_null())
                .unwrap_or(true),
        ),
        "is_not_null" => Value::Bool(
            args.first()
                .map(Deref::deref)
                .map(|v| !v.is_null())
                .unwrap_or(false),
        ),
        "is_str" => Value::Bool(matches!(
            args.first().map(Deref::deref),
            Some(Value::String(_))
        )),
        "is_num" => Value::Bool(matches!(
            args.first().map(Deref::deref),
            Some(Value::Number(_))
        )),
        "is_bool" => Value::Bool(matches!(
            args.first().map(Deref::deref),
            Some(Value::Bool(_))
        )),
        "is_map" => Value::Bool(matches!(
            args.first().map(Deref::deref),
            Some(Value::Object(_))
        )),
        "is_array" => Value::Bool(matches!(
            args.first().map(Deref::deref),
            Some(Value::Array(_))
        )),
        _ => return None,
    };
    Some(res)
}

fn eval_now_timestamp(args: &[ValRef<'_>]) -> Value {
    let unit = args
        .first()
        .and_then(|v| v.as_str())
        .unwrap_or("second")
        .to_ascii_lowercase();
    let ts: u64 = match unit.as_str() {
        "second" | "s" => relayx_common::time::now_epoch_secs(),
        "millisecond" | "ms" => relayx_common::time::now_epoch_ms(),
        "microsecond" | "us" => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64,
        "nanosecond" | "ns" => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64,
        _ => relayx_common::time::now_epoch_secs(),
    };
    Value::Number(ts.into())
}

fn eval_topic(args: &[ValRef<'_>], topic: &str) -> Value {
    if args.is_empty() {
        return Value::String(topic.to_owned());
    }
    match args[0].as_i64() {
        Some(idx) if idx > 0 => topic
            .split('/')
            .nth((idx - 1) as usize)
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null),
        _ => Value::Null,
    }
}
