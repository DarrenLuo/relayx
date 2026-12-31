//! Map, JSONPath, array collection, and extended math built-in functions for EMQX SQL.

use super::eval::values_equal;
use super::{eval::ValRef, SqlCompiledCache};
use serde_json::{Map, Number, Value};
use std::ops::Deref;

pub(super) fn eval_map_and_json_fn(
    name: &str,
    args: &[ValRef<'_>],
    cache: Option<&SqlCompiledCache>,
) -> Option<Value> {
    let res = match name {
        "map_put" => fn_map_put(args),
        "map_remove" => fn_map_remove(args),
        "map_keys" => match args.first().map(Deref::deref) {
            Some(Value::Object(m)) => {
                Value::Array(m.keys().map(|k| Value::String(k.clone())).collect())
            }
            _ => Value::Null,
        },
        "map_values" => match args.first().map(Deref::deref) {
            Some(Value::Object(m)) => Value::Array(m.values().cloned().collect()),
            _ => Value::Null,
        },
        "json_path" => fn_json_path(args, cache),
        _ => return None,
    };
    Some(res)
}

fn fn_map_put(args: &[ValRef<'_>]) -> Value {
    // Support both EMQX order `map_put(key, val, map)` and `map_put(map, key, val)`.
    let (key, val, map) = match (
        args.first().map(Deref::deref),
        args.get(1).map(Deref::deref),
        args.get(2).map(Deref::deref),
    ) {
        (Some(Value::String(k)), Some(v), Some(Value::Object(m))) => (k, v, m),
        (Some(Value::Object(m)), Some(Value::String(k)), Some(v)) => (k, v, m),
        _ => return Value::Null,
    };
    let mut next: Map<String, Value> = map.clone();
    next.insert(key.clone(), val.clone());
    Value::Object(next)
}

fn fn_map_remove(args: &[ValRef<'_>]) -> Value {
    let (key, map) = match (
        args.first().map(Deref::deref),
        args.get(1).map(Deref::deref),
    ) {
        (Some(Value::String(k)), Some(Value::Object(m))) => (k, m),
        (Some(Value::Object(m)), Some(Value::String(k))) => (k, m),
        _ => return Value::Null,
    };
    let mut next = map.clone();
    next.remove(key);
    Value::Object(next)
}

fn fn_json_path(args: &[ValRef<'_>], cache: Option<&SqlCompiledCache>) -> Value {
    let (Some(root_arg), Some(path)) = (
        args.first().map(Deref::deref),
        args.get(1).and_then(|v| v.as_str()),
    ) else {
        return Value::Null;
    };
    let owned_root;
    let root = if let Value::String(s) = root_arg {
        match serde_json::from_str::<Value>(s) {
            Ok(v) => {
                owned_root = v;
                &owned_root
            }
            Err(_) => return Value::Null,
        }
    } else {
        root_arg
    };

    let dynamic;
    let path = match cache.and_then(|c| c.paths.get(path)) {
        Some(compiled) => compiled.as_ref(),
        None => {
            dynamic = CompiledJsonPath::new(path);
            &dynamic
        }
    };
    path.evaluate(root)
}

const MAX_JSON_PATH_VISITS: usize = 50_000;

#[derive(Debug)]
pub(super) struct CompiledJsonPath {
    tokens: Vec<PathTok>,
    wildcard: bool,
}

impl CompiledJsonPath {
    pub(super) fn new(path: &str) -> Self {
        let tokens = parse_json_path_tokens(path);
        let wildcard = tokens.iter().any(|t| matches!(t, PathTok::Wildcard));
        Self { tokens, wildcard }
    }

    fn evaluate(&self, root: &Value) -> Value {
        let mut matches = vec![root];
        let mut budget = MAX_JSON_PATH_VISITS;
        for tok in &self.tokens {
            let mut next = Vec::new();
            for cur in matches {
                if budget == 0 {
                    break;
                }
                let before = next.len();
                match tok {
                    PathTok::Wildcard => match cur {
                        Value::Array(arr) => next.extend(arr.iter().take(budget)),
                        Value::Object(obj) => next.extend(obj.values().take(budget)),
                        _ => {}
                    },
                    PathTok::Index(idx) => next.extend(cur.get(*idx)),
                    PathTok::Key(k) => match cur {
                        Value::Array(arr) => {
                            next.extend(k.parse::<usize>().ok().and_then(|i| arr.get(i)))
                        }
                        _ => next.extend(cur.get(k)),
                    },
                }
                budget -= (next.len() - before).max(1);
            }
            matches = next;
            if matches.is_empty() {
                break;
            }
        }
        if self.wildcard {
            Value::Array(matches.into_iter().cloned().collect())
        } else {
            matches.into_iter().next().cloned().unwrap_or(Value::Null)
        }
    }
}

#[derive(Debug)]
enum PathTok {
    Key(String),
    Index(usize),
    Wildcard,
}

fn parse_json_path_tokens(path: &str) -> Vec<PathTok> {
    let stripped = path.trim().strip_prefix('$').unwrap_or(path.trim());
    let mut out = Vec::new();
    let chars: Vec<char> = stripped.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '.' => i += 1,
            '[' => {
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != ']' {
                    i += 1;
                }
                let inner: String = chars[start..i].iter().collect();
                if i < chars.len() && chars[i] == ']' {
                    i += 1;
                }
                let trimmed = inner.trim().trim_matches('\'').trim_matches('"');
                if trimmed == "*" {
                    out.push(PathTok::Wildcard);
                } else if let Ok(idx) = trimmed.parse::<usize>() {
                    out.push(PathTok::Index(idx));
                } else if !trimmed.is_empty() {
                    out.push(PathTok::Key(trimmed.to_string()));
                }
            }
            _ => {
                let start = i;
                while i < chars.len() && chars[i] != '.' && chars[i] != '[' {
                    i += 1;
                }
                let seg: String = chars[start..i].iter().collect();
                if seg == "*" {
                    out.push(PathTok::Wildcard);
                } else if !seg.is_empty() {
                    out.push(PathTok::Key(seg));
                }
            }
        }
    }
    out
}

pub(super) fn eval_collection_and_math_ext(name: &str, args: &[ValRef<'_>]) -> Option<Value> {
    let res = match name {
        "pow" => match (
            args.first().and_then(|v| v.as_f64()),
            args.get(1).and_then(|v| v.as_f64()),
        ) {
            (Some(b), Some(e)) => Number::from_f64(b.powf(e))
                .map(Value::Number)
                .unwrap_or(Value::Null),
            _ => Value::Null,
        },
        "sqrt" => args
            .first()
            .and_then(|v| v.as_f64())
            .filter(|&x| x >= 0.0)
            .and_then(|x| Number::from_f64(x.sqrt()))
            .map(Value::Number)
            .unwrap_or(Value::Null),
        "log" => args
            .first()
            .and_then(|v| v.as_f64())
            .filter(|&x| x > 0.0)
            .and_then(|x| Number::from_f64(x.ln()))
            .map(Value::Number)
            .unwrap_or(Value::Null),
        "log10" => args
            .first()
            .and_then(|v| v.as_f64())
            .filter(|&x| x > 0.0)
            .and_then(|x| Number::from_f64(x.log10()))
            .map(Value::Number)
            .unwrap_or(Value::Null),
        "min" => fn_minmax(args, true),
        "max" => fn_minmax(args, false),
        "clamp" => match (
            args.first().and_then(|v| v.as_f64()),
            args.get(1).and_then(|v| v.as_f64()),
            args.get(2).and_then(|v| v.as_f64()),
        ) {
            (Some(x), Some(lo), Some(hi)) if lo <= hi => Number::from_f64(x.clamp(lo, hi))
                .map(Value::Number)
                .unwrap_or(Value::Null),
            _ => Value::Null,
        },
        "array_concat" => {
            let mut out = Vec::new();
            for arg in args {
                if let Value::Array(arr) = &**arg {
                    out.extend(arr.iter().cloned());
                }
            }
            Value::Array(out)
        }
        "array_distinct" => match args.first().map(Deref::deref) {
            Some(Value::Array(arr)) => {
                let mut out: Vec<Value> = Vec::new();
                for el in arr {
                    if !out.iter().any(|existing| values_equal(existing, el)) {
                        out.push(el.clone());
                    }
                }
                Value::Array(out)
            }
            _ => Value::Null,
        },
        "array_slice" => fn_array_slice(args),
        "array_flatten" => match args.first().map(Deref::deref) {
            Some(Value::Array(arr)) => {
                let mut out = Vec::new();
                for el in arr {
                    match el {
                        Value::Array(inner) => out.extend(inner.iter().cloned()),
                        other => out.push(other.clone()),
                    }
                }
                Value::Array(out)
            }
            _ => Value::Null,
        },
        _ => return None,
    };
    Some(res)
}

fn fn_minmax(args: &[ValRef<'_>], is_min: bool) -> Value {
    if let [arg] = args {
        if let Value::Array(arr) = &**arg {
            return minmax(arr.iter(), is_min);
        }
    }
    minmax(args.iter().map(Deref::deref), is_min)
}

fn minmax<'a>(slice: impl Iterator<Item = &'a Value>, is_min: bool) -> Value {
    let mut best: Option<&Value> = None;
    let mut best_f = 0.0_f64;
    for v in slice {
        let Some(f) = v.as_f64() else {
            continue;
        };
        let replace = match best {
            None => true,
            Some(_) if is_min => f < best_f,
            Some(_) => f > best_f,
        };
        if replace {
            best = Some(v);
            best_f = f;
        }
    }
    best.cloned().unwrap_or(Value::Null)
}

fn fn_array_slice(args: &[ValRef<'_>]) -> Value {
    let Some(Value::Array(arr)) = args.first().map(Deref::deref) else {
        return Value::Null;
    };
    let start_i = args.get(1).and_then(|v| v.as_i64()).unwrap_or(0);
    let start = if start_i < 0 {
        arr.len().saturating_sub(start_i.unsigned_abs() as usize)
    } else {
        (start_i as usize).min(arr.len())
    };
    let end = match args.get(2).and_then(|v| v.as_i64()) {
        Some(len) if len <= 0 => start,
        Some(len) => start.saturating_add(len as usize).min(arr.len()),
        None => arr.len(),
    };
    Value::Array(arr[start..end].to_vec())
}
