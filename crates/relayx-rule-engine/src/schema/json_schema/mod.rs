//! Structural JSON Schema Validator (Draft-07 / Draft-2020-12 compatible) and linear-time regex matcher.

mod format;
mod keywords;
mod regex;

pub use regex::regex_is_match;

use super::SchemaValidationError;
use serde_json::Value;

const MAX_SCHEMA_DEPTH: usize = 32;

/// Validate a JSON `instance` against a Draft-07 / Draft-2020-12 JSON `schema`.
pub fn validate_json_schema(
    schema: &Value,
    instance: &Value,
) -> Result<(), Vec<SchemaValidationError>> {
    let mut errors = Vec::new();
    validate_node(schema, schema, instance, "", 0, &mut errors);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

pub(super) fn validate_node(
    root: &Value,
    schema: &Value,
    instance: &Value,
    path: &str,
    depth: usize,
    errors: &mut Vec<SchemaValidationError>,
) {
    if depth > MAX_SCHEMA_DEPTH {
        errors.push(SchemaValidationError {
            path: path.to_string(),
            message: "schema validation exceeded maximum recursion depth".into(),
        });
        return;
    }

    if let Some(b) = schema.as_bool() {
        if !b {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: "rejected by false schema".into(),
            });
        }
        return;
    }

    let Some(obj) = schema.as_object() else {
        return;
    };

    if let Some(ref_str) = obj.get("$ref").and_then(|v| v.as_str()) {
        validate_ref(root, ref_str, instance, path, depth, errors);
        if obj.len() == 1 {
            return;
        }
    }

    keywords::validate_basic_keywords(obj, instance, path, errors);
    if let Some(s) = instance.as_str() {
        keywords::validate_string_keywords(obj, s, path, errors);
    }
    if let Some(num) = instance.as_f64() {
        keywords::validate_number_keywords(obj, num, path, errors);
    }
    if let Some(inst_obj) = instance.as_object() {
        keywords::validate_object_keywords(root, obj, inst_obj, path, depth, errors);
    }
    if let Some(arr) = instance.as_array() {
        keywords::validate_array_keywords(root, obj, arr, path, depth, errors);
    }
    keywords::validate_combinators(root, obj, instance, path, depth, errors);
}

fn validate_ref(
    root: &Value,
    ref_str: &str,
    instance: &Value,
    path: &str,
    depth: usize,
    errors: &mut Vec<SchemaValidationError>,
) {
    match resolve_json_pointer(root, ref_str) {
        Some(target) => validate_node(root, target, instance, path, depth + 1, errors),
        None => errors.push(SchemaValidationError {
            path: path.to_string(),
            message: format!("unresolved $ref '{}'", ref_str),
        }),
    }
}

fn resolve_json_pointer<'a>(root: &'a Value, pointer: &str) -> Option<&'a Value> {
    let stripped = pointer.strip_prefix('#')?;
    if stripped.is_empty() {
        return Some(root);
    }
    let path = stripped.strip_prefix('/')?;
    let mut cur = root;
    for raw_seg in path.split('/') {
        let seg = raw_seg.replace("~1", "/").replace("~0", "~");
        match cur {
            Value::Object(m) => cur = m.get(&seg)?,
            Value::Array(a) => {
                let idx = seg.parse::<usize>().ok()?;
                cur = a.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

pub(in crate::schema) fn matches_json_type(instance: &Value, expected: &str) -> bool {
    match expected {
        "null" => instance.is_null(),
        "boolean" => instance.is_boolean(),
        "string" => instance.is_string(),
        "array" => instance.is_array(),
        "object" => instance.is_object(),
        "number" => instance.is_number(),
        "integer" => match instance {
            Value::Number(n) => {
                n.is_i64()
                    || n.is_u64()
                    || n.as_f64()
                        .map(|f| f.is_finite() && f.fract() == 0.0)
                        .unwrap_or(false)
            }
            _ => false,
        },
        _ => false,
    }
}

pub(super) fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

pub(super) fn json_deep_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            if let (Some(fa), Some(fb)) = (na.as_f64(), nb.as_f64()) {
                (fa - fb).abs() < 1e-12
            } else {
                na == nb
            }
        }
        (Value::Array(aa), Value::Array(ab)) => {
            aa.len() == ab.len() && aa.iter().zip(ab.iter()).all(|(x, y)| json_deep_equal(x, y))
        }
        (Value::Object(oa), Value::Object(ob)) => {
            oa.len() == ob.len()
                && oa
                    .iter()
                    .all(|(k, va)| ob.get(k).map(|vb| json_deep_equal(va, vb)).unwrap_or(false))
        }
        _ => a == b,
    }
}
