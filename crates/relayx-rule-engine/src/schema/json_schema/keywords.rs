//! JSON Schema keyword validators grouped by instance type and combinator kind.

use super::format::check_json_format;
use super::regex::regex_is_match;
use super::{json_deep_equal, json_type_name, matches_json_type, validate_node};
use crate::schema::SchemaValidationError;
use serde_json::{Map, Value};

pub(super) fn validate_basic_keywords(
    obj: &Map<String, Value>,
    instance: &Value,
    path: &str,
    errors: &mut Vec<SchemaValidationError>,
) {
    if let Some(type_val) = obj.get("type") {
        let type_ok = match type_val {
            Value::String(t) => matches_json_type(instance, t),
            Value::Array(arr) => arr
                .iter()
                .filter_map(|v| v.as_str())
                .any(|t| matches_json_type(instance, t)),
            _ => true,
        };
        if !type_ok {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!(
                    "expected type {}, got {}",
                    type_val,
                    json_type_name(instance)
                ),
            });
        }
    }

    if let Some(const_val) = obj.get("const") {
        if !json_deep_equal(instance, const_val) {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!("value must equal const {}", const_val),
            });
        }
    }

    if let Some(Value::Array(enum_vals)) = obj.get("enum") {
        if !enum_vals.iter().any(|v| json_deep_equal(instance, v)) {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: "value is not one of the allowed enum values".into(),
            });
        }
    }
}

pub(super) fn validate_string_keywords(
    obj: &Map<String, Value>,
    s: &str,
    path: &str,
    errors: &mut Vec<SchemaValidationError>,
) {
    let char_len = s.chars().count();
    if let Some(min_len) = obj.get("minLength").and_then(|v| v.as_u64()) {
        if (char_len as u64) < min_len {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!(
                    "string length {} is less than minLength {}",
                    char_len, min_len
                ),
            });
        }
    }
    if let Some(max_len) = obj.get("maxLength").and_then(|v| v.as_u64()) {
        if (char_len as u64) > max_len {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!("string length {} exceeds maxLength {}", char_len, max_len),
            });
        }
    }
    if let Some(pat) = obj.get("pattern").and_then(|v| v.as_str()) {
        if !regex_is_match(pat, s) {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!("string '{}' does not match pattern '{}'", s, pat),
            });
        }
    }
    if let Some(fmt) = obj.get("format").and_then(|v| v.as_str()) {
        if !check_json_format(fmt, s) {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!("string '{}' does not satisfy format '{}'", s, fmt),
            });
        }
    }
}

pub(super) fn validate_number_keywords(
    obj: &Map<String, Value>,
    num: f64,
    path: &str,
    errors: &mut Vec<SchemaValidationError>,
) {
    let excl_min_bool = obj
        .get("exclusiveMinimum")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let excl_max_bool = obj
        .get("exclusiveMaximum")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if let Some(min_v) = obj.get("minimum").and_then(|v| v.as_f64()) {
        if (excl_min_bool && num <= min_v) || (!excl_min_bool && num < min_v) {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!("number {} violates minimum {}", num, min_v),
            });
        }
    }
    if let Some(excl_min) = obj.get("exclusiveMinimum").and_then(|v| v.as_f64()) {
        if num <= excl_min {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!("number {} must be > exclusiveMinimum {}", num, excl_min),
            });
        }
    }
    if let Some(max_v) = obj.get("maximum").and_then(|v| v.as_f64()) {
        if (excl_max_bool && num >= max_v) || (!excl_max_bool && num > max_v) {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!("number {} violates maximum {}", num, max_v),
            });
        }
    }
    if let Some(excl_max) = obj.get("exclusiveMaximum").and_then(|v| v.as_f64()) {
        if num >= excl_max {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!("number {} must be < exclusiveMaximum {}", num, excl_max),
            });
        }
    }
    if let Some(mult) = obj.get("multipleOf").and_then(|v| v.as_f64()) {
        if mult > 0.0 {
            let quotient = num / mult;
            if (quotient - quotient.round()).abs() > 1e-9 {
                errors.push(SchemaValidationError {
                    path: path.to_string(),
                    message: format!("number {} is not a multiple of {}", num, mult),
                });
            }
        }
    }
}

pub(super) fn validate_object_keywords(
    root: &Value,
    obj: &Map<String, Value>,
    inst_obj: &Map<String, Value>,
    path: &str,
    depth: usize,
    errors: &mut Vec<SchemaValidationError>,
) {
    validate_object_bounds(obj, inst_obj, path, errors);

    let props_schema = obj.get("properties").and_then(|v| v.as_object());
    if let Some(props) = props_schema {
        for (k, sub_schema) in props {
            if let Some(prop_val) = inst_obj.get(k) {
                let child_path = format!("{}/{}", path, k);
                validate_node(root, sub_schema, prop_val, &child_path, depth + 1, errors);
            }
        }
    }

    if let Some(add_props) = obj.get("additionalProperties") {
        validate_additional_properties(
            root,
            props_schema,
            add_props,
            inst_obj,
            path,
            depth,
            errors,
        );
    }
}

fn validate_object_bounds(
    obj: &Map<String, Value>,
    inst_obj: &Map<String, Value>,
    path: &str,
    errors: &mut Vec<SchemaValidationError>,
) {
    if let Some(min_p) = obj.get("minProperties").and_then(|v| v.as_u64()) {
        if (inst_obj.len() as u64) < min_p {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!(
                    "object has {} properties, fewer than minProperties {}",
                    inst_obj.len(),
                    min_p
                ),
            });
        }
    }
    if let Some(max_p) = obj.get("maxProperties").and_then(|v| v.as_u64()) {
        if (inst_obj.len() as u64) > max_p {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!(
                    "object has {} properties, more than maxProperties {}",
                    inst_obj.len(),
                    max_p
                ),
            });
        }
    }
    if let Some(Value::Array(req)) = obj.get("required") {
        for r in req {
            if let Some(req_key) = r.as_str() {
                if !inst_obj.contains_key(req_key) {
                    errors.push(SchemaValidationError {
                        path: format!("{}/{}", path, req_key),
                        message: format!("missing required property '{}'", req_key),
                    });
                }
            }
        }
    }
}

fn validate_additional_properties(
    root: &Value,
    props_schema: Option<&Map<String, Value>>,
    add_props: &Value,
    inst_obj: &Map<String, Value>,
    path: &str,
    depth: usize,
    errors: &mut Vec<SchemaValidationError>,
) {
    for (k, prop_val) in inst_obj {
        if props_schema.map(|p| p.contains_key(k)).unwrap_or(false) {
            continue;
        }
        let child_path = format!("{}/{}", path, k);
        match add_props {
            Value::Bool(false) => errors.push(SchemaValidationError {
                path: child_path,
                message: format!("additional property '{}' is not allowed", k),
            }),
            Value::Bool(true) => {}
            sub_schema => {
                validate_node(root, sub_schema, prop_val, &child_path, depth + 1, errors);
            }
        }
    }
}

pub(super) fn validate_array_keywords(
    root: &Value,
    obj: &Map<String, Value>,
    arr: &[Value],
    path: &str,
    depth: usize,
    errors: &mut Vec<SchemaValidationError>,
) {
    validate_array_bounds(obj, arr, path, errors);

    if let Some(Value::Array(prefix_schemas)) = obj.get("prefixItems") {
        for (idx, sub) in prefix_schemas.iter().enumerate() {
            if let Some(item) = arr.get(idx) {
                let child_path = format!("{}/{}", path, idx);
                validate_node(root, sub, item, &child_path, depth + 1, errors);
            }
        }
    }

    if let Some(items_schema) = obj.get("items") {
        match items_schema {
            Value::Array(tuple_schemas) => {
                for (idx, sub) in tuple_schemas.iter().enumerate() {
                    if let Some(item) = arr.get(idx) {
                        let child_path = format!("{}/{}", path, idx);
                        validate_node(root, sub, item, &child_path, depth + 1, errors);
                    }
                }
            }
            sub_schema => {
                let start = obj
                    .get("prefixItems")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                for (idx, item) in arr.iter().enumerate().skip(start) {
                    let child_path = format!("{}/{}", path, idx);
                    validate_node(root, sub_schema, item, &child_path, depth + 1, errors);
                }
            }
        }
    }
}

fn validate_array_bounds(
    obj: &Map<String, Value>,
    arr: &[Value],
    path: &str,
    errors: &mut Vec<SchemaValidationError>,
) {
    if let Some(min_i) = obj.get("minItems").and_then(|v| v.as_u64()) {
        if (arr.len() as u64) < min_i {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!(
                    "array has {} items, fewer than minItems {}",
                    arr.len(),
                    min_i
                ),
            });
        }
    }
    if let Some(max_i) = obj.get("maxItems").and_then(|v| v.as_u64()) {
        if (arr.len() as u64) > max_i {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!(
                    "array has {} items, more than maxItems {}",
                    arr.len(),
                    max_i
                ),
            });
        }
    }
    if obj
        .get("uniqueItems")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        for i in 0..arr.len() {
            for j in (i + 1)..arr.len() {
                if json_deep_equal(&arr[i], &arr[j]) {
                    errors.push(SchemaValidationError {
                        path: format!("{}/{}", path, j),
                        message: format!("duplicate array item at indices {} and {}", i, j),
                    });
                    break;
                }
            }
        }
    }
}

pub(super) fn validate_combinators(
    root: &Value,
    obj: &Map<String, Value>,
    instance: &Value,
    path: &str,
    depth: usize,
    errors: &mut Vec<SchemaValidationError>,
) {
    if let Some(Value::Array(all_of)) = obj.get("allOf") {
        for sub in all_of {
            validate_node(root, sub, instance, path, depth + 1, errors);
        }
    }

    if let Some(Value::Array(any_of)) = obj.get("anyOf") {
        let any_ok = any_of.iter().any(|sub| {
            let mut sub_errs = Vec::new();
            validate_node(root, sub, instance, path, depth + 1, &mut sub_errs);
            sub_errs.is_empty()
        });
        if !any_ok {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: "value did not satisfy any subschema in anyOf".into(),
            });
        }
    }

    if let Some(Value::Array(one_of)) = obj.get("oneOf") {
        let match_count = one_of
            .iter()
            .filter(|sub| {
                let mut sub_errs = Vec::new();
                validate_node(root, sub, instance, path, depth + 1, &mut sub_errs);
                sub_errs.is_empty()
            })
            .count();
        if match_count != 1 {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: format!(
                    "value matched {} subschemas in oneOf (expected exactly 1)",
                    match_count
                ),
            });
        }
    }

    if let Some(not_schema) = obj.get("not") {
        let mut sub_errs = Vec::new();
        validate_node(root, not_schema, instance, path, depth + 1, &mut sub_errs);
        if sub_errs.is_empty() {
            errors.push(SchemaValidationError {
                path: path.to_string(),
                message: "value must not match 'not' subschema".into(),
            });
        }
    }

    if let Some(if_schema) = obj.get("if") {
        let mut if_errs = Vec::new();
        validate_node(root, if_schema, instance, path, depth + 1, &mut if_errs);
        if if_errs.is_empty() {
            if let Some(then_schema) = obj.get("then") {
                validate_node(root, then_schema, instance, path, depth + 1, errors);
            }
        } else if let Some(else_schema) = obj.get("else") {
            validate_node(root, else_schema, instance, path, depth + 1, errors);
        }
    }
}
