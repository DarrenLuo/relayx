//! Structural JSON Schema Validator (Draft-07 / Draft-2020-12 compatible) and linear-time regex matcher.

mod format;
mod keywords;
mod regex;

pub use regex::regex_is_match;

use super::{SchemaValidationError, ValidationErrorCollector};
use regex_automata::meta::Regex;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

const MAX_SCHEMA_DEPTH: usize = 32;

/// Validate a JSON `instance` against a Draft-07 / Draft-2020-12 JSON `schema`.
pub fn validate_json_schema(
    schema: &Value,
    instance: &Value,
) -> Result<(), Vec<SchemaValidationError>> {
    let patterns =
        compile_patterns(schema).map_err(|msg| vec![SchemaValidationError::new("", msg)])?;
    validate(schema, &patterns, instance)
}

pub(in crate::schema) struct CompiledJsonSchema {
    root: Value,
    patterns: HashMap<String, Regex>,
}

impl CompiledJsonSchema {
    pub(super) fn new(root: Value) -> Result<Self, String> {
        if !root.is_object() && !root.is_boolean() {
            return Err("JSON schema root must be an object or boolean".into());
        }
        let patterns = compile_patterns(&root)?;
        Ok(Self { root, patterns })
    }

    pub(super) fn validate(&self, instance: &Value) -> Result<(), Vec<SchemaValidationError>> {
        validate(&self.root, &self.patterns, instance)
    }
}

// Follow only schema positions and local references, never keys in arbitrary
// data (e.g. a field called "pattern" inside properties or a const object).
fn compile_patterns(root: &Value) -> Result<HashMap<String, Regex>, String> {
    let mut patterns = HashMap::new();
    let mut pending = vec![root];
    let mut visited = HashSet::new();
    while let Some(node) = pending.pop() {
        if !visited.insert(std::ptr::from_ref(node)) {
            continue;
        }
        let Some(obj) = node.as_object() else {
            continue;
        };
        if let Some(pattern) = obj.get("pattern").and_then(Value::as_str) {
            if !patterns.contains_key(pattern) {
                patterns.insert(pattern.to_owned(), regex::compile(pattern)?);
            }
        }
        if let Some(target) = obj
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|p| resolve_json_pointer(root, p))
        {
            pending.push(target);
        }
        for (key, value) in obj {
            match key.as_str() {
                "$defs" | "definitions" | "properties" | "patternProperties"
                | "dependentSchemas" => {
                    if let Some(map) = value.as_object() {
                        pending.extend(map.values());
                    }
                }
                "items" | "prefixItems" | "allOf" | "anyOf" | "oneOf" => match value {
                    Value::Array(items) => pending.extend(items),
                    _ => pending.push(value),
                },
                "additionalProperties"
                | "additionalItems"
                | "propertyNames"
                | "contains"
                | "unevaluatedItems"
                | "unevaluatedProperties"
                | "not"
                | "if"
                | "then"
                | "else" => pending.push(value),
                _ => {}
            }
        }
    }
    Ok(patterns)
}

struct SchemaContext<'a> {
    root: &'a Value,
    patterns: &'a HashMap<String, Regex>,
}

fn validate(
    root: &Value,
    patterns: &HashMap<String, Regex>,
    instance: &Value,
) -> Result<(), Vec<SchemaValidationError>> {
    let mut errors = ValidationErrorCollector::new();
    let context = SchemaContext { root, patterns };
    validate_node(&context, root, instance, "", 0, &mut errors);
    errors.finish()
}

fn validate_node(
    root: &SchemaContext<'_>,
    schema: &Value,
    instance: &Value,
    path: &str,
    depth: usize,
    errors: &mut ValidationErrorCollector,
) {
    if errors.full() {
        return;
    }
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
        if errors.full() || obj.len() == 1 {
            return;
        }
    }

    keywords::validate_basic_keywords(obj, instance, path, errors);
    if errors.full() {
        return;
    }
    if let Some(s) = instance.as_str() {
        keywords::validate_string_keywords(root, obj, s, path, errors);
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
    root: &SchemaContext<'_>,
    ref_str: &str,
    instance: &Value,
    path: &str,
    depth: usize,
    errors: &mut ValidationErrorCollector,
) {
    match resolve_json_pointer(root.root, ref_str) {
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
        (Value::Number(na), Value::Number(nb)) => canonical_number(na) == canonical_number(nb),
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

#[derive(PartialEq, Hash)]
enum CanonicalNumber {
    Integer(i128),
    Float(u64),
}

fn canonical_number(n: &serde_json::Number) -> CanonicalNumber {
    if let Some(i) = n.as_i128() {
        return CanonicalNumber::Integer(i);
    }
    let f = n.as_f64().unwrap();
    if f.fract() == 0.0 && f >= i128::MIN as f64 && f < -(i128::MIN as f64) {
        CanonicalNumber::Integer(f as i128)
    } else {
        CanonicalNumber::Float(f.to_bits())
    }
}

struct CanonicalJson<'a>(&'a Value);

impl PartialEq for CanonicalJson<'_> {
    fn eq(&self, other: &Self) -> bool {
        json_deep_equal(self.0, other.0)
    }
}
impl Eq for CanonicalJson<'_> {}

impl Hash for CanonicalJson<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        hash_value(self.0, state, 0);
    }
}

fn hash_value<H: Hasher>(value: &Value, state: &mut H, depth: usize) {
    std::mem::discriminant(value).hash(state);
    if depth >= 128 {
        return;
    }
    match value {
        Value::Number(n) => canonical_number(n).hash(state),
        Value::Array(items) => {
            items.len().hash(state);
            for item in items {
                hash_value(item, state, depth + 1);
            }
        }
        Value::Object(obj) => {
            obj.len().hash(state);
            let mut combined = 0;
            for (k, v) in obj {
                let mut entry = DefaultHasher::new();
                k.hash(&mut entry);
                hash_value(v, &mut entry, depth + 1);
                combined ^= entry.finish();
            }
            combined.hash(state);
        }
        _ => value.hash(state),
    }
}
