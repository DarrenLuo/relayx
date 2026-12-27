//! Apache Avro schema parser, JSON validator, and binary wire decoder powered by `apache-avro`.

use super::json_schema::matches_json_type;
use super::{AvroFieldDesc, AvroSchemaMeta, SchemaValidationError, MAX_WIRE_BYTES, MAX_WIRE_DEPTH};
use apache_avro::schema::{NamesRef, Namespace, ResolvedSchema};
use apache_avro::types::Value as AvroValue;
use apache_avro::Schema as AvroSchema;
use base64::Engine as _;
use serde_json::{Map, Number, Value};
use std::io::Cursor;

const MAX_WIRE_ITEMS: usize = 65_536;

/// Parse and validate an Apache Avro JSON record schema using `apache-avro`.
pub fn parse_avro_schema(source: &str) -> Result<AvroSchemaMeta, String> {
    let parsed =
        AvroSchema::parse_str(source).map_err(|e| format!("invalid Apache Avro schema: {}", e))?;
    let AvroSchema::Record(rec) = &parsed else {
        return Err("Avro top-level schema must have type='record'".into());
    };
    let val: Value =
        serde_json::from_str(source).map_err(|e| format!("invalid Avro JSON schema: {}", e))?;
    let raw_fields = val
        .get("fields")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Avro record schema missing 'fields' array".to_string())?;

    let mut fields = Vec::with_capacity(rec.fields.len());
    for (idx, rf) in rec.fields.iter().enumerate() {
        let ftype = raw_fields
            .get(idx)
            .and_then(|o| o.get("type"))
            .cloned()
            .unwrap_or(Value::Null);
        fields.push(AvroFieldDesc {
            name: rf.name.clone(),
            field_type: ftype,
            has_default: rf.default.is_some(),
        });
    }

    Ok(AvroSchemaMeta {
        name: rec.name.name.clone(),
        namespace: rec.name.namespace.clone(),
        fields,
    })
}

/// Decode a binary Apache Avro payload against an Avro JSON schema into [`serde_json::Value`].
pub fn decode_avro_to_json(
    schema_val: &Value,
    payload: &[u8],
) -> Result<Value, Vec<SchemaValidationError>> {
    if payload.len() > MAX_WIRE_BYTES {
        return Err(vec![SchemaValidationError {
            path: String::new(),
            message: format!("Avro payload exceeds {} byte limit", MAX_WIRE_BYTES),
        }]);
    }
    let schema = AvroSchema::parse(schema_val).map_err(|e| {
        vec![SchemaValidationError {
            path: String::new(),
            message: format!("invalid Avro schema: {}", e),
        }]
    })?;
    preflight_avro_payload(&schema, payload).map_err(|msg| {
        vec![SchemaValidationError {
            path: String::new(),
            message: msg,
        }]
    })?;
    let mut cursor = Cursor::new(payload);
    let avro_val = apache_avro::from_avro_datum(&schema, &mut cursor, None).map_err(|e| {
        vec![SchemaValidationError {
            path: String::new(),
            message: format!("Avro binary decode failed: {}", e),
        }]
    })?;
    avro_value_to_json(&avro_val, 0).map_err(|msg| {
        vec![SchemaValidationError {
            path: String::new(),
            message: msg,
        }]
    })
}

fn preflight_avro_payload(schema: &AvroSchema, payload: &[u8]) -> Result<(), String> {
    let resolved = ResolvedSchema::try_from(schema)
        .map_err(|e| format!("failed to resolve Avro schema names: {}", e))?;
    let mut rest = payload;
    let mut items_left = MAX_WIRE_ITEMS;
    preflight_schema(
        schema,
        resolved.get_names(),
        &None,
        &mut rest,
        0,
        &mut items_left,
    )?;
    if !rest.is_empty() {
        return Err(format!(
            "Avro payload has {} unexpected trailing byte(s)",
            rest.len()
        ));
    }
    Ok(())
}

fn preflight_schema(
    schema: &AvroSchema,
    names: &NamesRef<'_>,
    ns: &Namespace,
    rest: &mut &[u8],
    depth: usize,
    items_left: &mut usize,
) -> Result<(), String> {
    if depth > MAX_WIRE_DEPTH {
        return Err("Avro binary nesting depth exceeds limit".into());
    }
    match schema {
        AvroSchema::Null => Ok(()),
        AvroSchema::Boolean => match read_bytes(rest, 1)?[0] {
            0 | 1 => Ok(()),
            b => Err(format!("invalid Avro boolean byte 0x{:02x}", b)),
        },
        AvroSchema::Int | AvroSchema::Date | AvroSchema::TimeMillis => {
            read_zigzag_i64(rest).map(|_| ())
        }
        AvroSchema::Long
        | AvroSchema::TimeMicros
        | AvroSchema::TimestampMillis
        | AvroSchema::TimestampMicros
        | AvroSchema::TimestampNanos
        | AvroSchema::LocalTimestampMillis
        | AvroSchema::LocalTimestampMicros
        | AvroSchema::LocalTimestampNanos => read_zigzag_i64(rest).map(|_| ()),
        AvroSchema::Float => read_bytes(rest, 4).map(|_| ()),
        AvroSchema::Double => read_bytes(rest, 8).map(|_| ()),
        AvroSchema::Duration => read_bytes(rest, 12).map(|_| ()),
        AvroSchema::Bytes | AvroSchema::String | AvroSchema::BigDecimal | AvroSchema::Uuid => {
            let len = read_nonneg_len(rest)?;
            read_bytes(rest, len).map(|_| ())
        }
        AvroSchema::Fixed(fixed) => read_bytes(rest, fixed.size).map(|_| ()),
        AvroSchema::Decimal(dec) => {
            preflight_schema(&dec.inner, names, ns, rest, depth, items_left)
        }
        AvroSchema::Enum(en) => {
            let idx = read_nonneg_len(rest)?;
            if idx >= en.symbols.len() {
                return Err(format!("Avro enum index {} out of range", idx));
            }
            Ok(())
        }
        AvroSchema::Array(arr) => preflight_blocks(rest, items_left, |r, left| {
            preflight_schema(&arr.items, names, ns, r, depth + 1, left)
        }),
        AvroSchema::Map(map) => preflight_blocks(rest, items_left, |r, left| {
            let klen = read_nonneg_len(r)?;
            read_bytes(r, klen)?;
            preflight_schema(&map.types, names, ns, r, depth + 1, left)
        }),
        AvroSchema::Union(u) => {
            let idx = read_nonneg_len(rest)?;
            let variant = u
                .variants()
                .get(idx)
                .ok_or_else(|| format!("Avro union branch index {} out of range", idx))?;
            preflight_schema(variant, names, ns, rest, depth + 1, items_left)
        }
        AvroSchema::Record(rec) => {
            let fqn = rec.name.fully_qualified_name(ns);
            for field in &rec.fields {
                preflight_schema(
                    &field.schema,
                    names,
                    &fqn.namespace,
                    rest,
                    depth + 1,
                    items_left,
                )?;
            }
            Ok(())
        }
        AvroSchema::Ref { name } => {
            let fqn = name.fully_qualified_name(ns);
            let target = names
                .get(&fqn)
                .ok_or_else(|| format!("unresolved Avro named schema '{}'", fqn))?;
            preflight_schema(target, names, &fqn.namespace, rest, depth, items_left)
        }
    }
}

fn preflight_blocks<F>(rest: &mut &[u8], items_left: &mut usize, mut elem: F) -> Result<(), String>
where
    F: FnMut(&mut &[u8], &mut usize) -> Result<(), String>,
{
    loop {
        let raw_count = read_zigzag_i64(rest)?;
        if raw_count == 0 {
            return Ok(());
        }
        let count_i64 = if raw_count < 0 {
            let _byte_size = read_zigzag_i64(rest)?;
            raw_count
                .checked_neg()
                .ok_or_else(|| "Avro block count overflow".to_string())?
        } else {
            raw_count
        };
        let count = usize::try_from(count_i64).map_err(|_| "invalid Avro block count")?;
        if count > *items_left {
            return Err(format!(
                "Avro decoded items exceed {} item budget",
                MAX_WIRE_ITEMS
            ));
        }
        *items_left -= count;
        for _ in 0..count {
            elem(rest, items_left)?;
        }
    }
}

fn read_bytes<'a>(rest: &mut &'a [u8], len: usize) -> Result<&'a [u8], String> {
    if rest.len() < len {
        return Err("truncated Avro binary payload".into());
    }
    let (head, tail) = rest.split_at(len);
    *rest = tail;
    Ok(head)
}

fn read_nonneg_len(rest: &mut &[u8]) -> Result<usize, String> {
    let v = read_zigzag_i64(rest)?;
    usize::try_from(v).map_err(|_| format!("negative Avro length {}", v))
}

fn read_zigzag_i64(rest: &mut &[u8]) -> Result<i64, String> {
    let mut raw: u64 = 0;
    let mut shift: u32 = 0;
    for _ in 0..10 {
        let byte = read_bytes(rest, 1)?[0];
        raw |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok(((raw >> 1) as i64) ^ -((raw & 1) as i64));
        }
        shift += 7;
    }
    Err("malformed Avro varint".into())
}

/// Validate a binary Apache Avro payload against an Avro JSON schema.
pub fn validate_avro_binary(
    schema_val: &Value,
    payload: &[u8],
) -> Result<(), Vec<SchemaValidationError>> {
    decode_avro_to_json(schema_val, payload).map(|_| ())
}

fn avro_value_to_json(val: &AvroValue, depth: usize) -> Result<Value, String> {
    if depth > MAX_WIRE_DEPTH {
        return Err("Avro decoded value exceeds maximum nesting depth".into());
    }
    Ok(match val {
        AvroValue::Null => Value::Null,
        AvroValue::Boolean(b) => Value::Bool(*b),
        AvroValue::Int(i) | AvroValue::Date(i) | AvroValue::TimeMillis(i) => {
            Value::Number((*i).into())
        }
        AvroValue::Long(l)
        | AvroValue::TimeMicros(l)
        | AvroValue::TimestampMillis(l)
        | AvroValue::TimestampMicros(l)
        | AvroValue::TimestampNanos(l)
        | AvroValue::LocalTimestampMillis(l)
        | AvroValue::LocalTimestampMicros(l)
        | AvroValue::LocalTimestampNanos(l) => Value::Number((*l).into()),
        AvroValue::Float(f) => Number::from_f64(f64::from(*f))
            .map(Value::Number)
            .unwrap_or(Value::Null),
        AvroValue::Double(d) => Number::from_f64(*d)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        AvroValue::String(s) | AvroValue::Enum(_, s) => Value::String(s.clone()),
        AvroValue::Bytes(b) | AvroValue::Fixed(_, b) => {
            Value::String(base64::engine::general_purpose::STANDARD.encode(b))
        }
        AvroValue::Uuid(u) => Value::String(u.to_string()),
        AvroValue::Union(_, inner) => avro_value_to_json(inner, depth + 1)?,
        AvroValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(avro_value_to_json(item, depth + 1)?);
            }
            Value::Array(out)
        }
        AvroValue::Map(entries) => {
            let mut obj = Map::with_capacity(entries.len());
            for (k, v) in entries {
                obj.insert(k.clone(), avro_value_to_json(v, depth + 1)?);
            }
            Value::Object(obj)
        }
        AvroValue::Record(fields) => {
            let mut obj = Map::with_capacity(fields.len());
            for (k, v) in fields {
                obj.insert(k.clone(), avro_value_to_json(v, depth + 1)?);
            }
            Value::Object(obj)
        }
        AvroValue::Decimal(d) => Value::String(format!("{:?}", d)),
        AvroValue::BigDecimal(bd) => Value::String(bd.to_string()),
        AvroValue::Duration(dur) => Value::String(format!("{:?}", dur)),
    })
}

pub(super) fn validate_avro_record(
    meta: &AvroSchemaMeta,
    instance: &Value,
) -> Result<(), Vec<SchemaValidationError>> {
    let Some(obj) = instance.as_object() else {
        return Err(vec![SchemaValidationError {
            path: String::new(),
            message: format!("Avro record '{}' expects a JSON object", meta.name),
        }]);
    };

    let mut errors = Vec::new();
    for field in &meta.fields {
        match obj.get(&field.name) {
            Some(val) => {
                if !avro_type_matches(&field.field_type, val) {
                    errors.push(SchemaValidationError {
                        path: format!("/{}", field.name),
                        message: format!(
                            "Avro field '{}' does not match schema type {}",
                            field.name, field.field_type
                        ),
                    });
                }
            }
            None if !field.has_default && !avro_allows_null(&field.field_type) => {
                errors.push(SchemaValidationError {
                    path: format!("/{}", field.name),
                    message: format!("missing required Avro field '{}'", field.name),
                });
            }
            None => {}
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn avro_allows_null(t: &Value) -> bool {
    match t {
        Value::String(s) => s == "null",
        Value::Array(arr) => arr.iter().any(avro_allows_null),
        _ => false,
    }
}

fn avro_type_matches(avro_type: &Value, val: &Value) -> bool {
    match avro_type {
        Value::String(s) => match s.as_str() {
            "null" => val.is_null(),
            "boolean" => val.is_boolean(),
            "int" | "long" => matches_json_type(val, "integer"),
            "float" | "double" => val.is_number(),
            "string" | "bytes" => val.is_string(),
            _ => true,
        },
        Value::Array(union_types) => union_types.iter().any(|ut| avro_type_matches(ut, val)),
        Value::Object(complex) => match complex.get("type").and_then(|v| v.as_str()) {
            Some("array") => match (val.as_array(), complex.get("items")) {
                (Some(arr), Some(item_t)) => arr.iter().all(|el| avro_type_matches(item_t, el)),
                (Some(_), None) => true,
                _ => false,
            },
            Some("map") => match (val.as_object(), complex.get("values")) {
                (Some(map), Some(val_t)) => map.values().all(|v| avro_type_matches(val_t, v)),
                (Some(_), None) => true,
                _ => false,
            },
            Some("enum") => match (
                val.as_str(),
                complex.get("symbols").and_then(|s| s.as_array()),
            ) {
                (Some(s), Some(syms)) => syms.iter().any(|sym| sym.as_str() == Some(s)),
                _ => false,
            },
            Some("record") => {
                if let Ok(sub_meta) = parse_avro_schema(&avro_type.to_string()) {
                    validate_avro_record(&sub_meta, val).is_ok()
                } else {
                    val.is_object()
                }
            }
            _ => true,
        },
        _ => false,
    }
}
