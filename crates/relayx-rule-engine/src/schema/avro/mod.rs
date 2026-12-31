//! Apache Avro schema parser, JSON validator, and binary wire decoder powered by `apache-avro`.

use super::{
    child_path, AvroFieldDesc, AvroSchemaMeta, SchemaValidationError, ValidationErrorCollector,
    MAX_WIRE_BYTES, MAX_WIRE_DEPTH,
};
use apache_avro::schema::{NamesRef, Namespace, RecordSchema, ResolvedSchema};
use apache_avro::types::Value as AvroValue;
use apache_avro::Schema as AvroSchema;
use base64::Engine as _;
use serde_json::{Map, Number, Value};
use std::io::Cursor;

const MAX_WIRE_ITEMS: usize = 65_536;

/// Parse and validate an Apache Avro JSON record schema using `apache-avro`.
pub fn parse_avro_schema(source: &str) -> Result<AvroSchemaMeta, String> {
    compile_avro_schema(source).map(|(_, _, meta)| meta)
}

pub(super) fn compile_avro_schema(
    source: &str,
) -> Result<(Value, AvroSchema, AvroSchemaMeta), String> {
    let root: Value =
        serde_json::from_str(source).map_err(|e| format!("invalid Avro JSON schema: {e}"))?;
    let parsed =
        AvroSchema::parse(&root).map_err(|e| format!("invalid Apache Avro schema: {e}"))?;
    let AvroSchema::Record(rec) = &parsed else {
        return Err("Avro top-level schema must have type='record'".into());
    };
    let fields = rec
        .fields
        .iter()
        .map(|field| AvroFieldDesc {
            name: field.name.clone(),
            field_type: root["fields"][field.position]["type"].clone(),
            has_default: field.default.is_some(),
        })
        .collect();
    let meta = AvroSchemaMeta {
        name: rec.name.name.clone(),
        namespace: rec.name.namespace.clone(),
        fields,
    };
    Ok((root, parsed, meta))
}

/// Decode a binary Apache Avro payload against an Avro JSON schema into [`serde_json::Value`].
pub fn decode_avro_to_json(
    schema_val: &Value,
    payload: &[u8],
) -> Result<Value, Vec<SchemaValidationError>> {
    let schema = AvroSchema::parse(schema_val).map_err(|e| {
        vec![SchemaValidationError::new(
            "",
            format!("invalid Avro schema: {e}"),
        )]
    })?;
    decode_avro_with_schema(&schema, payload)
}

pub(in crate::schema) fn decode_avro_with_schema(
    schema: &AvroSchema,
    payload: &[u8],
) -> Result<Value, Vec<SchemaValidationError>> {
    if payload.len() > MAX_WIRE_BYTES {
        return Err(vec![SchemaValidationError {
            path: String::new(),
            message: format!("Avro payload exceeds {} byte limit", MAX_WIRE_BYTES),
        }]);
    }
    preflight_avro_payload(schema, payload).map_err(|msg| {
        vec![SchemaValidationError {
            path: String::new(),
            message: msg,
        }]
    })?;
    let mut cursor = Cursor::new(payload);
    let avro_val = apache_avro::from_avro_datum(schema, &mut cursor, None).map_err(|e| {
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

pub(super) fn validate_avro_json(
    schema: &AvroSchema,
    instance: &Value,
) -> Result<(), Vec<SchemaValidationError>> {
    let resolved = ResolvedSchema::try_from(schema).map_err(|e| {
        vec![SchemaValidationError::new(
            "",
            format!("failed to resolve Avro schema names: {e}"),
        )]
    })?;
    let mut errors = ValidationErrorCollector::new();
    validate_value(
        schema,
        instance,
        resolved.get_names(),
        &None,
        "",
        0,
        &mut errors,
    );
    errors.finish()
}

fn validate_value(
    schema: &AvroSchema,
    value: &Value,
    names: &NamesRef<'_>,
    ns: &Namespace,
    path: &str,
    depth: usize,
    errors: &mut ValidationErrorCollector,
) {
    if depth > MAX_WIRE_DEPTH {
        errors.push(SchemaValidationError::new(
            path,
            "Avro JSON nesting depth exceeds limit",
        ));
        return;
    }
    let valid = match schema {
        AvroSchema::Record(rec) => {
            return validate_record(rec, value, names, ns, path, depth, errors)
        }
        AvroSchema::Ref { name } => {
            return validate_reference(name, value, names, ns, path, depth, errors)
        }
        AvroSchema::Union(union) => {
            return validate_union(union.variants(), value, names, ns, path, depth, errors)
        }
        AvroSchema::Array(arr) => {
            if let Some(items) = value.as_array() {
                for (i, item) in items.iter().enumerate() {
                    if errors.full() {
                        return;
                    }
                    validate_value(
                        &arr.items,
                        item,
                        names,
                        ns,
                        &format!("{path}/{i}"),
                        depth + 1,
                        errors,
                    );
                }
                return;
            }
            false
        }
        AvroSchema::Map(map) => {
            if let Some(obj) = value.as_object() {
                for (key, item) in obj {
                    if errors.full() {
                        return;
                    }
                    validate_value(
                        &map.types,
                        item,
                        names,
                        ns,
                        &child_path(path, key),
                        depth + 1,
                        errors,
                    );
                }
                return;
            }
            false
        }
        AvroSchema::Decimal(decimal) => {
            return validate_value(&decimal.inner, value, names, ns, path, depth, errors)
        }
        AvroSchema::Enum(en) => value
            .as_str()
            .is_some_and(|s| en.symbols.iter().any(|sym| sym == s)),
        AvroSchema::Fixed(fixed) => matches_fixed(value, fixed.size),
        AvroSchema::Duration => matches_fixed(value, 12),
        AvroSchema::Null => value.is_null(),
        AvroSchema::Boolean => value.is_boolean(),
        AvroSchema::Int | AvroSchema::Date | AvroSchema::TimeMillis => {
            value.as_i64().is_some_and(|i| i32::try_from(i).is_ok())
        }
        AvroSchema::Long
        | AvroSchema::TimeMicros
        | AvroSchema::TimestampMillis
        | AvroSchema::TimestampMicros
        | AvroSchema::TimestampNanos
        | AvroSchema::LocalTimestampMillis
        | AvroSchema::LocalTimestampMicros
        | AvroSchema::LocalTimestampNanos => value.is_i64(),
        AvroSchema::Float => value
            .as_f64()
            .is_some_and(|n| n.abs() <= f64::from(f32::MAX)),
        AvroSchema::Double => value.is_number(),
        AvroSchema::Uuid => value
            .as_str()
            .is_some_and(|s| apache_avro::Uuid::parse_str(s).is_ok()),
        AvroSchema::String | AvroSchema::BigDecimal => value.is_string(),
        AvroSchema::Bytes => value
            .as_str()
            .is_some_and(|s| s.chars().all(|c| c <= '\u{ff}')),
    };
    if !valid {
        errors.push(SchemaValidationError::new(
            path,
            format!("expected Avro {schema}"),
        ));
    }
}

fn validate_reference(
    name: &apache_avro::schema::Name,
    value: &Value,
    names: &NamesRef<'_>,
    ns: &Namespace,
    path: &str,
    depth: usize,
    errors: &mut ValidationErrorCollector,
) {
    let fqn = name.fully_qualified_name(ns);
    let Some(target) = names.get(&fqn) else {
        errors.push(SchemaValidationError::new(
            path,
            format!("unresolved Avro named schema '{fqn}'"),
        ));
        return;
    };
    validate_value(target, value, names, &fqn.namespace, path, depth, errors);
}

fn validate_union(
    variants: &[AvroSchema],
    value: &Value,
    names: &NamesRef<'_>,
    ns: &Namespace,
    path: &str,
    depth: usize,
    errors: &mut ValidationErrorCollector,
) {
    // Prefer a field-level diagnostic over a type mismatch at the union itself.
    let mut nested = Vec::new();
    for branch in variants {
        let mut branch_errors = ValidationErrorCollector::new();
        validate_value(
            branch,
            value,
            names,
            ns,
            path,
            depth + 1,
            &mut branch_errors,
        );
        if branch_errors.errors.is_empty() {
            return;
        }
        if branch_errors.errors.iter().any(|e| e.path != path) {
            nested = branch_errors.errors;
        }
    }
    if nested.is_empty() {
        errors.push(SchemaValidationError::new(
            path,
            "no matching Avro union branch",
        ));
    } else {
        for error in nested {
            errors.push(error);
        }
    }
}

fn validate_record(
    rec: &RecordSchema,
    value: &Value,
    names: &NamesRef<'_>,
    ns: &Namespace,
    path: &str,
    depth: usize,
    errors: &mut ValidationErrorCollector,
) {
    let Some(obj) = value.as_object() else {
        errors.push(SchemaValidationError::new(
            path,
            format!("Avro record '{}' expects an object", rec.name),
        ));
        return;
    };
    let fqn = rec.name.fully_qualified_name(ns);
    for field in &rec.fields {
        if errors.full() {
            return;
        }
        let field_path = child_path(path, &field.name);
        match obj.get(&field.name) {
            Some(val) => validate_value(
                &field.schema,
                val,
                names,
                &fqn.namespace,
                &field_path,
                depth + 1,
                errors,
            ),
            None if field.default.is_none()
                && !field.is_nullable()
                && !matches!(field.schema, AvroSchema::Null) =>
            {
                errors.push(SchemaValidationError::new(
                    &field_path,
                    format!("missing required Avro field '{}'", field.name),
                ));
            }
            None => {}
        }
    }
}

fn matches_fixed(value: &Value, size: usize) -> bool {
    // Avro JSON maps each byte to a code point. Our wire decoder emits base64.
    value.as_str().is_some_and(|s| {
        (s.chars().count() == size && s.chars().all(|c| c <= '\u{ff}'))
            || base64::engine::general_purpose::STANDARD
                .decode(s)
                .is_ok_and(|bytes| bytes.len() == size)
    })
}
