//! Protobuf (`.proto`) compiler, binary wire validator, and JSON decoder
//! powered by `protox` (pure-Rust `.proto` compiler, zero `protoc`) and `prost-reflect`.

use super::{
    child_path, ProtoEnumDesc, ProtoFieldDesc, ProtoMessageDesc, ProtoSchemaMeta,
    SchemaValidationError, ValidationErrorCollector, MAX_WIRE_BYTES, MAX_WIRE_DEPTH,
};
use base64::Engine as _;
use prost_reflect::{
    Cardinality, DescriptorPool, DynamicMessage, FieldDescriptor, Kind, MessageDescriptor,
    SerializeOptions, Value as ReflectValue,
};
use protox::file::{ChainFileResolver, File, FileResolver, GoogleFileResolver};
use serde_json::Value;
use std::sync::Arc;

const VIRTUAL_PROTO_FILE: &str = "schema.proto";

struct InMemoryProtoResolver {
    source: String,
}

impl FileResolver for InMemoryProtoResolver {
    fn open_file(&self, name: &str) -> Result<File, protox::Error> {
        if name == VIRTUAL_PROTO_FILE {
            File::from_source(VIRTUAL_PROTO_FILE, &self.source)
        } else {
            Err(protox::Error::file_not_found(name))
        }
    }
}

/// Compile a `.proto` schema string in pure Rust via `protox` into [`ProtoSchemaMeta`].
pub fn parse_proto_schema(source: &str) -> Result<ProtoSchemaMeta, String> {
    let mut resolver = ChainFileResolver::new();
    resolver.add(InMemoryProtoResolver {
        source: source.to_string(),
    });
    resolver.add(GoogleFileResolver::new());

    let mut compiler = protox::Compiler::with_file_resolver(resolver);
    compiler
        .include_imports(true)
        .open_file(VIRTUAL_PROTO_FILE)
        .map_err(|e| format!("protobuf schema compile error: {}", e))?;

    let fds = compiler.file_descriptor_set();
    let pool = DescriptorPool::from_file_descriptor_set(fds)
        .map_err(|e| format!("protobuf descriptor pool error: {}", e))?;

    let file = pool
        .get_file_by_name(VIRTUAL_PROTO_FILE)
        .ok_or_else(|| "compiled protobuf file descriptor missing".to_string())?;
    let package = {
        let p = file.package_name();
        if p.is_empty() {
            None
        } else {
            Some(p.to_string())
        }
    };
    let syntax = Some(match file.syntax() {
        prost_reflect::Syntax::Proto2 => "proto2".to_string(),
        prost_reflect::Syntax::Proto3 => "proto3".to_string(),
    });

    let mut messages = Vec::new();
    for msg in file.messages() {
        collect_message_desc(&msg, &mut messages);
    }
    if messages.is_empty() {
        return Err("protobuf schema must define at least one message".into());
    }

    let mut enums = Vec::new();
    for e in file.enums() {
        enums.push(extract_enum_desc(&e));
    }
    for msg in file.messages() {
        for e in msg.child_enums() {
            enums.push(extract_enum_desc(&e));
        }
    }

    Ok(ProtoSchemaMeta {
        package,
        syntax,
        messages,
        enums,
        pool: Some(Arc::new(pool)),
    })
}

fn collect_message_desc(msg: &MessageDescriptor, out: &mut Vec<ProtoMessageDesc>) {
    if msg.is_map_entry() {
        return;
    }
    let fields = msg
        .fields()
        .map(|f| ProtoFieldDesc {
            name: f.name().to_string(),
            field_type: kind_to_type_name(&f.kind()),
            number: f.number(),
            repeated: f.cardinality() == Cardinality::Repeated,
            optional: f.cardinality() == Cardinality::Optional,
        })
        .collect();
    out.push(ProtoMessageDesc {
        name: msg.name().to_string(),
        fields,
    });
    for child in msg.child_messages() {
        collect_message_desc(&child, out);
    }
}

fn extract_enum_desc(e: &prost_reflect::EnumDescriptor) -> ProtoEnumDesc {
    ProtoEnumDesc {
        name: e.name().to_string(),
        values: e
            .values()
            .map(|v| (v.name().to_string(), v.number()))
            .collect(),
    }
}

fn kind_to_type_name(kind: &Kind) -> String {
    match kind {
        Kind::Double => "double".into(),
        Kind::Float => "float".into(),
        Kind::Int32 => "int32".into(),
        Kind::Int64 => "int64".into(),
        Kind::Uint32 => "uint32".into(),
        Kind::Uint64 => "uint64".into(),
        Kind::Sint32 => "sint32".into(),
        Kind::Sint64 => "sint64".into(),
        Kind::Fixed32 => "fixed32".into(),
        Kind::Fixed64 => "fixed64".into(),
        Kind::Sfixed32 => "sfixed32".into(),
        Kind::Sfixed64 => "sfixed64".into(),
        Kind::Bool => "bool".into(),
        Kind::String => "string".into(),
        Kind::Bytes => "bytes".into(),
        Kind::Message(m) => m.name().to_string(),
        Kind::Enum(e) => e.name().to_string(),
    }
}

/// Decode a binary Protobuf payload into [`serde_json::Value`] using `prost-reflect`.
pub fn decode_protobuf_to_json(
    meta: &ProtoSchemaMeta,
    payload: &[u8],
    message_type: Option<&str>,
) -> Result<Value, Vec<SchemaValidationError>> {
    let msg_desc = resolve_descriptor(descriptor_pool(meta)?, message_type)?;
    decode_protobuf_with_descriptor(msg_desc, payload)
}

fn descriptor_pool(meta: &ProtoSchemaMeta) -> Result<&DescriptorPool, Vec<SchemaValidationError>> {
    meta.pool.as_deref().ok_or_else(|| {
        vec![SchemaValidationError::new(
            "",
            "Protobuf descriptor pool unavailable (re-parse .proto source)",
        )]
    })
}

pub(in crate::schema) fn decode_protobuf_by_indexes(
    meta: &ProtoSchemaMeta,
    payload: &[u8],
    indexes: &[usize],
) -> Result<Value, Vec<SchemaValidationError>> {
    let Some((&first, rest)) = indexes.split_first() else {
        return Err(vec![SchemaValidationError::new(
            "",
            "empty Protobuf message index path",
        )]);
    };
    let file = descriptor_pool(meta)?
        .get_file_by_name(VIRTUAL_PROTO_FILE)
        .ok_or_else(|| {
            vec![SchemaValidationError::new(
                "",
                "Protobuf file descriptor missing",
            )]
        })?;
    let mut cur = file.messages().nth(first).ok_or_else(|| {
        vec![SchemaValidationError::new(
            "",
            format!("Protobuf message index {first} out of range"),
        )]
    })?;
    for &idx in rest {
        let child = cur.child_messages().nth(idx).ok_or_else(|| {
            vec![SchemaValidationError::new(
                "",
                format!(
                    "Protobuf message index {idx} out of range in '{}'",
                    cur.full_name()
                ),
            )]
        })?;
        cur = child;
    }
    if cur.is_map_entry() {
        return Err(vec![SchemaValidationError::new(
            "",
            format!("Protobuf message index path {indexes:?} selects a map entry"),
        )]);
    }
    decode_protobuf_with_descriptor(cur, payload)
}

fn decode_protobuf_with_descriptor(
    msg_desc: MessageDescriptor,
    payload: &[u8],
) -> Result<Value, Vec<SchemaValidationError>> {
    if payload.len() > MAX_WIRE_BYTES {
        return Err(vec![SchemaValidationError {
            path: String::new(),
            message: format!("Protobuf payload exceeds {} byte limit", MAX_WIRE_BYTES),
        }]);
    }
    let dyn_msg = DynamicMessage::decode(msg_desc, payload).map_err(|e| {
        vec![SchemaValidationError {
            path: String::new(),
            message: format!("Protobuf binary decode failed: {}", e),
        }]
    })?;
    if dyn_msg.unknown_fields().next().is_some() {
        return Err(vec![SchemaValidationError {
            path: String::new(),
            message: "Protobuf payload contains unknown field number(s)".into(),
        }]);
    }
    check_message_depth(&dyn_msg, 0)?;

    let opts = SerializeOptions::new()
        .use_proto_field_name(true)
        .stringify_64_bit_integers(false);
    dyn_msg
        .serialize_with_options(serde_json::value::Serializer, &opts)
        .map_err(|e| {
            vec![SchemaValidationError {
                path: String::new(),
                message: format!("Protobuf JSON serialization failed: {}", e),
            }]
        })
}

/// Validate a binary Protobuf payload against a compiled [`ProtoSchemaMeta`].
pub fn validate_protobuf_binary(
    meta: &ProtoSchemaMeta,
    payload: &[u8],
    message_type: Option<&str>,
) -> Result<(), Vec<SchemaValidationError>> {
    decode_protobuf_to_json(meta, payload, message_type).map(|_| ())
}

fn resolve_descriptor(
    pool: &DescriptorPool,
    message_type: Option<&str>,
) -> Result<MessageDescriptor, Vec<SchemaValidationError>> {
    let file = pool.get_file_by_name(VIRTUAL_PROTO_FILE);
    let found = match message_type {
        Some(name) => {
            let short = name.rsplit('.').next().unwrap_or(name);
            pool.get_message_by_name(name).or_else(|| {
                file.and_then(|f| {
                    f.messages()
                        .find(|m| m.name() == name || m.name() == short || m.full_name() == name)
                })
            })
        }
        None => file.and_then(|f| f.messages().next()),
    };
    found.ok_or_else(|| {
        vec![SchemaValidationError {
            path: String::new(),
            message: format!(
                "protobuf message type '{}' not found in schema",
                message_type.unwrap_or("<default>")
            ),
        }]
    })
}

fn check_message_depth(
    msg: &DynamicMessage,
    depth: usize,
) -> Result<(), Vec<SchemaValidationError>> {
    if depth > MAX_WIRE_DEPTH {
        return Err(vec![SchemaValidationError {
            path: String::new(),
            message: format!(
                "Protobuf message nesting exceeds maximum depth {}",
                MAX_WIRE_DEPTH
            ),
        }]);
    }
    for (_, val) in msg.fields() {
        check_value_depth(val, depth)?;
    }
    Ok(())
}

fn check_value_depth(val: &ReflectValue, depth: usize) -> Result<(), Vec<SchemaValidationError>> {
    match val {
        ReflectValue::Message(sub) => check_message_depth(sub, depth + 1),
        ReflectValue::List(items) => {
            for item in items {
                check_value_depth(item, depth)?;
            }
            Ok(())
        }
        ReflectValue::Map(entries) => {
            for v in entries.values() {
                check_value_depth(v, depth)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub(in crate::schema) fn validate_protobuf_json_object(
    meta: &ProtoSchemaMeta,
    instance: &Value,
    message_type: Option<&str>,
) -> Result<(), Vec<SchemaValidationError>> {
    let desc = resolve_descriptor(descriptor_pool(meta)?, message_type)?;
    let mut errors = ValidationErrorCollector::new();
    validate_message(&desc, instance, "", 0, &mut errors);
    errors.finish()
}

fn validate_message(
    desc: &MessageDescriptor,
    value: &Value,
    path: &str,
    depth: usize,
    errors: &mut ValidationErrorCollector,
) {
    if depth > MAX_WIRE_DEPTH {
        errors.push(SchemaValidationError::new(
            path,
            "Protobuf message nesting exceeds depth limit",
        ));
        return;
    }
    let Some(obj) = value.as_object() else {
        errors.push(SchemaValidationError::new(
            path,
            format!("expected Protobuf object '{}'", desc.full_name()),
        ));
        return;
    };
    for (name, val) in obj {
        if errors.full() {
            return;
        }
        if let Some(field) = desc
            .get_field_by_name(name)
            .or_else(|| desc.get_field_by_json_name(name))
        {
            validate_field(&field, val, &child_path(path, name), depth, errors);
        }
    }
}

fn validate_field(
    field: &FieldDescriptor,
    value: &Value,
    path: &str,
    depth: usize,
    errors: &mut ValidationErrorCollector,
) {
    let kind = field.kind();
    if field.is_map() {
        let Some(map) = value.as_object() else {
            errors.push(SchemaValidationError::new(
                path,
                "expected object for Protobuf map",
            ));
            return;
        };
        let entry = kind
            .as_message()
            .expect("map fields have entry descriptors");
        let key_kind = entry.map_entry_key_field().kind();
        let value_kind = entry.map_entry_value_field().kind();
        for (key, val) in map {
            if errors.full() {
                return;
            }
            let item_path = child_path(path, key);
            if !valid_map_key(&key_kind, key) {
                errors.push(SchemaValidationError::new(
                    &item_path,
                    format!("expected {} Protobuf map key", kind_to_type_name(&key_kind)),
                ));
            }
            validate_kind(&value_kind, val, &item_path, depth, errors);
        }
    } else if field.is_list() {
        let Some(items) = value.as_array() else {
            errors.push(SchemaValidationError::new(
                path,
                "expected array for repeated Protobuf field",
            ));
            return;
        };
        for (i, item) in items.iter().enumerate() {
            if errors.full() {
                return;
            }
            validate_kind(&kind, item, &format!("{path}/{i}"), depth, errors);
        }
    } else {
        validate_kind(&kind, value, path, depth, errors);
    }
}

fn valid_map_key(kind: &Kind, key: &str) -> bool {
    match kind {
        Kind::String => true,
        Kind::Bool => matches!(key, "true" | "false"),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => key.parse::<i32>().is_ok(),
        Kind::Uint32 | Kind::Fixed32 => key.parse::<u32>().is_ok(),
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => key.parse::<i64>().is_ok(),
        Kind::Uint64 | Kind::Fixed64 => key.parse::<u64>().is_ok(),
        _ => false,
    }
}

fn validate_kind(
    kind: &Kind,
    value: &Value,
    path: &str,
    depth: usize,
    errors: &mut ValidationErrorCollector,
) {
    let valid = match kind {
        Kind::Message(desc) => return validate_message(desc, value, path, depth + 1, errors),
        Kind::Enum(desc) => match value {
            Value::String(name) => desc.get_value_by_name(name).is_some(),
            _ => value
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .and_then(|n| desc.get_value(n))
                .is_some(),
        },
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 => {
            value.as_i64().is_some_and(|n| i32::try_from(n).is_ok())
        }
        Kind::Uint32 | Kind::Fixed32 => value.as_u64().is_some_and(|n| u32::try_from(n).is_ok()),
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 => value.is_i64(),
        Kind::Uint64 | Kind::Fixed64 => value.is_u64(),
        Kind::Float => value
            .as_f64()
            .is_some_and(|n| n.abs() <= f64::from(f32::MAX)),
        Kind::Double => value.is_number(),
        Kind::String => value.is_string(),
        Kind::Bool => value.is_boolean(),
        Kind::Bytes => valid_bytes(value),
    };
    if !valid {
        errors.push(SchemaValidationError::new(
            path,
            format!("expected Protobuf type '{}'", kind_to_type_name(kind)),
        ));
    }
}

fn valid_bytes(value: &Value) -> bool {
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    match value {
        Value::String(s) => {
            // ProtoJSON permits both alphabets with or without padding.
            const CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new()
                .with_decode_padding_mode(DecodePaddingMode::Indifferent);
            const STANDARD: GeneralPurpose =
                GeneralPurpose::new(&base64::alphabet::STANDARD, CONFIG);
            const URL_SAFE: GeneralPurpose =
                GeneralPurpose::new(&base64::alphabet::URL_SAFE, CONFIG);
            STANDARD.decode(s).is_ok() || URL_SAFE.decode(s).is_ok()
        }
        Value::Array(items) => items
            .iter()
            .all(|v| v.as_u64().is_some_and(|n| u8::try_from(n).is_ok())),
        _ => false,
    }
}
