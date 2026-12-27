//! Protobuf (`.proto`) compiler, binary wire validator, and JSON decoder
//! powered by `protox` (pure-Rust `.proto` compiler, zero `protoc`) and `prost-reflect`.

use super::json_schema::matches_json_type;
use super::{
    ProtoEnumDesc, ProtoFieldDesc, ProtoMessageDesc, ProtoSchemaMeta, SchemaValidationError,
    MAX_WIRE_BYTES, MAX_WIRE_DEPTH,
};
use prost_reflect::{
    Cardinality, DescriptorPool, DynamicMessage, Kind, MessageDescriptor, SerializeOptions,
    Value as ReflectValue,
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
    if payload.len() > MAX_WIRE_BYTES {
        return Err(vec![SchemaValidationError {
            path: String::new(),
            message: format!("Protobuf payload exceeds {} byte limit", MAX_WIRE_BYTES),
        }]);
    }
    let pool = meta.pool.as_ref().ok_or_else(|| {
        vec![SchemaValidationError {
            path: String::new(),
            message: "Protobuf descriptor pool unavailable (re-parse .proto source)".into(),
        }]
    })?;
    let msg_desc = resolve_descriptor(pool, message_type)?;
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
    let target = match message_type {
        Some(name) => {
            let short = name.rsplit('.').next().unwrap_or(name);
            meta.messages
                .iter()
                .find(|m| m.name == name || m.name == short)
        }
        None => meta.messages.first(),
    };
    let msg_desc = target.ok_or_else(|| {
        vec![SchemaValidationError {
            path: String::new(),
            message: format!(
                "protobuf message type '{}' not found in schema",
                message_type.unwrap_or("<default>")
            ),
        }]
    })?;
    let Some(obj) = instance.as_object() else {
        return Err(vec![SchemaValidationError {
            path: String::new(),
            message: "expected JSON object for Protobuf JSON validation".into(),
        }]);
    };
    let mut errors = Vec::new();
    for field in &msg_desc.fields {
        if let Some(val) = obj.get(&field.name) {
            if field.repeated {
                if !val.is_array() {
                    errors.push(SchemaValidationError {
                        path: format!("/{}", field.name),
                        message: format!(
                            "repeated protobuf field '{}' must be an array",
                            field.name
                        ),
                    });
                }
            } else if !proto_type_matches(&field.field_type, val) {
                errors.push(SchemaValidationError {
                    path: format!("/{}", field.name),
                    message: format!(
                        "field '{}' expects protobuf type '{}'",
                        field.name, field.field_type
                    ),
                });
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn proto_type_matches(proto_type: &str, val: &Value) -> bool {
    match proto_type {
        "string" => val.is_string(),
        "bool" => val.is_boolean(),
        "bytes" => val.is_string() || val.is_array(),
        "float" | "double" => val.is_number(),
        "int32" | "int64" | "uint32" | "uint64" | "sint32" | "sint64" | "fixed32" | "fixed64"
        | "sfixed32" | "sfixed64" => matches_json_type(val, "integer"),
        _ => val.is_object() || val.is_string() || val.is_number(),
    }
}
