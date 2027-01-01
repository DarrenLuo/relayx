//! Binary schema APIs remain callable in JSON-only builds.

use super::{AvroSchemaMeta, ProtoSchemaMeta, SchemaValidationError};
use serde_json::Value;

pub(super) const BINARY_DISABLED: &str =
    "Avro and Protobuf support requires the `schema-binary` feature on `relayx-rule-engine`";

pub fn parse_avro_schema(_source: &str) -> Result<AvroSchemaMeta, String> {
    Err(BINARY_DISABLED.into())
}

pub fn parse_proto_schema(_source: &str) -> Result<ProtoSchemaMeta, String> {
    Err(BINARY_DISABLED.into())
}

pub fn decode_avro_to_json(
    _schema_val: &Value,
    _payload: &[u8],
) -> Result<Value, Vec<SchemaValidationError>> {
    Err(vec![SchemaValidationError::new("", BINARY_DISABLED)])
}

pub fn validate_avro_binary(
    schema_val: &Value,
    payload: &[u8],
) -> Result<(), Vec<SchemaValidationError>> {
    decode_avro_to_json(schema_val, payload).map(drop)
}

pub fn decode_protobuf_to_json(
    _meta: &ProtoSchemaMeta,
    _payload: &[u8],
    _message_type: Option<&str>,
) -> Result<Value, Vec<SchemaValidationError>> {
    Err(vec![SchemaValidationError::new("", BINARY_DISABLED)])
}

pub fn validate_protobuf_binary(
    meta: &ProtoSchemaMeta,
    payload: &[u8],
    message_type: Option<&str>,
) -> Result<(), Vec<SchemaValidationError>> {
    decode_protobuf_to_json(meta, payload, message_type).map(drop)
}
