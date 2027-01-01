//! Phase 8 integration tests for Topic-Level Schema Validation Engine (`schema::validation`)
//! and Message Transformation Pipeline Engine (`transform::pipeline`).

use relayx_rule_engine::{
    CheckKind, MessageTransformEngine, MessageTransformRule, SchemaDefinition, SchemaType,
    SchemaValidationCheck, SchemaValidationEngine, SchemaValidationRule, TransformFailureAction,
    TransformMessage, TransformOp, TransformOutcome, ValidationFailureAction, ValidationOutcome,
    ValidationRule, ValidationStrategy,
};
#[cfg(feature = "schema-binary")]
use relayx_rule_engine::{RuleEngine, ValidationCheck};
use serde_json::{json, Value};

fn sample_msg(topic: &str, payload: &[u8]) -> TransformMessage {
    TransformMessage {
        topic: topic.into(),
        payload: payload.to_vec(),
        qos: 0,
        retain: false,
        client_id: "dev-42".into(),
        username: Some("alice".into()),
        user_properties: Vec::new(),
        content_type: None,
    }
}

fn register_demo_schemas(reg: &SchemaValidationEngine) {
    reg.upsert_schema(SchemaDefinition {
        name: "sensor_json".into(),
        schema_type: SchemaType::Json,
        source: json!({
            "type": "object",
            "required": ["temp"],
            "properties": {
                "temp": { "type": "number", "minimum": -40, "maximum": 125 }
            }
        })
        .to_string(),
        description: "Sensor JSON schema".into(),
        created_at_ms: 0,
        updated_at_ms: 0,
    })
    .unwrap();

    #[cfg(feature = "schema-binary")]
    {
        reg.upsert_schema(SchemaDefinition {
            name: "sensor_proto".into(),
            schema_type: SchemaType::Protobuf,
            source: r#"
            syntax = "proto3";
            package iot;
            message Telemetry {
                string device = 1;
                int32 temp = 2;
            }
        "#
            .into(),
            description: "Telemetry Protobuf".into(),
            created_at_ms: 0,
            updated_at_ms: 0,
        })
        .unwrap();

        reg.upsert_schema(SchemaDefinition {
            name: "sensor_avro".into(),
            schema_type: SchemaType::Avro,
            source: json!({
                "type": "record",
                "name": "Reading",
                "fields": [
                    { "name": "id", "type": "string" },
                    { "name": "val", "type": "int" }
                ]
            })
            .to_string(),
            description: "Reading Avro".into(),
            created_at_ms: 0,
            updated_at_ms: 0,
        })
        .unwrap();
    }
}

#[test]
fn test_schema_validation_engine_crud_reorder_metrics_and_dry_run() {
    let eng = SchemaValidationEngine::new();
    register_demo_schemas(&eng);
    assert!(!eng.is_active());

    let r1 = SchemaValidationRule {
        name: "strict_sensors".into(),
        description: "JSON schema + SQL guard".into(),
        enable: true,
        topics: vec!["sensors/#".into()],
        strategy: ValidationStrategy::AllPass,
        checks: vec![
            SchemaValidationCheck {
                kind: CheckKind::Schema("sensor_json".into()),
            },
            SchemaValidationCheck {
                kind: CheckKind::Sql("payload.temp <= 100".into()),
            },
        ],
        failure_action: ValidationFailureAction::Drop,
        log_failure: true,
    };
    eng.create_schema_validation_rule(r1.clone()).unwrap();
    assert!(eng.is_active());
    assert!(eng.create_schema_validation_rule(r1.clone()).is_err());

    // Serde alias support: `"schema"` and `"sql"` fields deserialize into ValidationCheck.
    let r2: ValidationRule = serde_json::from_value(json!({
        "name": "fallback_any",
        "topics": ["sensors/#"],
        "strategy": "any_pass",
        "failure_action": "disconnect",
        "checks": [
            { "type": "schema", "schema": "sensor_json" },
            { "type": "sql", "sql": "payload.override = true" }
        ]
    }))
    .unwrap();
    eng.create_validation(r2).unwrap();

    // Reorder & position move.
    let moved = eng.move_validation("fallback_any", "front").unwrap();
    assert_eq!(moved[0].name, "fallback_any");
    assert_eq!(moved[1].name, "strict_sensors");
    let reordered = eng
        .reorder_validations(&["strict_sensors".into(), "fallback_any".into()])
        .unwrap();
    assert_eq!(reordered[0].name, "strict_sensors");
    assert!(eng.reorder_validations(&["strict_sensors".into()]).is_err());

    // Dry run returns per-check diagnostics without changing live counters.
    let dry_fail = eng
        .dry_run_schema_validation_rule(&r1, "sensors/s1", br#"{"temp":110}"#)
        .unwrap();
    assert!(!dry_fail.passed);
    assert_eq!(dry_fail.checks.len(), 2);
    assert!(dry_fail.checks[0].passed);
    assert!(!dry_fail.checks[1].passed);
    assert_eq!(dry_fail.failure_action, Some(ValidationFailureAction::Drop));
    assert_eq!(eng.validation_metrics().matched, 0);

    // Live validate: pass then fail.
    assert_eq!(
        eng.validate("sensors/s1", br#"{"temp":25}"#),
        ValidationOutcome::Passed
    );
    assert!(matches!(
        eng.validate("sensors/s1", br#"{"temp":110}"#),
        ValidationOutcome::Dropped { ref rule, .. } if rule == "strict_sensors"
    ));
    let m = eng.validation_rule_metrics("strict_sensors").unwrap();
    assert_eq!((m.matched, m.succeeded, m.failed), (2, 1, 1));

    // Disable preserves metrics; disabling all turns off atomic guard.
    let disabled = eng.set_validation_enabled("strict_sensors", false).unwrap();
    assert!(!disabled.enable);
    assert_eq!(disabled.metrics.matched, 2);
    eng.set_validation_enabled("fallback_any", false).unwrap();
    assert!(!eng.is_active());

    eng.reset_validation_metrics(None);
    assert_eq!(eng.validation_metrics().matched, 0);
}

#[cfg(feature = "schema-binary")]
#[test]
fn test_schema_validation_protobuf_and_avro_wire_payloads() {
    let eng = SchemaValidationEngine::new();
    register_demo_schemas(&eng);

    let proto_rule = ValidationRule {
        name: "proto_guard".into(),
        enable: true,
        description: "Binary Protobuf validation".into(),
        topics: vec!["proto/#".into()],
        checks: vec![ValidationCheck::Schema {
            schema_name: "sensor_proto".into(),
            message_type: Some("Telemetry".into()),
        }],
        strategy: ValidationStrategy::AllPass,
        failure_action: ValidationFailureAction::Disconnect,
    };
    eng.create_validation(proto_rule.clone()).unwrap();

    // Valid Protobuf wire: field 1 string "dev-1" (0x0a, 0x05, "dev-1"), field 2 varint 42 (0x10, 0x2a).
    let valid_proto = [0x0a, 0x05, b'd', b'e', b'v', b'-', b'1', 0x10, 42];
    assert_eq!(
        eng.validate("proto/t1", &valid_proto),
        ValidationOutcome::Passed
    );
    // Truncated varint/length-delimited wire payload triggers Disconnect.
    let corrupt_proto = [0x0a, 0x20, b'x'];
    assert!(matches!(
        eng.validate("proto/t1", &corrupt_proto),
        ValidationOutcome::Disconnect { ref rule, .. } if rule == "proto_guard"
    ));

    let avro_rule = ValidationRule {
        name: "avro_guard".into(),
        enable: true,
        description: "Binary Avro validation".into(),
        topics: vec!["avro/#".into()],
        checks: vec![ValidationCheck::Schema {
            schema_name: "sensor_avro".into(),
            message_type: None,
        }],
        strategy: ValidationStrategy::AllPass,
        failure_action: ValidationFailureAction::Drop,
    };
    eng.create_validation(avro_rule.clone()).unwrap();

    // Valid Avro binary for {"id": "dev1", "val": 99}: zigzag(4)=8, "dev1", zigzag(99)=198 (varint 0xc6 0x01).
    let valid_avro = [0x08, b'd', b'e', b'v', b'1', 0xc6, 0x01];
    let dry = eng
        .dry_run_validation(&avro_rule, "avro/r1", &valid_avro)
        .unwrap();
    assert!(dry.passed);
    assert_eq!(
        eng.validate("avro/r1", &valid_avro),
        ValidationOutcome::Passed
    );
    // Truncated Avro binary fails cleanly.
    assert!(matches!(
        eng.validate("avro/r1", &[0x10, b'a']),
        ValidationOutcome::Dropped { ref rule, .. } if rule == "avro_guard"
    ));
}

#[test]
fn test_message_transform_pipeline_all_ops_serde_aliases_and_reorder() {
    let eng = MessageTransformEngine::new();
    assert!(!eng.is_active());

    // Deserialize rule using Phase 8 operation aliases (`set_field`, `copy_field`, `rename_field`, `drop_field`, `set_topic`, `set_user_prop`).
    let rule: MessageTransformRule = serde_json::from_value(json!({
        "name": "enrich_v1",
        "description": "Enrich telemetry",
        "enable": true,
        "topics": ["raw/+/telemetry"],
        "failure_action": "drop",
        "operations": [
            { "op": "decode_json" },
            { "op": "copy_field", "from": "temp", "to": "backup.raw_temp" },
            { "op": "rename_field", "from": "temp", "to": "temperature_c" },
            { "op": "set_field", "path": "meta.client", "value": "${clientid}" },
            { "op": "drop_field", "path": "secret" },
            { "op": "set_topic", "template": "clean/${clientid}/telemetry" },
            { "op": "set_qos", "qos": 1 },
            { "op": "set_retain", "retain": true },
            { "op": "set_user_prop", "key": "x-source", "value_template": "${topic}" },
            { "op": "encode_json" }
        ]
    }))
    .unwrap();

    eng.create_rule(rule.clone()).unwrap();
    assert!(eng.is_active());
    assert!(eng.create_rule(rule.clone()).is_err());

    // Dry-run does not mutate live metrics.
    let input = sample_msg("raw/s1/telemetry", br#"{"temp":23.5,"secret":"hide"}"#);
    let dry = eng.dry_run_pipeline(&rule, &input);
    assert!(dry.ok);
    assert_eq!(dry.applied_ops, 10);
    assert_eq!(eng.aggregate_metrics().matched, 0);

    // Live apply executes all 10 steps cleanly.
    let TransformOutcome::Transformed(out) = eng.apply(input) else {
        panic!("expected Transformed outcome");
    };
    assert_eq!(out.topic, "clean/dev-42/telemetry");
    assert_eq!(out.qos, 1);
    assert!(out.retain);
    assert!(out
        .user_properties
        .iter()
        .any(|(k, v)| k == "x-source" && v == "clean/dev-42/telemetry"));
    let body: Value = serde_json::from_slice(&out.payload).unwrap();
    assert_eq!(body["backup"]["raw_temp"], 23.5);
    assert_eq!(body["temperature_c"], 23.5);
    assert_eq!(body["meta"]["client"], "dev-42");
    assert!(body.get("secret").is_none());
    assert!(body.get("temp").is_none());

    // Add second rule, test reorder/move, update preserving metrics, and reset.
    eng.create_rule(MessageTransformRule {
        name: "tag_v2".into(),
        enable: true,
        description: String::new(),
        topics: vec!["clean/#".into()],
        operations: vec![TransformOp::SetUserProperty {
            key: "stage".into(),
            value: "v2".into(),
        }],
        failure_action: TransformFailureAction::Ignore,
        log_failure: false,
    })
    .unwrap();
    let moved = eng.move_rule("tag_v2", "before:enrich_v1").unwrap();
    assert_eq!(moved[0].name, "tag_v2");
    let reordered = eng
        .reorder_rules(&["enrich_v1".into(), "tag_v2".into()])
        .unwrap();
    assert_eq!(reordered[0].name, "enrich_v1");

    let m = eng.rule_metrics("enrich_v1").unwrap();
    assert_eq!((m.matched, m.succeeded, m.failed), (1, 1, 0));
    let toggled = eng.set_enabled("enrich_v1", false).unwrap();
    assert_eq!(toggled.metrics.succeeded, 1);
    eng.reset_metrics(None);
    assert_eq!(eng.aggregate_metrics().matched, 0);
}

#[cfg(feature = "schema-binary")]
#[test]
fn test_message_transform_decode_protobuf_and_avro_typed_pipeline() {
    let engine = RuleEngine::new(None);
    register_demo_schemas(&engine.schemas);

    // 1. DecodeProtobuf -> CopyField -> SetJsonField -> EncodeJson
    let proto_rule = MessageTransformRule {
        name: "pb_to_json".into(),
        enable: true,
        description: "Decode Protobuf telemetry".into(),
        topics: vec!["bin/proto".into()],
        operations: vec![
            TransformOp::DecodeProtobuf {
                schema: "sensor_proto".into(),
                message_type: Some("Telemetry".into()),
            },
            TransformOp::CopyField {
                from: "device".into(),
                to: "device_copy".into(),
            },
            TransformOp::SetJsonField {
                path: "format".into(),
                value: json!("protobuf"),
            },
            TransformOp::EncodeJson,
        ],
        failure_action: TransformFailureAction::Drop,
        log_failure: false,
    };
    engine.transforms.create_rule(proto_rule).unwrap();

    let pb_bytes = [0x0a, 0x05, b'd', b'e', b'v', b'-', b'1', 0x10, 42];
    let TransformOutcome::Transformed(pb_out) =
        engine.transforms.apply(sample_msg("bin/proto", &pb_bytes))
    else {
        panic!("expected Protobuf decode transform to succeed");
    };
    let pb_json: Value = serde_json::from_slice(&pb_out.payload).unwrap();
    assert_eq!(pb_json["device"], "dev-1");
    assert_eq!(pb_json["device_copy"], "dev-1");
    assert_eq!(pb_json["temp"], 42);
    assert_eq!(pb_json["format"], "protobuf");

    // 2. DecodeAvro -> SetJsonField -> EncodeJson
    let avro_rule = MessageTransformRule {
        name: "avro_to_json".into(),
        enable: true,
        description: "Decode Avro reading".into(),
        topics: vec!["bin/avro".into()],
        operations: vec![
            TransformOp::DecodeAvro {
                schema: "sensor_avro".into(),
            },
            TransformOp::SetJsonField {
                path: "format".into(),
                value: json!("avro"),
            },
            TransformOp::EncodeJson,
        ],
        failure_action: TransformFailureAction::Disconnect,
        log_failure: false,
    };
    engine.transforms.create_rule(avro_rule).unwrap();

    let avro_bytes = [0x08, b'd', b'e', b'v', b'1', 0xc6, 0x01];
    let TransformOutcome::Transformed(avro_out) =
        engine.transforms.apply(sample_msg("bin/avro", &avro_bytes))
    else {
        panic!("expected Avro decode transform to succeed");
    };
    let avro_json: Value = serde_json::from_slice(&avro_out.payload).unwrap();
    assert_eq!(avro_json["id"], "dev1");
    assert_eq!(avro_json["val"], 99);
    assert_eq!(avro_json["format"], "avro");

    // 3. Strict schema type mismatch guard: DecodeProtobuf against Avro schema fails cleanly.
    let mismatch = MessageTransformRule {
        name: "bad_type".into(),
        enable: true,
        description: String::new(),
        topics: vec!["bin/mismatch".into()],
        operations: vec![TransformOp::DecodeProtobuf {
            schema: "sensor_avro".into(),
            message_type: None,
        }],
        failure_action: TransformFailureAction::Disconnect,
        log_failure: false,
    };
    let dry_bad = engine
        .transforms
        .dry_run_pipeline(&mismatch, &sample_msg("bin/mismatch", &avro_bytes));
    assert!(!dry_bad.ok);
    assert!(dry_bad
        .error
        .as_deref()
        .unwrap_or("")
        .contains("expected Protobuf"));
    assert!(matches!(
        dry_bad.outcome,
        TransformOutcome::Disconnect { .. }
    ));
}
