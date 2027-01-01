use super::*;
use serde_json::json;
use std::sync::Mutex;

fn eval_single(sql: &str, event: &RuleEvent) -> Vec<Value> {
    RuleEngine::test_sql(sql, event).expect("SQL should parse")
}

#[test]
fn sql_exact_number_comparisons() {
    let ctx = EvalContext::new("numbers".into(), Default::default());
    for (lo, hi) in [
        ("9007199254740992", "9007199254740993"),
        ("9223372036854775806", "9223372036854775807"),
        ("-9223372036854775808", "-9223372036854775807"),
        ("-1", "18446744073709551615"),
        ("18446744073709551614", "18446744073709551615"),
        ("9007199254740992.0", "9007199254740993"),
        ("18446744073709551615", "18446744073709551616.0"),
        ("-1.5", "-1"),
        ("1", "1.0000000000001"),
    ] {
        let sql = format!(
            r#"SELECT {lo} = {hi} AS eq, {lo} != {hi} AS ne,
                {lo} < {hi} AS lt, {hi} > {lo} AS gt,
                {lo} IN ({hi}) AS member,
                CASE {hi} WHEN {lo} THEN 'lo' ELSE 'hi' END AS branch
                FROM "numbers""#
        );
        let rows = evaluate_sql(&parse_emqx_sql(&sql).unwrap(), &ctx);
        assert_eq!(
            rows,
            [json!({"eq":false,"ne":true,"lt":true,"gt":true,"member":false,"branch":"hi"})],
            "{sql}"
        );
    }
    let sql = parse_emqx_sql(
        r#"SELECT 18446744073709551615 AS n, -9223372036854775808 AS m, 2 = 2.0 AS exact,
            1.0 = 1.0000000000001 AS near FROM "numbers""#,
    )
    .unwrap();
    assert_eq!(
        evaluate_sql(&sql, &ctx),
        [json!({"n":u64::MAX,"m":i64::MIN,"exact":true,"near":true})]
    );
}

#[test]
fn test_sql_rule_parse_and_republish() {
    let engine = RuleEngine::new(None);
    let captured = Arc::new(Mutex::new(Vec::<RepublishCommand>::new()));
    let cap_c = Arc::clone(&captured);
    engine.set_republish_callback(Arc::new(move |cmd| {
        cap_c.lock().unwrap().push(cmd);
    }));

    engine
        .create_or_update_rule(StoredRule {
            id: "rule_high_temp".into(),
            name: "High Temp Alert".into(),
            sql: r#"SELECT payload.temp AS t, clientid FROM "sensors/+/temp" WHERE payload.temp > 30 AND qos >= 1"#.into(),
            actions: vec![serde_json::json!({
                "type": "republish",
                "topic": "alerts/${clientid}",
                "qos": 1
            })],
            enable: true,
            description: "alert on high temp".into(),
        })
        .unwrap();

    // Below threshold -> does not trigger
    engine.evaluate(&RuleEvent {
        topic: "sensors/room1/temp".into(),
        payload: br#"{"temp": 25.0}"#.to_vec(),
        qos: 1,
        retain: false,
        client_id: "dev-1".into(),
        username: None,
    });
    assert!(captured.lock().unwrap().is_empty());

    // Above threshold -> triggers republish to alerts/dev-1
    engine.evaluate(&RuleEvent {
        topic: "sensors/room1/temp".into(),
        payload: br#"{"temp": 42.5}"#.to_vec(),
        qos: 1,
        retain: false,
        client_id: "dev-1".into(),
        username: None,
    });
    let cmds = captured.lock().unwrap();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].topic, "alerts/dev-1");
    let v: Value = serde_json::from_slice(&cmds[0].payload).unwrap();
    assert_eq!(v["t"], 42.5);
    assert_eq!(v["clientid"], "dev-1");
}

#[test]
fn test_sql_foreach_do_incase() {
    let ev = RuleEvent {
        topic: "factory/line1/telemetry".into(),
        payload: br#"{"sensors":[{"id":"s1","val":12},{"id":"s2","val":45},{"id":"s3","val":31}]}"#
            .to_vec(),
        qos: 1,
        retain: false,
        client_id: "gw-1".into(),
        username: Some("admin".into()),
    };

    let sql = r#"
        FOREACH payload.sensors AS s
        DO s.id AS sensor_id, s.val * 2 AS doubled, clientid
        INCASE s.val > 20
        FROM "factory/+/telemetry"
        WHERE qos >= 1
    "#;
    let out = eval_single(sql, &ev);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0]["sensor_id"], "s2");
    assert_eq!(out[0]["doubled"], 90);
    assert_eq!(out[0]["clientid"], "gw-1");
    assert_eq!(out[1]["sensor_id"], "s3");
    assert_eq!(out[1]["doubled"], 62);
}

#[test]
fn test_sql_case_when_arithmetic_nested_arrays() {
    let ev = RuleEvent {
        topic: "iot/floor2/sensor9".into(),
        payload: br#"{"meta":{"site":"dc-east"},"readings":[10, 25, 85],"offset":5}"#.to_vec(),
        qos: 1,
        retain: false,
        client_id: "node-9".into(),
        username: None,
    };

    let sql = r#"
        SELECT
            payload.meta.site AS site,
            payload.readings[2] AS peak,
            payload.readings[-1] - payload.readings[0] AS span,
            (payload.readings[1] + payload.offset) * 2 / 3 AS calc,
            payload.readings[1] % 4 AS rem,
            CASE
                WHEN payload.readings[2] >= 80 THEN 'critical'
                WHEN payload.readings[2] >= 50 THEN 'warn'
                ELSE 'ok'
            END AS level,
            CASE qos
                WHEN 0 THEN 'at_most_once'
                WHEN 1 THEN 'at_least_once'
                ELSE 'exactly_once'
            END AS qos_name
        FROM "iot/#"
        WHERE username IS NULL
          AND payload.meta.site LIKE 'dc-%'
          AND payload.readings[0] IN (5, 10, 15)
          AND NOT (qos = 2)
    "#;

    let out = eval_single(sql, &ev);
    assert_eq!(out.len(), 1);
    let row = &out[0];
    assert_eq!(row["site"], "dc-east");
    assert_eq!(row["peak"], 85);
    assert_eq!(row["span"], 75);
    assert_eq!(row["calc"], 20);
    assert_eq!(row["rem"], 1);
    assert_eq!(row["level"], "critical");
    assert_eq!(row["qos_name"], "at_least_once");
}

#[test]
fn test_sql_builtin_functions() {
    let ev = RuleEvent {
        topic: "sensors/buildingA/Room-101/temp".into(),
        payload: br#"{"raw":"{\"k\":7}","msg":"Hello EMQX"}"#.to_vec(),
        qos: 0,
        retain: false,
        client_id: "c1".into(),
        username: Some("User1".into()),
    };

    let sql = r#"
        SELECT
            json_decode(payload.raw).k AS decoded_k,
            json_encode(payload.msg) AS encoded_msg,
            base64_encode('relayx') AS b64,
            base64_decode(base64_encode('relayx')) AS b64_rt,
            lower(username) AS u_low,
            upper(username) AS u_up,
            concat('dev:', clientid, '@', topic(2)) AS tag,
            split(topic, '/')[2] AS room,
            substr(payload.msg, 6, 4) AS sub,
            md5('abc') AS md5_abc,
            sha256('abc') AS sha_abc,
            now_timestamp('millisecond') AS now_ms,
            topic() AS full_topic,
            topic(1) AS t1,
            topic(4) AS t4
        FROM "sensors/#"
        WHERE username IS NOT NULL AND payload.msg LIKE 'Hello _MQX'
    "#;

    let out = eval_single(sql, &ev);
    assert_eq!(out.len(), 1);
    let r = &out[0];
    assert_eq!(r["decoded_k"], 7);
    assert_eq!(r["encoded_msg"], "\"Hello EMQX\"");
    assert_eq!(r["b64"], "cmVsYXl4");
    assert_eq!(r["b64_rt"], "relayx");
    assert_eq!(r["u_low"], "user1");
    assert_eq!(r["u_up"], "USER1");
    assert_eq!(r["tag"], "dev:c1@buildingA");
    assert_eq!(r["room"], "Room-101");
    assert_eq!(r["sub"], "EMQX");
    assert_eq!(r["md5_abc"], "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        r["sha_abc"],
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert!(r["now_ms"].as_u64().unwrap() > 1_600_000_000_000);
    assert_eq!(r["full_topic"], "sensors/buildingA/Room-101/temp");
    assert_eq!(r["t1"], "sensors");
    assert_eq!(r["t4"], "temp");
}

#[test]
fn test_md5_rfc1321_vectors() {
    assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
    assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        md5_hex(b"message digest"),
        "f96b697d7cb7938d525a2f31aaf161d0"
    );
    assert_eq!(
        md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
        "c3fcd3d76192e4007dfb496cca67e13b"
    );
}

#[test]
fn test_all_seven_emqx_event_topics() {
    let engine = RuleEngine::new(None);
    let captured = Arc::new(Mutex::new(Vec::<BridgeCommand>::new()));
    let cap_c = Arc::clone(&captured);
    engine.set_bridge_callback(Arc::new(move |cmd| {
        cap_c.lock().unwrap().push(cmd);
    }));

    for (i, ev_topic) in ALL_EVENT_TOPICS.iter().enumerate() {
        engine
            .create_or_update_rule(StoredRule {
                id: format!("ev_{}", i),
                name: format!("Event {}", ev_topic),
                sql: format!(r#"SELECT event, clientid, topic FROM "{}""#, ev_topic),
                actions: vec![serde_json::json!({"type": "bridge", "name": "audit"})],
                enable: true,
                description: String::new(),
            })
            .unwrap();
    }
    assert!(engine.has_event_rules());

    let events = vec![
        EmqxEvent::ClientConnected {
            client_id: "c1".into(),
            username: Some("u1".into()),
            peername: "10.0.0.1:5000".into(),
            proto_name: "MQTT".into(),
            proto_ver: 5,
            keepalive: 60,
            clean_start: true,
            node: "node1".into(),
        },
        EmqxEvent::ClientDisconnected {
            client_id: "c1".into(),
            username: Some("u1".into()),
            peername: "10.0.0.1:5000".into(),
            reason: "normal".into(),
            node: "node1".into(),
        },
        EmqxEvent::SessionSubscribed {
            client_id: "c1".into(),
            username: Some("u1".into()),
            topic: "sensors/#".into(),
            qos: 1,
            node: "node1".into(),
        },
        EmqxEvent::SessionUnsubscribed {
            client_id: "c1".into(),
            username: Some("u1".into()),
            topic: "sensors/#".into(),
            node: "node1".into(),
        },
        EmqxEvent::MessageDelivered {
            client_id: "c2".into(),
            username: None,
            from_client_id: "c1".into(),
            from_username: Some("u1".into()),
            topic: "sensors/t1".into(),
            payload: br#"{"v":1}"#.to_vec(),
            qos: 1,
            retain: false,
            node: "node1".into(),
        },
        EmqxEvent::MessageAcked {
            client_id: "c2".into(),
            username: None,
            from_client_id: "c1".into(),
            from_username: Some("u1".into()),
            topic: "sensors/t1".into(),
            payload: br#"{"v":1}"#.to_vec(),
            qos: 1,
            retain: false,
            node: "node1".into(),
        },
        EmqxEvent::MessageDropped {
            client_id: "c1".into(),
            username: None,
            topic: "sensors/t1".into(),
            payload: br#"{"v":1}"#.to_vec(),
            qos: 0,
            retain: false,
            reason: "no_subscribers".into(),
            node: "node1".into(),
        },
    ];

    for ev in &events {
        engine.evaluate_event(ev);
    }

    let cmds = captured.lock().unwrap();
    assert_eq!(cmds.len(), 7);
    assert_eq!(cmds[0].output["event"], "client.connected");
    assert_eq!(cmds[1].output["event"], "client.disconnected");
    assert_eq!(cmds[2].output["event"], "session.subscribed");
    assert_eq!(cmds[2].output["topic"], "sensors/#");
    assert_eq!(cmds[3].output["event"], "session.unsubscribed");
    assert_eq!(cmds[4].output["event"], "message.delivered");
    assert_eq!(cmds[5].output["event"], "message.acked");
    assert_eq!(cmds[6].output["event"], "message.dropped");
}

fn registry_with_schema(schema_type: SchemaType, source: &str) -> SchemaValidationManager {
    let schemas = SchemaValidationManager::new();
    schemas
        .upsert_schema(SchemaDefinition {
            name: "test".into(),
            schema_type,
            source: source.into(),
            description: String::new(),
            created_at_ms: 0,
            updated_at_ms: 0,
        })
        .unwrap();
    schemas
}

#[test]
fn transform_decoders_see_pending_json_edits() {
    let schemas = registry_with_schema(
        SchemaType::Json,
        r#"{"type":"object","required":["added"],"properties":{"added":{"const":true}}}"#,
    );
    let msg = TransformMessage {
        topic: "input".into(),
        payload: br#"{"original":1}"#.to_vec(),
        qos: 0,
        retain: false,
        client_id: "device".into(),
        username: None,
        user_properties: vec![],
        content_type: None,
    };
    for steps in [
        vec![TransformOperation::DecodeJson],
        vec![TransformOperation::DecodeSchema {
            schema_name: "test".into(),
            message_type: None,
        }],
        vec![
            TransformOperation::Base64EncodePayload,
            TransformOperation::Base64DecodePayload,
        ],
    ] {
        let mut rule = MessageTransformRule {
            name: "edit".into(),
            enable: true,
            description: String::new(),
            topics: vec!["input".into()],
            operations: vec![TransformOperation::SetJsonField {
                path: "added".into(),
                value: Value::Bool(true),
            }],
            failure_action: TransformFailureAction::Drop,
            log_failure: false,
        };
        rule.operations.extend(steps);
        let result =
            MessageTransformManager::dry_run_with_schemas(&rule, &msg, Some(&schemas)).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&result.payload).unwrap(),
            json!({"original":1, "added":true})
        );
    }
}

#[test]
fn test_message_transformation_pipeline() {
    let mgr = MessageTransformManager::new();
    assert!(!mgr.has_enabled_transforms());

    mgr.upsert_rule(MessageTransformRule {
        name: "enrich_sensor".into(),
        enable: true,
        description: "enrich and rewrite topic".into(),
        topics: vec!["raw/+/data".into()],
        operations: vec![
            TransformOperation::DecodeJson,
            TransformOperation::RenameJsonField {
                from: "t".into(),
                to: "temperature".into(),
            },
            TransformOperation::RemoveJsonField {
                path: "secret".into(),
            },
            TransformOperation::SetJsonField {
                path: "meta.device".into(),
                value: Value::String("${clientid}".into()),
            },
            TransformOperation::EncodeJson,
            TransformOperation::RewriteTopic {
                template: "clean/${clientid}/telemetry".into(),
            },
            TransformOperation::SetQos { qos: 1 },
            TransformOperation::SetContentType {
                content_type: "application/json".into(),
            },
            TransformOperation::SetUserProperty {
                key: "source".into(),
                value: "transformed:${clientid}".into(),
            },
        ],
        failure_action: TransformFailureAction::Drop,
        log_failure: false,
    })
    .unwrap();

    assert!(mgr.has_enabled_transforms());

    let msg = TransformMessage {
        topic: "raw/dev42/data".into(),
        payload: br#"{"t":23.5,"secret":"xyz"}"#.to_vec(),
        qos: 0,
        retain: false,
        client_id: "dev42".into(),
        username: Some("u".into()),
        user_properties: vec![],
        content_type: None,
    };

    let out = mgr.transform(msg);
    match out {
        TransformOutcome::Transformed(t) => {
            assert_eq!(t.topic, "clean/dev42/telemetry");
            assert_eq!(t.qos, 1);
            assert_eq!(t.content_type.as_deref(), Some("application/json"));
            assert_eq!(
                t.user_properties,
                vec![("source".into(), "transformed:dev42".into())]
            );
            let json: Value = serde_json::from_slice(&t.payload).unwrap();
            assert_eq!(json["temperature"], 23.5);
            assert!(json.get("secret").is_none());
            assert_eq!(json["meta"]["device"], "dev42");
        }
        other => panic!("expected Transformed, got {:?}", other),
    }

    // Invalid JSON triggers configured Drop failure action
    let bad_msg = TransformMessage {
        topic: "raw/dev42/data".into(),
        payload: b"not-json".to_vec(),
        qos: 0,
        retain: false,
        client_id: "dev42".into(),
        username: None,
        user_properties: vec![],
        content_type: None,
    };
    assert!(matches!(
        mgr.transform(bad_msg),
        TransformOutcome::Dropped { .. }
    ));
}

#[cfg(feature = "schema-binary")]
#[test]
fn protobuf_json_validates_descriptor_fields_and_paths() {
    let schemas = registry_with_schema(
        SchemaType::Protobuf,
        r#"syntax = "proto3";
            package test;
            message Reading {
                enum State { UNKNOWN = 0; READY = 1; }
                message Child { int32 count = 1; }
                map<string, int32> counts = 1;
                repeated int32 values = 2;
                uint32 sensor_id = 3;
                State state = 4;
                Child child = 5;
                map<bool, Child> flags = 6;
                map<uint32, State> states = 7;
                bytes data = 8;
                float ratio = 9;
                int64 offset = 10;
                uint64 timestamp = 11;
                Reading next = 12;
            }"#,
    );
    let validate = |value: &Value| {
        schemas.validate_with_schema(
            "test",
            &serde_json::to_vec(value).unwrap(),
            Some("test.Reading"),
        )
    };
    validate(&json!({
        "counts": {"a": -5}, "values": [0, i32::MIN], "sensorId": u32::MAX,
        "state": "READY", "child": {"count": i32::MAX}, "flags": {"true": {"count": 3}},
        "states": {"4294967295": 1}, "data": "AQI=", "offset": i64::MIN, "timestamp": u64::MAX
    }))
    .unwrap();
    for (bad, path) in [
        (json!({"counts":[]}), "/counts"),
        (json!({"counts":{"a/b":"x"}}), "/counts/a~1b"),
        (json!({"values":[1, "x"]}), "/values/1"),
        (json!({"values":[2147483648_i64]}), "/values/0"),
        (json!({"sensor_id":-1}), "/sensor_id"),
        (json!({"sensorId":4294967296_u64}), "/sensorId"),
        (json!({"state":"INVALID"}), "/state"),
        (json!({"state":2}), "/state"),
        (json!({"child":false}), "/child"),
        (json!({"child":{"count":-2147483649_i64}}), "/child/count"),
        (json!({"flags":{"yes":{}}}), "/flags/yes"),
        (
            json!({"flags":{"false":{"count":false}}}),
            "/flags/false/count",
        ),
        (
            json!({"states":{"4294967296":"READY"}}),
            "/states/4294967296",
        ),
        (json!({"states":{"1":"BAD"}}), "/states/1"),
        (json!({"data":[256]}), "/data"),
        (json!({"data":"%%%"}), "/data"),
        (json!({"ratio":1e50}), "/ratio"),
        (json!({"offset":u64::MAX}), "/offset"),
        (json!({"timestamp":-1}), "/timestamp"),
    ] {
        assert_eq!(validate(&bad).unwrap_err()[0].path, path, "{bad}");
    }
    let mut nested = json!({});
    for _ in 0..schema::MAX_WIRE_DEPTH {
        nested = json!({"next":nested});
    }
    validate(&nested).unwrap();
    assert!(validate(&json!({"next":nested})).is_err());
}

#[cfg(feature = "schema-binary")]
#[test]
fn avro_json_resolves_named_records_enums_and_fixed() {
    let schemas = registry_with_schema(
        SchemaType::Avro,
        r#"{"type":"record","name":"Order","namespace":"shop","fields":[
            {"name":"home","type":{"type":"record","name":"Address","fields":[
                {"name":"zip","type":"int"}
            ]}},
            {"name":"billing","type":"Address"},
            {"name":"shipping","type":"shop.Address"},
            {"name":"state","type":{"type":"enum","name":"State","symbols":["NEW","SENT"]}},
            {"name":"history","type":{"type":"array","items":"State"}},
            {"name":"id","type":{"type":"fixed","name":"Id","size":2}},
            {"name":"ids","type":{"type":"map","values":"shop.Id"}},
            {"name":"alternate","type":["null","Address"]},
            {"name":"count","type":"long","default":0}
        ]}"#,
    );
    let validate = |value: &Value| {
        schemas.validate_with_schema("test", &serde_json::to_vec(value).unwrap(), None)
    };
    let order = json!({
        "home":{"zip":1}, "billing":{"zip":2}, "shipping":{"zip":3},
        "state":"NEW", "history":["SENT"], "id":"AQI=", "ids":{"first":"AwQ="}
    });
    validate(&order).unwrap();
    for (key, invalid, path) in [
        ("billing", json!({"zip":"bad"}), "/billing/zip"),
        ("shipping", json!({}), "/shipping/zip"),
        ("home", json!({"zip":2147483648_i64}), "/home/zip"),
        ("history", json!(["NEW", "BAD"]), "/history/1"),
        ("ids", json!({"first":"AQ=="}), "/ids/first"),
        ("id", json!(false), "/id"),
        ("alternate", json!(false), "/alternate"),
        ("alternate", json!({"zip":false}), "/alternate/zip"),
    ] {
        let mut bad = order.clone();
        bad[key] = invalid;
        assert_eq!(validate(&bad).unwrap_err()[0].path, path, "{key}");
    }
}

#[cfg(feature = "schema-binary")]
#[test]
fn avro_json_bounds_recursive_references() {
    let schemas = registry_with_schema(
        SchemaType::Avro,
        r#"{"type":"record","name":"Chain","namespace":"test","fields":[
            {"name":"next","type":["null","Chain"]}
        ]}"#,
    );
    let validate = |value: &Value| {
        schemas.validate_with_schema("test", &serde_json::to_vec(value).unwrap(), None)
    };
    // Each link enters both a union and a record.
    let mut chain = json!({});
    for _ in 0..schema::MAX_WIRE_DEPTH / 2 {
        chain = json!({"next":chain});
    }
    validate(&chain).unwrap();
    let errors = validate(&json!({"next":chain})).unwrap_err();
    assert!(errors[0].message.contains("depth"));
}

#[test]
fn test_schema_registry_and_json_protobuf_avro_validation() {
    let mgr = SchemaValidationManager::new();
    let (good, bad) = setup_json_telemetry_schema(&mgr);

    #[cfg(feature = "schema-binary")]
    {
        // 2. Protobuf schema CRUD + validation
        let proto_src = r#"
        syntax = "proto3";
        package iot.telemetry;
        message SensorReading {
            string device_id = 1;
            double temp = 2;
            repeated string tags = 3;
        }
    "#;
        let pv = mgr
            .upsert_schema(SchemaDefinition {
                name: "sensor_proto".into(),
                schema_type: SchemaType::Protobuf,
                source: proto_src.into(),
                description: "proto schema".into(),
                created_at_ms: 0,
                updated_at_ms: 0,
            })
            .unwrap();
        assert_eq!(pv.schema_type, SchemaType::Protobuf);
        assert!(mgr
            .validate_with_schema(
                "sensor_proto",
                br#"{"device_id":"d1","temp":22.5,"tags":["a"]}"#,
                Some("SensorReading"),
            )
            .is_ok());

        // 3. Avro schema CRUD + validation
        let avro_src = serde_json::json!({
            "type": "record",
            "name": "Metric",
            "namespace": "io.emqx",
            "fields": [
                {"name": "host", "type": "string"},
                {"name": "cpu", "type": "double"},
                {"name": "note", "type": ["null", "string"]}
            ]
        })
        .to_string();
        mgr.upsert_schema(SchemaDefinition {
            name: "metric_avro".into(),
            schema_type: SchemaType::Avro,
            source: avro_src,
            description: "avro schema".into(),
            created_at_ms: 0,
            updated_at_ms: 0,
        })
        .unwrap();
        assert!(mgr
            .validate_with_schema("metric_avro", br#"{"host":"n1","cpu":0.42}"#, None)
            .is_ok());
        assert!(mgr
            .validate_with_schema("metric_avro", br#"{"cpu":"not_a_number"}"#, None)
            .is_err());
    }

    // 4. Topic-matched ValidationRule
    mgr.upsert_validation(ValidationRule {
        name: "strict_telemetry".into(),
        enable: true,
        description: String::new(),
        topics: vec!["devices/+/telemetry".into()],
        checks: vec![ValidationCheck::Schema {
            schema_name: "telemetry_v1".into(),
            message_type: None,
        }],
        strategy: ValidationStrategy::AllPass,
        failure_action: ValidationFailureAction::Drop,
    })
    .unwrap();

    assert!(mgr.has_enabled_validations());
    assert_eq!(
        mgr.validate_message("devices/d1/telemetry", good),
        ValidationOutcome::Passed
    );
    assert!(matches!(
        mgr.validate_message("devices/d1/telemetry", bad),
        ValidationOutcome::Dropped { .. }
    ));
    #[cfg(feature = "schema-binary")]
    {
        assert_eq!(mgr.list_schemas().len(), 3);
        assert!(mgr.delete_schema("metric_avro"));
        assert_eq!(mgr.list_schemas().len(), 2);
    }
}

fn setup_json_telemetry_schema(mgr: &SchemaValidationManager) -> (&'static [u8], &'static [u8]) {
    let json_schema = serde_json::json!({
        "title": "Telemetry",
        "type": "object",
        "required": ["device_id", "temp", "tags"],
        "additionalProperties": false,
        "properties": {
            "device_id": { "type": "string", "pattern": "^dev-[0-9]{2,4}$" },
            "temp": { "type": "number", "minimum": -40.0, "maximum": 125.0 },
            "email": { "type": "string", "format": "email" },
            "tags": {
                "type": "array",
                "minItems": 1,
                "uniqueItems": true,
                "items": { "$ref": "#/$defs/tag" }
            }
        },
        "$defs": {
            "tag": { "type": "string", "minLength": 2, "maxLength": 16 }
        }
    });

    mgr.upsert_schema(SchemaDefinition {
        name: "telemetry_v1".into(),
        schema_type: SchemaType::Json,
        source: json_schema.to_string(),
        description: "Device telemetry schema".into(),
        created_at_ms: 0,
        updated_at_ms: 0,
    })
    .unwrap();

    let good =
        br#"{"device_id":"dev-102","temp":36.5,"email":"ops@emqx.io","tags":["indoor","hvac"]}"#;
    assert!(mgr.validate_with_schema("telemetry_v1", good, None).is_ok());

    let bad = br#"{"device_id":"bad","temp":200.0,"tags":["a","a"],"extra":true}"#;
    let errs = mgr
        .validate_with_schema("telemetry_v1", bad, None)
        .unwrap_err();
    assert!(errs.len() >= 4, "expected >=4 errors, got {:?}", errs);
    (good, bad)
}

#[test]
fn test_sql_edge_cases_errors_and_div_by_zero() {
    let ev = RuleEvent {
        topic: "a/b/c".into(),
        payload: br#"{"x":10,"y":0,"pct":"100%","tag":"alpha"}"#.to_vec(),
        qos: 1,
        retain: false,
        client_id: "c1".into(),
        username: None,
    };

    // Division & modulo by zero return null without panicking; escaped LIKE, NOT IN, =~ topic match
    let sql = r#"
        -- line comment
        /* block comment */
        SELECT
            payload.x / payload.y AS div0,
            payload.x % payload.y AS mod0,
            -payload.x AS neg_x
        FROM "a/#"
        WHERE payload.pct LIKE '100\%'
          AND payload.tag NOT IN ('beta', 'gamma')
          AND payload.tag NOT LIKE 'z%'
          AND topic =~ 'a/+/c'
    "#;
    let out = eval_single(sql, &ev);
    assert_eq!(out.len(), 1);
    assert!(out[0]["div0"].is_null());
    assert!(out[0]["mod0"].is_null());
    assert_eq!(out[0]["neg_x"], -10);

    // Malformed SQL returns Err, never panics
    assert!(parse_emqx_sql("").is_err());
    assert!(parse_emqx_sql("SELECT FROM \"t\"").is_err());
    assert!(parse_emqx_sql("SELECT 'unterminated FROM \"t\"").is_err());
    assert!(parse_emqx_sql("DELETE FROM \"t\"").is_err());
    assert!(parse_emqx_sql("SELECT a FROM \"t\" WHERE (1 = 1").is_err());

    // Deep nesting guard
    let deep = format!("SELECT {}1{} FROM \"t\"", "(".repeat(80), ")".repeat(80));
    assert!(parse_emqx_sql(&deep).is_err());
}

#[test]
fn test_json_schema_combinators_formats_and_protobuf_wire() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "ip": { "type": "string", "format": "ipv4" },
            "id": { "type": "string", "format": "uuid" },
            "ts": { "type": "string", "format": "date-time" },
            "url": { "type": "string", "format": "uri" },
            "even": { "type": "integer", "multipleOf": 2, "exclusiveMinimum": 0 },
            "choice": {
                "oneOf": [
                    { "type": "string", "minLength": 3 },
                    { "type": "integer", "minimum": 10 }
                ]
            },
            "forbidden": { "not": { "const": "bad" } }
        },
        "if": { "properties": { "even": { "const": 4 } }, "required": ["even"] },
        "then": { "required": ["ip"] }
    });

    let ok = serde_json::json!({
        "ip": "192.168.1.10",
        "id": "550e8400-e29b-41d4-a716-446655440000",
        "ts": "2026-05-01T12:30:00Z",
        "url": "https://emqx.io/docs",
        "even": 4,
        "choice": 12,
        "forbidden": "good"
    });
    assert!(validate_json_schema(&schema, &ok).is_ok());

    let bad = serde_json::json!({
        "ip": "999.1.1.1",
        "id": "not-a-uuid",
        "even": 3,
        "choice": "x",
        "forbidden": "bad"
    });
    let errs = validate_json_schema(&schema, &bad).unwrap_err();
    assert!(errs.len() >= 4, "expected >=4 errors, got {:?}", errs);

    #[cfg(feature = "schema-binary")]
    {
        // Protobuf binary wire validation (field 1 length-delimited "hi": tag 0x0a, len 2, 'h', 'i')
        let mgr = SchemaValidationManager::new();
        mgr.upsert_schema(SchemaDefinition {
            name: "p".into(),
            schema_type: SchemaType::Protobuf,
            source: "syntax = \"proto3\"; message Msg { string name = 1; }".into(),
            description: String::new(),
            created_at_ms: 0,
            updated_at_ms: 0,
        })
        .unwrap();
        assert!(mgr
            .validate_with_schema("p", &[0x0a, 0x02, b'h', b'i'], None)
            .is_ok());
        // Truncated length-delimited field should fail cleanly
        assert!(mgr
            .validate_with_schema("p", &[0x0a, 0x10, b'h'], None)
            .is_err());
    }
}

#[test]
fn test_transform_sql_select_and_base64_roundtrip() {
    let mgr = MessageTransformManager::new();
    mgr.upsert_rule(MessageTransformRule {
        name: "b64_and_sql".into(),
        enable: true,
        description: String::new(),
        topics: vec!["enc/#".into()],
        operations: vec![
            TransformOperation::Base64DecodePayload,
            TransformOperation::SqlSelect {
                sql: r#"SELECT payload.v * 10 AS scaled, upper(clientid) AS cid FROM "enc/#""#
                    .into(),
            },
        ],
        failure_action: TransformFailureAction::Disconnect,
        log_failure: false,
    })
    .unwrap();

    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD
        .encode(br#"{"v":7}"#)
        .into_bytes();
    let msg = TransformMessage {
        topic: "enc/dev".into(),
        payload: encoded,
        qos: 0,
        retain: false,
        client_id: "c1".into(),
        username: None,
        user_properties: vec![],
        content_type: None,
    };
    match mgr.transform(msg) {
        TransformOutcome::Transformed(t) => {
            let v: Value = serde_json::from_slice(&t.payload).unwrap();
            assert_eq!(v["scaled"], 70);
            assert_eq!(v["cid"], "C1");
        }
        other => panic!("unexpected outcome: {:?}", other),
    }
}

#[cfg(feature = "schema-binary")]
fn write_proto_varint(mut v: u64, dst: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        dst.push(b);
        if v == 0 {
            break;
        }
    }
}

#[cfg(feature = "schema-binary")]
fn write_avro_zigzag(v: i64, dst: &mut Vec<u8>) {
    let zz = ((v << 1) ^ (v >> 63)) as u64;
    write_proto_varint(zz, dst);
}

#[cfg(feature = "schema-binary")]
#[test]
fn test_binary_protobuf_decode_nested_packed_and_malformed() {
    let proto_src = r#"
        syntax = "proto3";
        package iot;
        enum Status {
            UNKNOWN = 0;
            ONLINE = 1;
            ALERT = 2;
        }
        message Location {
            double lat = 1;
            double lon = 2;
        }
        message Telemetry {
            string device_id = 1;
            sint32 delta = 2;
            float voltage = 3;
            bool active = 4;
            Status status = 5;
            Location loc = 6;
            repeated int32 samples = 7;
            bytes raw = 8;
        }
    "#;
    let meta = parse_proto_schema(proto_src).unwrap();

    // Encode Location { lat: 37.75, lon: -122.25 }
    let mut loc_bytes = Vec::new();
    write_proto_varint((1 << 3) | 1, &mut loc_bytes);
    loc_bytes.extend_from_slice(&37.75f64.to_le_bytes());
    write_proto_varint((2 << 3) | 1, &mut loc_bytes);
    loc_bytes.extend_from_slice(&(-122.25f64).to_le_bytes());

    // Encode packed repeated int32 samples = [10, 20, 30]
    let mut packed_samples = Vec::new();
    for s in [10u64, 20, 30] {
        write_proto_varint(s, &mut packed_samples);
    }

    // Encode full Telemetry message
    let mut bin = Vec::new();
    // field 1: string device_id = "dev-9"
    write_proto_varint((1 << 3) | 2, &mut bin);
    write_proto_varint(5, &mut bin);
    bin.extend_from_slice(b"dev-9");
    // field 2: sint32 delta = -15 -> zigzag( -15 ) = 29
    write_proto_varint(2 << 3, &mut bin);
    write_proto_varint(29, &mut bin);
    // field 3: float voltage = 3.25
    write_proto_varint((3 << 3) | 5, &mut bin);
    bin.extend_from_slice(&3.25f32.to_le_bytes());
    // field 4: bool active = true
    write_proto_varint(4 << 3, &mut bin);
    write_proto_varint(1, &mut bin);
    // field 5: Status status = ALERT (2)
    write_proto_varint(5 << 3, &mut bin);
    write_proto_varint(2, &mut bin);
    // field 6: Location loc
    write_proto_varint((6 << 3) | 2, &mut bin);
    write_proto_varint(loc_bytes.len() as u64, &mut bin);
    bin.extend_from_slice(&loc_bytes);
    // field 7: packed repeated int32 samples
    write_proto_varint((7 << 3) | 2, &mut bin);
    write_proto_varint(packed_samples.len() as u64, &mut bin);
    bin.extend_from_slice(&packed_samples);
    // field 8: bytes raw = [0xDE, 0xAD]
    write_proto_varint((8 << 3) | 2, &mut bin);
    write_proto_varint(2, &mut bin);
    bin.extend_from_slice(&[0xDE, 0xAD]);

    let decoded = decode_protobuf_to_json(&meta, &bin, Some("Telemetry")).unwrap();
    assert_eq!(decoded["device_id"], "dev-9");
    assert_eq!(decoded["delta"], -15);
    assert_eq!(decoded["voltage"], 3.25);
    assert_eq!(decoded["active"], true);
    assert_eq!(decoded["status"], "ALERT");
    assert_eq!(decoded["loc"]["lat"], 37.75);
    assert_eq!(decoded["loc"]["lon"], -122.25);
    assert_eq!(decoded["samples"], serde_json::json!([10, 20, 30]));
    assert_eq!(decoded["raw"], "3q0=");

    // Negative / malformed tests:
    // 1. Wrong wire type (field 1 string sent as varint 0)
    assert!(decode_protobuf_to_json(&meta, &[0x08, 0x01], Some("Telemetry")).is_err());
    // 2. Unknown field number 99
    let mut unk = Vec::new();
    write_proto_varint(99 << 3, &mut unk);
    write_proto_varint(1, &mut unk);
    assert!(decode_protobuf_to_json(&meta, &unk, Some("Telemetry")).is_err());
    // 3. Invalid UTF-8 in string field 1
    assert!(decode_protobuf_to_json(&meta, &[0x0a, 0x02, 0xFF, 0xFE], Some("Telemetry")).is_err());
    // 4. Truncated 32-bit float
    assert!(
        decode_protobuf_to_json(&meta, &[(3 << 3) | 5, 0x00, 0x00], Some("Telemetry")).is_err()
    );
    // 5. Recursion depth > 32
    let rec_proto =
        parse_proto_schema("syntax = \"proto3\"; message Node { Node child = 1; }").unwrap();
    let mut nested = Vec::new();
    for _ in 0..36 {
        let mut next = Vec::new();
        write_proto_varint((1 << 3) | 2, &mut next);
        write_proto_varint(nested.len() as u64, &mut next);
        next.extend_from_slice(&nested);
        nested = next;
    }
    assert!(decode_protobuf_to_json(&rec_proto, &nested, Some("Node")).is_err());
}

#[cfg(feature = "schema-binary")]
#[test]
fn test_binary_avro_decode_complex_types_and_malformed() {
    let avro_schema = serde_json::json!({
        "type": "record",
        "name": "Envelope",
        "namespace": "io.emqx",
        "fields": [
            {"name": "id", "type": "string"},
            {"name": "delta", "type": "int"},
            {"name": "ts", "type": "long"},
            {"name": "ratio", "type": "float"},
            {"name": "temp", "type": "double"},
            {"name": "ok", "type": "boolean"},
            {"name": "nothing", "type": "null"},
            {"name": "state", "type": {"type": "enum", "name": "State", "symbols": ["INIT", "RUN", "STOP"]}},
            {"name": "mac", "type": {"type": "fixed", "name": "Mac4", "size": 4}},
            {"name": "note", "type": ["null", "string"]},
            {"name": "nums", "type": {"type": "array", "items": "int"}},
            {"name": "labels", "type": {"type": "map", "values": "string"}}
        ]
    });

    let mut bin = Vec::new();
    // id = "dev-7"
    write_avro_zigzag(5, &mut bin);
    bin.extend_from_slice(b"dev-7");
    // delta = -42
    write_avro_zigzag(-42, &mut bin);
    // ts = 1_700_000_000_000
    write_avro_zigzag(1_700_000_000_000, &mut bin);
    // ratio = 0.5f32
    bin.extend_from_slice(&0.5f32.to_le_bytes());
    // temp = 28.25f64
    bin.extend_from_slice(&28.25f64.to_le_bytes());
    // ok = true
    bin.push(1);
    // nothing = null (0 bytes)
    // state = RUN (index 1)
    write_avro_zigzag(1, &mut bin);
    // mac = [1, 2, 3, 4]
    bin.extend_from_slice(&[1, 2, 3, 4]);
    // note = union branch 1 ("string") -> "hi"
    write_avro_zigzag(1, &mut bin);
    write_avro_zigzag(2, &mut bin);
    bin.extend_from_slice(b"hi");
    // nums = array using negative block count (-2, byte_len, 10, -5, 0)
    let mut arr_items = Vec::new();
    write_avro_zigzag(10, &mut arr_items);
    write_avro_zigzag(-5, &mut arr_items);
    write_avro_zigzag(-2, &mut bin);
    write_avro_zigzag(arr_items.len() as i64, &mut bin);
    bin.extend_from_slice(&arr_items);
    write_avro_zigzag(0, &mut bin);
    // labels = map { "env": "prod" }
    write_avro_zigzag(1, &mut bin);
    write_avro_zigzag(3, &mut bin);
    bin.extend_from_slice(b"env");
    write_avro_zigzag(4, &mut bin);
    bin.extend_from_slice(b"prod");
    write_avro_zigzag(0, &mut bin);

    let val = decode_avro_to_json(&avro_schema, &bin).unwrap();
    assert_eq!(val["id"], "dev-7");
    assert_eq!(val["delta"], -42);
    assert_eq!(val["ts"], 1_700_000_000_000i64);
    assert_eq!(val["ratio"], 0.5);
    assert_eq!(val["temp"], 28.25);
    assert_eq!(val["ok"], true);
    assert!(val["nothing"].is_null());
    assert_eq!(val["state"], "RUN");
    assert_eq!(val["mac"], "AQIDBA==");
    assert_eq!(val["note"], "hi");
    assert_eq!(val["nums"], serde_json::json!([10, -5]));
    assert_eq!(val["labels"]["env"], "prod");

    // Negative / malformed tests:
    // 1. Truncated payload
    assert!(decode_avro_to_json(&avro_schema, &bin[..bin.len() - 3]).is_err());
    // 2. Trailing garbage bytes
    let mut trailing = bin.clone();
    trailing.push(0x99);
    assert!(decode_avro_to_json(&avro_schema, &trailing).is_err());
    // 3. Invalid boolean byte (0x02)
    let bool_schema = serde_json::json!("boolean");
    assert!(decode_avro_to_json(&bool_schema, &[0x02]).is_err());
    // 4. Out-of-bounds union branch
    let union_schema = serde_json::json!(["null", "string"]);
    let mut bad_union = Vec::new();
    write_avro_zigzag(5, &mut bad_union);
    assert!(decode_avro_to_json(&union_schema, &bad_union).is_err());
    // 5. Recursion depth > 32
    let rec_avro = serde_json::json!({
        "type": "record",
        "name": "Chain",
        "fields": [{"name": "next", "type": ["null", "Chain"]}]
    });
    let mut deep_avro = Vec::new();
    for _ in 0..36 {
        write_avro_zigzag(1, &mut deep_avro); // branch 1 = Chain
    }
    write_avro_zigzag(0, &mut deep_avro); // branch 0 = null
    assert!(decode_avro_to_json(&rec_avro, &deep_avro).is_err());

    // 6. Cumulative item budget DoS guard: nested array of 0-byte "null" (400 x 400 = 160,000 items in ~1.2 KiB)
    let nested_null_avro = serde_json::json!({
        "type": "array",
        "items": {
            "type": "array",
            "items": "null"
        }
    });
    let mut bomb = Vec::new();
    write_avro_zigzag(400, &mut bomb);
    for _ in 0..400 {
        write_avro_zigzag(400, &mut bomb); // 400 zero-byte nulls per inner array
        write_avro_zigzag(0, &mut bomb);
    }
    write_avro_zigzag(0, &mut bomb);
    assert!(bomb.len() < 2048);
    assert!(decode_avro_to_json(&nested_null_avro, &bomb).is_err());
}

#[cfg(feature = "schema-binary")]
#[test]
fn test_transform_decode_schema_protobuf_and_avro_before_sql() {
    let engine = RuleEngine::new(None);
    let captured = Arc::new(Mutex::new(Vec::<RepublishCommand>::new()));
    let cap_c = Arc::clone(&captured);
    engine.set_republish_callback(Arc::new(move |cmd| {
        cap_c.lock().unwrap().push(cmd);
    }));

    // Register Protobuf schema
    engine
        .schemas
        .upsert_schema(SchemaDefinition {
            name: "reading_pb".into(),
            schema_type: SchemaType::Protobuf,
            source: r#"
                syntax = "proto3";
                message Reading {
                    string sensor = 1;
                    double temp = 2;
                }
            "#
            .into(),
            description: String::new(),
            created_at_ms: 0,
            updated_at_ms: 0,
        })
        .unwrap();

    // Register MessageTransform that decodes binary Protobuf -> JSON and enriches metadata
    engine
        .transforms
        .upsert_rule(MessageTransformRule {
            name: "decode_pb".into(),
            enable: true,
            description: "decode protobuf telemetry".into(),
            topics: vec!["bin/pb/#".into()],
            operations: vec![
                TransformOperation::DecodeSchema {
                    schema_name: "reading_pb".into(),
                    message_type: Some("Reading".into()),
                },
                TransformOperation::SetJsonField {
                    path: "decoded".into(),
                    value: Value::Bool(true),
                },
            ],
            failure_action: TransformFailureAction::Drop,
            log_failure: false,
        })
        .unwrap();

    // Register SQL Rule on the decoded JSON
    engine
        .create_or_update_rule(StoredRule {
            id: "pb_hot".into(),
            name: "Hot Protobuf Sensor".into(),
            sql: r#"SELECT payload.sensor AS s, payload.temp AS t FROM "bin/pb/#" WHERE payload.temp > 50 AND payload.decoded = true"#.into(),
            actions: vec![serde_json::json!({
                "type": "republish",
                "topic": "alerts/${s}",
                "qos": 1
            })],
            enable: true,
            description: String::new(),
        })
        .unwrap();

    // Build binary Protobuf payload: sensor="boiler-1", temp=72.5
    let mut pb_bytes = Vec::new();
    write_proto_varint((1 << 3) | 2, &mut pb_bytes);
    write_proto_varint(8, &mut pb_bytes);
    pb_bytes.extend_from_slice(b"boiler-1");
    write_proto_varint((2 << 3) | 1, &mut pb_bytes);
    pb_bytes.extend_from_slice(&72.5f64.to_le_bytes());

    // Transform binary payload -> JSON, then evaluate SQL rule!
    let transformed = match engine.transforms.transform(TransformMessage {
        topic: "bin/pb/1".into(),
        payload: pb_bytes,
        qos: 1,
        retain: false,
        client_id: "c1".into(),
        username: None,
        user_properties: vec![],
        content_type: None,
    }) {
        TransformOutcome::Transformed(m) => m,
        other => panic!("expected Transformed, got {:?}", other),
    };

    engine.evaluate(&RuleEvent {
        topic: transformed.topic,
        payload: transformed.payload,
        qos: transformed.qos,
        retain: transformed.retain,
        client_id: transformed.client_id,
        username: transformed.username,
    });

    let cmds = captured.lock().unwrap();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].topic, "alerts/boiler-1");
    let out_json: Value = serde_json::from_slice(&cmds[0].payload).unwrap();
    assert_eq!(out_json["s"], "boiler-1");
    assert_eq!(out_json["t"], 72.5);
}
