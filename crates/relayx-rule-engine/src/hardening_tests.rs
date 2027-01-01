use super::*;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;

fn event(payload: Value) -> RuleEvent {
    RuleEvent {
        topic: "source".into(),
        payload: serde_json::to_vec(&payload).unwrap(),
        qos: 1,
        retain: false,
        client_id: "sensor".into(),
        username: None,
    }
}

fn rule(actions: Vec<Value>) -> StoredRule {
    StoredRule {
        id: "test".into(),
        name: "test".into(),
        sql: r#"SELECT * FROM "source""#.into(),
        actions,
        enable: true,
        description: String::new(),
    }
}

fn validation(schema: Value) -> ValidationRule {
    ValidationRule {
        name: "test".into(),
        topics: vec!["source".into()],
        enable: true,
        description: String::new(),
        checks: vec![ValidationCheck::InlineJsonSchema { schema }],
        strategy: ValidationStrategy::AllPass,
        failure_action: ValidationFailureAction::Drop,
    }
}

#[test]
fn foreach_budget_counts_rejected_and_nested_elements() {
    let mut elements = vec![0; 50_000];
    elements[49_999] = 1;
    elements.push(2);
    let rows = RuleEngine::test_sql(
        r#"FOREACH payload AS x DO x INCASE x > 0 FROM "source""#,
        &event(json!(elements)),
    )
    .unwrap();
    assert_eq!(rows, [json!({"x":1})]);
    let values = json!([{"v": vec![0; 25_000]}, {"v": vec![0; 24_998]}, {"v":[1]}]);
    let sql = r#"FOREACH payload AS g DO FOREACH g.v AS x DO x INCASE x > 0 FROM "source""#;
    assert!(RuleEngine::test_sql(sql, &event(values))
        .unwrap()
        .is_empty());
}

#[test]
fn inner_foreach_overlays_only_its_own_fields_and_keeps_outer_alias() {
    let data = event(json!([{"name":"outer","hidden":42,"values":[{"name":"inner","qos":2}]}]));
    let rows = RuleEngine::test_sql(
        r#"FOREACH payload AS g DO FOREACH g.values AS s
        DO g.name AS outer_name, s.name AS inner_name, item.name AS active_name,
        name AS bare, hidden AS missing, qos AS base_qos
        INCASE item.name = s.name FROM "source""#,
        &data,
    )
    .unwrap();
    assert_eq!(
        rows,
        [
            json!({"outer_name":"outer","inner_name":"inner","active_name":"inner","bare":"inner","missing":null,"base_qos":1})
        ]
    );
    let rows = RuleEngine::test_sql(
        r#"FOREACH payload AS g DO FOREACH g.values AS s DO * FROM "source""#,
        &data,
    )
    .unwrap();
    assert_eq!(rows[0]["qos"], 2);
    assert_eq!(rows[0]["name"], "inner");
    assert!(rows[0].get("hidden").is_none());
}

#[test]
fn regex_admission_visits_schema_nodes_only() {
    let manager = SchemaValidationManager::new();
    for schema in [
        json!({"properties":{"field":{"pattern":"("}}}),
        json!({"$defs":{"child":{"items":{"pattern":"a".repeat(2049)}}}}),
        json!({"oneOf":[{"additionalProperties":{"pattern":"(a{1000}){1000}"}}]}),
        json!({"if":true, "then":{"prefixItems":[{"pattern":"["}]}}),
        json!({"definitions":{"p":{"not":{"pattern":"(".repeat(65)+&")".repeat(65)}}}}),
    ] {
        let def = SchemaDefinition {
            name: "bad".into(),
            schema_type: SchemaType::Json,
            source: schema.to_string(),
            description: String::new(),
            created_at_ms: 0,
            updated_at_ms: 0,
        };
        assert!(manager.upsert_schema(def).is_err(), "{schema}");
        assert!(manager.upsert_validation(validation(schema)).is_err());
    }
    let valid = json!({"properties":{"pattern":{"type":"string"}},
        "$defs":{"pattern":{"type":"string"}},"const":{"pattern":"["}});
    manager.upsert_validation(validation(valid)).unwrap();
    assert_eq!(
        manager.validate("source", br#"{"pattern":"["}"#),
        ValidationOutcome::Passed
    );
    assert!(!schema::regex_is_match(
        "(a+)+$",
        &("a".repeat(100_000) + "!")
    ));
}

fn assert_bounded(errors: &[SchemaValidationError]) {
    assert!((1..=32).contains(&errors.len()));
    assert!(errors
        .iter()
        .all(|err| err.path.len() <= 256 && !err.message.contains("secret")));
    assert!(errors.iter().map(|err| err.message.len()).sum::<usize>() <= 4096);
}

#[test]
fn validation_errors_bound_paths_count_and_bytes_and_redact_values() {
    let schema = json!({"items":{"pattern":"^ok$","format":"email"}});
    let input = json!(vec!["secret".repeat(1024); 1000]);
    assert_bounded(&validate_json_schema(&schema, &input).unwrap_err());
    let manager = SchemaValidationManager::new();
    let mut check = validation(schema);
    check.checks.push(ValidationCheck::Sql {
        expression: "payload[0] IS NULL".into(),
    });
    let run = manager
        .dry_run_validation(&check, "source", &serde_json::to_vec(&input).unwrap())
        .unwrap();
    let reason = run.reason.unwrap();
    assert!(reason.len() <= 4096 && !reason.contains("secret"));
    let key = "界/".repeat(10_000);
    let errors =
        validate_json_schema(&json!({"additionalProperties":false}), &json!({key:1})).unwrap_err();
    assert_bounded(&errors);
    #[cfg(feature = "schema-binary")]
    for (schema_type, source) in [
        (
            SchemaType::Protobuf,
            r#"syntax = "proto3"; message Readings { repeated int32 values = 1; }"#,
        ),
        (
            SchemaType::Avro,
            r#"{"type":"record","name":"Readings","fields":[{"name":"values","type":{"type":"array","items":"int"}}]}"#,
        ),
    ] {
        manager
            .upsert_schema(SchemaDefinition {
                name: "numbers".into(),
                schema_type,
                source: source.into(),
                description: String::new(),
                created_at_ms: 0,
                updated_at_ms: 0,
            })
            .unwrap();
        let payload = serde_json::to_vec(&json!({"values":vec!["secret"; 500]})).unwrap();
        assert_bounded(
            &manager
                .validate_with_schema("numbers", &payload, None)
                .unwrap_err(),
        );
    }
}

#[test]
fn unique_items_uses_exact_normalized_json_equality() {
    let schema = json!({"uniqueItems":true});
    for array in [
        json!([9007199254740992_u64, 9007199254740993_u64]),
        json!([9007199254740992.0, 9007199254740993_u64]),
        json!([1.0, 1.0000000000001]),
        json!((0..5000).collect::<Vec<_>>()),
    ] {
        validate_json_schema(&schema, &array).unwrap();
    }
    for array in [
        json!([1, 1.0]),
        json!([0.0, -0.0]),
        json!([{"a":[1],"b":2},{"b":2.0,"a":[1.0]}]),
    ] {
        let errors = validate_json_schema(&schema, &array).unwrap_err();
        assert!(errors[0].message.contains("duplicate"));
    }
    let errors = validate_json_schema(&json!({"uniqueItems":true,"maxItems":1}), &json!([0, 0]))
        .unwrap_err();
    assert_eq!(errors.len(), 1);
    assert!(errors[0].message.contains("maxItems"));
}

#[test]
fn lifecycle_rules_select_the_inner_message_payload() {
    let engine = RuleEngine::new(None);
    let payload = br#"{"temp":23}"#;
    for event in [
        RuleEvent::message_delivered("rx", None, "tx", "sensor", payload, 1, false),
        RuleEvent::message_acked("rx", None, "tx", "sensor", payload, 1, false),
        RuleEvent::message_dropped("rx", None, "sensor", payload, 1, false, "expired"),
    ] {
        let sql = format!(
            r#"SELECT payload.temp AS temp FROM "{}" WHERE payload.temp = 23"#,
            event.topic
        );
        assert_eq!(
            RuleEngine::test_sql(&sql, &event).unwrap(),
            [json!({"temp":23})]
        );
        engine
            .create_or_update_rule(StoredRule {
                sql,
                ..rule(vec![])
            })
            .unwrap();
        assert!(engine.has_matching_rule(&event.topic));
        engine.evaluate(&event);
        assert_eq!(engine.get_rule("test").unwrap().metrics.passed, 1);
    }
}

#[test]
fn topic_predicates_follow_mqtt_filters_and_publication() {
    let engine = RuleEngine::new(None);
    let transforms = &engine.transforms;
    let schemas = &engine.schemas;
    let mut rule = rule(vec![]);
    rule.sql = r#"SELECT * FROM "exact", "a/#", "+/b", "$events/+", "a/+", "a/b""#.into();
    let topics = parse_emqx_sql(&rule.sql).unwrap().from_topics;
    let mut check = validation(json!(true));
    check.topics = topics.clone();
    let transform = MessageTransformRule {
        name: "test".into(),
        enable: true,
        description: String::new(),
        topics,
        operations: vec![TransformOperation::SetRetain { retain: true }],
        failure_action: TransformFailureAction::Drop,
        log_failure: false,
    };
    engine.create_or_update_rule(rule.clone()).unwrap();
    transforms.upsert_rule(transform).unwrap();
    schemas.upsert_validation(check).unwrap();
    for (topic, expected) in [
        ("exact", true),
        ("a", true),
        ("a/b", true),
        ("/b", true),
        ("other", false),
        ("$SYS/b", false),
        (EVENT_CLIENT_CONNECTED, true),
    ] {
        assert_eq!(engine.has_matching_rule(topic), expected, "{topic}");
        assert_eq!(
            transforms.has_matching_transform(topic),
            expected,
            "{topic}"
        );
        assert_eq!(schemas.has_matching_validation(topic), expected, "{topic}");
    }
    engine.evaluate(&RuleEvent {
        topic: "a/b".into(),
        ..event(json!({}))
    });
    assert_eq!(engine.get_rule("test").unwrap().metrics.matched, 1);
    rule.enable = false;
    engine.create_or_update_rule(rule).unwrap();
    transforms.set_enabled("test", false).unwrap();
    schemas.set_validation_enabled("test", false).unwrap();
    assert!(!engine.has_matching_rule("exact"));
    assert!(!transforms.has_matching_transform("a"));
    assert!(!schemas.has_matching_validation("a/b"));
    assert!(
        engine.delete_rule("test")
            && transforms.delete_rule("test")
            && schemas.delete_validation("test")
    );
}

#[test]
fn callback_can_delete_its_own_rule_without_holding_a_map_guard() {
    let engine = RuleEngine::new(None);
    engine
        .create_or_update_rule(rule(vec![json!({"type":"republish","topic":"next"})]))
        .unwrap();
    let weak = Arc::downgrade(&engine);
    engine.set_republish_callback(Arc::new(move |_| {
        assert!(weak.upgrade().unwrap().delete_rule("test"));
    }));
    engine.evaluate(&event(json!({})));
    assert!(!engine.has_matching_rule("source"));
}

#[tokio::test]
async fn saturated_actions_fail_synchronously() {
    let engine = RuleEngine::new(None);
    let provider = engine.register_ai_provider(serde_json::from_value(json!({
        "name":"local", "model":"model", "user_prompt_template":"${payload}", "endpoint":"http://127.0.0.1"
    })).unwrap()).unwrap();
    engine
        .create_or_update_rule(rule(vec![
            json!({"type":"webhook","url":"http://127.0.0.1/${payload}"}),
            json!({"type":"ai_completion","provider":"local"}),
        ]))
        .unwrap();
    let sem = engine.async_action_sem.clone();
    let _permits = sem
        .try_acquire_many(sem.available_permits() as u32)
        .unwrap();
    engine.evaluate(&event(json!("value")));
    let metrics = engine.get_rule("test").unwrap().metrics;
    assert_eq!((metrics.actions_failed, metrics.actions_success), (2, 0));
    assert_eq!(provider.metrics().requests, 0);
}

#[test]
fn webhook_admission_only_accepts_fixed_http_authorities() {
    let engine = RuleEngine::new(None);
    for url in [
        "",
        "ftp://host",
        "http:///path",
        "http://bad\nhost",
        "${scheme}://host",
        "http://${host}/x",
        "http://user:${pw}@host/x",
        "https://host:${port}/x",
        "https://host/${unclosed",
    ] {
        assert!(
            engine
                .create_or_update_rule(rule(vec![json!({"type":"webhook","url":url})]))
                .is_err(),
            "{url:?}"
        );
    }
    engine
        .create_or_update_rule(rule(vec![
            json!({"type":"webhook","url":"http://10.0.0.1:9000/v1/${payload}"}),
        ]))
        .unwrap();
}

#[tokio::test]
async fn webhook_escapes_path_and_query_and_stops_at_redirects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let engine = RuleEngine::new(None);
    let url = format!("http://{addr}/base/${{payload.a}}/${{payload.b}}/${{payload.c}}?q=${{payload.a}}&p=${{payload.b}}&r=${{payload.c}}");
    engine
        .create_or_update_rule(rule(vec![json!({"type":"webhook","url":url})]))
        .unwrap();
    let data = event(json!({"a":"@attacker.com/?#","b":".","c":".."}));
    for (attempt, status) in ["204 No Content", "307 Temporary Redirect"]
        .into_iter()
        .enumerate()
    {
        engine.evaluate(&data);
        let (sock, _) = timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut stream = BufReader::new(sock);
        let mut first = String::new();
        stream.read_line(&mut first).await.unwrap();
        assert_eq!(first.trim(), "POST /base/%40attacker.com%2F%3F%23/%252E/%252E%252E?q=%40attacker.com%2F%3F%23&p=%2E&r=%2E%2E HTTP/1.1");
        let response = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\nLocation: http://{addr}/redirect\r\n\r\n");
        stream
            .get_mut()
            .write_all(response.as_bytes())
            .await
            .unwrap();
        timeout(Duration::from_secs(3), async {
            loop {
                let metrics = engine.get_rule("test").unwrap().metrics;
                if metrics.actions_success + metrics.actions_failed == attempt as u64 + 1 {
                    assert_eq!(
                        (metrics.actions_success, metrics.actions_failed),
                        (1, attempt as u64)
                    );
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

#[test]
fn metadata_only_transforms_reuse_binary_payload_and_requery_after_rewrite() {
    let transforms = MessageTransformManager::new();
    let mut rule = MessageTransformRule {
        name: "rewrite".into(),
        enable: true,
        description: String::new(),
        topics: vec!["source".into()],
        operations: vec![TransformOperation::RewriteTopic {
            template: "v2/${topic}".into(),
        }],
        failure_action: TransformFailureAction::Drop,
        log_failure: false,
    };
    transforms.upsert_rule(rule.clone()).unwrap();
    rule.name = "obsolete".into();
    rule.operations = vec![TransformOperation::DecodeJson];
    transforms.upsert_rule(rule.clone()).unwrap();
    rule.name = "destination".into();
    rule.topics = vec!["v2/#".into(), "v2/source".into()];
    rule.operations = vec![
        TransformOperation::SetContentType {
            content_type: "binary".into(),
        },
        TransformOperation::SetUserProperty {
            key: "publisher".into(),
            value: "${clientid}/${username}/${qos}/${retain}/${content_type}".into(),
        },
    ];
    transforms.upsert_rule(rule).unwrap();
    let message = TransformMessage {
        topic: "source".into(),
        payload: vec![0xff; 1024 * 1024],
        qos: 1,
        retain: false,
        client_id: "client".into(),
        username: Some("user".into()),
        content_type: None,
        user_properties: vec![],
    };
    let original = message.payload.as_ptr();
    let TransformOutcome::Transformed(output) = transforms.transform(message) else {
        panic!("expected transformed metadata")
    };
    assert_eq!(original, output.payload.as_ptr());
    assert_eq!(output.topic, "v2/source");
    assert_eq!(output.user_properties[0].1, "client/user/1/false/binary");
    assert_eq!(
        transforms.get_rule("destination").unwrap().metrics.matched,
        1
    );
    assert_eq!(transforms.get_rule("obsolete").unwrap().metrics.matched, 0);
}

#[test]
fn ignored_failure_rolls_back_rewrite_and_nested_field_templates_see_dirty_json() {
    let transforms = MessageTransformManager::new();
    let mut rule = MessageTransformRule {
        name: "ignore".into(),
        enable: true,
        description: String::new(),
        topics: vec!["source".into()],
        operations: vec![
            TransformOperation::RewriteTopic {
                template: "temporary".into(),
            },
            TransformOperation::SetPayload {
                template: "broken".into(),
            },
            TransformOperation::DecodeJson,
        ],
        failure_action: TransformFailureAction::Ignore,
        log_failure: false,
    };
    transforms.upsert_rule(rule.clone()).unwrap();
    rule.name = "fields".into();
    rule.operations = vec![
        TransformOperation::SetJsonField {
            path: "name".into(),
            value: json!("${clientid}"),
        },
        TransformOperation::SetJsonField {
            path: "details".into(),
            value: json!({"tags":["${topic}","${payload.name}",1]}),
        },
        TransformOperation::EncodeJson,
    ];
    rule.failure_action = TransformFailureAction::Disconnect;
    transforms.upsert_rule(rule).unwrap();
    let message = TransformMessage {
        topic: "source".into(),
        payload: b"{}".to_vec(),
        qos: 1,
        retain: false,
        client_id: "client".into(),
        username: None,
        content_type: None,
        user_properties: vec![],
    };
    let schemas = SchemaValidationManager::new();
    let TransformOutcome::Transformed(output) = transforms.apply_with_schemas(message, &schemas)
    else {
        panic!("expected field transform")
    };
    assert_eq!(output.topic, "source");
    let doc: Value = serde_json::from_slice(&output.payload).unwrap();
    assert_eq!(
        doc,
        json!({"name":"client","details":{"tags":["source","client",1]}})
    );
}
