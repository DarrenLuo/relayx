//! Phase 4 loopback tests for Confluent Schema Registry & AI Completion Provider.

use parking_lot::Mutex;
use relayx_rule_engine::{
    encode_confluent_wire_envelope, parse_confluent_wire_envelope, AiCompletionConfig,
    AiCompletionError, AiCompletionProvider, ConfluentRegistryConfig, ConfluentRegistryError,
    ConfluentSchemaRegistryClient, RuleEngine, RuleEvent, SchemaType, TransformMessage,
};
use relayx_storage::StoredRule;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn read_http_req(sock: &mut tokio::net::TcpStream) -> (String, String, String) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = headers
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
    }
    let first = headers.lines().next().unwrap_or("").to_string();
    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]).into_owned();
    (first, headers, body)
}

#[tokio::test]
async fn test_confluent_schema_registry_wire_decode_and_cache() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let avro_schema = json!({
        "type": "record",
        "name": "Sensor",
        "fields": [
            {"name": "device", "type": "string"},
            {"name": "temp", "type": "int"}
        ]
    })
    .to_string();

    let proto_schema = "syntax = \"proto3\";\nmessage Reading { string id = 1; int32 val = 2; }";
    let json_schema = json!({
        "type": "object",
        "required": ["ok"],
        "properties": { "ok": { "type": "boolean" } }
    })
    .to_string();

    let requests = if cfg!(feature = "schema-binary") {
        3
    } else {
        1
    };
    let srv = tokio::spawn(async move {
        for _ in 0..requests {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (first, _, _) = read_http_req(&mut sock).await;
            hits_srv.fetch_add(1, Ordering::SeqCst);

            let resp_body = if first.starts_with("GET /schemas/ids/42 ") {
                json!({ "id": 42, "schemaType": "AVRO", "schema": avro_schema }).to_string()
            } else if first.starts_with("GET /schemas/ids/7 ") {
                json!({ "id": 7, "schemaType": "PROTOBUF", "schema": proto_schema }).to_string()
            } else if first.starts_with("GET /subjects/telemetry-value/versions/latest ") {
                json!({
                    "id": 99,
                    "subject": "telemetry-value",
                    "version": 3,
                    "schemaType": "JSON",
                    "schema": json_schema
                })
                .to_string()
            } else {
                r#"{"error_code":40403,"message":"Schema not found"}"#.to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let client = ConfluentSchemaRegistryClient::new(ConfluentRegistryConfig {
        endpoint: format!("http://{}", addr),
        username: Some("sr-user".into()),
        password: Some("sr-pass".into()),
        bearer_token: None,
        cache_ttl_ms: 60_000,
        timeout_ms: 4_000,
        max_response_bytes: 256 * 1024,
    })
    .unwrap();

    #[cfg(feature = "schema-binary")]
    check_binary_wire_decoding(&client, &hits).await;

    // 4. Fetch latest subject version (JSON schema) -> also populates ID cache for id=99
    let rec = client
        .fetch_latest_subject_version("telemetry-value")
        .await
        .unwrap();
    assert_eq!(rec.id, 99);
    assert_eq!(rec.schema_type, SchemaType::Json);
    assert_eq!(rec.version, Some(3));
    let wire_json = encode_confluent_wire_envelope(99, br#"{"ok":true}"#);
    assert_eq!(parse_confluent_wire_envelope(&wire_json).unwrap().0, 99);
    let (_, val3) = client.decode_wire_payload(&wire_json, None).await.unwrap();
    assert_eq!(val3["ok"], true);
    assert_eq!(hits.load(Ordering::SeqCst), requests);

    // 5. Invalid magic byte rejected cleanly
    let err = client
        .decode_wire_payload(&[0x01, 0, 0, 0, 42], None)
        .await
        .unwrap_err();
    assert!(matches!(err, ConfluentRegistryError::InvalidEnvelope(_)));

    srv.await.unwrap();
}

#[cfg(feature = "schema-binary")]
async fn check_binary_wire_decoding(client: &ConfluentSchemaRegistryClient, hits: &AtomicUsize) {
    // 1. Confluent 5-byte wire Avro payload: device="s1" (zigzag len 2 -> 0x04, "s1"), temp=25 (zigzag 50 -> 0x32)
    let avro_raw = vec![0x04, b's', b'1', 0x32];
    let wire_avro = encode_confluent_wire_envelope(42, &avro_raw);
    assert_eq!(
        parse_confluent_wire_envelope(&wire_avro).unwrap(),
        (42, avro_raw.as_slice())
    );

    let (id1, val1) = client.decode_wire_payload(&wire_avro, None).await.unwrap();
    assert_eq!(id1, 42);
    assert_eq!(val1["device"], "s1");
    assert_eq!(val1["temp"], 25);

    // 2. Second Avro decode MUST hit TTL cache (still 1 HTTP request!)
    let (id1b, val1b) = client.decode_wire_payload(&wire_avro, None).await.unwrap();
    assert_eq!(id1b, 42);
    assert_eq!(val1b["temp"], 25);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. Confluent Protobuf wire payload: 5-byte header + 0x00 message-index shortcut + proto fields
    // field 1 (string "p9"): tag 0x0A, len 2, "p9"; field 2 (int32 100): tag 0x10, 0x64
    let mut proto_inner = vec![0x00]; // message index [0] = Reading
    proto_inner.extend_from_slice(&[0x0A, 0x02, b'p', b'9', 0x10, 0x64]);
    let wire_proto = encode_confluent_wire_envelope(7, &proto_inner);
    let (id2, val2) = client.decode_wire_payload(&wire_proto, None).await.unwrap();
    assert_eq!(id2, 7);
    assert_eq!(val2["id"], "p9");
    assert_eq!(val2["val"], 100);
}

async fn spawn_mock_openai_server(listener: TcpListener, requests: usize) -> Vec<Value> {
    let mut prompts = Vec::new();
    for idx in 0..requests {
        let (mut sock, _) = listener.accept().await.unwrap();
        let (_, headers, body) = read_http_req(&mut sock).await;
        assert!(headers.contains("Bearer test-api-key"));
        prompts.push(serde_json::from_str(&body).unwrap());

        let (status_line, resp_body) = if idx < 2 {
            (
                "HTTP/1.1 200 OK",
                json!({
                    "model": "gpt-4o-mini",
                    "choices": [{
                        "message": { "role": "assistant", "content": "NORMAL_STATUS" }
                    }],
                    "usage": { "prompt_tokens": 12, "completion_tokens": 3 }
                })
                .to_string(),
            )
        } else {
            (
                "HTTP/1.1 500 Internal Server Error",
                r#"{"error":"overloaded"}"#.to_string(),
            )
        };
        let resp = format!(
            "{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status_line,
            resp_body.len(),
            resp_body
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
    }
    prompts
}

fn sample_ai_config(addr: std::net::SocketAddr) -> AiCompletionConfig {
    AiCompletionConfig {
        name: "anomaly-llm".into(),
        endpoint: format!("http://{}/v1/chat/completions", addr),
        api_key: Some("test-api-key".into()),
        model: "gpt-4o-mini".into(),
        system_prompt: Some("Classify sensor readings.".into()),
        user_prompt_template: "Topic=${topic} Temp=${payload.temp}".into(),
        temperature: Some(0.1),
        max_tokens: Some(32),
        timeout_ms: 4_000,
        max_response_bytes: 64 * 1024,
        failure_threshold: 2,
        reset_timeout_ms: 30_000,
        extra_headers: vec![],
    }
}

#[tokio::test]
async fn test_ai_output_requires_callback_and_nonempty_topic() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let engine = RuleEngine::new(None);
    let provider = engine
        .register_ai_provider(sample_ai_config(listener.local_addr().unwrap()))
        .unwrap();
    let assert_rejected = |topic: &str| {
        evaluate_ai_action(&engine, Some(topic));
        let metrics = engine.get_rule("ai").unwrap().metrics;
        assert_eq!(metrics.actions_failed, 1);
        assert_eq!(metrics.actions_success, 0);
    };
    assert_rejected("ai/out");
    engine.set_republish_callback(Arc::new(|_| panic!("unexpected republish")));
    assert_rejected("${payload.destination}");
    tokio::task::yield_now().await;
    assert_eq!(provider.metrics().requests, 0);
}

#[tokio::test]
async fn test_ai_provider_only_succeeds_without_callback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let engine = RuleEngine::new(None);
    let provider = engine
        .register_ai_provider(sample_ai_config(listener.local_addr().unwrap()))
        .unwrap();
    let server = tokio::spawn(spawn_mock_openai_server(listener, 1));
    evaluate_ai_action(&engine, None);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let metrics = engine.get_rule("ai").unwrap().metrics;
            assert_eq!(metrics.actions_failed, 0);
            if metrics.actions_success == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(provider.metrics().requests, 1);
    assert_eq!(server.await.unwrap().len(), 1);
}

fn evaluate_ai_action(engine: &RuleEngine, output_topic: Option<&str>) {
    engine
        .create_or_update_rule(StoredRule {
            id: "ai".into(),
            name: "ai".into(),
            sql: r#"SELECT topic, payload FROM "sensors/#""#.into(),
            actions: vec![json!({
                "type": "aicompletion",
                "provider": "anomaly-llm",
                "output_topic": output_topic
            })],
            enable: true,
            description: String::new(),
        })
        .unwrap();
    engine.evaluate(&RuleEvent {
        topic: "sensors/pump".into(),
        payload: br#"{"temp":41,"destination":""}"#.to_vec(),
        qos: 1,
        retain: false,
        client_id: "p1".into(),
        username: None,
    });
}

#[tokio::test]
async fn test_ai_completion_provider_rule_action_and_circuit_breaker() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(spawn_mock_openai_server(listener, 4));
    let cfg = sample_ai_config(addr);

    // 1. Direct provider + transform helper
    let provider = AiCompletionProvider::new(cfg.clone()).unwrap();
    let tmsg = TransformMessage {
        topic: "sensors/boiler".into(),
        payload: br#"{"temp":78}"#.to_vec(),
        qos: 1,
        retain: false,
        client_id: "b1".into(),
        username: None,
        user_properties: vec![],
        content_type: None,
    };
    let transformed = provider
        .complete_transform_message(&tmsg, Some("ai/${topic}"))
        .await
        .unwrap();
    assert_eq!(transformed.topic, "ai/sensors/boiler");
    assert_eq!(transformed.payload, b"NORMAL_STATUS");

    // 2. Wire into RuleEngine via RuleAction::AiCompletion -> triggers republish callback
    let engine = RuleEngine::new(None);
    engine.register_ai_provider(cfg).unwrap();
    let repubs = Arc::new(Mutex::new(Vec::new()));
    let repubs_c = Arc::clone(&repubs);
    engine.set_republish_callback(Arc::new(move |cmd| {
        repubs_c.lock().push(cmd);
    }));
    engine
        .create_or_update_rule(StoredRule {
            id: "r-ai".into(),
            name: "ai-classifier".into(),
            sql: r#"SELECT topic, payload FROM "sensors/#""#.into(),
            actions: vec![json!({
                "type": "aicompletion",
                "provider": "anomaly-llm",
                "output_topic": "ai/out/${topic}",
                "qos": 1
            })],
            enable: true,
            description: "test".into(),
        })
        .unwrap();

    engine.evaluate(&RuleEvent {
        topic: "sensors/pump".into(),
        payload: br#"{"temp":41}"#.to_vec(),
        qos: 1,
        retain: false,
        client_id: "p1".into(),
        username: None,
    });

    for _ in 0..50 {
        if !repubs.lock().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(repubs.lock().len(), 1);
    assert_eq!(repubs.lock()[0].topic, "ai/out/sensors/pump");
    assert_eq!(repubs.lock()[0].payload, b"NORMAL_STATUS");

    // 3. Trip circuit breaker with 2 consecutive HTTP 500s -> 3rd call rejected locally
    let ctx = json!({"topic": "sensors/x", "payload": {"temp": 99}});
    assert!(matches!(
        provider.complete(&ctx).await,
        Err(AiCompletionError::Http { status: 500, .. })
    ));
    assert!(matches!(
        provider.complete(&ctx).await,
        Err(AiCompletionError::Http { status: 500, .. })
    ));
    assert!(matches!(
        provider.complete(&ctx).await,
        Err(AiCompletionError::CircuitOpen)
    ));
    let m = provider.metrics();
    assert_eq!(m.succeeded, 1);
    assert_eq!(m.failed, 2);
    assert_eq!(m.circuit_rejected, 1);
    assert!(m.circuit_open);

    let prompts = srv.await.unwrap();
    assert_eq!(prompts.len(), 4);
    assert_eq!(
        prompts[0]["messages"][1]["content"],
        "Topic=sensors/boiler Temp=78"
    );
    assert_eq!(
        prompts[1]["messages"][1]["content"],
        "Topic=sensors/pump Temp=41"
    );
}

#[tokio::test]
async fn test_ai_completion_half_open_single_probe_and_cancellation_safety() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (probe_entered_tx, probe_entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

    let srv = tokio::spawn(async move {
        // Request 1: fail with 500 to trip breaker (threshold=1)
        let (mut s1, _) = listener.accept().await.unwrap();
        let _ = read_http_req(&mut s1).await;
        s1.write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await
        .unwrap();

        // Request 2: slow half-open probe that gets cancelled by caller
        let (mut s2, _) = listener.accept().await.unwrap();
        let _ = read_http_req(&mut s2).await;
        let _ = probe_entered_tx.send(());
        let _ = release_rx.await;

        // Request 3: recovery probe after cancelled probe's RAII guard releases half_open_in_flight
        let (mut s3, _) = listener.accept().await.unwrap();
        let _ = read_http_req(&mut s3).await;
        let ok_body = r#"{"model":"m","choices":[{"message":{"content":"RECOVERED"}}]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ok_body.len(),
            ok_body
        );
        s3.write_all(resp.as_bytes()).await.unwrap();
    });

    let provider = Arc::new(
        AiCompletionProvider::new(AiCompletionConfig {
            name: "ho-test".into(),
            endpoint: format!("http://{}/v1/chat/completions", addr),
            api_key: None,
            model: "m".into(),
            system_prompt: None,
            user_prompt_template: "hi".into(),
            temperature: None,
            max_tokens: None,
            timeout_ms: 4_000,
            max_response_bytes: 64 * 1024,
            failure_threshold: 1,
            reset_timeout_ms: 60,
            extra_headers: vec![],
        })
        .unwrap(),
    );

    let ctx = json!({});
    assert!(provider.complete(&ctx).await.is_err());
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // Launch slow half-open probe #1
    let p_c = Arc::clone(&provider);
    let probe_task = tokio::spawn(async move { p_c.complete(&json!({})).await });
    probe_entered_rx.await.unwrap();

    // Concurrent caller #2 MUST be rejected immediately (no thundering herd!)
    assert!(matches!(
        provider.complete(&ctx).await,
        Err(AiCompletionError::CircuitOpen)
    ));

    // Abort/cancel probe #1 -> RAII guard MUST release half_open_in_flight cleanly!
    probe_task.abort();
    let _ = probe_task.await;
    let _ = release_tx.send(());

    // Subsequent probe succeeds and closes the circuit
    let ok = provider.complete(&ctx).await.unwrap();
    assert_eq!(ok.content, "RECOVERED");
    assert!(!provider.is_circuit_open());
    srv.await.unwrap();
}
