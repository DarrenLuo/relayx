use super::*;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;

fn client(endpoint: String) -> Arc<ConfluentSchemaRegistryClient> {
    let config = serde_json::from_value(json!({"endpoint":endpoint,"timeout_ms":2000})).unwrap();
    Arc::new(ConfluentSchemaRegistryClient::new(config).unwrap())
}

async fn serve_one(listener: TcpListener, expected: &str, body: Value) {
    let (socket, _) = timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut stream = BufReader::new(socket);
    let mut first = String::new();
    stream.read_line(&mut first).await.unwrap();
    assert_eq!(first.trim(), format!("GET {expected} HTTP/1.1"));
    let body = body.to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .get_mut()
        .write_all(response.as_bytes())
        .await
        .unwrap();
    // Closing this listener also makes a second upstream request fail the test.
}

#[tokio::test]
async fn shared_subject_and_id_reuse_compiled_schema() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = client(format!("http://{}", listener.local_addr().unwrap()));
    let response = json!({"id":7,"schemaType":"JSON","schema":r#"{"pattern":"^data$"}"#});
    let (a, b, ()) = tokio::join!(
        client.fetch_latest_subject_version("a/b"),
        client.fetch_latest_subject_version("a/b"),
        serve_one(listener, "/subjects/a%2Fb/versions/latest", response),
    );
    assert_eq!(a.unwrap(), b.unwrap());
    let subject = client.by_subject.get("a/b").unwrap().clone();
    let wire = encode_confluent_wire_envelope(7, br#""data""#);
    for _ in 0..3 {
        assert_eq!(
            client.decode_wire_payload(&wire, None).await.unwrap(),
            (7, json!("data"))
        );
        let by_id = client.schema_by_id(7).await.unwrap();
        assert!(Arc::ptr_eq(&by_id, &subject));
    }
    assert!(client.inflight_by_subject.is_empty());
}

#[cfg(feature = "schema-binary")]
#[tokio::test]
async fn concurrent_id_misses_share_one_fetch_and_support_primitive_avro() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = client(format!("http://{}", listener.local_addr().unwrap()));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let client = client.clone();
        tasks.spawn(async move { client.schema_by_id(42).await.unwrap() });
    }
    serve_one(listener, "/schemas/ids/42", json!({"schema":r#""int""#})).await;
    let first = tasks.join_next().await.unwrap().unwrap();
    while let Some(result) = tasks.join_next().await {
        assert!(Arc::ptr_eq(&first, &result.unwrap()));
    }
    let wire = encode_confluent_wire_envelope(42, &[84]);
    assert_eq!(
        client.decode_wire_payload(&wire, None).await.unwrap(),
        (42, json!(42))
    );
    assert!(client.inflight_by_id.is_empty());
}

#[tokio::test]
async fn cancelling_fetch_wakes_waiter_for_retry() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = client(format!("http://{}", listener.local_addr().unwrap()));
    let leader_client = client.clone();
    let leader = tokio::spawn(async move { leader_client.fetch_schema_by_id(91).await });
    let (_pending, _) = timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut waiter = std::pin::pin!(client.fetch_schema_by_id(91));
    // Poll the waiter once before cancellation, independent of scheduler timing.
    tokio::select! {
        biased;
        result = &mut waiter => panic!("waiter finished before cancellation: {result:?}"),
        () = std::future::ready(()) => {}
    }
    leader.abort();
    assert!(leader.await.unwrap_err().is_cancelled());
    let (response, ()) = tokio::join!(
        timeout(Duration::from_secs(3), waiter),
        serve_one(
            listener,
            "/schemas/ids/91",
            json!({"schemaType":"JSON","schema":"true"})
        )
    );
    assert_eq!(response.unwrap().unwrap().id, 91);
    assert!(client.inflight_by_id.is_empty());
}

#[test]
fn eviction_sweeps_expired_then_removes_only_cold_batch() {
    let client = client("http://127.0.0.1".into());
    let make_entry = |id, age| {
        let record = ConfluentSchemaRecord {
            id,
            schema_type: SchemaType::Json,
            schema: "true".into(),
            subject: None,
            version: None,
        };
        Arc::new(CachedSchema {
            compiled: CompiledConfluentSchema::compile(&record).unwrap(),
            record,
            cached_at: Instant::now() - age,
            last_access: AtomicU64::new(client.access_seq.fetch_add(1, Ordering::Relaxed)),
        })
    };
    let cap = MAX_CACHED_SCHEMAS as u32;
    for id in 0..cap {
        let age = if id == 1 {
            Duration::from_secs(360)
        } else {
            Duration::ZERO
        };
        client.by_id.insert(id, make_entry(id, age));
    }
    client.insert_cached(&client.by_id, cap, &make_entry(cap, Duration::ZERO));
    assert!(!client.by_id.contains_key(&1));
    assert_eq!(client.cache_len(), MAX_CACHED_SCHEMAS);
    assert!(client.fresh(&client.by_id, &0).is_some());
    client.insert_cached(&client.by_id, cap + 1, &make_entry(cap + 1, Duration::ZERO));
    assert!(client.by_id.contains_key(&0));
    assert!(!client.by_id.contains_key(&2));
    assert!(client.by_id.contains_key(&(cap + 1)));
    assert!((MAX_CACHED_SCHEMAS / 2..MAX_CACHED_SCHEMAS).contains(&client.cache_len()));
}

#[cfg(not(feature = "schema-binary"))]
#[tokio::test]
async fn binary_schemas_are_rejected_before_decoding_or_caching() {
    use crate::schema::*;

    let manager = SchemaValidationManager::new();
    for schema_type in [SchemaType::Avro, SchemaType::Protobuf] {
        let def = serde_json::from_value(json!({
            "name": "binary", "type": schema_type, "source": "invalid"
        }))
        .unwrap();
        assert!(manager
            .upsert_schema(def)
            .unwrap_err()
            .contains("schema-binary"));
        let errors = manager
            .decode_payload_as_type("binary", schema_type, &[], None)
            .unwrap_err();
        assert!(errors[0].message.contains("schema-binary"));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(format!("http://{}", listener.local_addr().unwrap()));
        let response = json!({"schemaType":schema_type, "schema":"invalid"});
        let wire = encode_confluent_wire_envelope(42, &[]);
        let (decoded, ()) = tokio::join!(
            client.decode_wire_payload(&wire, None),
            serve_one(listener, "/schemas/ids/42", response)
        );
        assert!(
            matches!(decoded, Err(ConfluentRegistryError::Config(msg)) if msg.contains("schema-binary"))
        );
        assert_eq!(client.cache_len(), 0);
    }
    assert!(parse_proto_schema("")
        .unwrap_err()
        .contains("schema-binary"));
    assert!(parse_avro_schema("").unwrap_err().contains("schema-binary"));
    let meta = serde_json::from_value(json!({"messages":[]})).unwrap();
    for errors in [
        decode_protobuf_to_json(&meta, &[], None).unwrap_err(),
        validate_protobuf_binary(&meta, &[], None).unwrap_err(),
        decode_avro_to_json(&Value::Null, &[]).unwrap_err(),
        validate_avro_binary(&Value::Null, &[]).unwrap_err(),
    ] {
        assert!(errors[0].message.contains("schema-binary"));
    }
}
