//! Phase 7B integration tests covering all 10 new Enterprise Connectors:
//! MongoDB, Apache Doris, GreptimeDB, Apache IoTDB, AWS Kinesis, AWS DynamoDB,
//! GCP Pub/Sub (OAuth2), Azure Event Hubs (SAS HMAC-SHA256), Apache Pulsar (WebSocket & HTTP),
//! and Apache RocketMQ 5.x (real `tonic`/`prost` HTTP/2 gRPC & HTTP fallback).

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
#[cfg(feature = "mq")]
use futures_util::{SinkExt, StreamExt};
use parking_lot::Mutex;
use relayx_bridges::{
    azure_sas_token, json_to_dynamodb_attr, redact_mongo_uri, ActionConfig, AzureEventHubsSink,
    AzureEventHubsSinkConfig, BridgeConfig, BridgeError, BridgeHealth, BridgeManager,
    BridgeMessage, Connector, ConnectorConfig, ConnectorKind, ConnectorStatus, DorisSink,
    DorisSinkConfig, DynamoDbSink, DynamoDbSinkConfig, DynamoDbWriteMode, GcpPubSubSink,
    GcpPubSubSinkConfig, GreptimeDbSink, GreptimeDbSinkConfig, GreptimeMode, IoTdbSink,
    IoTdbSinkConfig, KinesisSink, KinesisSinkConfig, MongoSinkConfig, OAuth2Config, PulsarMode,
    PulsarSink, PulsarSinkConfig, ResourceRegistry, RocketMqProtocol, RocketMqSink,
    RocketMqSinkConfig, Sink,
};
#[cfg(feature = "db")]
use relayx_bridges::{message_to_bson_doc, MongoSink};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
#[cfg(feature = "mq")]
use tokio_tungstenite::tungstenite::Message as WsMessage;

#[cfg(feature = "grpc")]
use {
    relayx_bridges::{
        RocketMqSendEntry, RocketMqSendRequest, RocketMqSendResponse, RocketMqStatus,
        ROCKETMQ_GRPC_SEND_PATH, ROCKETMQ_STATUS_MULTIPLE_RESULTS, ROCKETMQ_STATUS_OK,
    },
    std::convert::Infallible,
    std::future::Future,
    std::pin::Pin,
    std::task::{Context, Poll},
    tonic::body::BoxBody,
    tonic::codec::ProstCodec,
    tonic::codegen::{http as tonic_http, Service},
    tonic::server::{Grpc, NamedService, UnaryService},
    tonic::transport::server::TcpIncoming,
    tonic::transport::Server,
    tonic::{Request, Response, Status},
};

#[derive(Debug, Clone)]
struct CapturedReq {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

async fn read_http(stream: &mut TcpStream) -> Option<CapturedReq> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 128 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or_default();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    let mut headers = HashMap::new();
    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let lk = k.trim().to_ascii_lowercase();
            let lv = v.trim().to_string();
            if lk == "content-length" {
                content_len = lv.parse().unwrap_or(0);
            }
            headers.insert(lk, lv);
        }
    }
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body =
        String::from_utf8_lossy(&buf[header_end..buf.len().min(header_end + content_len)]).into();
    Some(CapturedReq {
        method,
        path,
        headers,
        body,
    })
}

async fn spawn_http_mock<F>(handler: F) -> (SocketAddr, Arc<Mutex<Vec<CapturedReq>>>)
where
    F: Fn(&CapturedReq) -> (&'static str, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_c = Arc::clone(&log);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log_i = Arc::clone(&log_c);
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let Some(req) = read_http(&mut stream).await else {
                    return;
                };
                log_i.lock().push(req.clone());
                let (status, body) = h(&req);
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, log)
}

fn sample_msg(topic: &str, client_id: &str, payload: &[u8]) -> BridgeMessage {
    let mut msg = BridgeMessage::new(topic, payload.to_vec());
    msg.client_id = client_id.into();
    msg.qos = 1;
    msg
}

async fn spawn_olap_mock() -> (String, Arc<Mutex<Vec<CapturedReq>>>) {
    let (addr, log) = spawn_http_mock(|req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/health") | ("GET", "/health") | ("GET", "/ping") => {
            ("200 OK", r#"{"status":"ok"}"#.into())
        }
        ("PUT", "/api/analytics/telemetry/_stream_load") => {
            if req.body.contains("force_fail") {
                ("200 OK", r#"{"Status":"Fail","Message":"filtered"}"#.into())
            } else {
                (
                    "200 OK",
                    r#"{"Status":"Success","NumberLoadedRows":1}"#.into(),
                )
            }
        }
        ("POST", p) if p.starts_with("/v1/influxdb/write") || p.starts_with("/v1/sql") => {
            ("204 No Content", String::new())
        }
        ("POST", "/rest/v2/insertTablet") => {
            if req.body.contains("bad_code") {
                ("200 OK", r#"{"code":305,"message":"type mismatch"}"#.into())
            } else {
                (
                    "200 OK",
                    r#"{"code":200,"message":"SUCCESS_STATUS"}"#.into(),
                )
            }
        }
        _ => ("404 Not Found", r#"{"error":"unknown"}"#.into()),
    })
    .await;
    (format!("http://{addr}"), log)
}

async fn spawn_aws_mock() -> (String, Arc<Mutex<Vec<CapturedReq>>>) {
    let (addr, log) = spawn_http_mock(|req| {
        let auth = req
            .headers
            .get("authorization")
            .map(String::as_str)
            .unwrap_or("");
        if !auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/")
            || !req.headers.contains_key("x-amz-date")
        {
            return ("403 Forbidden", r#"{"message":"bad sigv4"}"#.into());
        }
        match req
            .headers
            .get("x-amz-target")
            .map(String::as_str)
            .unwrap_or("")
        {
            "Kinesis_20131202.PutRecords" => (
                "200 OK",
                r#"{"FailedRecordCount":0,"Records":[{"ShardId":"shard-0"}]}"#.into(),
            ),
            "Kinesis_20131202.DescribeStreamSummary" => (
                "200 OK",
                r#"{"StreamDescriptionSummary":{"StreamStatus":"ACTIVE"}}"#.into(),
            ),
            "DynamoDB_20120810.PutItem" | "DynamoDB_20120810.BatchWriteItem" => {
                ("200 OK", r#"{"UnprocessedItems":{}}"#.into())
            }
            "DynamoDB_20120810.DescribeTable" => {
                ("200 OK", r#"{"Table":{"TableStatus":"ACTIVE"}}"#.into())
            }
            _ => ("400 Bad Request", r#"{"error":"unexpected target"}"#.into()),
        }
    })
    .await;
    (format!("http://{addr}"), log)
}

#[tokio::test]
async fn test_mongodb_bson_conversion_validation_and_registry_probe() {
    assert_eq!(
        redact_mongo_uri("mongodb://admin:s3cr3t@127.0.0.1:27017/iot"),
        "mongodb://***:***@127.0.0.1:27017/iot"
    );
    let cfg = MongoSinkConfig {
        uri: "mongodb://user:topsecret@127.0.0.1:27017".into(),
        database: "iot".into(),
        collection: "telemetry".into(),
        include_metadata: true,
        timeout_ms: 400,
        ordered: false,
    };
    assert!(!format!("{cfg:?}").contains("topsecret"));
    #[cfg(feature = "db")]
    let _sink = MongoSink::new("mongo-1", cfg).unwrap();

    #[cfg(feature = "db")]
    {
        let json_msg = sample_msg("sensors/s1", "dev-1", br#"{"temp":24.5,"ok":true}"#);
        let doc = message_to_bson_doc(&json_msg, true);
        assert_eq!(doc.get_f64("temp").unwrap(), 24.5);
        assert!(doc.get_bool("ok").unwrap());
        assert_eq!(doc.get_str("_mqtt_topic").unwrap(), "sensors/s1");

        let bin_doc =
            message_to_bson_doc(&sample_msg("raw/bin", "dev-2", &[0xFF, 0x00, 0xAB]), false);
        assert!(bin_doc.get_binary_generic("payload").is_ok());
        assert!(bin_doc.get("_mqtt_topic").is_none());
    }

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed.local_addr().unwrap();
    drop(closed);
    let reg = ResourceRegistry::new();
    reg.create_connector(ConnectorConfig {
        name: "mongo_conn".into(),
        kind: ConnectorKind::MongoDb,
        enabled: true,
        config: json!({
            "uri": format!("mongodb://{closed_addr}/?directConnection=true"),
            "database": "iot",
            "timeout_ms": 350
        }),
        oauth2: None,
        description: "MongoDB connector".into(),
    })
    .unwrap();
    reg.create_action(ActionConfig {
        name: "mongo_insert".into(),
        connector: "mongo_conn".into(),
        enabled: true,
        parameters: json!({ "collection": "events" }),
        topics: vec!["events/#".into()],
        description: String::new(),
    })
    .unwrap();
    assert!(matches!(
        reg.compile_action_bridge_spec("mongo_insert")
            .unwrap()
            .config,
        BridgeConfig::Mongodb(_)
    ));
    let probe = reg.probe_connector("mongo_conn").await.unwrap();
    assert!(!probe.ok);
    assert_eq!(probe.status, ConnectorStatus::Disconnected);
}

#[tokio::test]
async fn test_olap_doris_and_greptimedb_sinks_loopback() {
    let (base, log) = spawn_olap_mock().await;

    let doris = DorisSink::new(
        "doris-1",
        DorisSinkConfig {
            endpoint: base.clone(),
            database: "analytics".into(),
            table: "telemetry".into(),
            username: Some("root".into()),
            password: Some("pw".into()),
            label_prefix: "rx".into(),
            columns: vec!["topic".into(), "temp".into()],
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    doris
        .send_batch(&[sample_msg("iot/t1", "c1", br#"{"temp":21.5}"#)])
        .await
        .unwrap();
    let fail = doris
        .send_batch(&[sample_msg("iot/t1", "c1", br#"{"force_fail":true}"#)])
        .await;
    assert!(matches!(fail, Err(BridgeError::Protocol(_))));

    let gt_line = GreptimeDbSink::new(
        "gt-line",
        GreptimeDbSinkConfig {
            endpoint: base.clone(),
            database: "iot".into(),
            mode: GreptimeMode::InfluxLine,
            measurement: Some("env".into()),
            sql_template: None,
            precision: "ms".into(),
            username: None,
            password: None,
            bearer_token: Some("gt-tok".into()),
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    gt_line
        .send_batch(&[sample_msg("env/r1", "c2", br#"{"temp":22.0,"ok":true}"#)])
        .await
        .unwrap();

    let gt_sql = GreptimeDbSink::new(
        "gt-sql",
        GreptimeDbSinkConfig {
            endpoint: base,
            database: "iot".into(),
            mode: GreptimeMode::Sql,
            measurement: None,
            sql_template: Some("INSERT INTO logs VALUES ('${topic}', '${payload}')".into()),
            precision: "ms".into(),
            username: Some("u".into()),
            password: Some("p".into()),
            bearer_token: None,
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    gt_sql
        .send_batch(&[sample_msg("logs/a", "c2", b"hello")])
        .await
        .unwrap();

    let reqs = log.lock().clone();
    let doris_req = reqs
        .iter()
        .find(|r| r.path == "/api/analytics/telemetry/_stream_load")
        .unwrap();
    assert_eq!(
        doris_req.headers.get("format").map(String::as_str),
        Some("json")
    );
    assert_eq!(
        doris_req
            .headers
            .get("read_json_by_line")
            .map(String::as_str),
        Some("true")
    );
    assert!(reqs
        .iter()
        .any(|r| r.path.starts_with("/v1/influxdb/write")));
    assert!(reqs.iter().any(|r| r.path.starts_with("/v1/sql")));
}

#[tokio::test]
async fn test_olap_iotdb_and_registry_probes_loopback() {
    let (base, log) = spawn_olap_mock().await;

    let iotdb = IoTdbSink::new(
        "iotdb-1",
        IoTdbSinkConfig {
            endpoint: base.clone(),
            device: "root.sg.${clientid}".into(),
            measurements: vec!["temp".into(), "hum".into()],
            data_types: vec!["DOUBLE".into(), "INT32".into()],
            is_aligned: true,
            username: Some("root".into()),
            password: Some("root".into()),
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    iotdb
        .send_batch(&[sample_msg("s/1", "d1", br#"{"temp":25.1,"hum":60}"#)])
        .await
        .unwrap();
    let bad = iotdb
        .send_batch(&[sample_msg("s/1", "bad_code", br#"{"temp":25.1,"hum":60}"#)])
        .await;
    assert!(matches!(bad, Err(BridgeError::Protocol(_))));

    let iot_req = log
        .lock()
        .iter()
        .find(|r| r.path == "/rest/v2/insertTablet")
        .cloned()
        .unwrap();
    let tablet: Value = serde_json::from_str(&iot_req.body).unwrap();
    assert_eq!(tablet["device"], "root.sg.d1");
    assert_eq!(tablet["isAligned"], true);
    assert_eq!(tablet["values"], json!([[25.1], [60]]));

    let reg = ResourceRegistry::new();
    for (name, kind) in [
        ("c_doris", ConnectorKind::Doris),
        ("c_gt", ConnectorKind::GreptimeDb),
        ("c_iotdb", ConnectorKind::IoTdb),
    ] {
        reg.create_connector(ConnectorConfig {
            name: name.into(),
            kind,
            enabled: true,
            config: json!({ "endpoint": base }),
            oauth2: None,
            description: String::new(),
        })
        .unwrap();
        let res = reg.probe_connector(name).await.unwrap();
        assert!(res.ok, "probe failed for {name}: {}", res.message);
    }
}

#[tokio::test]
async fn test_aws_kinesis_sigv4_and_probe_loopback() {
    let (endpoint, log) = spawn_aws_mock().await;

    let kinesis = KinesisSink::new(
        "kin-1",
        KinesisSinkConfig {
            region: "us-east-1".into(),
            stream_name: "iot-stream".into(),
            endpoint: Some(endpoint.clone()),
            partition_key_template: "${clientid}".into(),
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "secret-key".into(),
            session_token: Some("sts-tok".into()),
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    kinesis
        .send_batch(&[sample_msg("dev/1/data", "dev-1", b"payload-1")])
        .await
        .unwrap();

    let kin_req = log
        .lock()
        .iter()
        .find(|r| {
            r.headers.get("x-amz-target").map(String::as_str) == Some("Kinesis_20131202.PutRecords")
        })
        .cloned()
        .unwrap();
    assert!(kin_req.headers["authorization"].contains("/us-east-1/kinesis/aws4_request"));
    assert_eq!(
        kin_req
            .headers
            .get("x-amz-security-token")
            .map(String::as_str),
        Some("sts-tok")
    );
    let body: Value = serde_json::from_str(&kin_req.body).unwrap();
    assert_eq!(body["Records"][0]["Data"], BASE64.encode(b"payload-1"));
    assert_eq!(body["Records"][0]["PartitionKey"], "dev-1");

    let reg = ResourceRegistry::new();
    reg.create_connector(ConnectorConfig {
        name: "aws_kin".into(),
        kind: ConnectorKind::Kinesis,
        enabled: true,
        config: json!({
            "region": "us-east-1",
            "stream_name": "iot-stream",
            "endpoint": endpoint,
            "access_key_id": "AKIAEXAMPLE",
            "secret_access_key": "secret-key"
        }),
        oauth2: None,
        description: String::new(),
    })
    .unwrap();
    assert!(reg.probe_connector("aws_kin").await.unwrap().ok);
}

#[tokio::test]
async fn test_aws_dynamodb_sigv4_and_probe_loopback() {
    let attr = json_to_dynamodb_attr(&json!({"n": 42, "ok": true, "tags": ["a"], "empty": null}));
    assert_eq!(attr["M"]["n"]["N"], "42");
    assert_eq!(attr["M"]["ok"]["BOOL"], true);
    assert_eq!(attr["M"]["tags"]["L"][0]["S"], "a");
    assert_eq!(attr["M"]["empty"]["NULL"], true);

    let (endpoint, log) = spawn_aws_mock().await;
    let ddb = DynamoDbSink::new(
        "ddb-1",
        DynamoDbSinkConfig {
            region: "us-east-1".into(),
            table_name: "iot_items".into(),
            endpoint: Some(endpoint.clone()),
            partition_key_attr: "pk".into(),
            partition_key_template: "${topic}".into(),
            sort_key_attr: Some("sk".into()),
            sort_key_template: Some("${clientid}".into()),
            write_mode: DynamoDbWriteMode::BatchWriteItem,
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "secret-key".into(),
            session_token: None,
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    ddb.send_batch(&[
        sample_msg("t/1", "c1", br#"{"temp":19}"#),
        sample_msg("t/2", "c2", br#"{"temp":20}"#),
    ])
    .await
    .unwrap();

    let ddb_req = log
        .lock()
        .iter()
        .find(|r| {
            r.headers.get("x-amz-target").map(String::as_str)
                == Some("DynamoDB_20120810.BatchWriteItem")
        })
        .cloned()
        .unwrap();
    assert!(ddb_req.headers["authorization"].contains("/us-east-1/dynamodb/aws4_request"));
    let body: Value = serde_json::from_str(&ddb_req.body).unwrap();
    assert_eq!(
        body["RequestItems"]["iot_items"].as_array().unwrap().len(),
        2
    );

    let reg = ResourceRegistry::new();
    reg.create_connector(ConnectorConfig {
        name: "aws_ddb".into(),
        kind: ConnectorKind::DynamoDb,
        enabled: true,
        config: json!({
            "region": "us-east-1",
            "table_name": "iot_items",
            "endpoint": endpoint,
            "access_key_id": "AKIAEXAMPLE",
            "secret_access_key": "secret-key"
        }),
        oauth2: None,
        description: String::new(),
    })
    .unwrap();
    assert!(reg.probe_connector("aws_ddb").await.unwrap().ok);
}

#[test]
fn azure_sas_token_encodes_resource_and_expiry() {
    let sas = azure_sas_token(
        "https://ns.servicebus.windows.net/hub1",
        "RootManageSharedAccessKey",
        "my-secret-key",
        1_900_000_000,
    );
    assert!(sas.starts_with(
        "SharedAccessSignature sr=https%3A%2F%2Fns.servicebus.windows.net%2Fhub1&sig="
    ));
    assert!(sas.contains("&se=1900000000&skn=RootManageSharedAccessKey"));
}

#[tokio::test]
async fn test_gcp_pubsub_oauth2_and_azure_event_hubs_sas_loopback() {
    let (addr, log) = spawn_http_mock(|req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/oauth/token") => (
            "200 OK",
            r#"{"access_token":"gcp-tok-1","token_type":"Bearer","expires_in":3600}"#.into(),
        ),
        ("POST", "/v1/projects/demo-proj/topics/telemetry:publish")
        | ("GET", "/v1/projects/demo-proj/topics/telemetry") => {
            if req.headers.get("authorization").map(String::as_str) == Some("Bearer gcp-tok-1") {
                ("200 OK", r#"{"messageIds":["1001"]}"#.into())
            } else {
                ("401 Unauthorized", r#"{"error":"unauthorized"}"#.into())
            }
        }
        ("POST", "/hub1/messages") | ("GET", "/hub1") => {
            let auth = req
                .headers
                .get("authorization")
                .map(String::as_str)
                .unwrap_or("");
            if auth.starts_with("SharedAccessSignature sr=") && auth.contains("&skn=SendPolicy") {
                ("201 Created", String::new())
            } else {
                ("401 Unauthorized", r#"{"error":"bad sas"}"#.into())
            }
        }
        _ => ("404 Not Found", String::new()),
    })
    .await;
    let base = format!("http://{addr}");

    let gcp = GcpPubSubSink::new(
        "gcp-1",
        GcpPubSubSinkConfig {
            endpoint: base.clone(),
            project_id: "demo-proj".into(),
            topic: "telemetry".into(),
            ordering_key_template: Some("${clientid}".into()),
            attributes: vec![("env".into(), "prod".into())],
            oauth2: Some(OAuth2Config {
                token_url: format!("{base}/oauth/token"),
                client_id: "gcp-cid".into(),
                client_secret: "gcp-sec".into(),
                scopes: vec!["https://www.googleapis.com/auth/pubsub".into()],
                audience: None,
                refresh_margin_secs: 60,
                timeout_ms: 3_000,
                use_basic_auth: false,
                extra_params: Vec::new(),
            }),
            bearer_token: None,
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    gcp.send_batch(&[sample_msg("devices/d1", "d1", b"hello-gcp")])
        .await
        .unwrap();
    assert_eq!(gcp.health_check().await, BridgeHealth::Connected);

    let azure = AzureEventHubsSink::new(
        "az-1",
        AzureEventHubsSinkConfig {
            endpoint: base,
            event_hub: "hub1".into(),
            sas_key_name: Some("SendPolicy".into()),
            sas_key: Some("azure-sas-secret".into()),
            sas_ttl_secs: 3_600,
            oauth2: None,
            bearer_token: None,
            partition_key_template: Some("${clientid}".into()),
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    azure
        .send_batch(&[
            sample_msg("devices/d2", "d2", b"hello-azure"),
            sample_msg("devices/d2", "d2", &[0x00, 0xff, 0xfe, 0x80]),
        ])
        .await
        .unwrap();
    assert_eq!(azure.health_check().await, BridgeHealth::Connected);

    let reqs = log.lock().clone();
    let pub_req = reqs
        .iter()
        .find(|r| r.path == "/v1/projects/demo-proj/topics/telemetry:publish")
        .unwrap();
    let pub_json: Value = serde_json::from_str(&pub_req.body).unwrap();
    assert_eq!(pub_json["messages"][0]["data"], BASE64.encode(b"hello-gcp"));
    let az_req = reqs.iter().find(|r| r.path == "/hub1/messages").unwrap();
    let az_json: Value = serde_json::from_str(&az_req.body).unwrap();
    assert_eq!(az_json[0]["Body"], "hello-azure");
    assert!(az_json[0].get("IsBodyBase64").is_none());
    assert_eq!(az_json[1]["IsBodyBase64"], true);
    assert_eq!(az_json[1]["Body"], BASE64.encode([0x00, 0xff, 0xfe, 0x80]));
    assert_eq!(az_json[0]["BrokerProperties"]["PartitionKey"], "d2");
}

fn pubsub_sink(addr: SocketAddr) -> GcpPubSubSink {
    let config = serde_json::from_value(json!({
        "endpoint": format!("http://{addr}"),
        "project_id": "demo",
        "topic": "events",
        "ordering_key_template": "${clientid}"
    }))
    .unwrap();
    GcpPubSubSink::new("pubsub", config).unwrap()
}

async fn pubsub_fails_second_request() -> (GcpPubSubSink, Arc<Mutex<Vec<CapturedReq>>>) {
    let attempts = std::sync::atomic::AtomicUsize::new(0);
    let (addr, log) = spawn_http_mock(move |_| {
        if attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
            ("503 Service Unavailable", "retry".into())
        } else {
            ("200 OK", "{}".into())
        }
    })
    .await;
    (pubsub_sink(addr), log)
}

#[tokio::test]
async fn pubsub_partitions_keys_in_order_and_retries_only_unpublished_groups() {
    let (sink, log) = pubsub_fails_second_request().await;
    let batch = ["a", "b", "", "b", "a", "  "]
        .into_iter()
        .enumerate()
        .map(|(i, key)| sample_msg(&i.to_string(), key, b"data"))
        .collect::<Vec<_>>();
    assert!(matches!(
        sink.send_batch(&batch).await,
        Err(BridgeError::Http { status: 503, .. })
    ));
    sink.send_batch(&batch).await.unwrap();
    let requests = log.lock();
    assert_eq!(requests.len(), 4);
    for (req, (key, topics)) in requests.iter().zip([
        (Some("a"), ["0", "4"]),
        (Some("b"), ["1", "3"]),
        (Some("b"), ["1", "3"]),
        (None, ["2", "5"]),
    ]) {
        assert_eq!(req.path, "/v1/projects/demo/topics/events:publish");
        let body: Value = serde_json::from_str(&req.body).unwrap();
        let messages = body["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 2);
        for (msg, topic) in messages.iter().zip(topics) {
            assert_eq!(msg.get("orderingKey"), key.map(Value::from).as_ref());
            assert_eq!(msg["attributes"]["mqtt_topic"], topic);
        }
    }
}

#[tokio::test]
async fn pubsub_limits_count_and_encoded_request_bytes() {
    let (sink, log) = pubsub_fails_second_request().await;
    let batch = vec![sample_msg("t", "a", b"x"); 1001];
    assert!(matches!(
        sink.send_batch(&batch).await,
        Err(BridgeError::Http { status: 503, .. })
    ));
    sink.send_batch(&batch).await.unwrap();
    let large = BridgeMessage::new("t", vec![0u8; 4 * 1024 * 1024]);
    sink.send_batch(&[large.clone(), large]).await.unwrap();
    let oversized = BridgeMessage::new("t", vec![0u8; 8 * 1024 * 1024]);
    assert!(matches!(
        sink.send_batch(&[oversized]).await,
        Err(BridgeError::Serialization(_))
    ));
    let requests = log.lock();
    assert_eq!(requests.len(), 5);
    for (req, count) in requests.iter().zip([1000, 1, 1, 1, 1]) {
        assert!(req.body.len() <= 10 * 1024 * 1024);
        let body: Value = serde_json::from_str(&req.body).unwrap();
        assert_eq!(body["messages"].as_array().unwrap().len(), count);
    }
}

#[cfg(feature = "grpc")]
struct UnaryFn<F>(F);

#[cfg(feature = "grpc")]
impl<Req, Resp, F, Fut> UnaryService<Req> for UnaryFn<F>
where
    F: Fn(Request<Req>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<Response<Resp>, Status>> + Send + 'static,
{
    type Response = Resp;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Resp>, Status>> + Send>>;

    fn call(&mut self, req: Request<Req>) -> Self::Future {
        Box::pin((self.0)(req))
    }
}

#[cfg(feature = "grpc")]
type ReceivedRocketMq = Arc<Mutex<Vec<(Option<String>, RocketMqSendRequest)>>>;

#[cfg(feature = "grpc")]
#[derive(Clone)]
struct MockRocketMqGrpc {
    received: ReceivedRocketMq,
}

#[cfg(feature = "grpc")]
impl NamedService for MockRocketMqGrpc {
    const NAME: &'static str = "apache.rocketmq.v2.MessagingService";
}

#[cfg(feature = "grpc")]
impl Service<tonic_http::Request<BoxBody>> for MockRocketMqGrpc {
    type Response = tonic_http::Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: tonic_http::Request<BoxBody>) -> Self::Future {
        let received = Arc::clone(&self.received);
        let path = req.uri().path().to_string();
        Box::pin(async move {
            let mut grpc =
                Grpc::new(ProstCodec::<RocketMqSendResponse, RocketMqSendRequest>::default());
            let resp = if path == ROCKETMQ_GRPC_SEND_PATH {
                grpc.unary(
                    UnaryFn(move |r: Request<RocketMqSendRequest>| {
                        let rec = Arc::clone(&received);
                        async move {
                            let cid = r
                                .metadata()
                                .get("x-mq-client-id")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string);
                            let inner = r.into_inner();
                            let partial = inner.messages.len() == 2;
                            let entries = (0..inner.messages.len())
                                .map(|i| RocketMqSendEntry {
                                    status: Some(RocketMqStatus {
                                        code: if partial && i == 0 {
                                            50_000
                                        } else {
                                            ROCKETMQ_STATUS_OK
                                        },
                                        message: if partial && i == 0 { "busy" } else { "OK" }
                                            .into(),
                                    }),
                                    message_id: format!("rmq-{i}"),
                                    transaction_id: String::new(),
                                    offset: i as i64,
                                })
                                .collect();
                            rec.lock().push((cid, inner));
                            Ok(Response::new(RocketMqSendResponse {
                                status: Some(RocketMqStatus {
                                    code: if partial {
                                        ROCKETMQ_STATUS_MULTIPLE_RESULTS
                                    } else {
                                        ROCKETMQ_STATUS_OK
                                    },
                                    message: if partial { "MULTIPLE_RESULTS" } else { "OK" }.into(),
                                }),
                                entries,
                            }))
                        }
                    }),
                    req,
                )
                .await
            } else {
                Status::unimplemented(path).into_http()
            };
            Ok(resp)
        })
    }
}

#[cfg(feature = "mq")]
#[tokio::test]
async fn test_pulsar_websocket_loopback() {
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_frames = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let ws_frames_c = Arc::clone(&ws_frames);
    tokio::spawn(async move {
        if let Ok((stream, _)) = ws_listener.accept().await {
            let mut captured_path = String::new();
            let ws_stream = tokio_tungstenite::accept_hdr_async(
                stream,
                |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                 resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    captured_path = req.uri().path().to_string();
                    assert_eq!(
                        req.headers().get("authorization").and_then(|v| v.to_str().ok()),
                        Some("Bearer pulsar-jwt")
                    );
                    Ok(resp)
                },
            )
            .await
            .unwrap();
            let (mut write, mut read) = ws_stream.split();
            if let Some(Ok(WsMessage::Text(txt))) = read.next().await {
                ws_frames_c.lock().push((captured_path, txt.to_string()));
                let _ = write
                    .send(WsMessage::Text(
                        r#"{"result":"ok","messageId":"1:0"}"#.into(),
                    ))
                    .await;
            }
        }
    });

    let pulsar_ws = PulsarSink::new(
        "pulsar-ws",
        PulsarSinkConfig {
            endpoint: format!("ws://{ws_addr}"),
            tenant: "public".into(),
            namespace: "default".into(),
            topic: "telemetry".into(),
            mode: PulsarMode::WebSocket,
            producer_name: Some("rx-prod".into()),
            key_template: Some("${clientid}".into()),
            oauth2: None,
            bearer_token: Some("pulsar-jwt".into()),
            tls: None,
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    pulsar_ws
        .send_batch(&[sample_msg("iot/p1", "p-dev", b"pulsar-msg")])
        .await
        .unwrap();
    let frames = ws_frames.lock().clone();
    assert_eq!(
        frames[0].0,
        "/ws/v2/producer/persistent/public/default/telemetry"
    );
    let frame_json: Value = serde_json::from_str(&frames[0].1).unwrap();
    assert_eq!(frame_json["payload"], BASE64.encode(b"pulsar-msg"));
    assert_eq!(frame_json["key"], "p-dev");
}

#[tokio::test]
async fn test_pulsar_http_loopback() {
    let (http_addr, _) = spawn_http_mock(|req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/topics/persistent/public/default/telemetry")
        | ("GET", "/admin/v2/brokers/health") => ("200 OK", r#"{"ok":true}"#.into()),
        _ => ("404 Not Found", String::new()),
    })
    .await;
    let pulsar_http = PulsarSink::new(
        "pulsar-http",
        PulsarSinkConfig {
            endpoint: format!("http://{http_addr}"),
            tenant: "public".into(),
            namespace: "default".into(),
            topic: "telemetry".into(),
            mode: PulsarMode::Http,
            producer_name: None,
            key_template: None,
            oauth2: None,
            bearer_token: Some("pulsar-jwt".into()),
            tls: None,
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    pulsar_http
        .send_batch(&[sample_msg("iot/p2", "p-dev", b"pulsar-http-msg")])
        .await
        .unwrap();
    assert_eq!(pulsar_http.health_check().await, BridgeHealth::Connected);
}

#[cfg(feature = "grpc")]
async fn rocketmq_grpc_fixture() -> (RocketMqSink, ReceivedRocketMq) {
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let grpc_received = Arc::new(Mutex::new(Vec::new()));
    let svc = MockRocketMqGrpc {
        received: Arc::clone(&grpc_received),
    };
    let incoming = TcpIncoming::from_listener(grpc_listener, true, None).unwrap();
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(svc)
            .serve_with_incoming(incoming)
            .await;
    });

    let rmq_grpc = RocketMqSink::new(
        "rmq-grpc",
        RocketMqSinkConfig {
            endpoint: format!("http://{grpc_addr}"),
            namespace: "prod".into(),
            topic: "iot_events".into(),
            tag_template: Some("telemetry".into()),
            key_template: Some("${clientid}".into()),
            protocol: RocketMqProtocol::Grpc,
            access_key: None,
            secret_key: None,
            client_id: "relayx-test-rmq".into(),
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    (rmq_grpc, grpc_received)
}

#[cfg(feature = "grpc")]
#[tokio::test]
async fn rocketmq_multiple_results_retries_only_failed_entries() {
    let (sink, received) = rocketmq_grpc_fixture().await;
    let mut batch = [
        sample_msg("t", "a", b"retry"),
        sample_msg("t", "a", b"accepted"),
    ];
    batch[1].id = batch[0].id.clone();
    let err = sink.send_batch(&batch).await.unwrap_err();
    assert!(matches!(err, BridgeError::Protocol(ref reason) if reason.contains("busy")));
    sink.send_batch(&batch).await.unwrap();
    let requests = received.lock();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].1.messages.len(), 2);
    assert_eq!(requests[1].1.messages.len(), 1);
    assert_eq!(requests[1].1.messages[0].body, b"retry");
}

#[cfg(feature = "grpc")]
#[tokio::test]
async fn test_rocketmq_grpc_loopback() {
    let (rmq_grpc, grpc_received) = rocketmq_grpc_fixture().await;
    rmq_grpc
        .send_batch(&[sample_msg("iot/r1", "r-dev", b"rocketmq-grpc-body")])
        .await
        .unwrap();
    let rec = grpc_received.lock().clone();
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].0.as_deref(), Some("relayx-test-rmq"));
    assert_eq!(rec[0].1.messages[0].body, b"rocketmq-grpc-body");
    assert_eq!(
        rec[0].1.messages[0].topic.as_ref().unwrap().name,
        "iot_events"
    );
}

#[tokio::test]
async fn test_rocketmq_http_loopback() {
    let (http_addr, http_log) =
        spawn_http_mock(|req| match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/v5/messages") | ("GET", "/health") => ("200 OK", r#"{"ok":true}"#.into()),
            _ => ("404 Not Found", String::new()),
        })
        .await;
    let http_base = format!("http://{http_addr}");
    let mgr = BridgeManager::new();
    let res = mgr.resources();
    res.create_connector(ConnectorConfig {
        name: "rmq_http_conn".into(),
        kind: ConnectorKind::RocketMq,
        enabled: true,
        config: json!({
            "endpoint": http_base,
            "protocol": "http",
            "topic": "iot_http_topic"
        }),
        oauth2: None,
        description: "RocketMQ HTTP proxy".into(),
    })
    .unwrap();
    assert!(res.probe_connector("rmq_http_conn").await.unwrap().ok);
    let act = res
        .create_action(ActionConfig {
            name: "rmq_push".into(),
            connector: "rmq_http_conn".into(),
            enabled: true,
            parameters: json!({}),
            topics: vec!["rmq/#".into()],
            description: String::new(),
        })
        .unwrap();
    assert_eq!(act.bridge_id.as_deref(), Some("action:rmq_push"));

    let rmq_http = RocketMqSink::new(
        "rmq-http",
        RocketMqSinkConfig {
            endpoint: http_base,
            namespace: String::new(),
            topic: "iot_http_topic".into(),
            tag_template: None,
            key_template: None,
            protocol: RocketMqProtocol::Http,
            access_key: Some("ak".into()),
            secret_key: Some("sk".into()),
            client_id: "rx".into(),
            timeout_ms: 3_000,
        },
    )
    .unwrap();
    rmq_http
        .send_batch(&[sample_msg("rmq/1", "c1", b"rocketmq-http-body")])
        .await
        .unwrap();
    assert!(http_log.lock().iter().any(|r| r.path == "/v5/messages"));
}

#[cfg(feature = "mq")]
#[tokio::test]
async fn pulsar_control_frames_require_a_matching_producer_ack() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg: PulsarSinkConfig = serde_json::from_value(json!({
        "endpoint": format!("ws://{}", listener.local_addr().unwrap()), "topic": "events",
        "timeout_ms": 1500
    }))
    .unwrap();
    let sink = PulsarSink::new("ws", cfg).unwrap();
    let server = tokio::spawn(async move {
        for i in 0..4 {
            let (sock, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();
            let frame = ws.next().await.unwrap().unwrap();
            let sent: Value = serde_json::from_slice(&frame.into_data()).unwrap();
            ws.send(WsMessage::Ping(vec![1, 2].into())).await.unwrap();
            assert_eq!(
                ws.next().await.unwrap().unwrap(),
                WsMessage::Pong(vec![1, 2].into())
            );
            ws.send(WsMessage::Pong(vec![3].into())).await.unwrap();
            if i == 0 {
                ws.close(None).await.unwrap();
            } else {
                let context = if i == 1 {
                    json!("wrong")
                } else {
                    sent["context"].clone()
                };
                let ack = if i == 3 {
                    json!({"result": "OK", "context": null})
                } else {
                    json!({"result": "ok", "context": context})
                }
                .to_string();
                ws.send(WsMessage::Binary(ack.into_bytes().into()))
                    .await
                    .unwrap();
            }
        }
    });
    let msg = sample_msg("topic", "cid", b"payload");
    assert!(matches!(
        sink.send_one(&msg).await,
        Err(BridgeError::Connection(_))
    ));
    assert!(matches!(
        sink.send_one(&msg).await,
        Err(BridgeError::Protocol(_))
    ));
    sink.send_one(&msg).await.unwrap();
    sink.send_one(&msg).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn dynamo_preserves_rendered_keys_and_retries_only_unprocessed_writes() {
    let (addr, log) = spawn_http_mock(|req| {
        let body: Value = serde_json::from_str(&req.body).unwrap();
        let writes = body["RequestItems"]["table"].as_array().unwrap();
        let pending = if writes.len() == 2 {
            let mut normalized = writes[1].clone();
            normalized["PutRequest"]["Item"]["number"]["N"] = json!("1");
            json!({"arn:aws:dynamodb:us-east-1:123456789012:table/table": [normalized]})
        } else {
            json!({})
        };
        ("200 OK", json!({"UnprocessedItems":pending}).to_string())
    })
    .await;
    let mut cfg: DynamoDbSinkConfig = serde_json::from_value(json!({
        "endpoint":format!("http://{addr}"), "table_name":"table", "access_key_id":"id",
        "secret_access_key":"secret", "region":"us-east-1", "partition_key_attr":"topic",
        "partition_key_template":"${clientid}", "sort_key_attr":"payload", "sort_key_template":"${topic}"
    })).unwrap();
    let ddb = DynamoDbSink::new("table", cfg.clone()).unwrap();
    cfg.sort_key_attr = Some("topic".into());
    assert!(DynamoDbSink::new("invalid", cfg).is_err());
    let batch = [
        sample_msg("x", "a", b"first"),
        sample_msg("y", "b", br#"{"number":1.0}"#),
        sample_msg("x", "a", b"third"),
    ];
    let item = ddb.build_item(&batch[0]);
    assert_eq!(item["topic"]["S"], "a");
    assert_eq!(item["payload"]["S"], "x");
    ddb.send_batch(&batch).await.unwrap();
    let writes: Vec<_> = log
        .lock()
        .iter()
        .map(|r| serde_json::from_str::<Value>(&r.body).unwrap()["RequestItems"]["table"].clone())
        .collect();
    assert_eq!(writes.len(), 3);
    assert_eq!(writes[0].as_array().unwrap().len(), 2);
    assert_eq!(writes[1].as_array().unwrap().len(), 1);
    assert_eq!(writes[1][0]["PutRequest"]["Item"]["topic"]["S"], "b");
    assert_eq!(writes[1][0]["PutRequest"]["Item"]["number"]["N"], "1");
    assert_eq!(writes[2][0]["PutRequest"]["Item"]["topic"]["S"], "a");
}

#[tokio::test]
async fn kinesis_skips_completed_chunks_and_successful_positions() {
    let (addr, log) = spawn_http_mock(|req| {
        let body: Value = serde_json::from_str(&req.body).unwrap();
        let count = body["Records"].as_array().unwrap().len();
        let response = if count == 2 {
            json!({"FailedRecordCount":1,"Records":[{"ShardId":"a"},{"ErrorCode":"Throttled"}]})
        } else {
            json!({"Records":vec![json!({"ShardId":"a"});count]})
        };
        ("200 OK", response.to_string())
    })
    .await;
    let cfg: KinesisSinkConfig = serde_json::from_value(json!({
        "endpoint":format!("http://{addr}"),"stream_name":"stream","region":"us-east-1",
        "access_key_id":"id","secret_access_key":"secret"
    }))
    .unwrap();
    let sink = KinesisSink::new("stream", cfg).unwrap();
    let batch: Vec<_> = (0..502)
        .map(|i| sample_msg("topic", &format!("key-{i}"), b"data"))
        .collect();
    sink.send_batch(&batch).await.unwrap();
    let records: Vec<_> = log
        .lock()
        .iter()
        .map(|r| serde_json::from_str::<Value>(&r.body).unwrap()["Records"].clone())
        .collect();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].as_array().unwrap().len(), 500);
    assert_eq!(records[1].as_array().unwrap().len(), 2);
    assert_eq!(records[2], json!([records[1][1]]));
    assert_eq!(records[2][0]["PartitionKey"], "key-501");
}

#[tokio::test]
async fn malformed_success_is_not_an_aws_ack() {
    let (addr, _) = spawn_http_mock(|_| ("200 OK", "not json".into())).await;
    let cfg = json!({
        "endpoint":format!("http://{addr}"),"stream_name":"stream","table_name":"table",
        "region":"us-east-1","access_key_id":"id","secret_access_key":"secret"
    });
    let ddb = DynamoDbSink::new("table", serde_json::from_value(cfg.clone()).unwrap()).unwrap();
    let kin = KinesisSink::new("stream", serde_json::from_value(cfg).unwrap()).unwrap();
    let batch = [sample_msg("a", "a", b"data"), sample_msg("b", "b", b"data")];
    assert!(matches!(
        ddb.send_batch(&batch).await,
        Err(BridgeError::Protocol(_))
    ));
    assert!(matches!(
        kin.send_batch(&batch).await,
        Err(BridgeError::Protocol(_))
    ));
}

#[tokio::test]
async fn s3_singleton_and_retried_aggregate_put_identical_jsonl() {
    use relayx_bridges::{
        BatchAggregatorConfig, BridgeSpec, BufferConfig, S3AggregatorBridgeConfig, S3Sink,
        S3SinkConfig,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    let requests = AtomicUsize::new(0);
    let (addr, log) = spawn_http_mock(move |_| {
        // Accept the direct singleton, fail the first aggregate, then accept the retry.
        if requests.fetch_add(1, Ordering::SeqCst) == 1 {
            ("503 Service Unavailable", "retry".into())
        } else {
            ("200 OK", String::new())
        }
    })
    .await;
    let s3: S3SinkConfig = serde_json::from_value(json!({
        "endpoint":format!("http://{addr}"),"region":"us-east-1","bucket":"archive",
        "access_key_id":"id","secret_access_key":"secret-value","session_token":"token-value",
        "aggregate_batch":true
    }))
    .unwrap();
    let debug = format!("{s3:?}");
    assert!(!debug.contains("secret-value") && !debug.contains("token-value"));
    let msg = sample_msg("topic", "client", b"data");
    S3Sink::new("single", s3.clone())
        .unwrap()
        .send_one(&msg)
        .await
        .unwrap();
    let mgr = BridgeManager::new();
    mgr.create_or_update(BridgeSpec {
        id: "archive".into(),
        name: "archive".into(),
        enable: true,
        topics: vec![],
        buffer: BufferConfig {
            batch_size: 1,
            retry_backoff_ms: 5,
            ..Default::default()
        },
        circuit_breaker: Default::default(),
        config: BridgeConfig::S3Aggregator(S3AggregatorBridgeConfig {
            s3,
            aggregator: BatchAggregatorConfig {
                max_records: 1,
                ..Default::default()
            },
        }),
    })
    .unwrap();
    mgr.send_to_bridge("archive", msg.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while mgr.get("archive").unwrap().metrics.sent == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    mgr.shutdown_all();
    assert_eq!(mgr.get("archive").unwrap().metrics.retried, 1);
    let requests = log.lock();
    assert_eq!(requests.len(), 3);
    for req in requests.iter() {
        assert_eq!(req.body, format!("{}\n", msg.to_template_value()));
    }
}

fn kinesis_mock_sink(addr: SocketAddr) -> KinesisSink {
    let cfg: KinesisSinkConfig = serde_json::from_value(json!({
        "endpoint":format!("http://{addr}"),"stream_name":"stream","region":"us-east-1",
        "access_key_id":"id","secret_access_key":"secret"
    }))
    .unwrap();
    KinesisSink::new("stream", cfg).unwrap()
}

#[tokio::test]
async fn kinesis_requires_consistent_per_record_results_even_on_success() {
    let msg = sample_msg("t", "k", b"x");
    for body in [
        json!({}),
        json!({"Records":[]}),
        json!({"Records":[null]}),
        json!({"Records":[{},{}]}),
        json!({"Records":[{}],"FailedRecordCount":null}),
        json!({"Records":[{}],"FailedRecordCount":1}),
        json!({"Records":[{"ErrorCode":"error"}],"FailedRecordCount":0}),
    ] {
        let (addr, _) = spawn_http_mock(move |_| ("200 OK", body.to_string())).await;
        assert!(matches!(
            kinesis_mock_sink(addr).send_one(&msg).await,
            Err(BridgeError::Protocol(_))
        ));
    }
    let (addr, _) = spawn_http_mock(|_| {
        (
            "200 OK",
            json!({"Records":[{"ErrorCode":null}]}).to_string(),
        )
    })
    .await;
    kinesis_mock_sink(addr).send_one(&msg).await.unwrap();
}

#[tokio::test]
async fn kinesis_counts_wire_bytes_and_raw_record_bytes() {
    let (addr, log) = spawn_http_mock(|req| {
        let body: Value = serde_json::from_str(&req.body).unwrap();
        let n = body["Records"].as_array().unwrap().len();
        (
            "200 OK",
            json!({"Records":vec![json!({"ShardId":"a"});n]}).to_string(),
        )
    })
    .await;
    let sink = kinesis_mock_sink(addr);
    let mut msg = sample_msg("t", "k", &vec![1; 1024 * 1024]);
    assert!(matches!(
        sink.send_one(&msg).await,
        Err(BridgeError::Serialization(_))
    ));
    msg.payload.pop();
    sink.send_batch(&vec![msg; 4]).await.unwrap();
    let log = log.lock();
    assert_eq!(log.len(), 2);
    assert!(log.iter().all(|req| req.body.len() <= 5 * 1024 * 1024));
    assert_eq!(
        serde_json::from_str::<Value>(&log[0].body).unwrap()["Records"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[tokio::test]
async fn event_hubs_chunks_encoded_json_and_skips_already_accepted_events() {
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let (addr, log) = spawn_http_mock(move |_| {
        if calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 1 {
            ("503 Service Unavailable", "busy".into())
        } else {
            ("200 OK", "{}".into())
        }
    })
    .await;
    let sink = AzureEventHubsSink::new(
        "test",
        serde_json::from_value(json!({
            "endpoint":format!("http://{addr}"),"event_hub":"hub"
        }))
        .unwrap(),
    )
    .unwrap();
    let too_large = sample_msg("t", "k", &vec![b'"'; 524288]);
    assert!(matches!(
        sink.send_one(&too_large).await,
        Err(BridgeError::Serialization(_))
    ));
    let mut batch = vec![sample_msg("first", "k", &vec![b'"'; 300000]); 2];
    batch[1].topic = "second".into();
    assert!(matches!(
        sink.send_batch(&batch).await,
        Err(BridgeError::Http { status: 503, .. })
    ));
    sink.send_batch(&batch).await.unwrap();
    let log = log.lock();
    assert_eq!(log.len(), 3);
    assert!(log.iter().all(|req| req.body.len() <= 1024 * 1024));
    assert!(log[0].body.contains("first"));
    assert!(log[1].body.contains("second"));
    assert_eq!(log[1].body, log[2].body);
}
