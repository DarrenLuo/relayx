//! Pure-Rust AWS Cloud Sinks powered by SigV4 (`ring::hmac` + `sha2`) & `reqwest`:
//! - **AWS Kinesis Data Streams** (`PutRecords` / `DescribeStreamSummary`, [`KinesisSink`])
//! - **AWS DynamoDB** (`PutItem` / `BatchWriteItem` / `DescribeTable`, [`DynamoDbSink`])

use super::{build_http_client, sigv4_sign_api_request, SigV4ApiRequest};
use crate::template::render_message_template;
use crate::types::{
    now_ms, read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fmt;

const MAX_AWS_RESP_BYTES: usize = 256 * 1024;
const KINESIS_MAX_BATCH: usize = 500;
const DYNAMO_MAX_BATCH: usize = 25;

fn default_timeout_ms() -> u64 {
    10_000
}

fn default_kinesis_pk() -> String {
    "${clientid}".into()
}

fn default_dynamo_pk_attr() -> String {
    "pk".into()
}

fn default_dynamo_pk_template() -> String {
    "${topic}".into()
}

// ============================================================================
// 1. AWS Kinesis Data Streams Sink (`PutRecords`)
// ============================================================================

/// Configuration for [`KinesisSink`].
#[derive(Clone, Serialize, Deserialize)]
pub struct KinesisSinkConfig {
    /// AWS region (e.g. `us-east-1`).
    pub region: String,
    /// Target Kinesis stream name.
    pub stream_name: String,
    /// Optional custom endpoint URL (defaults to `https://kinesis.{region}.amazonaws.com`).
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Template rendered to compute each record's `PartitionKey` (defaults to `"${clientid}"`).
    #[serde(default = "default_kinesis_pk")]
    pub partition_key_template: String,
    /// AWS access key ID.
    pub access_key_id: String,
    /// AWS secret access key.
    pub secret_access_key: String,
    /// Optional temporary STS session token.
    #[serde(default)]
    pub session_token: Option<String>,
    /// HTTP request timeout in milliseconds (defaults to `10000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl fmt::Debug for KinesisSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KinesisSinkConfig")
            .field("region", &self.region)
            .field("stream_name", &self.stream_name)
            .field("endpoint", &self.endpoint)
            .field("partition_key_template", &self.partition_key_template)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Pure-Rust AWS Kinesis Data Streams (`PutRecords`) Sink signed with AWS SigV4.
pub struct KinesisSink {
    name: String,
    endpoint: String,
    config: KinesisSinkConfig,
    client: reqwest::Client,
}

impl KinesisSink {
    /// Validate configuration and build a [`KinesisSink`].
    pub fn new(name: impl Into<String>, config: KinesisSinkConfig) -> Result<Self, BridgeError> {
        if config.region.trim().is_empty() || config.stream_name.trim().is_empty() {
            return Err(BridgeError::Config(
                "Kinesis region and stream_name cannot be empty".into(),
            ));
        }
        if config.access_key_id.trim().is_empty() || config.secret_access_key.is_empty() {
            return Err(BridgeError::Config(
                "Kinesis access_key_id and secret_access_key are required".into(),
            ));
        }
        let endpoint = config
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_string())
            .unwrap_or_else(|| format!("https://kinesis.{}.amazonaws.com", config.region.trim()));
        let client = build_http_client(config.timeout_ms)?;
        Ok(Self {
            name: name.into(),
            endpoint,
            config,
            client,
        })
    }

    async fn send_signed_rpc(&self, target: &str, body: &[u8]) -> Result<Value, BridgeError> {
        let content_type = "application/x-amz-json-1.1";
        let signed = sigv4_sign_api_request(&SigV4ApiRequest {
            method: "POST",
            endpoint: &self.endpoint,
            path: "/",
            service: "kinesis",
            region: self.config.region.trim(),
            access_key_id: self.config.access_key_id.trim(),
            secret_access_key: &self.config.secret_access_key,
            session_token: self.config.session_token.as_deref(),
            content_type,
            amz_target: target,
            payload: body,
            unix_secs: now_ms() / 1_000,
        })?;

        let mut req = self
            .client
            .post(&signed.url)
            .header("host", &signed.host)
            .header("content-type", content_type)
            .header("x-amz-target", target)
            .header("x-amz-date", &signed.amz_date)
            .header("authorization", &signed.authorization)
            .body(body.to_vec());
        if let Some(ref tok) = self.config.session_token {
            req = req.header("x-amz-security-token", tok.trim());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| BridgeError::Connection(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let err = read_http_error_body(resp).await;
            return Err(BridgeError::Http {
                status: status.as_u16(),
                body: err,
            });
        }
        let bytes = relayx_common::http::read_bounded_body(resp, MAX_AWS_RESP_BYTES)
            .await
            .map_err(|e| BridgeError::Protocol(format!("Kinesis response read failed: {e}")))?;
        Ok(serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}

#[async_trait]
impl Connector for KinesisSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "kinesis"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let body = json!({ "StreamName": self.config.stream_name.trim() }).to_string();
        match self
            .send_signed_rpc("Kinesis_20131202.DescribeStreamSummary", body.as_bytes())
            .await
        {
            Ok(_) => BridgeHealth::Connected,
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[async_trait]
impl Sink for KinesisSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        for chunk in batch.chunks(KINESIS_MAX_BATCH) {
            let records: Vec<Value> = chunk
                .iter()
                .map(|msg| {
                    let rendered =
                        render_message_template(&self.config.partition_key_template, msg);
                    let pk = if rendered.trim().is_empty() {
                        msg.topic.as_str()
                    } else {
                        rendered.as_str()
                    };
                    json!({
                        "Data": BASE64.encode(&msg.payload),
                        "PartitionKey": pk
                    })
                })
                .collect();
            let body = json!({
                "StreamName": self.config.stream_name.trim(),
                "Records": records
            })
            .to_string();
            let resp = self
                .send_signed_rpc("Kinesis_20131202.PutRecords", body.as_bytes())
                .await?;
            let failed = resp
                .get("FailedRecordCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if failed > 0 {
                return Err(BridgeError::Protocol(format!(
                    "Kinesis PutRecords reported {failed} failed record(s)"
                )));
            }
        }
        Ok(())
    }
}

// ============================================================================
// 2. AWS DynamoDB Sink (`PutItem` / `BatchWriteItem`)
// ============================================================================

/// Write API mode for [`DynamoDbSink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DynamoDbWriteMode {
    /// Batch up to 25 items per `DynamoDB_20120810.BatchWriteItem` RPC (default).
    #[default]
    BatchWriteItem,
    /// Write each item individually via `DynamoDB_20120810.PutItem`.
    PutItem,
}

/// Configuration for [`DynamoDbSink`].
#[derive(Clone, Serialize, Deserialize)]
pub struct DynamoDbSinkConfig {
    /// AWS region (e.g. `us-east-1`).
    pub region: String,
    /// Target DynamoDB table name.
    pub table_name: String,
    /// Optional custom endpoint URL (defaults to `https://dynamodb.{region}.amazonaws.com`).
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Partition key attribute name (defaults to `"pk"`).
    #[serde(default = "default_dynamo_pk_attr")]
    pub partition_key_attr: String,
    /// Template rendered into the partition key value (defaults to `"${topic}"`).
    #[serde(default = "default_dynamo_pk_template")]
    pub partition_key_template: String,
    /// Optional sort key attribute name (e.g. `"sk"` or `"ts"`).
    #[serde(default)]
    pub sort_key_attr: Option<String>,
    /// Optional template rendered into the sort key value.
    #[serde(default)]
    pub sort_key_template: Option<String>,
    /// Write mode (`batch_write_item` or `put_item`).
    #[serde(default)]
    pub write_mode: DynamoDbWriteMode,
    /// AWS access key ID.
    pub access_key_id: String,
    /// AWS secret access key.
    pub secret_access_key: String,
    /// Optional temporary STS session token.
    #[serde(default)]
    pub session_token: Option<String>,
    /// HTTP request timeout in milliseconds (defaults to `10000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl fmt::Debug for DynamoDbSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamoDbSinkConfig")
            .field("region", &self.region)
            .field("table_name", &self.table_name)
            .field("endpoint", &self.endpoint)
            .field("partition_key_attr", &self.partition_key_attr)
            .field("write_mode", &self.write_mode)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Convert any [`serde_json::Value`] into a typed DynamoDB `AttributeValue` JSON object (`S`/`N`/`BOOL`/`M`/`L`/`NULL`).
pub fn json_to_dynamodb_attr(val: &Value) -> Value {
    match val {
        Value::Null => json!({ "NULL": true }),
        Value::Bool(b) => json!({ "BOOL": b }),
        Value::Number(n) => json!({ "N": n.to_string() }),
        Value::String(s) => json!({ "S": s }),
        Value::Array(items) => {
            let encoded: Vec<Value> = items.iter().map(json_to_dynamodb_attr).collect();
            json!({ "L": encoded })
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), json_to_dynamodb_attr(v));
            }
            json!({ "M": Value::Object(out) })
        }
    }
}

/// Pure-Rust AWS DynamoDB (`PutItem` / `BatchWriteItem`) Sink signed with AWS SigV4.
pub struct DynamoDbSink {
    name: String,
    endpoint: String,
    config: DynamoDbSinkConfig,
    client: reqwest::Client,
}

impl DynamoDbSink {
    /// Validate configuration and build a [`DynamoDbSink`].
    pub fn new(name: impl Into<String>, config: DynamoDbSinkConfig) -> Result<Self, BridgeError> {
        if config.region.trim().is_empty() || config.table_name.trim().is_empty() {
            return Err(BridgeError::Config(
                "DynamoDB region and table_name cannot be empty".into(),
            ));
        }
        if config.access_key_id.trim().is_empty() || config.secret_access_key.is_empty() {
            return Err(BridgeError::Config(
                "DynamoDB access_key_id and secret_access_key are required".into(),
            ));
        }
        let endpoint = config
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_string())
            .unwrap_or_else(|| format!("https://dynamodb.{}.amazonaws.com", config.region.trim()));
        let client = build_http_client(config.timeout_ms)?;
        Ok(Self {
            name: name.into(),
            endpoint,
            config,
            client,
        })
    }

    /// Build a DynamoDB `Item` map (`attribute_name -> AttributeValue`) for `msg`.
    pub fn build_item(&self, msg: &BridgeMessage) -> Value {
        let mut item = Map::new();
        let pk_val = render_message_template(&self.config.partition_key_template, msg);
        item.insert(
            self.config.partition_key_attr.clone(),
            json!({ "S": pk_val }),
        );
        if let Some(ref sk_attr) = self.config.sort_key_attr {
            let sk_tpl = self
                .config
                .sort_key_template
                .as_deref()
                .unwrap_or("${timestamp}");
            let sk_val = render_message_template(sk_tpl, msg);
            item.insert(sk_attr.clone(), json!({ "S": sk_val }));
        }
        item.insert("topic".into(), json!({ "S": msg.topic }));
        item.insert(
            "timestamp_ms".into(),
            json!({ "N": msg.timestamp_ms.to_string() }),
        );
        if !msg.client_id.is_empty() {
            item.insert("client_id".into(), json!({ "S": msg.client_id }));
        }
        match serde_json::from_slice::<Value>(&msg.payload) {
            Ok(Value::Object(map)) => {
                for (k, v) in map {
                    item.entry(k).or_insert_with(|| json_to_dynamodb_attr(&v));
                }
            }
            Ok(other) => {
                item.insert("payload".into(), json_to_dynamodb_attr(&other));
            }
            Err(_) => {
                item.insert("payload".into(), json!({ "S": msg.payload_utf8_lossy() }));
            }
        }
        Value::Object(item)
    }

    async fn send_signed_rpc(&self, target: &str, body: &[u8]) -> Result<Value, BridgeError> {
        let content_type = "application/x-amz-json-1.0";
        let signed = sigv4_sign_api_request(&SigV4ApiRequest {
            method: "POST",
            endpoint: &self.endpoint,
            path: "/",
            service: "dynamodb",
            region: self.config.region.trim(),
            access_key_id: self.config.access_key_id.trim(),
            secret_access_key: &self.config.secret_access_key,
            session_token: self.config.session_token.as_deref(),
            content_type,
            amz_target: target,
            payload: body,
            unix_secs: now_ms() / 1_000,
        })?;
        let mut req = self
            .client
            .post(&signed.url)
            .header("host", &signed.host)
            .header("content-type", content_type)
            .header("x-amz-target", target)
            .header("x-amz-date", &signed.amz_date)
            .header("authorization", &signed.authorization)
            .body(body.to_vec());
        if let Some(ref tok) = self.config.session_token {
            req = req.header("x-amz-security-token", tok.trim());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| BridgeError::Connection(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let err = read_http_error_body(resp).await;
            return Err(BridgeError::Http {
                status: status.as_u16(),
                body: err,
            });
        }
        let bytes = relayx_common::http::read_bounded_body(resp, MAX_AWS_RESP_BYTES)
            .await
            .map_err(|e| BridgeError::Protocol(format!("DynamoDB response read failed: {e}")))?;
        Ok(serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}

#[async_trait]
impl Connector for DynamoDbSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "dynamodb"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let body = json!({ "TableName": self.config.table_name.trim() }).to_string();
        match self
            .send_signed_rpc("DynamoDB_20120810.DescribeTable", body.as_bytes())
            .await
        {
            Ok(_) => BridgeHealth::Connected,
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[async_trait]
impl Sink for DynamoDbSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        if self.config.write_mode == DynamoDbWriteMode::PutItem || batch.len() == 1 {
            for msg in batch {
                let body = json!({
                    "TableName": self.config.table_name.trim(),
                    "Item": self.build_item(msg)
                })
                .to_string();
                self.send_signed_rpc("DynamoDB_20120810.PutItem", body.as_bytes())
                    .await?;
            }
            return Ok(());
        }

        for chunk in batch.chunks(DYNAMO_MAX_BATCH) {
            let writes: Vec<Value> = chunk
                .iter()
                .map(|m| json!({ "PutRequest": { "Item": self.build_item(m) } }))
                .collect();
            let body = json!({
                "RequestItems": {
                    self.config.table_name.trim(): writes
                }
            })
            .to_string();
            let resp = self
                .send_signed_rpc("DynamoDB_20120810.BatchWriteItem", body.as_bytes())
                .await?;
            if let Some(unproc) = resp.get("UnprocessedItems").and_then(Value::as_object) {
                let remaining: usize = unproc
                    .values()
                    .filter_map(Value::as_array)
                    .map(Vec::len)
                    .sum();
                if remaining > 0 {
                    return Err(BridgeError::Protocol(format!(
                        "DynamoDB BatchWriteItem returned {remaining} unprocessed item(s)"
                    )));
                }
            }
        }
        Ok(())
    }
}
