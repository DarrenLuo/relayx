//! Pure-Rust AWS Cloud Sinks powered by SigV4 (`ring::hmac` + `sha2`) & `reqwest`:
//! - **AWS Kinesis Data Streams** (`PutRecords` / `DescribeStreamSummary`, [`KinesisSink`])
//! - **AWS DynamoDB** (`PutItem` / `BatchWriteItem` / `DescribeTable`, [`DynamoDbSink`])

use super::{build_http_client, sigv4_sign_api_request, SigV4ApiRequest};
use crate::template::MessageRenderCtx;
use crate::types::{
    now_ms, read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

// BatchWriteItem can return the full request as UnprocessedItems.
const MAX_AWS_RESP_BYTES: usize = 16 * 1024 * 1024;
const MAX_PARTIAL_RETRIES: u32 = 3;

async fn retry_partial(operation: &str, attempt: u32, count: usize) -> Result<(), BridgeError> {
    if attempt >= MAX_PARTIAL_RETRIES {
        return Err(BridgeError::Protocol(format!(
            "{operation} still has {count} failed record(s) after {attempt} retries"
        )));
    }
    tokio::time::sleep(Duration::from_millis(50 << attempt)).await;
    Ok(())
}

fn parse_response(bytes: &[u8], target: &str) -> Result<Value, BridgeError> {
    let response: Value = serde_json::from_slice(bytes)
        .map_err(|e| BridgeError::Protocol(format!("{target} invalid JSON response: {e}")))?;
    if !response.is_object() {
        return Err(BridgeError::Protocol(format!(
            "{target} expected a JSON object"
        )));
    }
    Ok(response)
}
const KINESIS_MAX_BATCH: usize = 500;
const KINESIS_MAX_RECORD_BYTES: usize = 1024 * 1024;
const KINESIS_MAX_BATCH_BYTES: usize = 5 * 1024 * 1024;

struct KinesisRecord {
    position: (usize, String),
    json: String,
}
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
    // Preserve completed positions if the worker retries an exhausted batch.
    accepted: tokio::sync::Mutex<HashSet<(usize, String)>>,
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
            accepted: tokio::sync::Mutex::default(),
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
        parse_response(&bytes, target)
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

impl KinesisSink {
    fn record(&self, msg: &BridgeMessage) -> Result<String, BridgeError> {
        let rendered = MessageRenderCtx::new(msg).render(&self.config.partition_key_template);
        let pk = if rendered.trim().is_empty() {
            &msg.topic
        } else {
            &rendered
        };
        if msg.payload.len() + pk.len() > KINESIS_MAX_RECORD_BYTES {
            return Err(BridgeError::Serialization(
                "Kinesis record exceeds 1 MiB".into(),
            ));
        }
        Ok(json!({"Data":BASE64.encode(&msg.payload),"PartitionKey":pk}).to_string())
    }

    async fn put_records(
        &self,
        prefix: &str,
        records: &[KinesisRecord],
    ) -> Result<Vec<bool>, BridgeError> {
        let mut body = String::from(prefix);
        for (i, record) in records.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            body.push_str(&record.json);
        }
        body.push_str("]}");
        let resp = self
            .send_signed_rpc("Kinesis_20131202.PutRecords", body.as_bytes())
            .await?;
        let failed = match resp.get("FailedRecordCount") {
            None => 0,
            Some(value) => value.as_u64().ok_or_else(|| {
                BridgeError::Protocol("Kinesis PutRecords invalid FailedRecordCount".into())
            })?,
        };
        let results = resp["Records"]
            .as_array()
            .filter(|r| r.len() == records.len() && r.iter().all(Value::is_object))
            .ok_or_else(|| {
                BridgeError::Protocol("Kinesis PutRecords invalid Records array".into())
            })?;
        let accepted: Vec<bool> = results.iter().map(|r| r["ErrorCode"].is_null()).collect();
        if accepted.iter().filter(|ok| !**ok).count() as u64 != failed {
            return Err(BridgeError::Protocol(
                "Kinesis FailedRecordCount and ErrorCode count disagree".into(),
            ));
        }
        Ok(accepted)
    }

    async fn send_chunk(
        &self,
        prefix: &str,
        pending: &mut Vec<KinesisRecord>,
        accepted: &mut HashSet<(usize, String)>,
    ) -> Result<(), BridgeError> {
        let mut attempt = 0;
        while !pending.is_empty() {
            let outcomes = self.put_records(prefix, pending).await?;
            let mut failed = Vec::new();
            for (record, ok) in pending.drain(..).zip(outcomes) {
                if ok {
                    accepted.insert(record.position);
                } else {
                    failed.push(record);
                }
            }
            *pending = failed;
            if !pending.is_empty() {
                retry_partial("Kinesis PutRecords", attempt, pending.len()).await?;
                attempt += 1;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Sink for KinesisSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut accepted = self.accepted.lock().await;
        accepted.retain(|(i, id)| batch.get(*i).is_some_and(|m| m.id == *id));
        let prefix = format!(
            r#"{{"StreamName":{},"Records":["#,
            json!(self.config.stream_name.trim())
        );
        let empty_size = prefix.len() + 2;
        let mut size = empty_size;
        let mut pending = Vec::new();
        for (i, msg) in batch.iter().enumerate() {
            let position = (i, msg.id.clone());
            if accepted.contains(&position) {
                continue;
            }
            let json = self.record(msg)?;
            if empty_size + json.len() > KINESIS_MAX_BATCH_BYTES {
                return Err(BridgeError::Serialization(
                    "Kinesis record exceeds 5 MiB request limit".into(),
                ));
            }
            if pending.len() == KINESIS_MAX_BATCH
                || size + usize::from(!pending.is_empty()) + json.len() > KINESIS_MAX_BATCH_BYTES
            {
                self.send_chunk(&prefix, &mut pending, &mut accepted)
                    .await?;
                size = empty_size;
            }
            size += usize::from(!pending.is_empty()) + json.len();
            pending.push(KinesisRecord { position, json });
        }
        self.send_chunk(&prefix, &mut pending, &mut accepted)
            .await?;
        accepted.clear();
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
        if config.sort_key_attr.as_ref() == Some(&config.partition_key_attr) {
            return Err(BridgeError::Config(
                "DynamoDB sort and partition key attributes must differ".into(),
            ));
        }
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
        item.insert("topic".into(), json!({ "S": msg.topic }));
        item.insert(
            "timestamp_ms".into(),
            json!({ "N": msg.timestamp_ms.to_string() }),
        );
        if !msg.client_id.is_empty() {
            item.insert("client_id".into(), json!({ "S": msg.client_id }));
        }
        let ctx = MessageRenderCtx::new(msg);
        match ctx.payload() {
            Value::Object(map) => {
                for (k, v) in map {
                    item.entry(k.clone())
                        .or_insert_with(|| json_to_dynamodb_attr(v));
                }
            }
            other => {
                item.insert("payload".into(), json_to_dynamodb_attr(other));
            }
        }
        // Keys have precedence over metadata and payload fields.
        let pk_val = ctx.render(&self.config.partition_key_template);
        item.insert(
            self.config.partition_key_attr.clone(),
            json!({ "S": pk_val }),
        );
        if let Some(ref sk_attr) = self.config.sort_key_attr {
            let tpl = self
                .config
                .sort_key_template
                .as_deref()
                .unwrap_or("${timestamp}");
            item.insert(sk_attr.clone(), json!({ "S": ctx.render(tpl) }));
        }
        Value::Object(item)
    }

    async fn write_items(&self, mut writes: Vec<Value>) -> Result<(), BridgeError> {
        let table = self.config.table_name.trim();
        let mut attempt = 0;
        while !writes.is_empty() {
            let body = json!({"RequestItems": { (table): writes }}).to_string();
            let resp = self
                .send_signed_rpc("DynamoDB_20120810.BatchWriteItem", body.as_bytes())
                .await?;
            let Some(unprocessed) = resp.get("UnprocessedItems") else {
                return Ok(());
            };
            let tables = unprocessed
                .as_object()
                .ok_or_else(|| BridgeError::Protocol("DynamoDB invalid UnprocessedItems".into()))?;
            let Some((name, items)) = tables.iter().next() else {
                return Ok(());
            };
            let table_arn =
                name.starts_with("arn:") && name.rsplit_once('/').is_some_and(|(_, t)| t == table);
            if tables.len() != 1 || (name != table && !table_arn) {
                return Err(BridgeError::Protocol("DynamoDB unexpected table".into()));
            }
            // Only PutRequest is submitted. DynamoDB may normalize attribute
            // values (notably numbers), so retry its representation directly.
            let items = items
                .as_array()
                .filter(|items| {
                    !items.is_empty()
                        && items.len() <= writes.len()
                        && items.iter().all(|item| {
                            item["PutRequest"]["Item"].is_object()
                                && item.get("DeleteRequest").is_none()
                        })
                })
                .ok_or_else(|| {
                    BridgeError::Protocol("DynamoDB invalid unprocessed writes".into())
                })?;
            writes.clone_from(items);
            retry_partial("DynamoDB BatchWriteItem", attempt, writes.len()).await?;
            attempt += 1;
        }
        Ok(())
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
        parse_response(&bytes, target)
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
        if self.config.write_mode == DynamoDbWriteMode::PutItem {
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

        let mut keys = HashSet::new();
        let mut writes = Vec::new();
        for msg in batch {
            let item = self.build_item(msg);
            let pk = &item[&self.config.partition_key_attr]["S"];
            let sk = self
                .config
                .sort_key_attr
                .as_ref()
                .map(|attr| &item[attr]["S"]);
            let key = (pk.clone(), sk.cloned());
            if writes.len() == DYNAMO_MAX_BATCH || keys.contains(&key) {
                self.write_items(std::mem::take(&mut writes)).await?;
                keys.clear();
            }
            keys.insert(key);
            writes.push(json!({ "PutRequest": { "Item": item } }));
        }
        self.write_items(writes).await?;
        Ok(())
    }
}
