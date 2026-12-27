//! Pure-Rust Apache IoTDB REST v2 (`/rest/v2/insertTablet`) Time-Series Sink.

use super::{build_http_client, validate_http_endpoint};
use crate::template::render_message_template;
use crate::types::{
    read_http_error_body, BridgeError, BridgeHealth, BridgeMessage, Connector, Sink,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;

const MAX_RESP_BYTES: usize = 256 * 1024;

fn default_timeout_ms() -> u64 {
    10_000
}

fn default_iotdb_device() -> String {
    "root.relayx.${clientid}".into()
}

/// Configuration for [`IoTdbSink`] (Apache IoTDB REST API v2 tablet writer).
#[derive(Clone, Serialize, Deserialize)]
pub struct IoTdbSinkConfig {
    /// IoTDB REST v2 endpoint (e.g. `http://127.0.0.1:18080`).
    pub endpoint: String,
    /// Target timeseries device path template (e.g. `root.sg.${clientid}`).
    #[serde(default = "default_iotdb_device")]
    pub device: String,
    /// Measurement column names extracted from each JSON message payload.
    pub measurements: Vec<String>,
    /// IoTDB data types corresponding 1:1 to `measurements` (`BOOLEAN`, `INT32`, `INT64`, `FLOAT`, `DOUBLE`, `TEXT`).
    pub data_types: Vec<String>,
    /// Whether the target device uses aligned timeseries.
    #[serde(default)]
    pub is_aligned: bool,
    /// HTTP Basic Auth username.
    #[serde(default)]
    pub username: Option<String>,
    /// HTTP Basic Auth password.
    #[serde(default)]
    pub password: Option<String>,
    /// HTTP request timeout in milliseconds (defaults to `10000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl fmt::Debug for IoTdbSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoTdbSinkConfig")
            .field("endpoint", &self.endpoint)
            .field("device", &self.device)
            .field("measurements", &self.measurements)
            .field("data_types", &self.data_types)
            .field("is_aligned", &self.is_aligned)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Pure-Rust Apache IoTDB REST v2 (`/rest/v2/insertTablet`) Sink.
pub struct IoTdbSink {
    name: String,
    endpoint: String,
    config: IoTdbSinkConfig,
    client: reqwest::Client,
}

impl IoTdbSink {
    /// Validate configuration and build an [`IoTdbSink`].
    pub fn new(name: impl Into<String>, config: IoTdbSinkConfig) -> Result<Self, BridgeError> {
        let endpoint = validate_http_endpoint(&config.endpoint, "IoTDB")?;
        if config.device.trim().is_empty() {
            return Err(BridgeError::Config("IoTDB device cannot be empty".into()));
        }
        if config.measurements.is_empty() || config.measurements.len() != config.data_types.len() {
            return Err(BridgeError::Config(
                "IoTDB measurements and data_types must be non-empty and equal length".into(),
            ));
        }
        let client = build_http_client(config.timeout_ms)?;
        Ok(Self {
            name: name.into(),
            endpoint,
            config,
            client,
        })
    }

    /// Group a batch by rendered IoTDB device path and encode REST v2 `insertTablet` JSON bodies.
    pub fn encode_tablets(&self, batch: &[BridgeMessage]) -> Vec<Value> {
        let mut grouped: BTreeMap<String, Vec<&BridgeMessage>> = BTreeMap::new();
        for msg in batch {
            let dev = render_message_template(&self.config.device, msg);
            grouped.entry(dev).or_default().push(msg);
        }
        let mut tablets = Vec::with_capacity(grouped.len());
        for (device, msgs) in grouped {
            let timestamps: Vec<u64> = msgs.iter().map(|m| m.timestamp_ms).collect();
            let parsed_payloads: Vec<Value> = msgs.iter().map(|m| m.payload_json()).collect();
            let mut columns: Vec<Vec<Value>> =
                vec![Vec::with_capacity(msgs.len()); self.config.measurements.len()];
            for (row_idx, payload) in parsed_payloads.iter().enumerate() {
                for (col_idx, meas) in self.config.measurements.iter().enumerate() {
                    let val = payload.get(meas).cloned().unwrap_or_else(|| {
                        if meas == "payload" {
                            Value::String(msgs[row_idx].payload_utf8_lossy())
                        } else {
                            Value::Null
                        }
                    });
                    columns[col_idx].push(val);
                }
            }
            tablets.push(json!({
                "device": device,
                "isAligned": self.config.is_aligned,
                "timestamps": timestamps,
                "measurements": self.config.measurements,
                "dataTypes": self.config.data_types,
                "values": columns,
            }));
        }
        tablets
    }
}

#[async_trait]
impl Connector for IoTdbSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "iotdb"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        let url = format!("{}/ping", self.endpoint);
        let mut req = self.client.get(&url);
        if let Some(ref u) = self.config.username {
            req = req.basic_auth(u, self.config.password.as_deref());
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => BridgeHealth::Connected,
            Ok(resp) => BridgeHealth::Disconnected {
                reason: format!("IoTDB ping returned HTTP {}", resp.status()),
            },
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[async_trait]
impl Sink for IoTdbSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let url = format!("{}/rest/v2/insertTablet", self.endpoint);
        for tablet in self.encode_tablets(batch) {
            let mut req = self.client.post(&url).json(&tablet);
            if let Some(ref u) = self.config.username {
                req = req.basic_auth(u, self.config.password.as_deref());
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
            let bytes = relayx_common::http::read_bounded_body(resp, MAX_RESP_BYTES)
                .await
                .map_err(|e| BridgeError::Protocol(format!("IoTDB response read failed: {e}")))?;
            if let Ok(parsed) = serde_json::from_slice::<Value>(&bytes) {
                if let Some(code) = parsed.get("code").and_then(Value::as_i64) {
                    if code != 200 {
                        let msg = parsed
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("insertTablet error");
                        return Err(BridgeError::Protocol(format!(
                            "IoTDB insertTablet failed (code {code}): {msg}"
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}
