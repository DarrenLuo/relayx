//! Pure-Rust MongoDB Sink (`emqx_bridge_mongodb`) powered by official `mongodb` (`rustls-tls` + `ring`).
//!
//! Converts MQTT JSON/UTF-8/binary payloads into BSON `Document`s with optional MQTT metadata
//! (`_mqtt_topic`, `_mqtt_client_id`, `_mqtt_qos`, `_mqtt_retain`, `_mqtt_timestamp_ms`, `_mqtt_msg_id`),
//! batches writes via `Collection::insert_many`, and implements live `{ ping: 1 }` health probes.

use crate::types::BridgeError;
use serde::{Deserialize, Serialize};
use std::fmt;

#[cfg(feature = "db")]
use {
    crate::auth_tls::install_rustls_ring_provider,
    crate::types::{BridgeHealth, BridgeMessage, Connector, Sink},
    async_trait::async_trait,
    mongodb::bson::{self, doc, spec::BinarySubtype, Binary, Bson, Document},
    mongodb::options::ClientOptions,
    mongodb::Client,
    serde_json::Value,
    std::time::Duration,
    tokio::sync::RwLock,
};

fn default_true() -> bool {
    true
}

fn default_timeout_ms() -> u64 {
    5_000
}

/// Configuration for `MongoSink`.
#[derive(Clone, Serialize, Deserialize)]
pub struct MongoSinkConfig {
    /// MongoDB connection URI (`mongodb://...` or `mongodb+srv://...`).
    pub uri: String,
    /// Target MongoDB database name.
    pub database: String,
    /// Target MongoDB collection name.
    pub collection: String,
    /// Attach `_mqtt_*` metadata fields alongside payload fields (defaults to `true`).
    #[serde(default = "default_true")]
    pub include_metadata: bool,
    /// Connection establishment and server selection timeout in milliseconds (defaults to `5000`).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Enforce ordered `insert_many` execution (defaults to `false` for higher batch throughput).
    #[serde(default)]
    pub ordered: bool,
}

impl fmt::Debug for MongoSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MongoSinkConfig")
            .field("uri", &redact_mongo_uri(&self.uri))
            .field("database", &self.database)
            .field("collection", &self.collection)
            .field("include_metadata", &self.include_metadata)
            .field("ordered", &self.ordered)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

impl MongoSinkConfig {
    /// Validate required MongoDB configuration parameters.
    pub fn validate(&self) -> Result<(), BridgeError> {
        let uri = self.uri.trim();
        if !(uri.starts_with("mongodb://") || uri.starts_with("mongodb+srv://")) {
            return Err(BridgeError::Config(
                "MongoDB uri must start with mongodb:// or mongodb+srv://".into(),
            ));
        }
        if self.database.trim().is_empty() {
            return Err(BridgeError::Config(
                "MongoDB database cannot be empty".into(),
            ));
        }
        if self.collection.trim().is_empty() {
            return Err(BridgeError::Config(
                "MongoDB collection cannot be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Redact embedded credentials (`mongodb://user:pass@host`) for safe diagnostic logging.
pub fn redact_mongo_uri(uri: &str) -> String {
    let Some((scheme, rest)) = uri.split_once("://") else {
        return "[REDACTED]".into();
    };
    match rest.split_once('@') {
        Some((_, host_part)) => format!("{scheme}://***:***@{host_part}"),
        None => uri.to_string(),
    }
}

#[cfg(feature = "db")]
/// Convert a [`BridgeMessage`] into a MongoDB BSON `Document`.
///
/// JSON object payloads are unpacked as top-level document fields; non-object JSON values are
/// stored under `"payload"`; valid UTF-8 text is stored as a BSON string; arbitrary binary bytes
/// are stored as BSON `Binary` (`Generic` subtype).
pub fn message_to_bson_doc(msg: &BridgeMessage, include_metadata: bool) -> Document {
    let mut doc = match serde_json::from_slice::<Value>(&msg.payload) {
        Ok(Value::Object(map)) => match bson::to_document(&Value::Object(map)) {
            Ok(d) => d,
            Err(_) => doc! { "payload": msg.payload_utf8_lossy() },
        },
        Ok(other) => {
            let bson_val =
                bson::to_bson(&other).unwrap_or_else(|_| Bson::String(msg.payload_utf8_lossy()));
            doc! { "payload": bson_val }
        }
        Err(_) => match std::str::from_utf8(&msg.payload) {
            Ok(text) => doc! { "payload": text },
            Err(_) => doc! {
                "payload": Bson::Binary(Binary {
                    subtype: BinarySubtype::Generic,
                    bytes: msg.payload.clone(),
                })
            },
        },
    };

    if include_metadata {
        doc.insert("_mqtt_msg_id", msg.id.as_str());
        doc.insert("_mqtt_topic", msg.topic.as_str());
        doc.insert("_mqtt_qos", i32::from(msg.qos));
        doc.insert("_mqtt_retain", msg.retain);
        doc.insert("_mqtt_client_id", msg.client_id.as_str());
        doc.insert("_mqtt_timestamp_ms", msg.timestamp_ms as i64);
        if let Some(ref user) = msg.username {
            doc.insert("_mqtt_username", user.as_str());
        }
    }
    doc
}

#[cfg(feature = "db")]
/// Pure-Rust MongoDB egress sink backed by official [`mongodb::Client`].
pub struct MongoSink {
    name: String,
    config: MongoSinkConfig,
    client: RwLock<Option<Client>>,
}

#[cfg(feature = "db")]
impl MongoSink {
    /// Validate configuration and construct a `MongoSink` (connects lazily on first send/probe).
    pub fn new(name: impl Into<String>, config: MongoSinkConfig) -> Result<Self, BridgeError> {
        config.validate()?;
        install_rustls_ring_provider();
        Ok(Self {
            name: name.into(),
            config,
            client: RwLock::new(None),
        })
    }

    /// Borrow the underlying [`MongoSinkConfig`].
    pub fn config(&self) -> &MongoSinkConfig {
        &self.config
    }

    async fn get_or_connect_client(&self) -> Result<Client, BridgeError> {
        if let Some(c) = self.client.read().await.as_ref() {
            return Ok(c.clone());
        }
        let mut opts = ClientOptions::parse(self.config.uri.trim())
            .await
            .map_err(|e| BridgeError::Config(format!("invalid MongoDB URI: {e}")))?;
        let timeout = Duration::from_millis(self.config.timeout_ms.max(250));
        opts.connect_timeout = Some(timeout);
        opts.server_selection_timeout = Some(timeout);
        if opts.app_name.is_none() {
            opts.app_name = Some("relayx-bridges".into());
        }
        let built = Client::with_options(opts)
            .map_err(|e| BridgeError::Connection(format!("MongoDB client build failed: {e}")))?;
        let mut guard = self.client.write().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        *guard = Some(built.clone());
        Ok(built)
    }

    async fn ping_client(&self, client: &Client) -> Result<(), BridgeError> {
        let timeout = Duration::from_millis(self.config.timeout_ms.max(250));
        let db = client.database(self.config.database.trim());
        tokio::time::timeout(timeout, db.run_command(doc! { "ping": 1 }))
            .await
            .map_err(|_| BridgeError::Timeout)?
            .map_err(|e| BridgeError::Connection(format!("MongoDB ping failed: {e}")))?;
        Ok(())
    }
}

#[cfg(feature = "db")]
#[async_trait]
impl Connector for MongoSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn connector_type(&self) -> &'static str {
        "mongodb"
    }

    async fn connect(&self) -> Result<(), BridgeError> {
        let client = self.get_or_connect_client().await?;
        self.ping_client(&client).await
    }

    async fn disconnect(&self) -> Result<(), BridgeError> {
        *self.client.write().await = None;
        Ok(())
    }

    async fn health_check(&self) -> BridgeHealth {
        match self.connect().await {
            Ok(()) => BridgeHealth::Connected,
            Err(e) => BridgeHealth::Disconnected {
                reason: e.to_string(),
            },
        }
    }
}

#[cfg(feature = "db")]
#[async_trait]
impl Sink for MongoSink {
    async fn send_batch(&self, batch: &[BridgeMessage]) -> Result<(), BridgeError> {
        if batch.is_empty() {
            return Ok(());
        }
        let client = self.get_or_connect_client().await?;
        let docs: Vec<Document> = batch
            .iter()
            .map(|m| message_to_bson_doc(m, self.config.include_metadata))
            .collect();
        let coll = client
            .database(self.config.database.trim())
            .collection::<Document>(self.config.collection.trim());
        let timeout = Duration::from_millis(self.config.timeout_ms.max(250));
        tokio::time::timeout(timeout, coll.insert_many(docs).ordered(self.config.ordered))
            .await
            .map_err(|_| BridgeError::Timeout)?
            .map_err(|e| BridgeError::Protocol(format!("MongoDB insert_many failed: {e}")))?;
        Ok(())
    }
}
