//! Confluent Schema Registry HTTP Client & 5-Byte Magic-Byte Wire Auto-Decoder.
//!
//! Supports:
//! - `GET /schemas/ids/{id}` and `GET /subjects/{subject}/versions/latest` with TTL caching
//!   and bounded streaming response reading via [`relayx_common::http::read_bounded_body`].
//! - 5-byte Confluent wire format (`0x00` magic byte + big-endian `u32` schema ID + payload)
//!   encoding, parsing, and auto-decoding for Avro, Protobuf (including Confluent message-index
//!   array prefix), and JSON schemas.

#[cfg(feature = "schema-binary")]
use super::{
    avro::decode_avro_with_schema, decode_protobuf_to_json, parse_proto_schema,
    protobuf::decode_protobuf_by_indexes, ProtoSchemaMeta,
};
use super::{json_schema::CompiledJsonSchema, SchemaType, SchemaValidationError};
#[cfg(feature = "schema-binary")]
use apache_avro::Schema as AvroSchema;
use base64::Engine as _;
use dashmap::{mapref::entry::Entry, DashMap};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::hash::Hash;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::watch;

/// Leading magic byte of the Confluent Schema Registry wire format (`0x00`).
pub const CONFLUENT_MAGIC_BYTE: u8 = 0x00;

const MAX_PROTO_INDEX_PATH_LEN: usize = 16;
const MAX_CACHED_SCHEMAS: usize = 4_096;

/// Typed errors returned by [`ConfluentSchemaRegistryClient`] and wire helpers.
#[derive(Debug, Clone, Error)]
pub enum ConfluentRegistryError {
    /// Invalid client configuration.
    #[error("confluent registry configuration error: {0}")]
    Config(String),
    /// Invalid 5-byte Confluent wire envelope or message index prefix.
    #[error("invalid Confluent wire envelope: {0}")]
    InvalidEnvelope(String),
    /// Non-2xx HTTP status returned by the Schema Registry.
    #[error("Confluent registry HTTP error {status}: {body}")]
    Http {
        /// HTTP status code.
        status: u16,
        /// Response body excerpt.
        body: String,
    },
    /// Registry request timed out.
    #[error("Confluent registry request timed out: {0}")]
    Timeout(String),
    /// Registry response exceeded `max_response_bytes`.
    #[error("Confluent registry response exceeded size limit: {0}")]
    ResponseTooLarge(String),
    /// Underlying HTTP transport error.
    #[error("Confluent registry transport error: {0}")]
    Transport(String),
    /// Malformed JSON or schema returned by the registry.
    #[error("Confluent registry protocol error: {0}")]
    Protocol(String),
    /// Payload failed decoding or validation against the fetched schema.
    #[error("payload schema decode/validation failed: {0}")]
    Decode(String),
}

impl From<ConfluentRegistryError> for Vec<SchemaValidationError> {
    fn from(err: ConfluentRegistryError) -> Self {
        vec![SchemaValidationError {
            path: String::new(),
            message: err.to_string(),
        }]
    }
}

/// Configuration for [`ConfluentSchemaRegistryClient`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfluentRegistryConfig {
    /// Base URL of Confluent Schema Registry (e.g. `http://127.0.0.1:8081`).
    pub endpoint: String,
    /// Optional HTTP Basic authentication username.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional HTTP Basic authentication password.
    #[serde(default)]
    pub password: Option<String>,
    /// Optional HTTP Bearer token (takes precedence over Basic auth).
    #[serde(default)]
    pub bearer_token: Option<String>,
    /// Cache TTL in milliseconds (default: 5 minutes).
    #[serde(default = "default_cache_ttl_ms")]
    pub cache_ttl_ms: u64,
    /// HTTP timeout in milliseconds (default: 5 seconds).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Hard response body byte cap (default: 2 MiB).
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
}

fn default_cache_ttl_ms() -> u64 {
    300_000
}
fn default_timeout_ms() -> u64 {
    5_000
}
fn default_max_response_bytes() -> usize {
    2 * 1024 * 1024
}

/// Metadata and raw schema document returned by Confluent Schema Registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfluentSchemaRecord {
    /// Numeric Confluent schema ID.
    pub id: u32,
    /// Resolved schema language (`avro`, `protobuf`, or `json`).
    pub schema_type: SchemaType,
    /// Raw schema document text.
    pub schema: String,
    /// Optional subject name associated with the lookup.
    pub subject: Option<String>,
    /// Optional subject version number.
    pub version: Option<u32>,
}

/// Wrap raw serialized payload bytes with the 5-byte Confluent magic header (`0x00 || u32_be`).
pub fn encode_confluent_wire_envelope(schema_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(CONFLUENT_MAGIC_BYTE);
    out.extend_from_slice(&schema_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parse the 5-byte Confluent wire header, returning `(schema_id, inner_payload)`.
pub fn parse_confluent_wire_envelope(
    payload: &[u8],
) -> Result<(u32, &[u8]), ConfluentRegistryError> {
    if payload.len() < 5 {
        return Err(ConfluentRegistryError::InvalidEnvelope(format!(
            "payload length {} is shorter than 5-byte Confluent header",
            payload.len()
        )));
    }
    if payload[0] != CONFLUENT_MAGIC_BYTE {
        return Err(ConfluentRegistryError::InvalidEnvelope(format!(
            "expected magic byte 0x00, got 0x{:02X}",
            payload[0]
        )));
    }
    let schema_id = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    Ok((schema_id, &payload[5..]))
}

/// Strip the Confluent Protobuf zigzag-varint message-index prefix following the 5-byte header.
///
/// Per Confluent wire spec: a leading `0x00` byte is shorthand for `[0]` (first top-level message).
/// Otherwise, the first zigzag-varint `n` gives the number of message indices that follow.
pub fn strip_confluent_proto_message_indexes(
    mut data: &[u8],
) -> Result<(Vec<usize>, &[u8]), ConfluentRegistryError> {
    if data.is_empty() {
        return Err(ConfluentRegistryError::InvalidEnvelope(
            "missing Confluent Protobuf message-index prefix".into(),
        ));
    }
    let count = read_zigzag_varint_i32(&mut data)?;
    if count == 0 {
        return Ok((vec![0], data));
    }
    if count < 0 || (count as usize) > MAX_PROTO_INDEX_PATH_LEN {
        return Err(ConfluentRegistryError::InvalidEnvelope(format!(
            "invalid Confluent Protobuf index count {}",
            count
        )));
    }
    let mut indexes = Vec::with_capacity(count as usize);
    for _ in 0..(count as usize) {
        let idx = read_zigzag_varint_i32(&mut data)?;
        if idx < 0 {
            return Err(ConfluentRegistryError::InvalidEnvelope(format!(
                "negative Confluent Protobuf message index {}",
                idx
            )));
        }
        indexes.push(idx as usize);
    }
    Ok((indexes, data))
}

fn read_zigzag_varint_i32(src: &mut &[u8]) -> Result<i32, ConfluentRegistryError> {
    let mut val: u32 = 0;
    let mut shift = 0u32;
    loop {
        if src.is_empty() || shift >= 35 {
            return Err(ConfluentRegistryError::InvalidEnvelope(
                "truncated Confluent Protobuf index varint".into(),
            ));
        }
        let b = src[0];
        *src = &src[1..];
        if shift == 28 && b > 0x0F {
            return Err(ConfluentRegistryError::InvalidEnvelope(
                "Confluent Protobuf index varint overflow".into(),
            ));
        }
        val |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    Ok(((val >> 1) as i32) ^ -((val & 1) as i32))
}

enum CompiledConfluentSchema {
    #[cfg(feature = "schema-binary")]
    Avro(Box<AvroSchema>),
    #[cfg(feature = "schema-binary")]
    Protobuf(Box<ProtoSchemaMeta>),
    Json(Box<CompiledJsonSchema>),
}

impl CompiledConfluentSchema {
    fn compile(record: &ConfluentSchemaRecord) -> Result<Self, ConfluentRegistryError> {
        use ConfluentRegistryError::Protocol;
        #[cfg(not(feature = "schema-binary"))]
        if record.schema_type != SchemaType::Json {
            return Err(ConfluentRegistryError::Config(
                super::BINARY_DISABLED.into(),
            ));
        }
        #[cfg(feature = "schema-binary")]
        if record.schema_type == SchemaType::Protobuf {
            let meta = parse_proto_schema(&record.schema).map_err(Protocol)?;
            return Ok(Self::Protobuf(Box::new(meta)));
        }
        let root: Value = serde_json::from_str(&record.schema)
            .map_err(|e| Protocol(format!("invalid schema document: {e}")))?;
        #[cfg(feature = "schema-binary")]
        if record.schema_type == SchemaType::Avro {
            let schema = AvroSchema::parse(&root)
                .map_err(|e| Protocol(format!("invalid Avro schema: {e}")))?;
            return Ok(Self::Avro(Box::new(schema)));
        }
        Ok(Self::Json(Box::new(
            CompiledJsonSchema::new(root).map_err(Protocol)?,
        )))
    }
}

struct CachedSchema {
    record: ConfluentSchemaRecord,
    compiled: CompiledConfluentSchema,
    cached_at: Instant,
    last_access: AtomicU64,
}

type FetchResult = Result<Arc<CachedSchema>, ConfluentRegistryError>;
type Inflight<K> = DashMap<K, watch::Receiver<Option<FetchResult>>>;

struct Leader<'a, K: Eq + Hash> {
    flights: &'a Inflight<K>,
    key: K,
    sender: watch::Sender<Option<FetchResult>>,
}

impl<K: Eq + Hash> Drop for Leader<'_, K> {
    fn drop(&mut self) {
        // Remove the entry before closing the channel. A cancelled fetch wakes
        // the waiters with RecvError so they can immediately elect a new leader.
        self.flights.remove(&self.key);
    }
}

fn join_flight<K: Clone + Eq + Hash>(
    flights: &Inflight<K>,
    key: K,
) -> Result<Leader<'_, K>, watch::Receiver<Option<FetchResult>>> {
    match flights.entry(key.clone()) {
        Entry::Occupied(entry) => Err(entry.get().clone()),
        Entry::Vacant(entry) => {
            let (sender, receiver) = watch::channel(None);
            entry.insert(receiver);
            Ok(Leader {
                flights,
                key,
                sender,
            })
        }
    }
}

/// Async Confluent Schema Registry client with TTL caching and wire auto-decoding.
pub struct ConfluentSchemaRegistryClient {
    config: ConfluentRegistryConfig,
    client: reqwest::Client,
    by_id: DashMap<u32, Arc<CachedSchema>>,
    by_subject: DashMap<String, Arc<CachedSchema>>,
    inflight_by_id: Inflight<u32>,
    inflight_by_subject: Inflight<String>,
    access_seq: AtomicU64,
    cache_write: parking_lot::Mutex<()>,
}

impl ConfluentSchemaRegistryClient {
    /// Validate configuration and construct a [`ConfluentSchemaRegistryClient`].
    pub fn new(config: ConfluentRegistryConfig) -> Result<Self, ConfluentRegistryError> {
        if config.endpoint.trim().is_empty() {
            return Err(ConfluentRegistryError::Config(
                "Confluent Schema Registry endpoint cannot be empty".into(),
            ));
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(config.timeout_ms.max(200)))
            .build()
            .map_err(|e| ConfluentRegistryError::Config(e.to_string()))?;
        Ok(Self {
            config,
            client,
            by_id: DashMap::new(),
            by_subject: DashMap::new(),
            inflight_by_id: DashMap::new(),
            inflight_by_subject: DashMap::new(),
            access_seq: AtomicU64::new(0),
            cache_write: parking_lot::Mutex::new(()),
        })
    }

    /// Fetch a schema by numeric ID (`GET /schemas/ids/{id}`), serving from TTL cache when fresh.
    pub async fn fetch_schema_by_id(
        &self,
        id: u32,
    ) -> Result<ConfluentSchemaRecord, ConfluentRegistryError> {
        Ok(self.schema_by_id(id).await?.record.clone())
    }

    async fn schema_by_id(&self, id: u32) -> FetchResult {
        self.fetch_cached(&self.by_id, &self.inflight_by_id, id, async || {
            let url = format!(
                "{}/schemas/ids/{id}",
                self.config.endpoint.trim_end_matches('/')
            );
            let json = self.get_json(&url).await?;
            let record = parse_registry_response(Some(id), None, &json)?;
            if record.id != id {
                return Err(ConfluentRegistryError::Protocol(
                    "schema ID mismatch".into(),
                ));
            }
            self.cache_record(record, None)
        })
        .await
    }

    /// Fetch the latest version for `subject` (`GET /subjects/{subject}/versions/latest`).
    pub async fn fetch_latest_subject_version(
        &self,
        subject: &str,
    ) -> Result<ConfluentSchemaRecord, ConfluentRegistryError> {
        let hit = self
            .fetch_cached(
                &self.by_subject,
                &self.inflight_by_subject,
                subject.to_owned(),
                async || {
                    let url = format!(
                        "{}/subjects/{}/versions/latest",
                        self.config.endpoint.trim_end_matches('/'),
                        relayx_common::url::percent_encode_segment(subject)
                    );
                    let json = self.get_json(&url).await?;
                    let record = parse_registry_response(None, Some(subject.into()), &json)?;
                    self.cache_record(record, Some(subject))
                },
            )
            .await?;
        Ok(hit.record.clone())
    }

    fn fresh<K: Eq + Hash>(
        &self,
        cache: &DashMap<K, Arc<CachedSchema>>,
        key: &K,
    ) -> Option<Arc<CachedSchema>> {
        let hit = cache.get(key)?;
        if hit.cached_at.elapsed() >= Duration::from_millis(self.config.cache_ttl_ms) {
            return None;
        }
        hit.last_access.fetch_max(
            self.access_seq.fetch_add(1, Ordering::Relaxed),
            Ordering::Relaxed,
        );
        Some(Arc::clone(hit.value()))
    }

    async fn fetch_cached<K: Eq + Hash + Clone>(
        &self,
        cache: &DashMap<K, Arc<CachedSchema>>,
        flights: &Inflight<K>,
        key: K,
        fetch: impl AsyncFnOnce() -> FetchResult,
    ) -> FetchResult {
        loop {
            if let Some(hit) = self.fresh(cache, &key) {
                return Ok(hit);
            }
            match join_flight(flights, key.clone()) {
                Ok(leader) => {
                    // A prior leader may have completed between lookup and election.
                    let result = match self.fresh(cache, &key) {
                        Some(hit) => Ok(hit),
                        None => fetch().await,
                    };
                    leader.sender.send_replace(Some(result.clone()));
                    return result;
                }
                Err(mut receiver) => {
                    if receiver.changed().await.is_ok() {
                        return receiver.borrow().as_ref().unwrap().clone();
                    }
                }
            }
        }
    }

    fn cache_record(&self, record: ConfluentSchemaRecord, subject: Option<&str>) -> FetchResult {
        let compiled = CompiledConfluentSchema::compile(&record)?;
        let entry = Arc::new(CachedSchema {
            record,
            compiled,
            cached_at: Instant::now(),
            last_access: AtomicU64::new(self.access_seq.fetch_add(1, Ordering::Relaxed)),
        });
        let _write = self.cache_write.lock();
        self.insert_cached(&self.by_id, entry.record.id, &entry);
        if let Some(subject) = subject {
            self.insert_cached(&self.by_subject, subject.to_owned(), &entry);
        }
        Ok(entry)
    }

    fn insert_cached<K: Eq + Hash + Clone>(
        &self,
        cache: &DashMap<K, Arc<CachedSchema>>,
        key: K,
        entry: &Arc<CachedSchema>,
    ) {
        if cache.len() >= MAX_CACHED_SCHEMAS && !cache.contains_key(&key) {
            let ttl = Duration::from_millis(self.config.cache_ttl_ms);
            let mut expired = Vec::new();
            let mut candidates = Vec::new();
            for hit in cache.iter() {
                if hit.cached_at.elapsed() >= ttl {
                    expired.push(hit.key().clone());
                } else {
                    candidates.push((hit.last_access.load(Ordering::Relaxed), hit.key().clone()));
                }
            }
            // No DashMap iterator may survive into the removal phase.
            for key in expired {
                cache.remove(&key);
            }
            if candidates.len() >= MAX_CACHED_SCHEMAS {
                candidates.sort_unstable_by_key(|(seq, _)| *seq);
                for (_, key) in candidates.into_iter().take(MAX_CACHED_SCHEMAS / 16) {
                    cache.remove(&key);
                }
            }
        }
        cache.insert(key, Arc::clone(entry));
    }

    /// Decode a 5-byte Confluent wire-format payload into JSON [`Value`] using its embedded schema ID.
    pub async fn decode_wire_payload(
        &self,
        payload: &[u8],
        message_type: Option<&str>,
    ) -> Result<(u32, Value), ConfluentRegistryError> {
        let (schema_id, inner) = parse_confluent_wire_envelope(payload)?;
        let cached = self.schema_by_id(schema_id).await?;
        let decoded = decode_compiled(&cached.compiled, inner, message_type)?;
        Ok((schema_id, decoded))
    }

    /// Clear all cached schemas.
    pub fn invalidate_cache(&self) {
        let _write = self.cache_write.lock();
        self.by_id.clear();
        self.by_subject.clear();
    }

    /// Number of schema IDs currently cached in memory.
    pub fn cache_len(&self) -> usize {
        self.by_id.len()
    }

    async fn get_json(&self, url: &str) -> Result<Value, ConfluentRegistryError> {
        let mut req = self.client.get(url).header(
            "accept",
            "application/vnd.schemaregistry.v1+json, application/json",
        );
        if let Some(tok) = &self.config.bearer_token {
            req = req.header("authorization", format!("Bearer {}", tok));
        } else if let Some(user) = &self.config.username {
            let pass = self.config.password.as_deref().unwrap_or("");
            let raw = format!("{}:{}", user, pass);
            let b64 = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
            req = req.header("authorization", format!("Basic {}", b64));
        }

        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                ConfluentRegistryError::Timeout(e.to_string())
            } else {
                ConfluentRegistryError::Transport(e.to_string())
            }
        })?;
        let status = resp.status();
        let max_bytes = self.config.max_response_bytes.max(1024);
        let body = relayx_common::http::read_bounded_body(resp, max_bytes)
            .await
            .map_err(|e| match e {
                relayx_common::http::BoundedBodyError::TooLarge { .. } => {
                    ConfluentRegistryError::ResponseTooLarge(e.to_string())
                }
                relayx_common::http::BoundedBodyError::Timeout(m) => {
                    ConfluentRegistryError::Timeout(m)
                }
                relayx_common::http::BoundedBodyError::Transport(m) => {
                    ConfluentRegistryError::Transport(m)
                }
            })?;

        if !status.is_success() {
            return Err(ConfluentRegistryError::Http {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&body).into_owned(),
            });
        }

        serde_json::from_slice(&body).map_err(|e| {
            ConfluentRegistryError::Protocol(format!("invalid registry JSON response: {}", e))
        })
    }
}

fn parse_registry_response(
    fallback_id: Option<u32>,
    fallback_subject: Option<String>,
    json: &Value,
) -> Result<ConfluentSchemaRecord, ConfluentRegistryError> {
    let schema = json
        .get("schema")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ConfluentRegistryError::Protocol("registry response missing 'schema' string".into())
        })?
        .to_string();
    let id = json
        .get("id")
        .and_then(|v| v.as_u64())
        .map(|n| n as u32)
        .or(fallback_id)
        .ok_or_else(|| {
            ConfluentRegistryError::Protocol("registry response missing numeric 'id'".into())
        })?;
    let schema_type = match json
        .get("schemaType")
        .and_then(|v| v.as_str())
        .unwrap_or("AVRO")
        .to_ascii_uppercase()
        .as_str()
    {
        "PROTOBUF" => SchemaType::Protobuf,
        "JSON" => SchemaType::Json,
        _ => SchemaType::Avro,
    };
    let subject = json
        .get("subject")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or(fallback_subject);
    let version = json
        .get("version")
        .and_then(|v| v.as_u64())
        .map(|n| n as u32);
    Ok(ConfluentSchemaRecord {
        id,
        schema_type,
        schema,
        subject,
        version,
    })
}

fn decode_compiled(
    compiled: &CompiledConfluentSchema,
    inner: &[u8],
    _message_type: Option<&str>,
) -> Result<Value, ConfluentRegistryError> {
    match compiled {
        #[cfg(feature = "schema-binary")]
        CompiledConfluentSchema::Avro(schema) => {
            decode_avro_with_schema(schema, inner).map_err(join_validation_errs)
        }
        #[cfg(feature = "schema-binary")]
        CompiledConfluentSchema::Protobuf(meta) => {
            let (indexes, proto_bytes) = strip_confluent_proto_message_indexes(inner)?;
            if _message_type.is_some() {
                decode_protobuf_to_json(meta, proto_bytes, _message_type)
            } else {
                decode_protobuf_by_indexes(meta, proto_bytes, &indexes)
            }
            .map_err(join_validation_errs)
        }
        CompiledConfluentSchema::Json(schema) => {
            let instance: Value = serde_json::from_slice(inner).map_err(|e| {
                ConfluentRegistryError::Decode(format!("invalid JSON payload: {}", e))
            })?;
            schema.validate(&instance).map_err(join_validation_errs)?;
            Ok(instance)
        }
    }
}

fn join_validation_errs(errs: Vec<SchemaValidationError>) -> ConfluentRegistryError {
    ConfluentRegistryError::Decode(super::join_schema_errors(errs))
}

#[cfg(feature = "schema-binary")]
#[test]
fn protobuf_message_indexes_follow_the_descriptor_tree() {
    let record = ConfluentSchemaRecord {
        id: 1,
        schema_type: SchemaType::Protobuf,
        schema: r#"syntax = "proto3";
            package example;
            message Outer {
                message NestedA { int32 a = 1; }
                message NestedB { int32 b = 1; }
                map<string, int32> counts = 1;
            }
            message Second { int32 second = 1; }"#
            .into(),
        subject: None,
        version: None,
    };
    // Zigzag-encoded index count and path, followed by field 1 = 42.
    let meta = parse_proto_schema(&record.schema).unwrap();
    assert!(decode_protobuf_by_indexes(&meta, &[], &[]).is_err());
    let compiled = CompiledConfluentSchema::compile(&record).unwrap();
    let nested = [4, 0, 2, 8, 42];
    assert_eq!(decode_compiled(&compiled, &nested, None).unwrap()["b"], 42);
    assert_eq!(
        decode_compiled(&compiled, &[2, 2, 8, 42], None).unwrap()["second"],
        42
    );
    assert_eq!(
        decode_compiled(&compiled, &nested, Some("Second")).unwrap()["second"],
        42
    );
    for path in [&[2, 18][..], &[4, 0, 18], &[4, 0, 4]] {
        assert!(decode_compiled(&compiled, path, None).is_err(), "{path:?}");
    }
}

#[cfg(test)]
mod cache_tests;
