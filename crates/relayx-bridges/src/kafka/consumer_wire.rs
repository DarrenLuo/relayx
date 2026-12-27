//! Pure-Rust Kafka consumer wire codecs (`ListOffsets v1`, `Fetch v4`, `RecordBatch v2` decoder)
//! powered by [`kafka_protocol`].

use super::wire::{decode_kafka_response, encode_kafka_request};
use crate::types::BridgeError;
use bytes::Bytes;
use kafka_protocol::messages::fetch_request::{FetchPartition, FetchTopic};
use kafka_protocol::messages::list_offsets_request::{ListOffsetsPartition, ListOffsetsTopic};
use kafka_protocol::messages::{
    ApiKey, BrokerId, FetchRequest, FetchResponse, ListOffsetsRequest, ListOffsetsResponse,
    TopicName,
};
use kafka_protocol::protocol::StrBytes;
use kafka_protocol::records::RecordBatchDecoder;

const MAX_DECODED_RECORDS_PER_BATCH: usize = 65_536;

/// Decoded `ListOffsetsResponse v1` partition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaListOffsetResult {
    /// Topic name.
    pub topic: String,
    /// Partition index.
    pub partition: i32,
    /// Kafka protocol error code (`0` = success).
    pub error_code: i16,
    /// Timestamp associated with the resolved offset (`-1` if not applicable).
    pub timestamp: i64,
    /// Resolved partition offset.
    pub offset: i64,
}

/// A single Kafka record decoded from a `RecordBatch v2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaConsumedRecord {
    /// Absolute offset of this record in its partition.
    pub offset: i64,
    /// Record timestamp in Unix epoch milliseconds.
    pub timestamp_ms: i64,
    /// Optional record key bytes.
    pub key: Option<Vec<u8>>,
    /// Record value bytes.
    pub value: Vec<u8>,
    /// Decoded `(key, value)` record headers.
    pub headers: Vec<(String, Vec<u8>)>,
}

/// Decoded `FetchResponse v4` partition result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaFetchPartitionResult {
    /// Topic name.
    pub topic: String,
    /// Partition index.
    pub partition: i32,
    /// Kafka protocol error code (`0` = success).
    pub error_code: i16,
    /// Current high watermark of the partition.
    pub high_watermark: i64,
    /// Decoded records returned in this partition fetch response.
    pub records: Vec<KafkaConsumedRecord>,
}

/// Parameters for encoding a Kafka `Fetch` v4 request (API key 1).
#[derive(Debug, Clone, Copy)]
pub struct FetchRequestParams<'a> {
    /// Request correlation ID echoed by the broker.
    pub correlation_id: i32,
    /// Kafka `client_id` sent in the request header.
    pub client_id: &'a str,
    /// Maximum server-side wait time in milliseconds.
    pub max_wait_ms: i32,
    /// Minimum bytes to accumulate before returning.
    pub min_bytes: i32,
    /// Maximum bytes to return for the partition.
    pub max_bytes: i32,
    /// Target topic name.
    pub topic: &'a str,
    /// Target partition index.
    pub partition: i32,
    /// Starting offset to fetch from.
    pub fetch_offset: i64,
}

/// Encode a length-prefixed Kafka `ListOffsets` v1 request (API key 2).
pub fn encode_list_offsets_request_v1(
    correlation_id: i32,
    client_id: &str,
    topic: &str,
    partition: i32,
    timestamp: i64,
) -> Vec<u8> {
    let mut part = ListOffsetsPartition::default();
    part.partition_index = partition;
    part.timestamp = timestamp;

    let mut topic_entry = ListOffsetsTopic::default();
    topic_entry.name = TopicName(StrBytes::from_string(topic.to_string()));
    topic_entry.partitions = vec![part];

    let mut req = ListOffsetsRequest::default();
    req.replica_id = BrokerId(-1);
    req.topics = vec![topic_entry];

    encode_kafka_request(ApiKey::ListOffsets, 1, correlation_id, client_id, &req)
}

/// Decode a Kafka `ListOffsetsResponse v1` body (without leading 4-byte frame length).
pub fn decode_list_offsets_response_v1(
    payload: &[u8],
) -> Result<(i32, Vec<KafkaListOffsetResult>), BridgeError> {
    let (cid, resp): (i32, ListOffsetsResponse) =
        decode_kafka_response(payload, 1, "ListOffsetsResponse")?;
    let mut out = Vec::new();
    for topic in resp.topics {
        let name = topic.name.0.to_string();
        for part in topic.partitions {
            out.push(KafkaListOffsetResult {
                topic: name.clone(),
                partition: part.partition_index,
                error_code: part.error_code,
                timestamp: part.timestamp,
                offset: part.offset,
            });
        }
    }
    Ok((cid, out))
}

/// Encode a length-prefixed Kafka `Fetch` v4 request (API key 1).
pub fn encode_fetch_request_v4(p: &FetchRequestParams<'_>) -> Vec<u8> {
    let mut part = FetchPartition::default();
    part.partition = p.partition;
    part.fetch_offset = p.fetch_offset;
    part.partition_max_bytes = p.max_bytes;

    let mut topic_entry = FetchTopic::default();
    topic_entry.topic = TopicName(StrBytes::from_string(p.topic.to_string()));
    topic_entry.partitions = vec![part];

    let mut req = FetchRequest::default();
    req.replica_id = BrokerId(-1);
    req.max_wait_ms = p.max_wait_ms;
    req.min_bytes = p.min_bytes;
    req.max_bytes = p.max_bytes;
    req.isolation_level = 0;
    req.topics = vec![topic_entry];

    encode_kafka_request(ApiKey::Fetch, 4, p.correlation_id, p.client_id, &req)
}

/// Decode a Kafka `FetchResponse v4` body (without leading 4-byte frame length).
pub fn decode_fetch_response_v4(
    payload: &[u8],
) -> Result<(i32, Vec<KafkaFetchPartitionResult>), BridgeError> {
    let (cid, resp): (i32, FetchResponse) = decode_kafka_response(payload, 4, "FetchResponse")?;
    let mut out = Vec::new();
    for topic in resp.responses {
        let name = topic.topic.0.to_string();
        for part in topic.partitions {
            let records = match part.records {
                Some(ref raw) if !raw.is_empty() => decode_record_batch_v2(raw)?,
                _ => Vec::new(),
            };
            out.push(KafkaFetchPartitionResult {
                topic: name.clone(),
                partition: part.partition_index,
                error_code: part.error_code,
                high_watermark: part.high_watermark,
                records,
            });
        }
    }
    Ok((cid, out))
}

/// Decode one or more concatenated Kafka `RecordBatch v2` frames (uncompressed, Snappy, or Gzip).
pub fn decode_record_batch_v2(raw: &[u8]) -> Result<Vec<KafkaConsumedRecord>, BridgeError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut buf = Bytes::copy_from_slice(raw);
    let sets = RecordBatchDecoder::decode_all(&mut buf)
        .map_err(|e| BridgeError::Protocol(format!("Kafka RecordBatch decode failed: {}", e)))?;

    let mut out = Vec::new();
    for set in sets {
        if out.len().saturating_add(set.records.len()) > MAX_DECODED_RECORDS_PER_BATCH {
            return Err(BridgeError::Protocol(format!(
                "Kafka RecordBatch decoded record count exceeds limit {}",
                MAX_DECODED_RECORDS_PER_BATCH
            )));
        }
        for rec in set.records {
            let headers = rec
                .headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.map(|b| b.to_vec()).unwrap_or_default()))
                .collect();
            out.push(KafkaConsumedRecord {
                offset: rec.offset,
                timestamp_ms: rec.timestamp,
                key: rec.key.map(|k| k.to_vec()),
                value: rec.value.map(|v| v.to_vec()).unwrap_or_default(),
                headers,
            });
        }
    }
    Ok(out)
}
