//! Kafka binary wire framing codecs powered by [`kafka_protocol`]
//! (RecordBatch v2, Produce v3, Metadata v1, ApiVersions, SASL).

use super::{
    KafkaBrokerMeta, KafkaClusterMetadata, KafkaCompression, KafkaPartitionMeta,
    KafkaProducePartitionResult, KafkaRecord, KafkaTopicMeta, TopicProduceBatch,
    ERR_FENCED_LEADER_EPOCH, ERR_LEADER_NOT_AVAILABLE, ERR_NOT_LEADER_FOR_PARTITION,
    ERR_UNKNOWN_TOPIC_OR_PARTITION,
};
use crate::types::BridgeError;
use bytes::{BufMut, Bytes, BytesMut};
use kafka_protocol::messages::metadata_request::MetadataRequestTopic;
use kafka_protocol::messages::produce_request::{PartitionProduceData, TopicProduceData};
use kafka_protocol::messages::{
    ApiKey, ApiVersionsRequest, MetadataRequest, MetadataResponse, ProduceRequest, ProduceResponse,
    RequestHeader, ResponseHeader, SaslAuthenticateRequest, SaslAuthenticateResponse,
    SaslHandshakeRequest, SaslHandshakeResponse, TopicName,
};
use kafka_protocol::protocol::{Decodable, Encodable, HeaderVersion, StrBytes};
use kafka_protocol::records::{
    Compression, Record, RecordBatchEncoder, RecordEncodeOptions, TimestampType, NO_PRODUCER_EPOCH,
    NO_PRODUCER_ID, NO_SEQUENCE,
};

// Public Vec codecs have historically returned an empty frame on failure.
// The sink uses the fallible Bytes codecs directly.
fn frame_vec(frame: Result<Bytes, BridgeError>) -> Vec<u8> {
    match frame {
        Ok(bytes) => bytes.to_vec(),
        Err(e) => {
            tracing::error!(%e,"Kafka encoding failed");
            Vec::new()
        }
    }
}

pub(super) fn encode_kafka_request<M: Encodable + HeaderVersion>(
    api_key: ApiKey,
    api_version: i16,
    correlation_id: i32,
    client_id: &str,
    msg: &M,
) -> Vec<u8> {
    frame_vec(encode_kafka_request_bytes(
        api_key,
        api_version,
        correlation_id,
        client_id,
        msg,
    ))
}

fn encode_kafka_request_bytes<M: Encodable + HeaderVersion>(
    api_key: ApiKey,
    api_version: i16,
    correlation_id: i32,
    client_id: &str,
    msg: &M,
) -> Result<Bytes, BridgeError> {
    let mut header = RequestHeader::default();
    header.request_api_key = api_key as i16;
    header.request_api_version = api_version;
    header.correlation_id = correlation_id;
    header.client_id = Some(StrBytes::from_string(client_id.to_string()));

    let hdr_ver = M::header_version(api_version);
    let header_size = header
        .compute_size(hdr_ver)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let body_size = msg
        .compute_size(api_version)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let mut frame = BytesMut::with_capacity(4 + header_size + body_size);
    frame.put_i32(0);
    header
        .encode(&mut frame, hdr_ver)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    msg.encode(&mut frame, api_version)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let len = i32::try_from(frame.len() - 4)
        .map_err(|_| BridgeError::Serialization("Kafka frame too large".into()))?;
    frame[..4].copy_from_slice(&len.to_be_bytes());
    Ok(frame.freeze())
}

pub(super) fn decode_kafka_response<M: Decodable + HeaderVersion>(
    payload: &[u8],
    api_version: i16,
    label: &str,
) -> Result<(i32, M), BridgeError> {
    let mut buf = Bytes::copy_from_slice(payload);
    let hdr_ver = M::header_version(api_version);
    let hdr = ResponseHeader::decode(&mut buf, hdr_ver)
        .map_err(|e| BridgeError::Protocol(format!("invalid Kafka {} header: {}", label, e)))?;
    let body = M::decode(&mut buf, api_version)
        .map_err(|e| BridgeError::Protocol(format!("invalid Kafka {} body: {}", label, e)))?;
    Ok((hdr.correlation_id, body))
}

/// Encode a slice of `KafkaRecord`s into a spec-compliant Kafka `RecordBatch v2` (uncompressed).
pub fn encode_record_batch_v2(records: &[KafkaRecord]) -> Vec<u8> {
    encode_record_batch_v2_with_compression(records, KafkaCompression::None)
}

/// Encode `KafkaRecord`s into a Kafka `RecordBatch v2` (magic=2) with optional Snappy compression.
pub fn encode_record_batch_v2_with_compression(
    records: &[KafkaRecord],
    compression: KafkaCompression,
) -> Vec<u8> {
    frame_vec(encode_record_batch_v2_bytes(records.to_vec(), compression))
}

pub(super) fn encode_record_batch_v2_bytes(
    records: Vec<KafkaRecord>,
    compression: KafkaCompression,
) -> Result<Bytes, BridgeError> {
    if records.is_empty() {
        return Ok(Bytes::new());
    }
    let proto_records: Vec<Record> = records
        .into_iter()
        .enumerate()
        .map(|(idx, rec)| Record {
            transactional: false,
            control: false,
            partition_leader_epoch: 0,
            producer_id: NO_PRODUCER_ID,
            producer_epoch: NO_PRODUCER_EPOCH,
            timestamp_type: TimestampType::Creation,
            offset: idx as i64,
            sequence: NO_SEQUENCE.wrapping_add(idx as i32),
            timestamp: rec.timestamp_ms,
            key: rec.key.map(Bytes::from),
            value: Some(Bytes::from(rec.value)),
            headers: rec
                .headers
                .into_iter()
                .map(|(k, v)| (StrBytes::from_string(k), Some(Bytes::from(v))))
                .collect(),
        })
        .collect();

    let opts = RecordEncodeOptions {
        version: 2,
        compression: match compression {
            KafkaCompression::None => Compression::None,
            KafkaCompression::Snappy => Compression::Snappy,
        },
    };
    let size: usize = proto_records
        .iter()
        .map(|r| r.value.as_ref().map_or(0, Bytes::len) + r.key.as_ref().map_or(0, Bytes::len) + 32)
        .sum();
    let mut out = BytesMut::with_capacity(size + 64);
    RecordBatchEncoder::encode(&mut out, proto_records.iter(), &opts)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    Ok(out.freeze())
}

pub(super) type TopicBytes<'a> = (&'a str, &'a [(i32, Bytes)]);

/// Encode a complete length-prefixed Kafka `Produce` v3 request frame.
pub fn encode_produce_request_v3(
    correlation_id: i32,
    client_id: &str,
    acks: i16,
    timeout_ms: i32,
    topic_batches: &[TopicProduceBatch<'_>],
) -> Vec<u8> {
    let batches: Vec<Vec<_>> = topic_batches
        .iter()
        .map(|(_, parts)| {
            parts
                .iter()
                .map(|(p, b)| (*p, Bytes::copy_from_slice(b)))
                .collect()
        })
        .collect();
    let topics: Vec<_> = topic_batches
        .iter()
        .zip(&batches)
        .map(|((name, _), parts)| (*name, parts.as_slice()))
        .collect();
    frame_vec(encode_produce_request_v3_bytes(
        correlation_id,
        client_id,
        acks,
        timeout_ms,
        &topics,
    ))
}

pub(super) fn encode_produce_request_v3_bytes(
    correlation_id: i32,
    client_id: &str,
    acks: i16,
    timeout_ms: i32,
    topic_batches: &[TopicBytes<'_>],
) -> Result<Bytes, BridgeError> {
    let mut req = ProduceRequest::default();
    req.acks = acks;
    req.timeout_ms = timeout_ms;
    req.topic_data = topic_batches
        .iter()
        .map(|(topic, parts)| {
            let mut td = TopicProduceData::default();
            td.name = TopicName(StrBytes::from_string((*topic).to_string()));
            td.partition_data = parts
                .iter()
                .map(|(partition, rb)| {
                    let mut pd = PartitionProduceData::default();
                    pd.index = *partition;
                    pd.records = Some(rb.clone());
                    pd
                })
                .collect();
            td
        })
        .collect();
    encode_kafka_request_bytes(ApiKey::Produce, 3, correlation_id, client_id, &req)
}

/// Encode a length-prefixed Kafka `ApiVersions` v0 probe request (API key 18).
pub fn encode_api_versions_request_v0(correlation_id: i32, client_id: &str) -> Vec<u8> {
    let req = ApiVersionsRequest::default();
    encode_kafka_request(ApiKey::ApiVersions, 0, correlation_id, client_id, &req)
}

/// Encode a length-prefixed Kafka `Metadata` v1 request (API key 3).
pub fn encode_metadata_request_v1(
    correlation_id: i32,
    client_id: &str,
    topics: &[String],
) -> Vec<u8> {
    let mut req = MetadataRequest::default();
    req.topics = if topics.is_empty() {
        None
    } else {
        Some(
            topics
                .iter()
                .map(|t| {
                    let mut mt = MetadataRequestTopic::default();
                    mt.name = Some(TopicName(StrBytes::from_string(t.clone())));
                    mt
                })
                .collect(),
        )
    };
    encode_kafka_request(ApiKey::Metadata, 1, correlation_id, client_id, &req)
}

/// Decode a Kafka `MetadataResponse v1` body (without the 4-byte length prefix).
pub fn decode_metadata_response_v1(
    payload: &[u8],
) -> Result<(i32, KafkaClusterMetadata), BridgeError> {
    let (cid, resp): (i32, MetadataResponse) =
        decode_kafka_response(payload, 1, "MetadataResponse")?;
    let brokers = resp
        .brokers
        .into_iter()
        .map(|b| KafkaBrokerMeta {
            node_id: b.node_id.0,
            host: b.host.to_string(),
            port: b.port,
            rack: b.rack.map(|r| r.to_string()),
        })
        .collect();
    let topics = resp
        .topics
        .into_iter()
        .map(|t| KafkaTopicMeta {
            error_code: t.error_code,
            name: t.name.map(|n| n.0.to_string()).unwrap_or_default(),
            is_internal: t.is_internal,
            partitions: t
                .partitions
                .into_iter()
                .map(|p| KafkaPartitionMeta {
                    error_code: p.error_code,
                    partition_index: p.partition_index,
                    leader_id: p.leader_id.0,
                    replica_nodes: p.replica_nodes.into_iter().map(|id| id.0).collect(),
                    isr_nodes: p.isr_nodes.into_iter().map(|id| id.0).collect(),
                })
                .collect(),
        })
        .collect();
    Ok((
        cid,
        KafkaClusterMetadata {
            brokers,
            controller_id: resp.controller_id.0,
            topics,
        },
    ))
}

/// Encode Kafka `SaslHandshake` v1 request (API key 17).
pub fn encode_sasl_handshake_request_v1(
    correlation_id: i32,
    client_id: &str,
    mechanism: &str,
) -> Vec<u8> {
    let mut req = SaslHandshakeRequest::default();
    req.mechanism = StrBytes::from_string(mechanism.to_string());
    encode_kafka_request(ApiKey::SaslHandshake, 1, correlation_id, client_id, &req)
}

/// Decode Kafka `SaslHandshakeResponse` v1 body.
pub fn decode_sasl_handshake_response_v1(
    payload: &[u8],
) -> Result<(i32, i16, Vec<String>), BridgeError> {
    let (cid, resp): (i32, SaslHandshakeResponse) =
        decode_kafka_response(payload, 1, "SaslHandshakeResponse")?;
    let mechs = resp.mechanisms.into_iter().map(|m| m.to_string()).collect();
    Ok((cid, resp.error_code, mechs))
}

/// Encode Kafka `SaslAuthenticate` v1 request (API key 36).
pub fn encode_sasl_authenticate_request_v1(
    correlation_id: i32,
    client_id: &str,
    auth_bytes: &[u8],
) -> Vec<u8> {
    let mut req = SaslAuthenticateRequest::default();
    req.auth_bytes = Bytes::copy_from_slice(auth_bytes);
    encode_kafka_request(ApiKey::SaslAuthenticate, 1, correlation_id, client_id, &req)
}

/// Decode Kafka `SaslAuthenticateResponse` v1 body.
pub fn decode_sasl_authenticate_response_v1(
    payload: &[u8],
) -> Result<(i32, i16, Option<String>, Vec<u8>), BridgeError> {
    let (cid, resp): (i32, SaslAuthenticateResponse) =
        decode_kafka_response(payload, 1, "SaslAuthenticateResponse")?;
    Ok((
        cid,
        resp.error_code,
        resp.error_message.map(|m| m.to_string()),
        resp.auth_bytes.to_vec(),
    ))
}

/// Decode the body of a Kafka `ProduceResponse v3` (without the leading 4-byte frame length).
pub fn decode_produce_response_v3(
    payload: &[u8],
) -> Result<(i32, Vec<KafkaProducePartitionResult>), BridgeError> {
    let (cid, resp): (i32, ProduceResponse) = decode_kafka_response(payload, 3, "ProduceResponse")?;
    let mut results = Vec::new();
    for topic in resp.responses {
        let name = topic.name.0.to_string();
        for part in topic.partition_responses {
            results.push(KafkaProducePartitionResult {
                topic: name.clone(),
                partition: part.index,
                error_code: part.error_code,
                base_offset: part.base_offset,
            });
        }
    }
    Ok((cid, results))
}

pub(super) fn is_retriable_leader_error(code: i16) -> bool {
    matches!(
        code,
        ERR_UNKNOWN_TOPIC_OR_PARTITION
            | ERR_LEADER_NOT_AVAILABLE
            | ERR_NOT_LEADER_FOR_PARTITION
            | ERR_FENCED_LEADER_EPOCH
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_batches_are_shared_across_requests_and_match_public_frames() {
        let records = vec![KafkaRecord {
            key: Some(vec![1]),
            value: vec![2; 4096],
            headers: vec![("k".into(), vec![3])],
            timestamp_ms: 42,
        }];
        for compression in [KafkaCompression::None, KafkaCompression::Snappy] {
            let batch = encode_record_batch_v2_bytes(records.clone(), compression).unwrap();
            let old = encode_record_batch_v2_with_compression(&records, compression);
            assert_eq!(batch, old);
            for id in [1, 2] {
                let parts = [(0, batch.clone())];
                assert_eq!(parts[0].1.as_ptr(), batch.as_ptr());
                let frame =
                    encode_produce_request_v3_bytes(id, "test", 1, 1000, &[("topic", &parts)])
                        .unwrap();
                assert_eq!(
                    frame,
                    encode_produce_request_v3(
                        id,
                        "test",
                        1,
                        1000,
                        &[("topic", &[(0, old.clone())])]
                    )
                );
                assert_eq!(
                    u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize,
                    frame.len() - 4
                );
            }
        }
    }
}
