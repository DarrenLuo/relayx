//! Pure-Rust Kafka Consumer Group Coordinator codecs powered by [`kafka_protocol`]
//! (`FindCoordinator v1`, `JoinGroup v2`, `SyncGroup v1`, `Heartbeat v1`, `OffsetCommit v2`,
//! `OffsetFetch v3`) and atomic local offset checkpoint persistence.

use super::wire::{decode_kafka_response, encode_kafka_request};
use crate::types::BridgeError;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use kafka_protocol::messages::consumer_protocol_assignment::TopicPartition;
use kafka_protocol::messages::join_group_request::JoinGroupRequestProtocol;
use kafka_protocol::messages::offset_commit_request::{
    OffsetCommitRequestPartition, OffsetCommitRequestTopic,
};
use kafka_protocol::messages::offset_fetch_request::OffsetFetchRequestTopic;
use kafka_protocol::messages::sync_group_request::SyncGroupRequestAssignment;
use kafka_protocol::messages::{
    ApiKey, ConsumerProtocolAssignment, ConsumerProtocolSubscription, FindCoordinatorRequest,
    FindCoordinatorResponse, GroupId, HeartbeatRequest, HeartbeatResponse, JoinGroupRequest,
    JoinGroupResponse, OffsetCommitRequest, OffsetCommitResponse, OffsetFetchRequest,
    OffsetFetchResponse, SyncGroupRequest, SyncGroupResponse, TopicName,
};
use kafka_protocol::protocol::{Decodable, Encodable, StrBytes};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Decoded `FindCoordinatorResponse v1` broker descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaCoordinatorInfo {
    /// Kafka protocol error code (`0` = success).
    pub error_code: i16,
    /// Optional human-readable error message from broker.
    pub error_message: Option<String>,
    /// Coordinator broker node ID.
    pub node_id: i32,
    /// Coordinator broker hostname or IP.
    pub host: String,
    /// Coordinator broker TCP port.
    pub port: i32,
}

impl KafkaCoordinatorInfo {
    /// Format the coordinator endpoint as `host:port` (or `[ipv6]:port`).
    pub fn addr(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Member subscription entry returned to the group leader in `JoinGroupResponse v2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaJoinGroupMember {
    /// Assigned group member ID.
    pub member_id: String,
    /// Encoded consumer protocol metadata bytes.
    pub metadata: Vec<u8>,
}

/// Decoded `JoinGroupResponse v2` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaJoinGroupResult {
    /// Kafka protocol error code (`0` = success).
    pub error_code: i16,
    /// Current group generation ID.
    pub generation_id: i32,
    /// Selected assignment protocol name (e.g. `"range"`).
    pub protocol_name: String,
    /// Member ID elected as group leader.
    pub leader_id: String,
    /// Assigned member ID for this consumer.
    pub member_id: String,
    /// Populated member list (only non-empty when `member_id == leader_id`).
    pub members: Vec<KafkaJoinGroupMember>,
}

/// Parameters for encoding a Kafka `JoinGroup v2` request (API key 11).
#[derive(Debug, Clone, Copy)]
pub struct JoinGroupRequestParams<'a> {
    /// Request correlation ID.
    pub correlation_id: i32,
    /// Kafka client ID header.
    pub client_id: &'a str,
    /// Target consumer group ID.
    pub group_id: &'a str,
    /// Session timeout in milliseconds.
    pub session_timeout_ms: i32,
    /// Rebalance timeout in milliseconds.
    pub rebalance_timeout_ms: i32,
    /// Existing member ID (or `""` on initial join).
    pub member_id: &'a str,
    /// Protocol name advertised to coordinator (e.g. `"range"`).
    pub protocol_name: &'a str,
    /// Subscribed topics encoded into ConsumerProtocolSubscription v0.
    pub topics: &'a [&'a str],
}

/// Parameters for encoding a Kafka `SyncGroup v1` request (API key 14).
#[derive(Debug, Clone, Copy)]
pub struct SyncGroupRequestParams<'a> {
    /// Request correlation ID.
    pub correlation_id: i32,
    /// Kafka client ID header.
    pub client_id: &'a str,
    /// Target consumer group ID.
    pub group_id: &'a str,
    /// Generation ID returned by `JoinGroup`.
    pub generation_id: i32,
    /// Member ID returned by `JoinGroup`.
    pub member_id: &'a str,
    /// Leader-computed `(member_id, assignment_bytes)` pairs (empty for followers).
    pub assignments: &'a [(String, Vec<u8>)],
}

/// Decoded `SyncGroupResponse v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaSyncGroupResult {
    /// Kafka protocol error code (`0` = success).
    pub error_code: i16,
    /// Decoded `(topic, partitions)` assignments owned by this member.
    pub assignment: Vec<(String, Vec<i32>)>,
}

/// Parameters for encoding a Kafka `OffsetCommit v2` request (API key 8).
#[derive(Debug, Clone, Copy)]
pub struct OffsetCommitRequestParams<'a> {
    /// Request correlation ID.
    pub correlation_id: i32,
    /// Kafka client ID header.
    pub client_id: &'a str,
    /// Target consumer group ID.
    pub group_id: &'a str,
    /// Current group generation ID (`-1` for standalone commits).
    pub generation_id: i32,
    /// Current member ID (or `""` for standalone commits).
    pub member_id: &'a str,
    /// Topic whose offsets are being committed.
    pub topic: &'a str,
    /// Ordered `(partition, next_offset)` pairs to commit.
    pub offsets: &'a [(i32, i64)],
}

/// Decoded `OffsetCommitResponse v2` partition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaOffsetCommitResult {
    /// Topic name.
    pub topic: String,
    /// Partition index.
    pub partition: i32,
    /// Kafka protocol error code (`0` = success).
    pub error_code: i16,
}

/// Decoded `OffsetFetchResponse v3` partition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaOffsetFetchResult {
    /// Topic name.
    pub topic: String,
    /// Partition index.
    pub partition: i32,
    /// Last committed offset (`-1` if none committed yet).
    pub offset: i64,
    /// Optional commit metadata string.
    pub metadata: Option<String>,
    /// Kafka protocol error code (`0` = success).
    pub error_code: i16,
}

/// Encode a length-prefixed Kafka `FindCoordinator v1` request (API key 10).
pub fn encode_find_coordinator_request_v1(
    correlation_id: i32,
    client_id: &str,
    group_id: &str,
) -> Vec<u8> {
    let mut req = FindCoordinatorRequest::default();
    req.key = StrBytes::from_string(group_id.to_string());
    req.key_type = 0; // GROUP
    encode_kafka_request(ApiKey::FindCoordinator, 1, correlation_id, client_id, &req)
}

/// Decode a Kafka `FindCoordinatorResponse v1` body (without leading 4-byte length prefix).
pub fn decode_find_coordinator_response_v1(
    payload: &[u8],
) -> Result<(i32, KafkaCoordinatorInfo), BridgeError> {
    let (cid, resp): (i32, FindCoordinatorResponse) =
        decode_kafka_response(payload, 1, "FindCoordinatorResponse")?;
    Ok((
        cid,
        KafkaCoordinatorInfo {
            error_code: resp.error_code,
            error_message: resp.error_message.map(|m| m.to_string()),
            node_id: resp.node_id.0,
            host: resp.host.to_string(),
            port: resp.port,
        },
    ))
}

/// Encode Kafka `ConsumerProtocolSubscription v0` metadata bytes for `JoinGroup`.
pub fn encode_consumer_protocol_metadata(topics: &[&str]) -> Vec<u8> {
    let mut sub = ConsumerProtocolSubscription::default();
    sub.topics = topics
        .iter()
        .map(|t| StrBytes::from_string((*t).to_string()))
        .collect();
    let mut buf = BytesMut::with_capacity(32);
    buf.put_i16(0); // protocol version = 0
    if sub.encode(&mut buf, 0).is_err() {
        return Vec::new();
    }
    buf.to_vec()
}

/// Encode Kafka `ConsumerProtocolAssignment v0` bytes for `SyncGroup`.
pub fn encode_consumer_protocol_assignment(assignments: &[(&str, &[i32])]) -> Vec<u8> {
    let mut msg = ConsumerProtocolAssignment::default();
    msg.assigned_partitions = assignments
        .iter()
        .map(|(topic, parts)| {
            let mut tp = TopicPartition::default();
            tp.topic = TopicName(StrBytes::from_string((*topic).to_string()));
            tp.partitions = parts.to_vec();
            tp
        })
        .collect();
    let mut buf = BytesMut::with_capacity(64);
    buf.put_i16(0); // protocol version = 0
    if msg.encode(&mut buf, 0).is_err() {
        return Vec::new();
    }
    buf.to_vec()
}

/// Decode Kafka `ConsumerProtocolAssignment v0` bytes returned by `SyncGroupResponse`.
pub fn decode_consumer_protocol_assignment(
    raw: &[u8],
) -> Result<Vec<(String, Vec<i32>)>, BridgeError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.len() < 2 {
        return Err(BridgeError::Protocol(
            "truncated Kafka ConsumerProtocolAssignment".into(),
        ));
    }
    let mut buf = Bytes::copy_from_slice(raw);
    let version = buf.get_i16();
    let parsed = ConsumerProtocolAssignment::decode(&mut buf, version).map_err(|e| {
        BridgeError::Protocol(format!("invalid Kafka ConsumerProtocolAssignment: {}", e))
    })?;
    Ok(parsed
        .assigned_partitions
        .into_iter()
        .map(|tp| (tp.topic.0.to_string(), tp.partitions))
        .collect())
}

/// Encode a length-prefixed Kafka `JoinGroup v2` request (API key 11).
pub fn encode_join_group_request_v2(p: &JoinGroupRequestParams<'_>) -> Vec<u8> {
    let meta = encode_consumer_protocol_metadata(p.topics);
    let mut proto = JoinGroupRequestProtocol::default();
    proto.name = StrBytes::from_string(p.protocol_name.to_string());
    proto.metadata = Bytes::from(meta);

    let mut req = JoinGroupRequest::default();
    req.group_id = GroupId(StrBytes::from_string(p.group_id.to_string()));
    req.session_timeout_ms = p.session_timeout_ms;
    req.rebalance_timeout_ms = p.rebalance_timeout_ms;
    req.member_id = StrBytes::from_string(p.member_id.to_string());
    req.protocol_type = StrBytes::from_static_str("consumer");
    req.protocols = vec![proto];

    encode_kafka_request(ApiKey::JoinGroup, 2, p.correlation_id, p.client_id, &req)
}

/// Decode a Kafka `JoinGroupResponse v2` body.
pub fn decode_join_group_response_v2(
    payload: &[u8],
) -> Result<(i32, KafkaJoinGroupResult), BridgeError> {
    let (cid, resp): (i32, JoinGroupResponse) =
        decode_kafka_response(payload, 2, "JoinGroupResponse")?;
    let members = resp
        .members
        .into_iter()
        .map(|m| KafkaJoinGroupMember {
            member_id: m.member_id.to_string(),
            metadata: m.metadata.to_vec(),
        })
        .collect();
    Ok((
        cid,
        KafkaJoinGroupResult {
            error_code: resp.error_code,
            generation_id: resp.generation_id,
            protocol_name: resp
                .protocol_name
                .map(|s| s.to_string())
                .unwrap_or_default(),
            leader_id: resp.leader.to_string(),
            member_id: resp.member_id.to_string(),
            members,
        },
    ))
}

/// Encode a length-prefixed Kafka `SyncGroup v1` request (API key 14).
pub fn encode_sync_group_request_v1(p: &SyncGroupRequestParams<'_>) -> Vec<u8> {
    let mut req = SyncGroupRequest::default();
    req.group_id = GroupId(StrBytes::from_string(p.group_id.to_string()));
    req.generation_id = p.generation_id;
    req.member_id = StrBytes::from_string(p.member_id.to_string());
    req.assignments = p
        .assignments
        .iter()
        .map(|(mid, bytes)| {
            let mut a = SyncGroupRequestAssignment::default();
            a.member_id = StrBytes::from_string(mid.clone());
            a.assignment = Bytes::copy_from_slice(bytes);
            a
        })
        .collect();
    encode_kafka_request(ApiKey::SyncGroup, 1, p.correlation_id, p.client_id, &req)
}

/// Decode a Kafka `SyncGroupResponse v1` body.
pub fn decode_sync_group_response_v1(
    payload: &[u8],
) -> Result<(i32, KafkaSyncGroupResult), BridgeError> {
    let (cid, resp): (i32, SyncGroupResponse) =
        decode_kafka_response(payload, 1, "SyncGroupResponse")?;
    let assignment = if resp.error_code == 0 {
        decode_consumer_protocol_assignment(&resp.assignment)?
    } else {
        Vec::new()
    };
    Ok((
        cid,
        KafkaSyncGroupResult {
            error_code: resp.error_code,
            assignment,
        },
    ))
}

/// Encode a length-prefixed Kafka `Heartbeat v1` request (API key 12).
pub fn encode_heartbeat_request_v1(
    correlation_id: i32,
    client_id: &str,
    group_id: &str,
    generation_id: i32,
    member_id: &str,
) -> Vec<u8> {
    let mut req = HeartbeatRequest::default();
    req.group_id = GroupId(StrBytes::from_string(group_id.to_string()));
    req.generation_id = generation_id;
    req.member_id = StrBytes::from_string(member_id.to_string());
    encode_kafka_request(ApiKey::Heartbeat, 1, correlation_id, client_id, &req)
}

/// Decode a Kafka `HeartbeatResponse v1` body, returning `(correlation_id, error_code)`.
pub fn decode_heartbeat_response_v1(payload: &[u8]) -> Result<(i32, i16), BridgeError> {
    let (cid, resp): (i32, HeartbeatResponse) =
        decode_kafka_response(payload, 1, "HeartbeatResponse")?;
    Ok((cid, resp.error_code))
}

/// Encode a length-prefixed Kafka `OffsetCommit v2` request (API key 8).
pub fn encode_offset_commit_request_v2(p: &OffsetCommitRequestParams<'_>) -> Vec<u8> {
    let mut topic_entry = OffsetCommitRequestTopic::default();
    topic_entry.name = TopicName(StrBytes::from_string(p.topic.to_string()));
    topic_entry.partitions = p
        .offsets
        .iter()
        .map(|&(part, offset)| {
            let mut pe = OffsetCommitRequestPartition::default();
            pe.partition_index = part;
            pe.committed_offset = offset;
            pe.committed_metadata = None;
            pe
        })
        .collect();

    let mut req = OffsetCommitRequest::default();
    req.group_id = GroupId(StrBytes::from_string(p.group_id.to_string()));
    req.generation_id_or_member_epoch = p.generation_id;
    req.member_id = StrBytes::from_string(p.member_id.to_string());
    req.retention_time_ms = -1;
    req.topics = vec![topic_entry];

    encode_kafka_request(ApiKey::OffsetCommit, 2, p.correlation_id, p.client_id, &req)
}

/// Decode a Kafka `OffsetCommitResponse v2` body.
pub fn decode_offset_commit_response_v2(
    payload: &[u8],
) -> Result<(i32, Vec<KafkaOffsetCommitResult>), BridgeError> {
    let (cid, resp): (i32, OffsetCommitResponse) =
        decode_kafka_response(payload, 2, "OffsetCommitResponse")?;
    let mut out = Vec::new();
    for topic in resp.topics {
        let name = topic.name.0.to_string();
        for part in topic.partitions {
            out.push(KafkaOffsetCommitResult {
                topic: name.clone(),
                partition: part.partition_index,
                error_code: part.error_code,
            });
        }
    }
    Ok((cid, out))
}

/// Encode a length-prefixed Kafka `OffsetFetch v3` request (API key 9).
pub fn encode_offset_fetch_request_v3(
    correlation_id: i32,
    client_id: &str,
    group_id: &str,
    topic: &str,
    partitions: &[i32],
) -> Vec<u8> {
    let mut topic_entry = OffsetFetchRequestTopic::default();
    topic_entry.name = TopicName(StrBytes::from_string(topic.to_string()));
    topic_entry.partition_indexes = partitions.to_vec();

    let mut req = OffsetFetchRequest::default();
    req.group_id = GroupId(StrBytes::from_string(group_id.to_string()));
    req.topics = Some(vec![topic_entry]);

    encode_kafka_request(ApiKey::OffsetFetch, 3, correlation_id, client_id, &req)
}

/// Decode a Kafka `OffsetFetchResponse v3` body.
pub fn decode_offset_fetch_response_v3(
    payload: &[u8],
) -> Result<(i32, Vec<KafkaOffsetFetchResult>), BridgeError> {
    let (cid, resp): (i32, OffsetFetchResponse) =
        decode_kafka_response(payload, 3, "OffsetFetchResponse")?;
    if resp.error_code != 0 {
        return Err(BridgeError::Protocol(format!(
            "Kafka OffsetFetch failed with error code {}",
            resp.error_code
        )));
    }
    let mut out = Vec::new();
    for topic in resp.topics {
        let name = topic.name.0.to_string();
        for part in topic.partitions {
            out.push(KafkaOffsetFetchResult {
                topic: name.clone(),
                partition: part.partition_index,
                offset: part.committed_offset,
                metadata: part.metadata.map(|m| m.to_string()),
                error_code: part.error_code,
            });
        }
    }
    Ok((cid, out))
}

/// Atomic local JSON disk checkpoint store for Kafka consumer partition offsets.
#[derive(Debug, Clone)]
pub struct OffsetCheckpointStore {
    path: PathBuf,
}

impl OffsetCheckpointStore {
    /// Create a checkpoint store backed by `path`.
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Borrow the underlying checkpoint file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn tmp_path(&self) -> PathBuf {
        let mut raw = self.path.as_os_str().to_os_string();
        raw.push(".tmp");
        PathBuf::from(raw)
    }

    /// Load all persisted `topic -> (partition -> next_offset)` checkpoints, recovering any
    /// uncommitted `.tmp` file left behind by a crash mid-replace.
    pub fn load_all(&self) -> Result<HashMap<String, HashMap<i32, i64>>, BridgeError> {
        let tmp = self.tmp_path();
        let read_path = if self.path.exists() {
            self.path.as_path()
        } else if tmp.exists() {
            if fs::rename(&tmp, &self.path).is_ok() {
                self.path.as_path()
            } else {
                tmp.as_path()
            }
        } else {
            return Ok(HashMap::new());
        };
        let raw = fs::read(read_path)?;
        let parsed: HashMap<String, HashMap<String, i64>> = serde_json::from_slice(&raw)
            .map_err(|e| BridgeError::Serialization(format!("invalid offset checkpoint: {}", e)))?;
        let mut out = HashMap::with_capacity(parsed.len());
        for (topic, parts) in parsed {
            let mut pmap = HashMap::with_capacity(parts.len());
            for (p_str, off) in parts {
                if let Ok(p) = p_str.parse::<i32>() {
                    pmap.insert(p, off);
                }
            }
            out.insert(topic, pmap);
        }
        Ok(out)
    }

    /// Load persisted offsets for a single `topic`.
    pub fn load_topic(&self, topic: &str) -> Result<HashMap<i32, i64>, BridgeError> {
        Ok(self.load_all()?.remove(topic).unwrap_or_default())
    }

    /// Atomically persist `offsets` for `topic` using write-temp, `sync_data`, and rename.
    pub fn save_topic(&self, topic: &str, offsets: &HashMap<i32, i64>) -> Result<(), BridgeError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut all = self.load_all().unwrap_or_default();
        all.insert(topic.to_string(), offsets.clone());

        let serializable: HashMap<String, HashMap<String, i64>> = all
            .into_iter()
            .map(|(t, pm)| (t, pm.into_iter().map(|(p, o)| (p.to_string(), o)).collect()))
            .collect();
        let bytes = serde_json::to_vec_pretty(&serializable)
            .map_err(|e| BridgeError::Serialization(e.to_string()))?;

        let tmp_path = self.tmp_path();
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(&bytes)?;
            f.sync_data()?;
        }
        if fs::rename(&tmp_path, &self.path).is_err() {
            let _ = fs::remove_file(&self.path);
            fs::rename(&tmp_path, &self.path)?;
        }
        Ok(())
    }
}
