//! Unconditional pure-Rust DTOs for Shard-Aware Multi-Raft DS RPCs.
//!
//! Kept free of `fjall` dependencies so default and lean-edge Replicant nodes can route
//! single-hop reads and writes directly to `multi-raft-ds` Core shard leaders without
//! linking an embedded LSM engine.

use super::types::{DsInputRecord, DsRecord};
use crate::error::ClusterError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Validate a canonical DS stream identifier before hashing or persistence.
pub(crate) fn validate_stream_id(stream_id: &str) -> Result<(), ClusterError> {
    if stream_id.trim().is_empty() || stream_id.contains('\0') {
        return Err(ClusterError::InvalidConfig(
            "stream_id must be non-empty and cannot contain NUL bytes".into(),
        ));
    }
    Ok(())
}

/// Command committed through a single shard's independent OpenRaft consensus group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShardDsCommand {
    /// Append a single durable record to `stream_id` within this shard.
    Append {
        /// Canonical stream identifier hashed onto this shard.
        stream_id: String,
        /// Input record payload and metadata.
        record: DsInputRecord,
        /// Optional maximum retained records cap enforced atomically after append.
        max_records: Option<usize>,
        /// Optional maximum retained payload + topic bytes cap enforced atomically after append.
        max_bytes: Option<usize>,
    },
    /// Atomically append a batch of durable records to `stream_id` within this shard.
    AppendBatch {
        /// Canonical stream identifier hashed onto this shard.
        stream_id: String,
        /// Ordered batch of input records.
        records: Vec<DsInputRecord>,
        /// Optional maximum retained records cap enforced atomically after append.
        max_records: Option<usize>,
        /// Optional maximum retained payload + topic bytes cap enforced atomically after append.
        max_bytes: Option<usize>,
    },
    /// Remove all records in `stream_id` with `timestamp_ms < cutoff_ms` from records & time index.
    PruneBefore {
        /// Canonical stream identifier.
        stream_id: String,
        /// Exclusive Unix epoch millisecond cutoff (`timestamp_ms < cutoff_ms` pruned).
        cutoff_ms: u64,
    },
    /// Monotonically advance `consumer_id`'s durable offset cursor on `stream_id`.
    AckCursor {
        /// Canonical stream identifier.
        stream_id: String,
        /// Consumer or consumer-group identifier.
        consumer_id: String,
        /// Highest acknowledged offset.
        ack_seq: u64,
        /// When `true`, atomically prune records with `seq <= min(all_cursors)`.
        prune_acked: bool,
    },
    /// Enforce combined time (`timestamp_ms <= cutoff_ms`), record-count, and byte-size retention.
    PruneRetention {
        /// Canonical stream identifier.
        stream_id: String,
        /// Inclusive Unix epoch millisecond cutoff (`timestamp_ms <= cutoff_ms` pruned).
        cutoff_ms: Option<u64>,
        /// Maximum retained records cap.
        max_records: Option<usize>,
        /// Maximum retained payload + topic bytes cap.
        max_bytes: Option<usize>,
    },
    /// Atomically delete all records, time-index entries, sequence state, and cursors for `stream_id`.
    DeleteStream {
        /// Canonical stream identifier to remove.
        stream_id: String,
    },
}

impl ShardDsCommand {
    /// Return the target canonical `stream_id` for shard hashing and routing.
    #[inline]
    pub fn stream_id(&self) -> &str {
        match self {
            Self::Append { stream_id, .. }
            | Self::AppendBatch { stream_id, .. }
            | Self::PruneBefore { stream_id, .. }
            | Self::AckCursor { stream_id, .. }
            | Self::PruneRetention { stream_id, .. }
            | Self::DeleteStream { stream_id } => stream_id,
        }
    }
}

/// Deterministic apply result returned by a shard's OpenRaft state machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShardDsOutcome {
    /// No-op or membership-only entry applied.
    #[default]
    NoOp,
    /// One or more records appended with inclusive offset range `[first_offset..=last_offset]`.
    Appended {
        /// First assigned monotonic offset (`>= 1`).
        first_offset: u64,
        /// Last assigned monotonic offset (`>= first_offset`).
        last_offset: u64,
    },
    /// Records evicted from both `records` and `time_index`.
    Pruned {
        /// Number of records deleted.
        removed: usize,
    },
    /// Consumer cursor updated monotonically.
    CursorAcked {
        /// Resulting durable cursor value.
        ack_seq: u64,
    },
    /// Stream records and metadata deleted atomically.
    StreamDeleted {
        /// Number of records removed.
        removed: usize,
    },
}

/// Read query routed to the owning Multi-Raft DS shard leader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShardDsQuery {
    /// Read up to `limit` records strictly after `after_seq`.
    ReadAfter {
        /// Canonical stream identifier.
        stream_id: String,
        /// Exclusive lower bound offset (`0` starts from offset `1`).
        after_seq: u64,
        /// Maximum number of records to return.
        limit: usize,
    },
    /// Read up to `limit` newest retained records in ascending offset order.
    Latest {
        /// Canonical stream identifier.
        stream_id: String,
        /// Maximum number of trailing records to return.
        limit: usize,
    },
    /// Read up to `limit` records with `start_ms <= timestamp_ms <= end_ms`.
    TimeRange {
        /// Canonical stream identifier.
        stream_id: String,
        /// Inclusive lower bound timestamp in Unix milliseconds.
        start_ms: u64,
        /// Inclusive upper bound timestamp in Unix milliseconds.
        end_ms: u64,
        /// Maximum number of records to return.
        limit: usize,
    },
    /// Read the committed cursor for `(stream_id, consumer_id)` (`None` if never committed).
    ReadCursor {
        /// Canonical stream identifier.
        stream_id: String,
        /// Consumer or consumer-group identifier.
        consumer_id: String,
    },
    /// List all committed consumer cursors for `stream_id`.
    ListCursors {
        /// Canonical stream identifier.
        stream_id: String,
    },
    /// Fetch per-stream record count, retained bytes, offset bounds, and consumer group count.
    StreamSummary {
        /// Canonical stream identifier.
        stream_id: String,
    },
}

impl ShardDsQuery {
    /// Return the target canonical `stream_id` for shard hashing and routing.
    #[inline]
    pub fn stream_id(&self) -> &str {
        match self {
            Self::ReadAfter { stream_id, .. }
            | Self::Latest { stream_id, .. }
            | Self::TimeRange { stream_id, .. }
            | Self::ReadCursor { stream_id, .. }
            | Self::ListCursors { stream_id }
            | Self::StreamSummary { stream_id } => stream_id,
        }
    }
}

/// Summary statistics for a single stream stored on a Multi-Raft DS shard.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardDsStreamSummary {
    /// Number of retained records currently stored in this stream.
    pub record_count: usize,
    /// Approximate retained payload + topic bytes currently stored.
    pub retained_bytes: usize,
    /// Lowest retained record offset (`None` when empty).
    pub first_offset: Option<u64>,
    /// Highest retained record offset (`None` when empty).
    pub last_offset: Option<u64>,
    /// Next sequence number to be assigned (`1` when never appended).
    pub next_seq: u64,
    /// Number of consumer cursors stored on this stream.
    pub consumer_groups: usize,
}

/// Response payload matching [`ShardDsQuery`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShardDsReadResult {
    /// Ordered records matching `ReadAfter`, `Latest`, or `TimeRange`.
    Records(Vec<DsRecord>),
    /// Optional cursor value matching `ReadCursor`.
    Cursor(Option<u64>),
    /// Full consumer cursor map matching `ListCursors`.
    Cursors(BTreeMap<String, u64>),
    /// Per-stream summary matching `StreamSummary`.
    Summary(ShardDsStreamSummary),
}
