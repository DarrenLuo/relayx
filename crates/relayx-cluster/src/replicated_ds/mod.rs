//! Multi-Core Raft-backed Replicated Durable Storage (`emqx_ds` parity).
//!
//! Provides crash-safe, quorum-replicated, multi-shard durable message streams and offline
//! QoS 1/2 session queues backed by the Core Raft consensus log and snapshots:
//! - Streams are partitioned deterministically across `num_shards` logical shards (default `16`).
//! - Every [`ReplicatedDsStore::append_batch`] and [`ReplicatedDsStore::ack_cursor`] waits for
//!   Raft quorum commit across Core nodes before returning `Ok`, guaranteeing that offline
//!   QoS 1/2 messages and stream cursors survive total single-node disk loss.
//! - [`ReplicatedDsStore::query_by_time_range`] supports indexed `[from_ms, to_ms]` replay
//!   queries directly on Core nodes and transparently via RPC from Replicants.

#[cfg(feature = "multi-raft-ds")]
pub mod lsm_store;
#[cfg(feature = "multi-raft-ds")]
pub mod multi_raft;
pub mod shard;
pub mod shard_rpc;
#[cfg(test)]
mod tests;
pub mod types;

#[cfg(feature = "multi-raft-ds")]
pub use lsm_store::{
    ShardLsmLogStore, ShardLsmPartitions, ShardLsmStateMachine, ShardRaftTypeConfig,
};
#[cfg(feature = "multi-raft-ds")]
pub use multi_raft::{
    MultiRaftDsConfig, MultiRaftDsEngine, ShardRaftMetrics, MAX_MULTI_RAFT_SHARDS,
};
pub use shard::{DsState, DsStreamState};
pub use shard_rpc::{
    ShardDsCommand, ShardDsOutcome, ShardDsQuery, ShardDsReadResult, ShardDsStreamSummary,
};
pub use types::{
    ds_shard_for_stream, offline_session_stream_id, DsInputRecord, DsRecord, DsRetentionPolicy,
    DsShardStatsView, DsStatsView, DEFAULT_DS_MAX_BATCH_RECORDS,
    DEFAULT_DS_MAX_CONSUMERS_PER_STREAM, DEFAULT_DS_MAX_READ_LIMIT,
    DEFAULT_DS_MAX_RECORDS_PER_STREAM, DEFAULT_DS_MAX_STREAMS, DEFAULT_DS_SHARDS,
    OFFLINE_SESSION_STREAM_PREFIX,
};

use crate::engine::ClusterEngine;
use crate::error::ClusterError;
use crate::protocol::{ClusterFrame, NodeRole};
use crate::raft::{ApplyOutcome, RaftCommand};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

const DS_COMMIT_TIMEOUT: Duration = Duration::from_secs(5);

/// High-level client handle to the cluster's Raft-replicated Durable Storage subsystem.
#[derive(Clone)]
pub struct ReplicatedDsStore {
    engine: Arc<ClusterEngine>,
    commit_timeout: Duration,
}

impl ReplicatedDsStore {
    /// Attach a [`ReplicatedDsStore`] handle to an existing [`ClusterEngine`].
    pub fn new(engine: Arc<ClusterEngine>) -> Self {
        Self {
            engine,
            commit_timeout: DS_COMMIT_TIMEOUT,
        }
    }

    /// Override the Raft quorum commit / RPC wait timeout for this handle.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.commit_timeout = timeout;
        self
    }

    /// Deterministically compute the logical DS shard index for `stream_id`.
    #[inline]
    pub fn shard_for_stream(&self, stream_id: &str) -> u16 {
        ds_shard_for_stream(stream_id, self.engine.effective_ds_shard_count())
    }

    /// Durably append a batch of records to `stream_id` across a quorum of Core Raft nodes.
    ///
    /// Returns `(first_seq, last_seq)` assigned deterministically by the Raft state machine.
    pub async fn append_batch(
        &self,
        stream_id: impl Into<String>,
        records: Vec<DsInputRecord>,
        max_retention: Option<usize>,
    ) -> Result<(u64, u64), ClusterError> {
        self.append_batch_with_bytes(stream_id, records, max_retention, None)
            .await
    }

    /// Durably append a batch of records with optional record-count and byte-size retention caps.
    pub async fn append_batch_with_bytes(
        &self,
        stream_id: impl Into<String>,
        records: Vec<DsInputRecord>,
        max_records: Option<usize>,
        max_bytes: Option<usize>,
    ) -> Result<(u64, u64), ClusterError> {
        let stream_id = stream_id.into();
        if stream_id.trim().is_empty() {
            return Err(ClusterError::InvalidConfig(
                "stream_id cannot be empty".to_string(),
            ));
        }
        if records.len() > DEFAULT_DS_MAX_BATCH_RECORDS {
            return Err(ClusterError::InvalidConfig(format!(
                "DS batch size {} exceeds maximum {}",
                records.len(),
                DEFAULT_DS_MAX_BATCH_RECORDS
            )));
        }

        if self.engine.is_multi_raft_ds_active() {
            if records.is_empty() {
                return Ok((0, 0));
            }
            let outcome = self
                .engine
                .execute_shard_ds_write(
                    ShardDsCommand::AppendBatch {
                        stream_id,
                        records,
                        max_records,
                        max_bytes,
                    },
                    self.commit_timeout,
                )
                .await?;
            return match outcome {
                ShardDsOutcome::Appended {
                    first_offset,
                    last_offset,
                } => Ok((first_offset, last_offset)),
                ShardDsOutcome::NoOp => Ok((0, 0)),
                other => Err(ClusterError::Operation(format!(
                    "unexpected shard DS outcome for AppendBatch: {other:?}"
                ))),
            };
        }

        if self.engine.config.role == NodeRole::Core && self.engine.is_raft_leader() {
            return self
                .commit_append_on_leader(stream_id, records, max_records)
                .await;
        }
        self.forward_append_to_core(stream_id, records, max_records)
            .await
    }

    /// Durably advance `consumer_id`'s ACK cursor on `stream_id` across a Core Raft quorum.
    ///
    /// When `prune_acked` is `true`, records with `seq <= min(all_cursors)` are pruned from memory
    /// and future snapshots to keep offline session queues compact.
    pub async fn ack_cursor(
        &self,
        stream_id: impl Into<String>,
        consumer_id: impl Into<String>,
        ack_seq: u64,
        prune_acked: bool,
    ) -> Result<u64, ClusterError> {
        let stream_id = stream_id.into();
        let consumer_id = consumer_id.into();
        if stream_id.trim().is_empty() || consumer_id.trim().is_empty() {
            return Err(ClusterError::InvalidConfig(
                "stream_id and consumer_id cannot be empty".to_string(),
            ));
        }

        if self.engine.is_multi_raft_ds_active() {
            let outcome = self
                .engine
                .execute_shard_ds_write(
                    ShardDsCommand::AckCursor {
                        stream_id,
                        consumer_id,
                        ack_seq,
                        prune_acked,
                    },
                    self.commit_timeout,
                )
                .await?;
            return match outcome {
                ShardDsOutcome::CursorAcked { ack_seq } => Ok(ack_seq),
                other => Err(ClusterError::Operation(format!(
                    "unexpected shard DS outcome for AckCursor: {other:?}"
                ))),
            };
        }

        if self.engine.config.role == NodeRole::Core && self.engine.is_raft_leader() {
            return self
                .commit_ack_on_leader(stream_id, consumer_id, ack_seq, prune_acked)
                .await;
        }
        self.forward_ack_to_core(stream_id, consumer_id, ack_seq, prune_acked)
            .await
    }

    /// Durably enforce time, record-count, and byte-size retention caps on `stream_id`.
    pub async fn prune_retention(
        &self,
        stream_id: &str,
        cutoff_ms: Option<u64>,
        max_records: Option<usize>,
        max_bytes: Option<usize>,
    ) -> Result<usize, ClusterError> {
        if !self.engine.is_multi_raft_ds_active() {
            return Ok(0);
        }
        let outcome = self
            .engine
            .execute_shard_ds_write(
                ShardDsCommand::PruneRetention {
                    stream_id: stream_id.to_string(),
                    cutoff_ms,
                    max_records,
                    max_bytes,
                },
                self.commit_timeout,
            )
            .await?;
        match outcome {
            ShardDsOutcome::Pruned { removed } => Ok(removed),
            other => Err(ClusterError::Operation(format!(
                "unexpected shard DS outcome for PruneRetention: {other:?}"
            ))),
        }
    }

    /// Atomically delete `stream_id` and all its records/cursors from its owning DS shard.
    pub async fn delete_stream(&self, stream_id: &str) -> Result<usize, ClusterError> {
        if !self.engine.is_multi_raft_ds_active() {
            return Ok(0);
        }
        let outcome = self
            .engine
            .execute_shard_ds_write(
                ShardDsCommand::DeleteStream {
                    stream_id: stream_id.to_string(),
                },
                self.commit_timeout,
            )
            .await?;
        match outcome {
            ShardDsOutcome::StreamDeleted { removed } => Ok(removed),
            other => Err(ClusterError::Operation(format!(
                "unexpected shard DS outcome for DeleteStream: {other:?}"
            ))),
        }
    }

    /// Read up to `limit` replicated records from `stream_id` strictly after `after_seq`.
    pub async fn read_after(
        &self,
        stream_id: &str,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<DsRecord>, ClusterError> {
        if self.engine.is_multi_raft_ds_active() {
            let res = self
                .engine
                .execute_shard_ds_read(
                    ShardDsQuery::ReadAfter {
                        stream_id: stream_id.to_string(),
                        after_seq,
                        limit,
                    },
                    true,
                    self.commit_timeout,
                )
                .await?;
            return match res {
                ShardDsReadResult::Records(recs) => Ok(recs),
                other => Err(ClusterError::Operation(format!(
                    "unexpected shard DS read result: {other:?}"
                ))),
            };
        }
        if let Some(records) = self.engine.read_local_ds_after(stream_id, after_seq, limit) {
            return Ok(records);
        }
        let (records, _) = self
            .engine
            .rpc_ds_read(stream_id, None, after_seq, limit, self.commit_timeout)
            .await?;
        Ok(records)
    }

    /// Read up to `limit` newest replicated records from `stream_id` in ascending offset order.
    pub async fn latest_records(
        &self,
        stream_id: &str,
        limit: usize,
    ) -> Result<Vec<DsRecord>, ClusterError> {
        if self.engine.is_multi_raft_ds_active() {
            let res = self
                .engine
                .execute_shard_ds_read(
                    ShardDsQuery::Latest {
                        stream_id: stream_id.to_string(),
                        limit,
                    },
                    true,
                    self.commit_timeout,
                )
                .await?;
            return match res {
                ShardDsReadResult::Records(recs) => Ok(recs),
                other => Err(ClusterError::Operation(format!(
                    "unexpected shard DS latest result: {other:?}"
                ))),
            };
        }
        let all = self
            .read_after(stream_id, 0, DEFAULT_DS_MAX_READ_LIMIT)
            .await?;
        let keep = limit.min(all.len());
        Ok(all.into_iter().rev().take(keep).rev().collect())
    }

    /// Query up to `limit` replicated records from `stream_id` whose timestamps fall within
    /// `[from_ms, to_ms]` inclusive, ordered by `(timestamp_ms, seq)`.
    pub async fn query_by_time_range(
        &self,
        stream_id: &str,
        from_ms: u64,
        to_ms: u64,
        limit: usize,
    ) -> Result<Vec<DsRecord>, ClusterError> {
        if from_ms > to_ms {
            return Err(ClusterError::InvalidConfig(format!(
                "invalid time range: from_ms ({from_ms}) > to_ms ({to_ms})"
            )));
        }
        if self.engine.is_multi_raft_ds_active() {
            let res = self
                .engine
                .execute_shard_ds_read(
                    ShardDsQuery::TimeRange {
                        stream_id: stream_id.to_string(),
                        start_ms: from_ms,
                        end_ms: to_ms,
                        limit,
                    },
                    true,
                    self.commit_timeout,
                )
                .await?;
            return match res {
                ShardDsReadResult::Records(recs) => Ok(recs),
                other => Err(ClusterError::Operation(format!(
                    "unexpected shard DS time-range result: {other:?}"
                ))),
            };
        }
        if let Some(records) = self
            .engine
            .query_local_ds_time_range(stream_id, from_ms, to_ms, limit)
        {
            return Ok(records);
        }
        self.engine
            .rpc_ds_time_range(stream_id, from_ms, to_ms, limit, self.commit_timeout)
            .await
    }

    /// Read the durable consumer ACK cursor for `(stream_id, consumer_id)` (`0` when unset).
    pub async fn cursor(&self, stream_id: &str, consumer_id: &str) -> Result<u64, ClusterError> {
        Ok(self.cursor_opt(stream_id, consumer_id).await?.unwrap_or(0))
    }

    /// Read the durable consumer ACK cursor for `(stream_id, consumer_id)` (`None` when unset).
    pub async fn cursor_opt(
        &self,
        stream_id: &str,
        consumer_id: &str,
    ) -> Result<Option<u64>, ClusterError> {
        if self.engine.is_multi_raft_ds_active() {
            let res = self
                .engine
                .execute_shard_ds_read(
                    ShardDsQuery::ReadCursor {
                        stream_id: stream_id.to_string(),
                        consumer_id: consumer_id.to_string(),
                    },
                    true,
                    self.commit_timeout,
                )
                .await?;
            return match res {
                ShardDsReadResult::Cursor(cur) => Ok(cur),
                other => Err(ClusterError::Operation(format!(
                    "unexpected shard DS cursor result: {other:?}"
                ))),
            };
        }
        if let Some(cur) = self.engine.read_local_ds_cursor(stream_id, consumer_id) {
            return Ok((cur > 0).then_some(cur));
        }
        let (_, cursor) = self
            .engine
            .rpc_ds_read(stream_id, Some(consumer_id), 0, 0, self.commit_timeout)
            .await?;
        Ok((cursor > 0).then_some(cursor))
    }

    /// List all durable consumer cursors for `stream_id`.
    pub async fn list_cursors(
        &self,
        stream_id: &str,
    ) -> Result<BTreeMap<String, u64>, ClusterError> {
        if self.engine.is_multi_raft_ds_active() {
            let res = self
                .engine
                .execute_shard_ds_read(
                    ShardDsQuery::ListCursors {
                        stream_id: stream_id.to_string(),
                    },
                    true,
                    self.commit_timeout,
                )
                .await?;
            return match res {
                ShardDsReadResult::Cursors(map) => Ok(map),
                other => Err(ClusterError::Operation(format!(
                    "unexpected shard DS cursors result: {other:?}"
                ))),
            };
        }
        Ok(BTreeMap::new())
    }

    /// Fetch an atomic summary of `stream_id` from its owning Multi-Raft DS shard leader.
    pub async fn stream_summary(
        &self,
        stream_id: &str,
    ) -> Result<ShardDsStreamSummary, ClusterError> {
        if self.engine.is_multi_raft_ds_active() {
            let res = self
                .engine
                .execute_shard_ds_read(
                    ShardDsQuery::StreamSummary {
                        stream_id: stream_id.to_string(),
                    },
                    true,
                    self.commit_timeout,
                )
                .await?;
            return match res {
                ShardDsReadResult::Summary(sum) => Ok(sum),
                other => Err(ClusterError::Operation(format!(
                    "unexpected shard DS summary result: {other:?}"
                ))),
            };
        }
        Ok(ShardDsStreamSummary::default())
    }

    /// Enqueue offline QoS 1/2 messages for `client_id` into its replicated durable session queue.
    pub async fn enqueue_offline_messages(
        &self,
        client_id: &str,
        records: Vec<DsInputRecord>,
        max_queue_len: Option<usize>,
    ) -> Result<(u64, u64), ClusterError> {
        let stream_id = offline_session_stream_id(client_id);
        self.append_batch(stream_id, records, max_queue_len).await
    }

    /// Fetch up to `limit` unacknowledged offline messages strictly after `client_id`'s cursor.
    pub async fn fetch_offline_messages(
        &self,
        client_id: &str,
        limit: usize,
    ) -> Result<Vec<DsRecord>, ClusterError> {
        let stream_id = offline_session_stream_id(client_id);
        let cur = self.cursor(&stream_id, client_id).await?;
        self.read_after(&stream_id, cur, limit).await
    }

    /// Acknowledge delivery of offline messages up to `ack_seq` and prune acknowledged records.
    pub async fn ack_offline_messages(
        &self,
        client_id: &str,
        ack_seq: u64,
    ) -> Result<u64, ClusterError> {
        let stream_id = offline_session_stream_id(client_id);
        self.ack_cursor(stream_id, client_id, ack_seq, true).await
    }

    /// Return diagnostic statistics for the local Core's replicated DS state (or defaults on Replicants).
    pub fn local_stats(&self) -> DsStatsView {
        self.engine.local_ds_stats().unwrap_or_default()
    }

    /// Return per-shard distribution counters for the local Core's replicated DS state.
    pub fn local_shard_stats(&self) -> Vec<DsShardStatsView> {
        self.engine.local_ds_shard_stats().unwrap_or_default()
    }

    async fn commit_append_on_leader(
        &self,
        stream_id: String,
        records: Vec<DsInputRecord>,
        max_retention: Option<usize>,
    ) -> Result<(u64, u64), ClusterError> {
        let cmd = RaftCommand::DsAppendBatch {
            stream_id,
            records,
            max_retention,
        };
        match self
            .engine
            .commit_raft_command(cmd, self.commit_timeout)
            .await?
        {
            ApplyOutcome::DsBatchAppended {
                first_seq,
                last_seq,
                ..
            } => Ok((first_seq, last_seq)),
            other => Err(ClusterError::Operation(format!(
                "unexpected Raft outcome for DsAppendBatch: {:?}",
                other
            ))),
        }
    }

    async fn commit_ack_on_leader(
        &self,
        stream_id: String,
        consumer_id: String,
        ack_seq: u64,
        prune_acked: bool,
    ) -> Result<u64, ClusterError> {
        let cmd = RaftCommand::DsAckCursor {
            stream_id,
            consumer_id,
            ack_seq,
            prune_acked,
        };
        match self
            .engine
            .commit_raft_command(cmd, self.commit_timeout)
            .await?
        {
            ApplyOutcome::DsCursorAcked { ack_seq, .. } => Ok(ack_seq),
            other => Err(ClusterError::Operation(format!(
                "unexpected Raft outcome for DsAckCursor: {:?}",
                other
            ))),
        }
    }

    async fn forward_append_to_core(
        &self,
        stream_id: String,
        records: Vec<DsInputRecord>,
        max_retention: Option<usize>,
    ) -> Result<(u64, u64), ClusterError> {
        let resp = self
            .engine
            .rpc_ds_write(
                |req_id| ClusterFrame::DsAppendReq {
                    req_id,
                    stream_id,
                    records,
                    max_retention,
                },
                self.commit_timeout,
            )
            .await?;
        match resp {
            ClusterFrame::DsWriteResp {
                ok: true,
                first_seq,
                last_seq,
                ..
            } => Ok((first_seq, last_seq)),
            ClusterFrame::DsWriteResp { error, .. } => {
                Err(ClusterError::Operation(error.unwrap_or_else(|| {
                    "remote Core DS append rejected".to_string()
                })))
            }
            _ => Err(ClusterError::Operation(
                "unexpected RPC response for DsAppendReq".to_string(),
            )),
        }
    }

    async fn forward_ack_to_core(
        &self,
        stream_id: String,
        consumer_id: String,
        ack_seq: u64,
        prune_acked: bool,
    ) -> Result<u64, ClusterError> {
        let resp = self
            .engine
            .rpc_ds_write(
                |req_id| ClusterFrame::DsAckReq {
                    req_id,
                    stream_id,
                    consumer_id,
                    ack_seq,
                    prune_acked,
                },
                self.commit_timeout,
            )
            .await?;
        match resp {
            ClusterFrame::DsWriteResp {
                ok: true, last_seq, ..
            } => Ok(last_seq),
            ClusterFrame::DsWriteResp { error, .. } => {
                Err(ClusterError::Operation(error.unwrap_or_else(|| {
                    "remote Core DS cursor ack rejected".to_string()
                })))
            }
            _ => Err(ClusterError::Operation(
                "unexpected RPC response for DsAckReq".to_string(),
            )),
        }
    }
}
