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
#[cfg(test)]
mod tests;
pub mod types;

#[cfg(feature = "multi-raft-ds")]
pub use lsm_store::{
    ShardDsCommand, ShardDsOutcome, ShardLsmLogStore, ShardLsmPartitions, ShardLsmStateMachine,
    ShardRaftTypeConfig,
};
#[cfg(feature = "multi-raft-ds")]
pub use multi_raft::{
    MultiRaftDsConfig, MultiRaftDsEngine, ShardRaftMetrics, MAX_MULTI_RAFT_SHARDS,
};
pub use shard::{DsState, DsStreamState};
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
        ds_shard_for_stream(stream_id, self.engine.local_ds_shard_count())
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

        if self.engine.config.role == NodeRole::Core && self.engine.is_raft_leader() {
            return self
                .commit_append_on_leader(stream_id, records, max_retention)
                .await;
        }
        self.forward_append_to_core(stream_id, records, max_retention)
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

        if self.engine.config.role == NodeRole::Core && self.engine.is_raft_leader() {
            return self
                .commit_ack_on_leader(stream_id, consumer_id, ack_seq, prune_acked)
                .await;
        }
        self.forward_ack_to_core(stream_id, consumer_id, ack_seq, prune_acked)
            .await
    }

    /// Read up to `limit` replicated records from `stream_id` strictly after `after_seq`.
    pub async fn read_after(
        &self,
        stream_id: &str,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<DsRecord>, ClusterError> {
        if let Some(records) = self.engine.read_local_ds_after(stream_id, after_seq, limit) {
            return Ok(records);
        }
        let (records, _) = self
            .engine
            .rpc_ds_read(stream_id, None, after_seq, limit, self.commit_timeout)
            .await?;
        Ok(records)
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

    /// Read the durable consumer ACK cursor for `(stream_id, consumer_id)`.
    pub async fn cursor(&self, stream_id: &str, consumer_id: &str) -> Result<u64, ClusterError> {
        if let Some(cur) = self.engine.read_local_ds_cursor(stream_id, consumer_id) {
            return Ok(cur);
        }
        let (_, cursor) = self
            .engine
            .rpc_ds_read(stream_id, Some(consumer_id), 0, 0, self.commit_timeout)
            .await?;
        Ok(cursor)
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
