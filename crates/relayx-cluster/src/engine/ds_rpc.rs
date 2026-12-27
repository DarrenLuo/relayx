//! Replicated Durable Storage (`emqx_ds`) local accessors and Core RPC handlers on [`ClusterEngine`].

use super::route_sync::SyncCompressionMetricsView;
use super::{ClusterEngine, PeerLink};
use crate::error::ClusterError;
use crate::protocol::{ClusterFrame, NodeInfo, NodeRole};
use crate::raft::{ApplyOutcome, RaftCommand};
use crate::replicated_ds::{
    DsRecord, DsShardStatsView, DsStatsView, MultiRaftDsEngine, ReplicatedDsStore,
    DEFAULT_DS_MAX_BATCH_RECORDS, DEFAULT_DS_SHARDS,
};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const DS_RPC_TIMEOUT: Duration = Duration::from_secs(5);

impl ClusterEngine {
    /// Obtain a high-level [`ReplicatedDsStore`] handle backed by this cluster engine.
    pub fn replicated_ds(self: &Arc<Self>) -> ReplicatedDsStore {
        ReplicatedDsStore::new(Arc::clone(self))
    }

    /// Snapshot Core -> Replicant compressed route & snapshot sync telemetry.
    pub fn sync_compression_metrics(&self) -> SyncCompressionMetricsView {
        self.sync_compression.snapshot()
    }

    /// Return the active sharded Multi-Raft `fjall` Durable Storage engine, if enabled.
    pub fn multi_raft_ds(&self) -> Option<Arc<MultiRaftDsEngine>> {
        self.multi_raft_ds.read().clone()
    }

    /// Open (or replace) the sharded Multi-Raft `fjall` Durable Storage engine on this node.
    pub async fn enable_multi_raft_ds(
        &self,
        shard_count: u16,
        data_dir: impl AsRef<Path>,
    ) -> Result<Arc<MultiRaftDsEngine>, ClusterError> {
        let engine = MultiRaftDsEngine::open_with_sync(
            self.config.node_id.clone(),
            shard_count,
            data_dir,
            self.options.raft_fsync,
        )
        .await?;
        let prev = self.multi_raft_ds.write().replace(Arc::clone(&engine));
        if let Some(old) = prev {
            old.shutdown().await;
        }
        Ok(engine)
    }

    pub(crate) fn read_local_ds_after(
        &self,
        stream_id: &str,
        after_seq: u64,
        limit: usize,
    ) -> Option<Vec<DsRecord>> {
        self.shared_sm
            .as_ref()
            .map(|sm| sm.with_state(|s| s.ds.read_after(stream_id, after_seq, limit)))
    }

    pub(crate) fn read_local_ds_cursor(&self, stream_id: &str, consumer_id: &str) -> Option<u64> {
        self.shared_sm
            .as_ref()
            .map(|sm| sm.with_state(|s| s.ds.cursor(stream_id, consumer_id)))
    }

    pub(crate) fn local_ds_stats(&self) -> Option<DsStatsView> {
        self.shared_sm
            .as_ref()
            .map(|sm| sm.with_state(|s| s.ds.stats()))
    }

    pub(crate) fn local_ds_shard_count(&self) -> u16 {
        self.shared_sm
            .as_ref()
            .map(|sm| sm.with_state(|s| s.ds.shard_count()))
            .unwrap_or(DEFAULT_DS_SHARDS)
    }

    pub(crate) fn local_ds_shard_stats(&self) -> Option<Vec<DsShardStatsView>> {
        self.shared_sm
            .as_ref()
            .map(|sm| sm.with_state(|s| s.ds.shard_stats()))
    }

    pub(crate) fn query_local_ds_time_range(
        &self,
        stream_id: &str,
        from_ms: u64,
        to_ms: u64,
        limit: usize,
    ) -> Option<Vec<DsRecord>> {
        self.shared_sm
            .as_ref()
            .map(|sm| sm.with_state(|s| s.ds.query_by_time_range(stream_id, from_ms, to_ms, limit)))
    }

    pub(crate) async fn rpc_ds_write<F>(
        &self,
        build_frame: F,
        timeout: Duration,
    ) -> Result<ClusterFrame, ClusterError>
    where
        F: FnOnce(u64) -> ClusterFrame,
    {
        let core_link = if let Some(handle) = self.raft_handle() {
            self.pick_strict_leader_link(None)
                .ok_or_else(|| ClusterError::NotLeader {
                    leader_hint: handle.leader_id(),
                })?
        } else {
            self.pick_core_link().ok_or_else(|| {
                ClusterError::Operation("no Core peer available for DS write".into())
            })?
        };
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        self.rpc_call(&core_link, req_id, build_frame(req_id), timeout)
            .await
            .ok_or_else(|| ClusterError::Timeout("Core DS write RPC timed out".into()))
    }

    pub(crate) async fn rpc_ds_read(
        &self,
        stream_id: &str,
        consumer_id: Option<&str>,
        after_seq: u64,
        limit: usize,
        timeout: Duration,
    ) -> Result<(Vec<DsRecord>, u64), ClusterError> {
        let core_link = self
            .pick_strict_leader_link(None)
            .or_else(|| self.pick_core_link())
            .ok_or_else(|| ClusterError::Operation("no Core peer available for DS read".into()))?;
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let frame = ClusterFrame::DsReadReq {
            req_id,
            stream_id: stream_id.to_string(),
            consumer_id: consumer_id.map(str::to_string),
            after_seq,
            limit,
        };
        match self.rpc_call(&core_link, req_id, frame, timeout).await {
            Some(ClusterFrame::DsReadResp {
                records, cursor, ..
            }) => Ok((records, cursor)),
            Some(_) => Err(ClusterError::Operation(
                "unexpected response to DsReadReq".into(),
            )),
            None => Err(ClusterError::Timeout("Core DS read RPC timed out".into())),
        }
    }

    pub(crate) async fn rpc_ds_time_range(
        &self,
        stream_id: &str,
        from_ms: u64,
        to_ms: u64,
        limit: usize,
        timeout: Duration,
    ) -> Result<Vec<DsRecord>, ClusterError> {
        let core_link = self
            .pick_strict_leader_link(None)
            .or_else(|| self.pick_core_link())
            .ok_or_else(|| {
                ClusterError::Operation("no Core peer available for DS time query".into())
            })?;
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let frame = ClusterFrame::DsTimeRangeReq {
            req_id,
            stream_id: stream_id.to_string(),
            from_ms,
            to_ms,
            limit,
        };
        match self.rpc_call(&core_link, req_id, frame, timeout).await {
            Some(ClusterFrame::DsReadResp { records, .. }) => Ok(records),
            Some(_) => Err(ClusterError::Operation(
                "unexpected response to DsTimeRangeReq".into(),
            )),
            None => Err(ClusterError::Timeout(
                "Core DS time-range RPC timed out".into(),
            )),
        }
    }

    pub(super) fn handle_ds_rpc_frame(self: &Arc<Self>, link: &Arc<PeerLink>, frame: ClusterFrame) {
        match frame {
            ClusterFrame::DsAppendReq {
                req_id,
                stream_id,
                records,
                max_retention,
            } => {
                if records.len() > DEFAULT_DS_MAX_BATCH_RECORDS {
                    let _ = link.ctrl_tx.try_send(ds_err_resp(
                        req_id,
                        format!("DS batch size {} exceeds cap", records.len()),
                    ));
                    return;
                }
                self.spawn_ds_write_handler(
                    link,
                    req_id,
                    RaftCommand::DsAppendBatch {
                        stream_id,
                        records,
                        max_retention,
                    },
                );
            }
            ClusterFrame::DsAckReq {
                req_id,
                stream_id,
                consumer_id,
                ack_seq,
                prune_acked,
            } => self.spawn_ds_write_handler(
                link,
                req_id,
                RaftCommand::DsAckCursor {
                    stream_id,
                    consumer_id,
                    ack_seq,
                    prune_acked,
                },
            ),
            ClusterFrame::DsReadReq {
                req_id,
                stream_id,
                consumer_id,
                after_seq,
                limit,
            } => {
                let records = self
                    .read_local_ds_after(&stream_id, after_seq, limit)
                    .unwrap_or_default();
                let cursor = consumer_id
                    .as_deref()
                    .and_then(|cid| self.read_local_ds_cursor(&stream_id, cid))
                    .unwrap_or(0);
                let _ = link.ctrl_tx.try_send(ClusterFrame::DsReadResp {
                    req_id,
                    records,
                    cursor,
                });
            }
            ClusterFrame::DsTimeRangeReq {
                req_id,
                stream_id,
                from_ms,
                to_ms,
                limit,
            } => {
                let records = self
                    .query_local_ds_time_range(&stream_id, from_ms, to_ms, limit)
                    .unwrap_or_default();
                let _ = link.ctrl_tx.try_send(ClusterFrame::DsReadResp {
                    req_id,
                    records,
                    cursor: 0,
                });
            }
            ClusterFrame::ConfigPatchReq { req_id, patch } => {
                self.spawn_config_patch_handler(link, req_id, patch);
            }
            ClusterFrame::DsWriteResp { req_id, .. }
            | ClusterFrame::DsReadResp { req_id, .. }
            | ClusterFrame::ConfigPatchResp { req_id, .. } => {
                if let Some((_, waiter)) = self.pending_rpcs.remove(&req_id) {
                    let _ = waiter.send(frame);
                }
            }
            _ => {}
        }
    }

    fn spawn_ds_write_handler(
        self: &Arc<Self>,
        link: &Arc<PeerLink>,
        req_id: u64,
        cmd: RaftCommand,
    ) {
        let eng = Arc::clone(self);
        let link_c = Arc::clone(link);
        tokio::spawn(async move {
            let resp = eng
                .execute_or_forward_ds_write(req_id, &link_c.info, cmd)
                .await;
            let _ = link_c.ctrl_tx.try_send(resp);
        });
    }

    async fn execute_or_forward_ds_write(
        &self,
        req_id: u64,
        sender: &NodeInfo,
        cmd: RaftCommand,
    ) -> ClusterFrame {
        if self.is_raft_leader() {
            return match self.commit_raft_command(cmd, DS_RPC_TIMEOUT).await {
                Ok(ApplyOutcome::DsBatchAppended {
                    first_seq,
                    last_seq,
                    ..
                }) => ClusterFrame::DsWriteResp {
                    req_id,
                    ok: true,
                    first_seq,
                    last_seq,
                    error: None,
                },
                Ok(ApplyOutcome::DsCursorAcked { ack_seq, .. }) => ClusterFrame::DsWriteResp {
                    req_id,
                    ok: true,
                    first_seq: ack_seq,
                    last_seq: ack_seq,
                    error: None,
                },
                Ok(_) => ds_err_resp(req_id, "unexpected DS Raft apply outcome".into()),
                Err(err) => ds_err_resp(req_id, err.to_string()),
            };
        }

        // Strict single-hop forwarding guard: only relay a Replicant's write directly to a known
        // Raft leader (never bounce Core-to-Core or forward during leaderless elections).
        if sender.role != NodeRole::Replicant {
            return ds_err_resp(req_id, "no Raft leader available for DS write".into());
        }
        let Some(leader_link) = self.pick_strict_leader_link(Some(sender.node_id.as_str())) else {
            return ds_err_resp(req_id, "no Raft leader elected".into());
        };

        let fwd_req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let Some(fwd_frame) = ds_command_to_frame(fwd_req_id, cmd) else {
            return ds_err_resp(req_id, "invalid DS command".into());
        };
        match self
            .rpc_call(&leader_link, fwd_req_id, fwd_frame, DS_RPC_TIMEOUT)
            .await
        {
            Some(ClusterFrame::DsWriteResp {
                ok,
                first_seq,
                last_seq,
                error,
                ..
            }) => ClusterFrame::DsWriteResp {
                req_id,
                ok,
                first_seq,
                last_seq,
                error,
            },
            _ => ds_err_resp(req_id, "leader DS write RPC failed or timed out".into()),
        }
    }
}

fn ds_err_resp(req_id: u64, message: String) -> ClusterFrame {
    ClusterFrame::DsWriteResp {
        req_id,
        ok: false,
        first_seq: 0,
        last_seq: 0,
        error: Some(message),
    }
}

fn ds_command_to_frame(req_id: u64, cmd: RaftCommand) -> Option<ClusterFrame> {
    match cmd {
        RaftCommand::DsAppendBatch {
            stream_id,
            records,
            max_retention,
        } => Some(ClusterFrame::DsAppendReq {
            req_id,
            stream_id,
            records,
            max_retention,
        }),
        RaftCommand::DsAckCursor {
            stream_id,
            consumer_id,
            ack_seq,
            prune_acked,
        } => Some(ClusterFrame::DsAckReq {
            req_id,
            stream_id,
            consumer_id,
            ack_seq,
            prune_acked,
        }),
        _ => None,
    }
}
