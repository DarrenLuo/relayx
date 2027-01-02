//! Replicated Durable Storage (`emqx_ds`) local accessors and Core RPC handlers on [`ClusterEngine`].

use super::route_sync::SyncCompressionMetricsView;
#[cfg(feature = "multi-raft-ds")]
use super::MAX_CLUSTER_FRAME_SIZE;
use super::{ClusterEngine, PeerLink};
use crate::bpapi::CapabilityFlags;
use crate::error::ClusterError;
use crate::protocol::{ClusterFrame, NodeInfo, NodeRole};
use crate::raft::{ApplyOutcome, RaftCommand};
#[cfg(feature = "multi-raft-ds")]
use crate::replicated_ds::lsm_store::{ShardRaftRpcReqPayload, ShardRaftRpcRespPayload};
use crate::replicated_ds::{
    DsRecord, DsShardStatsView, DsState, DsStatsView, ReplicatedDsStore,
    DEFAULT_DS_MAX_BATCH_RECORDS, DEFAULT_DS_SHARDS,
};
#[cfg(feature = "multi-raft-ds")]
use crate::replicated_ds::{MultiRaftDsConfig, MultiRaftDsEngine};
#[cfg(feature = "multi-raft-ds")]
use bincode::Options;
#[cfg(feature = "multi-raft-ds")]
use std::io;
#[cfg(feature = "multi-raft-ds")]
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const DS_READ_RESP_MAX_BYTES: usize = 16 * 1024 * 1024;
// Enum discriminant, request id, vector length and cursor.
pub(super) const DS_RECORD_BUDGET: usize = DS_READ_RESP_MAX_BYTES - (4 + 8 + 8 + 8);

pub(super) const DS_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const DS_LEADER_UNSUPPORTED: &str = "Raft leader did not negotiate REPLICATED_DS";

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
    #[cfg(feature = "multi-raft-ds")]
    pub fn multi_raft_ds(&self) -> Option<Arc<MultiRaftDsEngine>> {
        self.multi_raft_ds.read().clone()
    }

    /// Open (or replace) the sharded Multi-Raft `fjall` Durable Storage engine on this Core node.
    #[cfg(feature = "multi-raft-ds")]
    pub async fn enable_multi_raft_ds(
        self: &Arc<Self>,
        shard_count: u16,
        data_dir: impl AsRef<Path>,
    ) -> Result<Arc<MultiRaftDsEngine>, ClusterError> {
        if self.config.role != NodeRole::Core {
            return Err(ClusterError::NotCoreNode);
        }
        let cfg = MultiRaftDsConfig {
            node_id: self.config.node_id.clone(),
            advertise_addr: self.config.advertise_addr.clone(),
            shard_count,
            data_dir: data_dir.as_ref().to_path_buf(),
            initial_voters: self.options.core_voters.clone(),
            has_external_peers: self.has_external_peers(),
            sync_writes: self.options.raft_fsync,
            raft_config: self.options.raft.clone(),
        };
        let engine = MultiRaftDsEngine::open_for_cluster(cfg, Arc::downgrade(self)).await?;
        let prev = self.multi_raft_ds.write().replace(Arc::clone(&engine));
        if let Some(old) = prev {
            old.shutdown().await;
        }
        self.mq.hydrate_from_multi_raft_ds(&engine).await;
        if self.shard_ds_write_txs.read().len() != usize::from(engine.shard_count()) {
            if let Some(stop) = self.shutdown_rx.lock().clone() {
                self.spawn_shard_ds_writers(stop);
            }
        }
        self.shard_reconcile_notify.notify_one();
        Ok(engine)
    }

    #[cfg(feature = "multi-raft-ds")]
    pub(crate) async fn send_shard_raft_rpc(
        &self,
        target_node_id: &str,
        shard_id: u16,
        req: ShardRaftRpcReqPayload,
        timeout: Duration,
    ) -> io::Result<ShardRaftRpcRespPayload> {
        if self.left_cluster.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "local node left cluster",
            ));
        }
        let Some(link) = self
            .links
            .get(target_node_id)
            .map(|l| Arc::clone(l.value()))
        else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("peer '{target_node_id}' is not connected"),
            ));
        };
        if !link
            .negotiation
            .negotiated_capabilities
            .contains(CapabilityFlags::MULTI_RAFT_DS)
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("peer '{target_node_id}' does not support MULTI_RAFT_DS"),
            ));
        }
        let codec = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit((MAX_CLUSTER_FRAME_SIZE - 1024) as u64);
        let payload = codec
            .serialize(&req)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let frame = ClusterFrame::ShardRaftRpcReq {
            req_id,
            shard_id,
            from_node: self.config.node_id.clone(),
            payload,
        };
        let resp_frame = self
            .rpc_call_shard(&link, req_id, frame, timeout)
            .await
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("Shard {shard_id} Raft RPC to '{target_node_id}' timed out"),
                )
            })?;
        match resp_frame {
            ClusterFrame::ShardRaftRpcResp {
                payload,
                error: Some(msg),
                ..
            } => {
                let kind = if msg.contains("overload") {
                    io::ErrorKind::WouldBlock
                } else if msg.contains("out of range") {
                    io::ErrorKind::NotFound
                } else if msg.contains("not enabled") || msg.contains("without multi-raft-ds") {
                    io::ErrorKind::Unsupported
                } else {
                    io::ErrorKind::Other
                };
                let _ = payload;
                Err(io::Error::new(kind, msg))
            }
            ClusterFrame::ShardRaftRpcResp {
                payload,
                error: None,
                ..
            } => codec
                .deserialize(&payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected frame in response to ShardRaftRpcReq",
            )),
        }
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

    fn pick_ds_link(&self, write: bool) -> Result<Arc<PeerLink>, ClusterError> {
        let required = CapabilityFlags::REPLICATED_DS;
        if let Some(leader) = self.pick_strict_leader_link(None) {
            if leader
                .negotiation
                .negotiated_capabilities
                .contains(required)
            {
                return Ok(leader);
            }
            if write {
                return Err(ClusterError::Operation(DS_LEADER_UNSUPPORTED.into()));
            }
        }

        let core = self.pick_core_link_with_cap(required);
        if core.is_none() && self.pick_core_link().is_some() {
            return Err(ClusterError::Operation(
                "no Core peer negotiated REPLICATED_DS".into(),
            ));
        }
        // Only Replicants can send writes via an arbitrary Core.
        if write && self.config.role == NodeRole::Core {
            return Err(ClusterError::NotLeader {
                leader_hint: self.raft_handle().and_then(|handle| handle.leader_id()),
            });
        }
        core.ok_or_else(|| ClusterError::Operation("no Core peer available for DS RPC".into()))
    }

    pub(crate) async fn rpc_ds_write<F>(
        &self,
        build_frame: F,
        timeout: Duration,
    ) -> Result<ClusterFrame, ClusterError>
    where
        F: FnOnce(u64) -> ClusterFrame,
    {
        let core_link = self.pick_ds_link(true)?;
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
        let core_link = self.pick_ds_link(false)?;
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
        let core_link = self.pick_ds_link(false)?;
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

    fn respond_ds_read(
        &self,
        link: &PeerLink,
        req_id: u64,
        read: impl FnOnce(&DsState) -> (Vec<DsRecord>, u64),
    ) {
        let (records, cursor) = self
            .shared_sm
            .as_ref()
            .map(|sm| sm.with_state(|s| read(&s.ds)))
            .unwrap_or_default();
        let _ = link.ctrl_tx.try_send(ClusterFrame::DsReadResp {
            req_id,
            records,
            cursor,
        });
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
            ClusterFrame::DsReadReq { .. } | ClusterFrame::DsTimeRangeReq { .. } => {
                self.handle_ds_read(link, frame)
            }
            ClusterFrame::ShardDsWriteReq {
                req_id,
                forwarded,
                cmd,
            } => self.handle_shard_ds_write_req(link, req_id, forwarded, cmd),
            ClusterFrame::ShardDsReadReq {
                req_id,
                forwarded,
                linearizable,
                query,
            } => self.handle_shard_ds_read_req(link, req_id, forwarded, linearizable, query),
            ClusterFrame::ConfigPatchReq { req_id, .. }
            | ClusterFrame::ConfigUnsetReq { req_id, .. } => {
                self.spawn_config_handler(link, req_id, frame);
            }
            ClusterFrame::DsWriteResp { req_id, .. }
            | ClusterFrame::DsReadResp { req_id, .. }
            | ClusterFrame::ShardDsWriteResp { req_id, .. }
            | ClusterFrame::ShardDsReadResp { req_id, .. }
            | ClusterFrame::ConfigPatchResp { req_id, .. } => link.complete_rpc(req_id, frame),
            _ => {}
        }
    }

    fn handle_ds_read(self: &Arc<Self>, link: &Arc<PeerLink>, mut frame: ClusterFrame) {
        // A follower can still be applying a write already acknowledged to this Replicant.
        // Forward only the first hop and only to a negotiated DS leader.
        if link.info.role == NodeRole::Replicant {
            if let Some(leader) = self.pick_strict_leader_link(None).filter(|peer| {
                peer.negotiation
                    .negotiated_capabilities
                    .contains(CapabilityFlags::REPLICATED_DS)
            }) {
                let forwarded = self.next_req_id.fetch_add(1, Ordering::Relaxed);
                let original = match &mut frame {
                    ClusterFrame::DsReadReq { req_id, .. }
                    | ClusterFrame::DsTimeRangeReq { req_id, .. } => {
                        std::mem::replace(req_id, forwarded)
                    }
                    _ => unreachable!(),
                };
                let engine = Arc::clone(self);
                let requester = Arc::clone(link);
                self.spawn_general_rpc(link, || None, async move {
                    if let Some(ClusterFrame::DsReadResp {
                        records, cursor, ..
                    }) = engine
                        .rpc_call(&leader, forwarded, frame, DS_RPC_TIMEOUT)
                        .await
                    {
                        let _ = requester.ctrl_tx.try_send(ClusterFrame::DsReadResp {
                            req_id: original,
                            records,
                            cursor,
                        });
                    }
                });
                return;
            }
        }
        let Ok(_permit) = self.general_rpc_sem.try_acquire() else {
            tracing::warn!(peer = %link.info.node_id, "cluster RPC overload");
            return;
        };
        match frame {
            ClusterFrame::DsReadReq {
                req_id,
                stream_id,
                consumer_id,
                after_seq,
                limit,
            } => {
                self.respond_ds_read(link, req_id, |ds| {
                    let records =
                        ds.read_after_bounded_bytes(&stream_id, after_seq, limit, DS_RECORD_BUDGET);
                    let cursor = consumer_id
                        .as_deref()
                        .map_or(0, |cid| ds.cursor(&stream_id, cid));
                    (records, cursor)
                });
            }
            ClusterFrame::DsTimeRangeReq {
                req_id,
                stream_id,
                from_ms,
                to_ms,
                limit,
            } => {
                self.respond_ds_read(link, req_id, |ds| {
                    let records = ds.query_by_time_range_bounded_bytes(
                        &stream_id,
                        from_ms,
                        to_ms,
                        limit,
                        DS_RECORD_BUDGET,
                    );
                    (records, 0)
                });
            }

            _ => unreachable!(),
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
        self.spawn_general_rpc(
            link,
            || Some(ds_err_resp(req_id, "cluster RPC overload".into())),
            async move {
                let resp = eng
                    .execute_or_forward_ds_write(req_id, &link_c.info, cmd)
                    .await;
                let _ = link_c.ctrl_tx.try_send(resp);
            },
        );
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
        if !leader_link
            .negotiation
            .negotiated_capabilities
            .contains(CapabilityFlags::REPLICATED_DS)
        {
            return ds_err_resp(req_id, DS_LEADER_UNSUPPORTED.into());
        }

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

#[test]
fn ds_rpc_pages_include_wire_overhead() {
    use crate::replicated_ds::{DsInputRecord, DsState};
    let input = DsInputRecord {
        topic: "a".into(),
        payload: vec![0; 8 * 1024 * 1024],
        qos: 1,
        retain: false,
        timestamp_ms: 10,
        expiry_interval_secs: None,
    };
    let mut ds = DsState::default();
    ds.append_batch("x", &[input.clone(), input], None);
    let records = ds.read_after_bounded_bytes("x", 0, 2, DS_RECORD_BUDGET);
    assert_eq!(records.len(), 1);
    assert_eq!(
        ds.read_after_bounded_bytes("x", records[0].seq, 2, DS_RECORD_BUDGET)[0].seq,
        2
    );
    assert_eq!(
        ds.query_by_time_range_bounded_bytes("x", 0, 11, 2, DS_RECORD_BUDGET)
            .len(),
        1
    );
    let frame = ClusterFrame::DsReadResp {
        req_id: 1,
        records,
        cursor: 0,
    };
    assert!(bincode::serialized_size(&frame).unwrap() <= DS_READ_RESP_MAX_BYTES as u64);
}
