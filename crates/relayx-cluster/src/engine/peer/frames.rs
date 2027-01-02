//! Inbound cluster control-frame and RPC dispatch handlers.

use crate::engine::replication::op_to_rlog;
use crate::engine::route_sync::decode_compressed_frame;
use crate::engine::{ClusterEngine, PeerLink};
use crate::protocol::{ClusterFrame, NodeInfo, NodeRole, RlogEntry};
use crate::raft::RaftCommand;
use std::sync::atomic::Ordering;
use std::sync::Arc;

impl ClusterEngine {
    pub(in crate::engine) async fn handle_peer_frame(
        self: &Arc<Self>,
        remote_id: &str,
        link: &Arc<PeerLink>,
        frame: ClusterFrame,
    ) {
        let frame = match frame {
            ClusterFrame::CompressedFrame {
                uncompressed_len,
                payload,
            } => match decode_compressed_frame(uncompressed_len, &payload) {
                Ok(inner) => {
                    self.sync_compression.record_decompressed_ok();
                    inner
                }
                Err(err) => {
                    self.sync_compression.record_decompression_rejected();
                    tracing::warn!(
                        peer = remote_id,
                        "Rejected inbound CompressedFrame: {}",
                        err
                    );
                    link.require_resnapshot("invalid compressed feed");
                    return;
                }
            },
            other => other,
        };
        match frame {
            ClusterFrame::SnapshotChunk { .. } => self.receive_snapshot_chunk(link, frame),
            ClusterFrame::RlogBatch { .. } | ClusterFrame::HelloAck { .. }
                if link.snapshot_rx.lock().take().is_some() =>
            {
                link.require_resnapshot("metadata interrupted snapshot");
            }
            ClusterFrame::ForwardBatch(_)
            | ClusterFrame::ForwardReliableBatch { .. }
            | ClusterFrame::ForwardBatchAck { .. }
            | ClusterFrame::SharedForward { .. } => self.handle_data_frame(link, frame),
            ClusterFrame::Heartbeat { .. }
            | ClusterFrame::HeartbeatAck { .. }
            | ClusterFrame::RouteDeltaPush { .. }
            | ClusterFrame::RlogBatch { .. }
            | ClusterFrame::RetainedPut(_)
            | ClusterFrame::RetainedDel(_)
            | ClusterFrame::MetadataWrite { .. }
            | ClusterFrame::RaftRpc(_)
            | ClusterFrame::RaftRpcReq { .. }
            | ClusterFrame::RaftRpcResp { .. }
            | ClusterFrame::ShardRaftRpcReq { .. }
            | ClusterFrame::ShardRaftRpcResp { .. }
            | ClusterFrame::ClusterLeave { .. } => {
                self.handle_metadata_and_membership_frame(remote_id, link, frame)
            }
            ClusterFrame::RegisterClientReq { .. }
            | ClusterFrame::UnregisterClient { .. }
            | ClusterFrame::TakeoverReq { .. }
            | ClusterFrame::KickClientReq { .. }
            | ClusterFrame::EvictSessionReq { .. }
            | ClusterFrame::RegisterClientResp { .. }
            | ClusterFrame::TakeoverResp { .. }
            | ClusterFrame::KickClientResp { .. }
            | ClusterFrame::EvictSessionResp { .. } => self.handle_client_rpc_frame(link, frame),
            ClusterFrame::DsAppendReq { .. }
            | ClusterFrame::DsAckReq { .. }
            | ClusterFrame::DsWriteResp { .. }
            | ClusterFrame::DsReadReq { .. }
            | ClusterFrame::DsTimeRangeReq { .. }
            | ClusterFrame::DsReadResp { .. }
            | ClusterFrame::ShardDsWriteReq { .. }
            | ClusterFrame::ShardDsWriteResp { .. }
            | ClusterFrame::ShardDsReadReq { .. }
            | ClusterFrame::ShardDsReadResp { .. }
            | ClusterFrame::ConfigPatchReq { .. }
            | ClusterFrame::ConfigUnsetReq { .. }
            | ClusterFrame::ConfigPatchResp { .. } => self.handle_ds_rpc_frame(link, frame),
            ClusterFrame::HelloAck {
                node,
                snapshot,
                compressed_snapshot,
                ..
            } => {
                self.receive_snapshot(link, node, snapshot.map(|s| *s), compressed_snapshot);
            }
            ClusterFrame::Hello { .. }
            | ClusterFrame::DataChannelHello { .. }
            | ClusterFrame::DataChannelHelloAck { .. }
            | ClusterFrame::CompressedFrame { .. } => {}
        }
    }

    fn handle_data_frame(&self, link: &Arc<PeerLink>, frame: ClusterFrame) {
        match frame {
            ClusterFrame::ForwardBatch(msgs) => {
                if let Some(cb) = self.get_callbacks() {
                    for msg in msgs {
                        cb.on_remote_publish(msg);
                    }
                }
            }
            ClusterFrame::ForwardReliableBatch {
                channel_id,
                seq,
                msgs,
            } => {
                let count = msgs.len() as u32;
                let Some(shard) = link.pool.shard(channel_id as usize) else {
                    return;
                };
                let Some(ack_seq) = shard.deliver_reliable(None, seq, || {
                    if let Some(cb) = self.get_callbacks() {
                        for msg in Arc::unwrap_or_clone(msgs) {
                            cb.on_remote_publish(msg);
                        }
                    }
                }) else {
                    return;
                };
                let _ = link.ctrl_tx.try_send(ClusterFrame::ForwardBatchAck {
                    channel_id,
                    ack_seq,
                    window_credits: count,
                });
            }
            ClusterFrame::ForwardBatchAck {
                channel_id,
                ack_seq,
                ..
            } => link.pool.on_reliable_ack(channel_id, ack_seq),
            ClusterFrame::SharedForward { group, filter, msg } => {
                if let Some(cb) = self.get_callbacks() {
                    cb.on_remote_shared_publish(group, filter, msg);
                }
            }
            _ => {}
        }
    }

    fn handle_metadata_and_membership_frame(
        &self,
        remote_id: &str,
        link: &Arc<PeerLink>,
        frame: ClusterFrame,
    ) {
        match frame {
            ClusterFrame::Heartbeat { node, stats } => {
                *link.stats.lock() = stats;
                self.known_peers.insert(node.node_id.clone(), node);
                let local_stats = self
                    .get_callbacks()
                    .map(|cb| cb.collect_local_stats())
                    .unwrap_or_default();
                let _ = link.ctrl_tx.try_send(ClusterFrame::HeartbeatAck {
                    node: self.self_info.clone(),
                    stats: local_stats,
                    peers: self.collect_known_peers(),
                });
            }
            ClusterFrame::HeartbeatAck { node, stats, peers } => {
                *link.stats.lock() = stats;
                self.known_peers.insert(node.node_id.clone(), node);
                for p in peers {
                    if p.node_id != self.config.node_id {
                        self.known_peers.insert(p.node_id.clone(), p);
                    }
                }
            }
            ClusterFrame::RouteDeltaPush { node_id, ops } => {
                if self.config.role == NodeRole::Core
                    && node_id == remote_id
                    && self.is_current_link(link)
                {
                    let entries: Vec<RlogEntry> =
                        ops.iter().map(|op| op_to_rlog(op, &node_id)).collect();
                    self.submit_core_rlog(entries, Some(remote_id.to_string()));
                }
            }
            ClusterFrame::RlogBatch { seq, entries } => self.receive_rlog(link, seq, entries),
            ClusterFrame::RetainedPut(msg) => {
                if self.config.role == NodeRole::Core {
                    self.submit_core_rlog(
                        vec![RlogEntry::RetainedPut(msg)],
                        Some(remote_id.to_string()),
                    );
                }
            }
            ClusterFrame::RetainedDel(topic) => {
                if self.config.role == NodeRole::Core {
                    self.submit_core_rlog(
                        vec![RlogEntry::RetainedDel(topic)],
                        Some(remote_id.to_string()),
                    );
                }
            }
            ClusterFrame::MetadataWrite { origin_node, entry } => {
                if self.config.role == NodeRole::Core
                    && link
                        .negotiation
                        .negotiated_capabilities
                        .contains(crate::bpapi::required_capability_for_rlog(&entry))
                {
                    self.submit_core_rlog(vec![entry], Some(origin_node));
                }
            }
            ClusterFrame::RaftRpc(_) => {}
            ClusterFrame::RaftRpcReq {
                req_id, payload, ..
            } => {
                if let Some(handle) = self.raft_handle() {
                    let Ok(permit) = Arc::clone(&self.raft_rpc_sem).try_acquire_owned() else {
                        tracing::warn!(peer = remote_id, req_id, "Raft RPC overload");
                        return;
                    };
                    let link_c = Arc::clone(link);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(resp_payload) = handle.handle_rpc_payload(&payload).await {
                            let _ = link_c.ctrl_tx.try_send(ClusterFrame::RaftRpcResp {
                                req_id,
                                payload: resp_payload,
                            });
                        }
                    });
                }
            }
            ClusterFrame::RaftRpcResp { req_id, .. }
            | ClusterFrame::ShardRaftRpcResp { req_id, .. } => link.complete_rpc(req_id, frame),
            ClusterFrame::ShardRaftRpcReq {
                req_id,
                shard_id,
                payload,
                ..
            } => self.handle_shard_raft_rpc_req(remote_id, link, req_id, shard_id, payload),
            ClusterFrame::ClusterLeave { node_id } => self.handle_cluster_leave(node_id),
            _ => {}
        }
    }

    #[cfg(not(feature = "multi-raft-ds"))]
    fn handle_shard_raft_rpc_req(
        &self,
        _remote_id: &str,
        link: &Arc<PeerLink>,
        req_id: u64,
        shard_id: u16,
        _payload: Vec<u8>,
    ) {
        let _ = link.shard_raft_tx.try_send(ClusterFrame::ShardRaftRpcResp {
            req_id,
            shard_id,
            payload: Vec::new(),
            error: Some("peer built without multi-raft-ds feature".into()),
        });
    }

    #[cfg(feature = "multi-raft-ds")]
    fn handle_shard_raft_rpc_req(
        &self,
        remote_id: &str,
        link: &Arc<PeerLink>,
        req_id: u64,
        shard_id: u16,
        payload: Vec<u8>,
    ) {
        let Some(ds) = self.multi_raft_ds() else {
            let _ = link.shard_raft_tx.try_send(ClusterFrame::ShardRaftRpcResp {
                req_id,
                shard_id,
                payload: Vec::new(),
                error: Some("multi-raft-ds not enabled on peer".into()),
            });
            return;
        };
        let Ok(permit) = Arc::clone(&self.shard_raft_rpc_sem).try_acquire_owned() else {
            tracing::warn!(
                peer = remote_id,
                req_id,
                shard_id,
                "Shard Raft RPC overload"
            );
            let _ = link.shard_raft_tx.try_send(ClusterFrame::ShardRaftRpcResp {
                req_id,
                shard_id,
                payload: Vec::new(),
                error: Some("shard raft RPC overload".into()),
            });
            return;
        };
        let from_core = link.info.role == NodeRole::Core;
        let local_meta_applied = self
            .raft_handle()
            .and_then(|h| h.inner().metrics().borrow().last_applied)
            .map_or((0, 0), |id| (id.leader_id.term, id.index));
        let link_c = Arc::clone(link);
        tokio::spawn(async move {
            let _permit = permit;
            let resp = match ds
                .handle_rpc_payload(shard_id, &payload, from_core, local_meta_applied)
                .await
            {
                Ok(bytes) => ClusterFrame::ShardRaftRpcResp {
                    req_id,
                    shard_id,
                    payload: bytes,
                    error: None,
                },
                Err(err) => ClusterFrame::ShardRaftRpcResp {
                    req_id,
                    shard_id,
                    payload: Vec::new(),
                    error: Some(err),
                },
            };
            let _ = link_c.shard_raft_tx.try_send(resp);
        });
    }

    fn handle_cluster_leave(&self, node_id: String) {
        tracing::info!("Cluster peer {} announced graceful leave", node_id);
        self.known_peers.remove(&node_id);
        let lid = self.links.get(&node_id).map(|l| l.link_id);
        if let Some(lid) = lid {
            self.handle_peer_disconnect(&node_id, lid);
        }
        if let Some(handle) = self.raft_handle() {
            if handle.is_leader() {
                self.enqueue_raft_write(RaftCommand::RemoveMember { node_id });
            }
        }
    }

    pub(in crate::engine) fn spawn_general_rpc(
        &self,
        link: &PeerLink,
        overload_reply: impl FnOnce() -> Option<ClusterFrame>,
        task: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        let Ok(permit) = Arc::clone(&self.general_rpc_sem).try_acquire_owned() else {
            tracing::warn!(peer = %link.info.node_id, "cluster RPC overload");
            if let Some(reply) = overload_reply() {
                let _ = link.ctrl_tx.try_send(reply);
            }
            return;
        };
        tokio::spawn(async move {
            let _permit = permit;
            task.await;
        });
    }

    fn handle_client_rpc_frame(self: &Arc<Self>, link: &Arc<PeerLink>, frame: ClusterFrame) {
        match frame {
            ClusterFrame::RegisterClientReq {
                req_id,
                client_id,
                node_id,
            } => {
                let eng = Arc::clone(self);
                let link_c = Arc::clone(link);
                self.spawn_general_rpc(link, || None, async move {
                    let prev = eng.register_client_on_core(client_id, node_id).await;
                    let _ = link_c.ctrl_tx.try_send(ClusterFrame::RegisterClientResp {
                        req_id,
                        previous_owner: prev,
                    });
                });
            }
            ClusterFrame::UnregisterClient { client_id, node_id } => {
                self.core_clients
                    .remove_if(&client_id, |_, owner| owner == &node_id);
                if self.raft_handle().is_some_and(|h| h.is_leader()) {
                    self.enqueue_raft_write(RaftCommand::UnregisterClient { client_id, node_id });
                }
            }
            ClusterFrame::TakeoverReq {
                req_id,
                client_id,
                clean_start,
            } => self.spawn_takeover_handler(link, req_id, client_id, clean_start),
            ClusterFrame::KickClientReq { req_id, client_id } => {
                self.spawn_kick_handler(link, req_id, client_id);
            }
            ClusterFrame::EvictSessionReq { req_id, session } => {
                self.spawn_evict_session_handler(link, req_id, session);
            }
            ClusterFrame::RegisterClientResp { req_id, .. }
            | ClusterFrame::TakeoverResp { req_id, .. }
            | ClusterFrame::KickClientResp { req_id, .. }
            | ClusterFrame::EvictSessionResp { req_id, .. } => link.complete_rpc(req_id, frame),
            _ => {}
        }
    }

    fn spawn_takeover_handler(
        self: &Arc<Self>,
        link: &Arc<PeerLink>,
        req_id: u64,
        client_id: String,
        clean_start: bool,
    ) {
        let eng = Arc::clone(self);
        let link_c = Arc::clone(link);
        self.spawn_general_rpc(link, || None, async move {
            let session = if let Some(cb) = eng.get_callbacks() {
                cb.on_remote_takeover(client_id, clean_start).await
            } else {
                None
            };
            let _ = link_c
                .ctrl_tx
                .try_send(ClusterFrame::TakeoverResp { req_id, session });
        });
    }

    fn spawn_kick_handler(self: &Arc<Self>, link: &Arc<PeerLink>, req_id: u64, client_id: String) {
        let eng = Arc::clone(self);
        let link_c = Arc::clone(link);
        self.spawn_general_rpc(
            link,
            || {
                Some(ClusterFrame::KickClientResp {
                    req_id,
                    kicked: false,
                })
            },
            async move {
                let kicked = if let Some(cb) = eng.get_callbacks() {
                    cb.on_remote_kick(client_id).await
                } else {
                    false
                };
                let _ = link_c
                    .ctrl_tx
                    .try_send(ClusterFrame::KickClientResp { req_id, kicked });
            },
        );
    }

    fn spawn_evict_session_handler(
        self: &Arc<Self>,
        link: &Arc<PeerLink>,
        req_id: u64,
        session: crate::protocol::SessionTransfer,
    ) {
        let eng = Arc::clone(self);
        let link_c = Arc::clone(link);
        self.spawn_general_rpc(
            link,
            || {
                Some(ClusterFrame::EvictSessionResp {
                    req_id,
                    accepted: false,
                })
            },
            async move {
                let client_id = session.client_id.clone();
                let accepted = if let Some(cb) = eng.get_callbacks() {
                    cb.on_evict_receive_session(session).await
                } else {
                    false
                };
                if accepted {
                    if eng.config.role == NodeRole::Core {
                        let _ = eng
                            .register_client_on_core(client_id, eng.config.node_id.clone())
                            .await;
                    } else if let Some(core) = eng.pick_core_link() {
                        let reg_id = eng.next_req_id.fetch_add(1, Ordering::Relaxed);
                        let _ = core.ctrl_tx.try_send(ClusterFrame::RegisterClientReq {
                            req_id: reg_id,
                            client_id,
                            node_id: eng.config.node_id.clone(),
                        });
                    }
                }
                let _ = link_c
                    .ctrl_tx
                    .try_send(ClusterFrame::EvictSessionResp { req_id, accepted });
            },
        );
    }

    pub(super) fn handle_peer_disconnect(&self, dead_id: &str, expected_link_id: u64) {
        let mut state = self.replication.lock();
        state.sent.remove(&expected_link_id);
        if let Some((_, old_link)) = self
            .links
            .remove_if(dead_id, |_, v| v.link_id == expected_link_id)
        {
            old_link.close();
            self.clear_shard_leader_hints_for_peer(dead_id);
            tracing::warn!("Cluster peer disconnected: {}", dead_id);
            let purge = RlogEntry::PurgeNode(dead_id.to_string());
            if self.config.role == NodeRole::Core {
                self.submit_core_rlog(vec![purge], Some(dead_id.to_string()));
            } else {
                self.routes.apply_entry(&purge);
            }
        }
    }

    pub(in super::super) fn collect_known_peers(&self) -> Vec<NodeInfo> {
        let mut peers = vec![self.self_info.clone()];
        for e in self.known_peers.iter() {
            peers.push(e.value().clone());
        }
        peers
    }
}
