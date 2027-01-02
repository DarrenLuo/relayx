//! Primary control-stream attachment and sharded `gen_rpc` parallel data-channel management.

use super::{encode_frame, read_frame, write_encoded_frame, write_frame};
use crate::bpapi::PeerNegotiation;
use crate::engine::{ClusterEngine, PeerLink};
use crate::protocol::{ClusterFrame, NodeInfo, NodeStatsSummary};
use crate::tls::{ClusterReadHalf, ClusterStream, ClusterWriteHalf};
use crate::transport::ShardedPeerPool;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};

impl ClusterEngine {
    pub(in super::super) async fn handle_inbound_data_channel(
        self: &Arc<Self>,
        remote_id: String,
        link_id: u64,
        channel_id: u16,
        mut stream: ClusterStream,
    ) -> io::Result<()> {
        let mut link = None;
        for _ in 0..40 {
            if let Some(found) = self.links.get(&remote_id) {
                if !found.closed.load(Ordering::Acquire)
                    && (found.data_session_token == link_id || found.data_session_token == 0)
                {
                    link = Some(Arc::clone(found.value()));
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let link = link.filter(|l| (channel_id as usize) < l.pool.num_channels());
        write_frame(
            &mut stream,
            &ClusterFrame::DataChannelHelloAck {
                node_id: self.config.node_id.clone(),
                channel_id,
                accepted: link.is_some(),
            },
        )
        .await?;
        if let Some(link) = link {
            self.attach_data_channel_stream(&remote_id, &link, channel_id, stream);
        }
        Ok(())
    }

    pub(in super::super) fn attach_peer_stream(
        self: &Arc<Self>,
        remote_info: NodeInfo,
        negotiation: PeerNegotiation,
        stream: ClusterStream,
        dial_data_channels: bool,
        data_session_token: u64,
    ) -> Arc<PeerLink> {
        let remote_id = remote_info.node_id.clone();
        self.known_peers
            .insert(remote_id.clone(), remote_info.clone());

        if let Some(existing) = self.keep_existing_link_on_tie(&remote_info, dial_data_channels) {
            drop(stream);
            return existing;
        }

        let (rd, wr) = stream.into_split();
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<ClusterFrame>(4096);
        let (shard_raft_tx, shard_raft_rx) = mpsc::channel::<ClusterFrame>(2048);
        let (close_tx, close_rx) = watch::channel(false);
        let pool = Arc::new(ShardedPeerPool::new(
            &self.options.transport,
            Arc::clone(&self.transport_metrics),
        ));

        let link_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let link = Arc::new(PeerLink {
            link_id,
            data_session_token,
            pending_rpcs: Default::default(),
            info: remote_info.clone(),
            negotiation,
            ctrl_tx,
            shard_raft_tx,
            snapshot_rx: Default::default(),
            pool: Arc::clone(&pool),
            last_seen: parking_lot::Mutex::new(Instant::now()),
            stats: parking_lot::Mutex::new(NodeStatsSummary::default()),
            closed: AtomicBool::new(false),
            close_tx,
        });

        if let Some(old) = self.links.insert(remote_id.clone(), Arc::clone(&link)) {
            old.close();
        }
        tracing::info!(
            "Cluster peer connected: {} (role={}, addr={}, data_channels={}, tls={})",
            remote_id,
            remote_info.role.as_str(),
            remote_info.cluster_addr,
            pool.num_channels(),
            self.tls.is_some()
        );

        self.spawn_primary_link_io(&link, rd, wr, ctrl_rx, shard_raft_rx, close_rx);
        if dial_data_channels {
            self.spawn_outbound_data_channels(&remote_info, &link);
        }
        #[cfg(feature = "multi-raft-ds")]
        if remote_info.role == crate::protocol::NodeRole::Core
            && link
                .negotiation
                .negotiated_capabilities
                .contains(crate::bpapi::CapabilityFlags::MULTI_RAFT_DS)
        {
            self.shard_reconcile_notify.notify_one();
        }
        link
    }

    fn keep_existing_link_on_tie(
        &self,
        remote_info: &NodeInfo,
        is_outbound: bool,
    ) -> Option<Arc<PeerLink>> {
        let existing_ref = self.links.get(&remote_info.node_id)?;
        let existing = Arc::clone(existing_ref.value());
        drop(existing_ref);
        if existing.closed.load(Ordering::Acquire) {
            return None;
        }
        // A restart can move wall time backwards. Use the timestamp only to
        // distinguish incarnations, and the local link_id to fence old streams.
        let incoming_wins = if remote_info.started_at_ms != existing.info.started_at_ms {
            true
        } else if is_outbound {
            self.config.node_id > remote_info.node_id
        } else {
            remote_info.node_id > self.config.node_id
        };
        if incoming_wins {
            None
        } else {
            tracing::debug!(
                "Keeping existing link to {} (tie-break dropped duplicate {} stream)",
                remote_info.node_id,
                if is_outbound { "outbound" } else { "inbound" }
            );
            Some(existing)
        }
    }

    fn spawn_primary_link_io(
        self: &Arc<Self>,
        link: &Arc<PeerLink>,
        mut rd: ClusterReadHalf,
        mut wr: ClusterWriteHalf,
        mut ctrl_rx: mpsc::Receiver<ClusterFrame>,
        mut shard_raft_rx: mpsc::Receiver<ClusterFrame>,
        close_rx: watch::Receiver<bool>,
    ) {
        let link_id = link.link_id;
        let caps = link.negotiation.negotiated_capabilities;
        let eng_w = Arc::clone(self);
        let rid_w = link.info.node_id.clone();
        let mut close_w = close_rx.clone();
        let pool = Arc::clone(&link.pool);
        tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    biased;
                    _ = close_w.changed() => break,
                    control = ctrl_rx.recv() => control,
                    shard_raft = shard_raft_rx.recv() => shard_raft,
                    shared = pool.next_shared() => shared,
                };
                let Some(frame) = frame else { break };
                let payload = match encode_frame(&frame, caps) {
                    Ok(payload) => payload,
                    Err(error) => {
                        tracing::warn!(peer=%rid_w,%error,"Dropping unencodable local control frame");
                        continue;
                    }
                };
                tokio::select! {
                    _ = close_w.changed() => break,
                    result = write_encoded_frame(&mut wr, &payload) => if result.is_err() { break; },
                }
            }
            eng_w.handle_peer_disconnect(&rid_w, link_id);
        });

        let eng_r = Arc::clone(self);
        let rid_r = link.info.node_id.clone();
        let link_r = Arc::clone(link);
        let mut close_r = close_rx;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = close_r.changed() => {
                        if *close_r.borrow() {
                            break;
                        }
                    }
                    res = read_frame(&mut rd) => {
                        match res {
                            Ok(frame) => {
                                *link_r.last_seen.lock() = Instant::now();
                                eng_r.handle_peer_frame(&rid_r, &link_r, frame).await;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            eng_r.handle_peer_disconnect(&rid_r, link_id);
        });
    }

    fn spawn_outbound_data_channels(
        self: &Arc<Self>,
        remote_info: &NodeInfo,
        link: &Arc<PeerLink>,
    ) {
        let num_ch = link.pool.num_channels();
        for ch in 0..num_ch {
            let eng_ch = Arc::clone(self);
            let link_ch = Arc::clone(link);
            let rid_ch = remote_info.node_id.clone();
            let addr_ch = remote_info.cluster_addr.clone();
            tokio::spawn(async move {
                eng_ch
                    .maintain_outbound_data_channel(
                        rid_ch,
                        addr_ch,
                        link_ch,
                        ch as u16,
                        num_ch as u16,
                    )
                    .await;
            });
        }
    }

    async fn maintain_outbound_data_channel(
        self: &Arc<Self>,
        remote_id: String,
        remote_addr: String,
        link: Arc<PeerLink>,
        channel_id: u16,
        total_channels: u16,
    ) {
        let mut backoff_ms = 20u64;
        while !link.closed.load(Ordering::Acquire) {
            let still_active = self
                .links
                .get(&remote_id)
                .is_some_and(|l| l.link_id == link.link_id);
            if !still_active {
                break;
            }

            if let Ok(Ok(tcp)) =
                tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(&remote_addr)).await
            {
                let _ = tcp.set_nodelay(true);
                if let Ok(mut stream) = self.upgrade_outbound(&remote_addr, tcp).await {
                    let hello = ClusterFrame::DataChannelHello {
                        node_id: self.config.node_id.clone(),
                        link_id: link.data_session_token,
                        channel_id,
                        total_channels,
                    };
                    if write_frame(&mut stream, &hello).await.is_ok() {
                        if let Ok(Ok(ClusterFrame::DataChannelHelloAck {
                            accepted: true, ..
                        })) =
                            tokio::time::timeout(Duration::from_secs(3), read_frame(&mut stream))
                                .await
                        {
                            backoff_ms = 20;
                            let done_rx = self
                                .attach_data_channel_stream(&remote_id, &link, channel_id, stream);
                            let _ = done_rx.await;
                            continue;
                        }
                    }
                }
            }

            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms * 2).min(1000);
        }
    }

    fn attach_data_channel_stream(
        self: &Arc<Self>,
        remote_id: &str,
        link: &Arc<PeerLink>,
        channel_id: u16,
        stream: ClusterStream,
    ) -> oneshot::Receiver<()> {
        let (done_tx, done_rx) = oneshot::channel();
        let Some(shard) = link.pool.shard(channel_id as usize).cloned() else {
            let _ = done_tx.send(());
            return done_rx;
        };

        let (mut rd, mut wr) = stream.into_split();
        // A cumulative ACK supersedes older ACKs, even while the socket is stalled.
        let (ack_tx, mut ack_rx) = watch::channel((0u64, 0u32));
        let writer_gen = shard.claim_writer_generation();
        let mut close = link.close_tx.subscribe();
        let engine = Arc::clone(self);
        let link = Arc::clone(link);
        let remote_id = remote_id.to_string();

        tokio::spawn(async move {
            // Keep reads and writes as independent futures. Cancel both halves together:
            // a partial frame must never be resumed on an obsolete generation.
            let writer = async {
                loop {
                    let frame = tokio::select! {
                        biased;
                        res = ack_rx.changed() => {
                            if res.is_err() { break; }
                            let (ack_seq, window_credits) = *ack_rx.borrow_and_update();
                            ClusterFrame::ForwardBatchAck { channel_id, ack_seq, window_credits }
                        }
                        frame = shard.next_outbound_frame(writer_gen) => {
                            let Some(frame) = frame else { break; };
                            frame
                        }
                    };
                    if write_frame(&mut wr, &frame).await.is_err() {
                        break;
                    }
                }
            };
            let reader = async {
                while let Ok(frame) = read_frame(&mut rd).await {
                    if !shard.is_current_writer(writer_gen) {
                        break;
                    }
                    *link.last_seen.lock() = Instant::now();
                    if !engine
                        .dispatch_data_channel_frame(
                            &remote_id,
                            &link,
                            (channel_id, writer_gen),
                            &ack_tx,
                            frame,
                        )
                        .await
                    {
                        break;
                    }
                }
            };
            tokio::select! {
                biased;
                _ = close.changed() => {}
                _ = shard.writer_cancelled(writer_gen) => {}
                _ = reader => {}
                _ = writer => {}
            }
            shard.release_writer(writer_gen);
            let _ = done_tx.send(());
        });

        done_rx
    }

    async fn dispatch_data_channel_frame(
        self: &Arc<Self>,
        remote_id: &str,
        link: &Arc<PeerLink>,
        (channel_id, gen): (u16, u64),
        ack_tx: &watch::Sender<(u64, u32)>,
        frame: ClusterFrame,
    ) -> bool {
        let Some(shard) = link.pool.shard(channel_id as usize) else {
            return false;
        };
        match frame {
            ClusterFrame::ForwardBatch(msgs) => {
                if let Some(cb) = self.get_callbacks() {
                    for msg in msgs {
                        cb.on_remote_publish(msg);
                    }
                }
            }
            ClusterFrame::ForwardReliableBatch {
                channel_id: ch,
                seq,
                msgs,
            } => {
                if ch != channel_id {
                    return false;
                }
                let count = msgs.len() as u32;
                let Some(ack_seq) = shard.deliver_reliable(Some(gen), seq, || {
                    if let Some(cb) = self.get_callbacks() {
                        for msg in Arc::unwrap_or_clone(msgs) {
                            cb.on_remote_publish(msg);
                        }
                    }
                }) else {
                    return false;
                };
                // TCP is ordered. A gap means the sender must replay the missing prefix.
                if ack_seq < seq {
                    return false;
                }
                ack_tx.send_replace((ack_seq, count));
            }
            ClusterFrame::ForwardBatchAck {
                channel_id: ch,
                ack_seq,
                ..
            } => {
                if ch != channel_id {
                    return false;
                }
                shard.ack_for_writer(Some(gen), ack_seq);
            }
            ClusterFrame::SharedForward { group, filter, msg } => {
                if let Some(cb) = self.get_callbacks() {
                    cb.on_remote_shared_publish(group, filter, msg);
                }
            }
            other => self.handle_peer_frame(remote_id, link, other).await,
        }
        true
    }
}
