//! Primary control-stream attachment and sharded `gen_rpc` parallel data-channel management.

use super::{read_frame, write_frame};
use crate::bpapi::PeerNegotiation;
use crate::engine::{ClusterEngine, PeerLink};
use crate::protocol::{ClusterFrame, NodeInfo, NodeStatsSummary};
use crate::tls::{ClusterReadHalf, ClusterStream, ClusterWriteHalf};
use crate::transport::{DataChannelShard, ShardedPeerPool};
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
        channel_id: u16,
        mut stream: ClusterStream,
    ) -> io::Result<()> {
        let mut link = None;
        for _ in 0..40 {
            if let Some(found) = self.links.get(&remote_id) {
                link = Some(Arc::clone(found.value()));
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let Some(link) = link else {
            let _ = write_frame(
                &mut stream,
                &ClusterFrame::DataChannelHelloAck {
                    node_id: self.config.node_id.clone(),
                    channel_id,
                    accepted: false,
                },
            )
            .await;
            return Ok(());
        };

        let valid = (channel_id as usize) < link.pool.num_channels()
            && !link.closed.load(Ordering::Acquire);
        write_frame(
            &mut stream,
            &ClusterFrame::DataChannelHelloAck {
                node_id: self.config.node_id.clone(),
                channel_id,
                accepted: valid,
            },
        )
        .await?;

        if valid {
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
        let (close_tx, close_rx) = watch::channel(false);
        let pool = Arc::new(ShardedPeerPool::new(
            &self.options.transport,
            Arc::clone(&self.transport_metrics),
        ));

        let link_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let link = Arc::new(PeerLink {
            link_id,
            info: remote_info.clone(),
            negotiation,
            ctrl_tx,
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

        self.spawn_primary_link_io(&remote_id, &link, rd, wr, ctrl_rx, close_rx);
        if dial_data_channels {
            self.spawn_outbound_data_channels(&remote_info, &link);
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
        let is_newer_incarnation = remote_info.started_at_ms > existing.info.started_at_ms;
        let incoming_wins = if is_newer_incarnation {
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
        remote_id: &str,
        link: &Arc<PeerLink>,
        mut rd: ClusterReadHalf,
        mut wr: ClusterWriteHalf,
        mut ctrl_rx: mpsc::Receiver<ClusterFrame>,
        close_rx: watch::Receiver<bool>,
    ) {
        let link_id = link.link_id;
        let eng_w = Arc::clone(self);
        let rid_w = remote_id.to_string();
        let mut close_w = close_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = close_w.changed() => {
                        if *close_w.borrow() {
                            break;
                        }
                    }
                    maybe_frame = ctrl_rx.recv() => {
                        let Some(frame) = maybe_frame else { break; };
                        if write_frame(&mut wr, &frame).await.is_err() {
                            break;
                        }
                    }
                }
            }
            eng_w.handle_peer_disconnect(&rid_w, link_id);
        });

        let eng_r = Arc::clone(self);
        let rid_r = remote_id.to_string();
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
                        link_id: link.link_id,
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
        let (ack_tx, mut ack_rx) = mpsc::unbounded_channel::<ClusterFrame>();
        let writer_gen = shard.claim_writer_generation();
        let mut close_r = link.close_tx.subscribe();
        link.pool.mark_stream_state(channel_id, true);

        let link_w = Arc::clone(link);
        let shard_w: Arc<DataChannelShard> = Arc::clone(&shard);
        tokio::spawn(async move {
            while shard_w.is_current_writer(writer_gen) {
                tokio::select! {
                    biased;
                    maybe_ack = ack_rx.recv() => {
                        let Some(ack_frame) = maybe_ack else { break; };
                        if write_frame(&mut wr, &ack_frame).await.is_err() {
                            break;
                        }
                    }
                    maybe_frame = shard_w.next_outbound_frame(writer_gen) => {
                        let Some(frame) = maybe_frame else { break; };
                        if write_frame(&mut wr, &frame).await.is_err() {
                            break;
                        }
                    }
                }
            }
            if shard_w.is_current_writer(writer_gen) {
                link_w.pool.mark_stream_state(channel_id, false);
                shard_w.requeue_inflight_for_retransmit();
            }
            let _ = done_tx.send(());
        });

        let eng_r = Arc::clone(self);
        let link_r = Arc::clone(link);
        let shard_r = Arc::clone(&shard);
        let rid_r = remote_id.to_string();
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
                                eng_r
                                    .dispatch_data_channel_frame(&rid_r, &link_r, &shard_r, &ack_tx, frame)
                                    .await;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            drop(ack_tx);
        });

        done_rx
    }

    async fn dispatch_data_channel_frame(
        self: &Arc<Self>,
        remote_id: &str,
        link: &Arc<PeerLink>,
        shard: &Arc<DataChannelShard>,
        ack_tx: &mpsc::UnboundedSender<ClusterFrame>,
        frame: ClusterFrame,
    ) {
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
                let count = msgs.len() as u32;
                if shard.accept_inbound_reliable_seq(seq) {
                    if let Some(cb) = self.get_callbacks() {
                        for msg in msgs {
                            cb.on_remote_publish(msg);
                        }
                    }
                }
                let _ = ack_tx.send(ClusterFrame::ForwardBatchAck {
                    channel_id: ch,
                    ack_seq: seq,
                    window_credits: count,
                });
            }
            ClusterFrame::ForwardBatchAck {
                channel_id: ch,
                ack_seq,
                ..
            } => link.pool.on_reliable_ack(ch, ack_seq),
            ClusterFrame::SharedForward { group, filter, msg } => {
                if let Some(cb) = self.get_callbacks() {
                    cb.on_remote_shared_publish(group, filter, msg);
                }
            }
            other => self.handle_peer_frame(remote_id, link, other).await,
        }
    }
}
