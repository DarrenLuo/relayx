//! Peer networking, mesh discovery/heartbeats, mTLS handshakes, and framed wire I/O.

mod channels;
mod frames;

use super::{ClusterEngine, PeerLink, MAX_CLUSTER_FRAME_SIZE};
use crate::bpapi::CapabilityFlags;
use crate::discovery::discover_peer_addrs;
use crate::protocol::{ClusterFrame, LegacyHelloFrame, NodeInfo, NodeRole};
use crate::raft::{ClusterMember, RaftCommand};
use crate::tls::ClusterStream;
use bincode::Options;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

impl ClusterEngine {
    pub(in super::super) async fn run_mesh_and_heartbeats(
        self: &Arc<Self>,
        shutdown: &mut watch::Receiver<bool>,
    ) {
        let mut hb_interval = tokio::time::interval(Duration::from_secs(
            self.config.heartbeat_interval_secs.max(1),
        ));
        hb_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            if !self.left_cluster.load(Ordering::Acquire) {
                self.dial_discovered_peers().await;
                self.send_heartbeats_and_reap_dead();
            }

            tokio::select! {
                _ = hb_interval.tick() => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        self.shutdown_all_links();
                        #[cfg(feature = "multi-raft-ds")]
                        {
                            let ds = self.multi_raft_ds.write().take();
                            if let Some(engine) = ds {
                                engine.shutdown().await;
                            }
                        }
                        break;
                    }
                }
            }
        }
    }

    async fn dial_discovered_peers(self: &Arc<Self>) {
        let strategy = self.discovery.read().clone();
        let mut candidate_addrs = discover_peer_addrs(&strategy).await;
        {
            let dyn_seeds = self.dynamic_seeds.read();
            for s in dyn_seeds.iter() {
                if !candidate_addrs.contains(s) {
                    candidate_addrs.push(s.clone());
                }
            }
        }

        for seed in candidate_addrs {
            if seed == self.config.advertise_addr || seed == self.config.bind_addr {
                continue;
            }
            let already_connected = self
                .links
                .iter()
                .any(|e| e.value().info.cluster_addr == seed);
            if !already_connected {
                let eng = Arc::clone(self);
                tokio::spawn(async move {
                    let _ = eng.dial_peer(&seed).await;
                });
            }
        }

        let peers_to_dial: Vec<NodeInfo> = self
            .known_peers
            .iter()
            .filter(|e| {
                e.key() != &self.config.node_id && !self.links.contains_key(e.key().as_str())
            })
            .map(|e| e.value().clone())
            .collect();

        for peer in peers_to_dial {
            let should_dial = (peer.role == NodeRole::Core && self.config.role != NodeRole::Core)
                || self.config.node_id > peer.node_id;
            if should_dial {
                let eng = Arc::clone(self);
                let addr = peer.cluster_addr.clone();
                tokio::spawn(async move {
                    let _ = eng.dial_peer(&addr).await;
                });
            }
        }
    }

    fn send_heartbeats_and_reap_dead(&self) {
        let local_stats = self
            .get_callbacks()
            .map(|cb| cb.collect_local_stats())
            .unwrap_or_default();
        let timeout = Duration::from_secs(self.config.peer_timeout_secs.max(4));
        let mut dead_nodes = Vec::new();

        for entry in self.links.iter() {
            let link = entry.value();
            if link.last_seen.lock().elapsed() > timeout {
                dead_nodes.push((entry.key().clone(), link.link_id));
            } else {
                let _ = link.ctrl_tx.try_send(ClusterFrame::Heartbeat {
                    node: self.self_info.clone(),
                    stats: local_stats.clone(),
                });
            }
        }

        for (dead_id, lid) in dead_nodes {
            self.handle_peer_disconnect(&dead_id, lid);
        }
    }

    fn shutdown_all_links(&self) {
        let active: Vec<(String, Arc<PeerLink>)> = self
            .links
            .iter()
            .map(|e| (e.key().clone(), Arc::clone(e.value())))
            .collect();
        for (id, link) in active {
            self.links.remove(&id);
            link.close();
        }
    }

    pub(in super::super) async fn upgrade_outbound(
        &self,
        peer_addr: &str,
        stream: TcpStream,
    ) -> io::Result<ClusterStream> {
        if let Some(ref tls) = self.tls {
            tokio::time::timeout(Duration::from_secs(5), tls.connect(peer_addr, stream))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "cluster mTLS connect timeout")
                })?
        } else {
            Ok(ClusterStream::Plain(stream))
        }
    }

    pub(in super::super) async fn upgrade_inbound(
        &self,
        stream: TcpStream,
    ) -> io::Result<ClusterStream> {
        if let Some(ref tls) = self.tls {
            tokio::time::timeout(Duration::from_secs(5), tls.accept(stream))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "cluster mTLS accept timeout")
                })?
        } else {
            Ok(ClusterStream::Plain(stream))
        }
    }

    pub(in super::super) fn ingest_discovered_peers(
        &self,
        remote_info: &NodeInfo,
        peers: &[NodeInfo],
    ) {
        self.known_peers
            .insert(remote_info.node_id.clone(), remote_info.clone());
        for p in peers {
            if p.node_id != self.config.node_id {
                self.known_peers.insert(p.node_id.clone(), p.clone());
            }
        }
    }

    pub(in super::super) fn maybe_propose_member_added(&self, remote_info: &NodeInfo) {
        if self.config.role != NodeRole::Core {
            return;
        }
        let Some(handle) = self.raft_handle() else {
            return;
        };
        let core_allowed =
            remote_info.role != NodeRole::Core || handle.voters().contains(&remote_info.node_id);
        if handle.is_leader() && core_allowed {
            self.enqueue_raft_write(RaftCommand::AddMember(ClusterMember::from(remote_info)));
        }
    }
}

pub(in super::super) async fn write_frame<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    frame: &ClusterFrame,
) -> io::Result<()> {
    write_encoded_frame(w, &encode_frame(frame, CapabilityFlags::ALL_CURRENT)?).await
}

pub(super) fn encode_frame(frame: &ClusterFrame, caps: CapabilityFlags) -> io::Result<Vec<u8>> {
    // Match bincode::serialize's fixed integers. Size checking happens before
    // payload allocation and before any part of the header hits the socket.
    let codec = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_CLUSTER_FRAME_SIZE as u64);
    let encoded = match frame {
        // Bincode embeds snapshots inline. Even three empty vectors would shift
        // the protocol range and capabilities for a down-level reader.
        ClusterFrame::HelloAck {
            node,
            peers,
            snapshot: Some(snapshot),
            compressed_snapshot,
            protocol_min,
            protocol_max,
            capabilities,
            session_token,
        } if !caps.contains(CapabilityFlags::MGMT_AUTH_SYNC) => codec.serialize(&(
            1_u32, // HelloAck discriminant
            node,
            peers,
            Some(crate::protocol::types::LegacySnapshotRef(snapshot)),
            compressed_snapshot,
            protocol_min,
            protocol_max,
            capabilities,
            session_token,
        )),
        _ => codec.serialize(frame),
    };
    encoded.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub(super) async fn write_encoded_frame<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    payload: &[u8],
) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        w.write_all(&(payload.len() as u32).to_be_bytes()).await?;
        w.write_all(payload).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "cluster frame write timeout"))?
}

pub(in super::super) async fn read_frame<R: AsyncReadExt + Unpin>(
    r: &mut R,
) -> io::Result<ClusterFrame> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CLUSTER_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid cluster frame size: {}", len),
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    match bincode::deserialize::<ClusterFrame>(&payload) {
        Ok(frame) => Ok(frame),
        Err(primary_err) => decode_legacy_hello(&payload)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, primary_err)),
    }
}

// Older bpapi peers included the negotiated fields but no session token.
// Read the optional suffix separately so compressed snapshots are not lost.
fn decode_legacy_hello(mut payload: &[u8]) -> bincode::Result<ClusterFrame> {
    let codec = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(payload.len() as u64);
    let legacy: LegacyHelloFrame = codec.deserialize_from(&mut payload)?;
    let mut frame = ClusterFrame::from(legacy);
    if !payload.is_empty() {
        if let ClusterFrame::HelloAck {
            compressed_snapshot,
            protocol_min,
            protocol_max,
            capabilities,
            session_token,
            ..
        } = &mut frame
        {
            (
                *compressed_snapshot,
                *protocol_min,
                *protocol_max,
                *capabilities,
            ) = codec.deserialize_from(&mut payload)?;
            if !payload.is_empty() {
                *session_token = codec.deserialize(payload)?;
            }
        }
    }
    Ok(frame)
}

#[tokio::test]
async fn oversized_write_never_emits_a_length_header() {
    let mut wire = Vec::new();
    let frame = ClusterFrame::DataChannelHello {
        node_id: "x".repeat(MAX_CLUSTER_FRAME_SIZE),
        link_id: 1,
        channel_id: 0,
        total_channels: 1,
    };
    let err = write_frame(&mut wire, &frame).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(wire.is_empty());
}
