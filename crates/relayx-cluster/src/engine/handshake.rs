//! `bpapi` peer handshake, protocol capability negotiation, and cluster capability queries.

use super::peer::{encode_frame, read_frame, write_encoded_frame, write_frame};
use super::replication::{PendingCommit, ReplicationState};
use super::route_sync::{decode_compressed_snapshot, SnapshotRx};
use super::{ClusterEngine, PeerLink};
use crate::bpapi::{
    compute_cluster_capabilities, negotiate_protocol, sanitize_snapshot_for_peer, CapabilityFlags,
    ClusterCapabilitiesView, PeerNegotiation,
};
use crate::protocol::{ClusterFrame, ClusterSnapshot, NodeInfo, NodeRole};
use crate::tls::ClusterStream;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::broadcast::{error::TryRecvError, Receiver};

fn new_session_token() -> io::Result<u64> {
    let random = relayx_common::tls::ring_provider().secure_random;
    loop {
        let mut bytes = [0; 8];
        random
            .fill(&mut bytes)
            .map_err(|_| io::Error::other("session token generation failed"))?;
        let token = u64::from_ne_bytes(bytes);
        if token != 0 {
            return Ok(token);
        }
    }
}

struct JoiningFeed {
    cut: u64,
    commits: Receiver<PendingCommit>,
    chunks: Vec<ClusterFrame>,
}

impl ClusterEngine {
    /// Return the cluster-wide negotiated `bpapi` capability matrix across local + connected peers.
    pub fn cluster_capabilities(&self) -> ClusterCapabilitiesView {
        let peers: Vec<PeerNegotiation> = self
            .links
            .iter()
            .map(|e| e.value().negotiation.clone())
            .collect();
        compute_cluster_capabilities(&self.options.bpapi, peers)
    }

    /// Return `true` when the local node AND every currently connected peer support `flag`.
    pub fn supports_cluster_capability(&self, flag: CapabilityFlags) -> bool {
        self.cluster_capabilities()
            .active_capabilities
            .contains(flag)
    }

    /// Return the negotiated `bpapi` session view for a specific connected peer, if connected.
    pub fn peer_capabilities(&self, peer_id: &str) -> Option<PeerNegotiation> {
        self.links
            .get(peer_id)
            .map(|e| e.value().negotiation.clone())
    }

    pub(super) async fn dial_peer(self: &Arc<Self>, addr: &str) -> io::Result<NodeInfo> {
        let tcp = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer connect timeout"))??;
        let _ = tcp.set_nodelay(true);
        let mut stream = self.upgrade_outbound(addr, tcp).await?;

        let local_bp = &self.options.bpapi;
        write_frame(
            &mut stream,
            &ClusterFrame::Hello {
                node: self.self_info.clone(),
                protocol_min: local_bp.protocol_min,
                protocol_max: local_bp.protocol_max,
                capabilities: local_bp.capabilities,
            },
        )
        .await?;
        let ack = tokio::time::timeout(Duration::from_secs(3), read_frame(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HelloAck timeout"))??;

        let ClusterFrame::HelloAck {
            node: remote_info,
            peers,
            snapshot,
            compressed_snapshot,
            protocol_min,
            protocol_max,
            capabilities,
            session_token,
        } = ack
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected HelloAck",
            ));
        };
        if remote_info.node_id == self.config.node_id {
            return Ok(remote_info);
        }

        let (negotiated_ver, negotiated_caps) =
            negotiate_protocol(local_bp, protocol_min, protocol_max, capabilities)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let negotiation = PeerNegotiation::new(
            remote_info.node_id.clone(),
            negotiated_ver,
            protocol_min,
            protocol_max,
            capabilities,
            negotiated_caps,
        );

        if self.left_cluster.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "local node left cluster",
            ));
        }
        self.ingest_discovered_peers(&remote_info, &peers);
        let snap = self.decode_snapshot(snapshot.map(|s| *s), compressed_snapshot)?;
        self.attach_primary(
            &remote_info,
            negotiation,
            stream,
            true,
            session_token,
            snap,
            None,
        );
        self.maybe_propose_member_added(&remote_info);
        Ok(remote_info)
    }

    pub(super) async fn handle_inbound_connection(
        self: &Arc<Self>,
        tcp: TcpStream,
    ) -> io::Result<()> {
        let mut stream = self.upgrade_inbound(tcp).await?;
        let first = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hello timeout"))??;

        match first {
            ClusterFrame::Hello {
                node,
                protocol_min,
                protocol_max,
                capabilities,
            } => {
                self.handle_inbound_primary(node, protocol_min, protocol_max, capabilities, stream)
                    .await
            }
            ClusterFrame::DataChannelHello {
                node_id,
                link_id,
                channel_id,
                ..
            } => {
                self.handle_inbound_data_channel(node_id, link_id, channel_id, stream)
                    .await
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected Hello or DataChannelHello",
            )),
        }
    }

    async fn handle_inbound_primary(
        self: &Arc<Self>,
        remote_info: NodeInfo,
        remote_min: u16,
        remote_max: u16,
        remote_caps: CapabilityFlags,
        mut stream: ClusterStream,
    ) -> io::Result<()> {
        if remote_info.node_id == self.config.node_id {
            return Ok(());
        }
        if self.left_cluster.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "local node left cluster",
            ));
        }
        let local_bp = &self.options.bpapi;
        let (negotiated_ver, negotiated_caps) =
            negotiate_protocol(local_bp, remote_min, remote_max, remote_caps)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let negotiation = PeerNegotiation::new(
            remote_info.node_id.clone(),
            negotiated_ver,
            remote_min,
            remote_max,
            remote_caps,
            negotiated_caps,
        );

        self.ingest_discovered_peers(&remote_info, &[]);

        // Subscribe under the same barrier as the commit hook. Network IO
        // happens outside the barrier, with a bounded buffer for the suffix.
        let (snap, mut joining) =
            if self.config.role == NodeRole::Core && remote_info.role == NodeRole::Replicant {
                let state = self.replication.lock();
                let commits = state.pending.subscribe();
                let snap = self.export_core_snapshot();
                let cut = snap.seq;
                (
                    Some(snap),
                    Some(JoiningFeed {
                        cut,
                        commits,
                        chunks: Vec::new(),
                    }),
                )
            } else {
                (None, None)
            };
        let session_token = new_session_token()?;
        let (ack, chunks) = self.snapshot_ack(
            snap,
            negotiated_caps,
            self.collect_known_peers(),
            session_token,
        )?;
        if let Some(feed) = &mut joining {
            feed.chunks = chunks;
        }
        write_encoded_frame(&mut stream, &encode_frame(&ack, negotiated_caps)?).await?;
        self.attach_primary(
            &remote_info,
            negotiation,
            stream,
            false,
            session_token,
            None,
            joining,
        );
        self.maybe_propose_member_added(&remote_info);
        Ok(())
    }

    fn snapshot_ack(
        &self,
        snap: Option<ClusterSnapshot>,
        caps: CapabilityFlags,
        peers: Vec<NodeInfo>,
        session_token: u64,
    ) -> io::Result<(ClusterFrame, Vec<ClusterFrame>)> {
        let bp = &self.options.bpapi;
        let mut ack = ClusterFrame::HelloAck {
            node: self.self_info.clone(),
            peers,
            snapshot: None,
            compressed_snapshot: None,
            protocol_min: bp.protocol_min,
            protocol_max: bp.protocol_max,
            capabilities: bp.capabilities,
            session_token,
        };
        let chunks = match snap {
            Some(snap) => {
                self.prepare_snapshot(&mut ack, sanitize_snapshot_for_peer(snap, caps), caps)?
            }
            None => Vec::new(),
        };
        Ok((ack, chunks))
    }

    fn attach_primary(
        self: &Arc<Self>,
        remote: &NodeInfo,
        negotiation: PeerNegotiation,
        stream: ClusterStream,
        outbound: bool,
        session_token: u64,
        snapshot: Option<ClusterSnapshot>,
        joining: Option<JoiningFeed>,
    ) {
        let mut state = self.replication.lock();
        if self.left_cluster.load(Ordering::Acquire) {
            return;
        }
        let existing = self.links.get(&remote.node_id).map(|l| l.link_id);
        let link =
            self.attach_peer_stream(remote.clone(), negotiation, stream, outbound, session_token);
        if existing == Some(link.link_id) {
            return; // Lost the simultaneous-dial tie. Ignore its snapshot too.
        }
        if self.config.role == NodeRole::Core && remote.role == NodeRole::Replicant {
            if let Some(joining) = joining {
                self.finish_join(&mut state, &link, joining);
            } else {
                // Core dialed a Replicant. Send the snapshot as the first feed frame.
                self.send_full_snapshot(&mut state, &link);
            }
        }
        if remote.role == NodeRole::Core {
            if let Some(snap) = snapshot {
                self.install_peer_snapshot(&mut state, &link, snap);
            }
            let ops = self.routes.local_route_ops();
            if !ops.is_empty() {
                link.send_sync_frame(ClusterFrame::RouteDeltaPush {
                    node_id: self.config.node_id.clone(),
                    ops,
                });
            }
        }
    }

    fn finish_join(&self, state: &mut ReplicationState, link: &PeerLink, mut joining: JoiningFeed) {
        // The replication barrier keeps all chunks ahead of cut + 1, including live commits.
        for chunk in joining.chunks {
            if !link.send_sync_frame(chunk) {
                return;
            }
        }
        state.sent.insert(link.link_id, joining.cut);
        loop {
            match joining.commits.try_recv() {
                Ok(Some((seq, entries))) => {
                    self.send_rlog(state, link, seq, &entries, &mut Default::default())
                }
                Err(TryRecvError::Empty) => break,
                Ok(None) | Err(_) => {
                    self.send_full_snapshot(state, link);
                    break;
                }
            }
        }
    }

    /// Resend a full cut using an inline HelloAck or negotiated chunks on the live feed.
    pub(super) fn send_full_snapshot(&self, state: &mut ReplicationState, link: &PeerLink) {
        let snap = self.export_core_snapshot();
        let cut = snap.seq;
        let Ok((ack, chunks)) = self.snapshot_ack(
            Some(snap),
            link.negotiation.negotiated_capabilities,
            Vec::new(),
            0,
        ) else {
            link.require_resnapshot("metadata snapshot exceeds negotiated limit");
            return;
        };
        let sent = if chunks.is_empty() {
            link.send_sync_frame(ack)
        } else {
            chunks.into_iter().all(|chunk| link.send_sync_frame(chunk))
        };
        if sent {
            state.sent.insert(link.link_id, cut);
        }
    }

    pub(super) fn receive_snapshot(
        &self,
        link: &PeerLink,
        node: NodeInfo,
        snapshot: Option<ClusterSnapshot>,
        compressed: Option<Vec<u8>>,
    ) {
        if node != link.info
            || self.config.role != NodeRole::Replicant
            || node.role != NodeRole::Core
        {
            return;
        }
        match self.decode_snapshot(snapshot, compressed) {
            Ok(Some(snap)) => self.install_peer_snapshot(&mut self.replication.lock(), link, snap),
            Ok(None) => {}
            Err(_) => link.require_resnapshot("invalid compressed snapshot"),
        }
    }

    pub(super) fn receive_snapshot_chunk(&self, link: &PeerLink, frame: ClusterFrame) {
        let compressed = matches!(
            &frame,
            ClusterFrame::SnapshotChunk {
                compressed: true,
                ..
            }
        );
        let result = {
            let mut slot = link.snapshot_rx.lock();
            let result =
                if self.config.role == NodeRole::Replicant && link.info.role == NodeRole::Core {
                    SnapshotRx::accept(&mut slot, frame, link.negotiation.negotiated_capabilities)
                } else {
                    Err("unexpected snapshot sender or receiver")
                };
            if result.is_err() {
                *slot = None;
            }
            result
        };
        match result {
            Ok(Some(snap)) => {
                if compressed {
                    self.sync_compression.record_decompressed_ok();
                }
                self.install_peer_snapshot(&mut self.replication.lock(), link, snap);
            }
            Ok(None) => {}
            Err(reason) => {
                if compressed {
                    self.sync_compression.record_decompression_rejected();
                }
                link.require_resnapshot(reason);
            }
        }
    }

    fn install_peer_snapshot(
        &self,
        state: &mut ReplicationState,
        link: &PeerLink,
        snap: ClusterSnapshot,
    ) {
        if self.config.role != NodeRole::Replicant || !self.is_current_link(link) {
            return;
        }
        let previous = self.rlog_seq.load(std::sync::atomic::Ordering::Acquire);
        // The active source can reinstall a cut or restart from an older one.
        // A lagging second Core must never roll a healthy feed back.
        let same_source = state
            .source
            .as_ref()
            .is_some_and(|(id, start, generation)| {
                id == &link.info.node_id
                    && (link.info.started_at_ms != *start
                        || *generation == link.link_id
                        || snap.seq == previous)
            });
        if state.source.is_some() && snap.seq <= previous && !same_source {
            return;
        }
        // A legacy v1 snapshot may omit ACLs. Current peers send an authoritative
        // list even when it is empty. No ACL-specific bpapi bit exists.
        let acl_present = link.negotiation.negotiated_version > 1 || !snap.acl_rules.is_empty();
        self.apply_snapshot_and_metadata(
            snap,
            link.negotiation.negotiated_capabilities,
            acl_present,
        );
        state.source = Some((
            link.info.node_id.clone(),
            link.info.started_at_ms,
            link.link_id,
        ));
    }

    fn decode_snapshot(
        &self,
        snapshot: Option<ClusterSnapshot>,
        compressed_snapshot: Option<Vec<u8>>,
    ) -> io::Result<Option<ClusterSnapshot>> {
        let Some(bytes) = compressed_snapshot else {
            return Ok(snapshot);
        };
        match decode_compressed_snapshot(&bytes) {
            Ok(snap) => {
                self.sync_compression.record_decompressed_ok();
                Ok(Some(snap))
            }
            Err(err) => {
                self.sync_compression.record_decompression_rejected();
                Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::bpapi::{BpapiConfig, CapabilityFlags};
    use crate::engine::{ClusterConfig, ClusterEngine, ClusterOptions};
    use crate::mq::QueueConfig;
    use crate::protocol::{ClusterFrame, ClusterSnapshot, NodeRole, ReplicatedUser, RlogEntry};
    use std::net::TcpListener as StdTcpListener;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::watch;

    fn reserve_port() -> std::net::SocketAddr {
        StdTcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }

    async fn spawn_bpapi_node(
        node_id: &str,
        role: NodeRole,
        seeds: Vec<String>,
        bpapi: BpapiConfig,
    ) -> (
        std::sync::Arc<ClusterEngine>,
        std::net::SocketAddr,
        watch::Sender<bool>,
    ) {
        let addr = reserve_port();
        let cfg = ClusterConfig {
            enabled: true,
            node_id: node_id.to_string(),
            role,
            bind_addr: addr.to_string(),
            advertise_addr: addr.to_string(),
            mqtt_addr: format!("127.0.0.1:{}", 24000 + (addr.port() % 1000)),
            seeds,
            heartbeat_interval_secs: 1,
            peer_timeout_secs: 5,
        };
        let opts = ClusterOptions {
            bpapi,
            ..ClusterOptions::default()
        };
        let eng = ClusterEngine::open_with_options(cfg, opts).unwrap();
        let (tx, rx) = watch::channel(false);
        let bound = eng.start(rx).await.unwrap();
        (eng, bound, tx)
    }

    async fn wait_for(condition: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(7), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("replication did not recover");
    }

    #[tokio::test]
    async fn regression_restarted_primary_can_have_an_earlier_clock() {
        let (rep, _, _stop) =
            spawn_bpapi_node("rep", NodeRole::Replicant, vec![], BpapiConfig::default()).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bp = &rep.options.bpapi;
        let connect = async |started_at_ms| {
            let peer = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let node = crate::protocol::NodeInfo {
                node_id: "core".into(),
                role: NodeRole::Core,
                cluster_addr: listener.local_addr().unwrap().to_string(),
                started_at_ms,
                ..rep.self_info.clone()
            };
            rep.handle_inbound_primary(
                node,
                bp.protocol_min,
                bp.protocol_max,
                bp.capabilities,
                crate::tls::ClusterStream::Plain(stream),
            )
            .await
            .unwrap();
            (peer, Arc::clone(rep.links.get("core").unwrap().value()))
        };
        let (_old_socket, old) = connect(200).await;
        let install = |link: &super::PeerLink, seq| {
            rep.receive_snapshot(
                link,
                link.info.clone(),
                Some(ClusterSnapshot {
                    seq,
                    ..Default::default()
                }),
                None,
            );
        };
        install(&old, 5);
        let (_new_socket, new) = connect(100).await;
        assert_ne!(old.link_id, new.link_id);
        assert!(old.closed.load(Ordering::Acquire));
        install(&new, 2);
        install(&old, 10);
        assert_eq!(rep.rlog_seq.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn negotiated_chunked_join_then_live_delta() {
        let (core, addr, _core_stop) =
            spawn_bpapi_node("chunk-core", NodeRole::Core, vec![], BpapiConfig::default()).await;
        let (rep, _, _rep_stop) = spawn_bpapi_node(
            "chunk-rep",
            NodeRole::Replicant,
            vec![],
            BpapiConfig::default(),
        )
        .await;
        core.snapshot_inline_limit.store(1, Ordering::Relaxed);
        core.on_local_subscribe(&"large/".repeat(300));
        wait_for(|| core.export_core_snapshot().seq > 0).await;
        let cut = core.export_core_snapshot().seq;
        rep.try_join(&addr.to_string()).await.unwrap();
        core.on_local_subscribe("after");
        wait_for(|| rep.rlog_seq.load(Ordering::Acquire) > cut).await;
        assert!(rep.routes.match_remote("after").is_some());
        assert!(rep.routes.match_remote(&"large/".repeat(300)).is_some());
        assert!(core.sync_compression_metrics().compressed_frames_sent > 0);
        assert!(rep.sync_compression_metrics().decompressed_frames_received > 0);
    }

    #[tokio::test]
    async fn gap_and_overflow_reconnect_at_committed_cut_and_reject_old_generation() {
        let (core, addr, _stop_core) =
            spawn_bpapi_node("core", NodeRole::Core, vec![], BpapiConfig::default()).await;
        let (rep, _, _stop_rep) =
            spawn_bpapi_node("rep", NodeRole::Replicant, vec![], BpapiConfig::default()).await;
        wait_for(|| core.is_raft_leader()).await;
        let user = ReplicatedUser {
            username: "live".into(),
            password_hash: "x".into(),
            salt: "s".into(),
            is_superuser: false,
        };
        core.replicate_user_put(user.clone());
        wait_for(|| !core.list_replicated_users().is_empty()).await;
        let snap = core.export_core_snapshot();
        assert_eq!(snap.seq, 1);
        assert!(core.shared_sm.as_ref().unwrap().last_applied_index() > snap.seq);
        rep.try_join(&addr.to_string()).await.unwrap();
        let old = Arc::clone(rep.links.get("core").unwrap().value());
        let cut = rep.rlog_seq.load(Ordering::Acquire);
        rep.receive_rlog(&old, cut + 2, vec![RlogEntry::UserDel("live".into())]);
        assert_eq!(rep.rlog_seq.load(Ordering::Acquire), cut);
        assert_eq!(rep.list_replicated_users(), std::slice::from_ref(&user));
        assert!(old.closed.load(Ordering::Acquire));
        wait_for(|| {
            rep.links
                .get("core")
                .is_some_and(|l| l.link_id != old.link_id)
        })
        .await;
        rep.receive_snapshot(
            &old,
            old.info.clone(),
            Some(ClusterSnapshot {
                seq: cut + 50,
                ..Default::default()
            }),
            None,
        );
        assert_eq!(rep.list_replicated_users(), [user]);

        let link = Arc::clone(core.links.get("rep").unwrap().value());
        let reserved = link
            .ctrl_tx
            .try_reserve_many(link.ctrl_tx.capacity())
            .unwrap();
        core.replicate_user_del("live".into());
        wait_for(|| link.closed.load(Ordering::Acquire)).await;
        drop(reserved);
        wait_for(|| rep.list_replicated_users().is_empty()).await;
        assert!(core
            .links
            .get("rep")
            .is_some_and(|l| l.link_id != link.link_id));
        assert!(rep.rlog_seq.load(Ordering::Acquire) > cut);
    }

    #[tokio::test]
    async fn forced_snapshot_replaces_equal_and_lower_cuts_without_losing_local_routes() {
        let (core, addr, _stop_core) =
            spawn_bpapi_node("core", NodeRole::Core, vec![], BpapiConfig::default()).await;
        let (rep, _, _stop_rep) =
            spawn_bpapi_node("rep", NodeRole::Replicant, vec![], BpapiConfig::default()).await;
        rep.try_join(&addr.to_string()).await.unwrap();
        let link = Arc::clone(rep.links.get("core").unwrap().value());
        rep.on_local_subscribe("local");
        let snap = |seq| ClusterSnapshot {
            seq,
            routes: vec![("stale".into(), vec!["peer".into()])],
            ..Default::default()
        };
        rep.receive_snapshot(&link, core.self_info.clone(), Some(snap(40)), None);
        assert!(rep.routes.has_remote_routes());
        rep.receive_snapshot(
            &link,
            core.self_info.clone(),
            Some(ClusterSnapshot {
                seq: 40,
                ..Default::default()
            }),
            None,
        );
        assert!(!rep.routes.has_remote_routes());
        rep.receive_snapshot(&link, core.self_info.clone(), Some(snap(30)), None);
        assert_eq!(rep.rlog_seq.load(Ordering::Acquire), 30);
        assert!(rep.routes.has_remote_routes());
        assert_eq!(rep.routes.local_route_ops().len(), 1);
        let reserved = link
            .ctrl_tx
            .try_reserve_many(link.ctrl_tx.capacity())
            .unwrap();
        assert!(!link.send_sync_frame(ClusterFrame::RouteDeltaPush {
            node_id: "rep".into(),
            ops: rep.routes.local_route_ops()
        }));
        assert!(link.closed.load(Ordering::Acquire));
        drop(reserved);
    }

    #[tokio::test]
    async fn test_bpapi_live_2node_mixed_version_rolling_upgrade_and_guard() {
        // Node A: current v2 node with all 7 capabilities + a configured MQTT Queue
        let (node_v2, addr_v2, sd_v2) =
            spawn_bpapi_node("core-v2", NodeRole::Core, vec![], BpapiConfig::default()).await;
        node_v2
            .mq
            .create_queue(QueueConfig {
                name: "orders".into(),
                topic_filter: "orders/#".into(),
                ..QueueConfig::default()
            })
            .unwrap();

        // Node B: simulated older v1 Replicant lacking MQ_QUEUES and STREAMS
        let legacy_bp = BpapiConfig {
            protocol_min: 1,
            protocol_max: 1,
            capabilities: CapabilityFlags::LEGACY_V1,
        };
        let (node_v1, _addr_v1, sd_v1) = spawn_bpapi_node(
            "rep-v1",
            NodeRole::Replicant,
            vec![addr_v2.to_string()],
            legacy_bp,
        )
        .await;

        for _ in 0..60 {
            if node_v2.connected_peer_count() >= 1 && node_v1.connected_peer_count() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let caps_v2 = node_v2.cluster_capabilities();
        assert_eq!(caps_v2.active_protocol_version, 1);
        assert_eq!(caps_v2.active_capabilities, CapabilityFlags::LEGACY_V1);
        assert!(caps_v2.mixed_version_rolling_upgrade);
        assert!(node_v2.supports_cluster_capability(CapabilityFlags::OPENRAFT_V2));
        assert!(!node_v2.supports_cluster_capability(CapabilityFlags::MQ_QUEUES));

        // Snapshot sanitization + rlog guard prevented unsupported QueuePut from reaching v1 peer
        assert!(!node_v1.mq.has_queues());

        // Incompatible v3-only peer MUST fail handshake cleanly
        let v3_only = BpapiConfig {
            protocol_min: 3,
            protocol_max: 3,
            capabilities: CapabilityFlags::ALL_CURRENT,
        };
        let (node_v3, _addr_v3, sd_v3) =
            spawn_bpapi_node("rep-v3", NodeRole::Replicant, vec![], v3_only).await;
        let dial_err = node_v3.try_join(&addr_v2.to_string()).await;
        assert!(dial_err.is_err());

        let _ = sd_v3.send(true);
        let _ = sd_v1.send(true);
        let _ = sd_v2.send(true);
    }
}
