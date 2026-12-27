//! `bpapi` peer handshake, protocol capability negotiation, and cluster capability queries.

use super::peer::{read_frame, write_frame};
use super::route_sync::{decode_compressed_snapshot, prepare_handshake_snapshot};
use super::ClusterEngine;
use crate::bpapi::{
    compute_cluster_capabilities, negotiate_protocol, sanitize_snapshot_for_peer, CapabilityFlags,
    ClusterCapabilitiesView, PeerNegotiation,
};
use crate::protocol::{ClusterFrame, ClusterSnapshot, NodeInfo, NodeRole};
use crate::tls::ClusterStream;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;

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

        self.ingest_discovered_peers(&remote_info, &peers);
        if self.config.role == NodeRole::Replicant {
            self.apply_handshake_snapshot(snapshot, compressed_snapshot)?;
        }

        let link = self.attach_peer_stream(remote_info.clone(), negotiation, stream, true);
        if remote_info.role == NodeRole::Core {
            let local_ops = self.routes.local_route_ops();
            if !local_ops.is_empty() {
                let _ = link.ctrl_tx.try_send(ClusterFrame::RouteDeltaPush {
                    node_id: self.config.node_id.clone(),
                    ops: local_ops,
                });
            }
        }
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
                channel_id,
                ..
            } => {
                self.handle_inbound_data_channel(node_id, channel_id, stream)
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

        let (snapshot, compressed_snapshot) =
            if self.config.role == NodeRole::Core && remote_info.role == NodeRole::Replicant {
                let sanitized =
                    sanitize_snapshot_for_peer(self.export_core_snapshot(), negotiated_caps);
                prepare_handshake_snapshot(sanitized, negotiated_caps, &self.sync_compression)
            } else {
                (None, None)
            };
        let peers = self.collect_known_peers();
        write_frame(
            &mut stream,
            &ClusterFrame::HelloAck {
                node: self.self_info.clone(),
                peers,
                snapshot,
                compressed_snapshot,
                protocol_min: local_bp.protocol_min,
                protocol_max: local_bp.protocol_max,
                capabilities: local_bp.capabilities,
            },
        )
        .await?;

        self.attach_peer_stream(remote_info.clone(), negotiation, stream, false);
        self.maybe_propose_member_added(&remote_info);
        Ok(())
    }

    fn apply_handshake_snapshot(
        &self,
        snapshot: Option<ClusterSnapshot>,
        compressed_snapshot: Option<Vec<u8>>,
    ) -> io::Result<()> {
        if let Some(bytes) = compressed_snapshot {
            match decode_compressed_snapshot(&bytes) {
                Ok(snap) => {
                    self.sync_compression.record_decompressed_ok();
                    self.apply_snapshot_and_metadata(snap);
                }
                Err(err) => {
                    self.sync_compression.record_decompression_rejected();
                    return Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string()));
                }
            }
        } else if let Some(snap) = snapshot {
            self.apply_snapshot_and_metadata(snap);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::bpapi::{BpapiConfig, CapabilityFlags};
    use crate::engine::{ClusterConfig, ClusterEngine, ClusterOptions};
    use crate::mq::QueueConfig;
    use crate::protocol::NodeRole;
    use std::net::TcpListener as StdTcpListener;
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
