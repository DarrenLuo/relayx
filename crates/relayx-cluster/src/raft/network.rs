//! OpenRaft [`RaftNetworkFactory`] / [`RaftNetwork`] adapter over the inter-node mTLS transport.
//!
//! Routes OpenRaft `AppendEntries`, `Vote`, and `InstallSnapshot` RPCs directly across
//! [`ClusterEngine`]'s authenticated TCP/mTLS peer links using
//! correlated `ClusterFrame::RaftRpcReq` / `ClusterFrame::RaftRpcResp` frames.

use super::types::{EmqxRaftNode, EmqxTypeConfig, OpenRaftRpcReq, OpenRaftRpcResp};
use crate::engine::ClusterEngine;
use openraft::error::{InstallSnapshotError, NetworkError, RPCError, RaftError, Unreachable};
use openraft::network::{Backoff, RPCOption};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{RaftNetwork, RaftNetworkFactory};
use std::io;
use std::sync::Weak;
use std::time::Duration;

/// Factory creating per-target [`ClusterRaftNetwork`] clients backed by [`ClusterEngine`].
pub struct ClusterRaftNetworkFactory {
    engine: Weak<ClusterEngine>,
}

impl ClusterRaftNetworkFactory {
    /// Construct a network factory referencing `engine` weakly (avoids `Arc` cycles).
    pub fn new(engine: Weak<ClusterEngine>) -> Self {
        Self { engine }
    }
}

impl RaftNetworkFactory<EmqxTypeConfig> for ClusterRaftNetworkFactory {
    type Network = ClusterRaftNetwork;

    async fn new_client(&mut self, _target: u64, node: &EmqxRaftNode) -> Self::Network {
        ClusterRaftNetwork {
            engine: Weak::clone(&self.engine),
            target_name: node.node_id.clone(),
        }
    }
}

/// Per-peer OpenRaft RPC client delegating transport to [`ClusterEngine`]'s mTLS peer link.
pub struct ClusterRaftNetwork {
    engine: Weak<ClusterEngine>,
    target_name: String,
}

impl ClusterRaftNetwork {
    async fn dispatch_rpc(
        &self,
        req: OpenRaftRpcReq,
        option: RPCOption,
    ) -> io::Result<OpenRaftRpcResp> {
        let Some(engine) = self.engine.upgrade() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "cluster engine dropped",
            ));
        };
        let timeout = option
            .hard_ttl()
            .clamp(Duration::from_millis(250), Duration::from_secs(5));
        engine
            .send_openraft_rpc(&self.target_name, req, timeout)
            .await
    }
}

fn map_io_rpc_error<E: std::error::Error>(err: io::Error) -> RPCError<u64, EmqxRaftNode, E> {
    match err.kind() {
        io::ErrorKind::NotConnected => RPCError::Unreachable(Unreachable::new(&err)),
        _ => RPCError::Network(NetworkError::new(&err)),
    }
}

impl RaftNetwork<EmqxTypeConfig> for ClusterRaftNetwork {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<EmqxTypeConfig>,
        option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, EmqxRaftNode, RaftError<u64>>> {
        match self
            .dispatch_rpc(OpenRaftRpcReq::AppendEntries(rpc), option)
            .await
            .map_err(map_io_rpc_error)?
        {
            OpenRaftRpcResp::AppendEntries(Ok(resp)) => Ok(resp),
            OpenRaftRpcResp::AppendEntries(Err(msg)) => {
                Err(RPCError::Network(NetworkError::new(&io::Error::other(msg))))
            }
            _ => Err(RPCError::Network(NetworkError::new(&io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected RPC response to AppendEntries",
            )))),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<EmqxTypeConfig>,
        option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, EmqxRaftNode, RaftError<u64, InstallSnapshotError>>,
    > {
        match self
            .dispatch_rpc(OpenRaftRpcReq::InstallSnapshot(rpc), option)
            .await
            .map_err(map_io_rpc_error)?
        {
            OpenRaftRpcResp::InstallSnapshot(Ok(resp)) => Ok(resp),
            OpenRaftRpcResp::InstallSnapshot(Err(msg)) => {
                Err(RPCError::Network(NetworkError::new(&io::Error::other(msg))))
            }
            _ => Err(RPCError::Network(NetworkError::new(&io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected RPC response to InstallSnapshot",
            )))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, EmqxRaftNode, RaftError<u64>>> {
        match self
            .dispatch_rpc(OpenRaftRpcReq::Vote(rpc), option)
            .await
            .map_err(map_io_rpc_error)?
        {
            OpenRaftRpcResp::Vote(Ok(resp)) => Ok(resp),
            OpenRaftRpcResp::Vote(Err(msg)) => {
                Err(RPCError::Network(NetworkError::new(&io::Error::other(msg))))
            }
            _ => Err(RPCError::Network(NetworkError::new(&io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected RPC response to Vote",
            )))),
        }
    }

    fn backoff(&self) -> Backoff {
        Backoff::new(std::iter::repeat(Duration::from_millis(50)))
    }
}
