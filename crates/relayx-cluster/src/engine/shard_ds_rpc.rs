//! Shard-aware single-hop Multi-Raft DS router, linearizable read/write handlers,
//! and per-shard parallel async write queues on [`ClusterEngine`].

use super::ds_rpc::DS_RPC_TIMEOUT;
use super::{ClusterEngine, PeerLink};
use crate::bpapi::CapabilityFlags;
use crate::error::ClusterError;
use crate::protocol::{ClusterFrame, NodeRole};
use crate::replicated_ds::shard_rpc::validate_stream_id;
use crate::replicated_ds::{
    ds_shard_for_stream, ShardDsCommand, ShardDsOutcome, ShardDsQuery, ShardDsReadResult,
    DEFAULT_DS_MAX_BATCH_RECORDS,
};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};

const SHARD_WRITER_QUEUE_CAP: usize = 2048;
const REPLICANT_SHARD_WRITERS: usize = 16;
// Reserve 1 KiB for ShardDsReadResp envelope fields + leader_hint within the 16 MiB page cap.
#[cfg(feature = "multi-raft-ds")]
const SHARD_DS_READ_RECORD_BUDGET: usize = 16 * 1024 * 1024 - 1024;

impl ClusterEngine {
    /// Return `true` when Multi-Raft DS data-plane routing is active on this node.
    ///
    /// - On Core nodes: `true` iff `MultiRaftDsEngine` is open locally.
    /// - On Replicant nodes: `true` iff at least one connected Core peer advertises
    ///   `MULTI_RAFT_DS` and negotiated `SHARD_DS_RPC` (even on lean/default Replicants
    ///   built without `fjall`).
    pub fn is_multi_raft_ds_active(&self) -> bool {
        if self.config.role == NodeRole::Core {
            #[cfg(feature = "multi-raft-ds")]
            {
                return self.multi_raft_ds.read().is_some();
            }
            #[cfg(not(feature = "multi-raft-ds"))]
            {
                return false;
            }
        }
        // On Replicants, activate Multi-Raft DS only when at least one Core is connected
        // and EVERY connected Core supports MULTI_RAFT_DS + SHARD_DS_RPC (prevents split-brain
        // during mixed-capability rolling upgrades).
        let mut saw_core = false;
        for entry in self.links.iter() {
            let link = entry.value();
            if link.info.role != NodeRole::Core || link.closed.load(Ordering::Acquire) {
                continue;
            }
            saw_core = true;
            if !is_shard_ds_core_link(link) {
                return false;
            }
        }
        saw_core
    }

    /// Return `true` only on a Core node that currently leads the Multi-Raft shard owning `stream_id`.
    pub(crate) fn is_local_shard_leader(&self, stream_id: &str) -> bool {
        #[cfg(feature = "multi-raft-ds")]
        if let Some(ds) = self.multi_raft_ds() {
            let sid = ds.shard_for_stream(stream_id);
            return ds.is_shard_leader(sid);
        }
        #[cfg(not(feature = "multi-raft-ds"))]
        let _ = stream_id;
        false
    }

    /// Return the authoritative DS shard count currently in effect for stream hashing and metrics.
    pub fn effective_ds_shard_count(&self) -> u16 {
        #[cfg(feature = "multi-raft-ds")]
        if let Some(ds) = self.multi_raft_ds() {
            return ds.shard_count();
        }
        let remote = self.remote_ds_shard_count.load(Ordering::Acquire);
        if remote > 0 {
            return remote;
        }
        self.local_ds_shard_count()
    }

    /// Route a [`ShardDsCommand`] to its owning shard leader (locally on Core, or via single-hop
    /// `ShardDsWriteReq` on non-leader Core / Replicant) and await quorum commit.
    pub(crate) async fn execute_shard_ds_write(
        &self,
        cmd: ShardDsCommand,
        timeout: Duration,
    ) -> Result<ShardDsOutcome, ClusterError> {
        validate_stream_id(cmd.stream_id())?;
        if let ShardDsCommand::AppendBatch { ref records, .. } = cmd {
            if records.is_empty() {
                return Ok(ShardDsOutcome::NoOp);
            }
            if records.len() > DEFAULT_DS_MAX_BATCH_RECORDS {
                return Err(ClusterError::InvalidConfig(format!(
                    "DS batch size {} exceeds maximum {DEFAULT_DS_MAX_BATCH_RECORDS}",
                    records.len()
                )));
            }
        }
        #[cfg(feature = "multi-raft-ds")]
        if let Some(ds) = self.multi_raft_ds() {
            return self.execute_shard_write_on_core(&ds, cmd, timeout).await;
        }
        self.execute_shard_write_via_remote(cmd, timeout, false)
            .await
    }

    /// Route a [`ShardDsQuery`] to its owning shard leader and return its result.
    ///
    /// When `linearizable` is `true`, the owning shard leader enforces OpenRaft quorum
    /// `ensure_linearizable()` before reading from its `fjall` MVCC snapshot.
    pub(crate) async fn execute_shard_ds_read(
        &self,
        query: ShardDsQuery,
        linearizable: bool,
        timeout: Duration,
    ) -> Result<ShardDsReadResult, ClusterError> {
        validate_stream_id(query.stream_id())?;
        #[cfg(feature = "multi-raft-ds")]
        if let Some(ds) = self.multi_raft_ds() {
            return self
                .execute_shard_read_on_core(&ds, query, linearizable, timeout)
                .await;
        }
        self.execute_shard_read_via_remote(query, linearizable, timeout, false)
            .await
    }

    /// Enqueue a fire-and-forget [`ShardDsCommand`] onto its owning per-shard async writer queue.
    pub(crate) fn enqueue_shard_ds_write(self: &Arc<Self>, cmd: ShardDsCommand) {
        let tx = {
            let txs = self.shard_ds_write_txs.read();
            if txs.is_empty() {
                None
            } else {
                let idx = usize::from(ds_shard_for_stream(cmd.stream_id(), txs.len() as u16));
                txs.get(idx).cloned()
            }
        };
        if let Some(tx) = tx {
            match tx.try_send(cmd) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let dropped = self.shard_ds_write_dropped.fetch_add(1, Ordering::Relaxed) + 1;
                    tracing::warn!(dropped, "Per-shard DS write queue full, dropping write");
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    tracing::warn!("Per-shard DS writer unavailable");
                }
            }
            return;
        }
        // Fallback when called before `start()` (e.g. direct unit-test invocation).
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let eng = Arc::clone(self);
            rt.spawn(async move {
                if let Err(err) = eng.execute_shard_ds_write(cmd, DS_RPC_TIMEOUT).await {
                    tracing::debug!(%err, "Direct shard DS write failed");
                }
            });
        }
    }

    /// Spawn independent per-shard async writer tasks so `$q/` and `$s/` writes across distinct
    /// shards commit in parallel with zero cross-shard head-of-line blocking.
    pub(super) fn spawn_shard_ds_writers(self: &Arc<Self>, shutdown_rx: watch::Receiver<bool>) {
        let count = {
            #[cfg(feature = "multi-raft-ds")]
            {
                if let Some(ds) = self.multi_raft_ds() {
                    usize::from(ds.shard_count())
                } else if self.config.role == NodeRole::Replicant {
                    REPLICANT_SHARD_WRITERS
                } else {
                    0
                }
            }
            #[cfg(not(feature = "multi-raft-ds"))]
            {
                if self.config.role == NodeRole::Replicant {
                    REPLICANT_SHARD_WRITERS
                } else {
                    0
                }
            }
        };
        if count == 0 {
            return;
        }
        let mut txs = Vec::with_capacity(count);
        for _ in 0..count {
            let (tx, mut rx) = mpsc::channel::<ShardDsCommand>(SHARD_WRITER_QUEUE_CAP);
            txs.push(tx);
            let eng = Arc::clone(self);
            let mut stop = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    if *stop.borrow() {
                        break;
                    }
                    let cmd = tokio::select! {
                        biased;
                        res = stop.changed() => {
                            if res.is_err() || *stop.borrow() {
                                break;
                            }
                            continue;
                        }
                        item = rx.recv() => match item {
                            Some(c) => c,
                            None => break,
                        },
                    };
                    if let Err(err) = eng.execute_shard_ds_write(cmd, DS_RPC_TIMEOUT).await {
                        tracing::debug!(%err, "Per-shard async DS write failed");
                    }
                }
            });
        }
        *self.shard_ds_write_txs.write() = txs;
    }

    pub(super) fn clear_shard_leader_hints_for_peer(&self, peer_id: &str) {
        self.shard_leaders.retain(|_, leader| leader != peer_id);
    }

    #[cfg(feature = "multi-raft-ds")]
    async fn execute_shard_write_on_core(
        &self,
        ds: &crate::replicated_ds::MultiRaftDsEngine,
        cmd: ShardDsCommand,
        timeout: Duration,
    ) -> Result<ShardDsOutcome, ClusterError> {
        let sid = ds.shard_for_stream(cmd.stream_id());
        if ds.is_shard_leader(sid) {
            match ds.execute_command(cmd.clone(), timeout).await {
                Ok(out) => return Ok(out),
                Err(ClusterError::NotLeader { leader_hint }) => {
                    if let Some(hint) = leader_hint.filter(|h| h != &self.config.node_id) {
                        self.shard_leaders.insert(sid, hint);
                    }
                }
                Err(other) => return Err(other),
            }
        }
        let target = ds
            .shard_leader(sid)
            .or_else(|| self.shard_leaders.get(&sid).map(|v| v.clone()));
        let Some(peer_id) = target.filter(|h| h != &self.config.node_id) else {
            return Err(ClusterError::NotLeader { leader_hint: None });
        };
        let (res, next_hint) = self
            .send_shard_write_to_peer(&peer_id, true, cmd.clone(), timeout)
            .await?;
        match res {
            Ok(out) => Ok(out),
            Err(ClusterError::NotLeader { .. }) => {
                if let Some(hint) = next_hint {
                    if hint == self.config.node_id {
                        return ds.execute_command(cmd, timeout).await;
                    }
                    if hint != peer_id {
                        let (retry_res, _) = self
                            .send_shard_write_to_peer(&hint, true, cmd, timeout)
                            .await?;
                        return retry_res;
                    }
                }
                Err(ClusterError::NotLeader {
                    leader_hint: ds.shard_leader(sid),
                })
            }
            Err(other) => Err(other),
        }
    }

    #[cfg(feature = "multi-raft-ds")]
    async fn execute_shard_read_on_core(
        &self,
        ds: &crate::replicated_ds::MultiRaftDsEngine,
        query: ShardDsQuery,
        linearizable: bool,
        timeout: Duration,
    ) -> Result<ShardDsReadResult, ClusterError> {
        let sid = ds.shard_for_stream(query.stream_id());
        if !linearizable || ds.is_shard_leader(sid) {
            match ds
                .execute_query(query.clone(), linearizable, usize::MAX, timeout)
                .await
            {
                Ok(res) => return Ok(res),
                Err(ClusterError::NotLeader { leader_hint }) => {
                    if let Some(hint) = leader_hint.filter(|h| h != &self.config.node_id) {
                        self.shard_leaders.insert(sid, hint);
                    }
                }
                Err(other) => return Err(other),
            }
        }
        let target = ds
            .shard_leader(sid)
            .or_else(|| self.shard_leaders.get(&sid).map(|v| v.clone()));
        let Some(peer_id) = target.filter(|h| h != &self.config.node_id) else {
            return Err(ClusterError::NotLeader { leader_hint: None });
        };
        let (res, next_hint) = self
            .send_shard_read_to_peer(&peer_id, true, linearizable, query.clone(), timeout)
            .await?;
        match res {
            Ok(out) => Ok(out),
            Err(ClusterError::NotLeader { .. }) => {
                if let Some(hint) = next_hint {
                    if hint == self.config.node_id {
                        return ds
                            .execute_query(query, linearizable, usize::MAX, timeout)
                            .await;
                    }
                    if hint != peer_id {
                        let (retry_res, _) = self
                            .send_shard_read_to_peer(&hint, true, linearizable, query, timeout)
                            .await?;
                        return retry_res;
                    }
                }
                Err(ClusterError::NotLeader {
                    leader_hint: ds.shard_leader(sid),
                })
            }
            Err(other) => Err(other),
        }
    }

    async fn execute_shard_write_via_remote(
        &self,
        cmd: ShardDsCommand,
        timeout: Duration,
        forwarded: bool,
    ) -> Result<ShardDsOutcome, ClusterError> {
        let first_peer = self.pick_shard_target_peer(cmd.stream_id())?;
        let (res, hint) = self
            .send_shard_write_to_peer(&first_peer, forwarded, cmd.clone(), timeout)
            .await?;
        match res {
            Ok(out) => Ok(out),
            Err(ClusterError::NotLeader { .. }) => {
                if let Some(next_peer) = hint {
                    let (retry_res, _) = self
                        .send_shard_write_to_peer(&next_peer, forwarded, cmd, timeout)
                        .await?;
                    return retry_res;
                }
                res
            }
            Err(other) => Err(other),
        }
    }

    async fn execute_shard_read_via_remote(
        &self,
        query: ShardDsQuery,
        linearizable: bool,
        timeout: Duration,
        forwarded: bool,
    ) -> Result<ShardDsReadResult, ClusterError> {
        let first_peer = self.pick_shard_target_peer(query.stream_id())?;
        let (res, hint) = self
            .send_shard_read_to_peer(&first_peer, forwarded, linearizable, query.clone(), timeout)
            .await?;
        match res {
            Ok(out) => Ok(out),
            Err(ClusterError::NotLeader { .. }) => {
                if let Some(next_peer) = hint {
                    let (retry_res, _) = self
                        .send_shard_read_to_peer(
                            &next_peer,
                            forwarded,
                            linearizable,
                            query,
                            timeout,
                        )
                        .await?;
                    return retry_res;
                }
                res
            }
            Err(other) => Err(other),
        }
    }

    fn pick_shard_target_peer(&self, stream_id: &str) -> Result<String, ClusterError> {
        let sc = self.remote_ds_shard_count.load(Ordering::Acquire);
        if sc > 0 {
            let sid = ds_shard_for_stream(stream_id, sc);
            if let Some(leader_id) = self.shard_leaders.get(&sid).map(|v| v.clone()) {
                if self
                    .links
                    .get(&leader_id)
                    .is_some_and(|l| is_shard_ds_core_link(l.value()))
                {
                    return Ok(leader_id);
                }
            }
        }
        self.links
            .iter()
            .find(|e| is_shard_ds_core_link(e.value()))
            .map(|e| e.key().clone())
            .ok_or_else(|| {
                ClusterError::Operation(
                    "no Core peer available with MULTI_RAFT_DS + SHARD_DS_RPC".into(),
                )
            })
    }

    async fn send_shard_write_to_peer(
        &self,
        peer_id: &str,
        forwarded: bool,
        cmd: ShardDsCommand,
        timeout: Duration,
    ) -> Result<(Result<ShardDsOutcome, ClusterError>, Option<String>), ClusterError> {
        let link = self
            .links
            .get(peer_id)
            .map(|l| Arc::clone(l.value()))
            .filter(|l| is_shard_ds_core_link(l))
            .ok_or(ClusterError::NotLeader { leader_hint: None })?;
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let frame = ClusterFrame::ShardDsWriteReq {
            req_id,
            forwarded,
            cmd,
        };
        let resp = self
            .rpc_call(&link, req_id, frame, timeout)
            .await
            .ok_or_else(|| ClusterError::Timeout("Shard DS write RPC timed out".into()))?;
        match resp {
            ClusterFrame::ShardDsWriteResp {
                ok,
                shard_count,
                shard_id,
                outcome,
                leader_hint,
                error,
                ..
            } => {
                self.record_shard_topology_hint(shard_count, shard_id, leader_hint.as_deref());
                if ok {
                    let out = outcome.ok_or_else(|| {
                        ClusterError::Operation("empty outcome in ShardDsWriteResp".into())
                    })?;
                    Ok((Ok(out), leader_hint))
                } else {
                    let err = parse_shard_rpc_err(error, leader_hint.clone());
                    Ok((Err(err), leader_hint))
                }
            }
            _ => Err(ClusterError::Operation(
                "unexpected frame in response to ShardDsWriteReq".into(),
            )),
        }
    }

    async fn send_shard_read_to_peer(
        &self,
        peer_id: &str,
        forwarded: bool,
        linearizable: bool,
        query: ShardDsQuery,
        timeout: Duration,
    ) -> Result<(Result<ShardDsReadResult, ClusterError>, Option<String>), ClusterError> {
        let link = self
            .links
            .get(peer_id)
            .map(|l| Arc::clone(l.value()))
            .filter(|l| is_shard_ds_core_link(l))
            .ok_or(ClusterError::NotLeader { leader_hint: None })?;
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let frame = ClusterFrame::ShardDsReadReq {
            req_id,
            forwarded,
            linearizable,
            query,
        };
        let resp = self
            .rpc_call(&link, req_id, frame, timeout)
            .await
            .ok_or_else(|| ClusterError::Timeout("Shard DS read RPC timed out".into()))?;
        match resp {
            ClusterFrame::ShardDsReadResp {
                ok,
                shard_count,
                shard_id,
                result,
                leader_hint,
                error,
                ..
            } => {
                self.record_shard_topology_hint(shard_count, shard_id, leader_hint.as_deref());
                if ok {
                    let data = result.ok_or_else(|| {
                        ClusterError::Operation("empty result in ShardDsReadResp".into())
                    })?;
                    Ok((Ok(data), leader_hint))
                } else {
                    let err = parse_shard_rpc_err(error, leader_hint.clone());
                    Ok((Err(err), leader_hint))
                }
            }
            _ => Err(ClusterError::Operation(
                "unexpected frame in response to ShardDsReadReq".into(),
            )),
        }
    }

    fn record_shard_topology_hint(
        &self,
        shard_count: u16,
        shard_id: u16,
        leader_hint: Option<&str>,
    ) {
        if shard_count > 0 {
            self.remote_ds_shard_count
                .store(shard_count, Ordering::Release);
        }
        if let Some(hint) = leader_hint {
            self.shard_leaders.insert(shard_id, hint.to_string());
        }
    }

    pub(super) fn handle_shard_ds_write_req(
        self: &Arc<Self>,
        link: &Arc<PeerLink>,
        req_id: u64,
        forwarded: bool,
        cmd: ShardDsCommand,
    ) {
        #[cfg(not(feature = "multi-raft-ds"))]
        {
            let _ = (forwarded, cmd);
            let _ = link.ctrl_tx.try_send(shard_write_err_frame(
                req_id,
                0,
                0,
                None,
                "peer built without multi-raft-ds feature".into(),
            ));
        }
        #[cfg(feature = "multi-raft-ds")]
        {
            let Some(ds) = self.multi_raft_ds() else {
                let _ = link.ctrl_tx.try_send(shard_write_err_frame(
                    req_id,
                    0,
                    0,
                    None,
                    "multi-raft-ds not enabled on peer".into(),
                ));
                return;
            };
            let shard_count = ds.shard_count();
            let eng = Arc::clone(self);
            let link_c = Arc::clone(link);
            self.spawn_general_rpc(
                link,
                || {
                    Some(shard_write_err_frame(
                        req_id,
                        shard_count,
                        0,
                        None,
                        "cluster RPC overload".into(),
                    ))
                },
                async move {
                    let resp = eng
                        .process_shard_write_req(&ds, &link_c.info.node_id, req_id, forwarded, cmd)
                        .await;
                    let _ = link_c.ctrl_tx.try_send(resp);
                },
            );
        }
    }

    pub(super) fn handle_shard_ds_read_req(
        self: &Arc<Self>,
        link: &Arc<PeerLink>,
        req_id: u64,
        forwarded: bool,
        linearizable: bool,
        query: ShardDsQuery,
    ) {
        #[cfg(not(feature = "multi-raft-ds"))]
        {
            let _ = (forwarded, linearizable, query);
            let _ = link.ctrl_tx.try_send(shard_read_err_frame(
                req_id,
                0,
                0,
                None,
                "peer built without multi-raft-ds feature".into(),
            ));
        }
        #[cfg(feature = "multi-raft-ds")]
        {
            let Some(ds) = self.multi_raft_ds() else {
                let _ = link.ctrl_tx.try_send(shard_read_err_frame(
                    req_id,
                    0,
                    0,
                    None,
                    "multi-raft-ds not enabled on peer".into(),
                ));
                return;
            };
            let shard_count = ds.shard_count();
            let eng = Arc::clone(self);
            let link_c = Arc::clone(link);
            self.spawn_general_rpc(
                link,
                || {
                    Some(shard_read_err_frame(
                        req_id,
                        shard_count,
                        0,
                        None,
                        "cluster RPC overload".into(),
                    ))
                },
                async move {
                    let resp = eng
                        .process_shard_read_req(
                            &ds,
                            &link_c.info.node_id,
                            req_id,
                            forwarded,
                            linearizable,
                            query,
                        )
                        .await;
                    let _ = link_c.ctrl_tx.try_send(resp);
                },
            );
        }
    }

    #[cfg(feature = "multi-raft-ds")]
    async fn process_shard_write_req(
        &self,
        ds: &crate::replicated_ds::MultiRaftDsEngine,
        sender_id: &str,
        req_id: u64,
        forwarded: bool,
        cmd: ShardDsCommand,
    ) -> ClusterFrame {
        let sc = ds.shard_count();
        if let Err(err) = validate_stream_id(cmd.stream_id()) {
            return shard_write_err_frame(req_id, sc, 0, None, err.to_string());
        }
        if let ShardDsCommand::AppendBatch { ref records, .. } = cmd {
            if records.len() > DEFAULT_DS_MAX_BATCH_RECORDS {
                return shard_write_err_frame(
                    req_id,
                    sc,
                    0,
                    None,
                    format!(
                        "DS batch size {} exceeds maximum {DEFAULT_DS_MAX_BATCH_RECORDS}",
                        records.len()
                    ),
                );
            }
        }
        let sid = ds.shard_for_stream(cmd.stream_id());
        let mut leader_hint = ds.shard_leader(sid);
        if ds.is_shard_leader(sid) {
            match ds.execute_command(cmd.clone(), DS_RPC_TIMEOUT).await {
                Ok(out) => {
                    return ClusterFrame::ShardDsWriteResp {
                        req_id,
                        ok: true,
                        shard_count: sc,
                        shard_id: sid,
                        outcome: Some(out),
                        leader_hint: Some(self.config.node_id.clone()),
                        error: None,
                    };
                }
                Err(ClusterError::NotLeader { leader_hint: h }) => {
                    leader_hint = h.or_else(|| ds.shard_leader(sid));
                }
                Err(err) => {
                    return shard_write_err_frame(req_id, sc, sid, leader_hint, err.to_string());
                }
            }
        }
        if !forwarded {
            if let Some(target) = leader_hint
                .as_deref()
                .filter(|t| *t != self.config.node_id && *t != sender_id)
            {
                return match self
                    .send_shard_write_to_peer(target, true, cmd, DS_RPC_TIMEOUT)
                    .await
                {
                    Ok((Ok(out), next_hint)) => ClusterFrame::ShardDsWriteResp {
                        req_id,
                        ok: true,
                        shard_count: sc,
                        shard_id: sid,
                        outcome: Some(out),
                        leader_hint: next_hint.or(leader_hint),
                        error: None,
                    },
                    Ok((Err(ClusterError::NotLeader { leader_hint: h }), next_hint)) => {
                        shard_write_err_frame(
                            req_id,
                            sc,
                            sid,
                            h.or(next_hint).or(leader_hint),
                            "not shard leader".into(),
                        )
                    }
                    Ok((Err(err), next_hint)) => shard_write_err_frame(
                        req_id,
                        sc,
                        sid,
                        next_hint.or(leader_hint),
                        err.to_string(),
                    ),
                    Err(err) => {
                        shard_write_err_frame(req_id, sc, sid, leader_hint, err.to_string())
                    }
                };
            }
        }
        shard_write_err_frame(req_id, sc, sid, leader_hint, "not shard leader".into())
    }

    #[cfg(feature = "multi-raft-ds")]
    async fn process_shard_read_req(
        &self,
        ds: &crate::replicated_ds::MultiRaftDsEngine,
        sender_id: &str,
        req_id: u64,
        forwarded: bool,
        linearizable: bool,
        query: ShardDsQuery,
    ) -> ClusterFrame {
        let sc = ds.shard_count();
        if let Err(err) = validate_stream_id(query.stream_id()) {
            return shard_read_err_frame(req_id, sc, 0, None, err.to_string());
        }
        let sid = ds.shard_for_stream(query.stream_id());
        let mut leader_hint = ds.shard_leader(sid);
        if !linearizable || ds.is_shard_leader(sid) {
            match ds
                .execute_query(
                    query.clone(),
                    linearizable,
                    SHARD_DS_READ_RECORD_BUDGET,
                    DS_RPC_TIMEOUT,
                )
                .await
            {
                Ok(result) => {
                    return ClusterFrame::ShardDsReadResp {
                        req_id,
                        ok: true,
                        shard_count: sc,
                        shard_id: sid,
                        result: Some(result),
                        leader_hint: ds
                            .is_shard_leader(sid)
                            .then(|| self.config.node_id.clone())
                            .or(leader_hint),
                        error: None,
                    };
                }
                Err(ClusterError::NotLeader { leader_hint: h }) => {
                    leader_hint = h.or_else(|| ds.shard_leader(sid));
                }
                Err(err) => {
                    return shard_read_err_frame(req_id, sc, sid, leader_hint, err.to_string());
                }
            }
        }
        if !forwarded {
            if let Some(target) = leader_hint
                .as_deref()
                .filter(|t| *t != self.config.node_id && *t != sender_id)
            {
                return match self
                    .send_shard_read_to_peer(target, true, linearizable, query, DS_RPC_TIMEOUT)
                    .await
                {
                    Ok((Ok(result), next_hint)) => ClusterFrame::ShardDsReadResp {
                        req_id,
                        ok: true,
                        shard_count: sc,
                        shard_id: sid,
                        result: Some(result),
                        leader_hint: next_hint.or(leader_hint),
                        error: None,
                    },
                    Ok((Err(ClusterError::NotLeader { leader_hint: h }), next_hint)) => {
                        shard_read_err_frame(
                            req_id,
                            sc,
                            sid,
                            h.or(next_hint).or(leader_hint),
                            "not shard leader".into(),
                        )
                    }
                    Ok((Err(err), next_hint)) => shard_read_err_frame(
                        req_id,
                        sc,
                        sid,
                        next_hint.or(leader_hint),
                        err.to_string(),
                    ),
                    Err(err) => shard_read_err_frame(req_id, sc, sid, leader_hint, err.to_string()),
                };
            }
        }
        shard_read_err_frame(req_id, sc, sid, leader_hint, "not shard leader".into())
    }
}

fn is_shard_ds_core_link(link: &PeerLink) -> bool {
    link.info.role == NodeRole::Core
        && !link.closed.load(Ordering::Acquire)
        && link
            .negotiation
            .negotiated_capabilities
            .contains(CapabilityFlags::SHARD_DS_RPC)
        && link
            .negotiation
            .remote_capabilities
            .contains(CapabilityFlags::MULTI_RAFT_DS)
}

fn parse_shard_rpc_err(error: Option<String>, leader_hint: Option<String>) -> ClusterError {
    let msg = error.unwrap_or_else(|| "remote shard DS RPC failed".into());
    if msg.contains("not shard leader")
        || msg.contains("NotLeader")
        || msg.contains("not the Raft leader")
    {
        ClusterError::NotLeader { leader_hint }
    } else {
        ClusterError::Operation(msg)
    }
}

fn shard_write_err_frame(
    req_id: u64,
    shard_count: u16,
    shard_id: u16,
    leader_hint: Option<String>,
    error: String,
) -> ClusterFrame {
    ClusterFrame::ShardDsWriteResp {
        req_id,
        ok: false,
        shard_count,
        shard_id,
        outcome: None,
        leader_hint,
        error: Some(error),
    }
}

fn shard_read_err_frame(
    req_id: u64,
    shard_count: u16,
    shard_id: u16,
    leader_hint: Option<String>,
    error: String,
) -> ClusterFrame {
    ClusterFrame::ShardDsReadResp {
        req_id,
        ok: false,
        shard_count,
        shard_id,
        result: None,
        leader_hint,
        error: Some(error),
    }
}

#[cfg(test)]
mod tests {
    use super::parse_shard_rpc_err;
    use crate::error::ClusterError;

    #[test]
    fn parse_shard_rpc_err_classifies_all_not_leader_forms() {
        for msg in [
            "not shard leader",
            "NotLeader { leader_hint: Some(\"c2\") }",
            "node is not the Raft leader (leader_hint=Some(\"c2\"))",
        ] {
            assert!(matches!(
                parse_shard_rpc_err(Some(msg.into()), Some("c2".into())),
                ClusterError::NotLeader {
                    leader_hint: Some(ref h)
                } if h == "c2"
            ));
        }
        assert!(matches!(
            parse_shard_rpc_err(Some("disk io failure".into()), None),
            ClusterError::Operation(ref m) if m == "disk io failure"
        ));
    }
}
