//! Runtime Kafka Consumer Group coordination session for [`KafkaSource`].
//!
//! Handles `FindCoordinator v1`, `JoinGroup v2`, `SyncGroup v1` (including
//! leader round-robin partition assignment), `OffsetFetch v3`, `Heartbeat v1`,
//! and `OffsetCommit v2`.

use super::consumer::KafkaSource;
use super::group::{
    decode_find_coordinator_response_v1, decode_heartbeat_response_v1,
    decode_join_group_response_v2, decode_offset_commit_response_v2,
    decode_offset_fetch_response_v3, decode_sync_group_response_v1,
    encode_consumer_protocol_assignment, encode_find_coordinator_request_v1,
    encode_heartbeat_request_v1, encode_join_group_request_v2, encode_offset_commit_request_v2,
    encode_offset_fetch_request_v3, encode_sync_group_request_v1, JoinGroupRequestParams,
    KafkaJoinGroupMember, OffsetCommitRequestParams, SyncGroupRequestParams,
};
use super::transport::KafkaStream;
use crate::types::BridgeError;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

pub(super) struct GroupSession {
    pub(super) group_id: String,
    pub(super) coordinator: KafkaStream,
    pub(super) generation_id: i32,
    pub(super) member_id: String,
    pub(super) assigned_partitions: Vec<i32>,
    pub(super) last_heartbeat: Instant,
    pub(super) last_commit: Instant,
    pub(super) dirty_offsets: bool,
}

impl KafkaSource {
    pub(super) async fn join_consumer_group(
        &self,
        group_id: &str,
    ) -> Result<GroupSession, BridgeError> {
        let mut coord = self.connect_group_coordinator(group_id).await?;
        let jg = self.send_join_group(&mut coord, group_id).await?;
        let leader_assignments = if jg.member_id == jg.leader_id {
            self.compute_round_robin_assignments(&jg.members, &jg.member_id)
        } else {
            Vec::new()
        };
        let assigned = self
            .send_sync_group(
                &mut coord,
                group_id,
                jg.generation_id,
                &jg.member_id,
                &leader_assignments,
            )
            .await?;
        let effective_parts = if assigned.is_empty() {
            self.configured_partitions()
        } else {
            assigned
        };
        self.fetch_committed_offsets(&mut coord, group_id, &effective_parts)
            .await?;

        let now = Instant::now();
        Ok(GroupSession {
            group_id: group_id.to_string(),
            coordinator: coord,
            generation_id: jg.generation_id,
            member_id: jg.member_id,
            assigned_partitions: effective_parts,
            last_heartbeat: now,
            last_commit: now,
            dirty_offsets: false,
        })
    }

    async fn connect_group_coordinator(&self, group_id: &str) -> Result<KafkaStream, BridgeError> {
        let (_boot_addr, mut boot_stream) = self.connect_any_bootstrap().await?;
        let cid = self.corr_id.fetch_add(1, Ordering::Relaxed);
        let req = encode_find_coordinator_request_v1(cid, &self.config.client_id, group_id);
        let resp = boot_stream.roundtrip_timed(&req, self.timeout()).await?;
        let (rcid, info) = decode_find_coordinator_response_v1(&resp)?;
        if rcid != cid || info.error_code != 0 {
            return Err(BridgeError::Protocol(format!(
                "Kafka FindCoordinator failed (code {}): {}",
                info.error_code,
                info.error_message.unwrap_or_default()
            )));
        }
        self.open_stream_to(&info.addr()).await
    }

    async fn send_join_group(
        &self,
        coord: &mut KafkaStream,
        group_id: &str,
    ) -> Result<super::group::KafkaJoinGroupResult, BridgeError> {
        let cid = self.corr_id.fetch_add(1, Ordering::Relaxed);
        let topic_slice = [self.config.topic.as_str()];
        let req = encode_join_group_request_v2(&JoinGroupRequestParams {
            correlation_id: cid,
            client_id: &self.config.client_id,
            group_id,
            session_timeout_ms: self.config.session_timeout_ms.max(1_000),
            rebalance_timeout_ms: self.config.rebalance_timeout_ms.max(1_000),
            member_id: "",
            protocol_name: "range",
            topics: &topic_slice,
        });
        let resp = coord.roundtrip_timed(&req, self.timeout()).await?;
        let (rcid, jg) = decode_join_group_response_v2(&resp)?;
        if rcid != cid || jg.error_code != 0 {
            return Err(BridgeError::Protocol(format!(
                "Kafka JoinGroup failed with error code {}",
                jg.error_code
            )));
        }
        Ok(jg)
    }

    async fn send_sync_group(
        &self,
        coord: &mut KafkaStream,
        group_id: &str,
        generation_id: i32,
        member_id: &str,
        assignments: &[(String, Vec<u8>)],
    ) -> Result<Vec<i32>, BridgeError> {
        let cid = self.corr_id.fetch_add(1, Ordering::Relaxed);
        let req = encode_sync_group_request_v1(&SyncGroupRequestParams {
            correlation_id: cid,
            client_id: &self.config.client_id,
            group_id,
            generation_id,
            member_id,
            assignments,
        });
        let resp = coord.roundtrip_timed(&req, self.timeout()).await?;
        let (rcid, sg) = decode_sync_group_response_v1(&resp)?;
        if rcid != cid || sg.error_code != 0 {
            return Err(BridgeError::Protocol(format!(
                "Kafka SyncGroup failed with error code {}",
                sg.error_code
            )));
        }
        Ok(sg
            .assignment
            .into_iter()
            .filter(|(t, _)| t == &self.config.topic)
            .flat_map(|(_, ps)| ps)
            .collect())
    }

    fn compute_round_robin_assignments(
        &self,
        members: &[KafkaJoinGroupMember],
        self_member_id: &str,
    ) -> Vec<(String, Vec<u8>)> {
        let all_parts = self.configured_partitions();
        let member_ids: Vec<&str> = if members.is_empty() {
            vec![self_member_id]
        } else {
            members.iter().map(|m| m.member_id.as_str()).collect()
        };
        let mut buckets: Vec<Vec<i32>> = vec![Vec::new(); member_ids.len()];
        for (idx, part) in all_parts.into_iter().enumerate() {
            buckets[idx % member_ids.len()].push(part);
        }
        member_ids
            .into_iter()
            .zip(buckets)
            .map(|(mid, parts)| {
                let encoded = encode_consumer_protocol_assignment(&[(
                    self.config.topic.as_str(),
                    parts.as_slice(),
                )]);
                (mid.to_string(), encoded)
            })
            .collect()
    }

    async fn fetch_committed_offsets(
        &self,
        coord: &mut KafkaStream,
        group_id: &str,
        partitions: &[i32],
    ) -> Result<(), BridgeError> {
        let cid = self.corr_id.fetch_add(1, Ordering::Relaxed);
        let req = encode_offset_fetch_request_v3(
            cid,
            &self.config.client_id,
            group_id,
            &self.config.topic,
            partitions,
        );
        let resp = coord.roundtrip_timed(&req, self.timeout()).await?;
        let (rcid, results) = decode_offset_fetch_response_v3(&resp)?;
        if rcid != cid {
            return Err(BridgeError::Protocol(
                "Kafka OffsetFetch correlation_id mismatch".into(),
            ));
        }
        for entry in results {
            if entry.error_code == 0
                && entry.offset >= 0
                && self
                    .offsets
                    .get(&entry.partition)
                    .is_none_or(|cur| entry.offset > *cur)
            {
                self.offsets.insert(entry.partition, entry.offset);
            }
        }
        Ok(())
    }

    pub(super) async fn send_group_heartbeat(
        &self,
        grp: &mut GroupSession,
    ) -> Result<(), BridgeError> {
        let cid = self.corr_id.fetch_add(1, Ordering::Relaxed);
        let req = encode_heartbeat_request_v1(
            cid,
            &self.config.client_id,
            &grp.group_id,
            grp.generation_id,
            &grp.member_id,
        );
        let resp = grp
            .coordinator
            .roundtrip_timed(&req, self.timeout())
            .await?;
        let (rcid, err_code) = decode_heartbeat_response_v1(&resp)?;
        if rcid != cid || err_code != 0 {
            return Err(BridgeError::Protocol(format!(
                "Kafka Heartbeat failed with error code {}",
                err_code
            )));
        }
        grp.last_heartbeat = Instant::now();
        Ok(())
    }

    pub(super) async fn commit_group_offsets(
        &self,
        grp: &mut GroupSession,
    ) -> Result<(), BridgeError> {
        let pairs: Vec<(i32, i64)> = grp
            .assigned_partitions
            .iter()
            .filter_map(|p| self.offsets.get(p).map(|o| (*p, *o)))
            .collect();
        if pairs.is_empty() {
            grp.dirty_offsets = false;
            return Ok(());
        }
        let cid = self.corr_id.fetch_add(1, Ordering::Relaxed);
        let req = encode_offset_commit_request_v2(&OffsetCommitRequestParams {
            correlation_id: cid,
            client_id: &self.config.client_id,
            group_id: &grp.group_id,
            generation_id: grp.generation_id,
            member_id: &grp.member_id,
            topic: &self.config.topic,
            offsets: &pairs,
        });
        let resp = grp
            .coordinator
            .roundtrip_timed(&req, self.timeout())
            .await?;
        let (rcid, results) = decode_offset_commit_response_v2(&resp)?;
        if rcid != cid {
            return Err(BridgeError::Protocol(
                "Kafka OffsetCommit correlation_id mismatch".into(),
            ));
        }
        for r in results {
            if r.error_code != 0 {
                return Err(BridgeError::Protocol(format!(
                    "Kafka OffsetCommit partition {} error {}",
                    r.partition, r.error_code
                )));
            }
        }
        grp.last_commit = Instant::now();
        grp.dirty_offsets = false;
        Ok(())
    }

    pub(super) async fn maintain_group_session(
        &self,
        grp: &mut GroupSession,
        delivered: usize,
    ) -> Result<(), BridgeError> {
        if delivered > 0 {
            grp.dirty_offsets = true;
        }
        let hb_interval = Duration::from_millis(self.config.heartbeat_interval_ms.max(20));
        if grp.last_heartbeat.elapsed() >= hb_interval {
            self.send_group_heartbeat(grp).await?;
        }
        let commit_interval = Duration::from_millis(self.config.auto_commit_interval_ms.max(20));
        if grp.dirty_offsets && grp.last_commit.elapsed() >= commit_interval {
            self.commit_group_offsets(grp).await?;
        }
        Ok(())
    }
}
