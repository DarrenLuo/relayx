//! WAL mutation state machine and CRC32 snapshot loader for [`super::DurableSessionStore`].

use super::{ClientSessionMeta, SessionSpillMessage, StoredInflightPacket};
use crate::durable::wal::{decode_single_frame, KIND_SNAPSHOT};
use crate::StoredSub;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io;
use std::path::Path;

pub(super) const SESSION_SEG_PREFIX: &str = "sess-";
pub(super) const SESSION_SNAP_FILE: &str = "sessions.snap.bin";
pub(super) const SESSION_SNAP_TMP: &str = "sessions.snap.bin.tmp";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct ClientBucket {
    pub(super) meta: ClientSessionMeta,
    pub(super) queue: VecDeque<SessionSpillMessage>,
    pub(super) inflight: BTreeMap<u16, StoredInflightPacket>,
}

impl ClientBucket {
    pub(super) fn new(client_id: String, now_ms: u64) -> Self {
        Self {
            meta: ClientSessionMeta {
                client_id,
                session_expiry_interval: 0,
                expires_at_ms: None,
                subscriptions: Vec::new(),
                acked_cursor: 0,
                next_seq: 1,
                updated_at_ms: now_ms,
            },
            queue: VecDeque::new(),
            inflight: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) enum SessionWalOp {
    UpsertMeta {
        client_id: String,
        session_expiry_interval: u32,
        expires_at_ms: Option<u64>,
        subscriptions: Vec<StoredSub>,
        updated_at_ms: u64,
    },
    Enqueue {
        client_id: String,
        msg: SessionSpillMessage,
    },
    AckCursor {
        client_id: String,
        cursor: u64,
    },
    SaveInflight {
        client_id: String,
        packet: StoredInflightPacket,
    },
    ClearInflight {
        client_id: String,
        packet_id: u16,
    },
    ClearAllInflight {
        client_id: String,
    },
    RemoveClient {
        client_id: String,
    },
    PurgeExpired {
        now_ms: u64,
    },
}

pub(super) fn apply_session_op(
    clients: &mut HashMap<String, ClientBucket>,
    op: SessionWalOp,
    max_per_client: usize,
) {
    match op {
        SessionWalOp::UpsertMeta {
            client_id,
            session_expiry_interval,
            expires_at_ms,
            subscriptions,
            updated_at_ms,
        } => {
            let bucket = clients
                .entry(client_id.clone())
                .or_insert_with(|| ClientBucket::new(client_id, updated_at_ms));
            bucket.meta.session_expiry_interval = session_expiry_interval;
            bucket.meta.expires_at_ms = expires_at_ms;
            bucket.meta.subscriptions = subscriptions;
            bucket.meta.updated_at_ms = updated_at_ms;
        }
        SessionWalOp::Enqueue { client_id, msg } => {
            let now = msg.enqueued_at_ms;
            let bucket = clients
                .entry(client_id.clone())
                .or_insert_with(|| ClientBucket::new(client_id, now));
            if msg.seq >= bucket.meta.next_seq {
                bucket.meta.next_seq = msg.seq + 1;
            }
            if msg.seq > bucket.meta.acked_cursor {
                while bucket.queue.len() >= max_per_client {
                    bucket.queue.pop_front();
                }
                bucket.queue.push_back(msg);
            }
            bucket.meta.updated_at_ms = now;
        }
        SessionWalOp::AckCursor { client_id, cursor } => {
            if let Some(bucket) = clients.get_mut(&client_id) {
                if cursor > bucket.meta.acked_cursor {
                    bucket.meta.acked_cursor = cursor;
                }
                while bucket
                    .queue
                    .front()
                    .is_some_and(|m| m.seq <= bucket.meta.acked_cursor)
                {
                    bucket.queue.pop_front();
                }
            }
        }
        SessionWalOp::SaveInflight { client_id, packet } => {
            let now = packet.sent_at_ms;
            let bucket = clients
                .entry(client_id.clone())
                .or_insert_with(|| ClientBucket::new(client_id, now));
            bucket.inflight.insert(packet.packet_id, packet);
            bucket.meta.updated_at_ms = now;
        }
        SessionWalOp::ClearInflight {
            client_id,
            packet_id,
        } => {
            if let Some(bucket) = clients.get_mut(&client_id) {
                bucket.inflight.remove(&packet_id);
            }
        }
        SessionWalOp::ClearAllInflight { client_id } => {
            if let Some(bucket) = clients.get_mut(&client_id) {
                bucket.inflight.clear();
            }
        }
        SessionWalOp::RemoveClient { client_id } => {
            clients.remove(&client_id);
        }
        SessionWalOp::PurgeExpired { now_ms } => {
            clients.retain(|_, b| b.meta.expires_at_ms.is_none_or(|exp| exp > now_ms));
            for bucket in clients.values_mut() {
                bucket
                    .queue
                    .retain(|m| m.expiry_at_ms.is_none_or(|exp| exp > now_ms));
            }
        }
    }
}

pub(super) fn load_session_snapshot(
    dir: &Path,
    corrupted_skipped: &mut u64,
) -> io::Result<(HashMap<String, ClientBucket>, u64)> {
    let snap_path = dir.join(SESSION_SNAP_FILE);
    if !snap_path.exists() {
        return Ok((HashMap::new(), 0));
    }
    let bytes = fs::read(&snap_path)?;
    if let Some((KIND_SNAPSHOT, payload)) = decode_single_frame(&bytes) {
        if payload.len() >= 8 {
            if let Ok(seg_bytes) = payload[0..8].try_into() {
                let cut_seg_id = u64::from_le_bytes(seg_bytes);
                if let Ok(buckets) = serde_json::from_slice::<Vec<ClientBucket>>(&payload[8..]) {
                    let map = buckets
                        .into_iter()
                        .map(|b| (b.meta.client_id.clone(), b))
                        .collect();
                    return Ok((map, cut_seg_id));
                }
            }
        }
    }
    *corrupted_skipped += 1;
    tracing::warn!(
        "Corrupted CRC32 session snapshot at {:?}; replaying WAL segments",
        snap_path
    );
    Ok((HashMap::new(), 0))
}
