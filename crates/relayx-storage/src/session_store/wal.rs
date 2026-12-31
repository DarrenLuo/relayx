//! WAL mutation state machine and CRC32 snapshot loader for [`super::DurableSessionStore`].

use super::{ClientSessionMeta, SessionSpillMessage, StoredInflightPacket};
use crate::StoredSub;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

pub(super) const SESSION_SEG_PREFIX: &str = "sess-";
pub(super) const SESSION_SNAP_FILE: &str = "sessions.snap.bin";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct ClientBucket {
    pub(super) meta: ClientSessionMeta,
    pub(super) queue: VecDeque<SessionSpillMessage>,
    pub(super) inflight: BTreeMap<u16, StoredInflightPacket>,
    #[serde(default)]
    pub inbound_qos2: BTreeSet<u16>,
}

impl ClientBucket {
    fn enqueue(&mut self, msg: SessionSpillMessage, limit: usize) {
        self.meta.updated_at_ms = msg.enqueued_at_ms;
        self.meta.next_seq = self.meta.next_seq.max(msg.seq.saturating_add(1));
        if msg.seq > self.meta.acked_cursor {
            while self.queue.len() >= limit {
                self.queue.pop_front();
            }
            self.queue.push_back(msg);
        }
    }

    fn advance_cursor(&mut self, cursor: u64) -> usize {
        self.meta.acked_cursor = self.meta.acked_cursor.max(cursor);
        self.meta.next_seq = self.meta.next_seq.max(cursor.saturating_add(1));
        let before = self.queue.len();
        while self
            .queue
            .front()
            .is_some_and(|m| m.seq <= self.meta.acked_cursor)
        {
            self.queue.pop_front();
        }
        before - self.queue.len()
    }

    fn insert_packets(&mut self, packets: Vec<StoredInflightPacket>) {
        self.inflight
            .extend(packets.into_iter().map(|p| (p.packet_id, p)));
    }

    pub(super) fn new(client_id: String, now_ms: u64) -> Self {
        Self {
            meta: ClientSessionMeta {
                owner_username: None,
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
            inbound_qos2: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) enum SessionWalOp {
    UpsertMeta {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner_username: Option<String>,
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
    SaveInboundQos2 {
        client_id: String,
        packet_id: u16,
    },
    ClearInboundQos2 {
        client_id: String,
        packet_id: u16,
    },
    ReplaceInflight {
        client_id: String,
        packets: Vec<StoredInflightPacket>,
    },
    PromoteSpilledToInflight {
        client_id: String,
        cursor: u64,
        packets: Vec<StoredInflightPacket>,
    },
}

fn bucket_for(clients: &mut HashMap<String, ClientBucket>, client_id: String) -> &mut ClientBucket {
    clients
        .entry(client_id)
        .or_insert_with_key(|id| ClientBucket::new(id.clone(), 0))
}

/// Returns the number removed while holding the same lock as the mutation.
pub(super) fn apply_session_op(
    clients: &mut HashMap<String, ClientBucket>,
    op: SessionWalOp,
    max_per_client: usize,
) -> usize {
    match op {
        SessionWalOp::UpsertMeta {
            owner_username,
            client_id,
            session_expiry_interval,
            expires_at_ms,
            subscriptions,
            updated_at_ms,
        } => {
            let bucket = bucket_for(clients, client_id);
            bucket.meta.owner_username = owner_username;
            bucket.meta.session_expiry_interval = session_expiry_interval;
            bucket.meta.expires_at_ms = expires_at_ms;
            bucket.meta.subscriptions = subscriptions;
            bucket.meta.updated_at_ms = updated_at_ms;
        }
        SessionWalOp::Enqueue { client_id, msg } => {
            bucket_for(clients, client_id).enqueue(msg, max_per_client);
        }
        SessionWalOp::AckCursor { client_id, cursor } => {
            return clients
                .get_mut(&client_id)
                .map_or(0, |b| b.advance_cursor(cursor));
        }
        SessionWalOp::SaveInflight { client_id, packet } => {
            let now = packet.sent_at_ms;
            let bucket = bucket_for(clients, client_id);
            bucket.inflight.insert(packet.packet_id, packet);
            bucket.meta.updated_at_ms = now;
        }
        SessionWalOp::ClearInflight {
            client_id,
            packet_id,
        } => {
            return usize::from(
                clients
                    .get_mut(&client_id)
                    .is_some_and(|b| b.inflight.remove(&packet_id).is_some()),
            );
        }
        SessionWalOp::ClearAllInflight { client_id } => {
            return clients
                .get_mut(&client_id)
                .map_or(0, |b| std::mem::take(&mut b.inflight).len());
        }
        SessionWalOp::RemoveClient { client_id } => {
            return usize::from(clients.remove(&client_id).is_some())
        }
        SessionWalOp::PurgeExpired { now_ms } => {
            let before = clients.len();
            clients.retain(|_, b| b.meta.expires_at_ms.is_none_or(|exp| exp > now_ms));
            for bucket in clients.values_mut() {
                bucket
                    .queue
                    .retain(|m| m.expiry_at_ms.is_none_or(|exp| exp > now_ms));
            }
            return before - clients.len();
        }
        SessionWalOp::SaveInboundQos2 {
            client_id,
            packet_id,
        } => {
            bucket_for(clients, client_id)
                .inbound_qos2
                .insert(packet_id);
        }
        SessionWalOp::ClearInboundQos2 {
            client_id,
            packet_id,
        } => {
            return usize::from(
                clients
                    .get_mut(&client_id)
                    .is_some_and(|b| b.inbound_qos2.remove(&packet_id)),
            );
        }
        SessionWalOp::ReplaceInflight { client_id, packets } => {
            let bucket = bucket_for(clients, client_id);
            bucket.inflight.clear();
            bucket.insert_packets(packets);
        }
        SessionWalOp::PromoteSpilledToInflight {
            client_id,
            cursor,
            packets,
        } => {
            let bucket = bucket_for(clients, client_id);
            bucket.insert_packets(packets);
            return bucket.advance_cursor(cursor);
        }
    }
    0
}
