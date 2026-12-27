//! Crash-safe segmented WAL + per-client cursor store for offline persistent MQTT sessions
//! (`session_expiry_interval > 0`), offline mqueue spill, and QoS 1/2 inflight packets.
//!
//! Reuses the 14-byte CRC32-checksummed binary segment framing from [`crate::durable`]
//! with atomic snapshot compaction (`sessions.snap.bin`) and automatic torn-tail truncation.

mod wal;

#[cfg(test)]
mod tests;

use crate::durable::wal::{encode_frame, load_snapshot, recover_wal, KIND_WAL_OP};
use crate::durable::{SyncMode, WalWriteState};
use crate::StoredSub;
use parking_lot::{Mutex, RwLock};
use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use wal::{apply_session_op, ClientBucket, SessionWalOp, SESSION_SEG_PREFIX, SESSION_SNAP_FILE};

/// Offline message spilled to disk for a persistent MQTT session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSpillMessage {
    /// Monotonic per-client sequence number (`0` on input = auto-assigned by [`DurableSessionStore::enqueue`]).
    pub seq: u64,
    /// Target MQTT topic name.
    pub topic: String,
    /// Raw message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    pub qos: u8,
    /// Retained flag propagated on delivery.
    pub retain: bool,
    /// Optional MQTT 5.0 Subscription Identifier.
    #[serde(default)]
    pub sub_id: Option<u32>,
    /// Unix epoch timestamp in milliseconds when the message was enqueued.
    pub enqueued_at_ms: u64,
    /// Optional Unix epoch expiration timestamp in milliseconds.
    #[serde(default)]
    pub expiry_at_ms: Option<u64>,
}

/// Delivery phase for a persisted QoS 1/2 outbound inflight packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoredInflightPhase {
    /// QoS 1 PUBLISH sent, awaiting PUBACK.
    PubAck,
    /// QoS 2 PUBLISH sent, awaiting PUBREC.
    PubRec,
    /// QoS 2 PUBREL sent, awaiting PUBCOMP.
    PubComp,
}

/// Persisted outbound QoS 1/2 inflight packet for crash-safe session recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredInflightPacket {
    /// MQTT packet identifier (`1..=65535`).
    pub packet_id: u16,
    /// Current QoS 1/2 acknowledgement state.
    pub phase: StoredInflightPhase,
    /// Target MQTT topic name.
    pub topic: String,
    /// Raw message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`1` or `2`).
    pub qos: u8,
    /// Retained flag.
    pub retain: bool,
    /// Optional MQTT 5.0 Subscription Identifier.
    #[serde(default)]
    pub sub_id: Option<u32>,
    /// Unix epoch timestamp in milliseconds when the packet was sent.
    pub sent_at_ms: u64,
}

/// Durable metadata and cursor state for a single persistent MQTT client session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSessionMeta {
    /// MQTT client identifier.
    pub client_id: String,
    /// MQTT 5.0 Session Expiry Interval in seconds.
    pub session_expiry_interval: u32,
    /// Optional Unix epoch expiration timestamp in milliseconds (`None` = never expires).
    pub expires_at_ms: Option<u64>,
    /// Persisted topic subscriptions.
    pub subscriptions: Vec<StoredSub>,
    /// Highest acknowledged offline queue cursor (`seq`).
    pub acked_cursor: u64,
    /// Next sequence number to assign on enqueue.
    pub next_seq: u64,
    /// Last modification timestamp in Unix epoch milliseconds.
    pub updated_at_ms: u64,
}

/// Configuration for [`DurableSessionStore`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DurableSessionConfig {
    /// Maximum size of a single session WAL segment before rotation (bytes).
    pub segment_max_bytes: u64,
    /// Auto-compact after this many WAL mutations (`0` disables auto-compaction).
    pub compact_after_ops: u64,
    /// Maximum offline spilled messages retained per client (FIFO drop-oldest on overflow).
    pub max_messages_per_client: usize,
    /// Disk fsync policy for WAL appends and compaction snapshots.
    pub sync_mode: SyncMode,
}

impl Default for DurableSessionConfig {
    fn default() -> Self {
        Self {
            segment_max_bytes: 16 * 1024 * 1024,
            compact_after_ops: 4_000,
            max_messages_per_client: 10_000,
            sync_mode: SyncMode::Always,
        }
    }
}

/// Point-in-time diagnostics for [`DurableSessionStore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableSessionStats {
    /// Number of persistent clients tracked on disk.
    pub clients: usize,
    /// Total offline queued messages across all clients.
    pub total_queued_messages: usize,
    /// Total persisted QoS 1/2 inflight packets across all clients.
    pub total_inflight_packets: usize,
    /// Total completed snapshot compactions.
    pub compactions_completed: u64,
    /// Corrupted or torn-tail frames skipped during crash recovery.
    pub corrupted_frames_skipped: u64,
}

struct SessionWalState {
    writer: WalWriteState,
    ops_since_compact: u64,
}

/// Crash-safe segmented WAL + per-client cursor store for offline MQTT sessions and QoS 1/2 inflight packets.
pub struct DurableSessionStore {
    dir: PathBuf,
    config: DurableSessionConfig,
    clients: RwLock<HashMap<String, ClientBucket>>,
    wal: Mutex<SessionWalState>,
    compact_lock: Mutex<()>,
    last_sync_ms: AtomicU64,
    compactions_completed: AtomicU64,
    corrupted_frames_skipped: AtomicU64,
}

impl DurableSessionStore {
    /// Open or initialize a [`DurableSessionStore`] in `dir` with default configuration.
    pub fn open<P: AsRef<Path>>(dir: P) -> io::Result<Self> {
        Self::open_with_config(dir, DurableSessionConfig::default())
    }

    /// Open or initialize a [`DurableSessionStore`] in `dir` with explicit `config`.
    pub fn open_with_config<P: AsRef<Path>>(
        dir: P,
        config: DurableSessionConfig,
    ) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let mut corrupted_skipped = 0u64;
        let (records, cut) = load_snapshot::<Vec<ClientBucket>>(
            &dir,
            SESSION_SNAP_FILE,
            SESSION_SEG_PREFIX,
            &mut corrupted_skipped,
        )?;
        let mut clients: HashMap<_, _> = records
            .into_iter()
            .map(|b| (b.meta.client_id.clone(), b))
            .collect();
        let writer = recover_wal(
            &dir,
            SESSION_SEG_PREFIX,
            cut,
            &mut corrupted_skipped,
            |op| {
                apply_session_op(&mut clients, op, config.max_messages_per_client.max(1));
            },
        )?;

        Ok(Self {
            dir,
            config,
            clients: RwLock::new(clients),
            wal: Mutex::new(SessionWalState {
                writer,
                ops_since_compact: 0,
            }),
            compact_lock: Mutex::new(()),
            last_sync_ms: AtomicU64::new(now_epoch_ms()),
            compactions_completed: AtomicU64::new(0),
            corrupted_frames_skipped: AtomicU64::new(corrupted_skipped),
        })
    }

    /// Return the directory backing this durable session store.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Persist or update session expiry metadata and subscriptions for `client_id`.
    pub fn upsert_session_meta(
        &self,
        client_id: &str,
        session_expiry_interval: u32,
        expires_at_ms: Option<u64>,
        subscriptions: Vec<StoredSub>,
    ) -> io::Result<()> {
        self.append_op(SessionWalOp::UpsertMeta {
            client_id: client_id.to_string(),
            session_expiry_interval,
            expires_at_ms,
            subscriptions,
            updated_at_ms: now_epoch_ms(),
        })?;
        Ok(())
    }

    /// Fetch durable session metadata and cursor for `client_id`.
    pub fn get_session_meta(&self, client_id: &str) -> Option<ClientSessionMeta> {
        self.clients.read().get(client_id).map(|b| b.meta.clone())
    }

    /// Return all persisted client identifiers currently stored on disk.
    pub fn list_client_ids(&self) -> Vec<String> {
        self.clients.read().keys().cloned().collect()
    }

    /// Append an offline spill message for `client_id`, returning its assigned monotonic cursor `seq`.
    pub fn enqueue(&self, client_id: &str, mut msg: SessionSpillMessage) -> io::Result<u64> {
        let mut wal = self.wal.lock();
        let assigned_seq = {
            let clients = self.clients.read();
            let next = clients.get(client_id).map_or(1, |b| b.meta.next_seq);
            if msg.seq == 0 {
                next
            } else {
                msg.seq.max(next)
            }
        };
        msg.seq = assigned_seq;
        let op = SessionWalOp::Enqueue {
            client_id: client_id.to_string(),
            msg,
        };
        let (_, should_compact) = self.write_op_locked(&mut wal, op)?;
        drop(wal);
        if should_compact {
            let _ = self.compact();
        }
        Ok(assigned_seq)
    }

    /// Read up to `limit` queued offline messages for `client_id` with `seq > cursor` in ascending order.
    /// Messages remain durably stored until [`Self::ack_cursor`] advances past them.
    pub fn drain_since(
        &self,
        client_id: &str,
        cursor: u64,
        limit: usize,
    ) -> Vec<SessionSpillMessage> {
        if limit == 0 {
            return Vec::new();
        }
        let guard = self.clients.read();
        let Some(bucket) = guard.get(client_id) else {
            return Vec::new();
        };
        let effective_cursor = cursor.max(bucket.meta.acked_cursor);
        bucket
            .queue
            .iter()
            .filter(|m| m.seq > effective_cursor)
            .take(limit)
            .cloned()
            .collect()
    }

    /// Advance the acknowledged cursor for `client_id` to `cursor`, removing messages with `seq <= cursor`.
    /// Returns the number of queued messages evicted.
    pub fn ack_cursor(&self, client_id: &str, cursor: u64) -> io::Result<usize> {
        self.append_op(SessionWalOp::AckCursor {
            client_id: client_id.into(),
            cursor,
        })
    }

    /// Return the current acknowledged cursor for `client_id` (`0` if unknown).
    pub fn cursor(&self, client_id: &str) -> u64 {
        self.clients
            .read()
            .get(client_id)
            .map_or(0, |b| b.meta.acked_cursor)
    }

    /// Durably persist or update an outbound QoS 1/2 inflight packet for `client_id`.
    pub fn save_inflight(&self, client_id: &str, packet: StoredInflightPacket) -> io::Result<()> {
        self.append_op(SessionWalOp::SaveInflight {
            client_id: client_id.to_string(),
            packet,
        })?;
        Ok(())
    }

    /// Remove a single acknowledged QoS 1/2 inflight packet by `packet_id`.
    pub fn clear_inflight(&self, client_id: &str, packet_id: u16) -> io::Result<bool> {
        Ok(self.append_op(SessionWalOp::ClearInflight {
            client_id: client_id.into(),
            packet_id,
        })? != 0)
    }

    /// Remove all inflight packets for this client, returning the count cleared.
    pub fn clear_all_inflight(&self, client_id: &str) -> io::Result<usize> {
        self.append_op(SessionWalOp::ClearAllInflight {
            client_id: client_id.into(),
        })
    }

    /// Record an inbound QoS 2 PUBLISH awaiting PUBREL.
    pub fn save_inbound_qos2(&self, client_id: &str, packet_id: u16) -> io::Result<()> {
        self.append_op(SessionWalOp::SaveInboundQos2 {
            client_id: client_id.into(),
            packet_id,
        })?;
        Ok(())
    }

    /// Remove a pending inbound packet ID, returning whether it was awaiting PUBREL.
    pub fn clear_inbound_qos2(&self, client_id: &str, packet_id: u16) -> io::Result<bool> {
        Ok(self.append_op(SessionWalOp::ClearInboundQos2 {
            client_id: client_id.into(),
            packet_id,
        })? != 0)
    }

    /// Load inbound packet IDs awaiting PUBREL in ascending order.
    pub fn load_inbound_qos2(&self, client_id: &str) -> Vec<u16> {
        self.clients
            .read()
            .get(client_id)
            .map(|b| b.inbound_qos2.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Replace the entire outbound inflight set in one WAL frame.
    pub fn replace_inflight(
        &self,
        client_id: &str,
        packets: Vec<StoredInflightPacket>,
    ) -> io::Result<()> {
        self.append_op(SessionWalOp::ReplaceInflight {
            client_id: client_id.into(),
            packets,
        })?;
        Ok(())
    }

    /// Atomically acknowledge the spill prefix and add outbound packets.
    /// Returns the number of spilled messages removed.
    pub fn promote_spilled_to_inflight(
        &self,
        client_id: &str,
        cursor: u64,
        packets: Vec<StoredInflightPacket>,
    ) -> io::Result<usize> {
        self.append_op(SessionWalOp::PromoteSpilledToInflight {
            client_id: client_id.into(),
            cursor,
            packets,
        })
    }

    /// Load all persisted QoS 1/2 inflight packets for `client_id` ordered by `packet_id`.
    pub fn load_inflight(&self, client_id: &str) -> Vec<StoredInflightPacket> {
        self.clients
            .read()
            .get(client_id)
            .map(|b| b.inflight.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Remove all persisted state for `client_id` (e.g., on Clean Start or explicit deletion).
    pub fn remove_client(&self, client_id: &str) -> io::Result<bool> {
        Ok(self.append_op(SessionWalOp::RemoveClient {
            client_id: client_id.into(),
        })? != 0)
    }

    /// Purge expired sessions and messages, returning the number of sessions removed.
    pub fn purge_expired(&self, now_ms: u64) -> io::Result<usize> {
        self.append_op(SessionWalOp::PurgeExpired { now_ms })
    }

    /// Return point-in-time session store diagnostics.
    pub fn stats(&self) -> DurableSessionStats {
        let guard = self.clients.read();
        let total_queued_messages = guard.values().map(|b| b.queue.len()).sum();
        let total_inflight_packets = guard.values().map(|b| b.inflight.len()).sum();
        DurableSessionStats {
            clients: guard.len(),
            total_queued_messages,
            total_inflight_packets,
            compactions_completed: self.compactions_completed.load(Ordering::Relaxed),
            corrupted_frames_skipped: self.corrupted_frames_skipped.load(Ordering::Relaxed),
        }
    }

    /// Atomically snapshot all persistent sessions to `sessions.snap.bin` and prune obsolete WAL segments.
    pub fn compact(&self) -> io::Result<()> {
        let _guard = self.compact_lock.lock();
        let mut wal = self.wal.lock();
        let records: Vec<_> = self.clients.read().values().cloned().collect();
        wal.writer.install_snapshot(
            &self.dir,
            SESSION_SEG_PREFIX,
            SESSION_SNAP_FILE,
            &records,
            self.config.sync_mode,
        )?;
        wal.ops_since_compact = 0;
        self.compactions_completed.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn append_op(&self, op: SessionWalOp) -> io::Result<usize> {
        let mut wal = self.wal.lock();
        let (count, should_compact) = self.write_op_locked(&mut wal, op)?;
        drop(wal);
        if should_compact {
            let _ = self.compact();
        }
        Ok(count)
    }

    fn write_op_locked(
        &self,
        wal: &mut SessionWalState,
        op: SessionWalOp,
    ) -> io::Result<(usize, bool)> {
        let raw =
            serde_json::to_vec(&op).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let frame = encode_frame(KIND_WAL_OP, &raw)?;
        wal.writer.append(
            &self.dir,
            SESSION_SEG_PREFIX,
            &frame,
            self.config.segment_max_bytes.max(1024),
            self.config.sync_mode,
            &self.last_sync_ms,
        )?;
        wal.ops_since_compact += 1;
        let count = apply_session_op(
            &mut self.clients.write(),
            op,
            self.config.max_messages_per_client.max(1),
        );
        Ok((
            count,
            self.config.compact_after_ops > 0
                && wal.ops_since_compact >= self.config.compact_after_ops,
        ))
    }
}
