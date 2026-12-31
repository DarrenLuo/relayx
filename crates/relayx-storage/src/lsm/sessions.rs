//! Disk-indexed persistent MQTT session spill, cursor, and QoS 1/2 inflight operations
//! backed by `sessions`, `session_meta`, and `inflight` LSM partitions.

use super::{map_fjall_err, map_json_err, validate_key_part, LsmDurableStore};
use crate::{ClientSessionMeta, SessionSpillMessage, StoredInflightPacket, StoredSub};
use relayx_common::time::now_epoch_ms;
use std::io;

impl LsmDurableStore {
    /// Persist or update session expiry metadata and subscriptions for `client_id`.
    pub fn upsert_session_meta(
        &self,
        client_id: &str,
        session_expiry_interval: u32,
        expires_at_ms: Option<u64>,
        subscriptions: Vec<StoredSub>,
    ) -> io::Result<()> {
        validate_key_part(client_id, "client_id")?;
        let _guard = self.write_lock.lock();
        let mut meta = self
            .read_session_meta_inner(client_id)?
            .unwrap_or_else(|| default_session_meta(client_id));
        meta.session_expiry_interval = session_expiry_interval;
        meta.expires_at_ms = expires_at_ms;
        meta.subscriptions = subscriptions;
        meta.updated_at_ms = now_epoch_ms();
        let bytes = serde_json::to_vec(&meta).map_err(map_json_err)?;
        self.session_meta
            .insert(client_id.as_bytes(), bytes)
            .map_err(map_fjall_err)?;
        self.persist_write()?;
        Ok(())
    }

    /// Fetch durable session metadata and cursor for `client_id`.
    pub fn get_session_meta(&self, client_id: &str) -> io::Result<Option<ClientSessionMeta>> {
        validate_key_part(client_id, "client_id")?;
        self.read_session_meta_inner(client_id)
    }

    /// Append an offline spill message for `client_id`, assigning a monotonic cursor `seq`
    /// and enforcing `max_session_messages_per_client` FIFO eviction atomically.
    pub fn enqueue_session_msg(
        &self,
        client_id: &str,
        mut msg: SessionSpillMessage,
    ) -> io::Result<u64> {
        validate_key_part(client_id, "client_id")?;
        let _guard = self.write_lock.lock();
        let mut meta = self
            .read_session_meta_inner(client_id)?
            .unwrap_or_else(|| default_session_meta(client_id));
        let assigned_seq = if msg.seq == 0 {
            meta.next_seq.max(1)
        } else {
            msg.seq.max(meta.next_seq.max(1))
        };
        msg.seq = assigned_seq;
        meta.next_seq = assigned_seq + 1;
        meta.updated_at_ms = msg.enqueued_at_ms;

        let max_keep = self.config.max_session_messages_per_client.max(1);
        let pfx = client_prefix(client_id);
        let existing_keys: Vec<Vec<u8>> = self
            .sessions
            .prefix(&pfx)
            .map(|res| res.map(|(k, _)| k.to_vec()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_fjall_err)?;

        let mut batch = self.keyspace.batch();
        if existing_keys.len() >= max_keep {
            let overflow = existing_keys.len() + 1 - max_keep;
            for old_key in existing_keys.into_iter().take(overflow) {
                batch.remove(&self.sessions, old_key);
            }
        }

        let msg_bytes = serde_json::to_vec(&msg).map_err(map_json_err)?;
        let meta_bytes = serde_json::to_vec(&meta).map_err(map_json_err)?;
        batch.insert(
            &self.sessions,
            session_msg_key(client_id, assigned_seq),
            msg_bytes,
        );
        batch.insert(&self.session_meta, client_id.as_bytes(), meta_bytes);
        batch.commit().map_err(map_fjall_err)?;
        self.persist_write()?;
        Ok(assigned_seq)
    }

    /// Read up to `limit` queued offline messages for `client_id` with `seq > cursor`
    /// directly from disk in ascending `seq` order.
    pub fn drain_session_since(
        &self,
        client_id: &str,
        cursor: u64,
        limit: usize,
    ) -> io::Result<Vec<SessionSpillMessage>> {
        validate_key_part(client_id, "client_id")?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let acked = self
            .read_session_meta_inner(client_id)?
            .map_or(0, |m| m.acked_cursor);
        let effective = cursor.max(acked);
        let Some(start_seq) = effective.checked_add(1) else {
            return Ok(Vec::new());
        };

        let start = session_msg_key(client_id, start_seq);
        let end = session_msg_key(client_id, u64::MAX);
        let mut out = Vec::new();
        for item in self.sessions.range(start..=end) {
            let (_, val) = item.map_err(map_fjall_err)?;
            let msg: SessionSpillMessage = serde_json::from_slice(&val).map_err(map_json_err)?;
            out.push(msg);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Advance the acknowledged cursor for `client_id` and delete all spilled messages `seq <= cursor`.
    /// Returns the number of queued messages deleted.
    pub fn ack_session_cursor(&self, client_id: &str, cursor: u64) -> io::Result<usize> {
        validate_key_part(client_id, "client_id")?;
        let _guard = self.write_lock.lock();
        let Some(mut meta) = self.read_session_meta_inner(client_id)? else {
            return Ok(0);
        };
        if cursor > meta.acked_cursor {
            meta.acked_cursor = cursor;
        }
        let start = session_msg_key(client_id, 0);
        let end = session_msg_key(client_id, meta.acked_cursor);
        let keys: Vec<Vec<u8>> = self
            .sessions
            .range(start..=end)
            .map(|res| res.map(|(k, _)| k.to_vec()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_fjall_err)?;

        let deleted = keys.len();
        let mut batch = self.keyspace.batch();
        for key in keys {
            batch.remove(&self.sessions, key);
        }
        let meta_bytes = serde_json::to_vec(&meta).map_err(map_json_err)?;
        batch.insert(&self.session_meta, client_id.as_bytes(), meta_bytes);
        batch.commit().map_err(map_fjall_err)?;
        self.persist_write()?;
        Ok(deleted)
    }

    /// Durably persist or update an outbound QoS 1/2 inflight packet for `client_id`.
    pub fn save_inflight(&self, client_id: &str, packet: StoredInflightPacket) -> io::Result<()> {
        validate_key_part(client_id, "client_id")?;
        let _guard = self.write_lock.lock();
        let bytes = serde_json::to_vec(&packet).map_err(map_json_err)?;
        self.inflight
            .insert(inflight_key(client_id, packet.packet_id), bytes)
            .map_err(map_fjall_err)?;
        self.persist_write()?;
        Ok(())
    }

    /// Load all persisted QoS 1/2 inflight packets for `client_id` ordered by `packet_id`.
    pub fn load_inflight(&self, client_id: &str) -> io::Result<Vec<StoredInflightPacket>> {
        validate_key_part(client_id, "client_id")?;
        let pfx = client_prefix(client_id);
        let mut out = Vec::new();
        for item in self.inflight.prefix(&pfx) {
            let (_, val) = item.map_err(map_fjall_err)?;
            let pkt: StoredInflightPacket = serde_json::from_slice(&val).map_err(map_json_err)?;
            out.push(pkt);
        }
        Ok(out)
    }

    /// Remove an acknowledged QoS 1/2 inflight packet by `packet_id`. Returns `true` if present.
    pub fn clear_inflight(&self, client_id: &str, packet_id: u16) -> io::Result<bool> {
        validate_key_part(client_id, "client_id")?;
        let _guard = self.write_lock.lock();
        let key = inflight_key(client_id, packet_id);
        let existed = self.inflight.contains_key(&key).map_err(map_fjall_err)?;
        if existed {
            self.inflight.remove(key).map_err(map_fjall_err)?;
            self.persist_write()?;
        }
        Ok(existed)
    }

    /// Purge all expired persistent sessions (`expires_at_ms <= Some(now_ms)`) together with
    /// their queued messages and inflight packets. Returns the number of sessions purged.
    pub fn purge_expired_sessions(&self, now_ms: u64) -> io::Result<usize> {
        let _guard = self.write_lock.lock();
        let mut expired_clients = Vec::new();
        for item in self.session_meta.iter() {
            let (_, val) = item.map_err(map_fjall_err)?;
            if let Ok(meta) = serde_json::from_slice::<ClientSessionMeta>(&val) {
                if meta.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                    expired_clients.push(meta.client_id);
                }
            }
        }
        if expired_clients.is_empty() {
            return Ok(0);
        }

        let mut batch = self.keyspace.batch();
        for cid in &expired_clients {
            batch.remove(&self.session_meta, cid.as_bytes());
            let pfx = client_prefix(cid);
            for item in self.sessions.prefix(&pfx) {
                let (key, _) = item.map_err(map_fjall_err)?;
                batch.remove(&self.sessions, key);
            }
            for item in self.inflight.prefix(&pfx) {
                let (key, _) = item.map_err(map_fjall_err)?;
                batch.remove(&self.inflight, key);
            }
        }
        batch.commit().map_err(map_fjall_err)?;
        self.persist_write()?;
        Ok(expired_clients.len())
    }

    fn read_session_meta_inner(&self, client_id: &str) -> io::Result<Option<ClientSessionMeta>> {
        let Some(raw) = self
            .session_meta
            .get(client_id.as_bytes())
            .map_err(map_fjall_err)?
        else {
            return Ok(None);
        };
        let meta = serde_json::from_slice(&raw).map_err(map_json_err)?;
        Ok(Some(meta))
    }
}

fn default_session_meta(client_id: &str) -> ClientSessionMeta {
    ClientSessionMeta {
        owner_username: None,
        client_id: client_id.to_string(),
        session_expiry_interval: 0,
        expires_at_ms: None,
        subscriptions: Vec::new(),
        acked_cursor: 0,
        next_seq: 1,
        updated_at_ms: now_epoch_ms(),
    }
}

fn client_prefix(client_id: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(client_id.len() + 1);
    k.extend_from_slice(client_id.as_bytes());
    k.push(0);
    k
}

fn session_msg_key(client_id: &str, seq: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(client_id.len() + 1 + 8);
    k.extend_from_slice(client_id.as_bytes());
    k.push(0);
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

fn inflight_key(client_id: &str, packet_id: u16) -> Vec<u8> {
    let mut k = Vec::with_capacity(client_id.len() + 1 + 2);
    k.extend_from_slice(client_id.as_bytes());
    k.push(0);
    k.extend_from_slice(&packet_id.to_be_bytes());
    k
}
