//! Disk-indexed durable stream operations (`streams` + `time_index` + `meta` LSM partitions)
//! providing zero-RAM `O(log N + K)` offset-range and time-range queries.

use super::{map_fjall_err, map_json_err, validate_key_part, LsmDurableStore};
use serde::{Deserialize, Serialize};
use std::io;

/// Input payload passed to [`LsmDurableStore::append_stream`] and [`LsmDurableStore::append_stream_batch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsmStreamInput {
    /// Unix epoch timestamp in milliseconds for time-range indexing.
    pub timestamp_ms: u64,
    /// Concrete MQTT topic name.
    pub topic: String,
    /// Raw MQTT payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    pub qos: u8,
}

/// Persisted stream record returned by offset-range and time-range queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsmStreamRecord {
    /// Monotonic stream offset assigned on append (starts at `1`).
    pub offset: u64,
    /// Unix epoch timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Concrete MQTT topic name.
    pub topic: String,
    /// Raw MQTT payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    pub qos: u8,
}

/// Per-stream watermark and accounting metadata persisted in the `meta` partition.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsmStreamMeta {
    /// Stream identifier.
    pub stream_id: String,
    /// Lowest retained offset (`0` if empty).
    pub first_offset: u64,
    /// Next offset to assign on append (starts at `1`).
    pub next_offset: u64,
    /// Retained record count.
    pub record_count: u64,
    /// Retained serialized payload bytes.
    pub byte_count: u64,
}

impl LsmDurableStore {
    /// Append a single record to `stream_id`, returning its assigned monotonic offset.
    pub fn append_stream(&self, stream_id: &str, input: LsmStreamInput) -> io::Result<u64> {
        let offsets = self.append_stream_batch(stream_id, vec![input])?;
        Ok(offsets.first().copied().unwrap_or(0))
    }

    /// Atomically append a batch of records to `stream_id` in a single `fjall` write batch,
    /// updating `streams`, `time_index`, and `meta` together.
    pub fn append_stream_batch(
        &self,
        stream_id: &str,
        inputs: Vec<LsmStreamInput>,
    ) -> io::Result<Vec<u64>> {
        validate_key_part(stream_id, "stream_id")?;
        if inputs.is_empty() {
            return Ok(Vec::new());
        }

        let _guard = self.write_lock.lock();
        let meta_key = stream_meta_key(stream_id);
        let mut meta = self
            .read_stream_meta_inner(&meta_key)?
            .unwrap_or_else(|| LsmStreamMeta {
                stream_id: stream_id.to_string(),
                first_offset: 0,
                next_offset: 1,
                record_count: 0,
                byte_count: 0,
            });

        let mut batch = self.keyspace.batch();
        let mut assigned = Vec::with_capacity(inputs.len());

        for input in inputs {
            let offset = meta.next_offset.max(1);
            meta.next_offset = offset + 1;
            if meta.first_offset == 0 {
                meta.first_offset = offset;
            }
            let rec = LsmStreamRecord {
                offset,
                timestamp_ms: input.timestamp_ms,
                topic: input.topic,
                payload: input.payload,
                qos: input.qos,
            };
            let encoded = serde_json::to_vec(&rec).map_err(map_json_err)?;
            meta.record_count = meta.record_count.saturating_add(1);
            meta.byte_count = meta.byte_count.saturating_add(encoded.len() as u64);

            batch.insert(&self.streams, stream_record_key(stream_id, offset), encoded);
            batch.insert(
                &self.time_index,
                stream_time_key(stream_id, rec.timestamp_ms, offset),
                [],
            );
            assigned.push(offset);
        }

        let meta_bytes = serde_json::to_vec(&meta).map_err(map_json_err)?;
        batch.insert(&self.meta, meta_key, meta_bytes);
        batch.commit().map_err(map_fjall_err)?;
        self.persist_write()?;
        Ok(assigned)
    }

    /// Fetch persisted metadata for `stream_id`.
    pub fn stream_meta(&self, stream_id: &str) -> io::Result<Option<LsmStreamMeta>> {
        validate_key_part(stream_id, "stream_id")?;
        self.read_stream_meta_inner(&stream_meta_key(stream_id))
    }

    /// Scan up to `limit` records for `stream_id` with `start_offset <= offset <= end_offset`
    /// directly from disk in ascending offset order (`O(log N + K)`).
    pub fn query_stream_offset_range(
        &self,
        stream_id: &str,
        start_offset: u64,
        end_offset: u64,
        limit: usize,
    ) -> io::Result<Vec<LsmStreamRecord>> {
        validate_key_part(stream_id, "stream_id")?;
        if limit == 0 || start_offset > end_offset {
            return Ok(Vec::new());
        }
        let start = stream_record_key(stream_id, start_offset);
        let end = stream_record_key(stream_id, end_offset);
        let mut out = Vec::new();
        for item in self.streams.range(start..=end) {
            let (_, val) = item.map_err(map_fjall_err)?;
            let rec: LsmStreamRecord = serde_json::from_slice(&val).map_err(map_json_err)?;
            out.push(rec);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Scan up to `limit` records for `stream_id` with `start_ms <= timestamp_ms <= end_ms`
    /// via the on-disk `time_index` partition (`O(log N + K)`, zero RAM index!).
    pub fn query_stream_time_range(
        &self,
        stream_id: &str,
        start_ms: u64,
        end_ms: u64,
        limit: usize,
    ) -> io::Result<Vec<LsmStreamRecord>> {
        validate_key_part(stream_id, "stream_id")?;
        if limit == 0 || start_ms > end_ms {
            return Ok(Vec::new());
        }
        let start = stream_time_key(stream_id, start_ms, 0);
        let end = stream_time_key(stream_id, end_ms, u64::MAX);
        let mut out = Vec::new();
        for item in self.time_index.range(start..=end) {
            let (key, _) = item.map_err(map_fjall_err)?;
            let Some(offset) = decode_trailing_u64(&key) else {
                continue;
            };
            if let Some(val) = self
                .streams
                .get(stream_record_key(stream_id, offset))
                .map_err(map_fjall_err)?
            {
                let rec: LsmStreamRecord = serde_json::from_slice(&val).map_err(map_json_err)?;
                out.push(rec);
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Atomically delete all records for `stream_id` with `offset < before_offset` from both
    /// `streams` and `time_index`, updating `meta` watermarks. Returns the count pruned.
    pub fn prune_stream_before(&self, stream_id: &str, before_offset: u64) -> io::Result<usize> {
        validate_key_part(stream_id, "stream_id")?;
        if before_offset == 0 {
            return Ok(0);
        }
        let _guard = self.write_lock.lock();
        let start = stream_record_key(stream_id, 0);
        let end = stream_record_key(stream_id, before_offset - 1);

        let mut to_delete: Vec<(u64, u64, u64)> = Vec::new();
        for item in self.streams.range(start..=end) {
            let (_, val) = item.map_err(map_fjall_err)?;
            let len = val.len() as u64;
            if let Ok(rec) = serde_json::from_slice::<LsmStreamRecord>(&val) {
                to_delete.push((rec.offset, rec.timestamp_ms, len));
            }
        }
        if to_delete.is_empty() {
            return Ok(0);
        }

        let mut batch = self.keyspace.batch();
        let mut freed_bytes = 0u64;
        for (offset, ts_ms, len) in &to_delete {
            batch.remove(&self.streams, stream_record_key(stream_id, *offset));
            batch.remove(
                &self.time_index,
                stream_time_key(stream_id, *ts_ms, *offset),
            );
            freed_bytes = freed_bytes.saturating_add(*len);
        }

        let meta_key = stream_meta_key(stream_id);
        if let Some(mut meta) = self.read_stream_meta_inner(&meta_key)? {
            meta.record_count = meta.record_count.saturating_sub(to_delete.len() as u64);
            meta.byte_count = meta.byte_count.saturating_sub(freed_bytes);
            meta.first_offset = if meta.record_count == 0 {
                0
            } else {
                self.first_offset_after(stream_id, before_offset)?
            };
            let meta_bytes = serde_json::to_vec(&meta).map_err(map_json_err)?;
            batch.insert(&self.meta, meta_key, meta_bytes);
        }

        batch.commit().map_err(map_fjall_err)?;
        self.persist_write()?;
        Ok(to_delete.len())
    }

    fn read_stream_meta_inner(&self, meta_key: &[u8]) -> io::Result<Option<LsmStreamMeta>> {
        let Some(raw) = self.meta.get(meta_key).map_err(map_fjall_err)? else {
            return Ok(None);
        };
        let parsed = serde_json::from_slice(&raw).map_err(map_json_err)?;
        Ok(Some(parsed))
    }

    fn first_offset_after(&self, stream_id: &str, min_offset: u64) -> io::Result<u64> {
        let start = stream_record_key(stream_id, min_offset);
        let end = stream_record_key(stream_id, u64::MAX);
        if let Some(item) = self.streams.range(start..=end).next() {
            let (k, _) = item.map_err(map_fjall_err)?;
            if let Some(off) = decode_trailing_u64(&k) {
                return Ok(off);
            }
        }
        Ok(0)
    }
}

fn stream_meta_key(stream_id: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + stream_id.len());
    k.extend_from_slice(b"s:");
    k.extend_from_slice(stream_id.as_bytes());
    k
}

fn stream_record_key(stream_id: &str, offset: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(stream_id.len() + 1 + 8);
    k.extend_from_slice(stream_id.as_bytes());
    k.push(0);
    k.extend_from_slice(&offset.to_be_bytes());
    k
}

fn stream_time_key(stream_id: &str, timestamp_ms: u64, offset: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(stream_id.len() + 1 + 16);
    k.extend_from_slice(stream_id.as_bytes());
    k.push(0);
    k.extend_from_slice(&timestamp_ms.to_be_bytes());
    k.extend_from_slice(&offset.to_be_bytes());
    k
}

fn decode_trailing_u64(key: &[u8]) -> Option<u64> {
    let start = key.len().checked_sub(8)?;
    let bytes: [u8; 8] = key[start..].try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}
