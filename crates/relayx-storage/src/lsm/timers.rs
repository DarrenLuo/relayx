//! Disk-indexed delayed publish timer operations (`timers` + `timer_ids` LSM partitions)
//! supporting zero-RAM `O(log N + K)` due-timer scans and `O(1)` delivery removal.

use super::{map_fjall_err, map_json_err, LsmDurableStore};
use crate::TimerRecord;
use std::io;

impl LsmDurableStore {
    /// Durably schedule (or reschedule) a delayed publish [`TimerRecord`].
    pub fn schedule_timer(&self, record: TimerRecord) -> io::Result<()> {
        let _guard = self.write_lock.lock();
        let id_key = record.id.to_be_bytes();
        let mut batch = self.keyspace.batch();

        if let Some(prev_deliver) = self.timer_ids.get(id_key).map_err(map_fjall_err)? {
            if let Ok(ts_bytes) = <[u8; 8]>::try_from(prev_deliver.as_ref()) {
                let prev_ts = u64::from_be_bytes(ts_bytes);
                batch.remove(&self.timers, timer_key(prev_ts, record.id));
            }
        }

        let encoded = serde_json::to_vec(&record).map_err(map_json_err)?;
        batch.insert(
            &self.timers,
            timer_key(record.deliver_at_ms, record.id),
            encoded,
        );
        batch.insert(&self.timer_ids, id_key, record.deliver_at_ms.to_be_bytes());
        batch.commit().map_err(map_fjall_err)?;
        self.persist_write()?;
        Ok(())
    }

    /// Scan up to `limit` timers whose `deliver_at_ms <= now_ms` directly from disk in ascending
    /// `(deliver_at_ms, id)` order (`O(log N + K)`).
    pub fn load_due_timers(&self, now_ms: u64, limit: usize) -> io::Result<Vec<TimerRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let start = [0u8; 16];
        let end = timer_key(now_ms, u64::MAX);
        let mut out = Vec::new();
        for item in self.timers.range(start..=end) {
            let (_, val) = item.map_err(map_fjall_err)?;
            let rec: TimerRecord = serde_json::from_slice(&val).map_err(map_json_err)?;
            out.push(rec);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Scan up to `limit` pending timers ordered by `(deliver_at_ms, id)`.
    pub fn load_pending_timers(&self, limit: usize) -> io::Result<Vec<TimerRecord>> {
        self.load_due_timers(u64::MAX, limit)
    }

    /// Mark timer `id` delivered and remove it from both `timers` and `timer_ids` (`O(1)` lookup).
    /// Returns `true` if the timer existed.
    pub fn mark_timer_delivered(&self, id: u64) -> io::Result<bool> {
        let _guard = self.write_lock.lock();
        let id_key = id.to_be_bytes();
        let Some(deliver_raw) = self.timer_ids.get(id_key).map_err(map_fjall_err)? else {
            return Ok(false);
        };
        let mut batch = self.keyspace.batch();
        if let Ok(ts_bytes) = <[u8; 8]>::try_from(deliver_raw.as_ref()) {
            let deliver_at_ms = u64::from_be_bytes(ts_bytes);
            batch.remove(&self.timers, timer_key(deliver_at_ms, id));
        }
        batch.remove(&self.timer_ids, id_key);
        batch.commit().map_err(map_fjall_err)?;
        self.persist_write()?;
        Ok(true)
    }

    /// Cancel all pending timers targeting `topic`, returning the count removed.
    pub fn cancel_timer_topic(&self, topic: &str) -> io::Result<usize> {
        let _guard = self.write_lock.lock();
        let mut to_remove: Vec<(u64, u64)> = Vec::new();
        for item in self.timers.iter() {
            let (_, val) = item.map_err(map_fjall_err)?;
            if let Ok(rec) = serde_json::from_slice::<TimerRecord>(&val) {
                if rec.topic == topic {
                    to_remove.push((rec.deliver_at_ms, rec.id));
                }
            }
        }
        if to_remove.is_empty() {
            return Ok(0);
        }
        let mut batch = self.keyspace.batch();
        for (deliver_at_ms, id) in &to_remove {
            batch.remove(&self.timers, timer_key(*deliver_at_ms, *id));
            batch.remove(&self.timer_ids, id.to_be_bytes());
        }
        batch.commit().map_err(map_fjall_err)?;
        self.persist_write()?;
        Ok(to_remove.len())
    }
}

fn timer_key(deliver_at_ms: u64, id: u64) -> [u8; 16] {
    let mut k = [0u8; 16];
    k[0..8].copy_from_slice(&deliver_at_ms.to_be_bytes());
    k[8..16].copy_from_slice(&id.to_be_bytes());
    k
}
