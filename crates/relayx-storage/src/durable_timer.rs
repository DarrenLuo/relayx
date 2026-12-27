//! Crash-safe segmented WAL + compaction store for delayed MQTT publish timers
//! (`$delayed/{DelayInterval}/{TopicName}`).
//!
//! Reuses the 14-byte CRC32-checksummed binary segment framing from [`crate::durable`]
//! with atomic snapshot compaction (`timer.snap.bin`) and automatic torn-tail truncation
//! so scheduled delayed publishes survive abrupt broker crashes and restarts cleanly.

use crate::durable::wal::{encode_frame, load_snapshot, recover_wal, KIND_WAL_OP};
use crate::durable::{SyncMode, WalWriteState};
use parking_lot::{Mutex, RwLock};
use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const TIMER_SEG_PREFIX: &str = "timer-";
const TIMER_SNAP_FILE: &str = "timer.snap.bin";

/// Serializable MQTT 5.0 PUBLISH properties preserved alongside a durable delayed timer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TimerProperties {
    /// Optional MQTT 5.0 Message Expiry Interval in seconds.
    pub message_expiry_interval: Option<u32>,
    /// Optional MQTT 5.0 Content Type string.
    pub content_type: Option<String>,
    /// Optional MQTT 5.0 Response Topic string.
    pub response_topic: Option<String>,
    /// Optional MQTT 5.0 Correlation Data bytes.
    pub correlation_data: Option<Vec<u8>>,
    /// Optional MQTT 5.0 Payload Format Indicator (`0` = bytes, `1` = UTF-8).
    pub payload_format_indicator: Option<u8>,
    /// MQTT 5.0 User Properties (`key`, `value`) pairs.
    pub user_properties: Vec<(String, String)>,
}

/// Durable delayed publish record stored by [`DurableTimerStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimerRecord {
    /// Monotonic delayed message identifier.
    pub id: u64,
    /// Target Unix epoch delivery timestamp in milliseconds.
    pub deliver_at_ms: u64,
    /// Unwrapped target MQTT topic published when due.
    pub topic: String,
    /// Raw MQTT message payload bytes.
    pub payload: Vec<u8>,
    /// MQTT QoS level (`0`, `1`, or `2`).
    pub qos: u8,
    /// Whether the final publish should be retained.
    pub retain: bool,
    /// Optional MQTT 5.0 PUBLISH properties preserved until delivery.
    #[serde(default)]
    pub properties: Option<TimerProperties>,
    /// Originating MQTT client identifier (empty if internal).
    #[serde(default)]
    pub from_client_id: String,
    /// Original publish timestamp in Unix epoch milliseconds.
    #[serde(default)]
    pub publish_at_ms: u64,
    /// Configured delay interval in seconds.
    #[serde(default)]
    pub delay_interval_secs: u64,
}

/// Configuration for [`DurableTimerStore`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DurableTimerConfig {
    /// Maximum size of a single timer WAL segment before rotation (bytes).
    pub segment_max_bytes: u64,
    /// Auto-compact after this many WAL mutations (`0` disables auto-compaction).
    pub compact_after_ops: u64,
    /// Disk fsync policy for WAL appends and compaction snapshots.
    pub sync_mode: SyncMode,
}

impl Default for DurableTimerConfig {
    fn default() -> Self {
        Self {
            segment_max_bytes: 8 * 1024 * 1024,
            compact_after_ops: 2_000,
            sync_mode: SyncMode::Always,
        }
    }
}

/// Point-in-time diagnostics for [`DurableTimerStore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableTimerStats {
    /// Pending undelivered timers currently held in the store.
    pub pending_count: usize,
    /// Total timers scheduled since open (including recovered).
    pub total_scheduled: u64,
    /// Total timers marked delivered since open.
    pub total_delivered: u64,
    /// Total timers cancelled since open.
    pub total_cancelled: u64,
    /// Total completed snapshot compactions.
    pub compactions_completed: u64,
    /// Corrupted or torn-tail frames skipped during crash recovery.
    pub corrupted_frames_skipped: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum TimerWalOp {
    Schedule(TimerRecord),
    Delivered(u64),
    CancelId(u64),
    CancelTopic(String),
}

struct TimerWalState {
    writer: WalWriteState,
    ops_since_compact: u64,
}

/// Crash-safe segmented WAL + atomic compaction store for delayed MQTT publishes.
pub struct DurableTimerStore {
    dir: PathBuf,
    config: DurableTimerConfig,
    pending: RwLock<BTreeMap<u64, TimerRecord>>,
    wal: Mutex<TimerWalState>,
    compact_lock: Mutex<()>,
    last_sync_ms: AtomicU64,
    total_scheduled: AtomicU64,
    total_delivered: AtomicU64,
    total_cancelled: AtomicU64,
    compactions_completed: AtomicU64,
    corrupted_frames_skipped: AtomicU64,
}

impl DurableTimerStore {
    /// Open or initialize a [`DurableTimerStore`] in `dir` with default configuration.
    pub fn open<P: AsRef<Path>>(dir: P) -> io::Result<Self> {
        Self::open_with_config(dir, DurableTimerConfig::default())
    }

    /// Open or initialize a [`DurableTimerStore`] in `dir` with explicit `config`.
    pub fn open_with_config<P: AsRef<Path>>(
        dir: P,
        config: DurableTimerConfig,
    ) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let mut corrupted_skipped = 0u64;
        let (records, cut) = load_snapshot::<Vec<TimerRecord>>(
            &dir,
            TIMER_SNAP_FILE,
            TIMER_SEG_PREFIX,
            &mut corrupted_skipped,
        )?;
        let mut pending: BTreeMap<_, _> = records.into_iter().map(|b| (b.id, b)).collect();
        let writer = recover_wal(&dir, TIMER_SEG_PREFIX, cut, &mut corrupted_skipped, |op| {
            apply_timer_op(&mut pending, op);
        })?;

        let recovered_len = pending.len() as u64;

        Ok(Self {
            dir,
            config,
            pending: RwLock::new(pending),
            wal: Mutex::new(TimerWalState {
                writer,
                ops_since_compact: 0,
            }),
            compact_lock: Mutex::new(()),
            last_sync_ms: AtomicU64::new(now_epoch_ms()),
            total_scheduled: AtomicU64::new(recovered_len),
            total_delivered: AtomicU64::new(0),
            total_cancelled: AtomicU64::new(0),
            compactions_completed: AtomicU64::new(0),
            corrupted_frames_skipped: AtomicU64::new(corrupted_skipped),
        })
    }

    /// Return the directory backing this durable timer store.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Durably schedule a delayed publish record.
    pub fn schedule(&self, record: TimerRecord) -> io::Result<()> {
        self.append_op(TimerWalOp::Schedule(record))?;
        self.total_scheduled.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Mark timer `id` as delivered and remove it from pending schedules.
    /// Returns `true` if `id` existed in pending schedules.
    pub fn mark_delivered(&self, id: u64) -> io::Result<bool> {
        let existed = self.append_op(TimerWalOp::Delivered(id))? != 0;
        if existed {
            self.total_delivered.fetch_add(1, Ordering::Relaxed);
        }
        Ok(existed)
    }

    /// Cancel a single scheduled timer by `id`. Returns `true` if removed.
    pub fn cancel_id(&self, id: u64) -> io::Result<bool> {
        let existed = self.append_op(TimerWalOp::CancelId(id))? != 0;
        if existed {
            self.total_cancelled.fetch_add(1, Ordering::Relaxed);
        }
        Ok(existed)
    }

    /// Cancel all pending timers targeting `topic`, returning the count removed.
    pub fn cancel_topic(&self, topic: &str) -> io::Result<usize> {
        let removed = self.append_op(TimerWalOp::CancelTopic(topic.to_string()))?;
        self.total_cancelled
            .fetch_add(removed as u64, Ordering::Relaxed);
        Ok(removed)
    }

    /// Return all pending timers ordered by `(deliver_at_ms, id)`.
    pub fn load_pending(&self) -> Vec<TimerRecord> {
        let mut out: Vec<TimerRecord> = self.pending.read().values().cloned().collect();
        out.sort_by_key(|r| (r.deliver_at_ms, r.id));
        out
    }

    /// Return all pending timers whose `deliver_at_ms <= now_ms`, ordered by `(deliver_at_ms, id)`.
    pub fn load_due(&self, now_ms: u64) -> Vec<TimerRecord> {
        let mut out: Vec<TimerRecord> = self
            .pending
            .read()
            .values()
            .filter(|r| r.deliver_at_ms <= now_ms)
            .cloned()
            .collect();
        out.sort_by_key(|r| (r.deliver_at_ms, r.id));
        out
    }

    /// Return the highest pending timer ID (`0` if empty) to seed monotonic ID generators on restart.
    pub fn max_id(&self) -> u64 {
        self.pending.read().keys().next_back().copied().unwrap_or(0)
    }

    /// Return point-in-time timer store telemetry.
    pub fn stats(&self) -> DurableTimerStats {
        DurableTimerStats {
            pending_count: self.pending.read().len(),
            total_scheduled: self.total_scheduled.load(Ordering::Relaxed),
            total_delivered: self.total_delivered.load(Ordering::Relaxed),
            total_cancelled: self.total_cancelled.load(Ordering::Relaxed),
            compactions_completed: self.compactions_completed.load(Ordering::Relaxed),
            corrupted_frames_skipped: self.corrupted_frames_skipped.load(Ordering::Relaxed),
        }
    }

    /// Atomically snapshot pending timers into `timer.snap.bin` and remove obsolete WAL segments.
    pub fn compact(&self) -> io::Result<()> {
        let _guard = self.compact_lock.lock();
        let mut wal = self.wal.lock();
        let records: Vec<_> = self.pending.read().values().cloned().collect();
        wal.writer.install_snapshot(
            &self.dir,
            TIMER_SEG_PREFIX,
            TIMER_SNAP_FILE,
            &records,
            self.config.sync_mode,
        )?;
        wal.ops_since_compact = 0;
        self.compactions_completed.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn append_op(&self, op: TimerWalOp) -> io::Result<usize> {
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
        wal: &mut TimerWalState,
        op: TimerWalOp,
    ) -> io::Result<(usize, bool)> {
        let raw =
            serde_json::to_vec(&op).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let frame = encode_frame(KIND_WAL_OP, &raw)?;
        wal.writer.append(
            &self.dir,
            TIMER_SEG_PREFIX,
            &frame,
            self.config.segment_max_bytes.max(1024),
            self.config.sync_mode,
            &self.last_sync_ms,
        )?;
        wal.ops_since_compact += 1;
        let count = apply_timer_op(&mut self.pending.write(), op);
        Ok((
            count,
            self.config.compact_after_ops > 0
                && wal.ops_since_compact >= self.config.compact_after_ops,
        ))
    }
}

fn apply_timer_op(pending: &mut BTreeMap<u64, TimerRecord>, op: TimerWalOp) -> usize {
    let before = pending.len();
    match op {
        TimerWalOp::Schedule(rec) => {
            pending.insert(rec.id, rec);
        }
        TimerWalOp::Delivered(id) | TimerWalOp::CancelId(id) => {
            pending.remove(&id);
        }
        TimerWalOp::CancelTopic(topic) => {
            pending.retain(|_, r| r.topic != topic);
        }
    }
    before.saturating_sub(pending.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::durable::wal::discover_segments;
    use std::fs::OpenOptions;
    use std::io::Write;

    fn sample_timer(id: u64, deliver_at_ms: u64, topic: &str) -> TimerRecord {
        TimerRecord {
            id,
            deliver_at_ms,
            topic: topic.to_string(),
            payload: format!("payload-{id}").into_bytes(),
            qos: 1,
            retain: false,
            properties: Some(TimerProperties {
                content_type: Some("application/json".to_string()),
                user_properties: vec![("env".to_string(), "prod".to_string())],
                ..Default::default()
            }),
            from_client_id: "c-delay".to_string(),
            publish_at_ms: deliver_at_ms.saturating_sub(5_000),
            delay_interval_secs: 5,
        }
    }

    #[test]
    fn timer_rejects_corrupt_snapshot_without_wal_coverage() {
        let dir = std::env::temp_dir().join(format!("relayx-timer-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = DurableTimerStore::open(&dir).unwrap();
        store
            .schedule(sample_timer(3, 20_000, "scheduled"))
            .unwrap();
        store.compact().unwrap();
        store.compact().unwrap();
        drop(store);
        fs::write(dir.join(TIMER_SNAP_FILE), b"bad").unwrap();
        assert_eq!(
            DurableTimerStore::open(&dir).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_durable_timer_lifecycle_compaction_and_crash_recovery() {
        let dir =
            std::env::temp_dir().join(format!("relayx-durable-timer-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let cfg = DurableTimerConfig {
            segment_max_bytes: 1024,
            compact_after_ops: 0,
            sync_mode: SyncMode::OsBuffered,
        };
        {
            let store = DurableTimerStore::open_with_config(&dir, cfg.clone()).unwrap();
            store.schedule(sample_timer(1, 30_000, "alerts/a")).unwrap();
            store.schedule(sample_timer(2, 10_000, "alerts/b")).unwrap();
            store.schedule(sample_timer(3, 20_000, "alerts/a")).unwrap();
            store.schedule(sample_timer(4, 15_000, "alerts/c")).unwrap();

            assert!(store.mark_delivered(2).unwrap());
            assert_eq!(store.cancel_topic("alerts/a").unwrap(), 2);
            let pending = store.load_pending();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].id, 4);
            assert_eq!(store.max_id(), 4);

            store.compact().unwrap();
            assert_eq!(store.stats().compactions_completed, 1);

            // Schedule one more after compaction so recovery replays both snapshot + WAL
            store.schedule(sample_timer(5, 12_000, "alerts/d")).unwrap();
        }

        // Simulate a crash mid-write by appending garbage torn-tail bytes to active segment
        let segs = discover_segments(&dir, TIMER_SEG_PREFIX).unwrap();
        let last_seg = &segs.last().unwrap().1;
        {
            let mut f = OpenOptions::new().append(true).open(last_seg).unwrap();
            f.write_all(b"EMQX\x01\x00\x99\x00\x00\x00corrupt").unwrap();
        }

        let reopened = DurableTimerStore::open_with_config(&dir, cfg).unwrap();
        assert_eq!(reopened.stats().corrupted_frames_skipped, 1);
        let pending = reopened.load_pending();
        assert_eq!(pending.len(), 2);
        // Sorted by (deliver_at_ms, id): id=5 (12_000) then id=4 (15_000)
        assert_eq!(pending[0].id, 5);
        assert_eq!(pending[1].id, 4);
        assert_eq!(
            pending[0]
                .properties
                .as_ref()
                .and_then(|p| p.content_type.as_deref()),
            Some("application/json")
        );
        assert_eq!(reopened.load_due(13_000).len(), 1);
        assert_eq!(reopened.max_id(), 5);

        let _ = fs::remove_dir_all(&dir);
    }
}
