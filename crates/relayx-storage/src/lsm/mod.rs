//! Pure-Rust LSM-Tree durable storage engine powered by `fjall 2.11` (`#![forbid(unsafe_code)]`,
//! pure-Rust LZ4 compression).
//!
//! Replaces RAM-bound indexes with zero-RAM `O(log N + K)` on-disk range scans across dedicated
//! LSM partitions:
//! - `streams`: `stream_id\0 || offset_be8` -> serialized [`LsmStreamRecord`]
//! - `time_index`: `stream_id\0 || ts_be8 || offset_be8` -> `[]` (disk time-range secondary index)
//! - `timers`: `deliver_at_be8 || id_be8` -> serialized [`crate::TimerRecord`] (due-timer scan)
//! - `timer_ids`: `id_be8` -> `deliver_at_be8` (`O(1)` lookup for delivery/cancellation)
//! - `sessions`: `client_id\0 || seq_be8` -> serialized [`crate::SessionSpillMessage`]
//! - `session_meta`: `client_id` -> serialized [`crate::ClientSessionMeta`]
//! - `inflight`: `client_id\0 || packet_id_be2` -> serialized [`crate::StoredInflightPacket`]
//! - `meta`: `s:<stream_id>` -> serialized [`LsmStreamMeta`]

mod sessions;
mod streams;
mod timers;

#[cfg(test)]
mod tests;

pub use streams::{LsmStreamInput, LsmStreamMeta, LsmStreamRecord};

use crate::SyncMode;
use fjall::{
    Config as FjallConfig, Keyspace, PartitionCreateOptions, PartitionHandle, PersistMode,
};
use parking_lot::Mutex;
use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Configuration for [`LsmDurableStore`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LsmConfig {
    /// Maximum aggregate write buffer size across LSM memtables (bytes, default `32 MiB`).
    pub max_write_buffer_size: u64,
    /// Durability fsync mode applied after committed write batches.
    pub sync_mode: SyncMode,
    /// Maximum offline spilled messages retained per MQTT client (FIFO drop-oldest on overflow).
    pub max_session_messages_per_client: usize,
}

impl Default for LsmConfig {
    fn default() -> Self {
        Self {
            max_write_buffer_size: 32 * 1024 * 1024,
            sync_mode: SyncMode::PeriodicMs(50),
            max_session_messages_per_client: 10_000,
        }
    }
}

/// Point-in-time diagnostics for [`LsmDurableStore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsmStats {
    /// Number of tracked durable streams in the `meta` partition.
    pub streams_count: usize,
    /// Total retained stream records across all streams.
    pub stream_records: u64,
    /// Pending undelivered delayed publish timers.
    pub pending_timers: usize,
    /// Persistent MQTT sessions tracked on disk.
    pub session_clients: usize,
    /// Total offline spilled session messages across all clients.
    pub session_messages: usize,
    /// Total persisted QoS 1/2 inflight packets across all clients.
    pub session_inflight: usize,
    /// On-disk footprint reported by `fjall::Keyspace::disk_space` (bytes).
    pub disk_usage_bytes: u64,
}

/// Pure-Rust `fjall` LSM-Tree store backing durable streams, delayed timers, and offline sessions.
pub struct LsmDurableStore {
    dir: PathBuf,
    config: LsmConfig,
    pub(super) keyspace: Keyspace,
    pub(super) streams: PartitionHandle,
    pub(super) time_index: PartitionHandle,
    pub(super) timers: PartitionHandle,
    pub(super) timer_ids: PartitionHandle,
    pub(super) sessions: PartitionHandle,
    pub(super) session_meta: PartitionHandle,
    pub(super) inflight: PartitionHandle,
    pub(super) meta: PartitionHandle,
    pub(super) write_lock: Mutex<()>,
    last_sync_ms: AtomicU64,
}

impl LsmDurableStore {
    /// Open or create an [`LsmDurableStore`] at `dir` with default [`LsmConfig`].
    pub fn open<P: AsRef<Path>>(dir: P) -> io::Result<Self> {
        Self::open_with_config(dir, LsmConfig::default())
    }

    /// Open or create an [`LsmDurableStore`] at `dir` with explicit `config`.
    pub fn open_with_config<P: AsRef<Path>>(dir: P, config: LsmConfig) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let keyspace = FjallConfig::new(&dir)
            .max_write_buffer_size(config.max_write_buffer_size.max(1024 * 1024))
            .manual_journal_persist(true)
            .open()
            .map_err(map_fjall_err)?;

        let opts = PartitionCreateOptions::default;
        let streams = keyspace
            .open_partition("streams", opts())
            .map_err(map_fjall_err)?;
        let time_index = keyspace
            .open_partition("time_index", opts())
            .map_err(map_fjall_err)?;
        let timers = keyspace
            .open_partition("timers", opts())
            .map_err(map_fjall_err)?;
        let timer_ids = keyspace
            .open_partition("timer_ids", opts())
            .map_err(map_fjall_err)?;
        let sessions = keyspace
            .open_partition("sessions", opts())
            .map_err(map_fjall_err)?;
        let session_meta = keyspace
            .open_partition("session_meta", opts())
            .map_err(map_fjall_err)?;
        let inflight = keyspace
            .open_partition("inflight", opts())
            .map_err(map_fjall_err)?;
        let meta = keyspace
            .open_partition("meta", opts())
            .map_err(map_fjall_err)?;

        Ok(Self {
            dir,
            config,
            keyspace,
            streams,
            time_index,
            timers,
            timer_ids,
            sessions,
            session_meta,
            inflight,
            meta,
            write_lock: Mutex::new(()),
            last_sync_ms: AtomicU64::new(now_epoch_ms()),
        })
    }

    /// Return the directory backing this LSM keyspace.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Return configured [`LsmConfig`].
    pub fn config(&self) -> &LsmConfig {
        &self.config
    }

    /// Flush journal and fsync all pending writes (`PersistMode::SyncAll`).
    pub fn flush(&self) -> io::Result<()> {
        self.keyspace
            .persist(PersistMode::SyncAll)
            .map_err(map_fjall_err)?;
        self.last_sync_ms.store(now_epoch_ms(), Ordering::Relaxed);
        Ok(())
    }

    /// Return current on-disk space consumed by this LSM keyspace in bytes.
    pub fn disk_usage_bytes(&self) -> u64 {
        self.keyspace.disk_space()
    }

    /// Collect point-in-time counts and disk footprint across all LSM partitions.
    pub fn stats(&self) -> io::Result<LsmStats> {
        let mut streams_count = 0usize;
        let mut stream_records = 0u64;
        for item in self.meta.prefix(b"s:") {
            let (_, val) = item.map_err(map_fjall_err)?;
            if let Ok(m) = serde_json::from_slice::<LsmStreamMeta>(&val) {
                streams_count += 1;
                stream_records = stream_records.saturating_add(m.record_count);
            }
        }
        let pending_timers = self.timer_ids.len().map_err(map_fjall_err)?;
        let session_clients = self.session_meta.len().map_err(map_fjall_err)?;
        let session_messages = self.sessions.len().map_err(map_fjall_err)?;
        let session_inflight = self.inflight.len().map_err(map_fjall_err)?;

        Ok(LsmStats {
            streams_count,
            stream_records,
            pending_timers,
            session_clients,
            session_messages,
            session_inflight,
            disk_usage_bytes: self.disk_usage_bytes(),
        })
    }

    pub(super) fn persist_write(&self) -> io::Result<()> {
        match self.config.sync_mode {
            SyncMode::Always => {
                self.keyspace
                    .persist(PersistMode::SyncData)
                    .map_err(map_fjall_err)?;
                self.last_sync_ms.store(now_epoch_ms(), Ordering::Relaxed);
            }
            SyncMode::PeriodicMs(interval_ms) => {
                let now = now_epoch_ms();
                let prev = self.last_sync_ms.load(Ordering::Relaxed);
                if now.saturating_sub(prev) >= interval_ms.max(1) {
                    self.keyspace
                        .persist(PersistMode::SyncData)
                        .map_err(map_fjall_err)?;
                    self.last_sync_ms.store(now, Ordering::Relaxed);
                } else {
                    self.keyspace
                        .persist(PersistMode::Buffer)
                        .map_err(map_fjall_err)?;
                }
            }
            SyncMode::OsBuffered => {
                self.keyspace
                    .persist(PersistMode::Buffer)
                    .map_err(map_fjall_err)?;
            }
        }
        Ok(())
    }
}

pub(super) fn validate_key_part(part: &str, label: &str) -> io::Result<()> {
    if part.is_empty() || part.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} must be non-empty and contain no NUL bytes"),
        ));
    }
    Ok(())
}

pub(super) fn map_fjall_err(err: fjall::Error) -> io::Error {
    io::Error::other(err.to_string())
}

pub(super) fn map_json_err(err: serde_json::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}
