//! MQTT File Transfer Storage Engine (`$file/{file_id}/{init|chunk|fin}` parity).
//!
//! Manages chunked binary file uploads with:
//! - Strict `file_id` validation eliminating POSIX and Windows path traversal.
//! - Lock-free atomic reservation enforcing `max_concurrent_transfers`.
//! - Per-transfer fine-grained locking and hard `max_file_size_bytes` bounds checking.
//! - Constant-memory 64 KiB streaming SHA-256 verification and atomic promotion to `completed/`.
//! - TTL-based expiration and staging file cleanup via [`FileTransferManager::reap_expired`].

pub mod assembly;

#[cfg(test)]
mod tests;

pub use assembly::{validate_file_id, CompletedFileInfo, FileTransferError, FileTransferMeta};

use assembly::{
    promote_staging_file, safe_child_path, sha256_hex_matches, stream_sha256_and_size,
    ActiveTransfer,
};
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

/// Callback invoked after a file transfer passes verification and is promoted to `completed/`.
///
/// Enables downstream integrations (e.g. S3 archival, rule-engine events, or multi-node
/// notifications) to react to completed `$file/` uploads without holding internal manager locks.
pub type FileTransferCompletedHook = Arc<dyn Fn(CompletedFileInfo) + Send + Sync>;

/// Configuration for the MQTT File Transfer storage engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileTransferConfig {
    /// Enable MQTT `$file/` upload assembly.
    pub enabled: bool,
    /// Root storage directory (`staging/` and `completed/` subdirectories are created here).
    pub root_dir: PathBuf,
    /// Hard maximum assembled file size in bytes (default: 64 MiB).
    pub max_file_size_bytes: u64,
    /// Hard maximum number of concurrent in-flight transfers.
    pub max_concurrent_transfers: usize,
    /// Inactivity TTL in seconds before an incomplete transfer is eligible for reaping.
    pub transfer_ttl_secs: u64,
}

impl Default for FileTransferConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            root_dir: PathBuf::from("data/file_transfer"),
            max_file_size_bytes: 64 * 1024 * 1024,
            max_concurrent_transfers: 256,
            transfer_ttl_secs: 3600,
        }
    }
}

/// Point-in-time operational statistics for [`FileTransferManager`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTransferStats {
    /// Whether file transfer storage is enabled.
    pub enabled: bool,
    /// Number of currently active in-flight transfers.
    pub active_transfers: usize,
    /// Total transfers verified and promoted to `completed/`.
    pub completed_files: u64,
    /// Total transfers rejected on size/checksum/I/O verification failure.
    pub failed_transfers: u64,
    /// Total incomplete transfers reaped after TTL expiry.
    pub expired_reaped: u64,
    /// Cumulative chunk payload bytes written to staging files.
    pub bytes_written: u64,
}

/// Concurrent MQTT file transfer staging and verification manager.
pub struct FileTransferManager {
    config: FileTransferConfig,
    staging_dir: PathBuf,
    completed_dir: PathBuf,
    active: DashMap<String, Mutex<ActiveTransfer>>,
    active_count: AtomicUsize,
    next_staging_seq: AtomicU64,
    completed_files: AtomicU64,
    failed_transfers: AtomicU64,
    expired_reaped: AtomicU64,
    bytes_written: AtomicU64,
    completed_hook: RwLock<Option<FileTransferCompletedHook>>,
}

impl FileTransferManager {
    /// Create a [`FileTransferManager`], initializing `staging/` and `completed/` when enabled.
    pub fn new(config: FileTransferConfig) -> Result<Self, FileTransferError> {
        let staging_dir = config.root_dir.join("staging");
        let completed_dir = config.root_dir.join("completed");
        if config.enabled {
            fs::create_dir_all(&staging_dir)?;
            fs::create_dir_all(&completed_dir)?;
        }
        Ok(Self {
            config,
            staging_dir,
            completed_dir,
            active: DashMap::new(),
            active_count: AtomicUsize::new(0),
            next_staging_seq: AtomicU64::new(1),
            completed_files: AtomicU64::new(0),
            failed_transfers: AtomicU64::new(0),
            expired_reaped: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
            completed_hook: RwLock::new(None),
        })
    }

    /// Register a callback invoked whenever a transfer completes verification and promotion.
    pub fn set_completed_hook(&self, hook: FileTransferCompletedHook) {
        *self.completed_hook.write() = Some(hook);
    }

    /// Clear any previously registered file transfer completion callback.
    pub fn clear_completed_hook(&self) {
        *self.completed_hook.write() = None;
    }

    /// Return `true` when MQTT file transfer storage is enabled.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Borrow the engine configuration.
    pub fn config(&self) -> &FileTransferConfig {
        &self.config
    }

    /// Initialize a new staged file transfer identified by `file_id`.
    pub fn init(&self, file_id: &str, meta: FileTransferMeta) -> Result<(), FileTransferError> {
        self.ensure_enabled()?;
        validate_file_id(file_id)?;

        if let Some(declared_size) = meta.size {
            if declared_size > self.config.max_file_size_bytes {
                return Err(FileTransferError::FileTooLarge {
                    offset: 0,
                    chunk_len: declared_size as usize,
                    max_bytes: self.config.max_file_size_bytes,
                });
            }
        }

        let seq = self.next_staging_seq.fetch_add(1, Ordering::Relaxed);
        let staging_path = safe_child_path(&self.staging_dir, &format!("{file_id}.{seq}.part"))?;
        self.try_reserve_slot()?;
        let mut slot_guard = SlotGuard::armed(self);

        match self.active.entry(file_id.to_string()) {
            Entry::Occupied(_) => Err(FileTransferError::AlreadyExists(file_id.to_string())),
            Entry::Vacant(slot) => {
                let transfer = ActiveTransfer::create(staging_path, meta, now_epoch_ms())?;
                slot.insert(Mutex::new(transfer));
                slot_guard.disarm();
                Ok(())
            }
        }
    }

    /// Write a binary chunk at `offset` into an active staged transfer.
    ///
    /// Supports out-of-order chunk arrival and enforces `max_file_size_bytes` strictly.
    pub fn write_chunk(
        &self,
        file_id: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<u64, FileTransferError> {
        self.ensure_enabled()?;
        validate_file_id(file_id)?;

        let ttl_ms = self.config.transfer_ttl_secs.saturating_mul(1000);
        let expired = {
            let entry = self
                .active
                .get(file_id)
                .ok_or_else(|| FileTransferError::NotFound(file_id.to_string()))?;
            let mut guard = entry.value().lock();
            if guard.is_expired(now_epoch_ms(), ttl_ms) {
                true
            } else {
                let max_off = guard.write_chunk(offset, data, self.config.max_file_size_bytes)?;
                self.bytes_written
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
                return Ok(max_off);
            }
        };

        if expired {
            self.remove_and_cleanup(file_id, true);
        }
        Err(FileTransferError::Expired(file_id.to_string()))
    }

    /// Verify size and streaming SHA-256 digest of a staged transfer and promote it to `completed/`.
    ///
    /// Holds the concurrency slot reservation until verification and promotion finish, preventing
    /// concurrent `init(file_id)` calls from exceeding `max_concurrent_transfers`. On verification
    /// failure, the staging file is deleted and `failed_transfers` is incremented.
    pub fn finalize(
        &self,
        file_id: &str,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> Result<CompletedFileInfo, FileTransferError> {
        self.ensure_enabled()?;
        validate_file_id(file_id)?;

        let (_, mutex) = self
            .active
            .remove(file_id)
            .ok_or_else(|| FileTransferError::NotFound(file_id.to_string()))?;
        let slot_guard = SlotGuard::armed(self);

        let mut transfer = mutex.into_inner();
        let ttl_ms = self.config.transfer_ttl_secs.saturating_mul(1000);
        if transfer.is_expired(now_epoch_ms(), ttl_ms) {
            transfer.drop_and_delete();
            self.expired_reaped.fetch_add(1, Ordering::Relaxed);
            return Err(FileTransferError::Expired(file_id.to_string()));
        }

        match self.verify_and_promote_transfer(
            file_id,
            &mut transfer,
            expected_size,
            expected_sha256,
        ) {
            Ok(info) => {
                self.completed_files.fetch_add(1, Ordering::Relaxed);
                drop(slot_guard);
                let hook = self.completed_hook.read().clone();
                if let Some(cb) = hook {
                    cb(info.clone());
                }
                Ok(info)
            }
            Err(err) => {
                transfer.drop_and_delete();
                self.failed_transfers.fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
        }
    }

    fn verify_and_promote_transfer(
        &self,
        file_id: &str,
        transfer: &mut ActiveTransfer,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> Result<CompletedFileInfo, FileTransferError> {
        transfer.close_and_sync()?;
        let (actual_size, actual_sha256) = stream_sha256_and_size(&transfer.staging_path)?;

        if let Some(exp_size) = expected_size.or(transfer.meta.size) {
            if actual_size != exp_size {
                return Err(FileTransferError::SizeMismatch {
                    expected: exp_size,
                    actual: actual_size,
                });
            }
        }
        if let Some(exp_sha) = expected_sha256.or(transfer.meta.checksum_sha256.as_deref()) {
            if !sha256_hex_matches(exp_sha, &actual_sha256) {
                return Err(FileTransferError::ChecksumMismatch {
                    expected: exp_sha.to_string(),
                    actual: actual_sha256,
                });
            }
        }

        let completed_path = safe_child_path(&self.completed_dir, file_id)?;
        let meta_path = safe_child_path(&self.completed_dir, &format!("{file_id}.meta.json"))?;
        let info = CompletedFileInfo {
            file_id: file_id.to_string(),
            path: completed_path.clone(),
            size_bytes: actual_size,
            sha256_hex: actual_sha256,
            meta: transfer.meta.clone(),
            completed_at_ms: now_epoch_ms(),
        };
        promote_staging_file(&transfer.staging_path, &completed_path, &meta_path, &info)?;
        Ok(info)
    }

    /// Abort an in-flight transfer and remove its staging file from disk.
    pub fn abort(&self, file_id: &str) -> Result<bool, FileTransferError> {
        self.ensure_enabled()?;
        validate_file_id(file_id)?;
        Ok(self.remove_and_cleanup(file_id, false))
    }

    /// Reap all incomplete transfers whose TTL has elapsed at the current wall-clock time.
    pub fn reap_expired(&self) -> usize {
        self.reap_expired_at(now_epoch_ms())
    }

    /// Reap all incomplete transfers expired as of `now_ms`, removing their staging files.
    pub fn reap_expired_at(&self, now_ms: u64) -> usize {
        if !self.config.enabled {
            return 0;
        }
        let ttl_ms = self.config.transfer_ttl_secs.saturating_mul(1000);
        let mut expired_ids = Vec::new();
        for entry in self.active.iter() {
            if entry.value().lock().is_expired(now_ms, ttl_ms) {
                expired_ids.push(entry.key().clone());
            }
        }
        let mut reaped = 0;
        for id in expired_ids {
            if self.remove_and_cleanup(&id, true) {
                reaped += 1;
            }
        }
        reaped
    }

    /// Return a validated path to a completed file inside `{root_dir}/completed/`.
    pub fn completed_path(&self, file_id: &str) -> Result<PathBuf, FileTransferError> {
        validate_file_id(file_id)?;
        safe_child_path(&self.completed_dir, file_id)
    }

    /// Return a snapshot of current file transfer statistics.
    pub fn status_snapshot(&self) -> FileTransferStats {
        FileTransferStats {
            enabled: self.config.enabled,
            active_transfers: self.active_count.load(Ordering::Relaxed),
            completed_files: self.completed_files.load(Ordering::Relaxed),
            failed_transfers: self.failed_transfers.load(Ordering::Relaxed),
            expired_reaped: self.expired_reaped.load(Ordering::Relaxed),
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
        }
    }

    fn ensure_enabled(&self) -> Result<(), FileTransferError> {
        if self.config.enabled {
            Ok(())
        } else {
            Err(FileTransferError::Disabled)
        }
    }

    fn try_reserve_slot(&self) -> Result<(), FileTransferError> {
        let max = self.config.max_concurrent_transfers;
        let mut current = self.active_count.load(Ordering::Acquire);
        loop {
            if max > 0 && current >= max {
                return Err(FileTransferError::TooManyConcurrent { max });
            }
            match self.active_count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(observed) => current = observed,
            }
        }
    }

    fn release_slot(&self) {
        let mut current = self.active_count.load(Ordering::Acquire);
        loop {
            if current == 0 {
                return;
            }
            match self.active_count.compare_exchange_weak(
                current,
                current - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }

    fn remove_and_cleanup(&self, file_id: &str, count_as_expired: bool) -> bool {
        let Some((_, mutex)) = self.active.remove(file_id) else {
            return false;
        };
        self.release_slot();
        let mut transfer = mutex.into_inner();
        transfer.drop_and_delete();
        if count_as_expired {
            self.expired_reaped.fetch_add(1, Ordering::Relaxed);
        }
        true
    }
}

/// RAII guard ensuring `active_count` slot reservation is always released on scope exit.
struct SlotGuard<'a> {
    mgr: &'a FileTransferManager,
    armed: bool,
}

impl<'a> SlotGuard<'a> {
    fn armed(mgr: &'a FileTransferManager) -> Self {
        Self { mgr, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.mgr.release_slot();
        }
    }
}
