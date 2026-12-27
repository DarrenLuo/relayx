//! Staging file assembly, path-traversal validation, streaming SHA-256 verification,
//! and atomic promotion for MQTT File Transfer (`$file/`).

use relayx_common::time::now_epoch_ms;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

const MAX_FILE_ID_LEN: usize = 128;
const SHA256_STREAM_BUF_BYTES: usize = 64 * 1024;

/// Errors returned by the MQTT File Transfer storage engine.
#[derive(Debug, Error)]
pub enum FileTransferError {
    /// File transfer subsystem is disabled in configuration.
    #[error("file transfer storage is disabled")]
    Disabled,
    /// Transfer identifier failed strict path-traversal and character validation.
    #[error("invalid file_id '{0}'")]
    InvalidFileId(String),
    /// A transfer with the same `file_id` is already active.
    #[error("file transfer '{0}' already exists")]
    AlreadyExists(String),
    /// No active transfer exists for `file_id`.
    #[error("file transfer '{0}' not found")]
    NotFound(String),
    /// Active transfer count reached `max_concurrent_transfers`.
    #[error("max concurrent file transfers exceeded (max={max})")]
    TooManyConcurrent {
        /// Configured hard concurrent transfer limit.
        max: usize,
    },
    /// Chunk write or declared metadata size exceeded `max_file_size_bytes`.
    #[error(
        "file transfer exceeded max_file_size_bytes ({max_bytes}) at offset {offset} + {chunk_len}"
    )]
    FileTooLarge {
        /// Requested write offset.
        offset: u64,
        /// Incoming chunk length in bytes.
        chunk_len: usize,
        /// Configured maximum file size in bytes.
        max_bytes: u64,
    },
    /// Assembled file size did not match expected size on `finalize`.
    #[error("file size mismatch: expected {expected} bytes, got {actual} bytes")]
    SizeMismatch {
        /// Expected byte length.
        expected: u64,
        /// Actual assembled byte length.
        actual: u64,
    },
    /// Streaming SHA-256 digest did not match expected hex digest on `finalize`.
    #[error("file SHA-256 mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch {
        /// Expected SHA-256 hex digest.
        expected: String,
        /// Computed SHA-256 hex digest.
        actual: String,
    },
    /// Transfer expired according to `transfer_ttl_secs` or `meta.expire_at_secs`.
    #[error("file transfer '{0}' expired")]
    Expired(String),
    /// One or more bytes were never uploaded.
    #[error("file transfer has incomplete byte coverage")]
    Incomplete,
    /// Caller differs from the owner recorded at initialization.
    #[error("file transfer belongs to another client")]
    WrongOwner,
    /// A non-empty command payload must be a valid JSON object.
    #[error("invalid file transfer metadata")]
    InvalidMetadata,
    /// Filesystem I/O error.
    #[error("file transfer I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Metadata supplied when initializing an MQTT file transfer (`$file/{file_id}/init`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileTransferMeta {
    /// Logical filename metadata (never used directly as a filesystem path).
    pub name: String,
    /// Optional declared total file size in bytes.
    pub size: Option<u64>,
    /// Optional expected SHA-256 hex checksum.
    pub checksum_sha256: Option<String>,
    /// Optional uploading MQTT client identifier.
    pub client_id: Option<String>,
    /// Optional Unix epoch expiration timestamp in seconds.
    pub expire_at_secs: Option<u64>,
    /// Arbitrary application JSON metadata attached to the transfer.
    pub user_data: serde_json::Value,
}

/// Summary returned after a transfer passes verification and is atomically promoted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletedFileInfo {
    /// Validated transfer identifier.
    pub file_id: String,
    /// Final filesystem path inside `{root_dir}/completed/`.
    pub path: PathBuf,
    /// Verified final size in bytes.
    pub size_bytes: u64,
    /// Verified lowercase SHA-256 hex digest.
    pub sha256_hex: String,
    /// Metadata recorded at `init`.
    pub meta: FileTransferMeta,
    /// Unix epoch completion timestamp in milliseconds.
    pub completed_at_ms: u64,
}

/// Strictly validate `file_id` to prevent directory traversal and Windows device-name collisions.
///
/// Permits only ASCII `[A-Za-z0-9._-]`, rejects leading/trailing `.`, `..` sequences,
/// path separators, drive specifiers (`:`), Windows reserved device stems (`CON`, `PRN`,
/// `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), and lengths outside `1..=128`.
pub fn validate_file_id(file_id: &str) -> Result<(), FileTransferError> {
    if file_id.is_empty()
        || file_id.len() > MAX_FILE_ID_LEN
        || file_id.starts_with('.')
        || file_id.ends_with('.')
        || file_id.contains("..")
    {
        return Err(FileTransferError::InvalidFileId(file_id.to_string()));
    }
    let valid_chars = file_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid_chars {
        return Err(FileTransferError::InvalidFileId(file_id.to_string()));
    }
    let stem = file_id.split('.').next().unwrap_or(file_id);
    if is_windows_reserved_device_name(stem) {
        return Err(FileTransferError::InvalidFileId(file_id.to_string()));
    }
    Ok(())
}

fn is_windows_reserved_device_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Join a validated filename onto `dir` and verify it stays strictly within `dir`.
pub(crate) fn safe_child_path(dir: &Path, filename: &str) -> Result<PathBuf, FileTransferError> {
    let path = dir.join(filename);
    if path.parent() != Some(dir) || path.file_name() != Some(OsStr::new(filename)) {
        return Err(FileTransferError::InvalidFileId(filename.to_string()));
    }
    Ok(path)
}

/// Mutable state of an in-flight staged file transfer.
pub(crate) struct ActiveTransfer {
    pub(crate) staging_path: PathBuf,
    file: Option<File>,
    pub(crate) meta: FileTransferMeta,
    pub(crate) last_activity_ms: u64,
    pub(crate) max_offset_written: u64,
    ranges: Vec<(u64, u64)>,
}

impl ActiveTransfer {
    pub(crate) fn create(
        staging_path: PathBuf,
        meta: FileTransferMeta,
        now_ms: u64,
    ) -> Result<Self, FileTransferError> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&staging_path)?;
        Ok(Self {
            staging_path,
            file: Some(file),
            meta,
            last_activity_ms: now_ms,
            max_offset_written: 0,
            ranges: Vec::new(),
        })
    }

    pub(crate) fn check_owner(&self, caller: Option<&str>) -> Result<(), FileTransferError> {
        if let (Some(owner), Some(client)) = (self.meta.client_id.as_deref(), caller) {
            if owner != client {
                return Err(FileTransferError::WrongOwner);
            }
        }
        Ok(())
    }

    pub(crate) fn covers(&self, expected: Option<u64>) -> bool {
        let size = expected.unwrap_or(self.max_offset_written);
        if size == 0 {
            return expected == Some(0) && self.ranges.is_empty();
        }
        self.ranges == [(0, size)]
    }

    fn record_range(&mut self, mut start: u64, mut end: u64) {
        let first = self.ranges.partition_point(|&(_, right)| right < start);
        let mut last = first;
        while let Some(&(left, right)) = self.ranges.get(last) {
            if left > end {
                break;
            }
            start = start.min(left);
            end = end.max(right);
            last += 1;
        }
        self.ranges.splice(first..last, [(start, end)]);
    }

    pub(crate) fn is_expired(&self, now_ms: u64, ttl_ms: u64) -> bool {
        if ttl_ms > 0 && now_ms.saturating_sub(self.last_activity_ms) >= ttl_ms {
            return true;
        }
        if let Some(exp_secs) = self.meta.expire_at_secs {
            if now_ms / 1000 >= exp_secs {
                return true;
            }
        }
        false
    }

    pub(crate) fn write_chunk(
        &mut self,
        offset: u64,
        data: &[u8],
        max_file_size_bytes: u64,
    ) -> Result<u64, FileTransferError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(FileTransferError::FileTooLarge {
                offset,
                chunk_len: data.len(),
                max_bytes: max_file_size_bytes,
            })?;
        if end > max_file_size_bytes {
            return Err(FileTransferError::FileTooLarge {
                offset,
                chunk_len: data.len(),
                max_bytes: max_file_size_bytes,
            });
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| FileTransferError::Io(std::io::Error::other("staging file closed")))?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)?;
        self.last_activity_ms = now_epoch_ms();
        if !data.is_empty() {
            self.max_offset_written = self.max_offset_written.max(end);
            self.record_range(offset, end);
        }
        Ok(self.max_offset_written)
    }

    /// Sync and drop the open OS file handle (required on Windows before rename or delete).
    pub(crate) fn close_and_sync(&mut self) -> Result<(), FileTransferError> {
        if let Some(file) = self.file.take() {
            file.sync_data()?;
        }
        Ok(())
    }

    /// Drop the OS file handle without syncing and remove the staging file best-effort.
    pub(crate) fn drop_and_delete(&mut self) {
        self.file = None;
        let _ = fs::remove_file(&self.staging_path);
    }
}

/// Stream a file from disk in 64 KiB chunks to compute its exact size and SHA-256 hex digest.
pub(crate) fn stream_sha256_and_size(path: &Path) -> Result<(u64, String), FileTransferError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; SHA256_STREAM_BUF_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Atomically promote a verified staging file into `completed_path` and persist its metadata sidecar.
pub(crate) fn promote_staging_file(
    staging_path: &Path,
    completed_path: &Path,
    meta_path: &Path,
    info: &CompletedFileInfo,
) -> Result<(), FileTransferError> {
    if completed_path.exists() {
        let _ = fs::remove_file(completed_path);
    }
    fs::rename(staging_path, completed_path)?;

    let tmp_meta = meta_path.with_extension("json.tmp");
    if let Ok(json) = serde_json::to_vec_pretty(info) {
        if let Ok(mut f) = File::create(&tmp_meta) {
            if f.write_all(&json).is_ok() && f.sync_data().is_ok() {
                drop(f);
                if meta_path.exists() {
                    let _ = fs::remove_file(meta_path);
                }
                let _ = fs::rename(&tmp_meta, meta_path);
            }
        }
    }
    Ok(())
}

/// Constant-time case-insensitive comparison of two SHA-256 hex strings.
pub(crate) fn sha256_hex_matches(expected: &str, actual_lower: &str) -> bool {
    let exp = expected.trim();
    if exp.len() != actual_lower.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in exp.bytes().zip(actual_lower.bytes()) {
        diff |= a.to_ascii_lowercase() ^ b;
    }
    diff == 0
}
