//! Persistent FIFO WAN buffer (`LinkSpillBuffer`) for Multi-Cluster Links.
//!
//! Buffers outbound cross-cluster messages in a bounded in-memory ring backed by an optional
//! CRC32-verified append-only disk WAL so publishes are preserved in strict FIFO order while a
//! remote cluster is offline or restarting, without ever blocking the local MQTT publish path:
//! - Record format on disk: `[u32 BE payload_len][u32 BE crc32][bincode ForwardedMessage]`
//! - Torn trailing records from abrupt crashes are truncated cleanly during open.
//! - Once all buffered messages are drained after reconnect, the WAL file is truncated to 0 bytes.
//! - Zero-lost-wakeup async notification via `Notify::notified()` enabled before empty checks.

use crate::protocol::ForwardedMessage;
use crate::route_table::fnv1a_hash;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Notify;

/// Maximum serialized size of a single buffered cross-cluster message (8 MiB).
const MAX_BUFFER_RECORD_BYTES: usize = 8 * 1024 * 1024;

/// Default bounded capacity of a Cluster Link outbound WAN buffer.
pub const DEFAULT_MAX_BUFFER_MESSAGES: usize = 10_000;

struct BufferInner {
    queue: VecDeque<ForwardedMessage>,
    max_messages: usize,
    file: Option<File>,
    wal_path: Option<PathBuf>,
    wal_records: usize,
}

/// Bounded in-memory + optional CRC32 disk-backed FIFO outbound buffer for a Cluster Link.
pub struct LinkSpillBuffer {
    inner: Mutex<BufferInner>,
    notify: Notify,
}

impl LinkSpillBuffer {
    /// Open or create a [`LinkSpillBuffer`] with optional CRC32 disk persistence under `buffer_dir`.
    pub fn open(
        link_name: &str,
        max_messages: usize,
        buffer_dir: Option<&Path>,
    ) -> io::Result<Arc<Self>> {
        let cap = max_messages.max(1);
        let (queue, file, wal_path, wal_records) = match buffer_dir {
            Some(dir) => {
                let (q, f, p, n) = open_and_recover_wal(dir, link_name, cap)?;
                (q, Some(f), Some(p), n)
            }
            None => (VecDeque::new(), None, None, 0),
        };
        Ok(Arc::new(Self {
            inner: Mutex::new(BufferInner {
                queue,
                max_messages: cap,
                file,
                wal_path,
                wal_records,
            }),
            notify: Notify::new(),
        }))
    }

    /// Enqueue a message without blocking. Returns `false` if the buffer is at capacity or fails to serialize.
    pub fn push(&self, msg: ForwardedMessage) -> bool {
        let mut guard = self.inner.lock();
        if guard.queue.len() >= guard.max_messages {
            return false;
        }
        if let Some(ref mut file) = guard.file {
            if append_wal_record(file, &msg).is_err() {
                return false;
            }
            guard.wal_records += 1;
        }
        guard.queue.push_back(msg);
        drop(guard);
        self.notify.notify_one();
        true
    }

    /// Peek at the next message to transmit without removing it (enables at-least-once retry on socket drop).
    pub fn peek(&self) -> Option<ForwardedMessage> {
        self.inner.lock().queue.front().cloned()
    }

    /// Remove the front message after it has been flushed to the remote link;
    /// truncates or compacts the WAL to keep disk usage strictly bounded.
    pub fn pop_committed(&self) {
        let mut guard = self.inner.lock();
        let _ = guard.queue.pop_front();
        if guard.queue.is_empty() && guard.wal_records > 0 {
            if let Some(ref mut file) = guard.file {
                let _ = truncate_wal_empty(file);
            }
            guard.wal_records = 0;
        } else if guard.wal_records >= guard.max_messages.saturating_mul(2)
            && guard.wal_records > guard.queue.len().saturating_mul(2)
        {
            compact_wal_inner(&mut guard);
        }
    }

    /// Current number of buffered messages awaiting transmission.
    pub fn len(&self) -> usize {
        self.inner.lock().queue.len()
    }

    /// Returns `true` when no messages are currently buffered.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().queue.is_empty()
    }

    /// Return the backing disk WAL file path when persistence is enabled.
    pub fn wal_file_path(&self) -> Option<PathBuf> {
        self.inner.lock().wal_path.clone()
    }

    /// Wait asynchronously until at least one buffered message is available (zero lost wakeups).
    pub async fn wait_for_item(&self) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.is_empty() {
            return;
        }
        notified.await;
    }
}

fn sanitize_link_filename(link_name: &str) -> String {
    let mut out = String::with_capacity(link_name.len() + 28);
    out.push_str("link_");
    for ch in link_name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let hash = fnv1a_hash(link_name.as_bytes());
    out.push_str(&format!("_{hash:016x}.wal"));
    out
}

fn wal_path_for(dir: &Path, link_name: &str) -> PathBuf {
    dir.join(sanitize_link_filename(link_name))
}

fn open_and_recover_wal(
    dir: &Path,
    link_name: &str,
    cap: usize,
) -> io::Result<(VecDeque<ForwardedMessage>, File, PathBuf, usize)> {
    std::fs::create_dir_all(dir)?;
    let path = wal_path_for(dir, link_name);
    let tmp_path = path.with_extension("wal.tmp");
    if !path.exists() && tmp_path.exists() {
        let _ = std::fs::rename(&tmp_path, &path);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;

    let (queue, valid_offset, record_count) = scan_valid_wal_records(&mut file, cap)?;
    file.set_len(valid_offset)?;
    file.seek(SeekFrom::End(0))?;
    Ok((queue, file, path, record_count))
}

fn compact_wal_inner(guard: &mut BufferInner) {
    let Some(path) = guard.wal_path.clone() else {
        return;
    };
    let tmp_path = path.with_extension("wal.tmp");
    let Ok(mut tmp) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)
    else {
        return;
    };
    for msg in &guard.queue {
        if append_wal_record(&mut tmp, msg).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return;
        }
    }
    if tmp.sync_data().is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return;
    }
    drop(tmp);
    // Close active handle before replacing file (required on Windows); preserve `.wal.tmp` on rename
    // failure so `open_and_recover_wal` can still promote the intact compacted backup on restart.
    let _prev = guard.file.take();
    let _ = std::fs::remove_file(&path);
    if std::fs::rename(&tmp_path, &path).is_err() {
        return;
    }
    if let Ok(mut reopened) = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
    {
        let _ = reopened.seek(SeekFrom::End(0));
        guard.file = Some(reopened);
        guard.wal_records = guard.queue.len();
    }
}

fn scan_valid_wal_records(
    file: &mut File,
    cap: usize,
) -> io::Result<(VecDeque<ForwardedMessage>, u64, usize)> {
    file.seek(SeekFrom::Start(0))?;
    let mut queue = VecDeque::new();
    let mut valid_offset = 0u64;
    let mut record_count = 0usize;
    let mut header = [0u8; 8];

    loop {
        match read_exact_or_eof(file, &mut header)? {
            ReadHeader::Eof => break,
            ReadHeader::Truncated => break,
            ReadHeader::Full => {}
        }
        let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let expected_crc = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        if len == 0 || len > MAX_BUFFER_RECORD_BYTES {
            break;
        }

        let mut payload = vec![0u8; len];
        if !matches!(read_exact_or_eof(file, &mut payload)?, ReadHeader::Full) {
            break;
        }
        if crc32fast::hash(&payload) != expected_crc {
            break;
        }
        let Ok(msg) = bincode::deserialize::<ForwardedMessage>(&payload) else {
            break;
        };

        valid_offset += 8 + len as u64;
        record_count += 1;
        if queue.len() >= cap {
            queue.pop_front();
        }
        queue.push_back(msg);
    }
    Ok((queue, valid_offset, record_count))
}

enum ReadHeader {
    Full,
    Eof,
    Truncated,
}

fn read_exact_or_eof(file: &mut File, buf: &mut [u8]) -> io::Result<ReadHeader> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            return Ok(if filled == 0 {
                ReadHeader::Eof
            } else {
                ReadHeader::Truncated
            });
        }
        filled += n;
    }
    Ok(ReadHeader::Full)
}

fn append_wal_record(file: &mut File, msg: &ForwardedMessage) -> io::Result<()> {
    let payload = bincode::serialize(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if payload.len() > MAX_BUFFER_RECORD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "buffered message exceeds maximum WAL record size",
        ));
    }
    let len = payload.len() as u32;
    let crc = crc32fast::hash(&payload);
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&crc.to_be_bytes());
    frame.extend_from_slice(&payload);
    file.write_all(&frame)?;
    file.flush()
}

fn truncate_wal_empty(file: &mut File) -> io::Result<()> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.flush()
}
