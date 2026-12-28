//! Persistent FIFO WAN buffer (`LinkSpillBuffer`) for Multi-Cluster Links.
//!
//! Buffers outbound cross-cluster messages in a bounded in-memory ring backed by an optional
//! CRC32-verified append-only disk WAL so publishes are preserved in strict FIFO order while a
//! remote cluster is offline or restarting:
//! - Record format on disk: `[u32 BE payload_len][u32 BE crc32][bincode ForwardedMessage]`
//! - A zero-length record with a fixed CRC commits one FIFO head after MQTT settlement.
//! - Torn trailing records from abrupt crashes are truncated cleanly during open.
//! - Writes reach the OS page cache immediately. A disk worker batches syncs every 50 ms
//!   and on clean shutdown. Power loss can lose or replay the most recent unsynced writes.
//! - Once all buffered messages are drained after reconnect, the WAL file is truncated to 0 bytes.
//! - Zero-lost-wakeup async notification via `Notify::notified()` enabled before empty checks.

use crate::protocol::ForwardedMessage;
use crate::route_table::fnv1a_hash;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::Duration;
use tokio::sync::Notify;

/// Maximum serialized size of a single buffered cross-cluster message (8 MiB).
const MAX_BUFFER_RECORD_BYTES: usize = 8 * 1024 * 1024;
const WAL_SYNC_INTERVAL: Duration = Duration::from_millis(50);

/// Default bounded capacity of a Cluster Link outbound WAN buffer.
pub const DEFAULT_MAX_BUFFER_MESSAGES: usize = 10_000;

struct BufferInner {
    queue: VecDeque<ForwardedMessage>,
    max_messages: usize,
    file: Option<File>,
    wal_path: Option<PathBuf>,
    wal_records: usize,
    wal_healthy: bool,
    dirty: bool,
}

// Only disk-backed links need blocking I/O. Keep it independent of the MQTT
// runtime and of connection state, including periods of reconnect backoff.
struct WalWorker {
    stop: mpsc::Sender<()>,
    handle: std::thread::JoinHandle<()>,
}

impl WalWorker {
    fn start(inner: Arc<Mutex<BufferInner>>) -> io::Result<Self> {
        let (stop, rx) = mpsc::channel();
        let handle = std::thread::Builder::new()
            .name("relayx-link-wal".into())
            .spawn(move || loop {
                let stopping = !matches!(
                    rx.recv_timeout(WAL_SYNC_INTERVAL),
                    Err(mpsc::RecvTimeoutError::Timeout)
                );
                if let Err(err) = maintain_wal(&inner, stopping) {
                    inner.lock().wal_healthy = false;
                    tracing::error!(%err, "Cluster Link WAL maintenance failed");
                }
                if stopping {
                    break;
                }
            })?;
        Ok(Self { stop, handle })
    }
}

/// Bounded in-memory + optional CRC32 disk-backed FIFO outbound buffer for a Cluster Link.
pub struct LinkSpillBuffer {
    inner: Arc<Mutex<BufferInner>>,
    worker: Option<WalWorker>,
    notify: Notify,
}

impl Drop for LinkSpillBuffer {
    fn drop(&mut self) {
        // Do not let an old worker rewrite a newly opened link's WAL.
        if let Some(worker) = self.worker.take() {
            let _ = worker.stop.send(());
            if worker.handle.join().is_err() {
                tracing::error!("Cluster Link WAL worker panicked");
            }
        }
    }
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
                let (q, f, p, n) = open_and_recover_wal(dir, link_name)?;
                (q, Some(f), Some(p), n)
            }
            None => (VecDeque::new(), None, None, 0),
        };
        let inner = Arc::new(Mutex::new(BufferInner {
            queue,
            max_messages: cap,
            file,
            wal_path,
            wal_records,
            wal_healthy: true,
            dirty: false,
        }));
        let worker = buffer_dir
            .map(|_| WalWorker::start(Arc::clone(&inner)))
            .transpose()?;
        Ok(Arc::new(Self {
            inner,
            worker,
            notify: Notify::new(),
        }))
    }

    /// Enqueue only after the OS accepts the complete WAL record.
    pub fn push(&self, msg: ForwardedMessage) -> bool {
        let mut guard = self.inner.lock();
        if !guard.wal_healthy || guard.queue.len() >= guard.max_messages {
            return false;
        }
        if guard.wal_path.is_some() {
            if let Err(err) = guard.persist(|file| append_wal_record(file, &msg)) {
                tracing::error!(%err, "Cluster Link WAL append failed");
                return false;
            }
            guard.wal_records += 1;
        }
        guard.queue.push_back(msg);
        drop(guard);
        self.notify.notify_one();
        true
    }

    /// Peek at the oldest uncommitted message.
    pub fn peek(&self) -> Option<ForwardedMessage> {
        self.peek_at(0)
    }

    pub(super) fn peek_at(&self, offset: usize) -> Option<ForwardedMessage> {
        self.inner.lock().queue.get(offset).cloned()
    }

    /// Persist the FIFO commit before forgetting the head. A failed commit is replayable.
    pub fn pop_committed(&self) -> bool {
        let mut guard = self.inner.lock();
        let remaining = guard.queue.len();
        if remaining == 0 || !guard.wal_healthy {
            return false;
        }
        if guard.wal_path.is_some() {
            let result = guard.persist(|file| {
                if remaining == 1 {
                    truncate_wal_empty(file)
                } else {
                    file.write_all(&commit_marker())
                }
            });
            if let Err(err) = result {
                tracing::error!(%err, "Cluster Link WAL commit failed");
                return false;
            }
        }
        guard.queue.pop_front();
        if guard.queue.is_empty() {
            guard.wal_records = 0;
        }
        true
    }

    /// Whether the configured WAL accepted its last persistence operation.
    pub fn wal_healthy(&self) -> bool {
        self.inner.lock().wal_healthy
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
        self.wait_for_offset(0).await;
    }

    pub(super) async fn wait_for_offset(&self, offset: usize) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.len() > offset {
                return;
            }
            notified.await;
        }
    }
}

impl BufferInner {
    fn persist(&mut self, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
        self.wal_healthy = false;
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("missing WAL handle"))?;
        write(file)?;
        file.flush()?;
        self.dirty = true;
        self.wal_healthy = true;
        Ok(())
    }
}

fn maintain_wal(inner: &Mutex<BufferInner>, stopping: bool) -> io::Result<()> {
    let mut guard = inner.lock();
    if let Some(file) = guard.file.as_ref().filter(|_| guard.dirty) {
        let file = file.try_clone()?;
        // New writes during the sync set dirty again for the next interval.
        guard.dirty = false;
        drop(guard);
        file.sync_data()?;
        drop(file);
        guard = inner.lock();
    }
    // Rebuild an unhealthy WAL from the last accepted queue, never from a
    // partially written record. Publishers reject writes until repair succeeds.
    if !guard.wal_healthy
        || (!stopping
            && guard.wal_records >= guard.max_messages.saturating_mul(2)
            && guard.wal_records > guard.queue.len().saturating_mul(2))
    {
        compact_wal(guard)?;
    }
    Ok(())
}

fn commit_marker() -> [u8; 8] {
    let mut marker = [0; 8];
    marker[4..].copy_from_slice(&crc32fast::hash(b"relayx-link-commit").to_be_bytes());
    marker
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
) -> io::Result<(VecDeque<ForwardedMessage>, File, PathBuf, usize)> {
    std::fs::create_dir_all(dir)?;
    let path = wal_path_for(dir, link_name);
    let tmp_path = path.with_extension("wal.tmp");
    if !path.exists() && tmp_path.exists() {
        std::fs::rename(&tmp_path, &path)?;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;

    let (queue, valid_offset, record_count) = scan_valid_wal_records(&mut file)?;
    file.set_len(valid_offset)?;
    file.seek(SeekFrom::End(0))?;
    Ok((queue, file, path, record_count))
}

fn reopen_wal(path: &Path) -> io::Result<File> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    file.seek(SeekFrom::End(0))?;
    Ok(file)
}

fn compact_wal(mut guard: parking_lot::MutexGuard<'_, BufferInner>) -> io::Result<()> {
    guard.wal_healthy = false;
    let path = guard.wal_path.clone().expect("disk worker owns a WAL");
    let tmp_path = path.with_extension("wal.tmp");
    let mut tmp = BufWriter::new(File::create(&tmp_path)?);
    for msg in &guard.queue {
        append_wal_record(&mut tmp, msg)?;
    }
    tmp.flush()?;
    tmp.get_ref().sync_data()?;
    drop(tmp);
    // Close both handles for Windows, but never unlink the live WAL. A failed
    // replacement leaves the original path valid and eligible for recovery.
    drop(guard.file.take());
    let replace = std::fs::rename(&tmp_path, &path);
    guard.file = Some(reopen_wal(&path)?);
    replace?;
    guard.wal_records = guard.queue.len();
    guard.dirty = false;
    guard.wal_healthy = true;
    drop(guard);
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn scan_valid_wal_records(file: &mut File) -> io::Result<(VecDeque<ForwardedMessage>, u64, usize)> {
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
        if header == commit_marker() && !queue.is_empty() {
            queue.pop_front();
            valid_offset += 8;
            continue;
        }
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
        // A lower capacity on restart must never evict recovered uncommitted messages.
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

fn append_wal_record(file: &mut impl Write, msg: &ForwardedMessage) -> io::Result<()> {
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
    file.write_all(&frame)
}

fn truncate_wal_empty(file: &mut File) -> io::Result<()> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(())
}
