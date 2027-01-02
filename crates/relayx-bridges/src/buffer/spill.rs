//! The spill thread owns all segment files and the durable cursor.
use super::{BridgeError, BridgeMessage, BufferInner, Resident};
use parking_lot::Mutex;
use std::collections::{HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

const MAX_SEGMENT_BYTES: u64 = 4 * 1024 * 1024;

/// The serialized payload and its four-byte length prefix must fit in the disk budget.
const MAX_SPILL_RECORD_BYTES: u64 = 32 * 1024 * 1024;

struct DiskSpillState {
    dir: PathBuf,
    max_disk_bytes: u64,
    live_bytes: u64,
    sizes: VecDeque<u32>,
    segments: VecDeque<SegmentMeta>,
    next_seg_id: u64,
    tail_file: Option<File>,
    last_sync: Instant,
}

#[derive(Debug, Clone)]
struct SegmentMeta {
    id: u64,
    path: PathBuf,
    size_bytes: u64,
    offset: u64,
    remaining: usize,
}

impl Drop for DiskSpillState {
    fn drop(&mut self) {
        if let Err(err) = self.sync_tail() {
            tracing::warn!(%err, "failed to sync spill tail on close");
        }
    }
}

#[derive(Default)]
pub(super) struct DiskRead {
    pub(super) count: usize,
    pub(super) end_offset: u64,
}

fn record_limit(max_disk_bytes: u64) -> u64 {
    MAX_SPILL_RECORD_BYTES.min(max_disk_bytes.saturating_sub(4))
}

pub(super) fn encode_record(msg: &BridgeMessage, budget: u64) -> Result<Vec<u8>, BridgeError> {
    let mut record = vec![0; 4];
    serde_json::to_writer(&mut record, msg)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let size = record.len() - 4;
    if size as u64 > record_limit(budget) {
        return Err(BridgeError::Serialization(format!(
            "spill record of {size} bytes exceeds limit {}",
            record_limit(budget)
        )));
    }
    record[..4].copy_from_slice(&(size as u32).to_be_bytes());
    Ok(record)
}

// EOF is clean only at the known segment boundary. Ordinary I/O failures
// propagate unchanged so a temporary access error cannot discard records.
fn read_record(
    file: &mut File,
    offset: u64,
    size: u64,
    budget: u64,
) -> Result<(BridgeMessage, u64), BridgeError> {
    let mut header = [0; 4];
    file.read_exact(&mut header)?;
    let len = u64::from(u32::from_be_bytes(header));
    if len > record_limit(budget) || len + 4 > size.saturating_sub(offset) {
        return Err(BridgeError::Serialization(format!(
            "invalid spill length {len} at {offset}"
        )));
    }
    let mut bytes = vec![0; len as usize];
    file.read_exact(&mut bytes)?;
    let msg = serde_json::from_slice(&bytes)
        .map_err(|e| BridgeError::Serialization(format!("bad spill record at {offset}: {e}")))?;
    Ok((msg, offset + 4 + len))
}

fn corrupt(err: &BridgeError) -> bool {
    matches!(err, BridgeError::Serialization(_))
        || matches!(err, BridgeError::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof)
}

impl DiskSpillState {
    fn open(dir: PathBuf, max_disk_bytes: u64) -> Result<Self, BridgeError> {
        fs::create_dir_all(&dir)?;
        let mut ids = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let name = entry?.file_name();
            if let Some(id) = name
                .to_str()
                .and_then(|s| s.strip_prefix("seg_"))
                .and_then(|s| s.strip_suffix(".bin"))
                .and_then(|s| s.parse::<u64>().ok())
            {
                ids.push(id);
            }
        }
        ids.sort_unstable();
        let next_seg_id = ids.last().copied().unwrap_or(0).saturating_add(1);
        let cursor: Vec<(u64, u64)> = match fs::read(dir.join("cursor.meta")) {
            Ok(data) => serde_json::from_slice(&data)
                .map_err(|e| BridgeError::Serialization(format!("invalid spill cursor: {e}")))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                ids.iter().map(|id| (*id, 0)).collect()
            }
            Err(e) => return Err(e.into()),
        };
        let mut disk = Self {
            dir,
            max_disk_bytes,
            live_bytes: 0,
            sizes: VecDeque::new(),
            segments: VecDeque::new(),
            next_seg_id,
            tail_file: None,
            last_sync: Instant::now(),
        };
        let mut segments = VecDeque::new();
        for (id, offset) in cursor {
            let mut sizes = VecDeque::new();
            if let Some(seg) = disk.recover_segment(id, offset, &mut sizes)? {
                disk.sizes.append(&mut sizes);
                segments.push_back(seg);
            }
        }
        disk.install(segments)?;
        // A crash between publishing the cursor and unlinking retired files
        // must never resurrect an acknowledged prefix.
        let active: HashSet<_> = disk.segments.iter().map(|s| s.id).collect();
        for id in ids {
            if !active.contains(&id) {
                disk.unlink(&disk.path(id));
            }
        }
        Ok(disk)
    }

    fn path(&self, id: u64) -> PathBuf {
        self.dir.join(format!("seg_{id:012}.bin"))
    }

    fn recover_segment(
        &self,
        id: u64,
        offset: u64,
        sizes: &mut VecDeque<u32>,
    ) -> Result<Option<SegmentMeta>, BridgeError> {
        let path = self.path(id);
        let mut file = File::open(&path)?;
        let mut size_bytes = file.metadata()?.len();
        if offset > size_bytes {
            return Err(BridgeError::Serialization(format!(
                "cursor beyond spill segment {id}"
            )));
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut pos = offset;
        let mut remaining = 0;
        while pos < size_bytes {
            match read_record(&mut file, pos, size_bytes, self.max_disk_bytes) {
                Ok((_, end)) => {
                    sizes.push_back((end - pos) as u32);
                    remaining += 1;
                    pos = end;
                }
                Err(e) if corrupt(&e) => {
                    drop(file);
                    self.quarantine(&path, &e)?;
                    // Keep the complete unacknowledged prefix of a torn append.
                    OpenOptions::new().write(true).open(&path)?.set_len(pos)?;
                    size_bytes = pos;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok((remaining > 0).then_some(SegmentMeta {
            id,
            path,
            size_bytes,
            offset,
            remaining,
        }))
    }

    fn quarantine(&self, path: &Path, err: &BridgeError) -> Result<(), BridgeError> {
        let backup = path.with_extension(format!("{}.corrupt", crate::types::now_ms()));
        fs::copy(path, &backup)?;
        tracing::error!(?path, ?backup, error = %err, "quarantined damaged spill segment");
        Ok(())
    }

    fn unlink(&self, path: &Path) {
        if let Err(e) = fs::remove_file(path) {
            tracing::warn!(?path, error = %e, "could not remove retired spill segment");
        }
    }

    // Segment membership and read positions form one atomic commit. Appends to
    // an existing tail are recovered by scanning past the committed position.
    fn install(&mut self, next: VecDeque<SegmentMeta>) -> Result<(), BridgeError> {
        let cursor: Vec<_> = next.iter().map(|s| (s.id, s.offset)).collect();
        let tmp = self.dir.join("cursor.tmp");
        let mut file = File::create(&tmp)?;
        let encoded =
            serde_json::to_vec(&cursor).map_err(|e| BridgeError::Serialization(e.to_string()))?;
        file.write_all(&encoded)?;
        file.flush()?;
        drop(file);
        fs::rename(tmp, self.dir.join("cursor.meta"))?;
        if self.segments.back().map(|s| s.id) != next.back().map(|s| s.id) {
            self.tail_file = None;
        }
        self.live_bytes = next.iter().map(|s| s.size_bytes - s.offset).sum();
        let old = std::mem::replace(&mut self.segments, next);
        let active: HashSet<_> = self.segments.iter().map(|s| s.id).collect();
        for seg in old {
            if !active.contains(&seg.id) {
                self.unlink(&seg.path);
            }
        }
        Ok(())
    }

    // Failed staging/rename must not leak unaccounted files until the next restart.
    fn transaction<T>(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<T, BridgeError>,
    ) -> Result<T, BridgeError> {
        let first = self.next_seg_id;
        let result = op(self);
        if result.is_err() {
            for id in first..self.next_seg_id {
                let path = self.path(id);
                if path.is_file() {
                    self.unlink(&path);
                }
            }
        }
        result
    }

    fn stage(
        &mut self,
        remaining: usize,
        write: impl FnOnce(&mut File) -> Result<(), BridgeError>,
    ) -> Result<(SegmentMeta, File), BridgeError> {
        let id = self.next_seg_id;
        let next = id.checked_add(1).ok_or(BridgeError::BufferFull)?;
        let path = self.path(id);
        let mut file = File::create_new(&path)?;
        self.next_seg_id = next;
        write(&mut file)?;
        file.flush()?;
        let size_bytes = file.metadata()?.len();
        Ok((
            SegmentMeta {
                id,
                path,
                offset: 0,
                remaining,
                size_bytes,
            },
            file,
        ))
    }

    fn sync_tail(&mut self) -> Result<(), BridgeError> {
        if let Some(file) = &self.tail_file {
            file.sync_data()?;
            self.last_sync = Instant::now();
        }
        Ok(())
    }

    fn append(&mut self, data: &[u8], allow_eviction: bool) -> Result<(), BridgeError> {
        let bytes = data.len() as u64;
        let mut retire = DiskRead::default();
        if self.live_bytes.saturating_add(bytes) > self.max_disk_bytes {
            if !allow_eviction {
                return Err(BridgeError::BufferFull);
            }
            retire = self.peek(1, &mut Vec::new())?;
            let freed = retire.end_offset - self.segments[0].offset;
            if self.live_bytes - freed + bytes > self.max_disk_bytes {
                return Err(BridgeError::BufferFull);
            }
        }
        if self
            .segments
            .back()
            .is_some_and(|s| s.size_bytes < MAX_SEGMENT_BYTES)
        {
            self.append_tail(data, &retire)?;
        } else {
            self.sync_tail()?;
            let mut next = self.advanced(&retire);
            let (tail, file) = self.stage(1, |f| Ok(f.write_all(data)?))?;
            next.push_back(tail);
            self.install(next)?;
            self.tail_file = Some(file);
        }
        if retire.count > 0 {
            self.sizes.pop_front();
        }
        self.sizes.push_back(bytes as u32);
        Ok(())
    }

    // Append in place even during overflow. Only the cursor moves, so the
    // retired prefix costs at most one head segment until rotation.
    fn append_tail(&mut self, data: &[u8], retire: &DiskRead) -> Result<(), BridgeError> {
        let seg = self
            .segments
            .back_mut()
            .expect("appending to existing tail");
        let original_size = seg.size_bytes;
        let mut file = match self.tail_file.take() {
            Some(file) => file,
            None => {
                let mut file = OpenOptions::new().write(true).open(&seg.path)?;
                file.seek(SeekFrom::Start(original_size))?;
                file
            }
        };
        let written = file.write_all(data).and_then(|()| {
            if self.last_sync.elapsed() >= Duration::from_secs(1) {
                file.sync_data()?;
                self.last_sync = Instant::now();
            }
            Ok(())
        });
        if let Err(err) = written {
            file.set_len(original_size)?;
            return Err(err.into());
        }
        seg.size_bytes += data.len() as u64;
        seg.remaining += 1;
        if retire.count == 0 {
            self.live_bytes += data.len() as u64;
        } else if let Err(err) = self.install(self.advanced(retire)) {
            // A failed cursor swap must leave both head and tail unchanged.
            let tail = self
                .segments
                .back_mut()
                .expect("failed install retains tail");
            tail.size_bytes = original_size;
            tail.remaining -= 1;
            file.set_len(original_size)?;
            return Err(err);
        }
        self.tail_file = Some(file);
        Ok(())
    }

    fn peek(
        &mut self,
        count: usize,
        out: &mut Vec<BridgeMessage>,
    ) -> Result<DiskRead, BridgeError> {
        let mut read = DiskRead::default();
        for (index, seg) in self.segments.iter().enumerate() {
            if read.count == count {
                break;
            }
            let mut file = File::open(&seg.path)?;
            file.seek(SeekFrom::Start(seg.offset))?;
            let mut pos = seg.offset;
            while read.count < count && pos < seg.size_bytes {
                match read_record(&mut file, pos, seg.size_bytes, self.max_disk_bytes) {
                    Ok((msg, end)) => {
                        out.push(msg);
                        read.count += 1;
                        read.end_offset = end;
                        pos = end;
                    }
                    Err(e) if corrupt(&e) => {
                        drop(file);
                        if index + 1 == self.segments.len() {
                            self.tail_file = None;
                        }
                        let mut next = self.segments.clone();
                        let mut sizes = VecDeque::new();
                        let start = self
                            .segments
                            .iter()
                            .take(index)
                            .map(|s| s.remaining)
                            .sum::<usize>();
                        let end = start + seg.remaining;
                        match self.recover_segment(seg.id, seg.offset, &mut sizes)? {
                            Some(valid) => next[index] = valid,
                            None => {
                                next.remove(index);
                            }
                        }
                        self.install(next)?;
                        let mut rest = self.sizes.split_off(end);
                        self.sizes.truncate(start);
                        self.sizes.append(&mut sizes);
                        self.sizes.append(&mut rest);
                        return Err(e);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(read)
    }

    fn advanced(&self, read: &DiskRead) -> VecDeque<SegmentMeta> {
        let mut next = self.segments.clone();
        let mut left = read.count;
        while let Some(head) = next.front_mut() {
            if left == 0 {
                break;
            }
            if left < head.remaining {
                head.remaining -= left;
                head.offset = read.end_offset;
                break;
            }
            left -= head.remaining;
            next.pop_front();
        }
        next
    }

    fn prepend(&mut self, messages: &VecDeque<Arc<Resident>>) -> Result<(), BridgeError> {
        let mut next = self.segments.clone();
        let mut available = self.max_disk_bytes.saturating_sub(self.live_bytes);
        let budget = self.max_disk_bytes;
        let mut sizes = VecDeque::new();
        let (prefix, file) = self.stage(messages.len(), |file| {
            for msg in messages {
                let data = encode_record(&msg.msg, budget)?;
                available = available
                    .checked_sub(data.len() as u64)
                    .ok_or(BridgeError::BufferFull)?;
                file.write_all(&data)?;
                sizes.push_back(data.len() as u32);
            }
            Ok(())
        })?;
        file.sync_data()?;
        next.push_front(prefix);
        self.install(next)?;
        sizes.append(&mut self.sizes);
        self.sizes = sizes;
        Ok(())
    }
}

pub(super) enum Reply<T> {
    Sync(mpsc::Sender<Result<T, BridgeError>>),
    Async(oneshot::Sender<Result<T, BridgeError>>),
}

impl<T> Reply<T> {
    fn send(self, result: Result<T, BridgeError>) {
        // The requesting future can be cancelled after dispatch.
        match self {
            Self::Sync(tx) => {
                let _ = tx.send(result);
            }
            Self::Async(tx) => {
                let _ = tx.send(result);
            }
        }
    }
}

pub(super) type PeekResult = (DiskRead, Vec<BridgeMessage>);

pub(super) enum Command {
    Append {
        data: Vec<u8>,
        evict: bool,
        charge: usize,
    },
    Peek(usize, Reply<PeekResult>),
    Commit(DiskRead, Reply<()>),
    Prepend(
        VecDeque<Arc<Resident>>,
        mpsc::Sender<Result<(), BridgeError>>,
    ),
    Flush(mpsc::Sender<Result<(), BridgeError>>),
    Stop(Reply<()>),
    #[cfg(test)]
    Pause(mpsc::Sender<()>, mpsc::Receiver<()>),
}

impl BufferInner {
    fn reconcile(&mut self, disk: &DiskSpillState) {
        self.disk_sizes.clone_from(&disk.sizes);
        self.disk_bytes = disk.live_bytes;
    }

    fn record_failure(&mut self, err: BridgeError) {
        tracing::error!(%err,"bridge spill I/O failed");
        self.error.get_or_insert(err);
    }

    pub(super) fn check_error(&mut self) -> Result<(), BridgeError> {
        if self.pending == 0 {
            if let Some(err) = self.error.take() {
                return Err(err);
            }
        } else if let Some(e) = &self.error {
            return Err(BridgeError::Io(std::io::Error::other(e.to_string())));
        }
        Ok(())
    }
}

pub(super) fn spawn(
    dir: PathBuf,
    budget: u64,
    inner: Arc<Mutex<BufferInner>>,
) -> Result<mpsc::Sender<Command>, BridgeError> {
    let (tx, rx) = mpsc::channel();
    let (ready, opened) = mpsc::channel();
    std::thread::Builder::new()
        .name("relayx-spill-io".into())
        .spawn(move || match DiskSpillState::open(dir, budget) {
            Ok(mut disk) => {
                inner.lock().reconcile(&disk);
                if ready.send(Ok(())).is_ok() {
                    disk.run(rx, &inner);
                }
            }
            Err(e) => {
                let _ = ready.send(Err(e));
            }
        })?;
    opened.recv().map_err(|_| BridgeError::Stopped)??;
    Ok(tx)
}

impl DiskSpillState {
    fn run(&mut self, rx: mpsc::Receiver<Command>, inner: &Mutex<BufferInner>) {
        loop {
            let cmd = match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(cmd) => cmd,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    // The buffer was dropped without an explicit stop. Drain and sync here.
                    if let Err(err) = self.flush(inner) {
                        tracing::error!(%err, "failed to flush dropped spill queue");
                    }
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Err(e) = self.sync_tail() {
                        inner.lock().record_failure(e);
                    }
                    continue;
                }
            };
            match cmd {
                Command::Append {
                    data,
                    evict,
                    charge,
                } => {
                    let result = self.transaction(|d| d.append(&data, evict));
                    let mut state = inner.lock();
                    state.memory_bytes -= charge;
                    state.pending_bytes -= charge;
                    state.pending -= 1;
                    if let Err(e) = result {
                        state.record_failure(e);
                    }
                    if state.pending == 0 && state.error.is_some() {
                        state.reconcile(self);
                    }
                }
                Command::Peek(count, reply) => {
                    let result = self.read_batch(count, inner);
                    reply.send(result);
                }
                Command::Commit(read, reply) => {
                    let result = self.install(self.advanced(&read));
                    if result.is_ok() {
                        self.sizes.drain(..read.count);
                        inner.lock().commit(read.count);
                    } else {
                        inner.lock().release();
                    }
                    reply.send(result);
                }
                Command::Prepend(messages, tx) => {
                    let result = self.transaction(|d| d.prepend(&messages));
                    let bytes = messages.iter().map(|m| m.bytes).sum::<usize>();
                    let mut state = inner.lock();
                    if result.is_ok() {
                        state.reconcile(self);
                    }
                    state.memory_bytes -= bytes;
                    state.prepending = false;
                    let _ = tx.send(result);
                }
                Command::Flush(tx) => {
                    let _ = tx.send(self.flush(inner));
                }
                Command::Stop(tx) => {
                    let result = self.flush(inner);
                    self.tail_file = None;
                    inner.lock().release();
                    tx.send(result);
                    break;
                }
                #[cfg(test)]
                Command::Pause(entered, resume) => {
                    entered.send(()).unwrap();
                    resume.recv().unwrap();
                }
            }
        }
    }

    fn read_batch(
        &mut self,
        count: usize,
        inner: &Mutex<BufferInner>,
    ) -> Result<PeekResult, BridgeError> {
        inner.lock().check_error()?;
        let mut messages = Vec::with_capacity(count);
        match self.peek(count, &mut messages) {
            Ok(read) => Ok((read, messages)),
            Err(err) => {
                let mut state = inner.lock();
                if state.pending == 0 {
                    state.reconcile(self);
                } else {
                    state.record_failure(BridgeError::Io(std::io::Error::other(err.to_string())));
                }
                Err(err)
            }
        }
    }

    fn flush(&mut self, inner: &Mutex<BufferInner>) -> Result<(), BridgeError> {
        self.sync_tail()?;
        inner.lock().check_error()
    }
}
