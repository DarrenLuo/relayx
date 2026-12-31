//! Versioned snapshot framing. The JSON stream can span any number of frames.

use super::{
    discover_segments, frame_header, invalid, SyncMode, FRAME_HEADER_LEN, FRAME_MAGIC,
    KIND_SNAPSHOT, KIND_SNAPSHOT_CHUNK, KIND_SNAPSHOT_END, KIND_SNAPSHOT_START,
    MAX_FRAME_PAYLOAD_LEN,
};
use crc32fast::Hasher as Crc32Hasher;
use serde::{de::DeserializeOwned, Serialize};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

const SNAPSHOT_VERSION: u8 = 2;
const SNAPSHOT_CHUNK_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct SnapshotSummary {
    chunks: u64,
    bytes: u64,
    crc: Crc32Hasher,
}

impl SnapshotSummary {
    fn update(&mut self, bytes: &[u8]) {
        self.bytes += bytes.len() as u64;
        self.crc.update(bytes);
    }

    fn encode(&self) -> [u8; 20] {
        let mut end = [0; 20];
        end[..8].copy_from_slice(&self.chunks.to_le_bytes());
        end[8..16].copy_from_slice(&self.bytes.to_le_bytes());
        end[16..].copy_from_slice(&self.crc.clone().finalize().to_le_bytes());
        end
    }
}

struct ChunkedSnapshotWriter<W> {
    output: W,
    chunk_bytes: usize,
    chunk: Vec<u8>,
    summary: SnapshotSummary,
}

fn write_frame(output: &mut impl Write, kind: u8, payload: &[u8]) -> io::Result<()> {
    output.write_all(&frame_header(kind, payload)?)?;
    output.write_all(payload)
}

impl<W: Write> ChunkedSnapshotWriter<W> {
    fn new(mut output: W, cut: u64, chunk_bytes: usize) -> io::Result<Self> {
        assert!((1..=MAX_FRAME_PAYLOAD_LEN).contains(&chunk_bytes));
        let mut start = [SNAPSHOT_VERSION; 9];
        start[1..].copy_from_slice(&cut.to_le_bytes());
        write_frame(&mut output, KIND_SNAPSHOT_START, &start)?;
        Ok(Self {
            output,
            chunk_bytes,
            chunk: Vec::with_capacity(chunk_bytes),
            summary: SnapshotSummary::default(),
        })
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        if !self.chunk.is_empty() {
            write_frame(&mut self.output, KIND_SNAPSHOT_CHUNK, &self.chunk)?;
            #[cfg(test)]
            if let Some(after_chunk) = crate::durable::tests::AFTER_SNAPSHOT_CHUNK.take() {
                after_chunk();
            }
            self.summary.chunks += 1;
            self.summary.update(&self.chunk);
            self.chunk.clear();
        }
        Ok(())
    }
}

impl<W: Write> Write for ChunkedSnapshotWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(self.chunk_bytes - self.chunk.len());
        self.chunk.extend_from_slice(&buf[..n]);
        if self.chunk.len() == self.chunk_bytes {
            self.flush_chunk()?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_chunk()?;
        self.output.flush()
    }
}

impl ChunkedSnapshotWriter<BufWriter<File>> {
    fn finish(mut self, mode: SyncMode) -> io::Result<()> {
        self.flush_chunk()?;
        write_frame(&mut self.output, KIND_SNAPSHOT_END, &self.summary.encode())?;
        self.output.flush()?;
        if mode != SyncMode::OsBuffered {
            self.output.get_ref().sync_all()?;
        }
        Ok(())
    }
}

pub(crate) fn write_snapshot<T: Serialize>(
    file: File,
    snapshot: &T,
    cut: u64,
    mode: SyncMode,
) -> io::Result<()> {
    write_snapshot_with_chunk_size(file, snapshot, cut, mode, SNAPSHOT_CHUNK_BYTES)
}

pub(in crate::durable) fn write_snapshot_with_chunk_size<T: Serialize>(
    file: File,
    snapshot: &T,
    cut: u64,
    mode: SyncMode,
    chunk_bytes: usize,
) -> io::Result<()> {
    let mut writer = ChunkedSnapshotWriter::new(BufWriter::new(file), cut, chunk_bytes)?;
    serde_json::to_writer(&mut writer, snapshot).map_err(io::Error::from)?;
    writer.finish(mode)
}

// Consume both v1 and v2 payloads incrementally. Even a valid 64 MiB frame
// needs only the caller's read buffer.
#[derive(Clone)]
struct SnapshotFrame {
    kind: u8,
    remaining: usize,
    expected_crc: u32,
    crc: Crc32Hasher,
}

impl SnapshotFrame {
    fn header(input: &mut impl Read) -> io::Result<Self> {
        let mut header = [0; FRAME_HEADER_LEN];
        input.read_exact(&mut header)?;
        let remaining = u32::from_le_bytes(header[6..10].try_into().unwrap()) as usize;
        if header[..4] != FRAME_MAGIC
            || header[5] != 0
            || !(1..=MAX_FRAME_PAYLOAD_LEN).contains(&remaining)
        {
            return Err(invalid("invalid snapshot frame header"));
        }
        let mut crc = Crc32Hasher::new();
        crc.update(&header[4..10]);
        Ok(Self {
            kind: header[4],
            remaining,
            expected_crc: u32::from_le_bytes(header[10..].try_into().unwrap()),
            crc,
        })
    }

    fn read_payload(&mut self, input: &mut impl Read, dst: &mut [u8]) -> io::Result<()> {
        input.read_exact(dst)?;
        self.remaining -= dst.len();
        self.crc.update(dst);
        if self.remaining == 0 && self.crc.clone().finalize() != self.expected_crc {
            return Err(invalid("snapshot frame checksum mismatch"));
        }
        Ok(())
    }
}

struct ChunkedSnapshotReader<R> {
    input: R,
    frame: SnapshotFrame,
    summary: SnapshotSummary,
}

impl<R: Read> Read for ChunkedSnapshotReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.frame.remaining == 0 {
            if self.frame.kind == KIND_SNAPSHOT || self.frame.kind == KIND_SNAPSHOT_END {
                return Ok(0);
            }
            self.frame = SnapshotFrame::header(&mut self.input)?;
            match self.frame.kind {
                KIND_SNAPSHOT_CHUNK => self.summary.chunks += 1,
                KIND_SNAPSHOT_END if self.frame.remaining == 20 => {
                    let mut end = [0; 20];
                    self.frame.read_payload(&mut self.input, &mut end)?;
                    if end != self.summary.encode() {
                        return Err(invalid("snapshot stream checksum or length mismatch"));
                    }
                    return Ok(0);
                }
                _ => return Err(invalid("expected snapshot chunk or end frame")),
            }
        }
        let n = self.frame.remaining.min(buf.len());
        self.frame.read_payload(&mut self.input, &mut buf[..n])?;
        if self.frame.kind == KIND_SNAPSHOT_CHUNK {
            self.summary.update(&buf[..n]);
        }
        Ok(n)
    }
}

impl<R: Read> ChunkedSnapshotReader<R> {
    fn finish_and_verify(&mut self) -> io::Result<()> {
        let mut buf = [0; 8192];
        loop {
            let n = self.read(&mut buf)?;
            if n == 0 {
                break;
            }
            check_whitespace(&buf[..n])?;
        }
        if self.input.read(&mut buf[..1])? != 0 {
            return Err(invalid("trailing bytes after snapshot"));
        }
        Ok(())
    }

    fn decode<T: DeserializeOwned>(
        input: R,
        frame: SnapshotFrame,
        legacy: bool,
    ) -> io::Result<(T, u64)> {
        let mut reader = Self {
            input,
            frame,
            summary: SnapshotSummary::default(),
        };
        let cut = match reader.frame.kind {
            KIND_SNAPSHOT if legacy => 0,
            KIND_SNAPSHOT if reader.frame.remaining > 8 => {
                let mut cut = [0; 8];
                reader.frame.read_payload(&mut reader.input, &mut cut)?;
                u64::from_le_bytes(cut)
            }
            KIND_SNAPSHOT_START if reader.frame.remaining == 9 => {
                let mut start = [0; 9];
                reader.frame.read_payload(&mut reader.input, &mut start)?;
                if start[0] != SNAPSHOT_VERSION {
                    return Err(invalid("unsupported snapshot version"));
                }
                u64::from_le_bytes(start[1..].try_into().unwrap())
            }
            _ => return Err(invalid("invalid first snapshot frame")),
        };
        // serde_json reads one byte at a time. Buffer the checksummed reads
        // and account for any read-ahead before draining through END.
        let mut json = BufReader::new(&mut reader);
        let snapshot = serde_json::from_reader(&mut json).map_err(invalid)?;
        check_whitespace(json.buffer())?;
        reader.finish_and_verify()?;
        Ok((snapshot, cut))
    }
}

fn check_whitespace(bytes: &[u8]) -> io::Result<()> {
    if bytes
        .iter()
        .any(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Err(invalid("trailing data in snapshot JSON"));
    }
    Ok(())
}

fn decode_snapshot<T: DeserializeOwned>(path: &Path, legacy: bool) -> io::Result<(T, u64)> {
    let mut input = BufReader::new(File::open(path)?);
    let frame = SnapshotFrame::header(&mut input)?;
    let result = ChunkedSnapshotReader::decode(&mut input, frame.clone(), false);
    if legacy && frame.kind == KIND_SNAPSHOT && result.is_err() {
        // Only the original state.snap.bin format omitted the cut prefix.
        input.seek(SeekFrom::Start(FRAME_HEADER_LEN as u64))?;
        return ChunkedSnapshotReader::decode(input, frame, true);
    }
    result
}

pub(crate) fn load_snapshot<T: DeserializeOwned + Default>(
    dir: &Path,
    name: &str,
    prefix: &str,
    skipped: &mut u64,
) -> io::Result<(T, u64)> {
    let path = dir.join(name);
    let legacy = name == "state.snap.bin";
    let prev = dir.join(format!("{name}.prev"));
    if path.try_exists()? {
        match decode_snapshot(&path, legacy) {
            Ok(snapshot) => return Ok(snapshot),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                ) => {}
            Err(e) => return Err(e),
        }
    } else if !prev.try_exists()? {
        let json = dir.join("state.snap.json");
        if legacy && json.try_exists()? {
            return Ok((
                serde_json::from_reader(BufReader::new(File::open(json)?)).map_err(invalid)?,
                0,
            ));
        }
        return Ok((T::default(), 0));
    }

    let corrupt = || {
        invalid(format!(
            "invalid {name} and no recoverable previous snapshot"
        ))
    };
    if !prev.try_exists()? {
        return Err(corrupt());
    }
    let (snapshot, cut) = decode_snapshot(&prev, legacy).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            corrupt()
        } else {
            err
        }
    })?;
    let segments = discover_segments(dir, prefix)?;
    // recover_wal checks every subsequent ID as well. Never synthesize an
    // empty active segment when recovering from the previous generation.
    if !segments
        .iter()
        .any(|(id, _)| cut.checked_add(1) == Some(*id))
    {
        return Err(corrupt());
    }
    *skipped += 1;
    Ok((snapshot, cut))
}
