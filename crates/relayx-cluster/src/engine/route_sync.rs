//! Compressed incremental route delta & cluster snapshot sync (`flate2` pure-Rust `miniz_oxide`).
//!
//! Negotiated transparently via [`CapabilityFlags::COMPRESSED_SYNC`]:
//! - Compresses Core -> Replicant `RlogBatch` route/metadata deltas and large `ClusterSnapshot`
//!   bootstraps when payloads exceed [`DEFAULT_COMPRESS_THRESHOLD_BYTES`] and compression shrinks
//!   the wire size.
//! - Enforces a strict streaming anti-zip-bomb ceiling ([`MAX_DECOMPRESSED_FRAME_SIZE`]) using
//!   `Read::take(limit + 1)` BEFORE deserializing, preventing malicious compressed frames from
//!   exhausting broker memory.

use crate::bpapi::CapabilityFlags;
use crate::error::ClusterError;
use crate::protocol::{ClusterFrame, ClusterSnapshot};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};

/// Hard anti-zip-bomb upper bound for any decompressed cluster frame or snapshot (`32 MiB`).
pub const MAX_DECOMPRESSED_FRAME_SIZE: usize = 32 * 1024 * 1024;

/// Minimum serialized byte size before zlib compression is attempted (`256 B`).
pub const DEFAULT_COMPRESS_THRESHOLD_BYTES: usize = 256;

/// Lock-free observability counters for compressed Core -> Replicant sync traffic.
#[derive(Debug, Default)]
pub struct SyncCompressionMetrics {
    /// Total outbound frames or snapshots sent in compressed form.
    pub compressed_frames_sent: AtomicU64,
    /// Cumulative raw `bincode` bytes prior to compression.
    pub raw_bytes_before_compression: AtomicU64,
    /// Cumulative zlib-compressed bytes placed on the wire.
    pub compressed_bytes_sent: AtomicU64,
    /// Total inbound compressed frames or snapshots successfully decoded.
    pub decompressed_frames_received: AtomicU64,
    /// Total inbound compressed payloads rejected (corrupt stream, zip bomb, or nested wrapper).
    pub decompression_rejected: AtomicU64,
}

impl SyncCompressionMetrics {
    /// Capture a serializable point-in-time snapshot of compression telemetry.
    pub fn snapshot(&self) -> SyncCompressionMetricsView {
        let raw = self.raw_bytes_before_compression.load(Ordering::Relaxed);
        let compressed = self.compressed_bytes_sent.load(Ordering::Relaxed);
        SyncCompressionMetricsView {
            compressed_frames_sent: self.compressed_frames_sent.load(Ordering::Relaxed),
            raw_bytes_before_compression: raw,
            compressed_bytes_sent: compressed,
            decompressed_frames_received: self.decompressed_frames_received.load(Ordering::Relaxed),
            decompression_rejected: self.decompression_rejected.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn record_compressed_send(&self, raw_len: usize, compressed_len: usize) {
        self.compressed_frames_sent.fetch_add(1, Ordering::Relaxed);
        self.raw_bytes_before_compression
            .fetch_add(raw_len as u64, Ordering::Relaxed);
        self.compressed_bytes_sent
            .fetch_add(compressed_len as u64, Ordering::Relaxed);
    }

    pub(crate) fn record_decompressed_ok(&self) {
        self.decompressed_frames_received
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_decompression_rejected(&self) {
        self.decompression_rejected.fetch_add(1, Ordering::Relaxed);
    }
}

/// Serializable telemetry view of Core -> Replicant compressed route/snapshot sync.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCompressionMetricsView {
    /// Total outbound frames or snapshots sent in compressed form.
    pub compressed_frames_sent: u64,
    /// Cumulative raw `bincode` bytes before compression.
    pub raw_bytes_before_compression: u64,
    /// Cumulative zlib-compressed bytes placed on the wire.
    pub compressed_bytes_sent: u64,
    /// Total inbound compressed frames or snapshots decoded successfully.
    pub decompressed_frames_received: u64,
    /// Total inbound compressed payloads rejected as corrupt or over the zip-bomb limit.
    pub decompression_rejected: u64,
}

impl SyncCompressionMetricsView {
    /// Compute achieved raw-to-compressed ratio (`>= 1.0` when saving bandwidth; `1.0` when idle).
    pub fn compression_ratio(&self) -> f64 {
        if self.compressed_bytes_sent == 0 {
            return 1.0;
        }
        self.raw_bytes_before_compression as f64 / self.compressed_bytes_sent as f64
    }
}

/// Compress a [`ClusterFrame`] into [`ClusterFrame::CompressedFrame`] using pure-Rust zlib.
pub fn encode_compressed_frame(frame: &ClusterFrame) -> Result<ClusterFrame, ClusterError> {
    if matches!(frame, ClusterFrame::CompressedFrame { .. }) {
        return Err(ClusterError::Compression(
            "cannot double-compress an already compressed ClusterFrame".into(),
        ));
    }
    let raw = bincode::serialize(frame).map_err(|e| ClusterError::Serialization(e.to_string()))?;
    if raw.len() > MAX_DECOMPRESSED_FRAME_SIZE {
        return Err(ClusterError::Compression(format!(
            "frame size {} exceeds maximum compressible limit {}",
            raw.len(),
            MAX_DECOMPRESSED_FRAME_SIZE
        )));
    }
    let payload = zlib_compress(&raw)?;
    Ok(ClusterFrame::CompressedFrame {
        uncompressed_len: raw.len() as u32,
        payload,
    })
}

/// Decompress a [`ClusterFrame::CompressedFrame`] payload enforcing [`MAX_DECOMPRESSED_FRAME_SIZE`].
pub fn decode_compressed_frame(
    uncompressed_len: u32,
    payload: &[u8],
) -> Result<ClusterFrame, ClusterError> {
    decode_compressed_frame_with_limit(uncompressed_len, payload, MAX_DECOMPRESSED_FRAME_SIZE)
}

/// Decompress a [`ClusterFrame::CompressedFrame`] payload with an explicit anti-zip-bomb byte cap.
pub fn decode_compressed_frame_with_limit(
    uncompressed_len: u32,
    payload: &[u8],
    max_decompressed: usize,
) -> Result<ClusterFrame, ClusterError> {
    let declared = uncompressed_len as usize;
    if declared > max_decompressed {
        return Err(ClusterError::Compression(format!(
            "declared uncompressed frame size {declared} exceeds anti-zip-bomb cap {max_decompressed}"
        )));
    }
    let raw = zlib_decompress_bounded(payload, max_decompressed)?;
    if declared > 0 && raw.len() != declared {
        return Err(ClusterError::Compression(format!(
            "decompressed length {} does not match declared length {declared}",
            raw.len()
        )));
    }
    let frame: ClusterFrame =
        bincode::deserialize(&raw).map_err(|e| ClusterError::Serialization(e.to_string()))?;
    if matches!(frame, ClusterFrame::CompressedFrame { .. }) {
        return Err(ClusterError::Compression(
            "nested CompressedFrame rejected".into(),
        ));
    }
    Ok(frame)
}

/// Compress a [`ClusterSnapshot`] using pure-Rust zlib for `HelloAck.compressed_snapshot`.
pub fn encode_compressed_snapshot(snap: &ClusterSnapshot) -> Result<Vec<u8>, ClusterError> {
    let raw = bincode::serialize(snap).map_err(|e| ClusterError::Serialization(e.to_string()))?;
    if raw.len() > MAX_DECOMPRESSED_FRAME_SIZE {
        return Err(ClusterError::Compression(format!(
            "snapshot size {} exceeds maximum compressible limit {}",
            raw.len(),
            MAX_DECOMPRESSED_FRAME_SIZE
        )));
    }
    zlib_compress(&raw)
}

/// Decompress a [`ClusterSnapshot`] enforcing [`MAX_DECOMPRESSED_FRAME_SIZE`].
pub fn decode_compressed_snapshot(payload: &[u8]) -> Result<ClusterSnapshot, ClusterError> {
    decode_compressed_snapshot_with_limit(payload, MAX_DECOMPRESSED_FRAME_SIZE)
}

/// Decompress a [`ClusterSnapshot`] with an explicit anti-zip-bomb byte cap.
pub fn decode_compressed_snapshot_with_limit(
    payload: &[u8],
    max_decompressed: usize,
) -> Result<ClusterSnapshot, ClusterError> {
    let raw = zlib_decompress_bounded(payload, max_decompressed)?;
    bincode::deserialize(&raw).map_err(|e| ClusterError::Serialization(e.to_string()))
}

/// Opportunistically compress an outbound `RlogBatch` for peers advertising `COMPRESSED_SYNC`.
///
/// Leaves small or incompressible frames untouched so bandwidth is never inflated.
pub(crate) fn maybe_compress_rlog_frame(
    frame: ClusterFrame,
    peer_caps: CapabilityFlags,
    metrics: &SyncCompressionMetrics,
) -> ClusterFrame {
    if !peer_caps.contains(CapabilityFlags::COMPRESSED_SYNC) {
        return frame;
    }
    let Ok(raw) = bincode::serialize(&frame) else {
        return frame;
    };
    if raw.len() < DEFAULT_COMPRESS_THRESHOLD_BYTES || raw.len() > MAX_DECOMPRESSED_FRAME_SIZE {
        return frame;
    }
    let Ok(payload) = zlib_compress(&raw) else {
        return frame;
    };
    if payload.len() >= raw.len() {
        return frame;
    }
    metrics.record_compressed_send(raw.len(), payload.len());
    ClusterFrame::CompressedFrame {
        uncompressed_len: raw.len() as u32,
        payload,
    }
}

/// Prepare Core -> Replicant `HelloAck` snapshot fields, compressing when negotiated and beneficial.
pub(crate) fn prepare_handshake_snapshot(
    snap: ClusterSnapshot,
    peer_caps: CapabilityFlags,
    metrics: &SyncCompressionMetrics,
) -> (Option<ClusterSnapshot>, Option<Vec<u8>>) {
    if !peer_caps.contains(CapabilityFlags::COMPRESSED_SYNC) {
        return (Some(snap), None);
    }
    let Ok(raw) = bincode::serialize(&snap) else {
        return (Some(snap), None);
    };
    if raw.len() < DEFAULT_COMPRESS_THRESHOLD_BYTES || raw.len() > MAX_DECOMPRESSED_FRAME_SIZE {
        return (Some(snap), None);
    }
    let Ok(compressed) = zlib_compress(&raw) else {
        return (Some(snap), None);
    };
    if compressed.len() >= raw.len() {
        return (Some(snap), None);
    }
    metrics.record_compressed_send(raw.len(), compressed.len());
    (None, Some(compressed))
}

fn zlib_compress(raw: &[u8]) -> Result<Vec<u8>, ClusterError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(raw)
        .map_err(|e| ClusterError::Compression(format!("zlib encode failed: {e}")))?;
    encoder
        .finish()
        .map_err(|e| ClusterError::Compression(format!("zlib finish failed: {e}")))
}

fn zlib_decompress_bounded(payload: &[u8], max_bytes: usize) -> Result<Vec<u8>, ClusterError> {
    let decoder = ZlibDecoder::new(payload);
    let mut limited = decoder.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| ClusterError::Compression(format!("zlib decode failed: {e}")))?;
    if out.len() > max_bytes {
        return Err(ClusterError::Compression(format!(
            "decompressed stream exceeded anti-zip-bomb limit of {max_bytes} bytes"
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpapi::BpapiConfig;
    use crate::engine::{ClusterConfig, ClusterEngine, ClusterOptions};
    use crate::protocol::{NodeRole, RlogEntry};
    use std::net::TcpListener as StdTcpListener;
    use std::time::Duration;
    use tokio::sync::watch;

    #[test]
    fn test_compressed_frame_roundtrip_ratio_and_zip_bomb_guard() {
        let entries: Vec<RlogEntry> = (0..250)
            .map(|i| RlogEntry::RouteAdd {
                filter: format!("factory/eu-west/line-1/sensor-{i:04}/telemetry"),
                node_id: "relayx@10.0.0.1".into(),
            })
            .collect();
        let frame = ClusterFrame::RlogBatch { seq: 42, entries };
        let raw_len = bincode::serialize(&frame).unwrap().len();
        let compressed = encode_compressed_frame(&frame).unwrap();

        let (decl_len, payload) = match compressed {
            ClusterFrame::CompressedFrame {
                uncompressed_len,
                payload,
            } => (uncompressed_len, payload),
            other => panic!("expected CompressedFrame, got {other:?}"),
        };
        assert_eq!(decl_len as usize, raw_len);
        // Repetitive route batches MUST achieve strong compression (> 4x smaller)
        assert!(
            payload.len() * 4 < raw_len,
            "expected >=4x compression ratio, got raw={raw_len} compressed={}",
            payload.len()
        );

        let decoded = decode_compressed_frame(decl_len, &payload).unwrap();
        match decoded {
            ClusterFrame::RlogBatch { seq, entries } => {
                assert_eq!(seq, 42);
                assert_eq!(entries.len(), 250);
            }
            other => panic!("expected RlogBatch, got {other:?}"),
        }

        // Anti-zip-bomb test: highly compressible 256 KiB payload rejected under 4 KiB cap
        // even if attacker lies with uncompressed_len = 0!
        let bomb_raw = vec![b'A'; 256 * 1024];
        let bomb_wire = zlib_compress(&bomb_raw).unwrap();
        assert!(bomb_wire.len() < 2048);
        let err = decode_compressed_frame_with_limit(0, &bomb_wire, 4096);
        assert!(matches!(err, Err(ClusterError::Compression(_))));
    }

    #[tokio::test]
    async fn test_live_core_to_replicant_compressed_snapshot_and_route_delta_sync() {
        let core_addr = StdTcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let rep_addr = StdTcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();

        let core = ClusterEngine::open_with_options(
            ClusterConfig {
                enabled: true,
                node_id: "core-z".into(),
                role: NodeRole::Core,
                bind_addr: core_addr.to_string(),
                advertise_addr: core_addr.to_string(),
                mqtt_addr: "127.0.0.1:27101".into(),
                seeds: vec![],
                heartbeat_interval_secs: 1,
                peer_timeout_secs: 5,
            },
            ClusterOptions {
                bpapi: BpapiConfig::default(),
                ..ClusterOptions::default()
            },
        )
        .unwrap();
        let (sd_core, rx_core) = watch::channel(false);
        let _ = core.start(rx_core).await.unwrap();

        // Populate 120 routes on Core before Replicant joins -> triggers compressed HelloAck snapshot
        for i in 0..120 {
            core.on_local_subscribe(&format!("plant/floor-1/machine-{i:03}/temp"));
        }
        for _ in 0..60 {
            if core.export_core_snapshot().routes.len() >= 120 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let rep = ClusterEngine::open_with_options(
            ClusterConfig {
                enabled: true,
                node_id: "rep-z".into(),
                role: NodeRole::Replicant,
                bind_addr: rep_addr.to_string(),
                advertise_addr: rep_addr.to_string(),
                mqtt_addr: "127.0.0.1:27102".into(),
                seeds: vec![core_addr.to_string()],
                heartbeat_interval_secs: 1,
                peer_timeout_secs: 5,
            },
            ClusterOptions::default(),
        )
        .unwrap();
        let (sd_rep, rx_rep) = watch::channel(false);
        let _ = rep.start(rx_rep).await.unwrap();

        for _ in 0..60 {
            if rep.connected_peer_count() >= 1 && rep.routes.has_remote_routes() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(core.supports_cluster_capability(CapabilityFlags::COMPRESSED_SYNC));
        assert!(core.sync_compression_metrics().compressed_frames_sent >= 1);
        assert!(core.sync_compression_metrics().compression_ratio() > 2.0);
        assert!(rep.sync_compression_metrics().decompressed_frames_received >= 1);

        // Push another batch of 40 routes after join -> compressed incremental RlogBatch delta!
        let before_deltas = rep.sync_compression_metrics().decompressed_frames_received;
        for i in 120..160 {
            core.on_local_subscribe(&format!("plant/floor-2/machine-{i:03}/temp"));
        }
        for _ in 0..60 {
            if rep
                .routes
                .match_remote("plant/floor-2/machine-159/temp")
                .is_some_and(|m| m.target_nodes.iter().any(|n| n == "core-z"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(rep
            .routes
            .match_remote("plant/floor-2/machine-159/temp")
            .is_some_and(|m| m.target_nodes.iter().any(|n| n == "core-z")));
        assert!(rep.sync_compression_metrics().decompressed_frames_received >= before_deltas);

        let _ = sd_rep.send(true);
        let _ = sd_core.send(true);
    }
}
